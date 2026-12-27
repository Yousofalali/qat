import fs from 'node:fs';
import path from 'node:path';

import { evaluateClaims } from './claims.mjs';
import {
  normalizeCheckManifest,
  normalizeFragment,
  normalizePolicy,
  normalizeWaivers,
} from './config.mjs';
import {
  anchoredStatus,
  verifyManifestSignature,
  verifyReceiptSignature,
} from './crypto.mjs';
import { EvidenceError, EXIT, usageError } from './errors.mjs';
import { deriveCheck } from './parsers.mjs';
import { RENDERED_FILES, renderAll } from './render.mjs';
import { collectSourceTree } from './source-tree.mjs';
import {
  canonicalJson,
  clampText,
  crockfordBase32,
  findRepoRoot,
  jsonEqual,
  mediaTypeForPath,
  normalizeRelPath,
  parseIsoTimestamp,
  readJsonFile,
  sha256Hex,
  sortByCodePoint,
  walkFiles,
} from './util.mjs';

function compareField(errors, label, actual, expected) {
  if (!jsonEqual(actual, expected)) {
    errors.push(`${label} mismatch: expected ${clampText(JSON.stringify(expected), 140)}, got ${clampText(JSON.stringify(actual), 140)}`);
  }
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function relPathOrNull(value, label, errors) {
  try {
    if (typeof value !== 'string') throw new EvidenceError(`${label} must be a string`, EXIT.INTEGRITY);
    if (value.split('/').includes('..') || value.split('/').includes('.')) throw new EvidenceError(`${label} must not contain "." or ".." segments`, EXIT.INTEGRITY);
    return normalizeRelPath(value, label);
  } catch (error) {
    errors.push(error.message);
    return null;
  }
}

function readBundleBytes(bundleAbs, relPath, label, errors) {
  try {
    return fs.readFileSync(path.join(bundleAbs, ...relPath.split('/')));
  } catch (error) {
    errors.push(`${label}: cannot read ${relPath} (${error.code ?? error.message})`);
    return null;
  }
}

function deriveFragmentsDir(configFragments) {
  const sorted = [...configFragments].sort((a, b) => (a.sourcePath < b.sourcePath ? -1 : a.sourcePath > b.sourcePath ? 1 : 0));
  const dir = sorted.length > 0 ? path.posix.dirname(sorted[0].sourcePath) : '';
  return dir && dir !== '.' ? dir : 'fragments';
}

function summarizeClaimForManifest(claim) {
  return {
    id: claim.id,
    fragmentId: claim.fragmentId,
    kind: claim.fragmentKind,
    title: claim.title,
    level: claim.level,
    status: claim.status,
    narrative: claim.narrative,
    reviewer: claim.reviewer,
    checks: claim.checks,
    evidenceRequired: claim.evidenceRequired,
    assertions: claim.assertions,
    gaps: claim.gaps,
    reasons: claim.reasons,
    waivers: claim.waivers,
    caveats: claim.caveats,
  };
}

/**
 * Verify a Release Evidence Bundle offline and reconstruct the render model from recomputed evidence.
 * Never trusts cached booleans: receipt results/assertions and claim verdicts are recomputed from raw bytes.
 */
export function inspectBundle({
  bundleDir,
  trustedKeysDir = null,
  requireAnchored = false,
  checkSource = false,
  sourceRoot = null,
} = {}) {
  if (typeof bundleDir !== 'string' || bundleDir === '') throw usageError('verify requires a bundle directory');
  const bundleAbs = path.resolve(bundleDir);
  if (!fs.existsSync(bundleAbs) || !fs.statSync(bundleAbs).isDirectory()) {
    throw new EvidenceError(`bundle directory not found: ${bundleDir}`, EXIT.USAGE);
  }

  const errors = [];
  const warnings = [];
  const integrity = {
    manifestSignature: false,
    anchored: false,
    anchoredBy: null,
    fileCount: 0,
    fileSetOk: false,
    fileHashesOk: false,
    sha256sumsOk: false,
    sourceTreeOk: false,
    sourceCheck: null,
    configOk: false,
    receiptsOk: false,
    claimsRecomputed: false,
    rendersOk: false,
    receipts: [],
    renders: [],
  };

  const finish = (extra = {}) => {
    const claimsEval = extra.claimsEval ?? null;
    const exitCode = errors.length > 0 ? EXIT.INTEGRITY : claimsEval && claimsEval.gate.status === 'pass' ? EXIT.PASS : EXIT.GATE;
    const report = {
      schema: 'qat.evidence-verify-report.v1',
      bundle: bundleDir,
      ok: exitCode === EXIT.PASS,
      exitCode,
      trust: extra.trust ?? {
        anchored: false,
        mode: 'self-consistent',
        keyId: null,
        origin: null,
        anchoredBy: null,
        note: 'manifest signature has not been verified',
      },
      gate: claimsEval?.gate ?? null,
      integrity: {
        ok: errors.length === 0,
        manifestSignature: integrity.manifestSignature,
        anchored: integrity.anchored,
        anchoredBy: integrity.anchoredBy,
        fileCount: integrity.fileCount,
        fileSetOk: integrity.fileSetOk,
        fileHashesOk: integrity.fileHashesOk,
        sha256sumsOk: integrity.sha256sumsOk,
        sourceTreeOk: integrity.sourceTreeOk,
        sourceCheck: integrity.sourceCheck,
        configOk: integrity.configOk,
        receiptsOk: integrity.receiptsOk,
        claimsRecomputed: integrity.claimsRecomputed,
        rendersOk: integrity.rendersOk,
        receipts: integrity.receipts,
        renders: integrity.renders,
        errors: [...errors],
        warnings: [...warnings],
      },
      errors: [...errors],
      warnings: [...warnings],
    };
    return { report, model: extra.model ?? null, rendered: extra.rendered ?? null, errors };
  };

  // 1. MANIFEST.json + signature (fail closed: no trust in the rest until this passes).
  let manifest;
  try {
    manifest = readJsonFile(path.join(bundleAbs, 'MANIFEST.json'), 'MANIFEST.json', EXIT.INTEGRITY);
  } catch (error) {
    errors.push(error.message);
    return finish();
  }
  if (!isObject(manifest) || manifest.schema !== 'qat.release-evidence-manifest.v1') {
    errors.push(`MANIFEST.json schema must be "qat.release-evidence-manifest.v1", got ${JSON.stringify(manifest?.schema)}`);
    return finish();
  }
  const sigResult = verifyManifestSignature(manifest);
  if (!sigResult.ok) {
    errors.push(...sigResult.errors.map((message) => `manifest signature: ${message}`));
    return finish();
  }
  integrity.manifestSignature = true;
  const signing = manifest.signing;
  const publicKey = sigResult.publicKey;

  let anchor;
  try {
    anchor = anchoredStatus({ signing, publicKeyDerBase64: signing.publicKey, trustedKeysDir });
  } catch (error) {
    errors.push(error.message);
    anchor = { anchored: false, anchoredBy: null, trustedKeyCount: 0, trustedKeysPresent: false };
  }
  integrity.anchored = anchor.anchored;
  integrity.anchoredBy = anchor.anchoredBy;
  if (signing.anchored === true && !anchor.anchored) {
    errors.push('MANIFEST.json says the signing key is anchored, but it is not present in the trusted key directory');
  }
  if (requireAnchored && !anchor.anchored) {
    errors.push('signing key is not anchored in the trusted key directory (--require-anchored)');
  }
  if (!anchor.anchored) {
    warnings.push(
      `signing key ${signing.keyId} (origin ${signing.origin}) is not anchored in the trusted key directory${
        anchor.trustedKeysPresent ? '' : ' (no pinned *.pub keys found)'
      }; verification is self-consistent only. Use --require-anchored for release gates.`,
    );
  } else if (signing.anchored === false) {
    warnings.push(`signing key now matches trusted key ${anchor.anchoredBy}, although MANIFEST.json recorded anchored=false at build time`);
  }
  if (manifest.git?.dirty === true) {
    warnings.push(`source tree was dirty when evidence was captured (commit ${manifest.git.commit} is provenance only)`);
  }
  const trust = {
    anchored: anchor.anchored,
    mode: anchor.anchored ? 'anchored' : 'self-consistent',
    keyId: signing.keyId,
    origin: signing.origin,
    anchoredBy: anchor.anchoredBy,
    note: anchor.anchored
      ? `Ed25519 signature verified under pinned key ${signing.keyId} (verify/keys/${anchor.anchoredBy}).`
      : `Ed25519 signature verified under the embedded ${signing.origin} key ${signing.keyId}; the key is not pinned, so this shows internal consistency only, not signer identity.`,
  };

  // 2. Exact file set + per-file digests + SHA256SUMS.
  const walked = walkFiles(bundleAbs);
  if (walked.symlinks.length > 0) errors.push(`bundle contains symlinks (refused): ${walked.symlinks.join(', ')}`);
  const actualFiles = walked.files;
  const actualSet = new Set(actualFiles);
  const fileHashes = new Map();
  for (const rel of actualFiles) {
    try {
      const bytes = fs.readFileSync(path.join(bundleAbs, ...rel.split('/')));
      fileHashes.set(rel, { sha256: sha256Hex(bytes), size: bytes.length });
    } catch (error) {
      errors.push(`cannot hash ${rel}: ${error.code ?? error.message}`);
    }
  }
  integrity.fileCount = actualFiles.length;

  const manifestFiles = manifest.files;
  const listed = [];
  if (!Array.isArray(manifestFiles)) {
    errors.push('MANIFEST.json files must be an array');
  } else {
    const seen = new Set();
    for (const entry of manifestFiles) {
      if (!isObject(entry)) {
        errors.push('MANIFEST.json files contains a non-object entry');
        continue;
      }
      const rel = relPathOrNull(entry.path, 'MANIFEST.files[].path', errors);
      if (!rel) continue;
      if (seen.has(rel)) errors.push(`MANIFEST.json files lists ${rel} more than once`);
      seen.add(rel);
      listed.push(rel);
      const actual = fileHashes.get(rel);
      if (!actual) {
        errors.push(`manifest lists a missing file: ${rel}`);
        continue;
      }
      if (actual.sha256 !== entry.sha256) errors.push(`file digest mismatch for ${rel}: manifest ${entry.sha256}, actual ${actual.sha256}`);
      if (actual.size !== entry.size) errors.push(`file size mismatch for ${rel}: manifest ${entry.size}, actual ${actual.size}`);
    }
  }
  const expectedSet = new Set([...listed, 'MANIFEST.json', 'SHA256SUMS']);
  const missing = sortByCodePoint([...expectedSet].filter((rel) => !actualSet.has(rel)));
  const extra = sortByCodePoint(actualFiles.filter((rel) => !expectedSet.has(rel)));
  for (const rel of missing) errors.push(`missing bundle file: ${rel}`);
  for (const rel of extra) errors.push(`unlisted extra file in bundle: ${rel}`);
  integrity.fileSetOk = missing.length === 0 && extra.length === 0 && walked.symlinks.length === 0;
  integrity.fileHashesOk = listed.every((rel) => {
    const actual = fileHashes.get(rel);
    const entry = manifestFiles?.find?.((item) => item.path === rel);
    return actual && entry && actual.sha256 === entry.sha256 && actual.size === entry.size;
  });

  // SHA256SUMS must list exactly MANIFEST.json + manifest.files, with exact bytes.
  const sumsRel = 'SHA256SUMS';
  const sumsExpectedPaths = sortByCodePoint([...listed, 'MANIFEST.json']);
  if (actualSet.has(sumsRel)) {
    const sumsBytes = readBundleBytes(bundleAbs, sumsRel, 'SHA256SUMS', errors);
    if (sumsBytes !== null) {
      const expectedLines = sumsExpectedPaths.map((rel) => {
        const actual = fileHashes.get(rel);
        return `${actual?.sha256 ?? '0'.repeat(64)}  ${rel}`;
      });
      const expectedText = `${expectedLines.join('\n')}\n`;
      if (sumsBytes.toString('utf8') !== expectedText) {
        errors.push('SHA256SUMS does not exactly match the ordered digests of MANIFEST.json + manifest.files');
      }
      const manifestActual = fileHashes.get('MANIFEST.json');
      if (manifestActual && !sumsBytes.toString('utf8').includes(`${manifestActual.sha256}  MANIFEST.json`)) {
        errors.push('SHA256SUMS does not cover MANIFEST.json with its current digest');
      }
    }
  } else {
    errors.push('SHA256SUMS is missing');
  }
  integrity.sha256sumsOk = !errors.some((message) => message.includes('SHA256SUMS'));

  // 3. Config copies: checks manifest, policy, waivers, fragments.
  let checksManifest = null;
  let policy = null;
  let waivers = null;
  let fragments = [];
  let configErrorsBefore = errors.length;
  const configInfo = manifest.config;
  if (!isObject(configInfo)) {
    errors.push('MANIFEST.json config must be an object');
  } else {
    const readConfig = (label, info, exitCodeLabel) => {
      if (!isObject(info)) {
        errors.push(`config.${label} is missing or not an object`);
        return null;
      }
      const rel = relPathOrNull(info.bundlePath, `config.${label}.bundlePath`, errors);
      if (!rel) return null;
      const actual = fileHashes.get(rel);
      if (!actual) {
        errors.push(`config.${label}: missing bundle file ${rel}`);
        return null;
      }
      if (actual.sha256 !== info.sha256) errors.push(`config.${label}: ${rel} hash does not match config.${label}.sha256`);
      if (actual.size !== info.size) errors.push(`config.${label}: ${rel} size does not match config.${label}.size`);
      return readBundleBytes(bundleAbs, rel, exitCodeLabel ?? label, errors);
    };
    const parseConfig = (label, bytes, normalizer) => {
      if (bytes === null) return null;
      try {
        return normalizer(JSON.parse(bytes.toString('utf8')));
      } catch (error) {
        errors.push(`config.${label}: ${error.message}`);
        return null;
      }
    };
    checksManifest = parseConfig('checks', readConfig('checks', configInfo.checks, 'checks manifest'), normalizeCheckManifest);
    policy = parseConfig('policy', readConfig('policy', configInfo.policy, 'policy'), normalizePolicy);
    waivers = parseConfig('waivers', readConfig('waivers', configInfo.waivers, 'waivers'), normalizeWaivers);

    if (!Array.isArray(configInfo.fragments) || configInfo.fragments.length === 0) {
      errors.push('config.fragments must be a non-empty array');
    } else {
      const ids = new Set();
      for (const info of configInfo.fragments) {
        if (!isObject(info)) {
          errors.push('config.fragments contains a non-object entry');
          continue;
        }
        const rel = relPathOrNull(info.bundlePath, 'config.fragments[].bundlePath', errors);
        if (!rel) continue;
        const actual = fileHashes.get(rel);
        if (!actual) {
          errors.push(`config.fragments: missing bundle file ${rel}`);
          continue;
        }
        if (actual.sha256 !== info.sha256) errors.push(`config.fragments: ${rel} hash does not match recorded sha256`);
        const bytes = readBundleBytes(bundleAbs, rel, 'fragment', errors);
        if (bytes === null) continue;
        try {
          const data = normalizeFragment(JSON.parse(bytes.toString('utf8')), `fragment ${info.sourcePath ?? rel}`);
          if (data.id !== info.id) errors.push(`fragment ${rel}: id ${JSON.stringify(data.id)} does not match config id ${JSON.stringify(info.id)}`);
          if (ids.has(data.id)) errors.push(`duplicate fragment id ${data.id}`);
          ids.add(data.id);
          fragments.push({
            id: data.id,
            title: data.title,
            kind: data.kind,
            semver: data.semver,
            sourcePath: info.sourcePath,
            bundlePath: rel,
            sha256: info.sha256,
            data,
          });
        } catch (error) {
          errors.push(`fragment ${rel}: ${error.message}`);
        }
      }
    }
  }
  if (checksManifest && policy && waivers && fragments.length > 0) {
    compareField(errors, 'manifest.release vs config release', manifest.release, checksManifest.release);
    compareField(errors, 'manifest.sourceTree.patterns vs sourcePaths', manifest.sourceTree?.patterns, checksManifest.sourcePaths);
    if (manifest.config?.checks?.sourcePath !== undefined) {
      // sourcePath is informational; the hash binding above is authoritative.
    }
  }
  integrity.configOk = errors.length === configErrorsBefore;

  // 4. Source tree snapshot.
  let sourceTree = null;
  let sourceTreeOk = true;
  try {
    const stRel = relPathOrNull(manifest.sourceTree?.path ?? 'source-tree.json', 'sourceTree.path', errors);
    if (stRel) {
      const stBytes = readBundleBytes(bundleAbs, stRel, 'source-tree.json', errors);
      if (stBytes !== null) {
        sourceTree = JSON.parse(stBytes.toString('utf8'));
        const stHash = fileHashes.get(stRel);
        if (manifest.sourceTree?.sha256 && stHash?.sha256 !== manifest.sourceTree.sha256) {
          sourceTreeOk = false;
          errors.push('source-tree.json hash does not match manifest.sourceTree.sha256');
        }
        const recomputedDigest = sha256Hex(
          canonicalJson({
            schema: sourceTree.schema,
            algorithm: sourceTree.algorithm,
            normalization: sourceTree.normalization,
            patterns: sourceTree.patterns,
            entries: sourceTree.entries,
          }),
        );
        if (sourceTree.schema !== 'qat.source-tree.v1' || sourceTree.algorithm !== 'sha256') {
          sourceTreeOk = false;
          errors.push('source-tree.json has an unsupported schema or algorithm');
        }
        if (recomputedDigest !== sourceTree.digest) {
          sourceTreeOk = false;
          errors.push('source-tree.json digest does not recompute from its entries/patterns');
        }
        compareField(errors, 'manifest.sourceTree.digest', manifest.sourceTree?.digest, sourceTree.digest);
        compareField(errors, 'manifest.sourceTree.fileCount', manifest.sourceTree?.fileCount, sourceTree.fileCount);
        compareField(errors, 'manifest.sourceTree.patterns', manifest.sourceTree?.patterns, sourceTree.patterns);
        if (!Number.isInteger(sourceTree.fileCount) || sourceTree.fileCount !== sourceTree.entries?.length) {
          sourceTreeOk = false;
          errors.push('source-tree.json fileCount does not equal its entry count');
        }
        if (checksManifest) compareField(errors, 'source-tree.json patterns vs checks manifest sourcePaths', sourceTree.patterns, checksManifest.sourcePaths);
      }
    }
  } catch (error) {
    sourceTreeOk = false;
    errors.push(`source-tree.json: ${error.message}`);
  }
  integrity.sourceTreeOk = sourceTreeOk;
  if (checkSource) {
    try {
      const repoRoot = sourceRoot ? path.resolve(sourceRoot) : findRepoRoot(bundleAbs) ?? findRepoRoot(process.cwd());
      if (!repoRoot) {
        errors.push('--check-source: could not locate a repository root (pass --source-root)');
        integrity.sourceCheck = false;
      } else if (!sourceTree) {
        integrity.sourceCheck = false;
      } else {
        const recomputed = collectSourceTree(repoRoot, sourceTree.patterns);
        const ok = jsonEqual(recomputed.entries, sourceTree.entries) && jsonEqual(recomputed.patterns, sourceTree.patterns);
        integrity.sourceCheck = ok;
        if (!ok) errors.push(`--check-source: working tree under ${repoRoot} no longer matches source-tree.json (${recomputed.fileCount} files vs ${sourceTree.fileCount})`);
      }
    } catch (error) {
      integrity.sourceCheck = false;
      errors.push(`--check-source: ${error.message}`);
    }
  }

  // 5. Receipts: signatures, bindings, raw re-derivation, manifest summaries.
  const recomputedStates = [];
  let generatedMs = null;
  try {
    generatedMs = parseIsoTimestamp(manifest.generatedAt, 'manifest.generatedAt');
  } catch (error) {
    errors.push(error.message);
  }
  const maxAgeMs = policy ? policy.freshness.maxReceiptAgeHours * 3600 * 1000 : null;
  const configChecks = checksManifest?.checks ?? [];
  const configCheckById = new Map(configChecks.map((check) => [check.id, check]));
  const manifestChecks = Array.isArray(manifest.checks) ? manifest.checks : [];
  if (!Array.isArray(manifest.checks)) {
    errors.push('MANIFEST.json checks must be an array');
  }
  const manifestCheckById = new Map();
  for (const item of manifestChecks) {
    if (!isObject(item) || typeof item.id !== 'string') {
      errors.push('MANIFEST.json checks contains an invalid entry');
      continue;
    }
    if (manifestCheckById.has(item.id)) {
      errors.push(`MANIFEST.json checks lists ${item.id} more than once`);
    }
    manifestCheckById.set(item.id, item);
  }
  for (const id of manifestCheckById.keys()) {
    if (!configCheckById.has(id)) {
      errors.push(`MANIFEST.json checks lists unknown check ${id}`);
    }
  }
  for (const id of configCheckById.keys()) {
    if (!manifestCheckById.has(id)) {
      errors.push(`MANIFEST.json checks is missing check ${id}`);
    }
  }
  for (const check of configChecks) {
    const startedErrors = errors.length;
    const mCheck = manifestCheckById.get(check.id);
    const receiptPath = `receipts/${check.id}.json`;
    const signaturePath = `receipts/${check.id}.sig.json`;
    const summary = { id: check.id, ok: false, signature: false, rawRederved: false, errors: [] };
    const fail = (message) => {
      summary.errors.push(message);
      errors.push(`[${check.id}] ${message}`);
    };
    if (!mCheck) {
      fail('missing manifest check summary');
      summary.errors.push('missing manifest check summary');
      integrity.receipts.push(summary);
      continue;
    }
    if (!fileHashes.has(receiptPath)) fail(`receipt file ${receiptPath} is missing from the bundle`);
    if (!fileHashes.has(signaturePath)) fail(`signature file ${signaturePath} is missing from the bundle`);
    if (!fileHashes.has(receiptPath) || !fileHashes.has(signaturePath)) {
      summary.errors.push('receipt or signature file missing');
      integrity.receipts.push(summary);
      continue;
    }
    // Manifest summary structural checks.
    compareField(errors, `[${check.id}] manifest receipt path`, mCheck.receipt?.path, receiptPath);
    compareField(errors, `[${check.id}] manifest signature path`, mCheck.signature?.path, signaturePath);
    compareField(errors, `[${check.id}] manifest receipt sha256`, mCheck.receipt?.sha256, fileHashes.get(receiptPath)?.sha256);
    compareField(errors, `[${check.id}] manifest signature sha256`, mCheck.signature?.sha256, fileHashes.get(signaturePath)?.sha256);
    const receiptBytes = readBundleBytes(bundleAbs, receiptPath, `receipt ${check.id}`, errors);
    const signatureBytes = readBundleBytes(bundleAbs, signaturePath, `signature ${check.id}`, errors);
    if (receiptBytes === null || signatureBytes === null) {
      summary.errors.push('could not read receipt/signature');
      integrity.receipts.push(summary);
      continue;
    }
    let statement = null;
    let sig = null;
    try {
      statement = JSON.parse(receiptBytes.toString('utf8'));
    } catch (error) {
      fail(`receipt is not valid JSON (${error.message})`);
    }
    try {
      sig = JSON.parse(signatureBytes.toString('utf8'));
    } catch (error) {
      fail(`signature file is not valid JSON (${error.message})`);
    }
    if (!isObject(statement) || !isObject(sig)) {
      integrity.receipts.push(summary);
      continue;
    }
    const predicate = statement.predicate;
    if (statement._type !== 'https://in-toto.io/Statement/v1') fail(`unexpected in-toto _type ${JSON.stringify(statement._type)}`);
    if (statement.predicateType !== 'https://qat.steadywrk.app/attestations/verification-receipt/v1') fail(`unexpected predicateType ${JSON.stringify(statement.predicateType)}`);
    if (!isObject(predicate) || predicate.schema !== 'qat.verification-receipt.v1') fail('predicate.schema is not qat.verification-receipt.v1');
    const statementOk = isObject(predicate);
    if (!statementOk) {
      integrity.receipts.push(summary);
      continue;
    }
    // Detached signature.
    const sigVerify = verifyReceiptSignature({
      sig,
      statementBytes: receiptBytes,
      expectedKeyId: signing.keyId,
      publicKey,
      expectedPath: receiptPath,
    });
    summary.signature = sigVerify.ok;
    if (!sigVerify.ok) {
      for (const message of sigVerify.errors) fail(`receipt signature: ${message}`);
    }
    // Receipt structure.
    if (typeof predicate.receipt_id !== 'string' || !/^vr-[0-9A-HJKMNP-TV-Z]{26}$/.test(predicate.receipt_id)) fail(`receipt_id has an invalid form: ${JSON.stringify(predicate.receipt_id)}`);
    let issuedMs = null;
    try {
      issuedMs = parseIsoTimestamp(predicate.issued_at, 'issued_at');
    } catch (error) {
      fail(error.message);
    }
    if (issuedMs !== null && generatedMs !== null) {
      const age = generatedMs - issuedMs;
      if (age < 0) fail('receipt issued_at is later than manifest.generatedAt');
      else if (maxAgeMs !== null && age > maxAgeMs) fail(`receipt is stale: issued ${Math.round(age / 3600000)}h before manifest.generatedAt (limit ${policy.freshness.maxReceiptAgeHours}h)`);
    }
    // Issuer bindings.
    const issuer = predicate.issuer;
    if (!isObject(issuer)) fail('predicate.issuer is missing');
    else {
      if (!['ci-workflow', 'local', 'external-verifier'].includes(issuer.kind)) fail(`unexpected issuer.kind ${JSON.stringify(issuer.kind)}`);
      compareField(errors, `[${check.id}] issuer.commit`, issuer.commit, manifest.git?.commit);
      compareField(errors, `[${check.id}] issuer.branch`, issuer.branch, manifest.git?.branch);
      compareField(errors, `[${check.id}] issuer.dirty`, issuer.dirty, manifest.git?.dirty);
      compareField(errors, `[${check.id}] issuer.tree_sha256`, issuer.tree_sha256, sourceTree?.digest);
    }
    // Policy + environment bindings.
    compareField(errors, `[${check.id}] policy.uri`, predicate.policy?.uri, manifest.config?.policy?.sourcePath);
    compareField(errors, `[${check.id}] policy.sha256`, predicate.policy?.sha256, manifest.config?.policy?.sha256);
    compareField(errors, `[${check.id}] policy.profile`, predicate.policy?.profile, policy?.profile);
    compareField(errors, `[${check.id}] policy.required_level`, predicate.policy?.required_level, policy?.claimRules?.maxClaimLevel);
    compareField(errors, `[${check.id}] environment`, predicate.environment, manifest.environment);
    // Producer bindings.
    const producer = predicate.producer;
    if (!isObject(producer)) {
      fail('predicate.producer is missing');
      integrity.receipts.push(summary);
      continue;
    }
    compareField(errors, `[${check.id}] producer.id`, producer.id, check.id);
    compareField(errors, `[${check.id}] producer.title`, producer.title, check.title);
    compareField(errors, `[${check.id}] producer.class`, producer.class, check.class);
    compareField(errors, `[${check.id}] producer.command`, producer.command, mCheck.command);
    compareField(errors, `[${check.id}] producer.cwd`, producer.cwd, check.cwd);
    compareField(errors, `[${check.id}] producer.expected_exit`, producer.expected_exit, check.expectedExit);
    compareField(errors, `[${check.id}] producer.started_at`, producer.started_at, mCheck.startedAt);
    compareField(errors, `[${check.id}] producer.ended_at`, producer.ended_at, mCheck.endedAt);
    compareField(errors, `[${check.id}] producer.duration_ms`, producer.duration_ms, mCheck.durationMs);
    compareField(errors, `[${check.id}] producer.limitations`, producer.limitations, check.limitations);
    compareField(errors, `[${check.id}] manifest status`, mCheck.status, producer.status);
    compareField(errors, `[${check.id}] manifest class`, mCheck.class, check.class);
    compareField(errors, `[${check.id}] manifest parser`, mCheck.parser, check.parser);
    compareField(errors, `[${check.id}] manifest exitCode`, mCheck.exitCode, producer.exit_code);
    compareField(errors, `[${check.id}] manifest expectedExit`, mCheck.expectedExit, check.expectedExit);
    compareField(errors, `[${check.id}] manifest limitations`, mCheck.limitations, check.limitations);
    compareField(errors, `[${check.id}] manifest title`, mCheck.title, check.title);
    compareField(errors, `[${check.id}] manifest assertions`, mCheck.assertions, producer.assertions);
    compareField(errors, `[${check.id}] manifest result`, mCheck.result, producer.result);
    compareField(errors, `[${check.id}] manifest parseError`, mCheck.parseError, producer.parse_error);

    // Raw outputs + artifacts from the manifest summary, checked against actual bytes and the receipt subject.
    const expectedRaw = {
      stdout: { path: `raw/${check.id}.stdout.txt` },
      stderr: { path: `raw/${check.id}.stderr.txt` },
    };
    compareField(errors, `[${check.id}] manifest raw.stdout.path`, mCheck.raw?.stdout?.path, expectedRaw.stdout.path);
    compareField(errors, `[${check.id}] manifest raw.stderr.path`, mCheck.raw?.stderr?.path, expectedRaw.stderr.path);
    const rawBuffers = {};
    for (const stream of ['stdout', 'stderr']) {
      const rel = expectedRaw[stream].path;
      const hash = fileHashes.get(rel);
      if (!hash) {
        fail(`raw ${stream} file ${rel} is missing`);
        rawBuffers[stream] = Buffer.alloc(0);
        continue;
      }
      compareField(errors, `[${check.id}] manifest raw.${stream}.sha256`, mCheck.raw?.[stream]?.sha256, hash.sha256);
      compareField(errors, `[${check.id}] manifest raw.${stream}.size`, mCheck.raw?.[stream]?.size, hash.size);
      const bytes = readBundleBytes(bundleAbs, rel, `[${check.id}] raw ${stream}`, errors);
      rawBuffers[stream] = bytes ?? Buffer.alloc(0);
    }
    const artifacts = Array.isArray(mCheck.artifacts) ? mCheck.artifacts : [];
    if (!Array.isArray(mCheck.artifacts)) fail('manifest check artifacts must be an array');
    for (const artifact of artifacts) {
      if (!isObject(artifact)) {
        fail('manifest check artifacts contains a non-object');
        continue;
      }
      const rel = relPathOrNull(artifact.path, `[${check.id}] artifact path`, errors);
      if (!rel) continue;
      const hash = fileHashes.get(rel);
      if (!hash) {
        fail(`artifact ${rel} is missing from the bundle`);
        continue;
      }
      if (hash.sha256 !== artifact.sha256) fail(`artifact ${rel} hash does not match manifest check summary`);
      const input = Array.isArray(manifest.inputs) ? manifest.inputs.find((entry) => entry.path === rel) : null;
      if (!input) fail(`artifact ${rel} is not listed in manifest.inputs`);
      else {
        compareField(errors, `[${check.id}] input ${rel} sha256`, input.sha256, artifact.sha256);
        compareField(errors, `[${check.id}] input ${rel} size`, input.size, artifact.size);
      }
    }
    const artifactEntries = artifacts.map((artifact) => ({ name: artifact.path, sha256: artifact.sha256, size: artifact.size }));
    const expectedSubject = sortByCodePoint([
      'source-tree.json',
      expectedRaw.stdout.path,
      expectedRaw.stderr.path,
      ...artifactEntries.map((entry) => entry.name),
    ]).map((name) => {
      if (name === 'source-tree.json') return { name, digest: { sha256: fileHashes.get('source-tree.json')?.sha256 } };
      const raw = mCheck.raw?.stdout?.path === name ? mCheck.raw.stdout : mCheck.raw?.stderr?.path === name ? mCheck.raw.stderr : null;
      if (raw) return { name, digest: { sha256: raw.sha256 } };
      const artifact = artifactEntries.find((entry) => entry.name === name);
      return { name, digest: { sha256: artifact?.sha256 } };
    });
    compareField(errors, `[${check.id}] statement.subject`, statement.subject, expectedSubject);
    compareField(errors, `[${check.id}] predicate.subject`, predicate.subject, statement.subject);
    compareField(errors, `[${check.id}] producer.outputs`, producer.outputs, [
      { name: mCheck.raw?.stdout?.path, sha256: mCheck.raw?.stdout?.sha256, size: mCheck.raw?.stdout?.size, media_type: 'text/plain' },
      { name: mCheck.raw?.stderr?.path, sha256: mCheck.raw?.stderr?.sha256, size: mCheck.raw?.stderr?.size, media_type: 'text/plain' },
    ]);
    compareField(
      errors,
      `[${check.id}] producer.inputs`,
      producer.inputs,
      artifacts.map((artifact) => ({
        name: artifact.path,
        sha256: artifact.sha256,
        size: artifact.size,
        media_type: mediaTypeForPath(artifact.path),
      })),
    );

    // Recompute the check result from the raw bytes + expected exit; never trust cached booleans.
    const exitCode = Number.isInteger(mCheck.exitCode) ? mCheck.exitCode : null;
    const recomputed = deriveCheck({
      check: { id: check.id, parser: check.parser, expectedExit: check.expectedExit },
      stdout: rawBuffers.stdout,
      stderr: rawBuffers.stderr,
      exitCode,
      spawnError: exitCode === null ? producer.parse_error ?? 'process did not produce an exit code' : null,
    });
    summary.rawRederived = true;
    compareField(errors, `[${check.id}] recomputed status`, producer.status, recomputed.status);
    compareField(errors, `[${check.id}] recomputed result`, producer.result, recomputed.result);
    compareField(errors, `[${check.id}] recomputed assertions`, producer.assertions, recomputed.assertions);
    compareField(errors, `[${check.id}] recomputed parse_error`, producer.parse_error, recomputed.parseError);
    compareField(errors, `[${check.id}] recomputed verdict`, predicate.verdict, recomputed.verdict);
    compareField(errors, `[${check.id}] manifest status vs recomputed`, mCheck.status, recomputed.status);
    compareField(errors, `[${check.id}] manifest result vs recomputed`, mCheck.result, recomputed.result);
    compareField(errors, `[${check.id}] manifest assertions vs recomputed`, mCheck.assertions, recomputed.assertions);
    compareField(errors, `[${check.id}] manifest exitCode vs recomputed`, mCheck.exitCode, recomputed.exitCode);

    // Receipt id is content-addressed over check id, timestamp, tree and subject.
    if (sourceTree?.digest) {
      const expectedId = `vr-${crockfordBase32(
        Buffer.from(sha256Hex(canonicalJson({ checkId: check.id, issuedAt: predicate.issued_at, treeSha256: sourceTree.digest, subject: predicate.subject })), 'hex').subarray(0, 16),
      )}`;
      if (typeof predicate.receipt_id === 'string' && predicate.receipt_id !== expectedId) {
        fail(`receipt_id does not recompute (expected ${expectedId})`);
      }
    }
    if (!Array.isArray(predicate.limits) || predicate.limits.length === 0 || predicate.limits.some((limit) => typeof limit !== 'string')) {
      fail('predicate.limits must be a non-empty array of strings');
    }
    summary.ok = errors.length === startedErrors;
    summary.signature = sigVerify.ok;
    integrity.receipts.push(summary);
    recomputedStates.push({
      id: check.id,
      class: check.class,
      status: recomputed.status,
      result: recomputed.result,
      exitCode: recomputed.exitCode,
      expectedExit: recomputed.expectedExit,
      assertions: recomputed.assertions,
      parseError: recomputed.parseError,
    });
  }
  integrity.receiptsOk = integrity.receipts.every((item) => item.ok) && integrity.receipts.length === configChecks.length;
  if (integrity.receipts.length !== configChecks.length) {
    integrity.receiptsOk = false;
    errors.push(`receipt count ${integrity.receipts.length} does not match checks manifest count ${configChecks.length}`);
  }

  // 6. Recompute claims + gate from the recomputed check states.
  let claimsEval = null;
  if (checksManifest && policy && waivers && fragments.length > 0) {
    try {
      claimsEval = evaluateClaims({
        checks: recomputedStates,
        policy,
        fragments: fragments.map((fragment) => fragment.data),
        waivers,
        releaseDate: checksManifest.release.date,
      });
      const before = errors.length;
      compareField(errors, 'manifest.claims vs recomputed claims', manifest.claims, claimsEval.claims.map(summarizeClaimForManifest));
      compareField(errors, 'manifest.waivers vs recomputed waivers', manifest.waivers, claimsEval.waivers);
      compareField(errors, 'manifest.gate vs recomputed gate', manifest.gate, claimsEval.gate);
      integrity.claimsRecomputed = errors.length === before;
    } catch (error) {
      errors.push(`claim recomputation failed: ${error.message}`);
    }
  }
  // 7. Re-render every deterministic artifact and byte-compare with the bundle.
  let model = null;
  let rendered = null;
  if (claimsEval && checksManifest && policy && waivers && sourceTree) {
    try {
      model = {
        release: manifest.release,
        generatedAt: manifest.generatedAt,
        git: manifest.git,
        environment: manifest.environment,
        signing: manifest.signing,
        policy,
        policySha256: manifest.config.policy.sha256,
        checks: manifest.checks,
        claimsEval,
        fragments,
        config: manifest.config,
        fragmentsDir: deriveFragmentsDir(manifest.config.fragments),
        sourceTree: manifest.sourceTree,
        inputs: manifest.inputs,
      };
      rendered = renderAll(model);
      const renderErrorsBefore = errors.length;
      for (const name of RENDERED_FILES) {
        const expectedBytes = Buffer.from(rendered.files[name], 'utf8');
        const actualHash = fileHashes.get(name);
        const ok = actualHash ? actualHash.sha256 === sha256Hex(expectedBytes) && actualHash.size === expectedBytes.length : false;
        integrity.renders.push({ file: name, ok });
        if (!ok) {
          errors.push(`rendered file ${name} does not match a deterministic re-render from the verified receipts`);
        }
      }
      integrity.rendersOk = errors.length === renderErrorsBefore;
    } catch (error) {
      errors.push(`re-render failed: ${error.message}`);
      integrity.rendersOk = false;
    }
  } else {
    integrity.rendersOk = false;
  }

  integrity.ok = errors.length === 0;
  return finish({ claimsEval, model, rendered, trust });
}

/** Verify a bundle and return the machine-readable report (exitCode 0 pass / 1 gate blocked / 2 integrity). */
export function verifyBundle(options = {}) {
  return inspectBundle(options).report;
}

export function formatVerifyReport(report) {
  const lines = [];
  const state = report.ok ? 'PASS' : report.exitCode === 1 ? 'GATE BLOCKED' : 'FAILED';
  lines.push(`QAT EVIDENCE VERIFY · ${report.bundle}`);
  lines.push(`result      ${state} (exit ${report.exitCode})`);
  lines.push(`trust       ${report.trust.mode}${report.trust.anchored ? ` (key ${report.trust.keyId} anchored by ${report.trust.anchoredBy})` : ` (key ${report.trust.keyId}, origin ${report.trust.origin}; NOT anchored)`}`);
  if (report.gate) {
    const counts = report.gate.counts;
    lines.push(`gate        ${report.gate.status.toUpperCase()} · checks ${counts.checksPassed}/${counts.checks} · claims ${counts.verified} verified, ${counts.unverified} unverified, ${counts.waived} waived`);
  }
  const checks = [
    ['manifest signature', report.integrity.manifestSignature],
    ['file set + digests', report.integrity.fileSetOk && report.integrity.fileHashesOk],
    ['sha256sums', report.integrity.sha256sumsOk],
    ['source tree', report.integrity.sourceTreeOk && (report.integrity.sourceCheck === null || report.integrity.sourceCheck === true)],
    ['config copies', report.integrity.configOk],
    ['receipts re-derived', report.integrity.receiptsOk],
    ['claims recomputed', report.integrity.claimsRecomputed],
    ['renders recomputed', report.integrity.rendersOk],
  ];
  for (const [label, ok] of checks) lines.push(`${label.padEnd(19)} ${ok ? 'ok' : 'FAILED'}`);
  if (report.integrity.sourceCheck !== null) lines.push(`source check        ${report.integrity.sourceCheck ? 'ok (working tree matches source-tree.json)' : 'FAILED'}`);
  if (report.errors.length > 0) {
    lines.push('', 'Errors:');
    for (const error of report.errors) lines.push(`  - ${error}`);
  }
  if (report.warnings.length > 0) {
    lines.push('', 'Warnings:');
    for (const warning of report.warnings) lines.push(`  - ${warning}`);
  }
  return `${lines.join('\n')}\n`;
}
