import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import { evaluateClaims } from './claims.mjs';
import {
  EMPTY_WAIVERS,
  loadCheckManifestFile,
  loadFragmentFiles,
  loadPolicyFile,
  normalizeWaivers,
} from './config.mjs';
import {
  createSigningContext,
  signManifest,
  signReceiptFile,
  signingInfoForManifest,
} from './crypto.mjs';
import { EvidenceError, EXIT, usageError } from './errors.mjs';
import { deriveCheck } from './parsers.mjs';
import { renderAll } from './render.mjs';
import { collectSourceTree } from './source-tree.mjs';
import {
  canonicalJson,
  crockfordBase32,
  describeFileExact,
  ensureDir,
  hashFileExact,
  mediaTypeForPath,
  osDescription,
  platformTag,
  posix,
  prettyJson,
  resolveInside,
  sha256Hex,
  sortByCodePoint,
  walkFiles,
  writeFileEnsured,
} from './util.mjs';
import { verifyBundle } from './verify.mjs';

export const RECEIPT_LIMITS = Object.freeze([
  'A receipt records what this local runner observed and signed; it does not prove the host, toolchain, runner or verifier were uncompromised.',
  'Local Ed25519 signature only: this is not a GitHub/Sigstore attestation and no SLSA build level is claimed.',
  'Producer assertions re-derive from the captured stdout/stderr bytes; they do not establish that the checks are complete or sufficient.',
  'No independent reproduction (L2) or formal proof (L3/L4) is established by this receipt.',
]);

export const MANIFEST_LIMITS = Object.freeze([
  'Prototype local evidence: the same host produced the checks, receipts and bundle; this is not independent verification.',
  'No GitHub/Sigstore attestation, transparency-log entry, or SLSA build level is claimed.',
  'Signatures bind the bundle to the embedded key; they do not prove signer identity unless the key is anchored in verify/keys.',
  'A demo key is self-consistent only: anyone can generate an equivalent bundle with their own key.',
]);

const MAX_CAPTURE_BYTES = 64 * 1024 * 1024;

export function sanitizedChildEnv(env = process.env) {
  const childEnv = { ...env };
  delete childEnv.QAT_EVIDENCE_SIGNING_KEY;
  return childEnv;
}

function runProcess(command, args, { cwd, timeoutMs, env }) {
  return new Promise((resolve) => {
    const startedAtMs = Date.now();
    let child;
    let timer;
    let settled = false;
    let timedOut = false;
    let overflow = false;
    let spawnError = null;
    const stdout = [];
    const stderr = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const finish = (exitCode) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (overflow && !spawnError) spawnError = `stdout/stderr exceeded the ${Math.round(MAX_CAPTURE_BYTES / (1024 * 1024))} MiB capture limit`;
      resolve({
        exitCode: typeof exitCode === 'number' ? exitCode : null,
        stdout: Buffer.concat(stdout),
        stderr: Buffer.concat(stderr),
        timedOut,
        overflow,
        spawnError,
        startedAtMs,
        endedAtMs: Date.now(),
      });
    };
    try {
      child = spawn(command, args, { cwd, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) {
      spawnError = `${error.code ?? error.name}: ${error.message}`;
      finish(null);
      return;
    }
    timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill();
      } catch {
        /* best effort */
      }
    }, timeoutMs);
    child.stdout.on('data', (chunk) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_CAPTURE_BYTES) {
        overflow = true;
        try {
          child.kill();
        } catch {
          /* best effort */
        }
        return;
      }
      stdout.push(chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderrBytes += chunk.length;
      if (stderrBytes > MAX_CAPTURE_BYTES) {
        overflow = true;
        try {
          child.kill();
        } catch {
          /* best effort */
        }
        return;
      }
      stderr.push(chunk);
    });
    child.on('error', (error) => {
      spawnError = `${error.code ?? error.name}: ${error.message}`;
      finish(null);
    });
    child.on('close', (code) => {
      finish(code);
    });
  });
}

export function collectGitInfo(repoRoot, env = process.env) {
  const childEnv = sanitizedChildEnv(env);
  const git = (args) => {
    const result = spawnSync('git', args, { cwd: repoRoot, env: childEnv, encoding: 'utf8', windowsHide: true, timeout: 30000 });
    if (result.error || result.status !== 0) {
      throw new EvidenceError(`git ${args.join(' ')} failed: ${(result.stderr || result.error?.message || '').trim()}`, EXIT.USAGE);
    }
    return result.stdout;
  };
  const commit = git(['rev-parse', 'HEAD']).trim();
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new EvidenceError(`git rev-parse HEAD returned an unexpected value ${JSON.stringify(commit)}`, EXIT.USAGE);
  const branch = git(['rev-parse', '--abbrev-ref', 'HEAD']).trim() || 'HEAD';
  const dirty = git(['status', '--porcelain']).trim().length > 0;
  return { commit, branch, dirty };
}

export function collectEnvironment({ repoRoot, manifest, env = process.env }) {
  const childEnv = sanitizedChildEnv(env);
  const tools = (manifest.environment?.tools ?? []).map((tool) => {
    const [command, ...args] = tool.versionCommand;
    const result = spawnSync(command, args, {
      cwd: repoRoot,
      env: childEnv,
      encoding: 'utf8',
      timeout: 20000,
      windowsHide: true,
    });
    let version = null;
    let error = null;
    if (result.error) error = result.error.message;
    else if (result.status !== 0) error = `exit ${result.status}: ${(result.stderr ?? '').trim().slice(0, 200)}`;
    else version = (result.stdout ?? '').trim().split(/\r?\n/)[0] || null;
    let binarySha256 = null;
    let binarySize = null;
    if (tool.digestPath) {
      try {
        const abs = resolveInside(repoRoot, tool.digestPath, 'environment.tools.digestPath');
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
          const hash = hashFileExact(abs);
          binarySha256 = hash.sha256;
          binarySize = hash.size;
        } else {
          error = error ? `${error}; digest file not found` : `digest file not found: ${tool.digestPath}`;
        }
      } catch (digestError) {
        error = error ? `${error}; ${digestError.message}` : digestError.message;
      }
    }
    return { name: tool.name, version, error, digestPath: tool.digestPath, binarySha256, binarySize };
  });
  return { platform: platformTag(), os: osDescription(), node: process.version, tools };
}

function displaySourcePath(repoRoot, absPath) {
  const rel = posix(path.relative(repoRoot, absPath));
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) return rel;
  return `external/${path.basename(absPath)}`;
}

function deriveFragmentsDir(configFragments) {
  const sorted = [...configFragments].sort((a, b) => (a.sourcePath < b.sourcePath ? -1 : a.sourcePath > b.sourcePath ? 1 : 0));
  const dir = sorted.length > 0 ? path.posix.dirname(sorted[0].sourcePath) : '';
  return dir && dir !== '.' ? dir : 'fragments';
}

function buildIssuer({ repoRoot, git, sourceTree, env }) {
  const issuer = {
    kind: env.GITHUB_ACTIONS === 'true' ? 'ci-workflow' : 'local',
    repository: path.basename(repoRoot),
    commit: git.commit,
    branch: git.branch,
    dirty: git.dirty,
    tree_sha256: sourceTree.digest,
  };
  if (env.GITHUB_ACTIONS === 'true') {
    if (env.GITHUB_WORKFLOW_REF || env.GITHUB_WORKFLOW) issuer.workflow = env.GITHUB_WORKFLOW_REF ?? env.GITHUB_WORKFLOW;
    if (env.GITHUB_REF) issuer.ref = env.GITHUB_REF;
    if (env.GITHUB_RUN_ID) issuer.run_id = env.GITHUB_RUN_ID;
    issuer.run_attempt = Number.parseInt(env.GITHUB_RUN_ATTEMPT ?? '1', 10) || 1;
    if (env.GITHUB_JOB) issuer.job = env.GITHUB_JOB;
  }
  return issuer;
}

function safeReplaceDir(outAbs, repoRoot, force) {
  const root = path.parse(outAbs).root;
  if (outAbs === root || outAbs === repoRoot || repoRoot.startsWith(`${outAbs}${path.sep}`)) {
    throw usageError(`refusing to use ${outAbs} as an output directory`);
  }
  if (fs.existsSync(outAbs)) {
    if (!fs.statSync(outAbs).isDirectory()) throw usageError(`output path exists and is not a directory: ${outAbs}`);
    const nonEmpty = fs.readdirSync(outAbs).length > 0;
    if (nonEmpty && !force) throw usageError(`output directory is not empty: ${outAbs} (pass --force to replace it)`);
    if (force) fs.rmSync(outAbs, { recursive: true, force: true });
  }
  ensureDir(outAbs);
}

function listBundleFiles(outDir) {
  const { files, symlinks } = walkFiles(outDir);
  if (symlinks.length > 0) throw new EvidenceError(`bundle contains symlinks: ${symlinks.join(', ')}`, EXIT.INTEGRITY);
  return files.map((rel) => describeFileExact(outDir, rel));
}

/**
 * Run every check from the manifest, capture raw output, seal one signed receipt per check, evaluate claims
 * fail-closed, render the changelog/report, write MANIFEST.json + SHA256SUMS, and verify the result.
 */
export async function buildBundle({
  repoRoot: repoRootOpt = process.cwd(),
  checksPath = 'verify/checks/aegis-preview.json',
  policyPath = 'verify/policy.json',
  fragmentsDir = 'changes/unreleased',
  waiversPath = 'verify/waivers.json',
  outDir,
  trustedKeysDir = 'verify/keys',
  force = false,
  requireAnchored = false,
  env = process.env,
  log = () => {},
} = {}) {
  const repoRoot = path.resolve(repoRootOpt);
  if (!outDir) throw usageError('build requires --out <dir>');
  const checksAbs = path.resolve(repoRoot, checksPath);
  const policyAbs = path.resolve(repoRoot, policyPath);
  const waiversAbs = path.resolve(repoRoot, waiversPath);
  const fragmentsAbs = path.resolve(repoRoot, fragmentsDir);
  const trustedAbs = path.resolve(repoRoot, trustedKeysDir);
  const outAbs = path.resolve(repoRoot, outDir);

  const checksFile = loadCheckManifestFile(checksAbs);
  const manifest = checksFile.normalized;
  const policyFile = loadPolicyFile(policyAbs);
  const policy = policyFile.normalized;
  const fragments = loadFragmentFiles({ repoRoot, fragmentsDir: fragmentsAbs });

  let waiversBytes;
  let waiversNormalized;
  if (fs.existsSync(waiversAbs)) {
    const waiversFile = loadPolicyLikeWaivers(waiversAbs);
    waiversBytes = waiversFile.bytes;
    waiversNormalized = waiversFile.normalized;
  } else {
    waiversBytes = Buffer.from(prettyJson(EMPTY_WAIVERS), 'utf8');
    waiversNormalized = normalizeWaivers(EMPTY_WAIVERS);
  }

  const signing = createSigningContext({ env, trustedKeysDir: trustedAbs });
  if (requireAnchored && !signing.anchored) {
    throw new EvidenceError('signing key is not anchored in verify/keys (or --trusted-keys); refusing to build', EXIT.INTEGRITY);
  }
  const signingInfo = signingInfoForManifest(signing);

  const git = collectGitInfo(repoRoot, env);
  const environment = collectEnvironment({ repoRoot, manifest, env });
  const sourceTree = collectSourceTree(repoRoot, manifest.sourcePaths);

  safeReplaceDir(outAbs, repoRoot, force);

  // Freeze config copies inside the bundle.
  const configInfo = {
    checks: {
      sourcePath: displaySourcePath(repoRoot, checksAbs),
      bundlePath: 'config/checks.json',
      sha256: checksFile.sha256,
      size: checksFile.size,
    },
    policy: {
      sourcePath: displaySourcePath(repoRoot, policyAbs),
      bundlePath: 'config/policy.json',
      sha256: policyFile.sha256,
      size: policyFile.size,
    },
    waivers: {
      sourcePath: displaySourcePath(repoRoot, waiversAbs),
      bundlePath: 'config/waivers.json',
      sha256: sha256Hex(waiversBytes),
      size: waiversBytes.length,
    },
    fragments: fragments.fragments.map((fragment) => ({
      id: fragment.data.id,
      sourcePath: fragment.sourcePath,
      bundlePath: fragment.bundlePath,
      sha256: fragment.sha256,
      size: fragment.size,
    })),
  };
  writeFileEnsured(path.join(outAbs, 'config', 'checks.json'), checksFile.bytes);
  writeFileEnsured(path.join(outAbs, 'config', 'policy.json'), policyFile.bytes);
  writeFileEnsured(path.join(outAbs, 'config', 'waivers.json'), waiversBytes);
  for (const fragment of fragments.fragments) {
    writeFileEnsured(path.join(outAbs, ...fragment.bundlePath.split('/')), fragment.bytes);
  }

  const sourceTreeBytes = Buffer.from(prettyJson(sourceTree), 'utf8');
  writeFileEnsured(path.join(outAbs, 'source-tree.json'), sourceTreeBytes);
  const sourceTreeSha256 = sha256Hex(sourceTreeBytes);
  const sourceTreeModel = {
    path: 'source-tree.json',
    digest: sourceTree.digest,
    fileCount: sourceTree.fileCount,
    patterns: [...sourceTree.patterns],
    sha256: sourceTreeSha256,
    size: sourceTreeBytes.length,
  };

  // Run the checks sequentially, capturing exact stdout/stderr bytes.
  const childEnv = sanitizedChildEnv(env);
  const checkRuns = [];
  for (let index = 0; index < manifest.checks.length; index += 1) {
    const check = manifest.checks[index];
    const command = check.command.map((part) => (part === '${NODE}' ? process.execPath : part));
    const cwdAbs = check.cwd === '.' ? repoRoot : resolveInside(repoRoot, check.cwd, `${check.id}.cwd`);
    const run = await runProcess(command[0], command.slice(1), {
      cwd: cwdAbs,
      timeoutMs: Math.round(check.timeoutSeconds * 1000),
      env: childEnv,
    });
    const rawStdoutPath = `raw/${check.id}.stdout.txt`;
    const rawStderrPath = `raw/${check.id}.stderr.txt`;
    writeFileEnsured(path.join(outAbs, ...rawStdoutPath.split('/')), run.stdout);
    writeFileEnsured(path.join(outAbs, ...rawStderrPath.split('/')), run.stderr);
    const raw = {
      stdout: { path: rawStdoutPath, sha256: sha256Hex(run.stdout), size: run.stdout.length },
      stderr: { path: rawStderrPath, sha256: sha256Hex(run.stderr), size: run.stderr.length },
    };
    const runError = run.timedOut
      ? `timed out after ${check.timeoutSeconds}s`
      : run.overflow
        ? 'stdout/stderr exceeded the capture limit'
        : run.spawnError;
    const state = deriveCheck({
      check,
      stdout: run.stdout,
      stderr: run.stderr,
      exitCode: runError ? null : run.exitCode,
      spawnError: runError,
    });
    const durationMs = Math.max(0, run.endedAtMs - run.startedAtMs);
    checkRuns.push({
      check,
      command,
      cwd: check.cwd,
      startedAt: new Date(run.startedAtMs).toISOString(),
      endedAt: new Date(run.endedAtMs).toISOString(),
      durationMs,
      raw,
      state,
    });
    const detail = state.status === 'pass' ? '' : ` — ${state.parseError ?? (state.verdict.failed_assertions.join(', ') || 'assertion failed')}`;
    log(`[${index + 1}/${manifest.checks.length}] ${check.id}: ${state.status}${detail} (${(durationMs / 1000).toFixed(1)}s)`);
  }

  // Copy and hash declared artifacts (copied into the bundle so verification is self-contained).
  const inputsByPath = new Map();
  for (const run of checkRuns) {
    for (const artifactRel of run.check.artifacts) {
      if (inputsByPath.has(artifactRel)) continue;
      const abs = resolveInside(repoRoot, artifactRel, `${run.check.id}.artifacts`);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
        throw new EvidenceError(`artifact not found (or not a file): ${artifactRel}`, EXIT.INTEGRITY);
      }
      const bytes = fs.readFileSync(abs);
      const sha256 = sha256Hex(bytes);
      const bundlePath = `inputs/${artifactRel}`;
      writeFileEnsured(path.join(outAbs, ...bundlePath.split('/')), bytes);
      inputsByPath.set(artifactRel, {
        sourcePath: artifactRel,
        path: bundlePath,
        sha256,
        size: bytes.length,
        mediaType: mediaTypeForPath(artifactRel),
      });
    }
  }
  const inputs = sortByCodePoint([...inputsByPath.keys()]).map((key) => inputsByPath.get(key));

  // Build one signed in-toto Statement + detached Ed25519 signature per check.
  const issuer = buildIssuer({ repoRoot, git, sourceTree, env });
  const policyBinding = {
    uri: configInfo.policy.sourcePath,
    sha256: configInfo.policy.sha256,
    profile: policy.profile,
    required_level: policy.claimRules.maxClaimLevel,
  };
  let latestIssuedMs = 0;
  for (const run of checkRuns) {
    const check = run.check;
    const artifacts = check.artifacts.map((rel) => inputsByPath.get(rel));
    const issuedAt = new Date().toISOString();
    latestIssuedMs = Math.max(latestIssuedMs, Date.parse(issuedAt));
    const subject = sortByCodePoint([
      'source-tree.json',
      run.raw.stdout.path,
      run.raw.stderr.path,
      ...artifacts.map((artifact) => artifact.path),
    ]).map((name) => {
      if (name === 'source-tree.json') return { name, digest: { sha256: sourceTreeSha256 } };
      const rawEntry = [run.raw.stdout, run.raw.stderr].find((entry) => entry.path === name);
      if (rawEntry) return { name, digest: { sha256: rawEntry.sha256 } };
      const artifact = artifacts.find((entry) => entry.path === name);
      return { name, digest: { sha256: artifact.sha256 } };
    });
    const digest = sha256Hex(canonicalJson({ checkId: check.id, issuedAt, treeSha256: sourceTree.digest, subject }));
    const receiptId = `vr-${crockfordBase32(Buffer.from(digest, 'hex').subarray(0, 16))}`;
    const producer = {
      id: check.id,
      title: check.title,
      version: '1',
      class: check.class,
      status: run.state.status,
      command: run.command,
      cwd: check.cwd,
      expected_exit: check.expectedExit,
      exit_code: run.state.exitCode,
      started_at: run.startedAt,
      ended_at: run.endedAt,
      duration_ms: run.durationMs,
      inputs: artifacts.map((artifact) => ({
        name: artifact.path,
        sha256: artifact.sha256,
        size: artifact.size,
        media_type: artifact.mediaType,
      })),
      outputs: [run.raw.stdout, run.raw.stderr].map((rawEntry) => ({
        name: rawEntry.path,
        sha256: rawEntry.sha256,
        size: rawEntry.size,
        media_type: 'text/plain',
      })),
      result: run.state.result,
      assertions: run.state.assertions,
      parse_error: run.state.parseError,
      limitations: check.limitations,
    };
    const predicate = {
      schema: 'qat.verification-receipt.v1',
      receipt_id: receiptId,
      issued_at: issuedAt,
      issuer,
      subject,
      policy: policyBinding,
      environment,
      producer,
      verdict: run.state.verdict,
      limits: [...RECEIPT_LIMITS],
    };
    const statement = {
      _type: 'https://in-toto.io/Statement/v1',
      subject,
      predicateType: 'https://qat.steadywrk.app/attestations/verification-receipt/v1',
      predicate,
    };
    const receiptPath = `receipts/${check.id}.json`;
    const signaturePath = `receipts/${check.id}.sig.json`;
    const receiptBytes = Buffer.from(prettyJson(statement), 'utf8');
    const signature = signReceiptFile({
      statementBytes: receiptBytes,
      keyId: signing.keyId,
      privateKey: signing.privateKey,
      signedAt: new Date().toISOString(),
    });
    signature.receipt.path = receiptPath;
    const signatureBytes = Buffer.from(prettyJson(signature), 'utf8');
    writeFileEnsured(path.join(outAbs, ...receiptPath.split('/')), receiptBytes);
    writeFileEnsured(path.join(outAbs, ...signaturePath.split('/')), signatureBytes);
    run.receipt = { path: receiptPath, sha256: sha256Hex(receiptBytes), size: receiptBytes.length };
    run.signature = { path: signaturePath, sha256: sha256Hex(signatureBytes), size: signatureBytes.length };
    run.artifacts = artifacts.map((artifact) => ({ path: artifact.path, sha256: artifact.sha256, size: artifact.size }));
  }

  let generatedAt = new Date().toISOString();
  if (Date.parse(generatedAt) < latestIssuedMs) generatedAt = new Date(latestIssuedMs).toISOString();

  const checkStates = checkRuns.map((run) => ({
    id: run.check.id,
    class: run.check.class,
    status: run.state.status,
    result: run.state.result,
    exitCode: run.state.exitCode,
    expectedExit: run.state.expectedExit,
    assertions: run.state.assertions,
    parseError: run.state.parseError,
  }));
  const claimsEval = evaluateClaims({
    checks: checkStates,
    policy,
    fragments: fragments.fragments.map((fragment) => fragment.data),
    waivers: waiversNormalized,
    releaseDate: manifest.release.date,
  });

  const checkModels = checkRuns.map((run) => ({
    id: run.check.id,
    title: run.check.title,
    class: run.check.class,
    status: run.state.status,
    exitCode: run.state.exitCode,
    expectedExit: run.state.expectedExit,
    durationMs: run.durationMs,
    startedAt: run.startedAt,
    endedAt: run.endedAt,
    parser: run.check.parser,
    command: run.command,
    cwd: run.cwd,
    limitations: run.check.limitations,
    raw: run.raw,
    artifacts: run.artifacts,
    receipt: run.receipt,
    signature: run.signature,
    assertions: run.state.assertions,
    result: run.state.result,
    parseError: run.state.parseError,
  }));

  const fragmentsModel = fragments.fragments.map((fragment) => ({
    id: fragment.data.id,
    title: fragment.data.title,
    kind: fragment.data.kind,
    semver: fragment.data.semver,
    sourcePath: fragment.sourcePath,
    bundlePath: fragment.bundlePath,
    sha256: fragment.sha256,
    data: fragment.data,
  }));

  const model = {
    release: manifest.release,
    generatedAt,
    git,
    environment,
    signing: signingInfo,
    policy,
    policySha256: configInfo.policy.sha256,
    checks: checkModels,
    claimsEval,
    fragments: fragmentsModel,
    config: configInfo,
    fragmentsDir: deriveFragmentsDir(configInfo.fragments),
    sourceTree: sourceTreeModel,
    inputs,
  };
  const rendered = renderAll(model);
  for (const name of sortByCodePoint(Object.keys(rendered.files))) {
    writeFileEnsured(path.join(outAbs, name), rendered.files[name]);
  }

  const manifestFiles = listBundleFiles(outAbs);
  const manifestClaims = claimsEval.claims.map((claim) => ({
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
  }));
  const manifestObject = {
    schema: 'qat.release-evidence-manifest.v1',
    release: manifest.release,
    generatedAt,
    git,
    environment,
    signing: signingInfo,
    sourceTree: sourceTreeModel,
    config: configInfo,
    inputs,
    checks: checkModels,
    claims: manifestClaims,
    waivers: claimsEval.waivers,
    gate: claimsEval.gate,
    limits: [...MANIFEST_LIMITS],
    files: manifestFiles,
  };
  const signedManifest = signManifest(manifestObject, signing);
  const manifestBytes = Buffer.from(prettyJson(signedManifest), 'utf8');
  writeFileEnsured(path.join(outAbs, 'MANIFEST.json'), manifestBytes);

  // SHA256SUMS covers MANIFEST.json and every other file, excluding itself.
  const sums = listBundleFiles(outAbs)
    .map((entry) => `${entry.sha256}  ${entry.path}`)
    .join('\n');
  writeFileEnsured(path.join(outAbs, 'SHA256SUMS'), `${sums}\n`);

  log(`wrote ${outAbs}`);
  const report = verifyBundle({ bundleDir: outAbs, trustedKeysDir: trustedAbs, requireAnchored: false });
  if (report.integrity.errors.length > 0) {
    throw new EvidenceError(`internal verification failed after build: ${report.integrity.errors.join('; ')}`, EXIT.INTEGRITY);
  }
  log(`verify: ${report.exitCode === 0 ? 'PASS' : report.exitCode === 1 ? 'GATE BLOCKED' : 'FAILED'} (${report.gate?.status ?? 'n/a'})`);
  return {
    outDir: outAbs,
    manifest: signedManifest,
    gate: claimsEval.gate,
    report,
    exitCode: report.exitCode,
  };
}

function loadPolicyLikeWaivers(filePath) {
  // Local import-free wrapper to keep the build loader flow explicit; parse errors are usage errors.
  const bytes = fs.readFileSync(filePath);
  let raw;
  try {
    raw = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw usageError(`waivers: invalid JSON in ${filePath} (${error.message})`);
  }
  return { bytes, raw, normalized: normalizeWaivers(raw) };
}
