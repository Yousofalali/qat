import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { exportPublicKeyPem, loadPrivateKeyFromEnv, publicKeyInfo } from './crypto.mjs';
import { EXIT, usageError } from './errors.mjs';
import { buildBundle } from './run.mjs';
import { formatVerifyReport, inspectBundle, verifyBundle } from './verify.mjs';
import { ensureDir, findRepoRoot, prettyJson, sha256Hex, sortByCodePoint, writeFileEnsured } from './util.mjs';

const HELP = `QAT evidence engine — proof-carrying CI and evidence-derived changelog (prototype)

Usage:
  node tools/evidence/bin/evidence.mjs build  [options]
  node tools/evidence/bin/evidence.mjs verify <bundle-dir> [options]
  node tools/evidence/bin/evidence.mjs render <bundle-dir> [options]
  node tools/evidence/bin/evidence.mjs pubkey [--out <file>]

build — run checks from a manifest, sign one receipt per check, render + verify a bundle
  --manifest <path>        checks manifest (default: verify/checks/aegis-preview.json)
  --policy <path>          policy (default: verify/policy.json)
  --fragments <dir>        fragment directory (default: changes/unreleased)
  --waivers <path>         waivers file (default: verify/waivers.json; empty if absent)
  --out <dir>              output directory (required; replaced only with --force)
  --trusted-keys <dir>     pinned Ed25519 *.pub keys (default: verify/keys)
  --force                  replace a non-empty --out directory
  --require-anchored       refuse to build unless the signing key is pinned
  --json                   machine-readable summary on stdout (progress goes to stderr)

verify — offline verification with tamper detection
  --trusted-keys <dir>     pinned Ed25519 *.pub keys (default: verify/keys)
  --require-anchored       fail (exit 2) unless the signing key is pinned
  --check-source           re-hash the checkout against source-tree.json
  --source-root <dir>      repository root for --check-source (default: auto)
  --json                   machine-readable report on stdout

render — deterministically re-render the changelog/report from verified receipts
  --out <dir>              write the five rendered files to <dir> instead of printing CHANGELOG.md
  --force                  replace a non-empty --out directory
  --trusted-keys <dir>     pinned keys used while verifying the source bundle
  --json                   machine-readable summary

pubkey — print the public key (PEM) for QAT_EVIDENCE_SIGNING_KEY, for pinning in verify/keys/
  --out <file>             also write the PEM to a file

Environment:
  QAT_EVIDENCE_SIGNING_KEY  Ed25519 PKCS#8 PEM, 64 hex chars, or base64/base64url of a 32-byte seed.
                            When unset, build generates an ephemeral demo key embedded in the bundle.
  QAT_EVIDENCE_DEBUG=1      print stack traces on errors.

Exit codes: 0 pass · 1 claim gate blocked / unsupported claim · 2 signature, digest or re-derivation
failure (tamper/stale/inconsistent evidence) or trust-anchor failure · 3 usage/config error.
`;

function parseOptions(argv, { booleans = [], values = [] } = {}) {
  const booleanSet = new Set(booleans);
  const valueSet = new Set(values);
  const options = {};
  const positionals = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--') {
      positionals.push(...argv.slice(index + 1));
      break;
    }
    if (!arg.startsWith('--')) {
      if (arg.startsWith('-') && arg !== '-') throw usageError(`unknown option ${arg}`);
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (booleanSet.has(name)) {
      if (eq !== -1) throw usageError(`--${name} does not take a value`);
      options[name] = true;
      continue;
    }
    if (valueSet.has(name)) {
      const value = eq === -1 ? argv[++index] : arg.slice(eq + 1);
      if (value === undefined || value === '' || (eq === -1 && value.startsWith('--'))) throw usageError(`--${name} requires a value`);
      options[name] = value;
      continue;
    }
    throw usageError(`unknown option --${name}`);
  }
  return { options, positionals };
}

function resolveUserPath(value, cwd = process.cwd()) {
  return path.isAbsolute(value) ? value : path.resolve(cwd, value);
}

function resolveRepoRoot() {
  return findRepoRoot(process.cwd()) ?? process.cwd();
}

function defaultPath(repoRoot, value, fallback) {
  return value === undefined ? path.resolve(repoRoot, fallback) : resolveUserPath(value);
}

function writeJson(value) {
  process.stdout.write(prettyJson(value));
}

function cleanDirForWrite(outAbs, force) {
  const root = path.parse(outAbs).root;
  if (outAbs === root) throw usageError(`refusing to write rendered files to ${outAbs}`);
  if (fs.existsSync(outAbs)) {
    if (!fs.statSync(outAbs).isDirectory()) throw usageError(`output path exists and is not a directory: ${outAbs}`);
    if (fs.readdirSync(outAbs).length > 0) {
      if (!force) throw usageError(`output directory is not empty: ${outAbs} (pass --force to replace it)`);
      fs.rmSync(outAbs, { recursive: true, force: true });
    }
  }
  ensureDir(outAbs);
}

async function commandBuild(argv) {
  const { options } = parseOptions(argv, {
    booleans: ['force', 'json', 'require-anchored', 'help'],
    values: ['manifest', 'policy', 'fragments', 'waivers', 'out', 'trusted-keys'],
  });
  if (options.help) {
    process.stdout.write(HELP);
    return EXIT.PASS;
  }
  if (!options.out) throw usageError('build requires --out <dir>');
  const repoRoot = resolveRepoRoot();
  const result = await buildBundle({
    repoRoot,
    checksPath: defaultPath(repoRoot, options.manifest, 'verify/checks/aegis-preview.json'),
    policyPath: defaultPath(repoRoot, options.policy, 'verify/policy.json'),
    fragmentsDir: defaultPath(repoRoot, options.fragments, 'changes/unreleased'),
    waiversPath: defaultPath(repoRoot, options.waivers, 'verify/waivers.json'),
    outDir: resolveUserPath(options.out),
    trustedKeysDir: defaultPath(repoRoot, options['trusted-keys'], 'verify/keys'),
    force: Boolean(options.force),
    requireAnchored: Boolean(options['require-anchored']),
    env: process.env,
    log: (line) => process.stderr.write(`evidence: ${line}\n`),
  });
  if (options.json) {
    writeJson({
      schema: 'qat.evidence-build-report.v1',
      outDir: result.outDir,
      exitCode: result.exitCode,
      gate: result.gate,
      trust: result.report.trust,
      verify: result.report,
    });
  } else {
    const exitLabel = result.exitCode === EXIT.PASS ? 'PASS' : result.exitCode === EXIT.GATE ? 'GATE BLOCKED' : 'FAILED';
    process.stdout.write(`build: ${exitLabel}\nbundle: ${result.outDir}\n`);
    process.stdout.write(`trust: ${result.report.trust.mode} (${result.report.trust.keyId})\ngate: ${result.gate.status}\n`);
    process.stdout.write(`verify offline: node tools/evidence/bin/evidence.mjs verify ${result.manifest.release.linkPrefix.replace(/\/$/, '') || result.outDir}\n`);
  }
  return result.exitCode;
}

async function commandVerify(argv) {
  const { options, positionals } = parseOptions(argv, {
    booleans: ['require-anchored', 'check-source', 'json', 'help'],
    values: ['trusted-keys', 'source-root'],
  });
  if (options.help) {
    process.stdout.write(HELP);
    return EXIT.PASS;
  }
  if (positionals.length !== 1) throw usageError('verify requires exactly one <bundle-dir>');
  const bundleDir = resolveUserPath(positionals[0]);
  const repoRoot = resolveRepoRoot();
  const trustedKeysDir = defaultPath(repoRoot, options['trusted-keys'], 'verify/keys');
  const sourceRoot = options['source-root'] ? resolveUserPath(options['source-root']) : undefined;
  const report = verifyBundle({
    bundleDir,
    trustedKeysDir,
    requireAnchored: Boolean(options['require-anchored']),
    checkSource: Boolean(options['check-source']),
    sourceRoot,
  });
  if (options.json) writeJson(report);
  else process.stdout.write(formatVerifyReport(report));
  return report.exitCode;
}

async function commandRender(argv) {
  const { options, positionals } = parseOptions(argv, {
    booleans: ['force', 'json', 'help'],
    values: ['out', 'trusted-keys'],
  });
  if (options.help) {
    process.stdout.write(HELP);
    return EXIT.PASS;
  }
  if (positionals.length !== 1) throw usageError('render requires exactly one <bundle-dir>');
  const bundleDir = resolveUserPath(positionals[0]);
  const repoRoot = resolveRepoRoot();
  const trustedKeysDir = defaultPath(repoRoot, options['trusted-keys'], 'verify/keys');
  const inspected = inspectBundle({ bundleDir, trustedKeysDir });
  if (inspected.report.integrity.errors.length > 0 || !inspected.rendered) {
    if (options.json) writeJson({ schema: 'qat.evidence-render-report.v1', ok: false, exitCode: EXIT.INTEGRITY, errors: inspected.report.errors });
    else process.stderr.write(`render: refusing to render — bundle integrity failed (exit ${EXIT.INTEGRITY})\n${inspected.report.errors.map((e) => `  - ${e}\n`).join('')}`);
    return EXIT.INTEGRITY;
  }
  const { files } = inspected.rendered;
  const hashes = {};
  for (const name of sortByCodePoint(Object.keys(files))) hashes[name] = sha256Of(files[name]);
  let outDir = null;
  if (options.out) {
    outDir = resolveUserPath(options.out);
    cleanDirForWrite(outDir, Boolean(options.force));
    for (const name of sortByCodePoint(Object.keys(files))) writeFileEnsured(path.join(outDir, name), files[name]);
  }
  if (options.json) {
    writeJson({
      schema: 'qat.evidence-render-report.v1',
      ok: inspected.report.exitCode === EXIT.PASS,
      exitCode: inspected.report.exitCode,
      gate: inspected.report.gate,
      outDir,
      files: hashes,
      changelog: outDir ? null : files['CHANGELOG.md'],
    });
  } else if (outDir) {
    process.stdout.write(`render: wrote ${Object.keys(files).length} deterministic files to ${outDir} (gate: ${inspected.report.gate.status})\n`);
  } else {
    process.stdout.write(files['CHANGELOG.md']);
  }
  return inspected.report.exitCode;
}

function sha256Of(text) {
  return sha256Hex(text);
}

async function commandPubkey(argv) {
  const { options } = parseOptions(argv, { booleans: ['help'], values: ['out'] });
  if (options.help) {
    process.stdout.write(HELP);
    return EXIT.PASS;
  }
  const privateKey = loadPrivateKeyFromEnv(process.env);
  if (!privateKey) throw usageError('pubkey requires QAT_EVIDENCE_SIGNING_KEY to be set');
  const publicKey = crypto.createPublicKey(privateKey);
  const info = publicKeyInfo(publicKey);
  const pem = exportPublicKeyPem(publicKey);
  process.stderr.write(`keyId: ${info.keyId}\n`);
  if (options.out) {
    const outAbs = resolveUserPath(options.out);
    writeFileEnsured(outAbs, pem.endsWith('\n') ? pem : `${pem}\n`);
    process.stderr.write(`wrote: ${outAbs}\n`);
  } else {
    process.stdout.write(pem.endsWith('\n') ? pem : `${pem}\n`);
  }
  return EXIT.PASS;
}

export async function main(argv) {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    process.stdout.write(HELP);
    return EXIT.PASS;
  }
  const [command, ...rest] = argv;
  switch (command) {
    case 'build':
      return commandBuild(rest);
    case 'verify':
      return commandVerify(rest);
    case 'render':
      return commandRender(rest);
    case 'pubkey':
      return commandPubkey(rest);
    default:
      throw usageError(`unknown command ${JSON.stringify(command)} (try --help)`);
  }
}
