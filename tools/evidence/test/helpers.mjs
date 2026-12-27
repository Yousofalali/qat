import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateClaims } from '../src/claims.mjs';
import { normalizeFragment, normalizePolicy, normalizeWaivers } from '../src/config.mjs';
import { buildBundle } from '../src/run.mjs';
import { sha256Hex } from '../src/util.mjs';

export { sha256Hex };

export const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(TEST_DIR, '../../..');
export const CLI_PATH = path.join(REPO_ROOT, 'tools/evidence/bin/evidence.mjs');
export const FIXTURE_DIR = path.join(TEST_DIR, 'fixtures');
export const FIXTURE_CHECKS = path.join(FIXTURE_DIR, 'checks.fixture.json');
export const FIXTURE_POLICY = path.join(FIXTURE_DIR, 'policy.fixture.json');
export const FIXTURE_WAIVERS = path.join(FIXTURE_DIR, 'waivers.fixture.json');
export const FIXTURE_FRAGMENTS = path.join(FIXTURE_DIR, 'fragments');

export function sha(label) {
  return sha256Hex(label);
}

export function makeTempDir(prefix = 'qat-evidence-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function writeJson(filePath, value) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

export function copyTree(source, target) {
  fs.cpSync(source, target, { recursive: true });
}

export function runCli(args, { cwd = REPO_ROOT, env = {} } = {}) {
  const result = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env: { ...process.env, QAT_EVIDENCE_SIGNING_KEY: '', ...env },
    encoding: 'utf8',
    timeout: 180000,
    windowsHide: true,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, error: result.error };
}

export function buildFixtureBundle({
  outDir,
  env = {},
  fragmentsDir = FIXTURE_FRAGMENTS,
  policyPath = FIXTURE_POLICY,
  waiversPath = FIXTURE_WAIVERS,
  trustedKeysDir = path.join(REPO_ROOT, 'verify/keys'),
  force = true,
  log = () => {},
} = {}) {
  if (!outDir) throw new Error('buildFixtureBundle requires outDir');
  return buildBundle({
    repoRoot: REPO_ROOT,
    checksPath: FIXTURE_CHECKS,
    policyPath,
    fragmentsDir,
    waiversPath,
    outDir,
    trustedKeysDir,
    force,
    env,
    log,
  });
}

/** 32-byte seed -> base64, hex and PKCS#8 PEM forms for env-key tests. */
export function testKeyMaterial(seedByte = 7) {
  const seed = Buffer.alloc(32, seedByte);
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  return {
    seed,
    base64: seed.toString('base64'),
    base64url: seed.toString('base64url'),
    hex: seed.toString('hex'),
    pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
  };
}

export function makePolicy(overrides = {}) {
  const base = {
    schema: 'qat.evidence-policy.v1',
    policyId: 'test-policy',
    profile: 'release',
    claimRules: {
      maxClaimLevel: 'L1',
      superlativeMinLevel: 'L3',
      requireReviewerForSuperlative: true,
      scanNumericTokens: true,
    },
    requiredChecks: ['checks.a'],
    freshness: { maxReceiptAgeHours: 24 },
  };
  return normalizePolicy({
    ...base,
    ...overrides,
    claimRules: { ...base.claimRules, ...(overrides.claimRules ?? {}) },
    freshness: { ...base.freshness, ...(overrides.freshness ?? {}) },
  });
}

export function passingCheck(id, result = {}, extra = {}) {
  return {
    id,
    class: 'deterministic',
    status: 'pass',
    result,
    exitCode: 0,
    expectedExit: 0,
    assertions: [],
    parseError: null,
    ...extra,
  };
}

export const DEFAULT_CHECK_RESULT = Object.freeze({ status: 'ok', tests_run: 3, passed: 3, failed: 0, ignored: 0, suites: 1 });

export function makeClaim(overrides = {}) {
  return {
    id: 'QATREL-2026-01-02-001',
    title: 'Fixture claim',
    level: 'L1',
    text: 'Ran 3 tests: 3 passed, 0 failed.',
    checks: ['checks.a'],
    evidence_required: ['checks.a'],
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.tests_run', value: 3 },
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 3 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
    ],
    ...overrides,
  };
}

export function makeFragment(claims, overrides = {}) {
  return normalizeFragment({
    schema: 'qat.change-fragment.v1',
    id: '20260102-fixture',
    title: 'Fixture feature',
    kind: 'feat',
    scope: ['qat-evidence'],
    semver: 'minor',
    claims,
    not_claimed: [],
    ...overrides,
  });
}

export function noWaivers() {
  return normalizeWaivers({ schema: 'qat.evidence-waivers.v1', waivers: [] });
}

export function evaluateFixture({
  claims = [makeClaim()],
  checks = [passingCheck('checks.a', DEFAULT_CHECK_RESULT)],
  policy = makePolicy(),
  waivers = noWaivers(),
  fragmentOverrides = {},
  releaseDate = '2026-01-02',
} = {}) {
  return evaluateClaims({
    checks,
    policy,
    fragments: [makeFragment(claims, fragmentOverrides)],
    waivers,
    releaseDate,
  });
}

const SIGNING_LABEL = 'ephemeral demo Ed25519 key generated for this run';
const SIGNING_WARNING =
  'Ephemeral demo key: it is not a CI identity, is not persisted, and is not pinned in verify/keys. A valid signature proves internal consistency since this run, not who produced the evidence. Set QAT_EVIDENCE_SIGNING_KEY and pin its public key in verify/keys for anchored evidence.';

function checkModel({ id, title, parser, command, result, raw = 'stdout', receiptId }) {
  return {
    id,
    title,
    class: 'deterministic',
    status: 'pass',
    exitCode: 0,
    expectedExit: 0,
    durationMs: 12,
    startedAt: '2026-01-03T00:00:00.000Z',
    endedAt: '2026-01-03T00:00:00.012Z',
    parser,
    command,
    cwd: '.',
    limitations: ['Synthetic fixture check; not a real verification.'],
    raw: {
      stdout: { path: `raw/${raw}.stdout.txt`, sha256: sha(`${raw}-stdout`), size: 11 },
      stderr: { path: `raw/${raw}.stderr.txt`, sha256: sha(`${raw}-stderr`), size: 0 },
    },
    artifacts: [],
    receipt: { path: `receipts/${receiptId}.json`, sha256: sha(`${receiptId}-receipt`), size: 100 },
    signature: { path: `receipts/${receiptId}.sig.json`, sha256: sha(`${receiptId}-signature`), size: 50 },
    assertions: [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: 0, holds: true }],
    result,
    parseError: null,
  };
}

const FIXTURE_RESULTS = {
  json: { ok: true, passed: 3, failed: 0, tests: 3, signingKeyVisible: false },
  cargo: { exitCode: 0, status: 'ok', tests_run: 3, passed: 3, failed: 0, ignored: 0, filtered_out: 0, measured: 0, suites: 2 },
};

/**
 * Pure, fixed render model (no wall clock, no temp paths) used by deterministic rendering tests.
 * `blocked: true` adds an unverified numeric claim and a validly waived claim, which must stay out of
 * verified bullets, appear under *Not claimed*, and block the gate.
 */
export function makeRenderModel({ blocked = false, generatedAt = '2026-01-03T00:00:00.000Z', shuffle = false } = {}) {
  const policy = makePolicy({ requiredChecks: ['fixture.json', 'fixture.cargo-like'] });
  const checkStates = [
    passingCheck('fixture.json', FIXTURE_RESULTS.json, { class: 'deterministic' }),
    passingCheck('fixture.cargo-like', FIXTURE_RESULTS.cargo, { class: 'deterministic' }),
  ];
  const checks = [
    checkModel({
      id: 'fixture.json',
      title: 'Fixture JSON check',
      parser: 'json',
      command: ['node', 'emit.mjs', 'json'],
      result: FIXTURE_RESULTS.json,
      receiptId: 'fixture.json',
    }),
    checkModel({
      id: 'fixture.cargo-like',
      title: 'Fixture cargo-like summary',
      parser: 'cargo-test',
      command: ['node', 'emit.mjs', 'cargo-test'],
      result: FIXTURE_RESULTS.cargo,
      receiptId: 'fixture.cargo-like',
    }),
  ];

  const rawFragments = [
    {
      schema: 'qat.change-fragment.v1',
      id: '20260102-security-fix',
      title: 'Security fix',
      kind: 'security',
      scope: ['qat-evidence'],
      semver: 'patch',
      claims: [
        {
          id: 'QATREL-2026-01-02-010',
          title: 'Security fix',
          level: 'L1',
          text: 'The hardened check reports 3 passed and 0 failed.',
          checks: ['fixture.json'],
          evidence_required: ['fixture.json'],
          assertions: [
            { check: 'fixture.json', kind: 'equals', path: 'result.passed', value: 3 },
            { check: 'fixture.json', kind: 'equals', path: 'result.failed', value: 0 },
          ],
        },
      ],
      not_claimed: ['No security audit is represented by this fixture.'],
    },
    {
      schema: 'qat.change-fragment.v1',
      id: '20260102-feature',
      title: 'Fixture feature',
      kind: 'feat',
      scope: ['qat-evidence'],
      semver: 'minor',
      claims: [
        {
          id: 'QATREL-2026-01-02-011',
          title: 'Fixture JSON check',
          level: 'L1',
          text: 'The fixture JSON check reports 3 tests passed and 0 failed.',
          checks: ['fixture.json'],
          evidence_required: ['fixture.json'],
          assertions: [
            { check: 'fixture.json', kind: 'equals', path: 'result.passed', value: 3 },
            { check: 'fixture.json', kind: 'equals', path: 'result.failed', value: 0 },
          ],
        },
        {
          id: 'QATREL-2026-01-02-012',
          title: 'Fixture cargo-like summary',
          level: 'L1',
          text: 'The cargo-like summary reports 3 tests: 3 passed and 0 failed.',
          checks: ['fixture.cargo-like'],
          evidence_required: ['fixture.cargo-like'],
          assertions: [
            { check: 'fixture.cargo-like', kind: 'equals', path: 'result.tests_run', value: 3 },
            { check: 'fixture.cargo-like', kind: 'equals', path: 'result.passed', value: 3 },
            { check: 'fixture.cargo-like', kind: 'equals', path: 'result.failed', value: 0 },
          ],
        },
        {
          id: 'QATREL-2026-01-02-013',
          title: 'Narrative note',
          level: 'L1',
          narrative: true,
          reviewer: 'release-reviewer@example.invalid',
          text: 'Aegis adds a deterministic trial run and an offline receipt.',
          checks: ['fixture.json'],
          evidence_required: ['fixture.json'],
        },
      ],
      not_claimed: ['No real release is represented by this fixture.'],
    },
  ];

  if (blocked) {
    rawFragments.push({
      schema: 'qat.change-fragment.v1',
      id: '20260102-fix-blocked',
      title: 'Blocked fixture fixes',
      kind: 'fix',
      scope: ['qat-evidence'],
      semver: 'patch',
      claims: [
        {
          id: 'QATREL-2026-01-02-020',
          title: 'Unverified numeric claim',
          level: 'L1',
          text: 'Adds 99 widgets to the pipeline.',
          checks: ['fixture.json'],
          evidence_required: ['fixture.json'],
          assertions: [{ check: 'fixture.json', kind: 'equals', path: 'result.passed', value: 3 }],
        },
        {
          id: 'QATREL-2026-01-02-021',
          title: 'Waived claim',
          level: 'L1',
          text: 'The check reports 5 passed and 0 failed.',
          checks: ['fixture.json'],
          evidence_required: ['fixture.json'],
          assertions: [
            { check: 'fixture.json', kind: 'equals', path: 'result.passed', value: 5 },
            { check: 'fixture.json', kind: 'equals', path: 'result.failed', value: 0 },
          ],
        },
      ],
      not_claimed: ['No waived claim is verified.'],
    });
  }

  const fragmentsData = rawFragments.map((raw) => normalizeFragment(raw));
  if (shuffle) fragmentsData.reverse();
  const waivers = normalizeWaivers({
    schema: 'qat.evidence-waivers.v1',
    waivers: blocked
      ? [
          {
            claimId: 'QATREL-2026-01-02-021',
            reason: 'Tracked in issue 42; fix before release',
            approvedBy: 'release-manager@example.invalid',
            expiresAt: '2026-12-31',
          },
        ]
      : [],
  });
  const claimsEval = evaluateClaims({
    checks: checkStates,
    policy,
    fragments: fragmentsData,
    waivers,
    releaseDate: '2026-01-02',
  });
  if (shuffle) claimsEval.claims.reverse();

  const fragments = fragmentsData.map((data) => ({
    id: data.id,
    title: data.title,
    kind: data.kind,
    semver: data.semver,
    sourcePath: `changes/unreleased/${data.id}.json`,
    bundlePath: `config/fragments/${data.id}.json`,
    sha256: sha(`fragment-${data.id}`),
    data,
  }));
  const config = {
    checks: { sourcePath: 'verify/checks/fixture.json', bundlePath: 'config/checks.json', sha256: sha('checks'), size: 100 },
    policy: { sourcePath: 'verify/policy.json', bundlePath: 'config/policy.json', sha256: sha('policy'), size: 100 },
    waivers: { sourcePath: 'verify/waivers.json', bundlePath: 'config/waivers.json', sha256: sha('waivers'), size: 100 },
    fragments: fragments.map((fragment) => ({
      id: fragment.id,
      sourcePath: fragment.sourcePath,
      bundlePath: fragment.bundlePath,
      sha256: fragment.sha256,
      size: 100,
    })),
  };
  const model = {
    release: { version: '1.2.3', date: '2026-01-02', headline: 'Fixture release.', linkPrefix: 'docs/release-evidence/1.2.3/', preview: false },
    generatedAt,
    git: { commit: '0'.repeat(40), branch: 'feat/aegis-omega', dirty: true },
    environment: {
      platform: 'win32-x64',
      os: 'Windows_NT 10.0.0',
      node: 'v22.0.0',
      tools: [{ name: 'qat', version: 'qat 2.5.0', error: null, digestPath: 'target/debug/qat.exe', binarySha256: sha('qat-binary'), binarySize: 123 }],
    },
    signing: {
      algorithm: 'ed25519',
      keyId: 'ed25519-0123456789abcdef',
      publicKey: 'ZmFrZQ==',
      publicKeyFormat: 'spki-der-base64',
      origin: 'ephemeral-demo',
      anchored: false,
      label: SIGNING_LABEL,
      warning: SIGNING_WARNING,
    },
    policy,
    policySha256: config.policy.sha256,
    checks,
    claimsEval,
    fragments,
    config,
    fragmentsDir: 'changes/unreleased',
    sourceTree: {
      path: 'source-tree.json',
      digest: sha('source-tree'),
      fileCount: 2,
      patterns: ['crates/qat-aegis/**'],
      sha256: sha('source-tree-file'),
      size: 100,
    },
    inputs: [
      {
        sourcePath: 'tools/evidence/package.json',
        path: 'inputs/tools/evidence/package.json',
        sha256: sha('package'),
        size: 660,
        mediaType: 'application/json',
      },
    ],
  };
  return model;
}
