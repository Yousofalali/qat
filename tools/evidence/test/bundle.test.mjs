import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test, { after, before } from 'node:test';

import { createSigningContext, signManifest, signingInfoForManifest } from '../src/crypto.mjs';
import { inspectBundle, verifyBundle } from '../src/verify.mjs';
import { prettyJson, sha256Hex, walkFiles } from '../src/util.mjs';
import {
  REPO_ROOT,
  buildFixtureBundle,
  copyTree,
  makeTempDir,
  runCli,
  testKeyMaterial,
  writeJson,
} from './helpers.mjs';

const TRUST_KEYS = path.join(REPO_ROOT, 'verify/keys');
const tempDirs = [];
let baseDir;
let baseBuild;

function temp(prefix = 'qat-evidence-bundle-') {
  const dir = makeTempDir(prefix);
  tempDirs.push(dir);
  return dir;
}

before(async () => {
  baseDir = temp();
  baseBuild = await buildFixtureBundle({ outDir: baseDir });
});

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function writeManifestAndSums(dir, manifest, signing) {
  const signed = signManifest(manifest, signing);
  fs.writeFileSync(path.join(dir, 'MANIFEST.json'), prettyJson(signed), 'utf8');
  const files = walkFiles(dir).files.filter((file) => file !== 'SHA256SUMS');
  const lines = files.map((file) => `${sha256Hex(fs.readFileSync(path.join(dir, ...file.split('/'))))}  ${file}`);
  fs.writeFileSync(path.join(dir, 'SHA256SUMS'), `${lines.join('\n')}\n`, 'utf8');
}

test('a built fixture bundle verifies offline: signatures, digests, raw re-derivation, claims and renders', () => {
  assert.equal(baseBuild.exitCode, 0);
  assert.equal(baseBuild.gate.status, 'pass');
  const report = verifyBundle({ bundleDir: baseDir, trustedKeysDir: TRUST_KEYS });
  assert.equal(report.exitCode, 0);
  assert.equal(report.ok, true);
  assert.equal(report.gate.status, 'pass');
  assert.equal(report.trust.anchored, false);
  assert.equal(report.trust.mode, 'self-consistent');
  assert.equal(report.trust.origin, 'ephemeral-demo');
  assert.match(report.trust.note, /internal consistency only/);
  assert.equal(report.integrity.manifestSignature, true);
  assert.equal(report.integrity.fileSetOk, true);
  assert.equal(report.integrity.fileHashesOk, true);
  assert.equal(report.integrity.sha256sumsOk, true);
  assert.equal(report.integrity.sourceTreeOk, true);
  assert.equal(report.integrity.configOk, true);
  assert.equal(report.integrity.receiptsOk, true);
  assert.equal(report.integrity.claimsRecomputed, true);
  assert.equal(report.integrity.rendersOk, true);
  assert.equal(report.integrity.sourceCheck, null);
  assert.equal(report.integrity.receipts.length, 2);
  assert.deepEqual(report.errors, []);
  assert.ok(report.warnings.some((warning) => warning.includes('not anchored')));

  const manifest = JSON.parse(fs.readFileSync(path.join(baseDir, 'MANIFEST.json'), 'utf8'));
  assert.equal(manifest.signing.origin, 'ephemeral-demo');
  assert.equal(manifest.signing.anchored, false);
  assert.equal(manifest.checks.length, 2);
  assert.equal(manifest.claims.length, 2);
  assert.equal(manifest.gate.status, 'pass');
  assert.match(manifest.signature.signature, /^[A-Za-z0-9_-]+$/);
  for (const check of manifest.checks) {
    const statement = JSON.parse(fs.readFileSync(path.join(baseDir, ...check.receipt.path.split('/')), 'utf8'));
    assert.equal(statement._type, 'https://in-toto.io/Statement/v1');
    assert.equal(statement.predicateType, 'https://qat.steadywrk.app/attestations/verification-receipt/v1');
    assert.equal(statement.predicate.schema, 'qat.verification-receipt.v1');
    assert.match(statement.predicate.receipt_id, /^vr-[0-9A-HJKMNP-TV-Z]{26}$/);
    assert.equal(statement.predicate.producer.status, 'pass');
    assert.equal(statement.predicate.verdict.status, 'pass');
    assert.ok(statement.predicate.limits.length > 0);
  }
  const raw = JSON.parse(fs.readFileSync(path.join(baseDir, 'raw', 'fixture.json.stdout.txt'), 'utf8'));
  assert.equal(raw.signingKeyVisible, false, 'check processes must not receive the signing key');
  const changelog = fs.readFileSync(path.join(baseDir, 'CHANGELOG.md'), 'utf8');
  assert.ok(changelog.includes('Fixture JSON check'));
  assert.ok(!changelog.includes('Gate: BLOCKED'));

  const checked = verifyBundle({ bundleDir: baseDir, trustedKeysDir: TRUST_KEYS, checkSource: true, sourceRoot: REPO_ROOT });
  assert.equal(checked.exitCode, 0);
  assert.equal(checked.integrity.sourceCheck, true);

  const inspected = inspectBundle({ bundleDir: baseDir, trustedKeysDir: TRUST_KEYS });
  assert.equal(inspected.rendered.files['CHANGELOG.md'], changelog);
  assert.equal(inspected.model.checks.length, 2);
  assert.equal(inspected.model.claimsEval.gate.status, 'pass');
});

test('CLI verify emits JSON and --require-anchored fails closed for a demo key', () => {
  const json = runCli(['verify', baseDir, '--json']);
  assert.equal(json.status, 0);
  const report = JSON.parse(json.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.exitCode, 0);
  assert.equal(report.gate.status, 'pass');
  assert.equal(report.trust.anchored, false);

  const anchored = runCli(['verify', baseDir, '--require-anchored', '--json']);
  assert.equal(anchored.status, 2);
  const anchoredReport = JSON.parse(anchored.stdout);
  assert.equal(anchoredReport.exitCode, 2);
  assert.equal(anchoredReport.ok, false);
  assert.ok(anchoredReport.errors.some((error) => error.includes('not anchored')));

  const human = runCli(['verify', baseDir]);
  assert.equal(human.status, 0);
  assert.match(human.stdout, /QAT EVIDENCE VERIFY/);
  assert.match(human.stdout, /NOT anchored/);
  assert.match(human.stdout, /gate\s+PASS/);
});

test('env-provided key is labelled ci-env and only becomes anchored when pinned in a trusted key directory', async () => {
  const material = testKeyMaterial(11);
  const keysDir = temp('qat-evidence-trust-');
  fs.writeFileSync(path.join(keysDir, 'ci-ed25519-test.pub'), material.publicPem, 'utf8');
  const out = temp();
  const build = await buildFixtureBundle({
    outDir: out,
    env: { QAT_EVIDENCE_SIGNING_KEY: material.base64 },
    trustedKeysDir: keysDir,
  });
  assert.equal(build.exitCode, 0);
  assert.equal(build.manifest.signing.origin, 'ci-env');
  assert.equal(build.manifest.signing.anchored, true);

  const anchored = verifyBundle({ bundleDir: out, trustedKeysDir: keysDir, requireAnchored: true });
  assert.equal(anchored.exitCode, 0);
  assert.equal(anchored.trust.anchored, true);
  assert.equal(anchored.trust.anchoredBy, 'ci-ed25519-test.pub');

  // Fail closed: a bundle that claims its key is anchored cannot be verified with a trust store that lacks it.
  const withoutKey = verifyBundle({ bundleDir: out, trustedKeysDir: TRUST_KEYS });
  assert.equal(withoutKey.exitCode, 2);
  assert.equal(withoutKey.trust.anchored, false);
  assert.ok(withoutKey.errors.some((error) => error.includes('says the signing key is anchored')));

  // Same env key built without a pin is labelled ci-env but self-consistent only, and is refused by --require-anchored.
  const unpinnedOut = temp();
  const unpinnedBuild = await buildFixtureBundle({
    outDir: unpinnedOut,
    env: { QAT_EVIDENCE_SIGNING_KEY: material.base64 },
    trustedKeysDir: TRUST_KEYS,
  });
  assert.equal(unpinnedBuild.exitCode, 0);
  assert.equal(unpinnedBuild.manifest.signing.origin, 'ci-env');
  assert.equal(unpinnedBuild.manifest.signing.anchored, false);
  const unpinned = verifyBundle({ bundleDir: unpinnedOut, trustedKeysDir: TRUST_KEYS });
  assert.equal(unpinned.exitCode, 0);
  assert.equal(unpinned.trust.anchored, false);
  assert.equal(unpinned.trust.origin, 'ci-env');
  assert.ok(unpinned.warnings.some((warning) => warning.includes('not anchored')));
  const refused = verifyBundle({ bundleDir: unpinnedOut, trustedKeysDir: TRUST_KEYS, requireAnchored: true });
  assert.equal(refused.exitCode, 2);
  assert.ok(refused.errors.some((error) => error.includes('not anchored')));

  const raw = fs.readFileSync(path.join(out, 'raw', 'fixture.json.stdout.txt'), 'utf8');
  assert.equal(JSON.parse(raw).signingKeyVisible, false);
  assert.ok(!raw.includes(material.base64), 'signing seed must not leak into captured check output');
  assert.ok(!raw.includes(material.hex));
});

test('tampering with any evidence byte, signature, manifest or file set is rejected', async (t) => {
  const cases = [
    {
      name: 'raw stdout edited',
      mutate: (dir) => fs.appendFileSync(path.join(dir, 'raw', 'fixture.json.stdout.txt'), ' '),
      pattern: /file digest mismatch for raw\/fixture\.json\.stdout\.txt/,
    },
    {
      name: 'raw stdout count changed',
      mutate: (dir) => {
        const file = path.join(dir, 'raw', 'fixture.json.stdout.txt');
        fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"passed":3', '"passed":4'), 'utf8');
      },
      pattern: /file digest mismatch|recomputed result/,
    },
    {
      name: 'receipt body edited',
      mutate: (dir) => {
        const file = path.join(dir, 'receipts', 'fixture.json.json');
        fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"passed": 3', '"passed": 4'), 'utf8');
      },
      pattern: /receipt signature|recomputed result|file digest mismatch/,
    },
    {
      name: 'receipt signature edited',
      mutate: (dir) => {
        const file = path.join(dir, 'receipts', 'fixture.json.sig.json');
        const sig = JSON.parse(fs.readFileSync(file, 'utf8'));
        sig.signature = `${sig.signature.slice(0, -4)}AAAA`;
        fs.writeFileSync(file, prettyJson(sig), 'utf8');
      },
      pattern: /receipt signature|file digest mismatch/,
    },
    {
      name: 'manifest edited',
      mutate: (dir) => {
        const file = path.join(dir, 'MANIFEST.json');
        const manifest = JSON.parse(fs.readFileSync(file, 'utf8'));
        manifest.generatedAt = '2030-01-01T00:00:00.000Z';
        fs.writeFileSync(file, prettyJson(manifest), 'utf8');
      },
      pattern: /manifest signature/,
    },
    {
      name: 'raw file deleted',
      mutate: (dir) => fs.rmSync(path.join(dir, 'raw', 'fixture.json.stdout.txt')),
      pattern: /missing bundle file|manifest lists a missing file|raw stdout file/,
    },
    {
      name: 'extra unlisted file added',
      mutate: (dir) => fs.writeFileSync(path.join(dir, 'receipts', 'evil.json'), '{}\n', 'utf8'),
      pattern: /unlisted extra file in bundle: receipts\/evil\.json/,
    },
    {
      name: 'SHA256SUMS edited',
      mutate: (dir) => {
        const file = path.join(dir, 'SHA256SUMS');
        fs.writeFileSync(file, `${fs.readFileSync(file, 'utf8')}${'0'.repeat(64)}  receipts/evil.json\n`, 'utf8');
      },
      pattern: /SHA256SUMS/,
    },
    {
      name: 'config policy edited',
      mutate: (dir) => {
        const file = path.join(dir, 'config', 'policy.json');
        const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
        policy.claimRules.maxClaimLevel = 'L4';
        fs.writeFileSync(file, prettyJson(policy), 'utf8');
      },
      pattern: /file digest mismatch for config\/policy\.json|config\.policy/,
    },
    {
      name: 'source-tree snapshot edited',
      mutate: (dir) => {
        const file = path.join(dir, 'source-tree.json');
        const tree = JSON.parse(fs.readFileSync(file, 'utf8'));
        tree.entries[0].sha256 = '0'.repeat(64);
        fs.writeFileSync(file, prettyJson(tree), 'utf8');
      },
      pattern: /source-tree\.json|file digest mismatch/,
    },
    {
      name: 'receipt removed',
      mutate: (dir) => fs.rmSync(path.join(dir, 'receipts', 'fixture.json.json')),
      pattern: /missing bundle file: receipts\/fixture\.json\.json|receipt file .* missing/,
    },
  ];
  for (const testCase of cases) {
    await t.test(testCase.name, () => {
      const dir = temp();
      copyTree(baseDir, dir);
      testCase.mutate(dir);
      const report = verifyBundle({ bundleDir: dir, trustedKeysDir: TRUST_KEYS });
      assert.equal(report.exitCode, 2, `${testCase.name}: ${report.errors.join(' | ')}`);
      assert.equal(report.ok, false);
      assert.ok(report.errors.length > 0);
      assert.ok(
        report.errors.some((error) => testCase.pattern.test(error)),
        `${testCase.name}: expected ${testCase.pattern}, got ${JSON.stringify(report.errors)}`,
      );
    });
  }

  await t.test('CLI exits 2 on tampered evidence and on a re-signed manifest with foreign receipts', () => {
    const dir = temp();
    copyTree(baseDir, dir);
    fs.appendFileSync(path.join(dir, 'raw', 'fixture.cargo-like.stdout.txt'), 'tamper');
    const cli = runCli(['verify', dir, '--json']);
    assert.equal(cli.status, 2);
    assert.equal(JSON.parse(cli.stdout).exitCode, 2);

    // An attacker who swaps the embedded key and re-signs only the manifest still fails receipt binding.
    const foreign = temp();
    copyTree(baseDir, foreign);
    const attacker = createSigningContext({ env: {}, trustedKeysDir: null });
    const manifest = JSON.parse(fs.readFileSync(path.join(foreign, 'MANIFEST.json'), 'utf8'));
    manifest.signing = signingInfoForManifest(attacker);
    writeManifestAndSums(foreign, manifest, attacker);
    const report = verifyBundle({ bundleDir: foreign, trustedKeysDir: TRUST_KEYS });
    assert.equal(report.exitCode, 2);
    assert.equal(report.integrity.manifestSignature, true);
    assert.ok(report.errors.some((error) => error.includes('keyId') || error.includes('receipt signature')));
    const anchored = verifyBundle({ bundleDir: foreign, trustedKeysDir: TRUST_KEYS, requireAnchored: true });
    assert.equal(anchored.exitCode, 2);
  });
});

test('re-signing a tampered rendered changelog with the same key is caught by deterministic re-render', async () => {
  const material = testKeyMaterial(23);
  const out = temp();
  const build = await buildFixtureBundle({ outDir: out, env: { QAT_EVIDENCE_SIGNING_KEY: material.base64 } });
  assert.equal(build.exitCode, 0);
  const signing = createSigningContext({ env: { QAT_EVIDENCE_SIGNING_KEY: material.base64 }, trustedKeysDir: TRUST_KEYS });
  assert.equal(verifyBundle({ bundleDir: out, trustedKeysDir: TRUST_KEYS }).exitCode, 0);

  const changelogPath = path.join(out, 'CHANGELOG.md');
  const original = fs.readFileSync(changelogPath, 'utf8');
  const tampered = original.replace('The fixture JSON check reports 3 tests passed', 'The fixture JSON check reports 30 tests passed');
  assert.notEqual(tampered, original);
  fs.writeFileSync(changelogPath, tampered, 'utf8');

  // Attacker has the key: update the manifest file table, re-sign the manifest, rebuild SHA256SUMS.
  const manifest = JSON.parse(fs.readFileSync(path.join(out, 'MANIFEST.json'), 'utf8'));
  const entry = manifest.files.find((item) => item.path === 'CHANGELOG.md');
  entry.sha256 = sha256Hex(tampered);
  entry.size = Buffer.byteLength(tampered, 'utf8');
  writeManifestAndSums(out, manifest, signing);

  const report = verifyBundle({ bundleDir: out, trustedKeysDir: TRUST_KEYS });
  assert.equal(report.exitCode, 2);
  assert.equal(report.integrity.manifestSignature, true);
  assert.equal(report.integrity.fileSetOk, true);
  assert.equal(report.integrity.receiptsOk, true);
  assert.equal(report.integrity.claimsRecomputed, true);
  assert.equal(report.integrity.rendersOk, false);
  assert.ok(report.errors.some((error) => error.includes('rendered file CHANGELOG.md does not match')), report.errors.join(' | '));
});

test('a claim that cannot be verified blocks build and verify with exit 1 but never becomes a verified bullet', () => {
  const fragmentsDir = temp('qat-evidence-fragments-');
  writeJson(path.join(fragmentsDir, 'bad.json'), {
    schema: 'qat.change-fragment.v1',
    id: '20260103-bad',
    title: 'Bad fragment',
    kind: 'fix',
    scope: ['qat-evidence'],
    semver: 'patch',
    claims: [
      {
        id: 'QATREL-2026-01-03-001',
        title: 'Bad numeric claim',
        level: 'L1',
        text: 'Adds 99 widgets to the pipeline.',
        checks: ['fixture.json'],
        evidence_required: ['fixture.json'],
        assertions: [{ check: 'fixture.json', kind: 'equals', path: 'result.passed', value: 3 }],
      },
    ],
    not_claimed: [],
  });
  const out = temp();
  return buildFixtureBundle({ outDir: out, fragmentsDir }).then((build) => {
    assert.equal(build.exitCode, 1);
    assert.equal(build.gate.status, 'blocked');
    assert.equal(build.report.exitCode, 1);

    const report = verifyBundle({ bundleDir: out, trustedKeysDir: TRUST_KEYS });
    assert.equal(report.exitCode, 1);
    assert.equal(report.integrity.ok, true);
    assert.equal(report.gate.status, 'blocked');
    assert.deepEqual(report.gate.unverifiedClaims, ['QATREL-2026-01-03-001']);

    const changelog = fs.readFileSync(path.join(out, 'CHANGELOG.md'), 'utf8');
    assert.ok(changelog.includes('**Gate: BLOCKED — do not publish this section.**'));
    assert.ok(changelog.includes('NOT CLAIMED — unverified QATREL-2026-01-03-001'));
    const beforeNotClaimed = changelog.slice(0, changelog.indexOf('### Not claimed'));
    assert.ok(!beforeNotClaimed.includes('Adds 99 widgets'), 'unverified claim must not be a verified bullet');

    const cli = runCli(['verify', out, '--json']);
    assert.equal(cli.status, 1);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.exitCode, 1);
    assert.equal(parsed.integrity.ok, true);
    assert.equal(parsed.gate.status, 'blocked');

    const rendered = runCli(['render', out]);
    assert.equal(rendered.status, 1);
    assert.ok(rendered.stdout.includes('**Gate: BLOCKED'));

    const tampered = temp();
    copyTree(out, tampered);
    fs.appendFileSync(path.join(tampered, 'raw', 'fixture.json.stdout.txt'), ' ');
    assert.equal(verifyBundle({ bundleDir: tampered, trustedKeysDir: TRUST_KEYS }).exitCode, 2, 'integrity failure outranks gate failure');
  });
});

test('CLI build runs checks, signs, renders identical files, and render --out reproduces the bundle', () => {
  const out = temp();
  const build = runCli([
    'build',
    '--manifest', 'tools/evidence/test/fixtures/checks.fixture.json',
    '--policy', 'tools/evidence/test/fixtures/policy.fixture.json',
    '--fragments', 'tools/evidence/test/fixtures/fragments',
    '--waivers', 'tools/evidence/test/fixtures/waivers.fixture.json',
    '--out', out,
    '--force',
    '--json',
  ]);
  assert.equal(build.status, 0, build.stderr);
  const summary = JSON.parse(build.stdout);
  assert.equal(summary.exitCode, 0);
  assert.equal(summary.gate.status, 'pass');
  assert.equal(summary.verify.exitCode, 0);
  assert.match(build.stderr, /\[1\/2\] fixture\.json: pass/);
  assert.match(build.stderr, /\[2\/2\] fixture\.cargo-like: pass/);
  assert.equal(verifyBundle({ bundleDir: out, trustedKeysDir: TRUST_KEYS }).exitCode, 0);

  const renderedDir = temp('qat-evidence-rendered-');
  const render = runCli(['render', out, '--out', renderedDir]);
  assert.equal(render.status, 0, render.stderr);
  for (const name of ['CHANGELOG.md', 'README.md', 'VERIFICATION.md', 'VERIFY.md', 'CHANGELOG.evidence.json']) {
    assert.equal(
      fs.readFileSync(path.join(renderedDir, name), 'utf8'),
      fs.readFileSync(path.join(out, name), 'utf8'),
      `${name} re-render must be byte-identical`,
    );
  }
});

test('build refuses to replace a non-empty output directory without --force', async () => {
  const out = temp();
  const keep = path.join(out, 'keep.txt');
  fs.writeFileSync(keep, 'keep', 'utf8');
  await assert.rejects(() => buildFixtureBundle({ outDir: out, force: false }), /not empty/);
  assert.equal(fs.readFileSync(keep, 'utf8'), 'keep');
});
