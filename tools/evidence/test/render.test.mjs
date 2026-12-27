import assert from 'node:assert/strict';
import test from 'node:test';

import { renderAll } from '../src/render.mjs';
import { makeRenderModel, sha256Hex } from './helpers.mjs';

const GOLDEN_PASS = [
  '## [1.2.3] - 2026-01-02',
  '',
  '**Fixture release.** Every number below re-derives from a signed receipt; claims that could not be verified are listed under *Not claimed*.',
  '',
  '### Security',
  '',
  '- **Security fix** — The hardened check reports 3 passed and 0 failed. Evidence: [QATREL-2026-01-02-010 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-010) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json)',
  '',
  '### Added',
  '',
  '- **Fixture JSON check** — The fixture JSON check reports 3 tests passed and 0 failed. Evidence: [QATREL-2026-01-02-011 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-011) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json)',
  '- **Fixture cargo-like summary** — The cargo-like summary reports 3 tests: 3 passed and 0 failed. Evidence: [QATREL-2026-01-02-012 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-012) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.cargo-like.json)',
  '- **Narrative note** — Aegis adds a deterministic trial run and an offline receipt. Evidence: [QATREL-2026-01-02-013 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-013) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json) · narrative (reviewer: release-reviewer@example.invalid)',
  '',
  '### Not claimed in this release',
  '',
  '- No real release is represented by this fixture.',
  '- No security audit is represented by this fixture.',
  '- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-0123456789abcdef`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.',
  '- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.',
].join('\n') + '\n';

const GOLDEN_BLOCKED = [
  '## [1.2.3] - 2026-01-02',
  '',
  '**Fixture release.** Every number below re-derives from a signed receipt; claims that could not be verified are listed under *Not claimed*.',
  '',
  '> **Gate: BLOCKED — do not publish this section.** 2 issues are listed under *Not claimed*; see [VERIFICATION.md](docs/release-evidence/1.2.3/VERIFICATION.md) for details.',
  '',
  '### Security',
  '',
  '- **Security fix** — The hardened check reports 3 passed and 0 failed. Evidence: [QATREL-2026-01-02-010 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-010) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json)',
  '',
  '### Added',
  '',
  '- **Fixture JSON check** — The fixture JSON check reports 3 tests passed and 0 failed. Evidence: [QATREL-2026-01-02-011 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-011) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json)',
  '- **Fixture cargo-like summary** — The cargo-like summary reports 3 tests: 3 passed and 0 failed. Evidence: [QATREL-2026-01-02-012 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-012) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.cargo-like.json)',
  '- **Narrative note** — Aegis adds a deterministic trial run and an offline receipt. Evidence: [QATREL-2026-01-02-013 · L1](docs/release-evidence/1.2.3/README.md#qatrel-2026-01-02-013) · [receipt](docs/release-evidence/1.2.3/receipts/fixture.json.json) · narrative (reviewer: release-reviewer@example.invalid)',
  '',
  '### Not claimed in this release',
  '',
  '- **NOT CLAIMED — unverified QATREL-2026-01-02-020:** Adds 99 widgets to the pipeline. _(excluded from verified release notes; unsupported numeric token(s) in claim prose: 99 (no assertion value covers them))_',
  '- **NOT CLAIMED — waived QATREL-2026-01-02-021:** The check reports 5 passed and 0 failed. _(not verified; waiver: Tracked in issue 42; fix before release; approved by release-manager@example.invalid; expires 2026-12-31; the gate stays blocked)_',
  '- No real release is represented by this fixture.',
  '- No waived claim is verified.',
  '- No security audit is represented by this fixture.',
  '- Generated: this bundle is signed with ephemeral demo Ed25519 key generated for this run (`ed25519-0123456789abcdef`, origin `ephemeral-demo`); the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.',
  '- Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.',
].join('\n') + '\n';

test('golden: changelog renders only verified claims, ordered by kind then fragment/claim id', () => {
  const { files } = renderAll(makeRenderModel());
  assert.equal(files['CHANGELOG.md'], GOLDEN_PASS);
  assert.ok(!files['CHANGELOG.md'].includes('Gate: BLOCKED'));
  assert.ok(files['CHANGELOG.md'].startsWith('## [1.2.3] - 2026-01-02\n'));
  assert.ok(files['CHANGELOG.md'].indexOf('### Security') < files['CHANGELOG.md'].indexOf('### Added'));
  assert.ok(files['CHANGELOG.md'].indexOf('### Added') < files['CHANGELOG.md'].indexOf('### Not claimed'));
});

test('golden: unverified and waived claims are excluded from verified bullets, marked NOT CLAIMED, and gate blocks', () => {
  const model = makeRenderModel({ blocked: true });
  const { files, evidence } = renderAll(model);
  assert.equal(model.claimsEval.gate.status, 'blocked');
  assert.equal(files['CHANGELOG.md'], GOLDEN_BLOCKED);
  const beforeNotClaimed = files['CHANGELOG.md'].slice(0, files['CHANGELOG.md'].indexOf('### Not claimed'));
  assert.ok(!beforeNotClaimed.includes('Adds 99 widgets'), 'unverified claim text must not appear as a verified bullet');
  assert.ok(!beforeNotClaimed.includes('The check reports 5 passed'), 'waived claim text must not appear as a verified bullet');
  const afterNotClaimed = files['CHANGELOG.md'].slice(files['CHANGELOG.md'].indexOf('### Not claimed'));
  assert.ok(afterNotClaimed.includes('NOT CLAIMED — unverified QATREL-2026-01-02-020'));
  assert.ok(afterNotClaimed.includes('NOT CLAIMED — waived QATREL-2026-01-02-021'));
  assert.match(files['CHANGELOG.md'], /\*\*Gate: BLOCKED — do not publish this section\.\*\*/);
  assert.deepEqual(
    evidence.claims.map((claim) => [claim.id, claim.status]),
    [
      ['QATREL-2026-01-02-010', 'verified'],
      ['QATREL-2026-01-02-011', 'verified'],
      ['QATREL-2026-01-02-012', 'verified'],
      ['QATREL-2026-01-02-013', 'verified'],
      ['QATREL-2026-01-02-020', 'unverified'],
      ['QATREL-2026-01-02-021', 'waived'],
    ],
  );
  assert.equal(evidence.gate.status, 'blocked');
  assert.deepEqual(evidence.gate.unverifiedClaims, ['QATREL-2026-01-02-020']);
  assert.deepEqual(evidence.gate.waivedClaims, ['QATREL-2026-01-02-021']);
  assert.ok(evidence.claims.find((claim) => claim.id === 'QATREL-2026-01-02-020').uncoveredNumericTokens.includes('99'));
});

test('rendering is byte-identical across repeats, input order and generation time (changelog is clock-free)', () => {
  const first = renderAll(makeRenderModel());
  const second = renderAll(makeRenderModel());
  const shuffled = renderAll(makeRenderModel({ shuffle: true }));
  for (const name of Object.keys(first.files)) {
    assert.equal(second.files[name], first.files[name], `${name} must be reproducible`);
    assert.equal(shuffled.files[name], first.files[name], `${name} must not depend on input order`);
  }
  const later = renderAll(makeRenderModel({ generatedAt: '2031-05-06T07:08:09.000Z' }));
  assert.equal(later.files['CHANGELOG.md'], first.files['CHANGELOG.md'], 'changelog must not read the wall clock');
  assert.notEqual(later.files['README.md'], first.files['README.md'], 'README records the bundle generation time');
  assert.notEqual(later.files['VERIFICATION.md'], first.files['VERIFICATION.md']);
  assert.ok(!/T\d{2}:\d{2}:\d{2}/.test(first.files['CHANGELOG.md']), 'changelog contains no timestamp');
});

test('all rendered outputs are LF-only, newline-terminated, and the evidence record hashes match', () => {
  const { files, evidence } = renderAll(makeRenderModel({ blocked: true }));
  for (const [name, content] of Object.entries(files)) {
    assert.ok(!content.includes('\r'), `${name} must use LF line endings`);
    assert.ok(content.endsWith('\n'), `${name} must end with a newline`);
  }
  assert.equal(evidence.schema, 'qat.changelog-evidence.v1');
  assert.equal(evidence.release.version, '1.2.3');
  assert.deepEqual(Object.keys(evidence.rendered).sort(), ['CHANGELOG.md', 'README.md', 'VERIFICATION.md', 'VERIFY.md']);
  for (const [name, record] of Object.entries(evidence.rendered)) {
    assert.equal(record.sha256, sha256Hex(files[name]), `${name} digest in evidence record`);
    assert.equal(record.size, Buffer.byteLength(files[name], 'utf8'));
  }
  assert.ok(!Object.prototype.hasOwnProperty.call(evidence.rendered, 'CHANGELOG.evidence.json'));
  assert.ok(Array.isArray(evidence.limits) && evidence.limits.length > 0);
  assert.doesNotThrow(() => JSON.parse(files['CHANGELOG.evidence.json']));
  assert.equal(evidence.fragments.length, 3);
  assert.equal(evidence.gate.counts.verified, 4);
  assert.equal(evidence.signing.anchored, false);
  assert.equal(evidence.signing.origin, 'ephemeral-demo');
});

test('README and VERIFICATION carry anchors, status labels, assertion detail and trust limits', () => {
  const { files } = renderAll(makeRenderModel({ blocked: true }));
  const readme = files['README.md'];
  const report = files['VERIFICATION.md'];
  assert.match(readme, /^# QAT release evidence — 1\.2\.3/m);
  for (const id of ['010', '011', '012', '013', '020', '021']) {
    assert.ok(readme.includes(`<a id="qatrel-2026-01-02-${id}"></a>`), `README anchor for ${id}`);
  }
  assert.ok(readme.includes('Gate: **BLOCKED**'));
  assert.ok(readme.includes('**unverified — excluded from the changelog.**'));
  assert.ok(readme.includes('**waived — not verified; the gate stays blocked.**'));
  assert.ok(readme.includes('The public key is not pinned') || readme.includes('not pinned in verify/keys'));
  assert.ok(readme.includes('Anchored: `false`') || readme.includes('anchored: `false`'));
  assert.ok(readme.includes('no GitHub artifact attestation') || readme.includes('No GitHub artifact attestation'));

  assert.match(report, /^# Verification report — 1\.2\.3/m);
  assert.ok(report.includes('**Gate: BLOCKED** (profile `release`)'));
  assert.ok(report.includes('`[fixture.json] result.passed equals 5` — actual `3` — holds: **false**'));
  assert.ok(report.includes('Verdict: **unverified**'));
  assert.ok(report.includes('Recorded gaps:'));
  assert.ok(report.includes('## Waivers'));
  assert.ok(report.includes('QATREL-2026-01-02-021'));
  assert.ok(report.includes('NOT CLAIMED — waived QATREL-2026-01-02-021'));
  assert.ok(files['VERIFY.md'].includes('--require-anchored'));
  assert.ok(files['VERIFY.md'].includes('expected to **fail with exit code 2**'));
});

test('preview releases are labelled as previews in README, changelog and VERIFY', () => {
  const model = makeRenderModel();
  model.release = {
    ...model.release,
    version: '2.0.0-preview',
    preview: true,
    linkPrefix: 'docs/release-evidence/2.0.0-preview/',
  };
  const { files } = renderAll(model);
  assert.ok(files['README.md'].includes('**Preview / local evidence — not a release artifact.**'));
  assert.ok(files['CHANGELOG.md'].includes('### Not claimed in this preview'));
  assert.ok(files['CHANGELOG.md'].includes('docs/release-evidence/2.0.0-preview/README.md#qatrel-'));
  assert.ok(files['VERIFY.md'].includes('evidence.mjs verify docs/release-evidence/2.0.0-preview'));
});
