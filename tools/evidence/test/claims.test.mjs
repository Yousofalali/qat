import assert from 'node:assert/strict';
import test from 'node:test';

import { normalizeWaivers } from '../src/config.mjs';
import {
  DEFAULT_CHECK_RESULT,
  evaluateFixture,
  makeClaim,
  makePolicy,
  passingCheck,
} from './helpers.mjs';

const PASS_CHECKS = [passingCheck('checks.a', DEFAULT_CHECK_RESULT)];

function waivers(entries) {
  return normalizeWaivers({ schema: 'qat.evidence-waivers.v1', waivers: entries });
}

test('a claim whose checks pass and assertions re-derive is verified; gate passes', () => {
  const result = evaluateFixture();
  assert.equal(result.claims[0].status, 'verified');
  assert.deepEqual(result.claims[0].reasons, []);
  assert.equal(result.claims[0].assertions.every((assertion) => assertion.holds), true);
  assert.equal(result.claims[0].assertions.find((assertion) => assertion.path === 'result.passed').actual, 3);
  assert.equal(result.gate.status, 'pass');
  assert.deepEqual(result.gate.counts, {
    checks: 1,
    checksPassed: 1,
    checksFailed: 0,
    checksError: 0,
    claims: 1,
    verified: 1,
    unverified: 0,
    waived: 0,
  });
  assert.deepEqual(result.gate.reasons, []);
});

test('a digit not covered by any assertion value blocks the claim and the gate', () => {
  const claim = makeClaim({ text: 'Ran 3 tests with 7 retries: 3 passed, 0 failed.' });
  const result = evaluateFixture({ claims: [claim] });
  assert.equal(result.claims[0].status, 'unverified');
  assert.deepEqual(result.claims[0].numeric.missing, ['7']);
  assert.ok(result.claims[0].reasons.some((reason) => reason.includes('unsupported numeric token(s)') && reason.includes('7')));
  assert.equal(result.gate.status, 'blocked');
  assert.deepEqual(result.gate.unverifiedClaims, ['QATREL-2026-01-02-001']);
  assert.ok(result.gate.reasons.some((reason) => reason.includes('is unverified')));
});

test('an assertion that no longer re-derives from raw results blocks the claim', () => {
  const claim = makeClaim({
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.tests_run', value: 3 },
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 4 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
    ],
  });
  const result = evaluateFixture({ claims: [claim] });
  assert.equal(result.claims[0].status, 'unverified');
  assert.ok(
    result.claims[0].reasons.some(
      (reason) => reason.includes('assertion [checks.a] result.passed equals 4 failed: actual 3'),
    ),
  );
  assert.equal(result.claims[0].assertions.find((assertion) => assertion.path === 'result.passed').holds, false);
  assert.equal(result.gate.status, 'blocked');
});

test('a claim citing a missing check, or a policy requiring a missing check, blocks the gate', () => {
  const missingRef = makeClaim({
    checks: ['checks.a', 'checks.b'],
    evidence_required: ['checks.a', 'checks.b'],
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 3 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
      { check: 'checks.b', kind: 'equals', path: 'result.ok', value: true },
    ],
  });
  const claimResult = evaluateFixture({ claims: [missingRef] });
  assert.equal(claimResult.claims[0].status, 'unverified');
  assert.ok(claimResult.claims[0].reasons.some((reason) => reason.includes("check 'checks.b' is missing")));
  assert.equal(claimResult.claims[0].assertions.find((assertion) => assertion.check === 'checks.b').holds, false);
  assert.equal(claimResult.gate.status, 'blocked');

  const missingRequired = evaluateFixture({ policy: makePolicy({ requiredChecks: ['checks.a', 'checks.zzz'] }) });
  assert.equal(missingRequired.claims[0].status, 'verified');
  assert.deepEqual(missingRequired.gate.missingChecks, ['checks.zzz']);
  assert.equal(missingRequired.gate.status, 'blocked');
  assert.ok(missingRequired.gate.reasons.some((reason) => reason.includes("required check 'checks.zzz' is missing")));
});

test('failed and advisory checks cannot satisfy claims or the gate', () => {
  const failed = evaluateFixture({
    checks: [passingCheck('checks.a', DEFAULT_CHECK_RESULT, { status: 'fail', exitCode: 1 })],
  });
  assert.equal(failed.claims[0].status, 'unverified');
  assert.ok(failed.claims[0].reasons.some((reason) => reason.includes("check 'checks.a' did not pass (status: fail)")));
  assert.deepEqual(failed.gate.failedChecks, ['checks.a']);
  assert.equal(failed.gate.status, 'blocked');

  const advisory = evaluateFixture({
    checks: [passingCheck('checks.a', DEFAULT_CHECK_RESULT, { class: 'advisory' })],
  });
  assert.equal(advisory.claims[0].status, 'unverified');
  assert.ok(advisory.claims[0].reasons.some((reason) => reason.includes("check 'checks.a' is advisory")));
  assert.deepEqual(advisory.gate.failedChecks, ['checks.a']);
  assert.ok(advisory.gate.reasons.some((reason) => reason.includes("required check 'checks.a' is advisory")));
  assert.equal(advisory.gate.status, 'blocked');
});

test('superlatives require L3 plus a named reviewer; L1 is refused', () => {
  const superlativeClaim = makeClaim({ text: 'The fastest check ran 3 tests: 3 passed, 0 failed.' });

  const l1 = evaluateFixture({ claims: [superlativeClaim] });
  assert.equal(l1.claims[0].status, 'unverified');
  assert.deepEqual(l1.claims[0].superlatives, ['fastest']);
  assert.ok(l1.claims[0].reasons.some((reason) => reason.includes('superlative/comparative') && reason.includes('fastest')));
  assert.equal(l1.gate.status, 'blocked');

  const l3Policy = makePolicy({ claimRules: { maxClaimLevel: 'L3' } });
  const l3 = evaluateFixture({
    claims: [{ ...superlativeClaim, level: 'L3', reviewer: 'release-reviewer@example.invalid' }],
    policy: l3Policy,
  });
  assert.equal(l3.claims[0].status, 'verified');
  assert.equal(l3.gate.status, 'pass');

  const noReviewer = evaluateFixture({
    claims: [{ ...superlativeClaim, level: 'L3' }],
    policy: l3Policy,
  });
  assert.equal(noReviewer.claims[0].status, 'unverified');
  assert.ok(noReviewer.claims[0].reasons.some((reason) => reason.includes('named reviewer')));
});

test('a claim level above the evidence policy is refused', () => {
  const result = evaluateFixture({ claims: [makeClaim({ level: 'L2' })] });
  assert.equal(result.claims[0].status, 'unverified');
  assert.ok(
    result.claims[0].reasons.some((reason) => reason.includes('claim level L2 exceeds the maximum supported by this evidence (L1)')),
  );
  assert.equal(result.gate.status, 'blocked');
});

test('a valid claim waiver marks the claim waived, keeps it out of verified notes, and still blocks the gate', () => {
  const claim = makeClaim({
    text: 'The check reports 5 passed and 0 failed.',
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 5 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
    ],
  });
  const waiver = {
    claimId: 'QATREL-2026-01-02-001',
    reason: 'Tracked in issue 7; fix before release',
    approvedBy: 'release-manager@example.invalid',
    expiresAt: '2026-12-31',
  };
  const result = evaluateFixture({ claims: [claim], waivers: waivers([waiver]) });
  assert.equal(result.claims[0].status, 'waived');
  assert.deepEqual(result.claims[0].reasons, []);
  assert.equal(result.claims[0].gaps.length, 1);
  assert.equal(result.claims[0].waivers.length, 1);
  assert.equal(result.claims[0].waivers[0].approvedBy, 'release-manager@example.invalid');
  assert.equal(result.waivers[0].valid, true);
  assert.deepEqual(result.gate.waivedClaims, ['QATREL-2026-01-02-001']);
  assert.equal(result.gate.status, 'blocked');
  assert.ok(result.gate.reasons.some((reason) => reason.includes('is waived, not verified') && reason.includes('fail-closed')));
  assert.equal(result.gate.counts.verified, 0);
  assert.equal(result.gate.counts.waived, 1);
});

test('a check waiver covers missing/failed checks but never an assertion mismatch', () => {
  const missingCheck = makeClaim({
    text: 'The check reports 3 passed and 0 failed.',
    checks: ['checks.b'],
    evidence_required: ['checks.b'],
    assertions: [
      { check: 'checks.b', kind: 'equals', path: 'result.passed', value: 3 },
      { check: 'checks.b', kind: 'equals', path: 'result.failed', value: 0 },
    ],
  });
  const covered = evaluateFixture({
    claims: [missingCheck],
    policy: makePolicy({ requiredChecks: ['checks.a'] }),
    waivers: waivers([
      {
        checkId: 'checks.b',
        reason: 'Producer unavailable on this host',
        approvedBy: 'release-manager@example.invalid',
        expiresAt: '2026-12-31',
      },
    ]),
  });
  assert.equal(covered.claims[0].status, 'waived');
  assert.equal(covered.gate.status, 'blocked');
  assert.deepEqual(covered.gate.waivedClaims, ['QATREL-2026-01-02-001']);

  const mismatch = makeClaim({
    text: 'The check reports 5 passed and 0 failed.',
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 5 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
    ],
  });
  const uncovered = evaluateFixture({
    claims: [mismatch],
    waivers: waivers([
      {
        checkId: 'checks.a',
        reason: 'Trying to waive a passing check',
        approvedBy: 'release-manager@example.invalid',
        expiresAt: '2026-12-31',
      },
    ]),
  });
  assert.equal(uncovered.claims[0].status, 'unverified');
  assert.ok(uncovered.claims[0].reasons.some((reason) => reason.includes('assertion [checks.a] result.passed equals 5 failed')));
  assert.equal(uncovered.claims[0].waivers.length, 1);
  assert.equal(uncovered.gate.status, 'blocked');
});

test('an expired waiver does not waive and is reported as an unverified claim', () => {
  const claim = makeClaim({
    text: 'The check reports 5 passed and 0 failed.',
    assertions: [
      { check: 'checks.a', kind: 'equals', path: 'result.passed', value: 5 },
      { check: 'checks.a', kind: 'equals', path: 'result.failed', value: 0 },
    ],
  });
  const result = evaluateFixture({
    claims: [claim],
    waivers: waivers([
      {
        claimId: 'QATREL-2026-01-02-001',
        reason: 'Expired before release',
        approvedBy: 'release-manager@example.invalid',
        expiresAt: '2026-01-01',
      },
    ]),
  });
  assert.equal(result.claims[0].status, 'unverified');
  assert.ok(result.claims[0].reasons.some((reason) => reason.includes('waiver expired 2026-01-01')));
  assert.equal(result.waivers[0].valid, false);
  assert.ok(result.waivers[0].invalidReason.includes('expired on 2026-01-01'));
  assert.deepEqual(result.gate.waivedClaims, []);
  assert.equal(result.gate.status, 'blocked');
});

test('narrative claims need a reviewer, a passing check, and no digits', () => {
  const narrative = {
    id: 'QATREL-2026-01-02-001',
    title: 'Narrative note',
    level: 'L1',
    narrative: true,
    reviewer: 'release-reviewer@example.invalid',
    text: 'Aegis adds a deterministic trial run and an offline receipt.',
    checks: ['checks.a'],
    evidence_required: ['checks.a'],
  };
  const ok = evaluateFixture({ claims: [narrative] });
  assert.equal(ok.claims[0].status, 'verified');
  assert.equal(ok.claims[0].narrative, true);
  assert.deepEqual(ok.claims[0].assertions, []);
  assert.equal(ok.gate.status, 'pass');

  const withDigit = evaluateFixture({ claims: [{ ...narrative, text: 'Aegis adds 3 deterministic trials.' }] });
  assert.equal(withDigit.claims[0].status, 'unverified');
  assert.ok(withDigit.claims[0].reasons.some((reason) => reason.includes('narrative claim must not contain numeric tokens: 3')));

  assert.throws(() => evaluateFixture({ claims: [{ ...narrative, reviewer: undefined }] }), /non-empty reviewer/);
  assert.throws(
    () => evaluateFixture({ claims: [{ ...narrative, assertions: [{ check: 'checks.a', kind: 'equals', path: 'result.passed', value: 3 }] }] }),
    /must not carry assertions/,
  );
});

test('digits in the claim title are also gated by assertion values', () => {
  const bad = evaluateFixture({ claims: [makeClaim({ title: 'Ran 7 checks' })] });
  assert.equal(bad.claims[0].status, 'unverified');
  assert.ok(bad.claims[0].reasons.some((reason) => reason.includes('unsupported numeric token(s)') && reason.includes('7')));

  const ok = evaluateFixture({ claims: [makeClaim({ title: 'Ran 3 checks' })] });
  assert.equal(ok.claims[0].status, 'verified');
});

test('count_zero and gte assertions participate in numeric coverage', () => {
  const claim = {
    id: 'QATREL-2026-01-02-001',
    title: 'Issue count',
    level: 'L1',
    text: 'The check reports 0 issues and 2 or more passes.',
    checks: ['checks.a'],
    evidence_required: ['checks.a'],
    assertions: [
      { check: 'checks.a', kind: 'count_zero', path: 'result.issues', value: 0 },
      { check: 'checks.a', kind: 'gte', path: 'result.passed', value: 2 },
    ],
  };
  const result = evaluateFixture({
    claims: [claim],
    checks: [passingCheck('checks.a', { ...DEFAULT_CHECK_RESULT, issues: [] })],
  });
  assert.equal(result.claims[0].status, 'verified');
  assert.equal(result.claims[0].assertions.every((assertion) => assertion.holds), true);
  assert.equal(result.gate.status, 'pass');
});
