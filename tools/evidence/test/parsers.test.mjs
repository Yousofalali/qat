import assert from 'node:assert/strict';
import test from 'node:test';

import { deriveCheck } from '../src/parsers.mjs';

const CARGO_PASS = [
  'running 2 tests',
  'test a ... ok',
  'test b ... ok',
  '',
  'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s',
  '',
  'running 1 test',
  'test c ... ok',
  '',
  'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s',
  '',
].join('\n');

function derive({ id = 'tests', parser, stdout, exitCode = 0, expectedExit = 0, stderr = '', spawnError = null }) {
  return deriveCheck({
    check: { id, parser, expectedExit },
    stdout: Buffer.from(stdout, 'utf8'),
    stderr: Buffer.from(stderr, 'utf8'),
    exitCode,
    spawnError,
  });
}

const PROOF_OK = JSON.stringify({
  ok: true,
  trust: 'no expected public key was given (--public-key): the record is unchanged since it was signed, but this does not show who signed it',
  path: 'dist/aegis-demo-run3/allowed.qat-proof',
  head: '706991ecdb53b51395ac1372cd085da151bb6278097839df4b6db25ce8862c89',
  records: 4,
  ledger_public_key: 'cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373',
  key_pinned: false,
  pinned_public_key: null,
});

function aegisReport({ valid = true, policy = 'Allow []', commit = 'commit state Committed is consistent with outcome Allow (2 written, 0 deleted)', effects = 2 } = {}) {
  const checks = [
    { id: 'proof', ok: true, detail: 'Sijill verifies: 4 record(s), head 706991, key cecd31' },
    { id: 'ledger-public-key', ok: true, detail: 'bundle ledger public key matches the signed proof' },
    { id: 'schemas', ok: true, detail: 'schemas ok' },
    { id: 'receipt-id', ok: true, detail: 'receipt id recomputes' },
    { id: 'tree-roots', ok: true, detail: 'before matches (4 files), after matches (5 files)' },
    { id: 'effect-diff', ok: true, detail: `${effects} effect(s) recomputed from the trees and match the signed receipt` },
    { id: 'policy-hash', ok: true, detail: 'policy hash recomputes' },
    { id: 'policy-verdict', ok: true, detail: `policy verdict recomputes: ${policy}` },
    { id: 'effect-root', ok: true, detail: 'effect root recomputes' },
    { id: 'effect-nodes', ok: true, detail: 'effect nodes are signed' },
    { id: 'transaction-node', ok: true, detail: 'transaction node embeds the receipt' },
    { id: 'decision-node', ok: true, detail: 'decision node matches' },
    { id: 'ledger-anchors', ok: true, detail: 'anchors ok' },
    { id: 'commit-consistency', ok: true, detail: commit },
  ];
  return JSON.stringify({
    schema: 'qat-aegis-verify-report/1',
    valid,
    receipt_id: '588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf',
    proof_head: '706991ecdb53b51395ac1372cd085da151bb6278097839df4b6db25ce8862c89',
    key_pinned: false,
    verification_mode: 'self-consistent',
    checks,
    issues: [],
  });
}

test('cargo-test parser sums every test-result summary and re-derives invariants', () => {
  const state = derive({ parser: 'cargo-test', stdout: CARGO_PASS, exitCode: 0 });
  assert.equal(state.status, 'pass');
  assert.equal(state.parseError, null);
  assert.equal(state.result.tests_run, 3);
  assert.equal(state.result.passed, 3);
  assert.equal(state.result.failed, 0);
  assert.equal(state.result.ignored, 0);
  assert.equal(state.result.suites, 2);
  assert.equal(state.result.status, 'ok');
  assert.ok(state.assertions.every((assertion) => assertion.holds));
  assert.deepEqual(state.verdict, { status: 'pass', exit_matches_expected: true, failed_assertions: [] });
});

test('cargo-test parser fails closed on failing tests and unexpected exit codes', () => {
  const failedStdout = 'running 2 tests\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n';
  const failed = derive({ parser: 'cargo-test', stdout: failedStdout, exitCode: 101 });
  assert.equal(failed.status, 'fail');
  assert.equal(failed.result.failed, 1);
  assert.equal(failed.result.tests_run, 2);
  const failedIds = failed.assertions.filter((assertion) => !assertion.holds).map((assertion) => assertion.id);
  assert.ok(failedIds.includes('tests.no_failures'));
  assert.ok(failedIds.includes('tests.status'));
  assert.ok(failed.verdict.failed_assertions.includes('tests.no_failures'));

  const unexpectedExit = derive({ parser: 'cargo-test', stdout: CARGO_PASS, exitCode: 1 });
  assert.equal(unexpectedExit.status, 'fail');
  assert.equal(unexpectedExit.verdict.exit_matches_expected, false);
  assert.equal(unexpectedExit.assertions.find((assertion) => assertion.id === 'exit.expected').holds, false);

  const malformed = derive({ parser: 'cargo-test', stdout: 'no summary here\n', exitCode: 0 });
  assert.equal(malformed.status, 'error');
  assert.match(malformed.parseError, /no "test result:" summary/);
  assert.equal(malformed.result, null);
  assert.deepEqual(malformed.assertions, []);
});

test('qat proof verify JSON parser extracts the self-consistent trust fields', () => {
  const state = derive({ parser: 'qat-proof-verify-json', stdout: PROOF_OK, exitCode: 0 });
  assert.equal(state.status, 'pass');
  assert.equal(state.result.ok, true);
  assert.equal(state.result.records, 4);
  assert.equal(state.result.keyPinned, false);
  assert.equal(state.result.pinnedPublicKey, null);
  assert.match(state.result.trust, /does not show who signed it/);
  assert.ok(state.assertions.every((assertion) => assertion.holds));

  const pinned = JSON.parse(PROOF_OK);
  pinned.key_pinned = true;
  const pinnedState = derive({ parser: 'qat-proof-verify-json', stdout: JSON.stringify(pinned), exitCode: 0 });
  assert.equal(pinnedState.status, 'pass');
  assert.equal(pinnedState.result.keyPinned, true);

  const notOk = derive({ parser: 'qat-proof-verify-json', stdout: JSON.stringify({ ...JSON.parse(PROOF_OK), ok: false }), exitCode: 0 });
  assert.equal(notOk.status, 'fail');
  assert.ok(notOk.assertions.some((assertion) => assertion.id === 'proof.ok' && !assertion.holds));

  const malformed = derive({ parser: 'qat-proof-verify-json', stdout: 'not json', exitCode: 0 });
  assert.equal(malformed.status, 'error');
  assert.match(malformed.parseError, /not valid JSON/);

  const missing = derive({ parser: 'qat-proof-verify-json', stdout: JSON.stringify({ ok: true }), exitCode: 0 });
  assert.equal(missing.status, 'error');
});

test('qat aegis verify JSON parser extracts 14 recomputed checks, policy and commit consistency', () => {
  const allowed = derive({ parser: 'qat-aegis-verify-json', stdout: aegisReport(), exitCode: 0 });
  assert.equal(allowed.status, 'pass');
  assert.equal(allowed.result.valid, true);
  assert.equal(allowed.result.verdict, 'VALID');
  assert.equal(allowed.result.checkCount, 14);
  assert.equal(allowed.result.passed, 14);
  assert.equal(allowed.result.failed, 0);
  assert.equal(allowed.result.issues, 0);
  assert.equal(allowed.result.keyPinned, false);
  assert.equal(allowed.result.verificationMode, 'self-consistent');
  assert.equal(allowed.result.proofRecords, 4);
  assert.equal(allowed.result.effectsRecomputed, 2);
  assert.equal(allowed.result.policyVerdict, 'Allow');
  assert.deepEqual(allowed.result.policyReasons, []);
  assert.equal(allowed.result.outcome, 'Allow');
  assert.equal(allowed.result.commitState, 'Committed');
  assert.equal(allowed.result.written, 2);
  assert.equal(allowed.result.deleted, 0);
  assert.ok(allowed.assertions.every((assertion) => assertion.holds));

  const blocked = derive({
    parser: 'qat-aegis-verify-json',
    stdout: aegisReport({
      policy: 'Block ["write_not_allowed"]',
      commit: 'commit state RolledBack is consistent with outcome Block (0 written, 0 deleted)',
      effects: 1,
    }),
    exitCode: 0,
  });
  assert.equal(blocked.status, 'pass');
  assert.equal(blocked.result.outcome, 'Block');
  assert.equal(blocked.result.commitState, 'RolledBack');
  assert.equal(blocked.result.policyVerdict, 'Block');
  assert.deepEqual(blocked.result.policyReasons, ['write_not_allowed']);
  assert.equal(blocked.result.written, 0);
  assert.equal(blocked.result.deleted, 0);
  assert.equal(blocked.result.effectsRecomputed, 1);

  const invalid = derive({ parser: 'qat-aegis-verify-json', stdout: aegisReport({ valid: false }), exitCode: 0 });
  assert.equal(invalid.status, 'fail');
  assert.equal(invalid.result.verdict, 'INVALID');
  assert.ok(invalid.assertions.some((assertion) => assertion.id === 'aegis.valid' && !assertion.holds));

  const malformed = derive({ parser: 'qat-aegis-verify-json', stdout: '{"valid":true}', exitCode: 0 });
  assert.equal(malformed.status, 'error');
});

test('json and none parsers plus spawn errors and expected non-zero exits', () => {
  const json = derive({ parser: 'json', stdout: '{"a":1,"b":[2]}', exitCode: 0 });
  assert.equal(json.status, 'pass');
  assert.deepEqual(json.result, { a: 1, b: [2] });
  assert.equal(json.assertions[0].holds, true);

  const badJson = derive({ parser: 'json', stdout: 'no', exitCode: 0 });
  assert.equal(badJson.status, 'error');

  const none = derive({ parser: 'none', stdout: 'anything', exitCode: 2, expectedExit: 2 });
  assert.equal(none.status, 'pass');
  assert.deepEqual(none.result, { exitCode: 2 });
  assert.equal(none.assertions[0].holds, true);

  const spawnError = derive({ parser: 'none', stdout: '', exitCode: null, expectedExit: 0, spawnError: 'ENOENT: command not found' });
  assert.equal(spawnError.status, 'error');
  assert.equal(spawnError.parseError, 'ENOENT: command not found');
  assert.equal(spawnError.exitCode, null);
  assert.equal(spawnError.verdict.exit_matches_expected, false);
});
