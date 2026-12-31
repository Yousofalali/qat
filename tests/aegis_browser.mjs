#!/usr/bin/env node
/*
 * QAT Aegis — proof-theatre test suite.
 *
 *   node tests/aegis_browser.mjs              # Node core + WASM shim + headless browser
 *   node tests/aegis_browser.mjs --no-browser # Node core + WASM shim only
 *
 * What is exercised:
 *   1. docs/aegis.js canonical JSON, WebCrypto SHA-256 roots, tree diff, effect
 *      facts, policy verdict and commit grammar against the Rust-produced sample
 *      and against vectors copied from the Rust unit tests;
 *   2. docs/wasm/qat_verify.wasm through docs/wasm/verify_shim.js (clean proof,
 *      forged ledger, malformed input);
 *   3. docs/aegis.js + WASM end to end: clean sample, tampered twin, all seven
 *      in-memory forgeries, key pinning, missing-WASM behaviour, and the
 *      optional authorization binding on docs/wasm/sample-bound.aegis.json
 *      (hash commitment only — no token or passport validation);
 *   4. optional differential against the Rust CLI (`qat aegis verify --json`)
 *      when target/debug/qat(.exe) or QAT_BIN is present;
 *   5. docs/aegis.html in headless Chromium (Playwright): load, verdict, timeline
 *      scrubbing, playback, before/after previews, tamper buttons, tampered twin,
 *      key pin, upload, responsive overflow checks and screenshots saved under
 *      docs/assets/aegis/.
 *
 * The browser phase is skipped (not failed) when Playwright is not installed or
 * no Chromium is available. To point at an existing Playwright installation:
 *   PLAYWRIGHT_MODULE=/abs/path/to/node_modules/playwright-core node tests/aegis_browser.mjs
 * To use a specific Chromium binary:
 *   CHROMIUM_EXECUTABLE=/abs/path/to/chrome node tests/aegis_browser.mjs
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = path.join(ROOT, 'docs');
const ASSETS = path.join(DOCS, 'assets', 'aegis');
const A = require(path.join(DOCS, 'aegis.js'));
const shim = require(path.join(DOCS, 'wasm', 'verify_shim.js'));

const NO_BROWSER = process.argv.includes('--no-browser');
const EXE = process.platform === 'win32' ? '.exe' : '';

/* ------------------------------------------------------------------ */
/* Tiny test harness                                                   */
/* ------------------------------------------------------------------ */

let passed = 0;
let failed = 0;
let skipped = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log('  [ok]   ' + name);
  } catch (error) {
    failed += 1;
    failures.push({ name, error });
    console.log('  [FAIL] ' + name);
    const stack = error && error.stack ? error.stack : String(error);
    console.log('         ' + stack.split('\n').slice(0, 7).join('\n         '));
  }
}

function skip(name, reason) {
  skipped += 1;
  console.log('  [skip] ' + name + (reason ? ' — ' + reason : ''));
}

function section(title) {
  console.log('\n— ' + title);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                           */
/* ------------------------------------------------------------------ */

const SAMPLE_PATH = path.join(DOCS, 'wasm', 'sample.aegis.json');
const TAMPERED_PATH = path.join(DOCS, 'wasm', 'sample-tampered.aegis.json');
const BOUND_PATH = path.join(DOCS, 'wasm', 'sample-bound.aegis.json');
const WASM_PATH = path.join(DOCS, 'wasm', 'qat_verify.wasm');
const CLEAN_TEXT = fs.readFileSync(SAMPLE_PATH, 'utf8');
const TAMPERED_TEXT = fs.readFileSync(TAMPERED_PATH, 'utf8');
const BOUND_TEXT = fs.readFileSync(BOUND_PATH, 'utf8');
const WASM_BYTES = fs.readFileSync(WASM_PATH);
const CLEAN = JSON.parse(CLEAN_TEXT);
const TAMPERED = JSON.parse(TAMPERED_TEXT);
const BOUND = JSON.parse(BOUND_TEXT);

const EXP = {
  receiptId: '588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf',
  policyHash: '81c848d6cfc800c918180204bec2e396f32a39a99f1996d1a84954ba9c13abbf',
  beforeRoot: 'aba270072bc11cd35d4bdbec2393b48663cd42e396be19167290d4ecd2788690',
  afterRoot: '92401596ffab660f08b8990953b3a580e8ec3ea53beb7c491da4bbbf5a6e807b',
  effectRoot: '7c5c096e7dca77b6c03cc5d122a3cb9d0dae7c528807f5203567bc314348d55b',
  proofHead: '706991ecdb53b51395ac1372cd085da151bb6278097839df4b6db25ce8862c89',
  publicKey: 'cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373',
  tamperedReceiptId: '89df5798160c5a6e4ba253123d1234583b6c3d5fc6850c60240c4d4e4c13de02',
  tamperedEffectRoot: '46d68249cef246ef67a02c987cba1110c76e96c9f28c463cfaf480b5fb2f55f7',
  /* docs/wasm/sample-bound.aegis.json, generated with target/debug/qat
   * aegis run --auth-kind wag-token --auth-digest <sha256 of a fake token file>
   * --auth-action-id action-lens --auth-issuer issuer-lens. */
  boundReceiptId: '2deeddba917074711d60f102db89945f86104103b2067c9562055d94e30cdde5',
  boundDigest: 'f6236c236f2febcf9ece17840e72751282dcef9cb2ea5e23229a802b005dd61c',
  boundProofHead: 'abb4bc35123fa3a5174d0a12f5f259704ff6914e8f0440c237c5dfaaa041b057'
};

const RUST_CHECK_IDS = ['proof', 'ledger-public-key', 'schemas', 'receipt-id', 'tree-roots', 'effect-diff', 'policy-hash', 'policy-verdict', 'effect-root', 'effect-nodes', 'transaction-node', 'decision-node', 'ledger-anchors', 'commit-consistency'];
const JS_CHECK_IDS = ['proof', 'ledger-public-key', 'schemas', 'receipt-id', 'tree-roots', 'effect-diff', 'effect-facts', 'policy-hash', 'policy-verdict', 'effect-root', 'effect-nodes', 'transaction-node', 'decision-node', 'ledger-anchors', 'commit-consistency'];
const BOUND_JS_CHECK_IDS = JS_CHECK_IDS.concat(['authorization-binding']);
const TAMPER_FAILURES = {
  preview: ['receipt-id', 'effect-root', 'effect-nodes', 'transaction-node'],
  verdict: ['receipt-id', 'policy-verdict', 'transaction-node', 'decision-node', 'commit-consistency'],
  effect: ['receipt-id', 'effect-diff', 'effect-facts', 'effect-root', 'effect-nodes', 'transaction-node'],
  tree: ['tree-roots', 'effect-diff', 'effect-facts'],
  policy: ['receipt-id', 'policy-hash', 'transaction-node'],
  commit: ['receipt-id', 'transaction-node', 'commit-consistency'],
  ledger: ['proof', 'decision-node']
};

const clone = (value) => JSON.parse(JSON.stringify(value));
const failIds = (report) => report.checks.filter((check) => !check.ok).map((check) => check.id);
const sameCanonical = (left, right) => A.canonicalJson(left) === A.canonicalJson(right);
const flipDigest = (value) => (value.charAt(0) === '0' ? '1' : '0') + value.slice(1);

async function runProof(bundle) {
  return shim.run(WASM_BYTES, JSON.stringify(bundle.proof));
}

async function verify(bundle, options) {
  const run = await runProof(bundle);
  const report = await A.verifyBundle(bundle, Object.assign({ wasm: run }, options || {}));
  return { run, report };
}

function effect(kind, filePath, bytes) {
  return { kind, path: filePath, before: null, after: null, bytes_changed: bytes, allowed: false, reasons: [] };
}

function execution(code, timedOut) {
  return {
    exit_code: code === undefined ? null : code,
    timed_out: timedOut === true,
    duration_ms: 1,
    stdout_sha256: '',
    stderr_sha256: '',
    stdout_bytes: 0,
    stderr_bytes: 0,
    sandbox_denials: []
  };
}

function tree(files) {
  return {
    schema: A.TREE_SCHEMA,
    file_count: files.length,
    total_bytes: files.reduce((sum, entry) => sum + entry.size, 0),
    files
  };
}

function entry(filePath, size, sha, blake3) {
  return { path: filePath, size, sha256: sha, blake3: blake3 };
}

/* ------------------------------------------------------------------ */
/* 1. Canonical JSON + WebCrypto                                       */
/* ------------------------------------------------------------------ */

section('1. Canonical JSON and WebCrypto SHA-256');

await test('canonical JSON reproduces the vectors from crates/qat-ledger/src/canonical.rs', async () => {
  const nested = { z: 1, a: { y: [3, { b: 2, a: 1 }], x: 'line\nbreak' } };
  assert.equal(A.canonicalJson(nested), '{"a":{"x":"line\\nbreak","y":[3,{"a":1,"b":2}]},"z":1}');

  const stringValue = 'quote" slash\\ tab\t ctrl\u0001 unicode\u00e9';
  assert.equal(
    A.canonicalJson(stringValue),
    '"quote\\" slash\\\\ tab\\t ctrl\\u0001 unicode\u00e9"'
  );

  assert.equal(A.canonicalJson('\b\f\r'), '"\\b\\f\\r"');
  assert.equal(A.canonicalJson({ b: 1, a: [true, false, null, -0, 1.5] }), '{"a":[true,false,null,0,1.5],"b":1}');
  assert.equal(A.canonicalJson({}), '{}');
  assert.equal(A.canonicalJson([]), '[]');
});

await test('canonical JSON sorts object keys by Unicode code point, not UTF-16 code unit', async () => {
  const value = { '\u{1F600}': 1, '\uE000': 2, a: 3, '\u00e9': 4 };
  assert.equal(A.canonicalJson(value), '{"a":3,"\u00e9":4,"\uE000":2,"\u{1F600}":1}');
  assert.ok(A.compareCodePoints('a', '\u00e9') < 0);
  assert.ok(A.compareCodePoints('\uE000', '\u{1F600}') < 0);
  assert.ok(A.compareCodePoints('\u{1F600}', '\uE000') > 0);
});

await test('canonical JSON is insensitive to insertion order at every level', async () => {
  function reverseKeys(value) {
    if (Array.isArray(value)) { return value.map(reverseKeys); }
    if (value && typeof value === 'object') {
      const out = {};
      for (const key of Object.keys(value).reverse()) { out[key] = reverseKeys(value[key]); }
      return out;
    }
    return value;
  }
  assert.equal(A.canonicalJson(reverseKeys(CLEAN)), A.canonicalJson(CLEAN));
  assert.equal(A.canonicalJson(reverseKeys(CLEAN.receipt)), A.canonicalJson(CLEAN.receipt));
  assert.equal(A.canonicalJson(reverseKeys(CLEAN.proof)), A.canonicalJson(CLEAN.proof));
});

await test('SHA-256 vectors and domain separation agree with Rust/WASM conventions', async () => {
  assert.equal(await A.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(await A.sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(
    await A.sha256Prefixed('qat-aegis/policy/v1', '{"a":1}'),
    await A.sha256Hex('qat-aegis/policy/v1\n{"a":1}')
  );
  assert.deepEqual(A.DOMAINS, {
    receipt: 'qat-aegis/receipt/v1',
    policy: 'qat-aegis/policy/v1',
    tree: 'qat-aegis/tree/v1',
    effects: 'qat-aegis/effects/v1'
  });
});

/* ------------------------------------------------------------------ */
/* 2. Sample roots, diff, policy, commit                               */
/* ------------------------------------------------------------------ */

section('2. Recomputed commitments against the Rust-produced sample');

await test('receipt id, policy hash, tree roots and effect root equal the values Rust produced', async () => {
  assert.equal(await A.receiptId(CLEAN.receipt), EXP.receiptId);
  assert.equal(CLEAN.receipt.id, EXP.receiptId);
  assert.equal(await A.policyHash(CLEAN.receipt.policy), EXP.policyHash);
  assert.equal(CLEAN.receipt.policy_hash, EXP.policyHash);
  assert.equal(await A.treeRoot(CLEAN.tree_before), EXP.beforeRoot);
  assert.equal(CLEAN.receipt.before_root, EXP.beforeRoot);
  assert.equal(await A.treeRoot(CLEAN.tree_after), EXP.afterRoot);
  assert.equal(CLEAN.receipt.after_root, EXP.afterRoot);
  assert.equal(await A.effectRoot(CLEAN.receipt.effects), EXP.effectRoot);
  assert.equal(CLEAN.receipt.effect_root, EXP.effectRoot);

  // The optional authorization binding enters the receipt preimage exactly
  // when present. The unbound sample serializes as before (no extra key).
  assert.equal(Object.prototype.hasOwnProperty.call(A.receiptForWire(CLEAN.receipt, false), 'authorization'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(A.receiptForWire(CLEAN.receipt, true), 'authorization'), false);
  const boundWire = A.receiptForWire(BOUND.receipt, false);
  assert.deepEqual(Object.keys(boundWire.authorization), ['schema', 'kind', 'algorithm', 'digest', 'action_id', 'issuer']);
  assert.deepEqual(boundWire.authorization, BOUND.receipt.authorization);
  assert.equal(await A.receiptId(BOUND.receipt), EXP.boundReceiptId);
  assert.equal(BOUND.receipt.id, EXP.boundReceiptId);
  // action_id and issuer are omitted when absent or null, as serde does.
  const noMeta = clone(BOUND.receipt);
  delete noMeta.authorization.action_id;
  delete noMeta.authorization.issuer;
  assert.deepEqual(A.receiptForWire(noMeta, false).authorization, {
    schema: 'qat-aegis.authorization-binding/1',
    kind: 'wag-token',
    algorithm: 'sha-256',
    digest: EXP.boundDigest
  });
  const issuerNull = clone(BOUND.receipt);
  issuerNull.authorization.issuer = null;
  assert.deepEqual(Object.keys(A.receiptForWire(issuerNull, false).authorization), ['schema', 'kind', 'algorithm', 'digest', 'action_id']);
  const unboundNull = clone(CLEAN.receipt);
  unboundNull.authorization = null;
  assert.equal(Object.prototype.hasOwnProperty.call(A.receiptForWire(unboundNull, false), 'authorization'), false);
});

await test('roots are stable when JSON object keys are reordered', async () => {
  function reverseKeys(value) {
    if (Array.isArray(value)) { return value.map(reverseKeys); }
    if (value && typeof value === 'object') {
      const out = {};
      for (const key of Object.keys(value).reverse()) { out[key] = reverseKeys(value[key]); }
      return out;
    }
    return value;
  }
  const receipt = reverseKeys(CLEAN.receipt);
  assert.equal(await A.receiptId(receipt), EXP.receiptId);
  assert.equal(await A.policyHash(reverseKeys(CLEAN.receipt.policy)), EXP.policyHash);
  assert.equal(await A.treeRoot(reverseKeys(CLEAN.tree_before)), EXP.beforeRoot);
  assert.equal(await A.treeRoot(reverseKeys(CLEAN.tree_after)), EXP.afterRoot);
  assert.equal(await A.effectRoot(reverseKeys(CLEAN.receipt.effects)), EXP.effectRoot);
});

await test('tree diff recomputes the sample effects exactly (kind, path, before/after digests, bytes_changed)', async () => {
  const diff = A.treeDiff(CLEAN.tree_before, CLEAN.tree_after);
  assert.equal(diff.length, 2);
  assert.equal(diff.length, CLEAN.receipt.effects.length);
  for (let i = 0; i < diff.length; i++) {
    const observed = diff[i];
    const signed = CLEAN.receipt.effects[i];
    assert.equal(observed.kind, signed.kind);
    assert.equal(observed.path, signed.path);
    assert.equal(observed.bytes_changed, signed.bytes_changed);
    assert.ok(sameCanonical(observed.before, signed.before), 'before digest differs at ' + i);
    assert.ok(sameCanonical(observed.after, signed.after), 'after digest differs at ' + i);
  }
  // Rust produced: created docs/new.md (21 bytes), modified src/lib.rs (57 bytes).
  assert.deepEqual(diff.map((item) => [item.kind, item.path, item.bytes_changed]), [
    ['created', 'docs/new.md', 21],
    ['modified', 'src/lib.rs', 57]
  ]);
  const facts = A.effectFacts(CLEAN.receipt.effects, CLEAN.tree_before, CLEAN.tree_after);
  assert.equal(facts.ok, true, facts.problems.join('; '));
});

await test('tree diff follows the create/modify/delete rules and sorts by path', async () => {
  const before = tree([
    entry('README.md', 10, 'a'.repeat(64), 'b'.repeat(64)),
    entry('src/lib.rs', 30, 'c'.repeat(64), 'd'.repeat(64)),
    entry('src/old.rs', 9, 'e'.repeat(64), 'f'.repeat(64))
  ]);
  const after = tree([
    entry('src/lib.rs', 57, '1'.repeat(64), '2'.repeat(64)),
    entry('src/new.rs', 12, '3'.repeat(64), '4'.repeat(64))
  ]);
  const diff = A.treeDiff(before, after);
  assert.deepEqual(diff.map((item) => [item.kind, item.path]), [
    ['deleted', 'README.md'],
    ['modified', 'src/lib.rs'],
    ['created', 'src/new.rs'],
    ['deleted', 'src/old.rs']
  ]);
  assert.equal(diff[0].bytes_changed, 0);
  assert.equal(diff[0].after, null);
  assert.equal(diff[1].bytes_changed, 57);
  assert.deepEqual(diff[1].after, { sha256: '1'.repeat(64), blake3: '2'.repeat(64), bytes: 57 });
  assert.equal(diff[2].before, null);
  assert.equal(diff[2].bytes_changed, 12);
  assert.equal(diff[3].bytes_changed, 0);
  // A same-sha256 entry is unchanged even when other fields differ (Rust compares sha256 only).
  const sameHashAfter = tree([entry('README.md', 99, 'a'.repeat(64), '9'.repeat(64)), entry('src/lib.rs', 57, '1'.repeat(64), '2'.repeat(64)), entry('src/new.rs', 12, '3'.repeat(64), '4'.repeat(64))]);
  const sameHashDiff = A.treeDiff(before, sameHashAfter);
  assert.deepEqual(sameHashDiff.map((item) => item.path), ['src/lib.rs', 'src/new.rs', 'src/old.rs']);
});

await test('effect facts reject a receipt whose byte count or digest disagrees with the trees', async () => {
  const badBytes = clone(CLEAN.receipt.effects);
  badBytes[1].bytes_changed = 56;
  const bytesFacts = A.effectFacts(badBytes, CLEAN.tree_before, CLEAN.tree_after);
  assert.equal(bytesFacts.ok, false);
  assert.ok(bytesFacts.problems.some((problem) => problem.includes('bytes_changed')));

  const badDigest = clone(CLEAN.receipt.effects);
  badDigest[1].after.sha256 = '0'.repeat(64);
  const digestFacts = A.effectFacts(badDigest, CLEAN.tree_before, CLEAN.tree_after);
  assert.equal(digestFacts.ok, false);
  assert.ok(digestFacts.problems.some((problem) => problem.includes('after digest')));

  const badKind = clone(CLEAN.receipt.effects);
  badKind[0].before = CLEAN.receipt.effects[1].before;
  const kindFacts = A.effectFacts(badKind, CLEAN.tree_before, CLEAN.tree_after);
  assert.equal(kindFacts.ok, false);
});

await test('glob matching mirrors crates/qat-aegis/src/glob.rs', async () => {
  const m = (pattern, value, options) => A.matchesGlob(pattern, value, options);
  assert.equal(m('src/*.rs', 'src/lib.rs'), true);
  assert.equal(m('src/*.rs', 'src/nested/lib.rs'), false);
  assert.equal(m('src/?.rs', 'src/a.rs'), true);
  assert.equal(m('src/?.rs', 'src/ab.rs'), false);
  assert.equal(m('**/.env', '.env'), true);
  assert.equal(m('**/.env', 'apps/web/.env'), true);
  assert.equal(m('src/**', 'src/a.rs'), true);
  assert.equal(m('src/**', 'src/deep/a.rs'), true);
  assert.equal(m('**/target/**', 'target/debug/x'), true);
  assert.equal(m('**/target/**', 'a/target/debug/x'), true);
  assert.equal(m('**/target/**', 'src/targetfile/x'), false);
  assert.equal(m('**/*.pem', 'certs/server.pem'), true);
  assert.equal(m('**/.env.*', 'apps/api/.env.local'), true);
  assert.equal(m('**/.env.*', 'apps/api/.env'), false);
  assert.equal(m('src/**', 'src\\main.rs'), true);
  assert.equal(m('src/*', 'src/a/b'), false);
  assert.equal(m('README.md', './README.md'), true);
  // Windows ASCII folding is opt-in and matches the Rust matcher on Windows.
  assert.equal(m('src/**', 'SRC/lib.rs'), false);
  assert.equal(m('src/**', 'SRC/lib.rs', { caseInsensitive: true }), true);
  assert.equal(m('README.md', 'README.MD'), false);
  assert.equal(m('README.md', 'README.MD', { caseInsensitive: true }), true);
  assert.equal(m('src/**', '../src/lib.rs'), false);
  assert.equal(m('src/**', '/src/lib.rs'), false);
});

await test('policy verdict on the sample agrees with the signed decision (both case modes)', async () => {
  for (const caseInsensitive of [false, true]) {
    const result = A.evaluateEffects(CLEAN.receipt.policy, CLEAN.receipt.effects, CLEAN.receipt.execution, { caseInsensitive });
    assert.deepEqual(result.decision, { outcome: 'allow', reasons: [] });
    assert.deepEqual(result.decision, CLEAN.receipt.decision);
    assert.equal(result.effects.length, CLEAN.receipt.effects.length);
    for (let i = 0; i < result.effects.length; i++) {
      assert.equal(result.effects[i].allowed, CLEAN.receipt.effects[i].allowed);
      assert.deepEqual(result.effects[i].reasons, CLEAN.receipt.effects[i].reasons);
    }
  }
});

await test('policy reason codes, order and short-circuits mirror evaluate_effects', async () => {
  const policy = clone(CLEAN.receipt.policy);
  const allowedEffect = (kind, filePath, bytes) => effect(kind, filePath, bytes);

  // Outside allow_write.
  let result = A.evaluateEffects(policy, [allowedEffect('modified', 'Cargo.toml', 10)], execution(0));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['write_not_allowed'] });
  assert.deepEqual(result.effects[0].reasons, ['write_not_allowed']);
  assert.equal(result.effects[0].allowed, false);

  // deny_write wins even when allow_write is "**".
  const wide = clone(policy);
  wide.allow_write = ['**'];
  result = A.evaluateEffects(wide, [allowedEffect('created', 'src/.env', 10)], execution(0));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['denied_path'] });
  assert.deepEqual(result.effects[0].reasons, ['denied_path']);

  // Delete needs allow_delete and a write grant.
  result = A.evaluateEffects(policy, [allowedEffect('deleted', 'src/old.rs', 0)], execution(0));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['delete_not_allowed'] });
  result = A.evaluateEffects(policy, [allowedEffect('deleted', 'Cargo.toml', 0)], execution(0));
  assert.deepEqual(result.effects[0].reasons, ['write_not_allowed', 'delete_not_allowed']);
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['write_not_allowed', 'delete_not_allowed'] });
  const permissive = clone(policy);
  permissive.allow_delete = true;
  result = A.evaluateEffects(permissive, [allowedEffect('deleted', 'src/old.rs', 0)], execution(0));
  assert.deepEqual(result.decision, { outcome: 'allow', reasons: [] });

  // Global limits + non-zero exit, in that order (receipt.rs test).
  const tight = clone(policy);
  tight.max_files_changed = 1;
  tight.max_bytes_changed = 5;
  result = A.evaluateEffects(tight, [allowedEffect('modified', 'src/a.rs', 4), allowedEffect('modified', 'src/b.rs', 4)], execution(1, false));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['max_files_changed_exceeded', 'max_bytes_changed_exceeded', 'command_exited_nonzero'] });

  // Timeout wins over the exit-code branch.
  result = A.evaluateEffects(policy, [allowedEffect('modified', 'src/lib.rs', 4)], execution(0, true));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['execution_timed_out'] });

  // No exit code and commit_only_on_success => command_not_successful.
  result = A.evaluateEffects(policy, [allowedEffect('modified', 'src/lib.rs', 4)], execution(null, false));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['command_not_successful'] });

  // commit_only_on_success = false ignores a failed command for the verdict.
  const lenient = clone(policy);
  lenient.commit_only_on_success = false;
  result = A.evaluateEffects(lenient, [allowedEffect('modified', 'src/lib.rs', 4)], execution(1, false));
  assert.deepEqual(result.decision, { outcome: 'allow', reasons: [] });
  result = A.evaluateEffects(lenient, [allowedEffect('modified', 'src/lib.rs', 4)], execution(0, true));
  assert.deepEqual(result.decision, { outcome: 'block', reasons: ['execution_timed_out'] });

  // Decision reasons are unique; effect reasons first, then global reasons.
  result = A.evaluateEffects(policy, [allowedEffect('modified', 'Cargo.toml', 1), allowedEffect('modified', 'src/a.rs', 1)], execution(0));
  assert.deepEqual(result.decision.reasons, ['write_not_allowed']);
  assert.equal(result.decision.reasons.length, new Set(result.decision.reasons).size);
});

await test('policy verdict does not mutate the signed effects array', async () => {
  const before = clone(CLEAN.receipt.effects);
  const result = A.evaluateEffects(CLEAN.receipt.policy, CLEAN.receipt.effects, CLEAN.receipt.execution, { caseInsensitive: true });
  assert.deepEqual(CLEAN.receipt.effects, before);
  assert.notEqual(result.effects, CLEAN.receipt.effects);
});

await test('commit consistency mirrors verify_commit_record for the sample and synthetic edge cases', async () => {
  assert.equal(A.verifyCommitConsistency(CLEAN.receipt).ok, true);

  const base = clone(CLEAN.receipt);

  // committed requirements
  let r = clone(base); r.commit.post_matches_after = false;
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  assert.ok(A.verifyCommitConsistency(r).problems.some((p) => p.includes('post-commit tree')));

  r = clone(base); r.commit.post_root = base.before_root;
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  assert.ok(A.verifyCommitConsistency(r).problems.some((p) => p.includes('post root')));

  r = clone(base); r.commit.files_written = 1;
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  assert.ok(A.verifyCommitConsistency(r).problems.some((p) => p.includes('file counts')));

  r = clone(base); r.commit.error = 'boom';
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  assert.ok(A.verifyCommitConsistency(r).problems.some((p) => p.includes('carries an error')));

  // failed requires an error, and only when requested + allowed
  r = clone(base); r.commit.status = 'failed'; r.commit.error = 'disk full'; delete r.commit.post_root; delete r.commit.post_matches_after;
  assert.equal(A.verifyCommitConsistency(r).ok, true);
  r = clone(base); r.commit.status = 'failed'; delete r.commit.post_root; delete r.commit.post_matches_after;
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  r = clone(base); r.commit.status = 'failed'; r.commit.error = 'disk full'; delete r.commit.post_root; delete r.commit.post_matches_after; r.commit.requested = false;
  assert.equal(A.verifyCommitConsistency(r).ok, false);

  // non-committing states require zero counts and no output
  r = clone(base); r.commit = { requested: false, status: 'dry_run', files_written: 1, files_deleted: 0 };
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  r = clone(base); r.commit = { requested: false, status: 'dry_run', files_written: 0, files_deleted: 0 };
  assert.equal(A.verifyCommitConsistency(r).ok, true);
  r = clone(base); r.commit = { requested: false, status: 'dry_run', files_written: 0, files_deleted: 0, post_root: base.after_root };
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  r = clone(base); r.commit = { requested: true, status: 'rolled_back', files_written: 0, files_deleted: 0 }; r.decision = { outcome: 'block', reasons: ['write_not_allowed'] }; r.effects[0].allowed = false; r.effects[0].reasons = ['write_not_allowed'];
  assert.equal(A.verifyCommitConsistency(r).ok, true);
  r = clone(base); r.commit = { requested: false, status: 'blocked', files_written: 0, files_deleted: 0 }; r.decision = { outcome: 'block', reasons: ['write_not_allowed'] };
  assert.equal(A.verifyCommitConsistency(r).ok, true);

  // illegal (requested, verdict, status) combinations
  r = clone(base); r.commit = { requested: false, status: 'blocked', files_written: 0, files_deleted: 0 };
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  r = clone(base); r.commit = { requested: true, status: 'dry_run', files_written: 0, files_deleted: 0 };
  assert.equal(A.verifyCommitConsistency(r).ok, false);
  r = clone(base); r.commit = { requested: false, status: 'rolled_back', files_written: 0, files_deleted: 0 }; r.decision = { outcome: 'block', reasons: ['write_not_allowed'] };
  assert.equal(A.verifyCommitConsistency(r).ok, false);
});

/* ------------------------------------------------------------------ */
/* 3. Workspace / sample-file sanity                                   */
/* ------------------------------------------------------------------ */

section('3. Rust sample artifacts on disk');

const DIST = path.join(ROOT, 'dist', 'aegis-demo-run3');
const DIST_WORKSPACE = path.join(DIST, 'workspace');
const DIST_ALLOWED = path.join(DIST, 'allowed.aegis.json');
const DIST_BLOCKED = path.join(DIST, 'blocked.aegis.json');
const DIST_PROOF = path.join(DIST, 'allowed.qat-proof');

if (fs.existsSync(DIST_ALLOWED)) {
  await test('docs/wasm/sample.aegis.json is byte-identical to dist/aegis-demo-run3/allowed.aegis.json', async () => {
    assert.equal(CLEAN_TEXT, fs.readFileSync(DIST_ALLOWED, 'utf8'));
  });
} else {
  skip('docs/wasm/sample.aegis.json vs dist copy', 'dist/aegis-demo-run3 is not present in this checkout');
}

if (fs.existsSync(DIST_WORKSPACE)) {
  await test('sample sanity: tree_after digests match the real demo workspace and the untruncated previews', async () => {
    for (const item of CLEAN.tree_after.files) {
      const full = path.join(DIST_WORKSPACE, item.path);
      assert.ok(fs.existsSync(full), 'workspace is missing ' + item.path);
      const bytes = fs.readFileSync(full);
      assert.equal(bytes.length, item.size, 'size mismatch for ' + item.path);
      assert.equal(await A.sha256BytesHex(bytes), item.sha256, 'sha256 mismatch for ' + item.path);
    }
    // This sample's previews are shorter than preview_bytes so each preview is the whole file.
    // That is a property of this sample, not a general rule: previews may be truncated/binary.
    for (const item of CLEAN.receipt.effects) {
      if (typeof item.preview_before === 'string' && item.before) {
        assert.equal(new TextEncoder().encode(item.preview_before).length, item.before.bytes);
        assert.equal(await A.sha256Hex(item.preview_before), item.before.sha256, 'before preview hash for ' + item.path);
      }
      if (typeof item.preview_after === 'string' && item.after) {
        assert.equal(new TextEncoder().encode(item.preview_after).length, item.after.bytes);
        assert.equal(await A.sha256Hex(item.preview_after), item.after.sha256, 'after preview hash for ' + item.path);
      }
    }
    assert.ok(!fs.existsSync(path.join(DIST_WORKSPACE, '.env')) || !CLEAN.tree_after.files.some((item) => item.path === '.env'), '.env must be excluded from the manifest');
  });
} else {
  skip('sample sanity against the demo workspace', 'dist/aegis-demo-run3/workspace is not present');
}

await test('docs/wasm/sample-tampered.aegis.json is exactly applyTamper(clean, "preview") and differs only in a preview', async () => {
  const expectedText = JSON.stringify(A.applyTamper(CLEAN, 'preview').bundle, null, 2) + '\n';
  assert.equal(TAMPERED_TEXT, expectedText);
  assert.ok(TAMPERED.receipt.effects[1].preview_after.includes('// forged in memory — this line was never signed'));
  assert.equal(TAMPERED.receipt.effects[1].preview_after, CLEAN.receipt.effects[1].preview_after + '// forged in memory — this line was never signed');
  assert.ok(sameCanonical(TAMPERED.proof, CLEAN.proof), 'the embedded Sijill proof must stay authentic in the tampered twin');
  assert.equal(TAMPERED.receipt.id, CLEAN.receipt.id);
  assert.equal(TAMPERED.receipt.effect_root, CLEAN.receipt.effect_root);
  const a = clone(CLEAN);
  a.receipt.effects[1].preview_after = TAMPERED.receipt.effects[1].preview_after;
  assert.ok(sameCanonical(a, TAMPERED), 'the tampered twin differs from clean in exactly one preview string');
  assert.equal(await A.receiptId(TAMPERED.receipt), EXP.tamperedReceiptId);
  assert.equal(await A.effectRoot(TAMPERED.receipt.effects), EXP.tamperedEffectRoot);
});

/* ------------------------------------------------------------------ */
/* 4. WASM verifier through the shim                                   */
/* ------------------------------------------------------------------ */

section('4. qat_verify.wasm through docs/wasm/verify_shim.js');

await test('WASM shim accepts the clean Sijill proof (4 records, 8/8 ledger checks)', async () => {
  const run = await runProof(CLEAN);
  assert.equal(run.exitCode, 0);
  assert.equal(run.report.ok, true);
  assert.equal(run.report.verdict, 'valid');
  assert.equal(run.report.records, 4);
  assert.equal(run.report.head, EXP.proofHead);
  assert.equal(run.report.ledger_public_key, EXP.publicKey);
  assert.equal(run.report.format, 'qat-sijill/1');
  assert.equal(run.wasmBytes, WASM_BYTES.length);
  assert.ok(run.wasmBytes > 100000);
  assert.ok(Number.isFinite(run.ms) && run.ms >= 0);
  assert.equal(run.report.checks.length, 8);
  assert.ok(run.report.checks.every((check) => check.ok === true));
  assert.equal(run.report.record_reports.length, 4);
  assert.ok(run.report.record_reports.every((record) => record.status === 'ok' && record.flags.length === 0));
  assert.deepEqual(run.report.record_reports.map((record) => record.position), [1, 2, 3, 4]);
  assert.deepEqual(run.report.flagged_records, []);
  const normalised = await shim.verify(WASM_BYTES, JSON.stringify(CLEAN.proof));
  assert.equal(normalised.ok, true);
});

await test('WASM shim rejects a forged ledger proof and reports the forged record', async () => {
  const forged = A.applyTamper(CLEAN, 'ledger');
  const run = await shim.run(WASM_BYTES, JSON.stringify(forged.bundle.proof));
  assert.equal(run.exitCode, 1);
  assert.equal(run.report.ok, false);
  assert.equal(run.report.verdict, 'invalid');
  assert.equal(run.report.verified, false);
  assert.equal(run.report.first_invalid.position, 4);
  assert.equal(run.report.first_invalid.record_type, 'node');
  assert.equal(run.report.first_invalid.id, EXP.proofHead);
  assert.ok(run.report.first_invalid.reason.includes('BLAKE3 digest does not match'));
  const flagged = run.report.record_reports.find((record) => record.position === 4);
  assert.ok(flagged, 'record #4 should be present');
  assert.equal(flagged.status, 'flagged');
  assert.deepEqual(flagged.flags.slice().sort(), ['content-blake3', 'content-sha256', 'signature']);
  assert.ok(run.report.flagged_records.includes(4));
  assert.ok(run.report.errors.length > 0);
});

await test('WASM shim turns malformed input into an error report instead of throwing', async () => {
  const run = await shim.run(WASM_BYTES, '{"format":');
  assert.equal(run.exitCode, 1);
  assert.equal(run.report.ok, false);
  assert.equal(run.report.verdict, 'error');
  assert.ok(String(run.report.error).includes('cannot parse'));
});

if (fs.existsSync(DIST_PROOF)) {
  await test('the embedded proof equals the standalone allowed.qat-proof and verifies on its own', async () => {
    const standalone = JSON.parse(fs.readFileSync(DIST_PROOF, 'utf8'));
    assert.ok(sameCanonical(standalone, CLEAN.proof));
    const run = await shim.run(WASM_BYTES, fs.readFileSync(DIST_PROOF, 'utf8'));
    assert.equal(run.report.ok, true);
    assert.equal(run.report.head, EXP.proofHead);
  });
} else {
  skip('embedded proof vs standalone .qat-proof', 'dist/aegis-demo-run3/allowed.qat-proof is not present');
}

/* ------------------------------------------------------------------ */
/* 5. End-to-end JS verification                                       */
/* ------------------------------------------------------------------ */

section('5. Independent verification end to end');

await test('clean sample: both witnesses agree; 15 checks pass; the report carries Rust check ids', async () => {
  const { run, report } = await verify(CLEAN);
  assert.equal(report.valid, true);
  assert.equal(report.ledgerValid, true);
  assert.equal(report.recomputedValid, true);
  assert.equal(report.mode, 'self-consistent');
  assert.deepEqual(report.issues, []);
  assert.deepEqual(report.checks.map((check) => check.id), JS_CHECK_IDS);
  assert.ok(report.checks.every((check) => check.ok === true && check.layer && check.title));
  assert.equal(report.checks.length, 15);
  assert.deepEqual(report.jsChecks, { passed: 14, total: 14 });
  for (const id of RUST_CHECK_IDS) {
    assert.ok(report.checks.some((check) => check.id === id), 'missing Rust-aligned check ' + id);
  }
  assert.equal(report.wasm.ok, true);
  assert.equal(report.wasm.ran, true);
  assert.equal(report.wasm.records, 4);
  assert.equal(report.wasm.checksPassed, 8);
  assert.equal(report.wasm.checksTotal, 8);
  assert.equal(report.wasm.recordsPassed, 4);
  assert.equal(report.wasm.recordsTotal, 4);
  assert.equal(report.wasm.head, EXP.proofHead);
  assert.equal(report.wasm.key, EXP.publicKey);
  assert.equal(run.exitCode, 0);
  assert.deepEqual(report.derived.receiptId, { recorded: EXP.receiptId, computed: EXP.receiptId, ok: true });
  assert.deepEqual(report.derived.policyHash, { recorded: EXP.policyHash, computed: EXP.policyHash, ok: true });
  assert.deepEqual(report.derived.effectRoot, { recorded: EXP.effectRoot, computed: EXP.effectRoot, ok: true });
  assert.equal(report.derived.treeBefore.root, EXP.beforeRoot);
  assert.equal(report.derived.treeAfter.root, EXP.afterRoot);
  assert.equal(report.derived.treeBefore.fileCount, 4);
  assert.equal(report.derived.treeAfter.fileCount, 5);
  assert.equal(report.derived.caseInsensitive, true, 'sample confinement records a Windows backend');
  assert.deepEqual(report.derived.decision.recomputed, { outcome: 'allow', reasons: [] });
  assert.equal(report.derived.commit.ok, true);
  assert.equal(report.derived.diff.length, 2);
  const severity = await verify(CLEAN, { expectedPublicKey: EXP.publicKey });
  assert.equal(severity.report.valid, true);
  assert.equal(severity.report.mode, 'pinned');

  // The unbound sample keeps its original check set and schema detail.
  assert.equal(report.checks.some((check) => check.id === 'authorization-binding'), false);
  assert.ok(!report.checks.find((check) => check.id === 'schemas').detail.includes('authorization'));

  // The bound sample adds exactly one check. Its binding is signed into the
  // receipt id and transaction node; the check reports a hash commitment only.
  const bound = await verify(BOUND);
  assert.equal(bound.run.exitCode, 0);
  assert.equal(bound.report.valid, true);
  assert.equal(bound.report.ledgerValid, true);
  assert.equal(bound.report.recomputedValid, true);
  assert.deepEqual(bound.report.issues, []);
  assert.deepEqual(bound.report.checks.map((check) => check.id), BOUND_JS_CHECK_IDS);
  assert.equal(bound.report.checks.length, 16);
  assert.deepEqual(bound.report.jsChecks, { passed: 15, total: 15 });
  assert.equal(bound.report.wasm.ok, true);
  assert.deepEqual(bound.report.derived.receiptId, { recorded: EXP.boundReceiptId, computed: EXP.boundReceiptId, ok: true });
  assert.equal(bound.report.derived.authorization.present, true);
  assert.equal(bound.report.derived.authorization.checked, true);
  assert.equal(bound.report.derived.authorization.ok, true);
  assert.deepEqual(bound.report.derived.authorization.binding, BOUND.receipt.authorization);
  const boundCheck = bound.report.checks.find((check) => check.id === 'authorization-binding');
  assert.equal(boundCheck.ok, true);
  assert.equal(boundCheck.layer, 'binding');
  assert.ok(boundCheck.title.includes('Authorization binding'));
  assert.ok(boundCheck.detail.includes('kind=wag-token'));
  assert.ok(boundCheck.detail.includes('algorithm=sha-256'));
  assert.ok(boundCheck.detail.includes('digest=' + EXP.boundDigest));
  assert.ok(boundCheck.detail.includes('hash binding only; the token or passport itself is not validated'));
  assert.ok(boundCheck.detail.includes('action_id="action-lens"'));
  assert.ok(boundCheck.detail.includes('issuer="issuer-lens"'));
  assert.ok(bound.report.checks.find((check) => check.id === 'schemas').detail.includes('authorization binding present (kind wag-token, algorithm sha-256)'));
  for (const id of ['receipt-id', 'effect-nodes', 'transaction-node', 'decision-node']) {
    assert.equal(bound.report.checks.find((check) => check.id === id).ok, true, 'bound sample: ' + id);
  }

  // Strict expectations mirror `qat aegis verify --require-auth-binding
  // --expect-auth-kind --expect-auth-digest`.
  const strictBound = await verify(BOUND, {
    requireAuthorizationBinding: true,
    expectedAuthorizationKind: ' WAG-TOKEN ',
    expectedAuthorizationDigest: ' ' + EXP.boundDigest.toUpperCase() + ' '
  });
  assert.equal(strictBound.report.valid, true);
  assert.ok(strictBound.report.checks.find((check) => check.id === 'authorization-binding').detail.includes('matches the expected kind/digest'));
  const wrongKind = await verify(BOUND, { expectedAuthorizationKind: 'agent-passport' });
  assert.equal(wrongKind.report.valid, false);
  assert.deepEqual(failIds(wrongKind.report), ['authorization-binding']);
  assert.ok(wrongKind.report.checks.find((check) => check.id === 'authorization-binding').detail.includes('kind is "wag-token" but "agent-passport" was expected'));
  const wrongDigest = await verify(BOUND, { expectedAuthorizationDigest: '11'.repeat(32) });
  assert.equal(wrongDigest.report.valid, false);
  assert.deepEqual(failIds(wrongDigest.report), ['authorization-binding']);
  assert.ok(wrongDigest.report.checks.find((check) => check.id === 'authorization-binding').detail.includes('digest is ' + EXP.boundDigest + ' but ' + '11'.repeat(32) + ' was expected'));
  const missingBinding = await verify(CLEAN, { requireAuthorizationBinding: true });
  assert.equal(missingBinding.report.valid, false);
  assert.equal(missingBinding.report.checks.length, 16);
  assert.deepEqual(failIds(missingBinding.report), ['authorization-binding']);
  assert.ok(missingBinding.report.checks.find((check) => check.id === 'authorization-binding').detail.includes('an authorization binding is required but the receipt carries none'));

  // Invalid binding shapes fail the schemas check and the authorization-binding
  // check, exactly like AuthorizationBinding::validate on the Rust side.
  const invalidBindings = [
    ['schema', (binding) => { binding.schema = 'qat-aegis.authorization-binding/2'; }],
    ['kind', (binding) => { binding.kind = 'bearer-token'; }],
    ['kind case', (binding) => { binding.kind = 'WAG-TOKEN'; }],
    ['algorithm', (binding) => { binding.algorithm = 'sha-512'; }],
    ['digest uppercase', (binding) => { binding.digest = binding.digest.toUpperCase(); }],
    ['digest short', (binding) => { binding.digest = binding.digest.slice(0, 63); }],
    ['digest non-hex', (binding) => { binding.digest = 'g' + binding.digest.slice(1); }],
    ['action_id empty', (binding) => { binding.action_id = '   '; }],
    ['issuer too long', (binding) => { binding.issuer = 'x'.repeat(257); }],
    ['issuer not a string', (binding) => { binding.issuer = 42; }]
  ];
  for (const [label, mutate] of invalidBindings) {
    const candidate = clone(BOUND);
    mutate(candidate.receipt.authorization);
    const result = await verify(candidate);
    assert.equal(result.report.valid, false, 'invalid binding (' + label + ') must be rejected');
    assert.equal(result.report.checks.find((check) => check.id === 'schemas').ok, false, 'invalid binding (' + label + ') must fail schemas');
    assert.equal(result.report.checks.find((check) => check.id === 'authorization-binding').ok, false, 'invalid binding (' + label + ') must fail authorization-binding');
    assert.equal(result.report.checks.find((check) => check.id === 'receipt-id').ok, false, 'invalid binding (' + label + ') must fail receipt-id');
    assert.equal(result.report.checks.find((check) => check.id === 'transaction-node').ok, false, 'invalid binding (' + label + ') must fail transaction-node');
  }

  // A well-formed digest edited after sealing leaves the binding shape valid;
  // the receipt id and transaction-node commitments are what catch it.
  const tamperedBinding = clone(BOUND);
  tamperedBinding.receipt.authorization.digest = flipDigest(tamperedBinding.receipt.authorization.digest);
  const tamperedBindingReport = await verify(tamperedBinding);
  assert.equal(tamperedBindingReport.report.valid, false);
  assert.deepEqual(failIds(tamperedBindingReport.report), ['receipt-id', 'transaction-node']);
  assert.equal(tamperedBindingReport.report.checks.find((check) => check.id === 'schemas').ok, true);
  assert.equal(tamperedBindingReport.report.checks.find((check) => check.id === 'authorization-binding').ok, true, 'shape stays valid; receipt-id and transaction-node catch the edit');
});

await test('tampered twin: the signed proof stays valid, but four JS/binding checks fail', async () => {
  const { run, report } = await verify(TAMPERED);
  assert.equal(run.report.ok, true, 'WASM verifies the untouched embedded proof');
  assert.equal(report.valid, false);
  assert.equal(report.ledgerValid, true);
  assert.equal(report.recomputedValid, false);
  assert.deepEqual(failIds(report), TAMPER_FAILURES.preview);
  assert.equal(report.checks.filter((check) => check.ok).length, 11);
  assert.equal(report.issues.length, 4);
  const check = (id) => report.checks.find((item) => item.id === id);
  assert.ok(check('receipt-id').detail.includes(EXP.receiptId));
  assert.ok(check('receipt-id').detail.includes(EXP.tamperedReceiptId));
  assert.ok(check('effect-root').detail.includes(EXP.tamperedEffectRoot));
  assert.ok(check('effect-nodes').detail.includes('attributes.effect does not equal receipt.effects[1]'));
  assert.ok(check('transaction-node').detail.includes('attributes.receipt is not the exact receipt'));
  assert.equal(report.derived.receiptId.computed, EXP.tamperedReceiptId);
  assert.equal(report.derived.effectRoot.computed, EXP.tamperedEffectRoot);
  assert.equal(report.derived.treeBefore.ok, true);
  assert.equal(report.derived.treeAfter.ok, true);
  assert.equal(report.derived.decision.ok, true, 'the forged preview does not change the policy verdict');
  assert.equal(report.derived.commit.ok, true);
  assert.equal(report.wasm.ok, true);
});

await test('a missing or failed WASM report can never produce a valid verdict', async () => {
  const noWasm = await A.verifyBundle(CLEAN, {});
  assert.equal(noWasm.valid, false);
  assert.equal(noWasm.ledgerValid, false);
  assert.equal(noWasm.recomputedValid, true);
  assert.deepEqual(failIds(noWasm), ['proof']);
  assert.ok(noWasm.checks.find((check) => check.id === 'proof').detail.includes('was not run'));

  const errored = await A.verifyBundle(CLEAN, { wasmError: 'simulated fetch failure' });
  assert.equal(errored.valid, false);
  assert.deepEqual(failIds(errored), ['proof']);
  assert.ok(errored.checks.find((check) => check.id === 'proof').detail.includes('simulated fetch failure'));

  const run = await runProof(CLEAN);
  const withReport = await A.verifyBundle(CLEAN, { wasm: run.report });
  assert.equal(withReport.valid, true, 'a raw qat-verify-report/1 object is also accepted');
});

await test('key pinning adds a binding check and switches the mode to pinned', async () => {
  const good = await verify(CLEAN, { expectedPublicKey: '  ' + EXP.publicKey.toUpperCase() + '  ' });
  assert.equal(good.report.valid, true);
  assert.equal(good.report.mode, 'pinned');
  assert.equal(good.report.expectedPublicKey, EXP.publicKey);
  const pinCheck = good.report.checks.find((check) => check.id === 'key-pin');
  assert.ok(pinCheck);
  assert.equal(pinCheck.ok, true);
  assert.equal(pinCheck.layer, 'binding');
  assert.equal(good.report.jsChecks.passed, 15);

  const wrong = await verify(CLEAN, { expectedPublicKey: '11'.repeat(32) });
  assert.equal(wrong.report.valid, false);
  assert.equal(wrong.report.mode, 'pinned');
  assert.deepEqual(failIds(wrong.report), ['key-pin']);
  assert.equal(wrong.report.ledgerValid, true);
  assert.equal(wrong.report.recomputedValid, false);
  assert.ok(wrong.report.checks.find((check) => check.id === 'key-pin').detail.includes('pinned public key is ' + '11'.repeat(32)));

  const wrongTampered = await verify(TAMPERED, { expectedPublicKey: '11'.repeat(32) });
  assert.deepEqual(failIds(wrongTampered.report), ['key-pin', 'receipt-id', 'effect-root', 'effect-nodes', 'transaction-node']);
});

await test('all seven in-memory forgeries are rejected with the expected checks', async () => {
  const baseBefore = A.canonicalJson(CLEAN);
  for (const kind of A.TAMPER_KINDS) {
    const forged = A.applyTamper(CLEAN, kind);
    assert.equal(A.canonicalJson(CLEAN), baseBefore, 'applyTamper must not mutate the base for ' + kind);
    assert.ok(forged.description.length > 20, 'tamper description for ' + kind);
    const { run, report } = await verify(forged.bundle);
    assert.equal(report.valid, false, kind + ' must be rejected');
    assert.deepEqual(failIds(report), TAMPER_FAILURES[kind], 'failing checks for ' + kind);
    if (kind === 'ledger') {
      assert.equal(run.report.ok, false);
      assert.equal(report.ledgerValid, false);
      assert.equal(report.recomputedValid, false);
      assert.equal(run.report.first_invalid.position, 4);
    } else {
      assert.equal(run.report.ok, true, kind + ' leaves the signed proof authentic');
      assert.equal(report.ledgerValid, true);
      assert.equal(report.recomputedValid, false);
      assert.ok(sameCanonical(forged.bundle.proof, CLEAN.proof), kind + ' must not touch the proof');
    }
    // The tampered bundle is self-consistent enough that the ledger anchors still hold.
    assert.equal(isCheckOk(report, 'ledger-anchors'), true, kind + ' keeps anchors');
  }
});

function isCheckOk(report, id) {
  const check = report.checks.find((item) => item.id === id);
  return !!(check && check.ok);
}

if (fs.existsSync(DIST_BLOCKED)) {
  await test('blocked demo bundle: policy recomputes BLOCK and commit rolled_back', async () => {
    const blocked = JSON.parse(fs.readFileSync(DIST_BLOCKED, 'utf8'));
    const { run, report } = await verify(blocked);
    assert.equal(run.report.ok, true);
    assert.equal(report.valid, true);
    assert.deepEqual(failIds(report), []);
    assert.equal(report.derived.decision.recomputed.outcome, 'block');
    assert.deepEqual(report.derived.decision.recomputed.reasons, ['write_not_allowed']);
    assert.equal(blocked.receipt.commit.status, 'rolled_back');
    assert.equal(report.derived.commit.ok, true);
    assert.equal(report.derived.commit.expected.written, 1);
    assert.equal(report.derived.commit.expected.deleted, 0);
    assert.equal(report.checks.find((check) => check.id === 'policy-verdict').detail.includes('block'), true);
    assert.equal(report.checks.find((check) => check.id === 'commit-consistency').detail.includes('rolled_back'), true);
    assert.equal(report.wasm.records, 7);
  });
} else {
  skip('blocked demo bundle (block / rolled_back branch)', 'dist/aegis-demo-run3/blocked.aegis.json is not present');
}

/* ------------------------------------------------------------------ */
/* 6. Optional Rust differential                                       */
/* ------------------------------------------------------------------ */

section('6. Rust verifier differential (optional)');

function findRustQat() {
  const candidates = [];
  if (process.env.QAT_BIN) { candidates.push(process.env.QAT_BIN); }
  candidates.push(path.join(ROOT, 'target', 'debug', 'qat' + EXE));
  candidates.push(path.join(ROOT, 'target', 'release', 'qat' + EXE));
  return candidates.find((candidate) => fs.existsSync(candidate)) || null;
}

const RUST_QAT = findRustQat();

if (!RUST_QAT) {
  skip('Rust CLI differential', 'no target/debug/qat' + EXE + ' or QAT_BIN found; run `cargo build -p qat-cli --bin qat`');
} else {
  await test('Rust `qat aegis verify` agrees with the JS report on clean, tampered, blocked and every forgery', async () => {
    const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-aegis-test-'));
    try {
      async function compareBundle(label, bundle, expectedValid, jsOptions, rustArgs) {
        const file = path.join(workdir, label + '.json');
        fs.writeFileSync(file, JSON.stringify(bundle, null, 2) + '\n');
        const proc = spawnSync(RUST_QAT, ['aegis', 'verify', '--json'].concat(rustArgs || [], [file]), { encoding: 'utf8', timeout: 60000 });
        let rustReport;
        try { rustReport = JSON.parse(proc.stdout); }
        catch (error) { throw new Error(label + ': Rust verifier did not emit JSON (status ' + proc.status + '): ' + String(proc.stderr || proc.stdout).slice(0, 300)); }
        const { report: jsReport } = await verify(bundle, jsOptions || {});
        const bound = !!(bundle.receipt && bundle.receipt.authorization !== undefined && bundle.receipt.authorization !== null);
        const expectedRustIds = bound ? RUST_CHECK_IDS.concat(['authorization-binding']) : RUST_CHECK_IDS;
        assert.equal(rustReport.schema, 'qat-aegis-verify-report/1', label + ': Rust report schema');
        assert.deepEqual(rustReport.checks.map((check) => check.id), expectedRustIds, label + ': Rust check ids');
        assert.equal(rustReport.valid, expectedValid, label + ': Rust valid');
        assert.equal(jsReport.valid, expectedValid, label + ': JS valid');
        assert.equal(jsReport.valid, rustReport.valid, label + ': overall verdicts disagree');
        assert.equal(proc.status, expectedValid ? 0 : 1, label + ': Rust exit code');
        assert.deepEqual(rustReport.issues, rustReport.checks.filter((check) => !check.ok).map((check) => check.id + ': ' + check.detail), label + ': Rust issues list');
        for (const rustCheck of rustReport.checks) {
          const jsCheck = jsReport.checks.find((check) => check.id === rustCheck.id);
          assert.ok(jsCheck, label + ': JS report lacks Rust check ' + rustCheck.id);
          assert.equal(jsCheck.ok, rustCheck.ok, label + ': check ' + rustCheck.id + ' disagrees (Rust ' + rustCheck.ok + ', JS ' + jsCheck.ok + ')');
        }
        const extra = jsReport.checks.filter((check) => check.id !== 'key-pin' && !expectedRustIds.includes(check.id)).map((check) => check.id);
        assert.deepEqual(extra, ['effect-facts'], label + ': JS-only checks beyond the Rust set');
        return { rustReport, jsReport };
      }

      const clean = await compareBundle('clean', CLEAN, true);
      assert.equal(clean.rustReport.checks.length, 14);
      assert.equal(clean.rustReport.receipt_id, EXP.receiptId);
      assert.equal(clean.rustReport.proof_head, EXP.proofHead);
      assert.equal(clean.rustReport.key_pinned, false);
      assert.equal(clean.rustReport.verification_mode, 'self-consistent');

      const tampered = await compareBundle('tampered', TAMPERED, false);
      assert.deepEqual(tampered.rustReport.checks.filter((check) => !check.ok).map((check) => check.id), TAMPER_FAILURES.preview);
      assert.deepEqual(failIds(tampered.jsReport), TAMPER_FAILURES.preview);

      for (const kind of A.TAMPER_KINDS) {
        const forged = A.applyTamper(CLEAN, kind);
        const result = await compareBundle('tamper-' + kind, forged.bundle, false);
        const rustFailures = result.rustReport.checks.filter((check) => !check.ok).map((check) => check.id);
        const jsFailuresWithoutExtra = failIds(result.jsReport).filter((id) => id !== 'effect-facts');
        assert.deepEqual(jsFailuresWithoutExtra.slice().sort(), rustFailures.slice().sort(), 'forgery ' + kind + ': failing sets differ');
        assert.ok(rustFailures.length > 0, 'forgery ' + kind + ': Rust must reject');
      }

      if (fs.existsSync(DIST_BLOCKED)) {
        await compareBundle('blocked', JSON.parse(fs.readFileSync(DIST_BLOCKED, 'utf8')), true);
      }

      // Optional authorization binding: ordinary and strict mode must agree,
      // and editing the digest after sealing must fail the same commitments.
      const bound = await compareBundle('bound', BOUND, true);
      assert.equal(bound.rustReport.checks.length, 15);
      assert.equal(bound.rustReport.receipt_id, EXP.boundReceiptId);
      assert.equal(bound.rustReport.proof_head, EXP.boundProofHead);
      assert.deepEqual(failIds(bound.jsReport), []);
      assert.equal(bound.jsReport.checks.length, 16);
      assert.equal(bound.jsReport.checks.find((check) => check.id === 'authorization-binding').ok, true);
      const strictBound = await compareBundle(
        'bound-strict',
        BOUND,
        true,
        { requireAuthorizationBinding: true, expectedAuthorizationKind: 'wag-token', expectedAuthorizationDigest: EXP.boundDigest },
        ['--require-auth-binding', '--expect-auth-kind', 'wag-token', '--expect-auth-digest', EXP.boundDigest]
      );
      assert.equal(strictBound.rustReport.valid, true);
      assert.ok(strictBound.rustReport.checks.find((check) => check.id === 'authorization-binding').detail.includes('matches the expected kind/digest'));
      assert.ok(strictBound.jsReport.checks.find((check) => check.id === 'authorization-binding').detail.includes('matches the expected kind/digest'));
      const mismatched = await compareBundle('bound-mismatch', BOUND, false, { expectedAuthorizationDigest: '11'.repeat(32) }, ['--expect-auth-digest', '11'.repeat(32)]);
      assert.deepEqual(mismatched.rustReport.checks.filter((check) => !check.ok).map((check) => check.id), ['authorization-binding']);
      assert.deepEqual(failIds(mismatched.jsReport), ['authorization-binding']);
      const tamperedBinding = clone(BOUND);
      tamperedBinding.receipt.authorization.digest = flipDigest(tamperedBinding.receipt.authorization.digest);
      const tamperedBindingResult = await compareBundle('tampered-binding', tamperedBinding, false);
      const rustBindingFailures = tamperedBindingResult.rustReport.checks.filter((check) => !check.ok).map((check) => check.id).sort();
      assert.deepEqual(rustBindingFailures, ['receipt-id', 'transaction-node']);
      assert.deepEqual(failIds(tamperedBindingResult.jsReport).slice().sort(), ['receipt-id', 'transaction-node']);
    } finally {
      fs.rmSync(workdir, { recursive: true, force: true });
    }
  });
}

/* ------------------------------------------------------------------ */
/* 7. Browser phase                                                    */
/* ------------------------------------------------------------------ */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function startServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); res.end('method not allowed'); return; }
        let pathname = decodeURIComponent((req.url || '/').split('?')[0]);
        if (pathname === '/') { pathname = '/aegis.html'; }
        const file = path.resolve(DOCS, '.' + pathname);
        if (file !== DOCS && !file.startsWith(DOCS + path.sep)) { res.writeHead(403); res.end('forbidden'); return; }
        if (!fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end('not found'); return; }
        const headers = {
          'content-type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff'
        };
        res.writeHead(200, headers);
        if (req.method === 'HEAD') { res.end(); return; }
        fs.createReadStream(file).pipe(res);
      } catch (error) {
        res.writeHead(500); res.end('server error');
      }
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function loadPlaywright() {
  const attempts = [];
  if (process.env.PLAYWRIGHT_MODULE) { attempts.push({ kind: 'path', value: process.env.PLAYWRIGHT_MODULE }); }
  attempts.push({ kind: 'module', value: 'playwright-core' });
  attempts.push({ kind: 'module', value: 'playwright' });
  const cacheRoots = [];
  if (process.platform === 'win32' && process.env.LOCALAPPDATA) { cacheRoots.push(path.join(process.env.LOCALAPPDATA, 'npm-cache', '_npx')); }
  if (process.env.APPDATA) { cacheRoots.push(path.join(process.env.APPDATA, 'npm-cache', '_npx')); }
  if (process.env.HOME) { cacheRoots.push(path.join(process.env.HOME, '.npm', '_npx')); }
  for (const cacheRoot of cacheRoots) {
    let entries = [];
    try { entries = fs.readdirSync(cacheRoot, { withFileTypes: true }); } catch (error) { entries = []; }
    for (const entry of entries) {
      if (!entry.isDirectory()) { continue; }
      for (const name of ['playwright-core', 'playwright']) {
        const candidate = path.join(cacheRoot, entry.name, 'node_modules', name);
        if (fs.existsSync(path.join(candidate, 'package.json'))) { attempts.push({ kind: 'path', value: candidate }); }
      }
    }
  }
  for (const name of ['playwright-core', 'playwright']) {
    for (const base of [ROOT, path.dirname(ROOT), process.cwd()]) {
      const candidate = path.join(base, 'node_modules', name);
      if (fs.existsSync(path.join(candidate, 'package.json'))) { attempts.push({ kind: 'path', value: candidate }); }
    }
  }
  for (const attempt of attempts) {
    try {
      const loaded = require(attempt.value);
      if (loaded && loaded.chromium) { return { module: loaded, via: attempt.value }; }
    } catch (error) { /* try next */ }
  }
  return null;
}

function findChromiumExecutable() {
  if (process.env.CHROMIUM_EXECUTABLE && fs.existsSync(process.env.CHROMIUM_EXECUTABLE)) { return process.env.CHROMIUM_EXECUTABLE; }
  const roots = [];
  if (process.env.PLAYWRIGHT_BROWSERS_PATH) { roots.push(process.env.PLAYWRIGHT_BROWSERS_PATH); }
  if (process.platform === 'win32' && process.env.LOCALAPPDATA) { roots.push(path.join(process.env.LOCALAPPDATA, 'ms-playwright')); }
  if (process.platform === 'darwin' && process.env.HOME) { roots.push(path.join(process.env.HOME, 'Library', 'Caches', 'ms-playwright')); }
  if (process.env.HOME) { roots.push(path.join(process.env.HOME, '.cache', 'ms-playwright')); }
  const relative = process.platform === 'win32'
    ? ['chrome-win64/chrome.exe', 'chrome-win/chrome.exe', 'chrome-headless-shell-win64/chrome-headless-shell.exe']
    : process.platform === 'darwin'
      ? ['chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium']
      : ['chrome-linux/chrome', 'chrome-linux64/chrome', 'chrome-headless-shell-linux64/chrome-headless-shell'];
  for (const root of roots) {
    let entries = [];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch (error) { entries = []; }
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith('chromium')) { continue; }
      for (const rel of relative) {
        const candidate = path.join(root, entry.name, rel);
        if (fs.existsSync(candidate)) { return candidate; }
      }
    }
  }
  return null;
}

async function launchChromium(playwright) {
  const errors = [];
  try {
    return await playwright.chromium.launch({ headless: true });
  } catch (error) { errors.push(String(error.message || error)); }
  const executablePath = findChromiumExecutable();
  if (executablePath) {
    try {
      return await playwright.chromium.launch({ headless: true, executablePath });
    } catch (error) { errors.push(String(error.message || error)); }
  }
  throw new Error(errors.join(' | '));
}

function watchPage(page, origin) {
  const telemetry = { consoleErrors: [], pageErrors: [], failedRequests: [], badStatuses: [], requests: [], origin };
  page.on('console', (msg) => { if (msg.type() === 'error') { telemetry.consoleErrors.push(msg.text()); } });
  page.on('pageerror', (error) => { telemetry.pageErrors.push(String(error && error.message ? error.message : error)); });
  page.on('requestfailed', (request) => { telemetry.failedRequests.push(request.url() + ' :: ' + (request.failure() ? request.failure().errorText : '?')); });
  page.on('response', (response) => { if (response.status() >= 400) { telemetry.badStatuses.push(response.status() + ' ' + response.url()); } });
  page.on('request', (request) => { telemetry.requests.push(request.url()); });
  return telemetry;
}

async function waitForVerdict(page, expected) {
  await page.waitForFunction((verdict) => document.body.dataset.state === 'ready' && document.body.dataset.verdict === verdict, expected, { timeout: 30000 });
  await page.waitForTimeout(140);
}

async function runBrowserPhase() {
  section('7. docs/aegis.html in headless Chromium');
  if (NO_BROWSER) { skip('browser phase', '--no-browser'); return; }
  if (!fs.existsSync(path.join(DOCS, 'aegis.html'))) { skip('browser phase', 'docs/aegis.html is missing'); return; }

  const playwright = loadPlaywright();
  if (!playwright) {
    skip('browser phase', 'Playwright is not installed. Set PLAYWRIGHT_MODULE=/abs/path/to/node_modules/playwright-core or run `npm i -D playwright`');
    return;
  }
  console.log('  (Playwright via ' + playwright.via + ')');

  let browser;
  try {
    browser = await launchChromium(playwright.module);
  } catch (error) {
    skip('browser phase', 'Chromium could not launch: ' + String(error.message || error).split('\n')[0].slice(0, 220));
    return;
  }

  const server = await startServer();
  const origin = 'http://127.0.0.1:' + server.address().port;
  const pageUrl = origin + '/aegis.html';
  fs.mkdirSync(ASSETS, { recursive: true });
  const shots = [];
  let telemetry = null;
  let mobileTelemetry = null;

  try {
    /* ---------- desktop ---------- */
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
    const page = await context.newPage();
    page.setDefaultTimeout(25000);
    telemetry = watchPage(page, origin);

    await test('browser: clean sample loads, validates and renders the 15-row check ledger', async () => {
      const response = await page.goto(pageUrl, { waitUntil: 'load' });
      assert.equal(response.status(), 200);
      await waitForVerdict(page, 'valid');
      const snapshot = await page.evaluate(() => ({
        bodyState: document.body.dataset.state,
        bodyVerdict: document.body.dataset.verdict,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        sealData: document.getElementById('seal').dataset.verdict,
        sealSub: document.getElementById('sealSub').textContent,
        ledgerLayer: document.getElementById('layerLedger').dataset.state,
        jsLayer: document.getElementById('layerJs').dataset.state,
        checks: Array.from(document.querySelectorAll('.check-row')).map((row) => ({ id: row.dataset.checkId, ok: row.dataset.ok })),
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        summary: document.getElementById('checkSummary').textContent,
        summaryState: document.getElementById('checkSummary').dataset.state,
        heroReceipt: document.getElementById('heroReceipt').textContent,
        heroProof: document.getElementById('heroProof').textContent,
        heroSource: document.getElementById('heroSource').textContent,
        heroMode: document.getElementById('heroMode').textContent,
        dockTitle: document.getElementById('dockTitle').textContent,
        dockSub: document.getElementById('dockSub').textContent,
        source: document.getElementById('sourceStatus').textContent,
        sourceTone: document.getElementById('sourceStatus').dataset.tone,
        chapters: Array.from(document.querySelectorAll('.chapter')).map((button) => button.textContent),
        castCount: document.querySelectorAll('.cast-item').length,
        sceneCount: document.getElementById('sceneCount').textContent,
        threadCount: window.__QAT_AEGIS_THEATRE__.state.scenes.length,
        authBindingHidden: document.getElementById('authBinding').hidden,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth
      }));
      assert.equal(snapshot.bodyState, 'ready');
      assert.equal(snapshot.bodyVerdict, 'valid');
      assert.equal(snapshot.sealVerdict, 'ACCEPTED');
      assert.equal(snapshot.sealData, 'valid');
      assert.ok(snapshot.sealSub.includes('two witnesses agree'));
      assert.equal(snapshot.ledgerLayer, 'pass');
      assert.equal(snapshot.jsLayer, 'pass');
      assert.deepEqual(snapshot.failed, []);
      // The page groups rows by witness (ledger → recomputed → bindings); the set must match.
      assert.deepEqual(snapshot.checks.map((check) => check.id).slice().sort(), JS_CHECK_IDS.slice().sort());
      assert.ok(snapshot.checks.every((check) => check.ok === 'true'));
      assert.equal(snapshot.summaryState, 'pass');
      assert.ok(snapshot.summary.includes('All 15 checks pass'));
      assert.ok(snapshot.heroReceipt.startsWith('588d0083fc89d68c'));
      assert.ok(snapshot.heroProof.startsWith('706991ecdb53b513'));
      assert.equal(snapshot.heroSource, 'sample.aegis.json');
      assert.equal(snapshot.heroMode, 'self-consistent');
      assert.equal(snapshot.dockTitle, 'Sample transaction');
      assert.ok(snapshot.dockSub.includes('authentic sample'));
      assert.ok(snapshot.source.includes('Accepted — 15 checks pass'));
      assert.ok(snapshot.source.includes('qat_verify.wasm'));
      assert.equal(snapshot.sourceTone, 'ok');
      assert.deepEqual(snapshot.chapters, ['Before', 'Trial', 'Effects', 'Verdict', 'Commit', 'Seal']);
      assert.equal(snapshot.castCount, 2);
      assert.equal(snapshot.threadCount, 7);
      assert.equal(snapshot.sceneCount, 'Scene 1 / 7');
      assert.equal(snapshot.authBindingHidden, true, 'unbound samples must not show the authorization binding panel');
      assert.ok(snapshot.scrollWidth <= snapshot.innerWidth, 'desktop horizontal overflow');
    });

    await test('browser: timeline scrubbing shows before/after previews, diff shading and cast links', async () => {
      await page.evaluate(() => {
        const slider = document.getElementById('scrubber');
        slider.value = '3';
        slider.dispatchEvent(new Event('input', { bubbles: true }));
      });
      await page.waitForTimeout(450);
      const effect = await page.evaluate(() => ({
        scene: window.__QAT_AEGIS_THEATRE__.state.scene,
        count: document.getElementById('sceneCount').textContent,
        hint: document.getElementById('sceneHint').textContent,
        beforePane: document.querySelector('.pane-before .pane-body').innerText,
        afterPane: document.querySelector('.pane-after .pane-body').innerText,
        beforeTag: document.querySelector('.pane-before .pane-tag').textContent,
        afterTag: document.querySelector('.pane-after .pane-tag').textContent,
        addedLines: document.querySelectorAll('.pane-after .code-line.is-add').length,
        deletedLines: document.querySelectorAll('.pane-before .code-line.is-del').length,
        hints: document.querySelectorAll('.pane-hint').length,
        activeChapters: Array.from(document.querySelectorAll('.chapter[aria-current="true"]')).map((button) => button.textContent),
        activeCast: Array.from(document.querySelectorAll('.cast-item[aria-current="true"]')).map((button) => button.dataset.effectIndex),
        badges: Array.from(document.querySelectorAll('.scene-content .badge-row .badge')).map((badge) => badge.textContent),
        progress: document.getElementById('scrubber').style.getPropertyValue('--progress'),
        alert: !!document.querySelector('.stage-alert')
      }));
      assert.equal(effect.scene, 3);
      assert.equal(effect.count, 'Scene 4 / 7');
      assert.ok(effect.hint.includes('Effect 02 — modified src/lib.rs'));
      assert.equal(effect.beforeTag, 'BEFORE');
      assert.equal(effect.afterTag, 'AFTER');
      assert.ok(effect.beforePane.includes('pub fn answer() -> u32 { 41 }'));
      assert.ok(effect.afterPane.includes('// aegis-effect: allowed'));
      assert.equal(effect.addedLines, 1);
      assert.equal(effect.deletedLines, 0);
      assert.equal(effect.hints, 2);
      assert.deepEqual(effect.activeChapters, ['Effects']);
      assert.deepEqual(effect.activeCast, ['1']);
      assert.ok(effect.badges.includes('facts match trees'));
      assert.ok(effect.badges.includes('policy recomputed'));
      assert.equal(effect.progress, '50.00%');
      assert.equal(effect.alert, false);

      // Click the first cast item: created effect with an empty before state.
      await page.click('.cast-item[data-effect-index="0"]');
      await page.waitForTimeout(350);
      const created = await page.evaluate(() => ({
        scene: window.__QAT_AEGIS_THEATRE__.state.scene,
        hint: document.getElementById('sceneHint').textContent,
        emptyBefore: document.querySelector('.pane-before .pane-empty') ? document.querySelector('.pane-before .pane-empty').innerText : '',
        afterPane: document.querySelector('.pane-after .pane-body').innerText,
        addedLines: document.querySelectorAll('.pane-after .code-line.is-add').length,
        activeCast: Array.from(document.querySelectorAll('.cast-item[aria-current="true"]')).map((button) => button.dataset.effectIndex)
      }));
      assert.equal(created.scene, 2);
      assert.ok(created.hint.includes('Effect 01 — created docs/new.md'));
      assert.ok(created.emptyBefore.includes('Not in tree_before'));
      assert.ok(created.afterPane.includes('# New evidence note'));
      assert.equal(created.addedLines, 1);
      assert.deepEqual(created.activeCast, ['0']);

      // Keyboard: blur the clicked control so ArrowRight reaches the page handler.
      await page.evaluate(() => { if (document.activeElement && document.activeElement.blur) { document.activeElement.blur(); } });
      await page.keyboard.press('ArrowRight');
      await page.waitForTimeout(300);
      assert.equal(await page.evaluate(() => window.__QAT_AEGIS_THEATRE__.state.scene), 3);
    });

    await test('browser: play advances the timeline, pause stops it, and the seal scene shows the ledger chain', async () => {
      await page.evaluate(() => window.__QAT_AEGIS_THEATRE__.gotoScene(0));
      await page.waitForTimeout(250);
      await page.click('#btnPlay');
      await page.waitForFunction(() => window.__QAT_AEGIS_THEATRE__.state.playing === true && window.__QAT_AEGIS_THEATRE__.state.scene >= 1, null, { timeout: 9000 });
      const playing = await page.evaluate(() => ({
        pressed: document.getElementById('btnPlay').getAttribute('aria-pressed'),
        label: document.getElementById('playLabel').textContent,
        icon: document.getElementById('playIcon').textContent,
        scene: window.__QAT_AEGIS_THEATRE__.state.scene,
        lightsActive: document.getElementById('stageCard').classList.contains('is-playing')
      }));
      assert.equal(playing.pressed, 'true');
      assert.equal(playing.label, 'Pause');
      assert.equal(playing.icon, '❚❚');
      assert.ok(playing.scene >= 1);
      assert.equal(playing.lightsActive, true);

      await page.click('#btnPlay');
      await page.waitForTimeout(250);
      const paused = await page.evaluate(() => ({
        playing: window.__QAT_AEGIS_THEATRE__.state.playing,
        pressed: document.getElementById('btnPlay').getAttribute('aria-pressed'),
        scene: window.__QAT_AEGIS_THEATRE__.state.scene
      }));
      assert.equal(paused.playing, false);
      assert.equal(paused.pressed, 'false');
      await page.waitForTimeout(600);
      assert.equal(await page.evaluate(() => window.__QAT_AEGIS_THEATRE__.state.scene), paused.scene, 'scene must not advance while paused');

      await page.click('#btnLast');
      await page.waitForTimeout(450);
      const sealScene = await page.evaluate(() => ({
        scene: window.__QAT_AEGIS_THEATRE__.state.scene,
        hint: document.getElementById('sceneHint').textContent,
        title: document.querySelector('.scene-title').textContent,
        hashRows: document.querySelectorAll('.hash-row').length,
        chainNodes: document.querySelectorAll('.chain-node').length,
        chainIds: Array.from(document.querySelectorAll('.chain-node .chain-check')).map((node) => node.textContent),
        wasmDetails: document.querySelectorAll('details.fold').length,
        alert: !!document.querySelector('.stage-alert'),
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length
      }));
      assert.equal(sealScene.scene, 6);
      assert.ok(sealScene.hint.includes('Sealed into the ledger'));
      assert.equal(sealScene.title, 'Sealed into the ledger');
      assert.equal(sealScene.hashRows, 6);
      assert.ok(sealScene.chainNodes >= 4, 'two effect nodes + transaction + decision');
      assert.ok(sealScene.chainIds.every((text) => text.includes('✓')), 'all chain nodes show a verified state');
      assert.ok(sealScene.wasmDetails >= 1);
      assert.equal(sealScene.alert, false);
      assert.equal(sealScene.failed, 0);
    });

    await test('browser: tampered twin is rejected while the signed ledger stays valid, and the lab locks', async () => {
      await page.click('#loadTampered');
      await waitForVerdict(page, 'invalid');
      const state = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        ledgerLayer: document.getElementById('layerLedger').dataset.state,
        jsLayer: document.getElementById('layerJs').dataset.state,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        sealData: document.getElementById('seal').dataset.verdict,
        source: document.getElementById('sourceStatus').textContent,
        sourceTone: document.getElementById('sourceStatus').dataset.tone,
        alert: document.querySelector('.stage-alert') ? document.querySelector('.stage-alert').innerText : '',
        tamperDisabled: Array.from(document.querySelectorAll('.tamper-btn')).map((button) => button.disabled),
        tamperNote: document.getElementById('tamperNote').textContent,
        tamperBase: document.getElementById('tamperBase').textContent,
        restoreDisabled: document.getElementById('restoreBtn').disabled,
        dockTitle: document.getElementById('dockTitle').textContent,
        dockSub: document.getElementById('dockSub').textContent,
        heroSource: document.getElementById('heroSource').textContent,
        checkCount: document.querySelectorAll('.check-row').length,
        stageTone: document.getElementById('stageCard').dataset.tone
      }));
      assert.deepEqual(state.failed, TAMPER_FAILURES.preview);
      assert.equal(state.ledgerLayer, 'pass');
      assert.equal(state.jsLayer, 'fail');
      assert.equal(state.sealVerdict, 'REJECTED');
      assert.equal(state.sealData, 'invalid');
      assert.ok(state.source.includes('Rejected') && state.source.includes('4 of 15 checks failed'));
      assert.equal(state.sourceTone, 'bad');
      assert.ok(state.alert.includes('Evidence disputed'));
      assert.ok(state.alert.includes('receipt-id, effect-root, effect-nodes, transaction-node'));
      assert.ok(state.tamperDisabled.every(Boolean), 'forgery buttons must be disabled without an authentic base');
      assert.ok(state.tamperNote.includes('locked'));
      assert.ok(state.tamperBase.includes('sample-tampered.aegis.json'));
      assert.equal(state.restoreDisabled, true);
      assert.equal(state.dockTitle, 'Tampered twin');
      assert.ok(state.dockSub.includes('tampered twin'));
      assert.equal(state.heroSource, 'sample-tampered.aegis.json');
      assert.equal(state.checkCount, 15);
      assert.equal(state.stageTone, 'invalid');

      // Reload clean from the dock.
      await page.click('#loadSample');
      await waitForVerdict(page, 'valid');
      const restored = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        tamperDisabled: Array.from(document.querySelectorAll('.tamper-btn')).map((button) => button.disabled),
        dockTitle: document.getElementById('dockTitle').textContent
      }));
      assert.equal(restored.failed, 0);
      assert.equal(restored.sealVerdict, 'ACCEPTED');
      assert.ok(restored.tamperDisabled.every((disabled) => disabled === false));
      assert.equal(restored.dockTitle, 'Sample transaction');
    });

    await test('browser: forging a preview is caught by JS while qat_verify.wasm still accepts the proof', async () => {
      await page.evaluate(() => window.__QAT_AEGIS_THEATRE__.gotoScene(3));
      await page.waitForTimeout(300);
      await page.click('[data-tamper="preview"]');
      await waitForVerdict(page, 'invalid');
      const forged = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        ledgerLayer: document.getElementById('layerLedger').dataset.state,
        jsLayer: document.getElementById('layerJs').dataset.state,
        pressed: Array.from(document.querySelectorAll('.tamper-btn[aria-pressed="true"]')).map((button) => button.dataset.tamper),
        resultHidden: document.getElementById('tamperResult').hidden,
        result: document.getElementById('tamperResult').textContent.replace(/\s+/g, ' '),
        status: document.getElementById('tamperStatus').textContent,
        afterPane: document.querySelector('.pane-after .pane-body').innerText,
        scene: window.__QAT_AEGIS_THEATRE__.state.scene,
        restoreDisabled: document.getElementById('restoreBtn').disabled,
        dockTitle: document.getElementById('dockTitle').textContent,
        dockSub: document.getElementById('dockSub').textContent,
        alert: document.querySelector('.stage-alert') ? document.querySelector('.stage-alert').innerText : ''
      }));
      assert.deepEqual(forged.failed, TAMPER_FAILURES.preview);
      assert.equal(forged.ledgerLayer, 'pass');
      assert.equal(forged.jsLayer, 'fail');
      assert.deepEqual(forged.pressed, ['preview']);
      assert.equal(forged.resultHidden, false);
      assert.ok(forged.result.includes('Forgery applied'));
      assert.ok(forged.result.includes('INTACT — proof still authentic'));
      assert.ok(forged.result.includes('receipt-id, effect-root, effect-nodes, transaction-node'));
      assert.ok(forged.status.includes('Forgery applied in memory'));
      assert.ok(forged.afterPane.includes('// forged in memory — this line was never signed'));
      assert.equal(forged.scene, 3, 'the tamper keeps the current scene');
      assert.equal(forged.restoreDisabled, false);
      assert.equal(forged.dockTitle, 'In-memory forgery');
      assert.ok(forged.dockSub.includes('preview'));
      assert.ok(forged.alert.includes('Evidence disputed'));

      await page.click('#restoreBtn');
      await waitForVerdict(page, 'valid');
      const restored = await page.evaluate(() => ({
        resultHidden: document.getElementById('tamperResult').hidden,
        afterPane: document.querySelector('.pane-after .pane-body').innerText,
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length,
        pressed: Array.from(document.querySelectorAll('.tamper-btn[aria-pressed="true"]')).length,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        alert: !!document.querySelector('.stage-alert')
      }));
      assert.equal(restored.resultHidden, true);
      assert.ok(!restored.afterPane.includes('forged in memory'));
      assert.equal(restored.failed, 0);
      assert.equal(restored.pressed, 0);
      assert.equal(restored.sealVerdict, 'ACCEPTED');
      assert.equal(restored.alert, false);
    });

    await test('browser: forging the ledger is caught by both witnesses', async () => {
      await page.click('[data-tamper="ledger"]');
      await waitForVerdict(page, 'invalid');
      const forged = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        ledgerLayer: document.getElementById('layerLedger').dataset.state,
        jsLayer: document.getElementById('layerJs').dataset.state,
        result: document.getElementById('tamperResult').textContent.replace(/\s+/g, ' '),
        sealVerdict: document.getElementById('sealVerdict').textContent,
        sealSub: document.getElementById('sealSub').textContent,
        source: document.getElementById('sourceStatus').textContent,
        pressed: Array.from(document.querySelectorAll('.tamper-btn[aria-pressed="true"]')).map((button) => button.dataset.tamper)
      }));
      assert.deepEqual(forged.failed, TAMPER_FAILURES.ledger);
      assert.equal(forged.ledgerLayer, 'fail');
      assert.equal(forged.jsLayer, 'fail');
      assert.deepEqual(forged.pressed, ['ledger']);
      assert.ok(forged.result.includes('CAUGHT — ledger proof rejected'));
      assert.ok(forged.result.includes('flagged record #4'));
      assert.ok(forged.result.includes('CAUGHT — 1 check(s) failed'));
      assert.ok(forged.result.includes('decision-node'));
      assert.equal(forged.sealVerdict, 'REJECTED');
      assert.ok(forged.sealSub.includes('2 of 15 checks failed'));
      assert.ok(forged.source.includes('Rejected') && forged.source.includes('proof, decision-node'));

      await page.click('#restoreBtn');
      await waitForVerdict(page, 'valid');
      assert.equal(await page.evaluate(() => document.getElementById('sealVerdict').textContent), 'ACCEPTED');
    });

    await test('browser: pinning a key adds the identity check; a wrong key rejects, the right key accepts, clearing restores', async () => {
      await page.fill('#keyPin', '11'.repeat(32));
      await page.click('#applyPin');
      await waitForVerdict(page, 'invalid');
      const wrong = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        mode: document.getElementById('heroMode').textContent,
        pinStatus: document.getElementById('pinStatus').textContent,
        pinState: document.getElementById('pinStatus').dataset.state,
        ledgerLayer: document.getElementById('layerLedger').dataset.state,
        jsLayer: document.getElementById('layerJs').dataset.state,
        tamperDisabled: Array.from(document.querySelectorAll('.tamper-btn')).map((button) => button.disabled),
        alert: document.querySelector('.stage-alert') ? document.querySelector('.stage-alert').innerText : '',
        checkCount: document.querySelectorAll('.check-row').length
      }));
      assert.deepEqual(wrong.failed, ['key-pin']);
      assert.equal(wrong.mode, 'pinned');
      assert.equal(wrong.pinState, 'bad');
      assert.ok(wrong.pinStatus.includes('MISMATCH'));
      assert.equal(wrong.ledgerLayer, 'pass');
      assert.equal(wrong.jsLayer, 'fail');
      assert.ok(wrong.tamperDisabled.every((disabled) => disabled === false), 'a pin mismatch does not lock the integrity lab');
      assert.ok(wrong.alert.includes('ledger key does not match the key you pinned'));
      assert.equal(wrong.checkCount, 16);

      await page.fill('#keyPin', EXP.publicKey);
      await page.click('#applyPin');
      await page.waitForFunction(() => document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'valid' && /matches/.test(document.getElementById('pinStatus').textContent), null, { timeout: 20000 });
      await page.waitForTimeout(140);
      const good = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length,
        mode: document.getElementById('heroMode').textContent,
        pinState: document.getElementById('pinStatus').dataset.state,
        pinCheck: document.querySelector('.check-row[data-check-id="key-pin"][data-ok="true"]') !== null,
        sealVerdict: document.getElementById('sealVerdict').textContent
      }));
      assert.equal(good.failed, 0);
      assert.equal(good.mode, 'pinned');
      assert.equal(good.pinState, 'ok');
      assert.equal(good.pinCheck, true);
      assert.equal(good.sealVerdict, 'ACCEPTED');

      await page.click('#clearPin');
      await page.waitForFunction(() => document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'valid' && /self-consistent/.test(document.getElementById('pinStatus').textContent), null, { timeout: 20000 });
      await page.waitForTimeout(140);
      const cleared = await page.evaluate(() => ({
        mode: document.getElementById('heroMode').textContent,
        pinStatus: document.getElementById('pinStatus').textContent,
        pinCheck: document.querySelector('.check-row[data-check-id="key-pin"]') !== null,
        checkCount: document.querySelectorAll('.check-row').length,
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length
      }));
      assert.equal(cleared.mode, 'self-consistent');
      assert.ok(cleared.pinStatus.includes('Mode: self-consistent'));
      assert.equal(cleared.pinCheck, false);
      assert.equal(cleared.checkCount, 15);
      assert.equal(cleared.failed, 0);
    });

    await test('browser: choosing a bundle file verifies it (upload path)', async () => {
      await page.setInputFiles('#fileInput', SAMPLE_PATH);
      await page.waitForFunction(() => document.getElementById('dockTitle').textContent === 'Uploaded bundle' && document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'valid', null, { timeout: 20000 });
      await page.waitForTimeout(150);
      const uploaded = await page.evaluate(() => ({
        dockTitle: document.getElementById('dockTitle').textContent,
        dockSub: document.getElementById('dockSub').textContent,
        heroSource: document.getElementById('heroSource').textContent,
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length,
        checkCount: document.querySelectorAll('.check-row').length,
        checkIds: Array.from(document.querySelectorAll('.check-row')).map((row) => row.dataset.checkId),
        sealVerdict: document.getElementById('sealVerdict').textContent,
        authBindingHidden: document.getElementById('authBinding').hidden,
        scene: window.__QAT_AEGIS_THEATRE__.state.scene
      }));
      assert.equal(uploaded.dockTitle, 'Uploaded bundle');
      assert.ok(uploaded.dockSub.includes('sample.aegis.json') && uploaded.dockSub.includes('uploaded file'));
      assert.equal(uploaded.heroSource, 'sample.aegis.json');
      assert.equal(uploaded.failed, 0);
      assert.equal(uploaded.checkCount, 15);
      assert.deepEqual(uploaded.checkIds.slice().sort(), JS_CHECK_IDS.slice().sort());
      assert.equal(uploaded.sealVerdict, 'ACCEPTED');
      assert.equal(uploaded.authBindingHidden, true, 'unbound upload must keep the authorization binding panel hidden');
      assert.equal(uploaded.scene, 0);

      // Optional authorization binding: the bound sample verifies with one
      // extra check and surfaces its metadata in the evidence panel.
      await page.setInputFiles('#fileInput', BOUND_PATH);
      await page.waitForFunction(() => document.getElementById('heroSource').textContent === 'sample-bound.aegis.json' && document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'valid' && document.getElementById('authBinding').hidden === false, null, { timeout: 20000 });
      await page.waitForTimeout(160);
      const boundView = await page.evaluate(() => ({
        dockTitle: document.getElementById('dockTitle').textContent,
        dockSub: document.getElementById('dockSub').textContent,
        heroSource: document.getElementById('heroSource').textContent,
        heroReceipt: document.getElementById('heroReceipt').textContent,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        checks: Array.from(document.querySelectorAll('.check-row')).map((row) => ({ id: row.dataset.checkId, ok: row.dataset.ok })),
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        summary: document.getElementById('checkSummary').textContent,
        source: document.getElementById('sourceStatus').textContent,
        bindingHidden: document.getElementById('authBinding').hidden,
        bindingState: document.getElementById('authBindingState').dataset.state,
        bindingStateText: document.getElementById('authBindingState').textContent,
        kind: document.getElementById('authBindingKind').textContent,
        algorithm: document.getElementById('authBindingAlgorithm').textContent,
        digest: document.getElementById('authBindingDigest').textContent,
        action: document.getElementById('authBindingAction').textContent,
        issuer: document.getElementById('authBindingIssuer').textContent,
        note: document.getElementById('authBindingNote').textContent,
        foot: document.getElementById('authBindingFoot').textContent,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth
      }));
      assert.equal(boundView.dockTitle, 'Uploaded bundle');
      assert.ok(boundView.dockSub.includes('sample-bound.aegis.json') && boundView.dockSub.includes('uploaded file'));
      assert.equal(boundView.heroSource, 'sample-bound.aegis.json');
      assert.ok(boundView.heroReceipt.startsWith('2deeddba91707471'));
      assert.equal(boundView.sealVerdict, 'ACCEPTED');
      assert.deepEqual(boundView.failed, []);
      assert.deepEqual(boundView.checks.map((check) => check.id).slice().sort(), BOUND_JS_CHECK_IDS.slice().sort());
      assert.ok(boundView.checks.every((check) => check.ok === 'true'));
      assert.ok(boundView.summary.includes('All 16 checks pass'));
      assert.ok(boundView.source.includes('Accepted — 16 checks pass'));
      assert.equal(boundView.bindingHidden, false);
      assert.equal(boundView.bindingState, 'ok');
      assert.ok(boundView.bindingStateText.includes('signed with the receipt'));
      assert.equal(boundView.kind, 'wag-token');
      assert.equal(boundView.algorithm, 'sha-256');
      assert.equal(boundView.digest, EXP.boundDigest);
      assert.equal(boundView.action, 'action-lens');
      assert.equal(boundView.issuer, 'issuer-lens');
      assert.ok(boundView.note.includes('hash binding only'));
      assert.ok(boundView.note.includes('does not parse or validate the token or passport'));
      assert.ok(boundView.foot.includes('Covered by the receipt id and the signed transaction node'));
      assert.ok(boundView.scrollWidth <= boundView.innerWidth, 'bound sample caused horizontal overflow');

      // Editing the binding digest after sealing keeps the shape valid, but
      // the signed receipt commitments must reject it in the browser Lens too.
      const tamperedBinding = clone(BOUND);
      tamperedBinding.receipt.authorization.digest = flipDigest(tamperedBinding.receipt.authorization.digest);
      await page.evaluate((bundle) => window.__QAT_AEGIS_THEATRE__.loadText(JSON.stringify(bundle), { kind: 'upload', label: 'tampered-binding.aegis.json', title: 'Tampered binding' }), tamperedBinding);
      await page.waitForFunction(() => document.getElementById('dockTitle').textContent === 'Tampered binding' && document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'invalid' && document.getElementById('authBindingState').dataset.state === 'bad', null, { timeout: 20000 });
      await page.waitForTimeout(160);
      const tamperedView = await page.evaluate(() => ({
        failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).map((row) => row.dataset.checkId),
        checkCount: document.querySelectorAll('.check-row').length,
        sealVerdict: document.getElementById('sealVerdict').textContent,
        source: document.getElementById('sourceStatus').textContent,
        bindingHidden: document.getElementById('authBinding').hidden,
        bindingState: document.getElementById('authBindingState').dataset.state,
        bindingStateText: document.getElementById('authBindingState').textContent,
        digest: document.getElementById('authBindingDigest').textContent,
        foot: document.getElementById('authBindingFoot').textContent
      }));
      assert.deepEqual(tamperedView.failed, ['receipt-id', 'transaction-node']);
      assert.equal(tamperedView.checkCount, 16);
      assert.equal(tamperedView.sealVerdict, 'REJECTED');
      assert.ok(tamperedView.source.includes('Rejected') && tamperedView.source.includes('2 of 16 checks failed'));
      assert.equal(tamperedView.bindingHidden, false);
      assert.equal(tamperedView.bindingState, 'bad');
      assert.ok(tamperedView.bindingStateText.includes('not authenticated'));
      assert.equal(tamperedView.digest, tamperedBinding.receipt.authorization.digest);
      assert.ok(tamperedView.foot.includes('does not verify'));
    });

    await test('browser: no horizontal overflow across desktop breakpoints', async () => {
      await page.click('#loadSample');
      await page.waitForFunction(() => document.getElementById('dockTitle').textContent === 'Sample transaction' && document.body.dataset.state === 'ready' && document.body.dataset.verdict === 'valid', null, { timeout: 25000 });
      await page.waitForTimeout(160);
      for (const width of [1440, 1180, 1024, 900, 768, 640]) {
        await page.setViewportSize({ width, height: 900 });
        await page.waitForTimeout(160);
        const metrics = await page.evaluate(() => ({ scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth, bodyScrollWidth: document.body.scrollWidth }));
        assert.ok(metrics.scrollWidth <= metrics.innerWidth, 'horizontal overflow at ' + width + 'px: ' + JSON.stringify(metrics));
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      await page.waitForTimeout(180);
    });

    await test('browser: screenshots saved under docs/assets/aegis/', async () => {
      const shotPath = (name) => path.join(ASSETS, name);
      async function save(name) {
        await page.screenshot({ path: shotPath(name) });
        shots.push(shotPath(name));
      }
      await page.addStyleTag({ content: 'html{scroll-behavior:auto!important}' });

      // 1. Hero with the accepted seal.
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(250);
      await save('proof-theatre-hero.png');

      // 2. Stage at the modified-effect scene, with the before/after previews.
      await page.evaluate(() => window.__QAT_AEGIS_THEATRE__.gotoScene(3));
      await page.waitForTimeout(600);
      let styleHandle = await page.addStyleTag({ content: 'html{scroll-behavior:auto!important}.topbar{position:static!important}' });
      const stage = await page.$('#stage');
      await stage.screenshot({ path: shotPath('proof-theatre-stage.png') });
      shots.push(shotPath('proof-theatre-stage.png'));
      await styleHandle.evaluate((el) => el.remove());

      // 3. Tampered twin: rejected seal, ledger witness still valid.
      await page.click('#loadTampered');
      await waitForVerdict(page, 'invalid');
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(300);
      await save('proof-theatre-tampered.png');

      // 4. Forgery lab with a forged ledger: both witnesses caught it.
      await page.click('#loadSample');
      await waitForVerdict(page, 'valid');
      await page.click('[data-tamper="ledger"]');
      await waitForVerdict(page, 'invalid');
      await page.waitForTimeout(300);
      styleHandle = await page.addStyleTag({ content: 'html{scroll-behavior:auto!important}.topbar{position:static!important}' });
      const tamperSection = await page.$('#tamper');
      await tamperSection.screenshot({ path: shotPath('proof-theatre-forgery-lab.png') });
      shots.push(shotPath('proof-theatre-forgery-lab.png'));
      await styleHandle.evaluate((el) => el.remove());

      // Back to the authentic sample for the remaining tests.
      await page.click('#restoreBtn');
      await waitForVerdict(page, 'valid');
      await page.evaluate(() => window.scrollTo(0, 0));

      for (const file of shots) {
        assert.ok(fs.existsSync(file), 'screenshot missing: ' + file);
        assert.ok(fs.statSync(file).size > 40000, 'screenshot suspiciously small: ' + file);
      }
      assert.equal(shots.length, 4);
    });

    /* ---------- mobile ---------- */
    const mobileContext = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
    const mobile = await mobileContext.newPage();
    mobile.setDefaultTimeout(25000);
    mobileTelemetry = watchPage(mobile, origin);

    await test('browser: 390px layout has no overflow, stacks previews, and keeps the timeline compact', async () => {
      await mobile.goto(pageUrl, { waitUntil: 'load' });
      await waitForVerdict(mobile, 'valid');
      await mobile.evaluate(() => window.__QAT_AEGIS_THEATRE__.gotoScene(3));
      await mobile.waitForTimeout(500);
      const metrics = await mobile.evaluate(() => {
        const before = document.querySelector('.preview-grid .pane-before').getBoundingClientRect();
        const after = document.querySelector('.preview-grid .pane-after').getBoundingClientRect();
        const stage = document.getElementById('stageCard').getBoundingClientRect();
        const foot = document.querySelector('.stage-foot').getBoundingClientRect();
        const scrubber = document.querySelector('.scrubber').getBoundingClientRect();
        const chapters = document.getElementById('chapters');
        return {
          innerWidth: window.innerWidth,
          scrollWidth: document.documentElement.scrollWidth,
          bodyScrollWidth: document.body.scrollWidth,
          beforeBottom: before.bottom,
          afterTop: after.top,
          stageHeight: stage.height,
          footHeight: foot.height,
          scrubberHeight: scrubber.height,
          chaptersOverflow: chapters.scrollWidth - chapters.clientWidth,
          controls: document.querySelectorAll('.transport .tbtn').length,
          transportVisible: Array.from(document.querySelectorAll('.transport .tbtn')).every((button) => button.getBoundingClientRect().width > 20),
          activeChapter: Array.from(document.querySelectorAll('.chapter[aria-current="true"]')).map((button) => button.textContent),
          hint: document.getElementById('sceneHint').textContent,
          failed: Array.from(document.querySelectorAll('.check-row[data-ok="false"]')).length,
          sealVerdict: document.getElementById('sealVerdict').textContent,
          previewsStacked: after.top >= before.bottom - 1,
          gridOneColumn: getComputedStyle(document.querySelector('.theatre-grid')).gridTemplateColumns.split(' ').length === 1
        };
      });
      assert.ok(metrics.scrollWidth <= metrics.innerWidth, 'mobile horizontal overflow: ' + JSON.stringify(metrics));
      assert.ok(metrics.bodyScrollWidth <= metrics.innerWidth, 'mobile body overflow');
      assert.equal(metrics.previewsStacked, true, 'preview panes must stack at 390px');
      assert.equal(metrics.gridOneColumn, true);
      assert.ok(metrics.stageHeight < 1700, 'stage card too tall: ' + metrics.stageHeight);
      assert.ok(metrics.footHeight < 230, 'timeline footer stretched: ' + metrics.footHeight);
      assert.ok(metrics.scrubberHeight < 120, 'scrubber stretched: ' + metrics.scrubberHeight);
      assert.ok(metrics.chaptersOverflow <= 1, 'chapters overflow horizontally: ' + metrics.chaptersOverflow);
      assert.equal(metrics.controls, 5);
      assert.equal(metrics.transportVisible, true);
      assert.deepEqual(metrics.activeChapter, ['Effects']);
      assert.ok(metrics.hint.includes('Effect 02 — modified src/lib.rs'));
      assert.equal(metrics.failed, 0);
      assert.equal(metrics.sealVerdict, 'ACCEPTED');

      // Mobile stage screenshot (hero + stage top, at the modified effect).
      await mobile.addStyleTag({ content: 'html{scroll-behavior:auto!important}' });
      await mobile.evaluate(() => {
        const top = document.getElementById('stage').getBoundingClientRect().top + window.scrollY;
        window.scrollTo(0, Math.max(0, top - 8));
      });
      await mobile.waitForTimeout(300);
      await mobile.screenshot({ path: path.join(ASSETS, 'proof-theatre-mobile.png') });
      shots.push(path.join(ASSETS, 'proof-theatre-mobile.png'));
      assert.ok(fs.existsSync(path.join(ASSETS, 'proof-theatre-mobile.png')));
      assert.ok(fs.statSync(path.join(ASSETS, 'proof-theatre-mobile.png')).size > 40000);
      await mobileContext.close();
    });

    await test('browser: no console errors, failed requests, bad statuses or off-origin requests', async () => {
      for (const [label, telemetryState] of [['desktop', telemetry], ['mobile', mobileTelemetry]]) {
        assert.ok(telemetryState, label + ' telemetry missing');
        assert.deepEqual(telemetryState.pageErrors, [], label + ' page errors');
        assert.deepEqual(telemetryState.consoleErrors, [], label + ' console errors');
        assert.deepEqual(telemetryState.failedRequests, [], label + ' failed requests');
        assert.deepEqual(telemetryState.badStatuses, [], label + ' HTTP >= 400 responses');
        const offOrigin = telemetryState.requests.filter((url) => !url.startsWith(origin + '/') && !url.startsWith('data:') && !url.startsWith('blob:'));
        assert.deepEqual(offOrigin, [], label + ' made off-origin request(s)');
        assert.ok(telemetryState.requests.some((url) => url.endsWith('/aegis.html')), label + ' never loaded aegis.html?');
        assert.ok(telemetryState.requests.some((url) => url.endsWith('/wasm/qat_verify.wasm')), label + ' never loaded qat_verify.wasm?');
        assert.ok(telemetryState.requests.some((url) => url.endsWith('/wasm/sample.aegis.json')), label + ' never loaded sample.aegis.json?');
        assert.ok(!telemetryState.requests.some((url) => /https?:\/\/(?!127\.0\.0\.1)/.test(url)), label + ' contacted an external host');
      }
    });
  } finally {
    try { await browser.close(); } catch (error) { /* ignore */ }
    await new Promise((resolve) => server.close(resolve));
  }

  console.log('\n  screenshots:');
  for (const file of shots) {
    const stat = fs.statSync(file);
    console.log('    ' + path.relative(ROOT, file).replace(/\\/g, '/') + '  (' + Math.round(stat.size / 1024) + ' KB)');
  }
}

await runBrowserPhase();

/* ------------------------------------------------------------------ */
/* Summary                                                             */
/* ------------------------------------------------------------------ */

console.log('\n' + '='.repeat(72));
console.log('QAT Aegis proof-theatre tests: ' + passed + ' passed, ' + failed + ' failed, ' + skipped + ' skipped');
if (failed > 0) {
  console.log('Failures:');
  for (const failure of failures) { console.log('  - ' + failure.name + ': ' + (failure.error && failure.error.message ? failure.error.message : failure.error)); }
}
console.log('='.repeat(72));
process.exitCode = failed > 0 ? 1 : 0;
