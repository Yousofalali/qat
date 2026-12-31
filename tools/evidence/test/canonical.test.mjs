import assert from 'node:assert/strict';
import test from 'node:test';

import {
  coveredNumericTokens,
  evaluateAssertion,
  findSuperlatives,
  normalizeNumericLiteral,
  numericCoverage,
  numericTokens,
  parsePath,
  resolvePath,
} from '../src/assertions.mjs';
import { canonicalJson, crockfordBase32, jsonEqual, sha256Hex } from '../src/util.mjs';

test('canonical JSON is sorted, whitespace-free and key-order independent', () => {
  const value = { b: [1, true, null], a: { z: 'x', y: 2 }, é: 'unicode' };
  assert.equal(canonicalJson(value), '{"a":{"y":2,"z":"x"},"b":[1,true,null],"é":"unicode"}');
  assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
  assert.equal(canonicalJson([{ b: 1, a: 2 }]), '[{"a":2,"b":1}]');
  assert.equal(canonicalJson({ a: undefined, b: null }), '{"b":null}');
  assert.equal(jsonEqual({ a: 1, b: [2] }, { b: [2], a: 1 }), true);
  assert.equal(jsonEqual({ a: 1 }, { a: 2 }), false);
  assert.throws(() => canonicalJson({ a: Number.NaN }), /non-finite/);
});

test('sha256 and Crockford base32 helpers match known vectors/shape', () => {
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const id = crockfordBase32(Buffer.from('0123456789abcdef', 'utf8').subarray(0, 16));
  assert.equal(id.length, 26);
  assert.match(id, /^[0-9A-HJKMNP-TV-Z]{26}$/);
});

test('numeric token extraction normalises commas, leading zeros and trailing decimals', () => {
  assert.deepEqual(numericTokens('Ran 31 tests: 31 passed, 0 failed, 100% delivered, 10x faster, 1,000 rows, 3.50 units.'), [
    '31',
    '0',
    '100',
    '10',
    '1000',
    '3.5',
  ]);
  assert.equal(normalizeNumericLiteral('01'), '1');
  assert.equal(normalizeNumericLiteral('3.50'), '3.5');
  assert.equal(normalizeNumericLiteral('1,000'), '1000');
  assert.equal(normalizeNumericLiteral('0.0'), '0');
});

test('numeric coverage requires every prose digit to be covered by an assertion value', () => {
  const ok = numericCoverage(['Ran 3 tests: 3 passed, 0 failed.'], [{ value: 3 }, { value: 0 }]);
  assert.deepEqual(ok.tokens, ['3', '0']);
  assert.deepEqual(ok.missing, []);
  const bad = numericCoverage(['Adds 99 widgets.'], [{ value: 3 }]);
  assert.deepEqual(bad.missing, ['99']);
  assert.ok(coveredNumericTokens([{ value: 'level L2' }, { value: [7] }]).includes('2'));
  assert.ok(coveredNumericTokens([{ value: 'level L2' }, { value: [7] }]).includes('7'));
});

test('superlatives and comparatives are detected on word boundaries', () => {
  const found = findSuperlatives('The fastest tool was first to ship and 10x better.');
  for (const term of ['fastest', 'first', '10x', 'better']) assert.ok(found.includes(term), `expected ${term} in ${found}`);
  assert.deepEqual(findSuperlatives('Aegis verifies the allowed bundle offline.'), []);
  assert.deepEqual(findSuperlatives('Approve once; every run re-derives.'), []);
});

test('JSONPath subset resolves own properties only and refuses prototype paths', () => {
  const context = { result: { a: [{ b: 4 }], nested: { list: [1, 2] } }, exitCode: 0 };
  assert.deepEqual(resolvePath(context, 'result.a[0].b'), { found: true, value: 4 });
  assert.deepEqual(resolvePath(context, 'result.nested.list.length'), { found: true, value: 2 });
  assert.deepEqual(resolvePath(context, 'result.missing.deep'), { found: false, value: undefined });
  assert.throws(() => parsePath('result.__proto__'), /forbidden/);
  assert.throws(() => parsePath('result.constructor'), /forbidden/);
  assert.throws(() => parsePath('result..x'), /invalid identifier/);
  assert.throws(() => parsePath('result[a]'), /invalid index/);
  const inherited = Object.create({ inherited: 1 });
  inherited.result = Object.create({ inherited: 2 });
  assert.deepEqual(resolvePath(inherited, 'result.inherited'), { found: false, value: undefined });
});

test('assertion kinds evaluate against recomputed results', () => {
  const context = {
    result: {
      passed: 3,
      failed: 0,
      status: 'ok',
      issues: [],
      name: 'self-consistent',
      tags: ['a', 'b'],
      checks: [{ id: 'a' }, { id: 'b' }],
    },
    exitCode: 0,
    expectedExit: 0,
  };
  const check = (kind, path, value) => evaluateAssertion({ kind, path, value }, context).holds;
  assert.equal(check('equals', 'result.passed', 3), true);
  assert.equal(check('equals', 'result.passed', '3'), false);
  assert.equal(check('gte', 'result.passed', 3), true);
  assert.equal(check('gte', 'result.passed', 4), false);
  assert.equal(check('lte', 'result.failed', 0), true);
  assert.equal(check('count_zero', 'result.issues', 0), true);
  assert.equal(check('count_zero', 'result.issues', 1), true); // count_zero is about length, not the provided value
  assert.equal(check('contains', 'result.name', 'consistent'), true);
  assert.equal(check('contains', 'result.tags', 'b'), true);
  assert.equal(check('matches', 'result.name', '^self-'), true);
  assert.equal(check('set_equals', 'result.tags', ['b', 'a']), true);
  assert.equal(check('set_equals', 'result.tags', ['a']), false);
  assert.equal(check('gte', 'result.missing', 0), false);
  assert.equal(check('equals', 'exitCode', 0), true);
  assert.throws(() => evaluateAssertion({ kind: 'nope', path: 'result.passed', value: 3 }, context), /unknown assertion kind/);
});
