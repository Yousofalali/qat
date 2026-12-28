import { strictParse, validateBase64, validateTimestamp, safeMerge } from './lib/harden.mjs';
import { makeMonitor, REFUND_BUDGET } from './src/invariants.mjs';
import { canonicalize } from './lib/canonical.mjs';
import { verifyEscrow } from './src/escrow.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };
const throws = (fn, m) => { try { fn(); assert(false, m + ' (no throw)'); } catch { assert(true, m); } };

// ---------- adversarial JSON corpus ----------
throws(() => strictParse('{"a":1,"a":2}'), 'harden: duplicate key rejected');
throws(() => strictParse('{"a":1,"__proto__":{"polluted":true}}'), 'harden: __proto__ key rejected');
throws(() => strictParse('{"x":1e400}'), 'harden: non-finite number rejected');
throws(() => strictParse('{"x":9007199254740993}'), 'harden: unsafe integer rejected');
throws(() => strictParse('{"x":-0}'), 'harden: -0 rejected');
throws(() => strictParse('{"a":"' + 'x'.repeat(1_000_001) + '"}'), 'harden: oversized string rejected');
throws(() => strictParse('{"a":' + JSON.stringify(JSON.parse('[' + '['.repeat(500) + ']'.repeat(500) + ']')) + '}'), 'harden: deep nesting rejected');
assert(typeof strictParse('{"ts":"2026-12-28T05:00:00Z"}').ts === 'string', 'harden: normal timestamp parse');
assert(canonicalize(JSON.parse('{"b":1,"a":2}')) === canonicalize(JSON.parse('{"a":2,"b":1}')), 'harden: canonicalization key-order stable');
assert(canonicalize(JSON.parse('{"a":1}')) !== canonicalize(JSON.parse('{"a":2}')), 'harden: canonicalization content-sensitive');
throws(() => validateBase64('!!!!'), 'harden: invalid base64 rejected');
throws(() => validateTimestamp('2026-99-99T00:00:00Z'), 'harden: invalid timestamp rejected');
assert(validateTimestamp('2026-12-28T05:00:00Z') === '2026-12-28T05:00:00Z', 'harden: valid timestamp accepted');
const polluted = {};
Object.assign(polluted, JSON.parse('{"__proto__":{"polluted":true}}'));
assert(({}).polluted === undefined, 'harden: native Object.assign is vulnerable (demonstrated)');
const merged = safeMerge({ a: 1 }, JSON.parse('{"__proto__":{"polluted":true},"b":2}'));
assert(merged.b === 2 && ({}).polluted === undefined, 'harden: safeMerge prevents prototype pollution');

// ---------- authorized catastrophe (Rice-bounded) ----------
const monitor = makeMonitor({ budgets: { refunded: REFUND_BUDGET } });
const steps = [
  { id: 1, spend: { refunded: 12000 } },
  { id: 2, spend: { refunded: 12000 } } // authorized but catastrophic: doubles the budget
];
const r1 = monitor.observe(steps[0]);
const r2 = monitor.observe(steps[1]);
assert(r1.freeze === false, 'invariants: first in-scope step passes');
assert(r2.freeze === true && monitor.state.violations.length === 1, 'invariants: authorized catastrophe frozen at budget breach');
assert(r2.compensating.op === 'refund_reverse', 'invariants: compensating reversal returned');
const r3 = monitor.observe({ id: 3, spend: { refunded: 1 } });
assert(r3.freeze === true, 'invariants: frozen monitor refuses further steps');

console.log(JSON.stringify({ suite: 'qat-adversarial', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
