import { canonicalize, hashCanonical, deepClone } from '../lib/canonical.mjs';

export const PROOF_SCHEMA = 'qat-proofcarry.trace/v0.1';

/**
 * Proof-carrying computation for the QAT effect domain.
 *
 * A transition is a trace of named rule applications. The witness is the
 * trace; the verifier re-executes the SAME deterministic rules (cheap checks)
 * and refuses any step whose rule id is not registered, whose inputs are
 * out of bounds, or whose output differs. No untrusted computation is ever
 * run by the verifier — this is the "physics" boundary: only named laws.
 */
export const RULES = {
  'order.require_status': (s, a) => { if (s.status !== a.expected) throw new Error('status ' + s.status + ' != ' + a.expected); return {}; },
  'order.refund_full': (s, a) => {
    const remaining = s.amount_minor - s.refunded_minor;
    if (a.amount_minor !== remaining) throw new Error('refund must equal remaining ' + remaining);
    return { status: 'refunded', refunded_minor: s.refunded_minor + a.amount_minor, version: s.version + 1, last_event: 'refund_settled' };
  },
  'order.refuse_over_cap': (s, a) => { if (a.amount_minor > a.cap) throw new Error('over cap'); return {}; },
  'payee.must_match': (s, a) => { if (s.payee !== a.payee) throw new Error('payee mismatch'); return {}; },
  'version.monotonic': (s, a) => { if (a.next_version <= s.version) throw new Error('version not monotonic'); return { version: a.next_version }; }
};

export function runTrace(trace, before) {
  let state = deepClone(before);
  const steps = [];
  let i = 0;
  for (const step of trace.steps) {
    const rule = RULES[step.rule_id];
    if (!rule) throw new Error('unregistered rule ' + step.rule_id);
    const patch = rule(state, step.args);
    for (const [k, v] of Object.entries(patch)) {
      if (step.expect && step.expect[k] !== undefined && step.expect[k] !== v) {
        throw new Error('step ' + i + ' output mismatch on ' + k);
      }
      state[k] = v;
    }
    steps.push({ index: i, rule_id: step.rule_id, args_hash: hashCanonical(step.args), state_hash: hashCanonical(state) });
    i++;
  }
  return { after: state, proof: { schema: PROOF_SCHEMA, steps, after_hash: hashCanonical(state) } };
}

export function verifyTrace(trace, before, expectedAfter) {
  const { after, proof } = runTrace(trace, before);
  const matches = canonicalize(after) === canonicalize(expectedAfter);
  return { valid: matches, recomputed_after_hash: hashCanonical(after), claimed_after_hash: hashCanonical(expectedAfter), steps: proof.steps.length };
}
