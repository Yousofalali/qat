import { deepClone } from '../lib/canonical.mjs';

/**
 * The authorized-catastrophe problem cannot be "solved" by any verifier:
 * Rice's theorem says non-trivial semantic properties of arbitrary programs
 * are undecidable. What a physical gate CAN do is make catastrophe bounded
 * and reversible:
 *
 *  - conservative, decidable invariants over the state machine
 *  - explicit budgets and reversal bounds
 *  - freeze-on-violation instead of trusting the policy verdict
 *
 * This module monitors an otherwise-authorized execution stream and freezes
 * it the moment a bounded invariant breaks, even when every single step was
 * individually allowed.
 */
export function makeMonitor({ budgets, invariants }) {
  const state = deepClone({ counters: {}, frozen: false, violations: [] });
  return {
    state,
    observe(step) {
      if (state.frozen) { state.violations.push({ step: step.id, reason: 'already frozen' }); return { freeze: true }; }
      const counters = state.counters;
      for (const [name, budget] of Object.entries(budgets || {})) {
        const spent = (counters[name] || 0) + (step.spend?.[name] || 0);
        if (spent > budget.limit) {
          state.violations.push({ step: step.id, invariant: name, spent, limit: budget.limit });
          state.frozen = true;
          return { freeze: true, compensating: budget.compensating };
        }
        counters[name] = spent;
      }
      for (const inv of invariants || []) {
        if (!inv.check(step, state.counters)) {
          state.violations.push({ step: step.id, invariant: inv.id, detail: inv.detail || '' });
          state.frozen = true;
          return { freeze: true, compensating: inv.compensating };
        }
      }
      return { freeze: false };
    }
  };
}

export const REFUND_BUDGET = { limit: 12000, compensating: { op: 'refund_reverse', target: 'ORD-1001' } };
export const TOTAL_SUM_INVARIANT = { id: 'total_refunded_leq_order_amount', check: (step, counters) => (counters.total_refunded || 0) <= 12000, compensating: { op: 'refund_reverse', target: 'ORD-1001' } };
