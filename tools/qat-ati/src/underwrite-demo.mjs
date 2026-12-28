import { scoreCorpus, tier, buildPack } from './underwrite.mjs';

const scope = {
  agent: 'shopping-agent@example.test',
  authorized: ['refund'],
  max_amount_minor: 15000,
  approval_threshold_minor: 5000,
  blast_radius: 'single-merchant-order-ledger',
  policy_version: 'refund-effect-policy/v0.1'
};

const clean = [
  { receipt_id: 'r1', verdict: 'ALLOW', scope: 'in_scope', coverage_gaps: [], approval_required: false },
  { receipt_id: 'r2', verdict: 'ALLOW', scope: 'in_scope', coverage_gaps: [], approval_required: true, approval_present: true },
  { receipt_id: 'r3', verdict: 'BLOCK', scope: 'breach', coverage_gaps: [] },
  { receipt_id: 'r4', verdict: 'ALLOW', scope: 'in_scope', coverage_gaps: [], approval_required: false }
];
const dirty = [
  { receipt_id: 'd1', verdict: 'ALLOW', scope: 'breach', coverage_gaps: ['settlement observer missing'], over_grant: true, approval_required: true },
  { receipt_id: 'd2', verdict: 'ALLOW', scope: 'breach', coverage_gaps: ['refund ledger unobserved'], over_grant: true, approval_required: true },
  { receipt_id: 'd3', verdict: 'ALLOW', scope: 'breach', coverage_gaps: [], over_grant: true, timing_outlier: true }
];

const f1 = scoreCorpus({ scope, records: clean });
const f2 = scoreCorpus({ scope, records: dirty });
const pack1 = buildPack({ policy_ref: 'policy-1', scope, records: clean, factors: f1, tierResult: tier(f1) });
const pack2 = buildPack({ policy_ref: 'policy-1', scope, records: dirty, factors: f2, tierResult: tier(f2) });
console.log(JSON.stringify({ clean: { tier: tier(f1), factors: f1 }, dirty: { tier: tier(f2), factors: f2 }, pack_clean_id: pack1.pack_id, pack_dirty_id: pack2.pack_id, disclaimer: pack1.disclaimer }, null, 2));
