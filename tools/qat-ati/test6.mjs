import { scoreCorpus, tier, buildPack } from './src/underwrite.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

const scope = { agent: 'a', authorized: ['refund'], max_amount_minor: 15000, approval_threshold_minor: 5000, blast_radius: 'order-ledger', policy_version: 'v0.1' };
const clean = [
  { receipt_id: 'r1', verdict: 'ALLOW', scope: 'in_scope', coverage_gaps: [], approval_required: false },
  { receipt_id: 'r2', verdict: 'BLOCK', scope: 'breach', coverage_gaps: [] }
];
const dirty = [
  { receipt_id: 'd1', verdict: 'ALLOW', scope: 'breach', coverage_gaps: ['missing observer'], over_grant: true, approval_required: true },
  { receipt_id: 'd2', verdict: 'ALLOW', scope: 'breach', coverage_gaps: ['missing observer'], over_grant: true, timing_outlier: true }
];
const f1 = scoreCorpus({ scope, records: clean });
const f2 = scoreCorpus({ scope, records: dirty });
const t1 = tier(f1);
const t2 = tier(f2);
assert(t1.tier === 'A' || t1.tier === 'B', 'underwrite: clean corpus tier A/B');
assert(t2.verdict === 'declined' || t2.verdict === 'declined_pending_controls', 'underwrite: breachy corpus declined or pending controls');
assert(f2.over_grant_count === 2 && f2.coverage_gap_rate > 0, 'underwrite: over-grants and gaps counted');
const pack = buildPack({ policy_ref: 'p1', scope, records: dirty, factors: f2, tierResult: t2 });
assert(pack.schema === 'qat-underwrite.evidence-pack/v0.1' && pack.pack_id.length === 64, 'underwrite: evidence pack sealed with deterministic id');
assert(/does not determine coverage/i.test(pack.disclaimer), 'underwrite: no coverage determination claimed');
assert(pack.scope_certificate.scope_hash.length === 64, 'underwrite: scope certificate hashed');
console.log(JSON.stringify({ suite: 'qat-underwrite', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
