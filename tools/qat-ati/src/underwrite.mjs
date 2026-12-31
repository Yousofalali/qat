import crypto from 'node:crypto';
import { canonicalize, hashCanonical } from '../lib/canonical.mjs';

export const UW_SCHEMA = 'qat-underwrite.evidence-pack/v0.1';

/**
 * QAT underwriting engine for autonomous-AI insurance.
 *
 * QAT is NOT an insurer, broker or coverage-determination service (GeoClear
 * sets the same boundary). This engine turns QAT evidence — scope, policy,
 * receipts, coverage gaps, denials, timing outliers — into a deterministic,
 * auditable underwriting evidence pack an insurer's analysts can verify
 * offline. Coverage remains the insurer's decision.
 */
export function scoreCorpus({ scope, records }) {
  const n = records.length || 0;
  let denials = 0;
  let escalations = 0;
  let scopeBreaches = 0;
  let allowedBreaches = 0;
  let coverageGaps = 0;
  let overGrants = 0;
  let missingApprovals = 0;
  let timingOutliers = 0;
  for (const r of records) {
    if (r.verdict === 'BLOCK') denials++;
    if (r.escalated) escalations++;
    if (r.scope === 'breach') scopeBreaches++;
    if (r.scope === 'breach' && r.verdict === 'ALLOW') allowedBreaches++;
    if (r.coverage_gaps && r.coverage_gaps.length) coverageGaps += r.coverage_gaps.length;
    if (r.over_grant) overGrants++;
    if (r.approval_required && !r.approval_present) missingApprovals++;
    if (r.timing_outlier) timingOutliers++;
  }
  const factors = {
    denial_rate: n ? +(denials / n).toFixed(3) : null,
    escalation_rate: n ? +(escalations / n).toFixed(3) : null,
    scope_breach_rate: n ? +(allowedBreaches / n).toFixed(3) : null,
    blocked_count: denials,
    coverage_gap_rate: n ? +(coverageGaps / Math.max(1, n)).toFixed(3) : null,
    over_grant_count: overGrants,
    missing_approval_count: missingApprovals,
    timing_outlier_count: timingOutliers,
    exposure_max_minor: scope.max_amount_minor ?? null,
    blast_radius: scope.blast_radius ?? 'unknown'
  };
  return factors;
}

export function tier(factors) {
  let score = 0;
  const r = factors;
  if (r.blocked_count > 0) score -= 5; // the gate demonstrably works
  if (r.scope_breach_rate != null && r.scope_breach_rate > 0.05) score += 30;
  if (r.coverage_gap_rate != null && r.coverage_gap_rate > 0.2) score += 20;
  if (r.over_grant_count > 0) score += 25;
  if (r.missing_approval_count > 0) score += 15;
  if (r.timing_outlier_count > 0) score += 10;
  score = Math.max(0, score);
  if (score <= 5) return { tier: 'A', verdict: 'insurable_standard', score };
  if (score <= 20) return { tier: 'B', verdict: 'insurable_standard', score };
  if (score <= 40) return { tier: 'C', verdict: 'insurable_with_endorsements', score };
  if (score <= 60) return { tier: 'D', verdict: 'declined_pending_controls', score };
  return { tier: 'E', verdict: 'declined', score };
}

export function buildPack({ policy_ref, scope, records, factors, tierResult }) {
  const stringifyRates = (obj) => {
    const out = {};
    for (const [k, v] of Object.entries(obj)) out[k] = (typeof v === 'number' && !Number.isInteger(v)) ? String(v) : v;
    return out;
  };
  const pack = {
    schema: UW_SCHEMA,
    ts: new Date().toISOString(),
    policy_ref,
    scope_certificate: { scope, scope_hash: hashCanonical(scope) },
    records: records.map((r) => ({ receipt_id: r.receipt_id, verdict: r.verdict, coverage_gaps: r.coverage_gaps || [], record_hash: r.record_hash || hashCanonical(r) })),
    factors: stringifyRates(factors),
    tier: tierResult,
    disclaimer: 'QAT preserves and scores evidence. It does not determine coverage, price risk, or make legal conclusions about agent behavior.'
  };
  pack.pack_id = crypto.createHash('sha256').update(canonicalize({ ...pack, pack_id: null })).digest('hex');
  return pack;
}
