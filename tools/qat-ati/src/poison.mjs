import { verifySeal } from './seal.mjs';
import { verifyPassport } from './computepassport.mjs';
import { unverifiedMarker } from './mcp-proxy.mjs';

/**
 * Poison the well for unverified AI.
 *
 * The asymmetric move is not to defeat unverified agents one by one — it is
 * to make the unsealed path the refused path everywhere at once:
 *
 *   1. Every boundary defaults to SEAL-REQUIRED (fail closed).
 *   2. Anything unsealed gets a visible QUARANTINE tag instead of silence.
 *   3. Revocation and co-verification propagate, so a compromised agent's
 *      neighbors refuse it too (contagion).
 *   4. Regulated/compute/insurance surfaces only accept passport + seal.
 *
 * This module implements the strict enforcement points used by the
 * middleware, gate and marketplaces.
 */
export function wellGate({ seal, sealPublicPem, passport, passportPublicPem, revoked = new Set(), requirePassport = false, now }) {
  const report = { sealed: false, passport_ok: null, verdict: 'QUARANTINE', reasons: [] };
  if (!seal) {
    report.reasons.push('no seal');
    report.tag = unverifiedMarker('agent', 'no-seal');
    return report;
  }
  const sv = verifySeal(seal, sealPublicPem, { revoked });
  if (sv.status !== 'VERIFIED') {
    report.reasons.push('seal:' + sv.status);
    report.tag = unverifiedMarker('agent', 'seal-' + sv.status);
    return report;
  }
  report.sealed = true;
  if (requirePassport) {
    if (!passport) {
      report.reasons.push('no passport');
      report.tag = unverifiedMarker('agent', 'no-passport');
      return report;
    }
    const pv = verifyPassport(passport, passportPublicPem, { now: now || new Date().toISOString() });
    report.passport_ok = pv.signature_valid && pv.root_recomputed && !pv.expired;
    if (!report.passport_ok) {
      report.reasons.push('passport invalid');
      report.tag = unverifiedMarker('agent', 'passport-invalid');
      return report;
    }
  }
  report.verdict = 'SEALED';
  report.tag = null;
  return report;
}

export function wellScoreboard(entries) {
  const sealed = entries.filter((e) => e.verdict === 'SEALED').length;
  const total = entries.length || 1;
  return {
    schema: 'qat-well.scoreboard/v1',
    sealed,
    quarantined: total - sealed,
    total: entries.length,
    sealed_ratio: +(sealed / total).toFixed(3),
    entries: entries.map((e) => ({ subject: e.subject || e.tag?.subject || 'agent', verdict: e.verdict, reasons: e.reasons || [] }))
  };
}
