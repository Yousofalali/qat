import crypto from 'node:crypto';
import { canonicalize, hashCanonical, b64, unb64, deepClone } from '../lib/canonical.mjs';

export const SEAL_SCHEMA = 'qat-sijill.seal/v1';

/**
 * Sijill Seal — the HTTPS lock icon for the agentic web.
 *
 * A compact, offline-verifiable badge over one decision/receipt: receipt id,
 * proof head, policy hash, verdict, issuer. Anyone holding the issuer key can
 * check the seal without contacting any service. This is the trust indicator
 * every agent action carries; it says what was verified, never more.
 */
export function makeSeal({ receipt_id, proof_head, verdict, policy_hash, key_id, privatePem, pqPrivate, pqPublic }) {
  const body = {
    schema: SEAL_SCHEMA,
    ts: new Date().toISOString(),
    receipt_id,
    proof_head,
    verdict,
    policy_hash,
    key_id
  };
  const sig = crypto.sign(null, Buffer.from(canonicalize(body), 'utf8'), privatePem);
  const seal = { ...body, signature_b64: b64(sig) };
  if (pqPrivate) {
    seal.pq_signature_b64 = b64(crypto.sign(null, Buffer.from(canonicalize(body), 'utf8'), pqPrivate));
    seal.pq_alg = 'ml-dsa-65';
  }
  return seal;
}

export function verifySeal(seal, publicPem, { revoked = new Set(), pqPublic } = {}) {
  const body = deepClone(seal);
  const pqSig = body.pq_signature_b64;
  delete body.signature_b64;
  delete body.pq_signature_b64;
  delete body.pq_alg;
  let sigOk = false;
  try {
    sigOk = crypto.verify(null, Buffer.from(canonicalize(body), 'utf8'), publicPem, unb64(seal.signature_b64));
  } catch {}
  let pqOk = true;
  if (pqSig != null) {
    try {
      pqOk = crypto.verify(null, Buffer.from(canonicalize(body), 'utf8'), pqPublic, unb64(pqSig));
    } catch { pqOk = false; }
  }
  if (revoked.has(seal.receipt_id)) return { status: 'REVOKED', signature_valid: sigOk, pq_valid: pqOk };
  if (!sigOk || !pqOk) return { status: 'SIGNATURE_INVALID', signature_valid: sigOk, pq_valid: pqOk };
  return { status: 'VERIFIED', signature_valid: true, pq_valid: pqOk };
}

export function badge(status, format = 'ascii') {
  if (format === 'svg') {
    const color = status === 'VERIFIED' ? '#2f9e63' : status === 'REVOKED' ? '#d64533' : status === 'SIGNATURE_INVALID' ? '#d64533' : '#8f9b94';
    const text = status === 'VERIFIED' ? 'SIJILL VERIFIED' : status === 'REVOKED' ? 'SIJILL REVOKED' : status === 'SIGNATURE_INVALID' ? 'SIJILL BROKEN' : 'SIJILL UNKNOWN';
    return `<svg xmlns="http://www.w3.org/2000/svg" width="210" height="28"><rect width="210" height="28" rx="6" fill="#0b0e0d" stroke="${color}"/><path d="M12 13v-2a5 5 0 0 1 10 0v2h2v9H10v-9z" fill="${color}"/><text x="34" y="19" font-family="ui-monospace,monospace" font-size="11" fill="${color}">${text}</text></svg>`;
  }
  const map = { VERIFIED: '🔒 SIJILL VERIFIED', REVOKED: '🔓 SIJILL REVOKED', SIGNATURE_INVALID: '⛔ SIJILL BROKEN', UNKNOWN: '◌ SIJILL UNKNOWN' };
  return map[status] || map.UNKNOWN;
}
