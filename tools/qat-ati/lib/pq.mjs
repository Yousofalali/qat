import crypto from 'node:crypto';
import { b64, unb64 } from './canonical.mjs';

/**
 * Post-quantum sovereign root: hybrid Ed25519 + ML-DSA-65.
 *
 * Two independent signature layers over one digest. A verifier can require
 * both (sovereign mode), only the classical half (legacy clients), or only
 * the PQ half (Q-day posture). On Q-day the classical half may be forged by a
 * quantum adversary; the ML-DSA half still holds. A classical-only breach
 * cannot forge the PQ half, and an ML-DSA implementation failure cannot
 * silently break legacy verification.
 */
export function generateSovereignRoot() {
  return {
    classical: crypto.generateKeyPairSync('ed25519'),
    pq: crypto.generateKeyPairSync('ml-dsa-65')
  };
}

export function hybridSign(digestHex, classicalPrivate, pqPrivate) {
  const buf = Buffer.from(digestHex, 'hex');
  return {
    alg: 'hybrid-ed25519-mldsa65',
    classical_b64: b64(crypto.sign(null, buf, classicalPrivate)),
    pq_b64: b64(crypto.sign(null, buf, pqPrivate))
  };
}

export function hybridVerify(digestHex, sig, classicalPublic, pqPublic, mode = 'both') {
  const buf = Buffer.from(digestHex, 'hex');
  let classicalOk = false;
  let pqOk = false;
  try {
    classicalOk = crypto.verify(null, buf, classicalPublic, unb64(sig.classical_b64));
  } catch {}
  try {
    pqOk = crypto.verify(null, buf, pqPublic, unb64(sig.pq_b64));
  } catch {}
  if (mode === 'classical') return classicalOk;
  if (mode === 'pq') return pqOk;
  return classicalOk && pqOk;
}
