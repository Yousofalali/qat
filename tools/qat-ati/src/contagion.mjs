import crypto from 'node:crypto';
import { canonicalize, hashCanonical, b64, deepClone } from '../lib/canonical.mjs';
import { verifySeal } from './seal.mjs';

export const CVC_SCHEMA = 'qat-sijill.coverification/v1';

/**
 * Cryptographic contamination: viral protocol propagation.
 *
 * Every verification is itself a signed event. A third party that verifies a
 * seal emits a Co-Verification Certificate (CVC). CVCs are sealable and
 * co-verifiable recursively, so trust — and revocation — propagate like a
 * contamination wave through the network. Each hop is signed and recorded,
 * which makes the propagation itself auditable.
 */
export function coVerify(seal, verifierKeyId, verifierPrivatePem, observedStatus) {
  const body = {
    schema: CVC_SCHEMA,
    ts: new Date().toISOString(),
    seal_hash: hashCanonical(deepClone(seal)),
    seal_receipt_id: seal.receipt_id,
    verifier: verifierKeyId,
    observed_status: observedStatus
  };
  const sig = crypto.sign(null, Buffer.from(canonicalize(body), 'utf8'), verifierPrivatePem);
  return { ...body, signature_b64: b64(sig) };
}

export function verifyCvc(cvc, verifierPublicPem, issuerSealPublicPem, seal, revoked = new Set()) {
  const body = deepClone(cvc);
  delete body.signature_b64;
  const sigOk = (() => { try { return crypto.verify(null, Buffer.from(canonicalize(body), 'utf8'), verifierPublicPem, Buffer.from(cvc.signature_b64, 'base64')); } catch { return false; } })();
  if (!sigOk) return { status: 'CVC_SIGNATURE_INVALID' };
  const sealStatus = verifySeal(seal, issuerSealPublicPem, { revoked });
  if (cvc.seal_hash !== hashCanonical(deepClone(seal))) return { status: 'CVC_BOUND_TO_DIFFERENT_SEAL' };
  return { status: 'CVC_VERIFIED', seal_status: sealStatus.status, observed_status: cvc.observed_status };
}

export class ContagionNet {
  constructor() {
    this.certs = [];
    this.bySeal = new Map();
  }

  accept(cvc) {
    this.certs.push(cvc);
    const list = this.bySeal.get(cvc.seal_receipt_id) || [];
    list.push(cvc);
    this.bySeal.set(cvc.seal_receipt_id, list);
  }

  coverage(sealReceiptId) {
    const list = this.bySeal.get(sealReceiptId) || [];
    return { co_verifiers: [...new Set(list.map((c) => c.verifier))].length, certificates: list.length };
  }

  /**
   * Bounded gossip propagation: for each round, every node re-verifies the
   * certificates it has not yet endorsed and emits a CVC. Returns the spread
   * per round. A revoked seal flips observed_status to REVOKED and the
   * revocation contaminates every downstream certificate.
   */
  propagate({ nodes, seal, issuerPublicPem, revoked = new Set(), rounds = 3 }) {
    const log = [];
    let endorsed = new Set();
    for (let round = 1; round <= rounds; round++) {
      const newCerts = [];
      for (const node of nodes) {
        if (endorsed.has(node.id)) continue;
        const status = verifySeal(seal, issuerPublicPem, { revoked });
        const cvc = coVerify(seal, node.id, node.private, status.status);
        newCerts.push(cvc);
        endorsed.add(node.id);
      }
      for (const c of newCerts) this.accept(c);
      log.push({ round, newly_endorsed: newCerts.length, coverage: this.coverage(seal.receipt_id).co_verifiers });
      if (endorsed.size >= nodes.length) break;
    }
    return { rounds: log, total_co_verifiers: this.coverage(seal.receipt_id).co_verifiers, certificates: this.certs.length };
  }
}

export function contaminationScore(net, sealReceiptId) {
  const c = net.coverage(sealReceiptId);
  return { score: c.co_verifiers, co_verifiers: c.co_verifiers, certificates: c.certificates, level: c.co_verifiers === 0 ? 'none' : c.co_verifiers < 3 ? 'seeded' : c.co_verifiers < 10 ? 'epidemic' : 'pandemic' };
}
