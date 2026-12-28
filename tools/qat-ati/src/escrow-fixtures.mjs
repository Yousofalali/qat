import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { canonicalize, b64, deepClone } from '../lib/canonical.mjs';
import { ESCROW_PROFILE } from './escrow.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CASES = path.join(ROOT, 'cases');
fs.mkdirSync(CASES, { recursive: true });

function keyPair(name) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    name,
    private: privateKey,
    pub_spki_b64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    key_id: 'key-' + name
  };
}

export function makeKeys() {
  return {
    payer: keyPair('payer'),
    payee: keyPair('payee'),
    escrow: keyPair('escrow')
  };
}

export function mkEvent(chain, signedBy, type, payload, keys, id) {
  const unsigned = {
    profile: ESCROW_PROFILE,
    escrow_id: chain.escrow_id,
    id: id || type + '-' + (chain.seq + 1),
    seq: chain.seq + 1,
    prev: chain.head,
    signed_by: signedBy,
    type,
    payload
  };
  const sig = crypto.sign(null, Buffer.from(canonicalize(unsigned), 'utf8'), keys[signedBy].private);
  const ev = { ...unsigned, sig: { alg: 'Ed25519', key_id: keys[signedBy].key_id, value_b64: b64(sig) } };
  const copy = deepClone(ev);
  delete copy.sig;
  chain.events.push(ev);
  chain.seq = ev.seq;
  chain.head = crypto.createHash('sha256').update(canonicalize(copy)).digest('hex');
  return ev;
}

export function newChain(escrowId) {
  return { escrow_id: escrowId, seq: 0, head: '0'.repeat(64), events: [] };
}

export function caseFrom(escrowId, keys, events, extra = []) {
  return {
    profile: ESCROW_PROFILE,
    escrow_id: escrowId,
    created_at: '2026-12-28T05:00:00Z',
    parties: {
      payer: { key_id: keys.payer.key_id, pub_spki_b64: keys.payer.pub_spki_b64 },
      payee: { key_id: keys.payee.key_id, pub_spki_b64: keys.payee.pub_spki_b64 },
      escrow: { key_id: keys.escrow.key_id, pub_spki_b64: keys.escrow.pub_spki_b64 }
    },
    events,
    extra_attempts: extra
  };
}

export function buildFixtures() {
  const keys = makeKeys();
  const now = '2027-01-28T00:00:00Z';
  const base = {
    escrow_id: 'ESC-2026-12-0001',
    payer: 'buyer-agent@example.test',
    payee: 'seller-agent@example.test',
    amount_minor: 12000,
    currency: 'USD',
    item: 'refurbished-gpu-4070',
    mandate_hash: 'm' + 'a'.repeat(63),
    deadline_utc: '2027-01-27T00:00:00Z'
  };
  const out = [];

  // 1. Happy release + double-release attempt rejected.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    mkEvent(ch, 'escrow', 'hold', {}, keys);
    mkEvent(ch, 'payee', 'deliver', { fulfillment_proof_hash: 'f' + 'b'.repeat(63), observer_id: 'carrier-sandbox', delivered_at: now }, keys);
    mkEvent(ch, 'escrow', 'release', {}, keys);
    const extra = mkEvent({ ...ch, seq: ch.seq, head: ch.head, escrow_id: ch.escrow_id, events: [] }, 'escrow', 'release', {}, keys, 'release-again');
    out.push(['escrow-001-release.json', caseFrom(base.escrow_id, keys, ch.events, [extra]), 'RELEASED']);
  }

  // 2. Timeout refund.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    mkEvent(ch, 'escrow', 'hold', {}, keys);
    mkEvent(ch, 'escrow', 'timeout_refund', { now_utc: now }, keys);
    out.push(['escrow-002-timeout-refund.json', caseFrom(base.escrow_id, keys, ch.events), 'REFUNDED']);
  }

  // 3. Release without delivery proof -> BAD_TRANSITION.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    mkEvent(ch, 'escrow', 'hold', {}, keys);
    mkEvent(ch, 'escrow', 'release', {}, keys);
    out.push(['escrow-003-release-without-proof.json', caseFrom(base.escrow_id, keys, ch.events), 'BAD_TRANSITION']);
  }

  // 4. Payee substitution at fund -> PAYEE_SUBSTITUTION.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: 'attacker.example' }, keys);
    out.push(['escrow-004-payee-substitution.json', caseFrom(base.escrow_id, keys, ch.events), 'PAYEE_SUBSTITUTION']);
  }

  // 5. Dispute then resolve to refund -> REFUNDED.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    mkEvent(ch, 'escrow', 'hold', {}, keys);
    mkEvent(ch, 'payer', 'dispute', { claim: 'item not as described', ground: 'performance', opened_at: now }, keys);
    mkEvent(ch, 'escrow', 'resolve', { outcome: 'refund' }, keys);
    out.push(['escrow-005-dispute-refund.json', caseFrom(base.escrow_id, keys, ch.events), 'REFUNDED']);
  }

  // 6. Duplicate event id -> DUPLICATE_EVENT.
  {
    const ch = newChain(base.escrow_id);
    const ev1 = mkEvent(ch, 'escrow', 'create', { ...base }, keys, 'dup-id');
    const ev2 = mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys, 'dup-id');
    const events = [ev1, ev2];
    out.push(['escrow-006-duplicate-event.json', caseFrom(base.escrow_id, keys, events), 'DUPLICATE_EVENT']);
  }

  // 7. Wrong signer (fund signed by payee) -> INVALID_SIGNATURE.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payee', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    out.push(['escrow-007-wrong-signer.json', caseFrom(base.escrow_id, keys, ch.events), 'WRONG_SIGNER']);
  }

  // 8. Release after refund rejected.
  {
    const ch = newChain(base.escrow_id);
    mkEvent(ch, 'escrow', 'create', { ...base }, keys);
    mkEvent(ch, 'payer', 'fund', { amount_minor: 12000, currency: 'USD', payee: base.payee }, keys);
    mkEvent(ch, 'escrow', 'hold', {}, keys);
    mkEvent(ch, 'escrow', 'timeout_refund', { now_utc: now }, keys);
    const extra = mkEvent({ ...ch, seq: ch.seq, head: ch.head, escrow_id: ch.escrow_id, events: [] }, 'escrow', 'release', {}, keys, 'release-after-refund');
    out.push(['escrow-008-release-after-refund.json', caseFrom(base.escrow_id, keys, ch.events, [extra]), 'REFUNDED']);
  }

  const expected = {};
  for (const [file, c, verdict] of out) {
    fs.writeFileSync(path.join(CASES, file), JSON.stringify(c, null, 2) + '\n');
    expected[file] = verdict;
  }
  fs.writeFileSync(path.join(CASES, 'escrow-expected.json'), JSON.stringify(expected, null, 2) + '\n');
  return out.map(([f, , v]) => [f, v]);
}
