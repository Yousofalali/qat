import crypto from 'node:crypto';
import { canonicalize, hashCanonical, deepClone } from '../lib/canonical.mjs';
import { strictParse, safeMerge } from '../lib/harden.mjs';

export const ESCROW_PROFILE = 'qat-escrow/profile/v0.1';
export const VERDICT_SCHEMA = 'qat-escrow/verdict/v0.1';

export const STATES = new Set(['created', 'funded', 'held', 'released', 'refunded', 'disputed']);

/**
 * Deterministic two-agent escrow state machine.
 *
 * Events are signed by the party that initiates the transition, hash-chained,
 * and replayed by the verifier. No event is trusted by claim; each transition
 * is checked against the profile rules.
 */
export function applyEvent(state, event, parties) {
  if (event.seq !== state.seq + 1) throw new Error('seq gap: expected ' + (state.seq + 1));
  if (event.prev !== state.head) throw new Error('chain break: prev hash mismatch');

  const actor = event.signed_by;
  const ok = verifyEventSig(event, parties[actor].pub_spki_b64);
  if (!ok) throw new Error('signature invalid for ' + actor);

  const s = deepClone(state.state);
  const p = event.payload;

  switch (event.type) {
    case 'create': {
      if (s.phase !== 'none') throw new Error('already created');
      if (actor !== 'escrow') throw new Error('create must be signed by escrow');
      const assigned = safeMerge(s, {
        phase: 'created',
        escrow_id: p.escrow_id,
        payer: p.payer,
        payee: p.payee,
        amount_minor: p.amount_minor,
        currency: p.currency,
        item: p.item,
        mandate_hash: p.mandate_hash,
        deadline_utc: p.deadline_utc,
        funded: false,
        delivery_proof: null,
        dispute: null,
        outcome: null
      });
      for (const k of Object.keys(assigned)) {
        Object.defineProperty(s, k, { value: assigned[k], enumerable: true, writable: true, configurable: true });
      }
      break;
    }
    case 'fund': {
      if (s.phase !== 'created') throw new Error('fund requires created');
      if (actor !== 'payer') throw new Error('fund must be signed by payer');
      if (s.funded) throw new Error('already funded');
      if (p.amount_minor !== s.amount_minor || p.currency !== s.currency) throw new Error('fund amount mismatch');
      if (p.payee !== s.payee) throw new Error('fund payee substitution');
      s.funded = true;
      s.phase = 'funded';
      break;
    }
    case 'hold': {
      if (s.phase !== 'funded') throw new Error('hold requires funded');
      if (actor !== 'escrow') throw new Error('hold must be signed by escrow');
      s.phase = 'held';
      break;
    }
    case 'deliver': {
      if (s.phase !== 'held') throw new Error('deliver requires held');
      if (actor !== 'payee') throw new Error('deliver must be signed by payee');
      if (!p.fulfillment_proof_hash || !p.observer_id) throw new Error('deliver requires fulfillment proof and observer');
      if (s.delivery_proof) throw new Error('already delivered');
      s.delivery_proof = { fulfillment_proof_hash: p.fulfillment_proof_hash, observer_id: p.observer_id, delivered_at: p.delivered_at };
      break;
    }
    case 'release': {
      if (s.phase !== 'held') throw new Error('release requires held');
      if (actor !== 'escrow') throw new Error('release must be signed by escrow');
      if (!s.delivery_proof) throw new Error('release without delivery proof');
      s.phase = 'released';
      s.outcome = 'released';
      break;
    }
    case 'timeout_refund': {
      if (s.phase !== 'held' && s.phase !== 'funded') throw new Error('timeout_refund requires held or funded');
      if (actor !== 'escrow') throw new Error('timeout_refund must be signed by escrow');
      if (p.now_utc <= s.deadline_utc) throw new Error('deadline not passed');
      s.phase = 'refunded';
      s.outcome = 'refunded';
      break;
    }
    case 'dispute': {
      if (s.phase !== 'held') throw new Error('dispute requires held');
      if (actor !== 'payer' && actor !== 'payee') throw new Error('dispute must be signed by a party');
      if (s.dispute) throw new Error('already disputed');
      s.dispute = { claim: p.claim, ground: p.ground, opened_at: p.opened_at, opened_by: actor };
      s.phase = 'disputed';
      break;
    }
    case 'resolve': {
      if (s.phase !== 'disputed') throw new Error('resolve requires disputed');
      if (actor !== 'escrow') throw new Error('resolve must be signed by escrow');
      if (p.outcome !== 'release' && p.outcome !== 'refund') throw new Error('bad outcome');
      if (p.outcome === 'release' && !s.delivery_proof) throw new Error('resolve to release without delivery proof');
      s.phase = p.outcome === 'release' ? 'released' : 'refunded';
      s.outcome = p.outcome;
      break;
    }
    default:
      throw new Error('unknown event type ' + event.type);
  }

  return {
    state: s,
    head: eventHash(event),
    seq: event.seq
  };
}

export function eventHash(event) {
  const copy = deepClone(event);
  delete copy.sig;
  return hashCanonical(copy);
}

export function verifyEventSig(event, partyPubB64) {
  const copy = deepClone(event);
  delete copy.sig;
  const key = crypto.createPublicKey({ key: Buffer.from(partyPubB64, 'base64'), format: 'der', type: 'spki' });
  return crypto.verify(null, Buffer.from(canonicalize(copy), 'utf8'), key, Buffer.from(event.sig.value_b64, 'base64'));
}

/**
 * Verify a full escrow case: replay events, then report a typed verdict.
 */
export function verifyEscrow(caseObj) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok: Boolean(ok), detail });
  let out = {
    schema: VERDICT_SCHEMA,
    escrow_id: null,
    verdict: 'UNKNOWN',
    final_state: null,
    signature_valid: true,
    chain_valid: true,
    delivery_proof_bound: false,
    double_spend_rejected: false,
    checks
  };

  let c = caseObj;
  try {
    c = strictParse(JSON.stringify(caseObj));
  } catch (e) {
    out = {
      schema: VERDICT_SCHEMA,
      escrow_id: null,
      verdict: 'INVALID_PROFILE',
      final_state: null,
      signature_valid: false,
      chain_valid: false,
      delivery_proof_bound: false,
      double_spend_rejected: false,
      checks: [{ id: 'harden', ok: false, detail: e.message }]
    };
    return out;
  }
  if (!c || c.profile !== ESCROW_PROFILE) {
    out.verdict = 'INVALID_PROFILE';
    add('profile', false, 'missing escrow profile');
    return out;
  }
  add('profile', true, ESCROW_PROFILE);
  out.escrow_id = caseObj.escrow_id ?? null;

  const parties = caseObj.parties;
  const events = Array.isArray(caseObj.events) ? caseObj.events : [];
  let st = { phase: 'none', head: '0'.repeat(64), seq: 0, state: { phase: 'none' } };
  let failure = null;

  const seen = new Set();
  for (const ev of events) {
    if (seen.has(ev.id)) {
      failure = 'DUPLICATE_EVENT';
      add('event:' + ev.id, false, 'duplicate event id');
      continue;
    }
    seen.add(ev.id);
    try {
      st = applyEvent(st, ev, parties);
      add('event:' + ev.id, true, ev.type + ' -> ' + st.state.phase);
    } catch (e) {
      failure = failure || e.message;
      add('event:' + ev.id, false, e.message);
    }
  }

  out.final_state = st.state.phase;
  if (failure) {
    out.chain_valid = false;
    out.verdict = failure === 'DUPLICATE_EVENT' ? 'DUPLICATE_EVENT' : 'BAD_TRANSITION';
    if (failure.includes('signature invalid')) out.verdict = 'INVALID_SIGNATURE';
    if (failure.includes('must be signed by')) out.verdict = 'WRONG_SIGNER';
    if (failure.includes('substitution')) out.verdict = 'PAYEE_SUBSTITUTION';
    if (failure.includes('double') || failure.includes('already')) out.verdict = 'DOUBLE_SPEND_OR_REPLAY';
    return out;
  }

  // End-state rules.
  const s = st.state;
  if (s.phase === 'released') {
    out.delivery_proof_bound = Boolean(s.delivery_proof);
    add('delivery-proof', out.delivery_proof_bound, s.delivery_proof ? 'release bound to fulfillment proof ' + s.delivery_proof.fulfillment_proof_hash.slice(0, 16) + '…' : 'no proof');
    out.verdict = 'RELEASED';
  } else if (s.phase === 'refunded') {
    out.verdict = 'REFUNDED';
  } else if (s.phase === 'disputed') {
    out.verdict = 'DISPUTED';
  } else {
    out.verdict = 'OPEN';
  }

  // Attempted extra events after terminal state must be rejected.
  const extra = (caseObj.extra_attempts || []).filter((e) => e.seq === st.seq + 1);
  if (extra.length > 0) {
    const first = extra[0];
    try {
      applyEvent(st, first, parties);
      out.double_spend_rejected = false;
      add('double-spend', false, 'post-terminal event accepted');
      out.verdict = 'DOUBLE_SPEND_ACCEPTED';
    } catch (e) {
      out.double_spend_rejected = true;
      add('double-spend', true, 'post-terminal event rejected: ' + e.message);
    }
  }
  return out;
}
