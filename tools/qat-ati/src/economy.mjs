import crypto from 'node:crypto';
import { canonicalize, hashCanonical } from '../lib/canonical.mjs';
import { makeSeal, verifySeal } from './seal.mjs';

export const ECONOMY_SCHEMA = 'qat-economy.model/v0.1';

/**
 * Self-funding engine: escrow fees, dispute loser-pays, seal verification
 * fees, compute marketplace margin, and hold-period float — all deterministic
 * and auditable. This is a MODEL of protocol economics, not a custody or
 * investment claim: no real funds, no yield promise.
 */
export class Treasury {
  constructor() {
    this.ledger = { treasury: 0 };
    this.fees = [];
    this.transfers = [];
  }

  ensure(account) { if (!(account in this.ledger)) this.ledger[account] = 0; }

  move(from, to, amount, reason) {
    this.ensure(from); this.ensure(to);
    if (this.ledger[from] < amount) throw new Error('insufficient funds in ' + from);
    this.ledger[from] -= amount;
    this.ledger[to] += amount;
    this.transfers.push({ ts: new Date().toISOString(), from, to, amount_minor: amount, reason });
    return amount;
  }

  fee(from, amount, reason) {
    const f = { ts: new Date().toISOString(), payer: from, amount_minor: amount, reason };
    this.fees.push(f);
    this.move(from, 'treasury', amount, reason);
    return f;
  }
}

export const FEE_SCHEDULE = {
  escrow_hold_bps: 50,          // 0.5% of hold amount
  dispute_loser_pays_minor: 500, // flat loser-pays
  seal_verify_minor: 1,          // per seal verification
  underwrite_pack_minor: 5000,   // per evidence pack
  compute_margin_bps: 300        // 3% compute marketplace margin
};

export function escrowReleaseFee(amountMinor) {
  return Math.max(1, Math.floor(amountMinor * FEE_SCHEDULE.escrow_hold_bps / 10000));
}

export function holdFloat(holdAmountMinor, holdSeconds, annualRateBps = 200) {
  return Math.floor(holdAmountMinor * (annualRateBps / 10000) * (holdSeconds / 31536000));
}

export function projectFunding({ monthlySeals, monthlyUnderwritePacks, monthlyComputeVolumeMinor, avgHoldDays = 3, avgEscrowMinor = 100000, monthlyDisputes = 20 }) {
  const seal = monthlySeals * FEE_SCHEDULE.seal_verify_minor;
  const packs = monthlyUnderwritePacks * FEE_SCHEDULE.underwrite_pack_minor;
  const compute = Math.floor(monthlyComputeVolumeMinor * FEE_SCHEDULE.compute_margin_bps / 10000);
  const holdFeePerEscrow = escrowReleaseFee(avgEscrowMinor);
  const escrowFees = monthlyDisputes * 12 * holdFeePerEscrow; // assume 12 escrows per dispute flow
  const disputes = monthlyDisputes * FEE_SCHEDULE.dispute_loser_pays_minor;
  const floatYield = holdFloat(avgEscrowMinor * monthlyDisputes * 12, avgHoldDays * 86400);
  const total = seal + packs + compute + escrowFees + disputes + floatYield;
  return {
    model: ECONOMY_SCHEMA,
    assumptions: { monthlySeals, monthlyUnderwritePacks, monthlyComputeVolumeMinor, avgHoldDays, avgEscrowMinor, monthlyDisputes },
    streams: { seal_verification: seal, underwrite_packs: packs, compute_margin: compute, escrow_hold_fees: escrowFees, dispute_loser_pays: disputes, hold_float_yield_model: floatYield },
    total_monthly_minor: total,
    note: 'SIMULATED ECONOMICS: no real custody, no yield promise; hold_float is a model over hypothetical escrow float'
  };
}

/**
 * Compute marketplace: a job only settles when the output receipt verifies
 * under the provider's pinned key. Escrow holds the buyer's funds; release
 * pays provider minus margin; mismatch opens a dispute; loser pays.
 */
export function createComputeJob({ job_id, buyer, provider, amount_minor, requirement, deadline_utc }) {
  return {
    job_id,
    buyer,
    provider,
    amount_minor,
    requirement,
    deadline_utc,
    state: 'requested',
    output_seal: null,
    hash: hashCanonical({ job_id, buyer, provider, amount_minor, requirement, deadline_utc })
  };
}

export function settleCompute({ treasury, job, providerPublicPem, outputSeal, now }) {
  treasury.ensure(job.buyer);
  treasury.move(job.buyer, 'escrow', job.amount_minor, 'compute-fund:' + job.job_id);
  job.state = 'funded';
  const sv = verifySeal(outputSeal, providerPublicPem);
  if (sv.status !== 'VERIFIED') {
    job.state = 'disputed';
    treasury.fee(job.buyer, FEE_SCHEDULE.dispute_loser_pays_minor, 'compute-dispute:' + job.job_id);
    return { settled: false, state: 'disputed', seal_status: sv.status };
  }
  if (job.deadline_utc && now > job.deadline_utc) {
    job.state = 'disputed';
    treasury.fee('escrow', FEE_SCHEDULE.dispute_loser_pays_minor, 'compute-late:' + job.job_id);
    treasury.move('escrow', job.buyer, job.amount_minor, 'compute-refund:' + job.job_id);
    return { settled: false, state: 'disputed', reason: 'deadline' };
  }
  const margin = Math.floor(job.amount_minor * FEE_SCHEDULE.compute_margin_bps / 10000);
  treasury.move('escrow', job.provider, job.amount_minor - margin, 'compute-payout:' + job.job_id);
  treasury.move('escrow', 'treasury', margin, 'compute-margin:' + job.job_id);
  job.state = 'released';
  job.output_seal = outputSeal.receipt_id;
  return { settled: true, state: 'released', margin, seal_status: sv.status };
}

export function arbitrageWindow(escrowFlows, rateBps = 200) {
  const float = escrowFlows.reduce((acc, f) => acc + f.amount_minor * (f.hold_seconds || 0), 0);
  const yieldModel = Math.floor(float * (rateBps / 10000) / 31536000);
  return { float_minor_seconds: float, yield_model_minor: yieldModel, rate_bps: rateBps, note: 'MODEL ONLY — not an investment or custody claim' };
}
