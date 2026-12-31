import crypto from 'node:crypto';
import { Treasury, FEE_SCHEDULE, escrowReleaseFee, holdFloat, projectFunding, createComputeJob, settleCompute, arbitrageWindow } from './src/economy.mjs';
import { makeSeal } from './src/seal.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

const t = new Treasury();
t.ensure('payer'); t.ensure('payee');
t.ledger.payer = 1000000;

// escrow release fee
const fee = escrowReleaseFee(100000);
assert(fee === 500 && fee > 0, 'economy: hold fee 0.5% of amount');
t.fee('payer', fee, 'escrow-hold');
assert(t.ledger.treasury === fee && t.ledger.payer === 1000000 - fee, 'economy: fee moved to treasury');

// float model
const y = holdFloat(100000, 86400 * 3, 200);
assert(Number.isInteger(y) && y > 0, 'economy: hold float model positive integer');

// funding projection
const proj = projectFunding({ monthlySeals: 1_000_000, monthlyUnderwritePacks: 200, monthlyComputeVolumeMinor: 500_000_000, monthlyDisputes: 20 });
assert(proj.streams.seal_verification === 1_000_000, 'economy: seal stream = volume x fee');
assert(proj.total_monthly_minor > 0 && proj.total_monthly_minor === Object.values(proj.streams).reduce((a, b) => a + b, 0), 'economy: funding model sums');
assert(proj.note.includes('SIMULATED'), 'economy: model explicitly simulated');

// compute marketplace happy path
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const job = createComputeJob({ job_id: 'CJ-1', buyer: 'payer', provider: 'provider', amount_minor: 100000, requirement: { model_digest: 'm'.repeat(64), input_hash: 'i'.repeat(64) }, deadline_utc: '2027-01-30T00:00:00Z' });
t.ensure('escrow');
const seal = makeSeal({ receipt_id: 'out-1', proof_head: 'a'.repeat(64), verdict: 'ALLOW', policy_hash: 'p'.repeat(64), key_id: 'prov-1', privatePem: privateKey });
const r = settleCompute({ treasury: t, job, providerPublicPem: publicKey, outputSeal: seal, now: '2027-01-28T00:00:00Z' });
assert(r.settled === true && job.state === 'released' && r.margin === 3000, 'compute: verified output releases minus 3% margin');
assert(t.ledger.provider === 97000 && t.ledger.treasury >= 3000, 'compute: provider paid, margin to treasury');

// compute marketplace dispute on bad seal
const job2 = createComputeJob({ job_id: 'CJ-2', buyer: 'payer', provider: 'provider', amount_minor: 100000, requirement: {}, deadline_utc: '2027-01-30T00:00:00Z' });
const badSeal = { ...seal, verdict: 'BLOCK' };
const r2 = settleCompute({ treasury: t, job: job2, providerPublicPem: publicKey, outputSeal: badSeal, now: '2027-01-28T00:00:00Z' });
assert(r2.settled === false && job2.state === 'disputed' && r2.seal_status === 'SIGNATURE_INVALID', 'compute: broken seal disputes and charges loser-pays');

// arbitrage window
const aw = arbitrageWindow([{ amount_minor: 100000, hold_seconds: 86400 * 3 }, { amount_minor: 50000, hold_seconds: 86400 * 2 }]);
assert(aw.float_minor_seconds === 100000 * 259200 + 50000 * 172800, 'arbitrage: float seconds correct');
assert(aw.note.includes('MODEL ONLY'), 'arbitrage: not an investment claim');

console.log(JSON.stringify({ suite: 'qat-economy', assertions_passed: passed, assertions_failed: failed, projection: proj }, null, 2));
if (failed > 0) process.exit(1);
