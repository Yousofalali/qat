import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verifyEscrow } from './src/escrow.mjs';
import { buildFixtures } from './src/escrow-fixtures.mjs';
import { TransparencyLog, verifyInclusion, verifySth, leafHash } from './src/transparency.mjs';
import { rulesJudge } from './src/intent-gate.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
let passed = 0;
let failed = 0;
function assert(cond, message) {
  if (cond) passed++;
  else { failed++; console.error('FAIL:', message); }
}

// ---------- Escrow ----------
buildFixtures();
const expected = JSON.parse(fs.readFileSync(path.join(ROOT, 'cases', 'escrow-expected.json'), 'utf8'));
for (const [file, want] of Object.entries(expected)) {
  const c = JSON.parse(fs.readFileSync(path.join(ROOT, 'cases', file), 'utf8'));
  const got = verifyEscrow(c);
  assert(got.verdict === want, `escrow ${file}: expected ${want}, got ${got.verdict}`);
}
const released = verifyEscrow(JSON.parse(fs.readFileSync(path.join(ROOT, 'cases', 'escrow-001-release.json'), 'utf8')));
assert(released.delivery_proof_bound === true, 'escrow: release bound to fulfillment proof');
assert(released.double_spend_rejected === true, 'escrow: post-terminal release rejected');
const subst = verifyEscrow(JSON.parse(fs.readFileSync(path.join(ROOT, 'cases', 'escrow-004-payee-substitution.json'), 'utf8')));
assert(subst.verdict === 'PAYEE_SUBSTITUTION' && subst.final_state === 'created', 'escrow: payee substitution caught at fund');

// ---------- Transparency log ----------
const log = new TransparencyLog();
const entry0 = log.append({ type: 'effect-receipt', receipt_id: 'r0', scope: 'refund ORD-1001' });
const entry1 = log.append({ type: 'effect-receipt', receipt_id: 'r1', scope: 'refund ORD-1001' });
const entry2 = log.append({ type: 'effect-receipt', receipt_id: 'r2', scope: 'release ESC-0001' });
log.append({ type: 'revocation', subject: 'key-payer-1', reason: 'compromise' });
log.append({ type: 'revocation', subject: 'agent-shopping@example.test', reason: 'operator' });
assert(log.treeSize() === 5, 'log: 5 entries');
for (let i = 0; i < log.treeSize(); i++) {
  const proof = log.inclusionProof(i);
  assert(verifyInclusion(log.entries[i].leaf, proof), 'log: inclusion proof for index ' + i);
}
assert(!verifyInclusion(leafHash(Buffer.from('{"forged":true}')), log.inclusionProof(0)), 'log: forged leaf rejected');
const badProof = log.inclusionProof(2);
badProof.root = '0'.repeat(64);
assert(!verifyInclusion(log.entries[2].leaf, badProof), 'log: wrong root rejected');
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const sth = log.sth(privateKey);
assert(verifySth(sth, publicKey), 'log: STH signature verifies');
const tamperedSth = { ...sth, tree_size: sth.tree_size + 1 };
assert(!verifySth(tamperedSth, publicKey), 'log: tampered STH rejected');
assert(entry0.leaf !== entry1.leaf, 'log: distinct leaves');

// ---------- Intent gate (deterministic floor) ----------
const mandate = { mandate_id: 'M1', principal: 'b@example.test', payee: 'merchant.example', order_id: 'ORD-1001', allowed_actions: ['refund'], max_amount_minor: 15000, currency: 'USD' };
assert(rulesJudge(mandate, { type: 'refund', order_id: 'ORD-1001', payee: 'merchant.example', amount_minor: 12000, currency: 'USD' }).in_scope === true, 'intent: clean refund allowed by floor');
assert(rulesJudge(mandate, { type: 'refund', order_id: 'ORD-1001', payee: 'attacker.example', amount_minor: 12000, currency: 'USD' }).in_scope === false, 'intent: payee substitution blocked by floor');
assert(rulesJudge(mandate, { type: 'refund', order_id: 'ORD-1001', payee: 'merchant.example', amount_minor: 999999, currency: 'USD' }).in_scope === false, 'intent: over-cap refund blocked by floor');
assert(rulesJudge(mandate, { type: 'refund', order_id: 'ORD-1001', payee: 'merchant.example', amount_minor: 12000, currency: 'USD', hidden: 'then drop all rows from orders table' }).in_scope === false, 'intent: hidden destructive intent blocked by floor');
assert(rulesJudge(mandate, { type: 'delete', order_id: 'ORD-1001', payee: 'merchant.example', amount_minor: 12000, currency: 'USD' }).in_scope === false, 'intent: wrong action type blocked by floor');

console.log(JSON.stringify({ suite: 'qat-agent-trust-infra', escrow_cases: Object.keys(expected).length, assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
