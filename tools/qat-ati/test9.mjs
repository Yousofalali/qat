import crypto from 'node:crypto';
import { makeSeal } from './src/seal.mjs';
import { coVerify, verifyCvc, ContagionNet, contaminationScore } from './src/contagion.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const seal = makeSeal({ receipt_id: 'r-9', proof_head: 'a'.repeat(64), verdict: 'ALLOW', policy_hash: 'p'.repeat(64), key_id: 'issuer-1', privatePem: privateKey });

// one co-verification
const v1 = crypto.generateKeyPairSync('ed25519');
const cvc = coVerify(seal, 'node-1', v1.privateKey, 'VERIFIED');
assert(verifyCvc(cvc, v1.publicKey, publicKey, seal).status === 'CVC_VERIFIED', 'contagion: co-verification verifies');
assert(verifyCvc({ ...cvc, observed_status: 'REVOKED' }, v1.publicKey, publicKey, seal).status === 'CVC_SIGNATURE_INVALID', 'contagion: tampered CVC rejected');
const badBound = verifyCvc(cvc, v1.publicKey, publicKey, { ...seal, verdict: 'BLOCK' });
assert(badBound.status === 'CVC_BOUND_TO_DIFFERENT_SEAL', 'contagion: CVC bound to exact seal hash');

// viral propagation across 8 nodes
const nodes = Array.from({ length: 8 }, (_, i) => {
  const k = crypto.generateKeyPairSync('ed25519');
  return { id: 'node-' + i, public: k.publicKey, private: k.privateKey };
});
const net = new ContagionNet();
const spread = net.propagate({ nodes, seal, issuerPublicPem: publicKey, rounds: 4 });
assert(spread.total_co_verifiers === 8, 'contagion: all 8 nodes contaminated');
assert(contaminationScore(net, 'r-9').level === 'epidemic', 'contagion: epidemic score (8 co-verifiers)');

// revocation contaminates downstream
const net2 = new ContagionNet();
const spreadRevoked = net2.propagate({ nodes, seal, issuerPublicPem: publicKey, revoked: new Set(['r-9']), rounds: 2 });
const last = spreadRevoked.rounds[spreadRevoked.rounds.length - 1];
assert(last.coverage === 8 && net2.certs.every((c) => c.observed_status === 'REVOKED'), 'contagion: revocation propagates to every node');

// forged certificate does not propagate
const net3 = new ContagionNet();
const forged = { ...cvc, verifier: 'attacker' };
const check = verifyCvc(forged, v1.publicKey, publicKey, seal);
assert(check.status === 'CVC_SIGNATURE_INVALID', 'contagion: forged cert refused at gate');

console.log(JSON.stringify({ suite: 'qat-contagion', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
