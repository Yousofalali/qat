import crypto from 'node:crypto';
import { makeSeal, verifySeal } from './src/seal.mjs';
import { createMCPProxy, HEADER, unverifiedMarker } from './src/mcp-proxy.mjs';
import { wellGate, wellScoreboard } from './src/poison.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const seal = makeSeal({ receipt_id: 'r-w1', proof_head: 'a'.repeat(64), verdict: 'ALLOW', policy_hash: 'p'.repeat(64), key_id: 'k1', privatePem: privateKey });

// strict middleware: unsealed refused, sealed accepted
const strictProxy = createMCPProxy({
  manifest: { name: 'x', mandate: { allowed_actions: ['noop'] }, workspace: '.', policy: '.', log: null },
  gate: async () => ({ decision: 'ALLOW', receipt: { id: 'r-w1' } }),
  signer: { key_id: 'k1', private: privateKey },
  allowedTools: ['noop'],
  requireSeal: true,
  sealVerifier: (v) => verifySeal(seal, publicKey)
});
const refused = await strictProxy.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'noop', arguments: {} } });
assert(refused.error && refused.error.code === 511, 'poison: unsealed call refused with 511');
assert(refused.result.quarantine.tag === 'UNVERIFIED-AI', 'poison: unsealed call tagged UNVERIFIED-AI');
const sealedCall = await strictProxy.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'noop', arguments: {}, [HEADER]: Buffer.from(JSON.stringify(seal)).toString('base64url') } });
assert(sealedCall.result && sealedCall.result.structuredContent.verdict === 'ALLOW', 'poison: sealed call accepted');

// well gate: seal-only vs seal+passport surfaces
const g1 = wellGate({ seal, sealPublicPem: publicKey });
assert(g1.verdict === 'SEALED' && g1.sealed === true, 'poison: seal-only surface accepts verified seal');
const g2 = wellGate({ seal: null, sealPublicPem: publicKey });
assert(g2.verdict === 'QUARANTINE' && g2.tag.tag === 'UNVERIFIED-AI', 'poison: no seal quarantined');
const g3 = wellGate({ seal, sealPublicPem: publicKey, requirePassport: true });
assert(g3.verdict === 'QUARANTINE' && g3.reasons.includes('no passport'), 'poison: regulated surface requires passport');
const g4 = wellGate({ seal, sealPublicPem: publicKey, revoked: new Set(['r-w1']) });
assert(g4.verdict === 'QUARANTINE' && g4.reasons[0] === 'seal:REVOKED', 'poison: revoked seal quarantined');

// scoreboard
const sb = wellScoreboard([g1, g2, g4]);
assert(sb.sealed === 1 && sb.quarantined === 2 && sb.sealed_ratio === 0.333, 'poison: scoreboard ratio correct');
const tag = unverifiedMarker('agent-x', 'no-seal');
assert(tag.tag === 'UNVERIFIED-AI' && tag.schema === 'qat-well.quarantine/v1', 'poison: quarantine marker shape');

console.log(JSON.stringify({ suite: 'qat-poison-well', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
