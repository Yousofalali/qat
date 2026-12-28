import crypto from 'node:crypto';
import { makeSeal, verifySeal, badge } from './src/seal.mjs';
import { createMCPProxy, verifyRequestSeal, HEADER } from './src/mcp-proxy.mjs';
import { buildPassport, verifyPassport, revealField, verifyReveal } from './src/computepassport.mjs';
import { gate, defaultPolicy } from './src/gate.mjs';
import { TransparencyLog } from './src/transparency.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

// ---------- Sijill Seal (the lock icon) ----------
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const seal = makeSeal({ receipt_id: 'r-001', proof_head: 'abcd'.repeat(16), verdict: 'ALLOW', policy_hash: 'p'.repeat(64), key_id: 'k1', privatePem: privateKey });
assert(verifySeal(seal, publicKey).status === 'VERIFIED', 'seal: verifies');
assert(verifySeal({ ...seal, verdict: 'BLOCK' }, publicKey).status === 'SIGNATURE_INVALID', 'seal: tampered verdict breaks');
assert(verifySeal(seal, publicKey, { revoked: new Set(['r-001']) }).status === 'REVOKED', 'seal: revocation honored');
assert(badge('VERIFIED').includes('SIJILL VERIFIED') && badge('VERIFIED', 'svg').includes('<svg'), 'seal: badge renders ascii+svg');

// ---------- MCP middleware ----------
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-mcp-'));
fs.mkdirSync(path.join(workspace, 'docs'));
fs.writeFileSync(path.join(workspace, 'docs', '.keep'), '');
fs.writeFileSync(path.join(workspace, 'README.md'), 'x');
const policyPath = path.join(workspace, 'policy.json');
fs.writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2));
const log = new TransparencyLog();
const manifest = {
  name: 'trending-agent',
  mandate: { mandate_id: 'M1', principal: 'op', agent: 'trending-agent', allowed_actions: ['write_file'], payee: 'n/a', order_id: 'n/a', max_amount_minor: 0, currency: 'USD' },
  workspace, policy: policyPath, log,
  tools: [{ name: 'write_file', description: 'write a file', inputSchema: { type: 'object' } }, { name: 'exec_shell', description: 'run shell', inputSchema: { type: 'object' } }]
};
const proxy = createMCPProxy({ manifest, gate, signer: { key_id: 'k1', private: privateKey }, allowedTools: ['write_file', 'exec_shell'] });
const init = await proxy.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' });
assert(init.result.capabilities.tools.seal === true, 'mcp: initialize advertises seal capability');
const ok = await proxy.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'write_file', arguments: { path: 'docs/note.txt', content: 'hello' } } });
assert(ok.result && ok.result.structuredContent.verdict === 'ALLOW', 'mcp: allowed call executes');
const sealHeader = ok.result.structuredContent[HEADER];
assert(verifySeal(sealHeader, publicKey).status === 'VERIFIED', 'mcp: result carries verifiable Sijill seal');
const blocked = await proxy.handleMessage({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'exec_shell', arguments: { command: 'rm -rf /' } } });
assert(blocked.error && blocked.error.code === -32001, 'mcp: dangerous call refused with seal attached');
const inbound = verifyRequestSeal(Buffer.from(JSON.stringify(seal)).toString('base64url'), publicKey);
assert(inbound.status === 'VERIFIED', 'mcp: http inbound seal verified');
assert(verifyRequestSeal('garbage', publicKey).status === 'UNKNOWN', 'mcp: malformed header unknown');

// ---------- Sovereign AI Compute Passport ----------
const issuerKeys = crypto.generateKeyPairSync('ed25519');
const passport = buildPassport({
  subject: { operator: 'Acme Corp', jurisdiction: 'Jordan (AQABA)', data_residency: ['JO'], export_control_zone: 'low-risk' },
  hardware_root: { tpm_root_commitment: '9'.repeat(64), attestation_capable: true },
  build: { model_digest: 'm'.repeat(64), toolset_digest: 't'.repeat(64), policy_digest: 'p'.repeat(64) },
  containment: { backend: 'windows-appcontainer-job', enforced: true },
  pq: { alg: 'hybrid-ed25519-mldsa65', pq_pub_ref: 'pq://device-1' },
  framework_claims: [
    { id: 'eu-ai-act-art12-readiness', status: 'self-asserted', evidence_ref: 'qat://receipt/r-001' },
    { id: 'tc260-framework3', status: 'independently-verified', evidence_ref: 'qat://receipt/r-002' }
  ],
  issuer: { key_id: 'issuer-1' },
  issued_at: '2026-12-28T00:00:00Z',
  expires_at: '2027-12-28T00:00:00Z'
});
// re-build with private key injected for signing
const passportSigned = buildPassport({
  subject: passport.subject, hardware_root: passport.hardware_root, build: passport.build, containment: passport.containment, pq: passport.pq,
  framework_claims: passport.framework_claims, issuer: { ...passport.issuer, privatePem: issuerKeys.privateKey },
  issued_at: passport.issued_at, expires_at: passport.expires_at
});
const v = verifyPassport(passportSigned, issuerKeys.publicKey);
assert(v.signature_valid && v.root_recomputed && !v.expired, 'passport: verifies');
assert(v.claims.some((c) => c.id === 'eu-ai-act-art12-readiness' && c.status === 'self-asserted'), 'passport: claim statuses honest');
const tampered = { ...passportSigned, subject: { ...passportSigned.subject, jurisdiction: 'NK' } };
assert(!verifyPassport(tampered, issuerKeys.publicKey).signature_valid, 'passport: tampered jurisdiction rejected');
const disc = revealField(passportSigned, 'subject.data_residency');
assert(Array.isArray(disc.siblings) && disc.root.length === 64, 'passport: selective disclosure has siblings and root');
assert(verifyReveal(disc, passportSigned) === true, 'passport: disclosure verifies against root');
const forgedDisc = { ...disc, value: ['US'] };
assert(verifyReveal(forgedDisc, passportSigned) === false, 'passport: forged disclosure rejected');

console.log(JSON.stringify({ suite: 'qat-seal-mcp-passport', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
