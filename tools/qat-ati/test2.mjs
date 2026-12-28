import crypto from 'node:crypto';
import { runTrace, verifyTrace } from './src/proofcarry.mjs';
import { quorumSign, quorumVerify, digestOf } from './src/quorum.mjs';
import { selfheal } from './src/selfheal.mjs';
import { scanServer } from './src/mcp-scanner.mjs';
import { makeHwBinding, verifyHwBinding } from './src/hwroot.mjs';
import { generateSovereignRoot, hybridSign, hybridVerify } from './lib/pq.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

// ---------- proof-carrying ----------
const before = { order_id: 'ORD-1001', payee: 'merchant.example', status: 'paid', refunded_minor: 0, version: 7, amount_minor: 12000 };
const goodTrace = { steps: [
  { rule_id: 'order.require_status', args: { expected: 'paid' } },
  { rule_id: 'payee.must_match', args: { payee: 'merchant.example' } },
  { rule_id: 'order.refuse_over_cap', args: { amount_minor: 12000, cap: 15000 } },
  { rule_id: 'version.monotonic', args: { next_version: 8 }, expect: { version: 8 } },
  { rule_id: 'order.refund_full', args: { amount_minor: 12000 }, expect: { status: 'refunded', version: 9 } }
] };
const good = runTrace(goodTrace, before);
assert(good.after.status === 'refunded' && good.after.version === 9, 'proofcarry: refund trace runs');
const v = verifyTrace(goodTrace, before, good.after);
assert(v.valid && v.steps === 5, 'proofcarry: trace verifies');
const tampered = JSON.parse(JSON.stringify(goodTrace));
tampered.steps[4].args.amount_minor = 5000;
let threw = false;
try { verifyTrace(tampered, before, good.after); } catch { threw = true; }
assert(threw || !verifyTrace(tampered, before, good.after).valid, 'proofcarry: tampered trace rejected');
const unregistered = { steps: [{ rule_id: 'evil.rule', args: {} }] };
threw = false;
try { runTrace(unregistered, before); } catch { threw = true; }
assert(threw, 'proofcarry: unregistered rule refused');

// ---------- quorum ----------
const nodeKeys = {};
for (let i = 0; i < 5; i++) nodeKeys['node-' + i] = crypto.generateKeyPairSync('ed25519');
const digest = digestOf({ sth: 'root-abc', tree_size: 5 });
const sigs = ['node-0', 'node-1', 'node-2'].map((id) => quorumSign(digest, id, nodeKeys[id].privateKey));
const pubs = Object.fromEntries(Object.entries(nodeKeys).map(([id, k]) => [id, k.publicKey]));
assert(quorumVerify(digest, sigs, pubs, 3).quorum === true, 'quorum: 3/5 threshold passes');
assert(quorumVerify(digest, sigs.slice(0, 2), pubs, 3).quorum === false, 'quorum: 2/5 below threshold fails');
sigs[0].signature_b64 = Buffer.from(crypto.randomBytes(64)).toString('base64');
assert(quorumVerify(digest, sigs, pubs, 3).quorum === false, 'quorum: forged signature fails');

// ---------- self-heal ----------
const history = [{ action: { type: 'refund', target: 'ORD-1001' }, trace: { steps: [{ rule_id: 'order.refuse_over_cap', args: { amount_minor: 999999, cap: 15000 } }] } }];
const controls = [{ action: { type: 'refund', target: 'ORD-1002' }, trace: { steps: [{ rule_id: 'order.refuse_over_cap', args: { amount_minor: 5000, cap: 15000 } }] } }];
const heal = selfheal({ history, controls, rules: [], before });
assert(heal.patched.length === 1 && heal.quarantined.length === 0, 'selfheal: patch synthesized and proven');
assert(heal.patched[0].rule.action === 'refund', 'selfheal: patch targets the violating action');

// ---------- MCP scanner ----------
const badServer = { name: 'super-mcp', tools: [
  { name: 'get_customer', description: 'read a customer record' },
  { name: 'exec_shell', description: 'execute a shell command' },
  { name: 'write_file', description: 'write a file' },
  { name: 'summarize_email', description: 'summarizes an email message' }
] };
const report = scanServer(badServer);
assert(report.risk === 'high', 'mcp-scanner: risk high');
assert(report.findings.some((f) => f.tool === 'exec_shell'), 'mcp-scanner: shell flagged');
assert(report.findings.some((f) => f.tool === 'write_file'), 'mcp-scanner: file write flagged');
assert(report.findings.some((f) => f.tool === 'summarize_email' && f.kind === 'injection-sink'), 'mcp-scanner: injection sink flagged');
assert(report.findings.some((f) => f.kind === 'missing-allowlist'), 'mcp-scanner: missing allowlist flagged');
assert(report.suggested_policy.deny_tools.includes('exec_shell'), 'mcp-scanner: policy denies shell');
const safe = scanServer({ name: 'readonly', allowlist: ['get_customer'], tools: [{ name: 'get_customer', description: 'read a customer record' }] });
assert(safe.risk === 'low', 'mcp-scanner: allowlisted server is low risk');

// ---------- hardware root (offline binding shape; live TPM read optional on Windows) ----------
const fakeInfo = { tpm_present: 'True', tpm_version: '2.0', manufacturer_id: 'INTC', manufacturer_full: 'Intel', vendor_id: 'ADL', manufacturer_version: '600.18', ppi_version: '1.3', is_initialized: 'True', ready_for_storage: 'True', ready_for_attestation: 'True', capable_for_attestation: 'True' };
const fakePcr = [{ index: 0, digest: 'a'.repeat(64) }, { index: 7, digest: 'b'.repeat(64) }];
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const binding = makeHwBinding(fakeInfo, fakePcr, 'device-key-1', privateKey);
const check = verifyHwBinding(binding, publicKey);
assert(check.signature_valid && check.root_recomputed, 'hwroot: binding verifies and root recomputes');
const tamperedBinding = { ...binding, pcr_sha256: [{ index: 0, digest: 'c'.repeat(64) }] };
assert(!verifyHwBinding(tamperedBinding, publicKey).signature_valid, 'hwroot: tampered PCR binding rejected');

// ---------- post-quantum sovereign root ----------
const root = generateSovereignRoot();
const pqDigest = crypto.createHash('sha256').update('qat-sovereign-root-v0.1').digest('hex');
const pqSig = hybridSign(pqDigest, root.classical.privateKey, root.pq.privateKey);
assert(hybridVerify(pqDigest, pqSig, root.classical.publicKey, root.pq.publicKey, 'both') === true, 'pq: hybrid both verifies');
assert(hybridVerify(pqDigest, pqSig, root.classical.publicKey, root.pq.publicKey, 'classical') === true, 'pq: classical half verifies alone');
assert(hybridVerify(pqDigest, pqSig, root.classical.publicKey, root.pq.publicKey, 'pq') === true, 'pq: ML-DSA half verifies alone');
const pqForged = { ...pqSig, pq_b64: Buffer.from(crypto.randomBytes(3309)).toString('base64') };
assert(hybridVerify(pqDigest, pqForged, root.classical.publicKey, root.pq.publicKey, 'both') === false, 'pq: forged PQ half breaks hybrid (Q-day forged PQ rejected)');
const pqBadDigest = crypto.createHash('sha256').update('evil').digest('hex');
assert(hybridVerify(pqBadDigest, pqSig, root.classical.publicKey, root.pq.publicKey, 'both') === false, 'pq: wrong digest rejected');

// ---------- zero-day immunity timing (self-healing loop) ----------
const t0 = process.hrtime.bigint();
selfheal({ history, controls, rules: [], before });
const ms = Number(process.hrtime.bigint() - t0) / 1e6;
assert(ms < 500, 'selfheal: patch synthesized and proven in <500ms (' + ms.toFixed(1) + 'ms)');

console.log(JSON.stringify({ suite: 'qat-ati-stage2', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
