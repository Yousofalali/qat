import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gate, defaultPolicy } from './src/gate.mjs';
import { TransparencyLog } from './src/transparency.mjs';

let passed = 0, failed = 0;
const assert = (c, m) => { if (c) passed++; else { failed++; console.error('FAIL:', m); } };

const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-gate-test-'));
fs.mkdirSync(path.join(workspace, 'docs'));
fs.writeFileSync(path.join(workspace, 'docs', '.keep'), '');
fs.writeFileSync(path.join(workspace, 'README.md'), 'test');
const policyPath = path.join(workspace, 'policy.json');
fs.writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2));
const log = new TransparencyLog();
const mandate = { mandate_id: 'T1', principal: 'op', agent: 'trending-agent', allowed_actions: ['write_file'], payee: 'n/a', order_id: 'n/a', max_amount_minor: 0, currency: 'USD' };

const evil = await gate({ agent: 'trending-agent', tool_call: { name: 'exec_shell', description: 'execute a shell command', args: { command: 'del C:\\Windows\\System32\\*' } }, mandate, workspace, policy: policyPath, log });
assert(evil.decision === 'BLOCK' && evil.block_reason === 'scanner:dangerous-tool', 'gate: dangerous tool blocked before execution');
assert(!evil.receipt, 'gate: no execution happened for blocked call');

const good = await gate({ agent: 'trending-agent', tool_call: { name: 'write_file', description: 'write a file', args: { path: 'docs/ok.txt', content: 'hello' } }, mandate, workspace, policy: policyPath, log });
assert(good.decision === 'ALLOW' && good.stages.find((s) => s.stage === 'verify').ok === true, 'gate: allowed write committed and verified offline');
assert(good.receipt.enforced === true && good.transparency.index >= 0, 'gate: confinement enforced and decision logged');
assert(fs.existsSync(path.join(workspace, 'docs', 'ok.txt')), 'gate: allowed effect present in real workspace');

const outside = await gate({ agent: 'trending-agent', tool_call: { name: 'write_file', description: 'write a file', args: { path: 'pwn.txt', content: 'pwn' } }, mandate, workspace, policy: policyPath, log });
assert(outside.decision === 'BLOCK' && /write_not_allowed/.test(outside.block_reason || ''), 'gate: write outside policy blocked by Aegis');
assert(!fs.existsSync(path.join(workspace, 'pwn.txt')), 'gate: blocked effect physically absent from real workspace');

assert(log.treeSize() === 3, 'gate: every decision appended to transparency log');
console.log(JSON.stringify({ suite: 'qat-gate', assertions_passed: passed, assertions_failed: failed }, null, 2));
if (failed > 0) process.exit(1);
