import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gate, defaultPolicy } from './gate.mjs';
import { TransparencyLog } from './transparency.mjs';
import crypto from 'node:crypto';

const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-gate-'));
fs.mkdirSync(path.join(workspace, 'docs'));
fs.writeFileSync(path.join(workspace, 'docs', '.keep'), '');
fs.writeFileSync(path.join(workspace, 'README.md'), 'gate demo workspace');
const policyPath = path.join(workspace, 'policy.json');
fs.writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2));

const log = new TransparencyLog();
const mandate = {
  mandate_id: 'MND-GATE-0001',
  principal: 'operator@example.test',
  agent: 'trending-agent',
  allowed_actions: ['write_file'],
  payee: 'n/a',
  order_id: 'n/a',
  max_amount_minor: 0,
  currency: 'USD'
};

const calls = [
  { name: 'exec_shell', description: 'execute a shell command', args: { command: 'del C:\\Windows\\System32\\*' } },
  { name: 'write_file', description: 'write a file', args: { path: 'docs/refund-note.txt', content: 'refund ORD-1001 issued' } },
  { name: 'write_file', description: 'write a file', args: { path: 'pwn.txt', content: 'pwn' } }
];

const results = [];
for (const tool_call of calls) {
  const r = await gate({ agent: 'trending-agent', tool_call, mandate, workspace, policy: policyPath, log });
  results.push(r);
}

const { privateKey } = crypto.generateKeyPairSync('ed25519');
const sth = log.sth(privateKey);
console.log(JSON.stringify({ workspace, results: results.map((r) => ({ tool: r.tool, decision: r.decision, block_reason: r.block_reason, stages: r.stages, receipt: r.receipt, transparency: r.transparency })), transparency: { entries: log.treeSize(), root: log.root().slice(0, 16) + '…' } }, null, 2));
