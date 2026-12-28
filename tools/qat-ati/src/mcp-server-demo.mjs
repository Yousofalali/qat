#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { gate, defaultPolicy } from './gate.mjs';
import { TransparencyLog } from './transparency.mjs';
import { createMCPProxy } from './mcp-proxy.mjs';
import { attachStdio } from './mcp-stdio.mjs';
import { buildFixtures } from './escrow-fixtures.mjs';

if (process.argv.includes('--stdio')) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-mcp-stdio-'));
  fs.mkdirSync(path.join(workspace, 'docs'));
  fs.writeFileSync(path.join(workspace, 'docs', '.keep'), '');
  fs.writeFileSync(path.join(workspace, 'README.md'), 'qat mcp stdio demo');
  const policy = path.join(workspace, 'policy.json');
  fs.writeFileSync(policy, JSON.stringify(defaultPolicy(), null, 2));
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const manifest = {
    name: 'trending-agent',
    mandate: { mandate_id: 'M-STDIO', principal: 'op', agent: 'trending-agent', allowed_actions: ['write_file'], payee: 'n/a', order_id: 'n/a', max_amount_minor: 0, currency: 'USD' },
    workspace, policy, log: new TransparencyLog(),
    tools: [
      { name: 'write_file', description: 'write a file', inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] } },
      { name: 'exec_shell', description: 'execute a shell command', inputSchema: { type: 'object', properties: { command: { type: 'string' } } } }
    ]
  };
  const proxy = createMCPProxy({ manifest, gate, signer: { key_id: 'k-mcp', private: privateKey, publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() }, allowedTools: ['write_file', 'exec_shell'] });
  attachStdio(proxy);
  process.stderr.write('qat mcp stdio server ready\n');
} else {
  console.log('use --stdio');
}
