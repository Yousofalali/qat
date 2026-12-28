#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { evolve, verifyOrganism } from './evolve.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const keyPath = path.join(ROOT, 'organism', 'organism-key.pem');
const pubPath = path.join(ROOT, 'organism', 'organism-pub.pem');
if (!fs.existsSync(keyPath)) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.mkdirSync(path.join(ROOT, 'organism'), { recursive: true });
  fs.writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));
}
const result = evolve({ keyId: 'organism-key-1', privatePem: fs.readFileSync(keyPath, 'utf8') });
const verify = verifyOrganism(result.organism, fs.readFileSync(pubPath, 'utf8'));
console.log(JSON.stringify({ evolved: result.evolved, tests: result.organism?.tests, verify }, null, 2));
