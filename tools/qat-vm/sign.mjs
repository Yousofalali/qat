#!/usr/bin/env node
// Minimal Ed25519 signing helper for tools/qat-vm (Node >= 18, no dependencies).
// Python owns canonical JSON; this helper signs/verifies the exact bytes it is
// given, so there is no cross-language JSON canonicalization drift.
//
// Commands:
//   node sign.mjs keygen --private <pkcs8.pem> --public <spki.pem>
//   node sign.mjs info   --public-key <spki.pem>
//   node sign.mjs sign   --key <pkcs8.pem> --input <payload-file>
//   node sign.mjs verify --public-key <spki.pem> --input <payload-file> --signature <base64>

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        out[key] = true;
      } else {
        out[key] = next;
        i += 1;
      }
    } else {
      out._.push(token);
    }
  }
  return out;
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

function keyId(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return sha256Hex(der);
}

function exportPublicPem(publicKey) {
  return String(publicKey.export({ type: 'spki', format: 'pem' }));
}

function fail(message) {
  process.stderr.write(`sign.mjs: ${message}\n`);
  process.exit(2);
}

function need(args, name) {
  if (!args[name] || args[name] === true) fail(`missing --${name}`);
  return String(args[name]);
}

const args = parseArgs(process.argv.slice(2));
const command = args._[0];

if (command === 'keygen') {
  const privatePath = need(args, 'private');
  const publicPath = need(args, 'public');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const privatePem = String(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const publicPem = exportPublicPem(publicKey);
  mkdirSync(dirname(privatePath), { recursive: true });
  mkdirSync(dirname(publicPath), { recursive: true });
  writeFileSync(privatePath, privatePem, { mode: 0o600 });
  writeFileSync(publicPath, publicPem, { mode: 0o644 });
  process.stdout.write(JSON.stringify({
    ok: true,
    alg: 'Ed25519',
    key_id: keyId(publicKey),
    public_key_pem: publicPem,
  }) + '\n');
} else if (command === 'info') {
  const publicPath = need(args, 'public-key');
  const publicKey = createPublicKey(readFileSync(publicPath, 'utf8'));
  process.stdout.write(JSON.stringify({
    ok: true,
    alg: 'Ed25519',
    key_id: keyId(publicKey),
    public_key_pem: exportPublicPem(publicKey),
  }) + '\n');
} else if (command === 'sign') {
  const keyPath = need(args, 'key');
  const inputPath = need(args, 'input');
  const data = readFileSync(inputPath);
  const privateKey = createPrivateKey(readFileSync(keyPath, 'utf8'));
  const publicKey = createPublicKey(privateKey);
  const signature = sign(null, data, privateKey);
  process.stdout.write(JSON.stringify({
    ok: true,
    alg: 'Ed25519',
    key_id: keyId(publicKey),
    public_key_pem: exportPublicPem(publicKey),
    payload_sha256: sha256Hex(data),
    signature_b64: signature.toString('base64'),
  }) + '\n');
} else if (command === 'verify') {
  const publicPath = need(args, 'public-key');
  const inputPath = need(args, 'input');
  const signatureB64 = need(args, 'signature');
  const data = readFileSync(inputPath);
  const publicKey = createPublicKey(readFileSync(publicPath, 'utf8'));
  let signature;
  try {
    signature = Buffer.from(signatureB64, 'base64');
  } catch {
    fail('invalid base64 signature');
  }
  const valid = signature.length === 64 && verify(null, data, publicKey, signature);
  process.stdout.write(JSON.stringify({
    ok: true,
    alg: 'Ed25519',
    key_id: keyId(publicKey),
    payload_sha256: sha256Hex(data),
    valid,
  }) + '\n');
} else {
  fail(`usage: sign.mjs <keygen|info|sign|verify> [options]`);
}
