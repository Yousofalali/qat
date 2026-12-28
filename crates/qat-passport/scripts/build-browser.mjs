#!/usr/bin/env node
// Rebuild docs/passport-zk.html from the verifier-only WASM artifact and
// embedded demo samples. Pass --build to first run the cargo wasm build.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..', '..');
const wasmOut = path.join(root, 'docs', 'wasm', 'qat_passport_verify.wasm');
const wasmBuild = path.join(
  root,
  'target',
  'wasm32-unknown-unknown',
  'release',
  'qat_passport.wasm',
);
const templatePath = path.join(here, '..', 'web', 'passport-zk.template.html');
const outputPath = path.join(root, 'docs', 'passport-zk.html');
const wasmDir = path.join(root, 'docs', 'wasm');

if (process.argv.includes('--build')) {
  const result = spawnSync(
    'cargo',
    [
      'build',
      '-p',
      'qat-passport',
      '--lib',
      '--no-default-features',
      '--target',
      'wasm32-unknown-unknown',
      '--release',
    ],
    { cwd: root, stdio: 'inherit' },
  );
  if (result.status !== 0) process.exit(result.status ?? 1);
  fs.mkdirSync(wasmDir, { recursive: true });
  fs.copyFileSync(wasmBuild, wasmOut);
}

if (!fs.existsSync(wasmOut)) {
  console.error(
    `Missing ${wasmOut}. Build it first:\n` +
      '  cargo build -p qat-passport --lib --no-default-features --target wasm32-unknown-unknown --release\n' +
      '  (or run this script with --build)',
  );
  process.exit(1);
}

const wasmBytes = fs.readFileSync(wasmOut);
const wasmSha256 = crypto.createHash('sha256').update(wasmBytes).digest('hex');
const sampleFiles = {
  zk: 'passport-sample-zk.json',
  mixed: 'passport-sample-mixed.json',
  disclosure: 'passport-sample-disclosure.json',
};
const samples = {};
for (const [name, file] of Object.entries(sampleFiles)) {
  samples[name] = JSON.parse(fs.readFileSync(path.join(wasmDir, file), 'utf8'));
}

function jsObjectLiteral(value) {
  // Escape '<' so embedded JSON can never close a script element.
  return JSON.stringify(value, null, 2).replace(/</g, '\\u003c');
}

let html = fs.readFileSync(templatePath, 'utf8');
const replacements = {
  __WASM_BASE64__: wasmBytes.toString('base64'),
  __WASM_SHA256__: wasmSha256,
  __WASM_BYTES__: String(wasmBytes.length),
  __SAMPLE_ZK_JSON__: jsObjectLiteral(samples.zk),
  __SAMPLE_MIXED_JSON__: jsObjectLiteral(samples.mixed),
  __SAMPLE_DISCLOSURE_JSON__: jsObjectLiteral(samples.disclosure),
};
for (const [token, value] of Object.entries(replacements)) {
  if (!html.includes(token)) throw new Error(`Template is missing token ${token}`);
  html = html.split(token).join(value);
}
if (/__[A-Z0-9_]+__/.test(html)) {
  throw new Error('Unreplaced template tokens remain in generated HTML');
}
fs.writeFileSync(outputPath, html);
console.log(
  JSON.stringify(
    {
      schema: 'qat-passport.browser-build/1',
      output: outputPath,
      wasm: wasmOut,
      wasm_bytes: wasmBytes.length,
      wasm_sha256: wasmSha256,
      html_bytes: Buffer.byteLength(html),
      html_sha256: crypto.createHash('sha256').update(html).digest('hex'),
      samples: Object.keys(samples),
    },
    null,
    2,
  ),
);
