// Node ESM bridge to the real `qat-passport` Rust CLI and its verifier-only
// WebAssembly build. Nothing here re-implements cryptography in JavaScript:
// proving and verification are delegated to the Rust binary / WASM verifier.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = process.env.QAT_REPO_ROOT
  ? path.resolve(process.env.QAT_REPO_ROOT)
  : path.resolve(HERE, '..', '..', '..');

export const SCHEMAS = Object.freeze({
  passport: 'qat-passport/2',
  openings: 'qat-passport.openings/1',
  disclosure: 'qat-passport.disclosure/1',
  range: 'qat-passport.range/1',
  presentation: 'qat-passport.presentation/1',
  verifyReport: 'qat-passport.verify-report/1',
});

export function locatePassportBin() {
  const candidates = [];
  if (process.env.QAT_PASSPORT_BIN) candidates.push(process.env.QAT_PASSPORT_BIN);
  const names = process.platform === 'win32'
    ? ['qat-passport.exe', 'qat-passport']
    : ['qat-passport', 'qat-passport.exe'];
  for (const profile of ['debug', 'release']) {
    for (const name of names) candidates.push(path.join(REPO_ROOT, 'target', profile, name));
  }
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    `qat-passport binary not found. Build it first: cargo build -p qat-passport --bin qat-passport (looked in: ${candidates.join(', ')})`,
  );
}

function readJsonFile(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function writeJsonFile(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
  return file;
}

function withJsonInput(input, fn, name = 'input') {
  if (typeof input === 'string') return fn(input);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-passport-bridge-'));
  const file = writeJsonFile(path.join(dir, `${name}.json`), input);
  try {
    return fn(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function withMaybeJson(input, name, fn) {
  if (input === undefined || input === null) return fn(null);
  if (typeof input === 'string') return fn(input);
  return withJsonInput(input, fn, name);
}

export function runPassport(args, { allowExitCodes = [0], bin } = {}) {
  const executable = bin || locatePassportBin();
  const result = spawnSync(executable, args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 120000,
    windowsHide: true,
  });
  if (result.error) throw result.error;
  const status = result.status ?? -1;
  let json = null;
  if (result.stdout && result.stdout.trim()) {
    try { json = JSON.parse(result.stdout); } catch { /* leave null for non-JSON output */ }
  }
  if (!allowExitCodes.includes(status)) {
    const error = new Error(
      `qat-passport ${args[0] || ''} exited ${status}\nargs: ${args.join(' ')}\nstderr: ${(result.stderr || '').trim()}\nstdout: ${(result.stdout || '').trim()}`,
    );
    error.status = status;
    error.stderr = result.stderr;
    error.stdout = result.stdout;
    throw error;
  }
  return { status, stdout: result.stdout || '', stderr: result.stderr || '', json };
}

export function keygen({ seedOut, publicOut, bin } = {}) {
  const args = ['keygen'];
  if (seedOut) args.push('--seed-out', seedOut);
  if (publicOut) args.push('--public-out', publicOut);
  const result = runPassport(args, { bin });
  return {
    seed: result.json.seed,
    publicKey: result.json.public_key,
    result: result.json,
  };
}

/**
 * Issue a signed passport + private openings. Returns parsed files and paths.
 * `outDir` is created by the CLI; provide `passportPath`/`openingsPath` when
 * you want exact locations.
 */
export function issue({ spec, issuerKey, issuedAt, outDir, passportPath, openingsPath, bin } = {}) {
  if (!issuerKey) throw new Error('issue requires issuerKey (hex seed or key file)');
  const dir = outDir || fs.mkdtempSync(path.join(os.tmpdir(), 'qat-passport-issue-'));
  fs.mkdirSync(dir, { recursive: true });
  const pPath = passportPath || path.join(dir, 'passport.json');
  const oPath = openingsPath || path.join(dir, 'openings.json');
  return withJsonInput(spec, (specPath) => {
    const args = [
      'issue', '--spec', specPath, '--issuer-key', issuerKey,
      '--passport-out', pPath, '--openings-out', oPath,
    ];
    if (issuedAt !== undefined) args.push('--issued-at', String(issuedAt));
    const result = runPassport(args, { bin });
    return {
      result: result.json,
      passport: readJsonFile(pPath),
      openings: readJsonFile(oPath),
      passportPath: pPath,
      openingsPath: oPath,
    };
  }, 'spec');
}

export function proveDisclosure({ passport, openings, paths, out, nonce, bin } = {}) {
  if (!passport) throw new Error('proveDisclosure requires passport path or object');
  if (!out) throw new Error('proveDisclosure requires out path');
  const list = paths || [];
  if (!list.length) throw new Error('proveDisclosure requires at least one path');
  const run = (passportPath, openingsPath) => {
    const args = ['prove-disclosure', '--passport', passportPath];
    if (openingsPath) args.push('--openings', openingsPath);
    for (const item of list) args.push('--path', item);
    args.push('--out', out);
    if (nonce !== undefined) args.push('--nonce', nonce);
    const result = runPassport(args, { bin });
    return { result: result.json, disclosure: readJsonFile(out) };
  };
  return withMaybeJson(passport, 'passport', (passportPath) =>
    withMaybeJson(openings, 'openings', (openingsPath) =>
      run(passportPath, openingsPath)));
}

export function proveRange({ passport, openings, path: attributePath, min, max, out, bin } = {}) {
  if (!passport || !openings) throw new Error('proveRange requires passport and openings');
  if (!out) throw new Error('proveRange requires out path');
  const run = (passportPath, openingsPath) => {
    const args = [
      'prove-range', '--passport', passportPath, '--openings', openingsPath,
      '--path', attributePath, '--min', String(min), '--max', String(max), '--out', out,
    ];
    const result = runPassport(args, { bin });
    return { result: result.json, proof: readJsonFile(out) };
  };
  return withMaybeJson(passport, 'passport', (passportPath) =>
    withMaybeJson(openings, 'openings', (openingsPath) =>
      run(passportPath, openingsPath)));
}

export function provePresentation({ passport, openings, request, out, nonce, bin } = {}) {
  if (!passport) throw new Error('provePresentation requires passport');
  if (!out) throw new Error('provePresentation requires out path');
  const run = (passportPath, openingsPath, requestPath) => {
    const args = ['prove', '--passport', passportPath];
    if (openingsPath) args.push('--openings', openingsPath);
    args.push('--request', requestPath, '--out', out);
    if (nonce !== undefined) args.push('--nonce', nonce);
    const result = runPassport(args, { bin });
    return { result: result.json, presentation: readJsonFile(out) };
  };
  return withMaybeJson(passport, 'passport', (passportPath) =>
    withMaybeJson(openings, 'openings', (openingsPath) =>
      withJsonInput(request, (requestPath) =>
        run(passportPath, openingsPath, requestPath), 'request')));
}

/**
 * Verify with the native Rust CLI. Invalid proofs exit 1 and still return a
 * parsed report; usage/I/O errors exit 2 and throw.
 */
export function verify(input, { now, issuerPublicKey, expectedRoot, expectedNonce, bin } = {}) {
  const invoke = (file) => {
    const args = ['verify', file];
    if (now !== undefined) args.push('--now', String(now));
    if (issuerPublicKey) args.push('--issuer-public-key', issuerPublicKey);
    if (expectedRoot) args.push('--expected-root', expectedRoot);
    if (expectedNonce) args.push('--expected-nonce', expectedNonce);
    const result = runPassport(args, { allowExitCodes: [0, 1], bin });
    return { report: result.json, exitCode: result.status };
  };
  return typeof input === 'string' ? invoke(input) : withJsonInput(input, invoke, 'presentation');
}

export function wasmPath() {
  return path.join(REPO_ROOT, 'docs', 'wasm', 'qat_passport_verify.wasm');
}

export function wasmSha256(file = wasmPath()) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

/**
 * Load the verifier-only WASM module once and return a verify wrapper with
 * the same envelope semantics as the native CLI (checked-at time + pins).
 */
export async function loadWasmVerifier(file = wasmPath()) {
  const bytes = fs.readFileSync(file);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  return {
    bytes: bytes.length,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    verify(input, { now, issuerPublicKey, expectedRoot, expectedNonce, rngSeed } = {}) {
      const request = {
        presentation: typeof input === 'string' ? readJsonFile(input) : input,
        now_unix: now === undefined ? Math.floor(Date.now() / 1000) : now,
        // Fresh verifier randomness for the Bulletproof batching scalar.
        rng_seed: rngSeed || crypto.randomBytes(32).toString('hex'),
      };
      if (issuerPublicKey) request.expected_issuer_public_key = issuerPublicKey;
      if (expectedRoot) request.expected_root = expectedRoot;
      if (expectedNonce) request.expected_nonce = expectedNonce;
      const encoded = encoder.encode(JSON.stringify(request));
      const inPtr = exports.qat_passport_alloc(encoded.length);
      new Uint8Array(exports.memory.buffer, inPtr, encoded.length).set(encoded);
      let outPtr;
      try {
        outPtr = exports.qat_passport_verify(inPtr, encoded.length);
      } finally {
        exports.qat_passport_dealloc(inPtr, encoded.length);
      }
      const view = new DataView(exports.memory.buffer);
      const length = view.getUint32(outPtr, true);
      const output = new Uint8Array(exports.memory.buffer, outPtr + 4, length).slice();
      exports.qat_passport_result_free(outPtr);
      return JSON.parse(decoder.decode(output));
    },
  };
}

export default {
  SCHEMAS,
  locatePassportBin,
  runPassport,
  keygen,
  issue,
  proveDisclosure,
  proveRange,
  provePresentation,
  verify,
  wasmPath,
  wasmSha256,
  loadWasmVerifier,
};
