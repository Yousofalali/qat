#!/usr/bin/env node
/*
 * QAT — receipt verifier (`docs/verify-receipt.html`) test suite.
 *
 *   PLAYWRIGHT_MODULE=/abs/path/to/node_modules/playwright-core \
 *     node tests/verify_receipt_browser.mjs
 *   node tests/verify_receipt_browser.mjs --no-browser   # Node/core checks only
 *
 * What is exercised:
 *   1. pure-JS BLAKE3 in docs/verify-receipt.js against official BLAKE3 test
 *      vectors (inline subset: lengths 0, 1, 64, 1025, 16384, 102400 bytes,
 *      i.e. both single-chunk and multi-chunk tree mode);
 *   2. pure-JS SHA-256 against Node's crypto;
 *   3. qat_verify.wasm through docs/wasm/verify_shim.js on the clean and
 *      tampered sample proofs;
 *   4. evaluateRedacted() against the Rust CLI `qat proof verify-redacted`
 *      (differential, when target/debug/qat(.exe) is present): valid+pinned,
 *      valid unpinned, no original, tampered projection, and a mismatched
 *      original;
 *   5. docs/verify-receipt.html in headless Chromium: clean sample, pinning,
 *      live opening toggling, tampered projection, projection-only, valid and
 *      tampered signed proof upload, drag-and-drop of both files together,
 *      zero network requests after load, same-origin-only requests, no console
 *      or page errors, and no horizontal overflow at 390 px.
 *
 * Receipts are demo data; no secrets. No external network is used. Screenshots
 * are written to docs/assets/verify-receipt/.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = path.join(ROOT, 'docs');
const ASSETS = path.join(DOCS, 'assets', 'verify-receipt');
const R = require(path.join(DOCS, 'verify-receipt.js'));
const shim = require(path.join(DOCS, 'wasm', 'verify_shim.js'));

const NO_BROWSER = process.argv.includes('--no-browser');
const SAMPLE_PROOF = path.join(DOCS, 'wasm', 'sample.qat-proof');
const TAMPERED_PROOF = path.join(DOCS, 'wasm', 'sample-tampered.qat-proof');
const SAMPLE_REDACTED = path.join(ASSETS, 'sample.redacted.json');
const TAMPERED_REDACTED = path.join(ASSETS, 'sample-tampered.redacted.json');
const SAMPLE_LEDGER_KEY = '4d140bbc2c081e3e59bd6eb1a0199c52b717d8ecc0123c648b029bc60cdb92d2';
const TAMPERED_OPENING = '/snapshot/records/0/node/label';
const TAMPERED_COMPUTED = 'ad2ddc531d44030179f0d81528c0d5b9c18d1080555eb54012e90a36d8fbef4a';

/* ------------------------------------------------------------------ */
/* Tiny test harness                                                   */
/* ------------------------------------------------------------------ */

let passed = 0;
let failed = 0;
let skipped = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log('  [ok]   ' + name);
  } catch (error) {
    failed += 1;
    failures.push({ name, error });
    console.log('  [FAIL] ' + name);
    const text = error && error.stack ? error.stack : String(error);
    console.log('         ' + text.split('\n').slice(0, 8).join('\n         '));
  }
}

function skip(name, reason) {
  skipped += 1;
  console.log('  [skip] ' + name + ' — ' + reason);
}

function section(title) {
  console.log('\n' + title);
}

const read = (file) => fs.readFileSync(file, 'utf8');
const originalText = read(SAMPLE_PROOF);
const tamperedProofText = read(TAMPERED_PROOF);
const redactedText = read(SAMPLE_REDACTED);
const tamperedRedactedText = read(TAMPERED_REDACTED);

/* ------------------------------------------------------------------ */
/* Node phase: crypto, WASM shim, differential against the Rust CLI    */
/* ------------------------------------------------------------------ */

async function runNodePhase() {
  section('1. BLAKE3 & SHA-256 (pure JS in docs/verify-receipt.js)');

  await test('BLAKE3 matches official test vectors incl. multi-chunk tree mode', () => {
    // Official BLAKE3 test_vectors.json: inputs are filled with i % 251.
    const vectors = [
      [0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'],
      [1, '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213'],
      [64, '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'],
      [1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'],
      [16384, 'f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4'],
      [102400, 'bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085']
    ];
    for (const [length, expected] of vectors) {
      const input = new Uint8Array(length);
      for (let i = 0; i < length; i++) input[i] = i % 251;
      assert.equal(R.blake3Hex(input), expected, 'BLAKE3 vector for ' + length + ' bytes');
    }
    assert.equal(R.blake3Hex('abc'), '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');
  });

  await test('SHA-256 matches Node crypto across block boundaries', () => {
    for (const length of [0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 1000, 10000]) {
      const bytes = crypto.randomBytes(length);
      assert.equal(R.sha256Hex(new Uint8Array(bytes)), crypto.createHash('sha256').update(bytes).digest('hex'));
    }
  });

  await test('field commitment recomputation matches the Rust-produced manifest', () => {
    const doc = JSON.parse(redactedText);
    const tampered = JSON.parse(tamperedRedactedText);
    for (const opening of doc.openings) {
      const redaction = doc.redactions.find((entry) => entry.path === opening.path);
      const result = R.fieldCommitment(opening.path, opening.salt, opening.value);
      assert.equal(result.issues.length, 0);
      assert.equal(result.hex, redaction.commitment, 'commitment for ' + opening.path);
    }
    // Every hidden commitment is also recomputable from the original proof.
    const original = JSON.parse(originalText);
    for (const redaction of doc.redactions) {
      const tokens = R.parsePointer(redaction.path);
      const atPath = R.lookupPointer(original, tokens);
      assert.ok(atPath.found, 'redaction path exists in original: ' + redaction.path);
      assert.equal(R.fieldCommitment(redaction.path, redaction.salt, atPath.value).hex, redaction.commitment);
    }
    const tamperedOpening = tampered.openings.find((entry) => entry.path === TAMPERED_OPENING);
    const computed = R.fieldCommitment(tamperedOpening.path, tamperedOpening.salt, tamperedOpening.value);
    assert.equal(computed.hex, TAMPERED_COMPUTED, 'tampered opening hash must equal the Rust CLI computed value');
    assert.notEqual(computed.hex, tampered.redactions.find((entry) => entry.path === TAMPERED_OPENING).commitment);
  });

  section('2. qat_verify.wasm through docs/wasm/verify_shim.js (Node)');
  let wasmClean = null;
  await test('WASM verifies the clean sample and rejects the tampered twin', async () => {
    const wasm = new Uint8Array(fs.readFileSync(path.join(DOCS, 'wasm', 'qat_verify.wasm')));
    wasmClean = await shim.run(wasm, originalText);
    assert.equal(wasmClean.exitCode, 0);
    assert.equal(wasmClean.report.ok, true);
    assert.equal(wasmClean.report.records, 7);
    assert.equal(wasmClean.report.head, '6a1e165b159d3c7f7b5ad22626a31cbf09d038795b1e348f6a85311910d9c67b');
    const tampered = await shim.run(wasm, tamperedProofText);
    assert.equal(tampered.exitCode, 1);
    assert.equal(tampered.report.ok, false);
    assert.match(String(tampered.report.first_invalid.reason), /BLAKE3 digest does not match/);
  });

  section('3. Projection verifier vs Rust CLI (qat proof verify-redacted)');
  const evaluatorOptions = {
    originalText,
    originalBytes: fs.readFileSync(SAMPLE_PROOF),
    wasm: wasmClean,
    wasmWallMs: wasmClean ? wasmClean.ms : null
  };

  await test('valid projection + original + pinned key => verified-against-original', () => {
    const doc = JSON.parse(redactedText);
    const evaluation = R.evaluateRedacted(doc, { ...evaluatorOptions, pinnedKey: SAMPLE_LEDGER_KEY });
    assert.equal(evaluation.verdict, 'verified-against-original');
    assert.equal(evaluation.ok, true);
    assert.equal(evaluation.anchored, true);
    assert.equal(evaluation.checks.length, 10);
    assert.deepEqual(evaluation.errors, []);
    assert.equal(Object.keys(evaluation.openingResults).length, 4);
    for (const pathName of Object.keys(evaluation.openingResults)) assert.equal(evaluation.openingResults[pathName].ok, true, pathName);
    assert.equal(evaluation.counts.redactions, 6);
    assert.equal(evaluation.counts.openings, 4);
    assert.equal(evaluation.counts.hidden, 2);
    assert.equal(evaluation.referenceRows.length, 7);
    for (const row of evaluation.referenceRows) assert.equal(row.ok, true, 'reference row ' + row.key);
    assert.ok(evaluation.timings.blake3Ms >= 0);
    assert.ok(evaluation.timings.openingsMs >= 0);
  });

  await test('unpinned and no-original outcomes are not passes', () => {
    const doc = JSON.parse(redactedText);
    const unpinned = R.evaluateRedacted(doc, { ...evaluatorOptions, pinnedKey: '' });
    assert.equal(unpinned.verdict, 'anchored-unpinned');
    assert.equal(unpinned.ok, false);
    assert.ok(unpinned.errors.some((line) => line.includes('ledger public key was not pinned')));
    const noOriginal = R.evaluateRedacted(doc, {});
    assert.equal(noOriginal.verdict, 'self-consistent-only');
    assert.equal(noOriginal.ok, false);
    assert.equal(noOriginal.originalSupplied, false);
    assert.ok(noOriginal.checks.every((check) => check.ok), 'local checks should all pass on the valid sample');
    assert.ok(noOriginal.errors.some((line) => line.includes('no original proof was supplied')));
    for (const row of noOriginal.referenceRows) assert.equal(row.ok, null, 'unverified reference row ' + row.key);
  });

  await test('tampered opening => rejected with the same computed hash as the Rust CLI', () => {
    const tampered = JSON.parse(tamperedRedactedText);
    const evaluation = R.evaluateRedacted(tampered, { ...evaluatorOptions, pinnedKey: SAMPLE_LEDGER_KEY });
    assert.equal(evaluation.verdict, 'rejected');
    assert.equal(evaluation.ok, false);
    assert.equal(evaluation.openingResults[TAMPERED_OPENING].ok, false);
    assert.equal(evaluation.openingResults[TAMPERED_OPENING].computed, TAMPERED_COMPUTED);
    assert.ok(evaluation.errors.some((line) => line.includes('openings: opening value for ' + TAMPERED_OPENING + ' does not match its commitment')));
    assert.ok(evaluation.errors.some((line) => line.includes('revealed value for ' + TAMPERED_OPENING + ' differs from the original value')));
    assert.equal(evaluation.checks.find((check) => check.id === 'original_proof').ok, true, 'the original itself still verifies');
    assert.equal(evaluation.checks.find((check) => check.id === 'projection_matches_original').ok, true, 'projection tree still matches original + markers');
  });

  await test('a different original (tampered proof) fails anchoring', () => {
    const proof = JSON.parse(tamperedProofText);
    const doc = JSON.parse(redactedText);
    const evaluation = R.evaluateRedacted(doc, {
      originalText: tamperedProofText,
      originalBytes: fs.readFileSync(TAMPERED_PROOF),
      wasm: { report: proof, ms: 0, exitCode: 1 },
      pinnedKey: SAMPLE_LEDGER_KEY
    });
    assert.equal(evaluation.verdict, 'rejected');
    assert.equal(evaluation.checks.find((check) => check.id === 'original_proof').ok, false);
    assert.equal(evaluation.checks.find((check) => check.id === 'original_reference_match').ok, false);
  });

  await test('schema/recipe tampering and unsupported markers are rejected', () => {
    const doc = JSON.parse(redactedText);
    const broken = JSON.parse(redactedText);
    broken.recipe[0] = '1. Trust me.';
    const recipeEvaluation = R.evaluateRedacted(broken, { ...evaluatorOptions, pinnedKey: SAMPLE_LEDGER_KEY });
    assert.equal(recipeEvaluation.verdict, 'rejected');
    assert.equal(recipeEvaluation.checks.find((check) => check.id === 'document_header').ok, false);
    const marker = JSON.parse(redactedText);
    marker.projection.snapshot.records[0].node.label = 'unredacted in the projection';
    const markerEvaluation = R.evaluateRedacted(marker, { ...evaluatorOptions, pinnedKey: SAMPLE_LEDGER_KEY });
    assert.equal(markerEvaluation.verdict, 'rejected');
    assert.equal(markerEvaluation.checks.find((check) => check.id === 'redaction_manifest').ok, false);
    const extra = JSON.parse(redactedText);
    extra.extra_field = true;
    assert.equal(R.evaluateRedacted(extra, {}).verdict, 'rejected');
    assert.equal(R.evaluateRedacted(doc, {}).schemaIssue, null);
  });

  // Differential vs the real CLI when a debug binary is present.
  const exeName = process.platform === 'win32' ? 'qat.exe' : 'qat';
  const cli = path.join(ROOT, 'target', 'debug', exeName);
  if (fs.existsSync(cli)) {
    await test('Rust CLI agrees on the valid and tampered projections', () => {
      const run = (file) => spawnSync(cli, ['proof', 'verify-redacted', file, '--original', SAMPLE_PROOF, '--public-key', SAMPLE_LEDGER_KEY], { encoding: 'utf8' });
      const valid = run(SAMPLE_REDACTED);
      const validReport = JSON.parse(valid.stdout);
      assert.equal(valid.status, 0, 'valid CLI exit status; stderr=' + valid.stderr);
      assert.equal(validReport.ok, true);
      assert.equal(validReport.verdict, 'verified-against-original');
      const tampered = run(TAMPERED_REDACTED);
      const tamperedReport = JSON.parse(tampered.stdout);
      assert.equal(tampered.status, 1);
      assert.equal(tamperedReport.ok, false);
      assert.equal(tamperedReport.verdict, 'rejected');
      assert.ok(tamperedReport.errors.some((line) => line.includes(TAMPERED_COMPUTED)), 'CLI computed hash should equal the browser value');
      const unpinned = spawnSync(cli, ['proof', 'verify-redacted', SAMPLE_REDACTED, '--original', SAMPLE_PROOF], { encoding: 'utf8' });
      assert.equal(JSON.parse(unpinned.stdout).ok, false);
      assert.equal(JSON.parse(unpinned.stdout).verdict, 'rejected');
    });
  } else {
    skip('Rust CLI differential', 'target/debug/' + exeName + ' not built');
  }
}

/* ------------------------------------------------------------------ */
/* Browser phase (Playwright)                                          */
/* ------------------------------------------------------------------ */

function loadPlaywright() {
  const attempts = [];
  if (process.env.PLAYWRIGHT_MODULE) attempts.push({ kind: 'path', value: process.env.PLAYWRIGHT_MODULE });
  attempts.push({ kind: 'module', value: 'playwright-core' });
  attempts.push({ kind: 'module', value: 'playwright' });
  for (const attempt of attempts) {
    try {
      const loaded = require(attempt.value);
      if (loaded && loaded.chromium) return { module: loaded, via: attempt.value };
    } catch (error) { /* try next */ }
  }
  return null;
}

function findChromiumExecutable() {
  if (process.env.CHROMIUM_EXECUTABLE && fs.existsSync(process.env.CHROMIUM_EXECUTABLE)) return process.env.CHROMIUM_EXECUTABLE;
  const roots = [];
  if (process.env.PLAYWRIGHT_BROWSERS_PATH) roots.push(process.env.PLAYWRIGHT_BROWSERS_PATH);
  if (process.platform === 'win32' && process.env.LOCALAPPDATA) roots.push(path.join(process.env.LOCALAPPDATA, 'ms-playwright'));
  if (process.platform === 'darwin' && process.env.HOME) roots.push(path.join(process.env.HOME, 'Library', 'Caches', 'ms-playwright'));
  if (process.env.HOME) roots.push(path.join(process.env.HOME, '.cache', 'ms-playwright'));
  const relative = process.platform === 'win32'
    ? ['chrome-win64/chrome.exe', 'chrome-win/chrome.exe', 'chrome-headless-shell-win64/chrome-headless-shell.exe']
    : process.platform === 'darwin'
      ? ['chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium']
      : ['chrome-linux/chrome', 'chrome-linux64/chrome', 'chrome-headless-shell-linux64/chrome-headless-shell'];
  for (const root of roots) {
    let entries = [];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch (error) { entries = []; }
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith('chromium')) continue;
      for (const rel of relative) {
        const candidate = path.join(root, entry.name, rel);
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  return null;
}

async function launchChromium(playwright) {
  const errors = [];
  try { return await playwright.chromium.launch({ headless: true }); } catch (error) { errors.push(String(error.message || error)); }
  const executablePath = findChromiumExecutable();
  if (executablePath) {
    try { return await playwright.chromium.launch({ headless: true, executablePath }); } catch (error) { errors.push(String(error.message || error)); }
  }
  throw new Error(errors.join(' | '));
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.qat-proof': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8', '.wasm': 'application/wasm', '.png': 'image/png', '.svg': 'image/svg+xml'
};

function startServer() {
  const server = http.createServer((req, res) => {
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); res.end('method not allowed'); return; }
      let pathname = decodeURIComponent((req.url || '/').split('?')[0]);
      if (pathname === '/') pathname = '/verify-receipt.html';
      const resolved = path.resolve(DOCS, '.' + pathname);
      if (resolved !== DOCS && !resolved.startsWith(DOCS + path.sep)) { res.writeHead(403); res.end('forbidden'); return; }
      if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) { res.writeHead(404); res.end('not found'); return; }
      res.writeHead(200, { 'content-type': MIME[path.extname(resolved).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-store' });
      if (req.method === 'HEAD') { res.end(); return; }
      fs.createReadStream(resolved).pipe(res);
    } catch (error) { res.writeHead(500); res.end('server error'); }
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

function watchPage(page, origin) {
  const telemetry = { consoleErrors: [], pageErrors: [], failedRequests: [], badStatuses: [], requests: [], origin };
  page.on('console', (msg) => { if (msg.type() === 'error') telemetry.consoleErrors.push(msg.text()); });
  page.on('pageerror', (error) => { telemetry.pageErrors.push(String(error && error.message ? error.message : error)); });
  page.on('requestfailed', (request) => { telemetry.failedRequests.push(request.url() + ' :: ' + (request.failure() ? request.failure().errorText : '?')); });
  page.on('response', (response) => { if (response.status() >= 400) telemetry.badStatuses.push(response.status() + ' ' + response.url()); });
  page.on('request', (request) => { telemetry.requests.push(request.url()); });
  return telemetry;
}

async function waitVerdict(page, expected) {
  await page.waitForFunction((verdict) => document.body.dataset.state === 'ready' && document.body.dataset.verdict === verdict, expected, { timeout: 30000 });
  await page.waitForTimeout(80);
}

async function dropFiles(page, files) {
  await page.evaluate((payload) => {
    const transfer = new DataTransfer();
    for (const file of payload) transfer.items.add(new File([file.text], file.name, { type: 'application/json' }));
    const dropzone = document.getElementById('dropzone');
    for (const type of ['dragenter', 'dragover', 'drop']) {
      dropzone.dispatchEvent(new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: transfer }));
    }
  }, files);
}

async function runBrowserPhase() {
  section('4. docs/verify-receipt.html in headless Chromium');
  if (NO_BROWSER) { skip('browser phase', '--no-browser'); return; }
  if (!fs.existsSync(path.join(DOCS, 'verify-receipt.html'))) { skip('browser phase', 'docs/verify-receipt.html is missing'); return; }

  const playwright = loadPlaywright();
  if (!playwright) {
    skip('browser phase', 'Playwright not installed. Set PLAYWRIGHT_MODULE=/abs/path/to/node_modules/playwright-core');
    return;
  }
  console.log('  (Playwright via ' + playwright.via + ')');

  let browser;
  try { browser = await launchChromium(playwright.module); }
  catch (error) { skip('browser phase', 'no Chromium available: ' + String(error.message || error).slice(0, 300)); return; }

  const server = await startServer();
  const origin = 'http://127.0.0.1:' + server.address().port;
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, deviceScaleFactor: 1 });
  const page = await context.newPage();
  const telemetry = watchPage(page, origin);

  try {
    await page.goto(origin + '/verify-receipt.html', { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => document.body.dataset.wasm === 'ready', null, { timeout: 30000 });
    await page.waitForLoadState('networkidle');
    const baselineRequests = telemetry.requests.length;

    await test('page loads all assets locally and preloads qat_verify.wasm', async () => {
      assert.match(await page.title(), /QAT/);
      assert.equal(await page.evaluate(() => document.body.dataset.state), 'idle');
      assert.equal(await page.locator('#result').isVisible(), false);
      assert.match(await page.locator('#wasmStatus').textContent(), /qat_verify\.wasm compiled and ready/);
      assert.ok(telemetry.requests.length >= 4, 'expected html + scripts + wasm requests, got ' + telemetry.requests.length);
      for (const url of telemetry.requests) assert.ok(url.startsWith(origin + '/'), 'all requests must be same-origin, got ' + url);
      assert.equal(telemetry.consoleErrors.length, 0, 'console errors: ' + telemetry.consoleErrors.join(' | '));
      assert.equal(telemetry.pageErrors.length, 0, 'page errors: ' + telemetry.pageErrors.join(' | '));
      assert.equal(telemetry.failedRequests.length, 0, telemetry.failedRequests.join(' | '));
      assert.equal(telemetry.badStatuses.length, 0, telemetry.badStatuses.join(' | '));
    });

    await test('in-browser BLAKE3 matches official vectors and the Rust commitments', async () => {
      const result = await page.evaluate(() => {
        const api = window.QatReceipt;
        const vectors = [[0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'], [1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'], [16384, 'f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4']]
          .map(([length, expected]) => {
            const input = new Uint8Array(length);
            for (let i = 0; i < length; i++) input[i] = i % 251;
            return { length, got: api.blake3Hex(input), expected };
          });
        const doc = JSON.parse(window.QAT_RECEIPT_SAMPLES.redacted.text);
        const opening = doc.openings[0];
        const redaction = doc.redactions.find((entry) => entry.path === opening.path);
        const tampered = JSON.parse(window.QAT_RECEIPT_SAMPLES.tamperedRedacted.text);
        const tamperedOpening = tampered.openings.find((entry) => entry.path === '/snapshot/records/0/node/label');
        return {
          vectors,
          commitmentMatches: api.fieldCommitment(opening.path, opening.salt, opening.value).hex === redaction.commitment,
          tamperedComputed: api.fieldCommitment(tamperedOpening.path, tamperedOpening.salt, tamperedOpening.value).hex,
          sha256abc: api.sha256Hex('abc'),
          blake3abc: api.blake3Hex('abc')
        };
      });
      for (const vector of result.vectors) assert.equal(vector.got, vector.expected, 'in-page BLAKE3 for ' + vector.length + ' bytes');
      assert.equal(result.commitmentMatches, true);
      assert.equal(result.tamperedComputed, TAMPERED_COMPUTED);
      assert.equal(result.sha256abc, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
      assert.equal(result.blake3abc, '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');
    });

    await test('Try a clean sample: anchored to the verified original, not a full pass without a pin', async () => {
      await page.click('#trySample');
      await waitVerdict(page, 'anchored-unpinned');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Anchored to the original. Key not pinned.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'ANCHORED · KEY NOT PINNED');
      assert.equal(await page.locator('#verdict').getAttribute('data-tone'), 'warn');
      assert.equal(await page.locator('#scoreboard [data-metric="wasm"] .stat-value').textContent(), 'VALID');
      assert.equal(await page.locator('#scoreboard [data-metric="commitments"] .stat-value').textContent(), '4/4');
      assert.equal(await page.locator('#scoreboard [data-metric="anchoring"] .stat-value').textContent(), '4/4');
      assert.equal(await page.locator('#scoreboard [data-metric="view"] .stat-value').textContent(), '4/4');
      assert.match(await page.locator('#scoreboard [data-metric="wasm"] .stat-sub').textContent(), /^7 records · qat_verify\.wasm · \d+(\.\d+)? ms$/);
      const timingValue = await page.locator('#scoreboard [data-metric="timing"] .stat-value').textContent();
      const timingSub = await page.locator('#scoreboard [data-metric="timing"] .stat-sub').textContent();
      assert.match(timingValue, /^\d+(\.\d+)? ms$/, 'timing should be a measured value, got ' + timingValue);
      assert.match(timingSub, /^WASM \d+(\.\d+)? ms · BLAKE3 \d+(\.\d+)? ms · evaluate \d+(\.\d+)? ms$/);
      console.log('         measured in this run: ' + timingSub + ' (total ' + timingValue + ')');
      assert.equal(await page.locator('#signedBadge').textContent(), 'VALID');
      assert.match(await page.locator('#signedSummary').textContent(), /passed the real qat_verify\.wasm verifier/);
      assert.equal(await page.locator('#checksProjection .check').count(), 10);
      assert.equal(await page.locator('#checksProjection .check.ok').count(), 10);
      assert.equal(await page.locator('#checksProjection .check.fail').count(), 0);
      assert.equal(await page.locator('#checksWasm .check.ok').count(), 8);
      assert.equal(await page.locator('#checksWasm .check.fail').count(), 0);
      assert.equal(await page.locator('#openingsList .opening-card').count(), 6, 'all redactions shown');
      assert.equal(await page.locator('#openingsList .opening-card[data-has-opening="true"]').count(), 4);
      assert.equal(await page.locator('#openingsList .opening-card[data-has-opening="false"]').count(), 2);
      assert.match(await page.locator('#openingsList .opening-card[data-has-opening="false"]').first().textContent(), /Committed but not opened in this document/);
      assert.match(await page.locator('#openingsTally').textContent(), /Openings in view: 4 of 4 revealed, 0 withheld · 4\/4 checked recompute to the manifest/);
      assert.equal(await page.locator('#projectionErrorsWrap').isVisible(), true, 'unpinned is not a pass, so the error list explains why');
      assert.match(await page.locator('#projectionErrors').textContent(), /ledger public key was not pinned/);
      assert.equal(await page.locator('#projectionWarningsWrap').isVisible(), true);
      assert.match(await page.locator('#projectionWarnings').textContent(), /commitments are not encryption/);
      assert.match(await page.locator('#projectionNotice').textContent(), /REDACTED PROJECTION - NOT A SIGNED QAT PROOF/);
      const bodyText = await page.evaluate(() => document.body.innerText);
      assert.match(bodyText, /This is a local browser verifier, not an audit/);
      assert.match(bodyText, /Toggling is a view control/);
      assert.ok(!bodyText.includes('<1ms'), 'page must not claim fabricated sub-millisecond timings');
      assert.equal(await page.evaluate(() => document.querySelectorAll('.ref-row').length), 7);
      assert.match(await page.locator('#anchorPin').textContent(), /No ledger public key supplied/);
    });

    await test('pinning the out-of-band ledger key yields verified-against-original', async () => {
      await page.fill('#pinKey', SAMPLE_LEDGER_KEY);
      await waitVerdict(page, 'verified-against-original');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Verified against the original.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'SIGNED ORIGINAL ✓ · COMMITMENTS ✓ · KEY PINNED');
      assert.equal(await page.locator('#verdict').getAttribute('data-tone'), 'ok');
      assert.match(await page.locator('#signedBadge').textContent(), /^VALID · KEY PINNED$/);
      assert.match(await page.locator('#anchorPin').textContent(), /matches the verified ledger key/);
      assert.equal(await page.locator('#checksProjection .check.fail').count(), 0);
      assert.equal(await page.locator('#checksWasm .check.fail').count(), 0);
      assert.equal(await page.locator('#projectionErrorsWrap').isVisible(), false, 'a full pass has no errors');
      assert.equal(await page.locator('#scoreboard [data-metric="anchoring"] .stat-value').textContent(), '4/4');
    });

    await test('openings toggle live: hide withholds the value; reveal recomputes BLAKE3', async () => {
      const selector = '#openingsList .opening-card[data-path="/snapshot/records/0/node/label"]';
      const card = page.locator(selector);
      assert.equal(await card.count(), 1);
      assert.equal(await card.getAttribute('data-revealed'), 'true');
      const saltBefore = await card.locator('.opening-salt').textContent();
      assert.match(saltBefore, /^[0-9a-f]{64}$/);
      assert.match(await card.locator('.opening-value').textContent(), /Agent - workspace assistant/);

      await card.locator('.opening-toggle').click();
      await page.waitForFunction(() => document.body.dataset.state === 'ready');
      assert.equal(await card.getAttribute('data-revealed'), 'false');
      assert.equal(await card.locator('.opening-toggle').getAttribute('aria-checked'), 'false');
      const maskedValue = await card.locator('.opening-value').textContent();
      assert.match(maskedValue, /withheld in this view/);
      assert.ok(!maskedValue.includes('Agent - workspace assistant'), 'hidden value must not be in the DOM text');
      assert.ok(!(await card.locator('.opening-salt').textContent()).includes(saltBefore), 'hidden salt must not be in the DOM text');
      assert.match(await card.locator('.opening-live').textContent(), /Live check skipped — opening withheld in this view/);
      assert.equal(await card.locator('.opening-baseline').textContent(), 'Document check at load: opening recomputes to its manifest commitment');
      assert.match(await page.locator('#openingsTally').textContent(), /Openings in view: 3 of 4 revealed, 1 withheld · 3\/3 checked recompute to the manifest/);
      assert.equal(await page.locator('#scoreboard [data-metric="view"] .stat-value').textContent(), '3/4');
      assert.equal(await page.locator('#scoreboard [data-metric="view"] .stat-sub').textContent(), '1 withheld in this view');
      assert.equal(await page.evaluate(() => document.body.dataset.verdict), 'verified-against-original', 'toggling must not change the document verdict');
      // The mirror copy of the same value is still an unredacted copy in the document; it remains visible.
      const mirror = page.locator('#openingsList .opening-card[data-path="/snapshot/nodes/7b44cbc714fd169fd566991bb667626a0028109d6129087b5c5912972417fc11/label"]');
      assert.match(await mirror.locator('.opening-value').textContent(), /Agent - workspace assistant/);

      await card.locator('.opening-toggle').click();
      await page.waitForFunction(() => document.body.dataset.state === 'ready');
      assert.equal(await card.getAttribute('data-revealed'), 'true');
      assert.match(await card.locator('.opening-value').textContent(), /Agent - workspace assistant/);
      assert.match(await card.locator('.opening-salt').textContent(), new RegExp('^' + saltBefore + '$'));
      const live = await card.locator('.opening-live').textContent();
      assert.match(live, /^Live BLAKE3 recompute: match · computed [0-9a-f]{14}…[0-9a-f]{10} in \d+(\.\d+)? ms$/);
      assert.match(await page.locator('#openingsTally').textContent(), /Openings in view: 4 of 4 revealed, 0 withheld · 4\/4 checked recompute to the manifest/);
      assert.equal(await page.locator('#scoreboard [data-metric="view"] .stat-value').textContent(), '4/4');
      assert.equal(await page.evaluate(() => document.body.dataset.verdict), 'verified-against-original');
    });

    await test('Try a tampered projection: rejected while the original still verifies', async () => {
      await page.click('#tryTampered');
      await waitVerdict(page, 'rejected');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Rejected.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'REJECTED');
      assert.match(await page.locator('#verdictDetail').textContent(), /opening value for \/snapshot\/records\/0\/node\/label does not match its commitment/);
      assert.equal(await page.locator('#checksProjection .check.fail').count(), 2);
      const failedChecks = await page.locator('#checksProjection .check.fail').evaluateAll((nodes) => nodes.map((node) => node.dataset.check));
      assert.deepEqual(failedChecks.sort(), ['commitments_against_original', 'openings']);
      const openingCheck = page.locator('#checksProjection .check.fail[data-check="openings"] .check-detail');
      assert.match(await openingCheck.textContent(), new RegExp('computed ' + TAMPERED_COMPUTED));
      assert.equal(await page.locator('#checksWasm .check.fail').count(), 0, 'the signed original must still verify');
      assert.equal(await page.locator('#signedBadge').textContent(), 'VALID · KEY PINNED');
      assert.equal(await page.locator('#scoreboard [data-metric="commitments"] .stat-value').textContent(), '3/4');
      assert.equal(await page.locator('#projectionErrorsWrap').isVisible(), true);
      assert.match(await page.locator('#projectionErrors').textContent(), /does not match its commitment/);
      assert.equal(await page.evaluate(() => document.body.dataset.verdict), 'rejected');
      assert.equal(await page.locator('#anchorBody').isVisible(), true);
    });

    await test('projection only (no original): self-consistent only, not a pass', async () => {
      await page.click('#clearPin');
      await page.click('#resetBtn');
      await page.setInputFiles('#fileInput', SAMPLE_REDACTED);
      await waitVerdict(page, 'self-consistent-only');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Self-consistent only. Not a pass.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'NO ORIGINAL · NOT A PASS');
      assert.equal(await page.locator('#verdict').getAttribute('data-tone'), 'warn');
      assert.equal(await page.locator('#signedBadge').textContent(), 'NOT SUPPLIED');
      assert.equal(await page.locator('#checksWasmCol').isVisible(), false);
      assert.equal(await page.locator('#checksProjection .check').count(), 6, 'six local checks run without the original; the four anchoring checks need it');
      assert.equal(await page.locator('#checksProjection .check.ok').count(), 6);
      assert.equal(await page.locator('#checksProjection .check.fail').count(), 0);
      assert.equal(await page.locator('#checksWasm .check').count(), 0);
      assert.equal(await page.locator('#scoreboard [data-metric="wasm"] .stat-value').textContent(), '—');
      assert.equal(await page.locator('#scoreboard [data-metric="commitments"] .stat-value').textContent(), '4/4');
      assert.equal(await page.locator('#scoreboard [data-metric="anchoring"] .stat-value').textContent(), '—');
      assert.match(await page.locator('#signedSummary').textContent(), /No original \.qat-proof was supplied/);
      assert.match(await page.locator('#projectionErrors').textContent(), /no original proof was supplied/);
      const states = await page.locator('.ref-row .kv-state').evaluateAll((nodes) => nodes.map((node) => node.textContent));
      assert.equal(states.length, 7);
      assert.ok(states.every((text) => text === 'UNVERIFIED'), 'all reference rows unverified without the original: ' + states.join(','));
      assert.match(await page.locator('#anchorPin').textContent(), /No ledger public key supplied/);
      assert.equal(await page.locator('#projectionErrorsWrap').isVisible(), true);
      assert.equal(await page.locator('#verdictDetail').textContent().then((text) => text.includes('No signature or hash chain was verified')), true);
    });

    await test('valid signed proof upload: real WASM verdict, records, hash and measured time', async () => {
      await page.click('#resetBtn');
      await page.setInputFiles('#fileInput', SAMPLE_PROOF);
      await waitVerdict(page, 'proof-verified');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Signed proof verified.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'VALID · WASM');
      assert.equal(await page.locator('#signedBadge').textContent(), 'VALID');
      assert.equal(await page.locator('#scoreboard [data-metric="wasm"] .stat-value').textContent(), 'VALID');
      assert.equal(await page.locator('#scoreboard [data-metric="records"] .stat-value').textContent(), '7');
      assert.match(await page.locator('#scoreboard [data-metric="hash"] .stat-value').textContent(), /^6a1e165b15…/);
      assert.match(await page.locator('#scoreboard [data-metric="timing"] .stat-value').textContent(), /^\d+(\.\d+)? ms$/);
      assert.equal(await page.locator('#checksWasm .check.ok').count(), 8);
      assert.equal(await page.locator('#checksWasm .check.fail').count(), 0);
      assert.equal(await page.locator('#checksWasmCol').isVisible(), true);
      assert.equal(await page.locator('#checksProjectionCol').isVisible(), false);
      assert.equal(await page.locator('#openingsPanel').isVisible(), false);
      assert.equal(await page.locator('#projectionBody').isVisible(), false);
      assert.equal(await page.locator('#projectionBodyEmpty').isVisible(), true);
      assert.equal(await page.locator('#anchorBodyEmpty').isVisible(), true);
      assert.match(await page.locator('#signedSummary').textContent(), /passed the real qat_verify\.wasm verifier/);
      const text = await page.evaluate(() => document.body.innerText);
      assert.ok(!text.includes('<1ms'));
      // head and bundle hash are shown in the metadata list
      assert.match(await page.locator('#signedMeta').textContent(), /6a1e165b159d3c7f7b5ad22626a31cbf09d038795b1e348f6a85311910d9c67b/);
      assert.match(await page.locator('#signedMeta').textContent(), /b9620417a4e27175b566e6735a164fd560ddf607b30edbf9b2324d18434e28bc/);
    });

    await test('tampered proof upload: invalid verdict with the failing record reason', async () => {
      await page.setInputFiles('#fileInput', TAMPERED_PROOF);
      await waitVerdict(page, 'proof-invalid');
      assert.equal(await page.locator('#verdictTitle').textContent(), 'Invalid proof.');
      assert.equal(await page.locator('#verdictChip').textContent(), 'INVALID');
      assert.equal(await page.locator('#signedBadge').textContent(), 'INVALID');
      assert.equal(await page.locator('#scoreboard [data-metric="wasm"] .stat-value').textContent(), 'INVALID');
      assert.match(await page.locator('#verdictDetail').textContent(), /BLAKE3 digest does not match the canonical preimage/);
      assert.ok(await page.locator('#checksWasm .check.fail').count() >= 1, 'at least one WASM check must fail');
      assert.equal(await page.locator('#checksWasmCol').isVisible(), true);
      assert.equal(await page.locator('#checksProjectionCol').isVisible(), false);
    });

    await test('drag-and-drop both files pairs them; pinning restores a full pass', async () => {
      await page.click('#resetBtn');
      await dropFiles(page, [
        { name: 'sample.qat-proof', text: originalText },
        { name: 'sample.redacted.json', text: redactedText }
      ]);
      await waitVerdict(page, 'anchored-unpinned');
      const status = await page.locator('#fileStatus').textContent();
      assert.match(status, /sample\.qat-proof/);
      assert.match(status, /sample\.redacted\.json/);
      assert.equal(await page.locator('#openingsList .opening-card').count(), 6);
      assert.equal(await page.locator('#scoreboard [data-metric="wasm"] .stat-value').textContent(), 'VALID');
      assert.equal(await page.locator('#checksProjection .check.ok').count(), 10);
      await page.fill('#pinKey', SAMPLE_LEDGER_KEY);
      await waitVerdict(page, 'verified-against-original');
      assert.equal(await page.locator('#verdictChip').textContent(), 'SIGNED ORIGINAL ✓ · COMMITMENTS ✓ · KEY PINNED');
      await page.screenshot({ path: path.join(ASSETS, 'screenshot-desktop.jpg'), fullPage: true, type: 'jpeg', quality: 82 });
    });

    await test('zero network requests after load; all requests same-origin', async () => {
      assert.equal(telemetry.requests.length, baselineRequests, 'interactions must not touch the network; saw: ' + telemetry.requests.slice(baselineRequests).join(', '));
      for (const url of telemetry.requests) assert.ok(url.startsWith(origin + '/'), 'non-same-origin request: ' + url);
      assert.ok(!telemetry.requests.some((url) => /steadywrk|cdn|googleapis|unpkg|jsdelivr|cloudflare/i.test(url)));
    });

    await test('no console/page errors or failed requests; responsive at 390 px', async () => {
      assert.equal(telemetry.consoleErrors.length, 0, 'console errors: ' + telemetry.consoleErrors.join(' | '));
      assert.equal(telemetry.pageErrors.length, 0, 'page errors: ' + telemetry.pageErrors.join(' | '));
      assert.equal(telemetry.failedRequests.length, 0, telemetry.failedRequests.join(' | '));
      assert.equal(telemetry.badStatuses.length, 0, telemetry.badStatuses.join(' | '));
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(150);
      const metrics = await page.evaluate(() => ({ scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth }));
      assert.ok(metrics.scrollWidth <= metrics.innerWidth + 1, 'horizontal overflow at 390px: ' + JSON.stringify(metrics));
      assert.equal(await page.locator('#verdict').isVisible(), true);
      assert.equal(await page.locator('#dropzone').isVisible(), true);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: path.join(ASSETS, 'screenshot-mobile.jpg'), fullPage: true, type: 'jpeg', quality: 82 });
    });
  } finally {
    await context.close().catch(() => {});
    await browser.close().catch(() => {});
    await new Promise((resolve) => server.close(resolve));
  }
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

console.log('QAT receipt verifier tests — docs/verify-receipt.html');
await runNodePhase();
await runBrowserPhase();

console.log('\n' + '='.repeat(64));
console.log('passed: ' + passed + '   failed: ' + failed + '   skipped: ' + skipped);
if (failed) {
  console.log('\nFailures:');
  for (const failure of failures) console.log('  - ' + failure.name);
  process.exitCode = 1;
}
