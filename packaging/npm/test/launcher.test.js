'use strict';

const { spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');

const launcher = path.join(__dirname, '..', 'bin', 'qat-proxy.js');
const version = require('../package.json').version;
const { platformAsset } = require(launcher);

function workspaceVersion() {
  const cargo = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'Cargo.toml'), 'utf8');
  const match = cargo.match(/^version = "([^"]+)"/m);
  assert.ok(match, 'Cargo.toml workspace version');
  return match[1];
}

function tarGzWithFakeQat() {
  const script = Buffer.from('#!/bin/sh\nprintf "%s\\n" "$@" > "$QAT_FAKE_LOG"\nexit 0\n');
  const header = Buffer.alloc(512);
  header.write('qat/qat');
  header.write('0000755', 100);
  header.write('0000000', 108);
  header.write('0000000', 116);
  header.write(script.length.toString(8).padStart(11, '0'), 124);
  header.write('00000000000', 136);
  header.write('        ', 148);
  header[156] = '0'.charCodeAt(0);
  header.write('ustar', 257);
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  const body = Buffer.concat([script, Buffer.alloc((512 - (script.length % 512)) % 512)]);
  const end = Buffer.alloc(1024);
  return zlib.gzipSync(Buffer.concat([header, body, end]));
}

function startFakeRelease({ mismatch = false, signature = false } = {}) {
  const archiveName = `qat-v${version}-linux-x64.tar.gz`;
  const archive = tarGzWithFakeQat();
  const digest = mismatch ? '0'.repeat(64) : crypto.createHash('sha256').update(archive).digest('hex');
  const sums = `${digest}  ${archiveName}\n`;
  const server = http.createServer((req, res) => {
    const host = `http://127.0.0.1:${server.address().port}`;
    if (req.url === `/releases/tags/v${version}`) {
      const assets = [
        { name: archiveName, browser_download_url: `${host}/assets/${archiveName}` },
        { name: 'SHA256SUMS.txt', browser_download_url: `${host}/assets/SHA256SUMS.txt` },
      ];
      if (signature) {
        assets.push({
          name: 'SHA256SUMS.txt.sig',
          browser_download_url: `${host}/assets/SHA256SUMS.txt.sig`,
        });
      }
      const body = JSON.stringify({ tag_name: `v${version}`, assets });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(body);
      return;
    }
    if (req.url === `/assets/${archiveName}`) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(archive);
      return;
    }
    if (req.url === '/assets/SHA256SUMS.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(sums);
      return;
    }
    res.writeHead(404);
    res.end('missing');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function closeServer(server) {
  if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  server.close();
}

function runLauncher(env, args) {
  return spawnSync(process.execPath, [launcher, ...args], {
    encoding: 'utf8',
    env,
  });
}

function runLauncherAsync(env, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [launcher, ...args], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

test('launcher version matches the workspace version', () => {
  assert.equal(version, workspaceVersion());
  const result = runLauncher(process.env, ['--version']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, new RegExp(`qat-proxy ${version}`));
});

test('platform assets match the published release targets', () => {
  const supported = [
    ['win32', 'x64', '-windows-x64.zip', 'zip'],
    ['linux', 'x64', '-linux-x64.tar.gz', 'tar.gz'],
    ['linux', 'arm64', '-linux-arm64.tar.gz', 'tar.gz'],
    ['darwin', 'x64', '-darwin-x64.tar.gz', 'tar.gz'],
    ['darwin', 'arm64', '-darwin-arm64.tar.gz', 'tar.gz'],
  ];
  for (const [platform, architecture, suffix, kind] of supported) {
    assert.deepEqual(platformAsset(platform, architecture), { suffix, kind });
  }
  assert.equal(platformAsset('win32', 'arm64'), null);
  assert.equal(platformAsset('freebsd', 'x64'), null);
});

test('fake release download verifies the checksum and forwards --proof-out', async (t) => {
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    t.skip('fake linux tarball path is exercised on Linux x64');
    return;
  }
  const server = await startFakeRelease();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-npm-'));
  const log = path.join(tmp, 'argv.txt');
  const emptyBin = path.join(tmp, 'empty-bin');
  fs.mkdirSync(emptyBin);
  try {
    const result = await runLauncherAsync(
      {
        ...process.env,
        PATH: `${emptyBin}:/usr/bin:/bin`,
        QAT_BIN: '',
        QAT_CACHE_DIR: path.join(tmp, 'cache'),
        QAT_RELEASE_BASE: `http://127.0.0.1:${server.address().port}`,
        QAT_FAKE_LOG: log,
      },
      ['--auto-scope', '--proof-out', 'session.qat-proof', '--', 'python', 'server.py'],
    );
    assert.equal(result.status, 0, result.stderr);
    const forwarded = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(forwarded[0], 'proxy');
    assert.ok(forwarded.includes('--proof-out'));
    assert.ok(forwarded.includes('session.qat-proof'));
    assert.match(result.stderr, /SHA-256 matched/);
    const cache = path.join(tmp, 'cache');
    fs.writeFileSync(path.join(cache, 'current'), 'v0.0.1\n');
    fs.rmSync(path.join(cache, `v${version}.sha256-verified`));
    const stale = await runLauncherAsync(
      {
        ...process.env,
        PATH: `${emptyBin}:/usr/bin:/bin`,
        QAT_BIN: '',
        QAT_CACHE_DIR: cache,
        QAT_RELEASE_BASE: `http://127.0.0.1:${server.address().port}`,
        QAT_FAKE_LOG: log,
      },
      ['--auto-scope', '--', 'python', 'server.py'],
    );
    assert.equal(stale.status, 0, stale.stderr);
    assert.match(stale.stderr, /SHA-256 matched/);
  } finally {
    closeServer(server);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('checksum mismatch refuses to cache or run the binary', async (t) => {
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    t.skip('fake linux tarball path is exercised on Linux x64');
    return;
  }
  const server = await startFakeRelease({ mismatch: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-npm-bad-'));
  const emptyBin = path.join(tmp, 'empty-bin');
  fs.mkdirSync(emptyBin);
  try {
    const result = await runLauncherAsync(
      {
        ...process.env,
        PATH: `${emptyBin}:/usr/bin:/bin`,
        QAT_BIN: '',
        QAT_CACHE_DIR: path.join(tmp, 'cache'),
        QAT_RELEASE_BASE: `http://127.0.0.1:${server.address().port}`,
      },
      ['--auto-scope', '--', 'python', 'server.py'],
    );
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /SHA-256 mismatch/);
  } finally {
    closeServer(server);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
