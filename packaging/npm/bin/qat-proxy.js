#!/usr/bin/env node
'use strict';

/**
 * qat-proxy — thin, zero-dependency launcher for the QAT release binary.
 *
 * This is NOT a reimplementation of QAT and contains no policy logic. It
 * resolves a `qat` binary, runs `qat proxy <args>` with inherited stdio, and
 * returns the child's exit code.
 *
 * Resolution order:
 *   1. QAT_BIN environment variable (path to an existing qat / qat.exe)
 *   2. qat / qat.exe on PATH
 *   3. a previously downloaded binary in the cache directory
 *   4. the GitHub release asset for this launcher version
 *      (Windows x64 zip, Linux/macOS x64 or arm64 tar.gz), after SHA256SUMS.txt matches
 *
 * All diagnostics go to stderr so stdout stays reserved for `qat proxy`'s
 * JSON-RPC stream.
 */

const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');

const VERSION = require('../package.json').version;
const REPO = 'Yousofalali/qat';
const API_TAG = `https://api.github.com/repos/${REPO}/releases/tags/v${VERSION}`;
const RELEASES_URL = `https://github.com/${REPO}/releases`;
const USER_AGENT = `qat-proxy/${VERSION} (npm; +https://github.com/${REPO})`;
const SAFE_TAG = /^[A-Za-z0-9._-]+$/;
const MAX_REDIRECTS = 10;

function helpText() {
  return [
    `qat-proxy ${VERSION} - thin launcher for the QAT release binary`,
    '',
    'Usage:',
    '  npx @yousofalali/qat-proxy -- --mcp [QAT PROXY OPTIONS] -- <SERVER_CMD...>',
    '  qat-proxy [--] [QAT PROXY OPTIONS] -- <SERVER_CMD...>',
    '',
    'Runs `qat proxy` with the arguments you pass. It does not reimplement QAT:',
    'it finds an existing qat binary or downloads the official release asset.',
    '',
    'Wrapper options (recognised only as the first argument):',
    '  -h, --help      Show this help and exit',
    '  -V, --version   Print the wrapper version and exit',
    '  --              Forward everything after it to `qat proxy`',
    '',
    "To see qat proxy's own help:",
    '  qat-proxy -- --help',
    '  npx @yousofalali/qat-proxy -- -- --help',
    '',
    'Binary resolution order:',
    '  1. QAT_BIN environment variable (absolute path to qat / qat.exe)',
    '  2. qat / qat.exe on PATH',
    '  3. previously downloaded binary in the cache directory',
    '  4. GitHub release asset for this launcher version',
    '     (Windows x64 zip, Linux/macOS x64 or arm64 tar.gz; HTTPS, SHA-256 checked)',
    '',
    'Environment:',
    '  QAT_BIN        Path to an existing qat / qat.exe binary (takes priority)',
    '  QAT_CACHE_DIR  Override the download cache directory',
    '  QAT_RELEASE_BASE  Loopback HTTP base for a local fake release (tests only)',
    `                 (default: %LOCALAPPDATA%\\qat-proxy on Windows,`,
    '                  $XDG_CACHE_HOME/qat-proxy or ~/.cache/qat-proxy on Linux)',
    '',
    'Status: source package only - NOT published to npm yet.',
    `Docs and releases: ${RELEASES_URL}`,
    '',
  ].join('\n');
}

function printHints() {
  const lines = [
    '',
    'Could not find or download a QAT binary. Options:',
    '  - set QAT_BIN to the full path of an existing qat / qat.exe',
    '  - put qat / qat.exe on PATH',
    `  - download a release manually from ${RELEASES_URL}`,
    '  - on Windows x64 and Linux/macOS x64 or arm64 this wrapper can download the matching release itself;',
    '    check your network or proxy settings and retry',
    '',
  ];
  process.stderr.write(`${lines.join('\n')}\n`);
}

function expandHome(p) {
  if (p === '~') return os.homedir();
  if (p.startsWith('~/') || p.startsWith('~\\')) return path.join(os.homedir(), p.slice(2));
  return p;
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

function isExecutableFile(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    if (process.platform === 'win32') return true;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function binaryName() {
  return process.platform === 'win32' ? 'qat.exe' : 'qat';
}

function getCacheDir() {
  const override = (process.env.QAT_CACHE_DIR || '').trim();
  if (override) return path.resolve(expandHome(override));
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'qat-proxy');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Caches', 'qat-proxy');
  }
  const base = process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache');
  return path.join(base, 'qat-proxy');
}

/** Return the first matching file for `name` on PATH (absolute path). */
function findOnPath(name) {
  const pathEnv = process.env.PATH || '';
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const names = process.platform === 'win32' ? [name, `${name}.exe`] : [name];
  for (const dir of dirs) {
    for (const candidateName of names) {
      const candidate = path.join(dir.replace(/^"|"$/g, ''), candidateName);
      if (isExecutableFile(candidate)) return path.resolve(candidate);
    }
  }
  return null;
}

/** Find a qat binary inside an extracted release tree (bounded breadth-first). */
function findQatBinary(root) {
  const exe = binaryName();
  const direct = [
    path.join(root, 'qat', exe),
    path.join(root, 'bin', exe),
    path.join(root, exe),
  ];
  for (const candidate of direct) {
    if (isFile(candidate)) return candidate;
  }
  // Layout drift fallback: search a bounded number of entries.
  const queue = [{ dir: root, depth: 0 }];
  let seen = 0;
  while (queue.length > 0 && seen < 5000) {
    const { dir, depth } = queue.shift();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      seen += 1;
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory() && depth < 4) {
        queue.push({ dir: full, depth: depth + 1 });
      } else if (entry.isFile() && entry.name === exe) {
        return full;
      }
    }
  }
  return null;
}

function verifiedMarker(cacheDir, tag) {
  return path.join(cacheDir, `${tag}.sha256-verified`);
}

function findCachedBinary(cacheDir) {
  const pointer = path.join(cacheDir, 'current');
  let tag;
  try {
    tag = fs.readFileSync(pointer, 'utf8').trim();
  } catch {
    return null;
  }
  if (!SAFE_TAG.test(tag)) return null;
  if (tag !== `v${VERSION}`) return null;
  if (!fs.existsSync(verifiedMarker(cacheDir, tag))) return null;
  return findQatBinary(path.join(cacheDir, tag));
}

function platformAsset(platformName = process.platform, architecture = process.arch) {
  if (platformName === 'win32' && architecture === 'x64') {
    return { suffix: '-windows-x64.zip', kind: 'zip' };
  }
  if (platformName === 'linux' || platformName === 'darwin') {
    const targetOS = platformName === 'darwin' ? 'darwin' : 'linux';
    if (architecture === 'x64') return { suffix: `-${targetOS}-x64.tar.gz`, kind: 'tar.gz' };
    if (architecture === 'arm64') return { suffix: `-${targetOS}-arm64.tar.gz`, kind: 'tar.gz' };
  }
  return null;
}

function loopbackHttp(url) {
  try {
    const parsed = new URL(url);
    return (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' ||
        parsed.hostname === 'localhost' ||
        parsed.hostname === '::1')
    );
  } catch {
    return false;
  }
}

function allowedUrl(url) {
  return url.startsWith('https://') || loopbackHttp(url);
}

function releaseApi() {
  const base = (process.env.QAT_RELEASE_BASE || '').trim();
  if (!base) return API_TAG;
  if (!allowedUrl(base)) {
    throw new Error('QAT_RELEASE_BASE must be https:// or a loopback http:// URL');
  }
  return `${base.replace(/\/$/, '')}/releases/tags/v${VERSION}`;
}

/** HTTP(S) GET with redirect handling; resolves to a 200 response stream. */
function httpGet(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (!allowedUrl(url)) {
      reject(new Error(`refusing to download a non-HTTPS URL: ${url}`));
      return;
    }
    const client = url.startsWith('https://') ? https : http;
    const req = client.get(
      url,
      {
        agent: false,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/vnd.github+json, application/octet-stream',
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (redirects >= MAX_REDIRECTS) {
            reject(new Error('too many redirects'));
            return;
          }
          let next;
          try {
            next = new URL(res.headers.location, url).toString();
          } catch (err) {
            reject(err);
            return;
          }
          if (!allowedUrl(next)) {
            reject(new Error('refusing to follow a non-HTTPS redirect'));
            return;
          }
          httpGet(next, redirects + 1).then(resolve, reject);
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`GitHub returned HTTP ${status} for ${url}`));
          return;
        }
        resolve(res);
      },
    );
    req.setTimeout(60000, () => req.destroy(new Error(`request timed out: ${url}`)));
    req.on('error', reject);
  });
}

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(file));
  return hash.digest('hex');
}

function expectedSha256(sumsText, assetName) {
  for (const raw of sumsText.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const digest = parts[0];
    const name = parts[parts.length - 1].replace(/^\*/, '');
    if (name === assetName || name.endsWith(`/${assetName}`)) {
      if (!/^[0-9a-fA-F]{64}$/.test(digest)) {
        throw new Error(`SHA256SUMS.txt has a malformed digest for ${assetName}`);
      }
      return digest.toLowerCase();
    }
  }
  throw new Error(`SHA256SUMS.txt has no entry for ${assetName}`);
}

async function getJson(url) {
  const res = await httpGet(url);
  const chunks = [];
  for await (const chunk of res) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function downloadFile(url, dest) {
  const res = await httpGet(url);
  await pipeline(res, fs.createWriteStream(dest));
}

function extractArchive(archive, destDir, kind) {
  fs.mkdirSync(destDir, { recursive: true });
  if (kind === 'tar.gz') {
    const res = spawnSync('tar', ['-xzf', archive, '-C', destDir], {
      stdio: 'pipe',
      windowsHide: true,
    });
    if (res.status !== 0) {
      const detail = res.error ? res.error.message : String(res.stderr || '').trim();
      throw new Error(`could not extract ${path.basename(archive)} with tar: ${detail || 'failed'}`);
    }
    return;
  }
  // zip: Windows 10+ ships bsdtar, which reads zip archives.
  let res = spawnSync('tar', ['-xf', archive, '-C', destDir], {
    stdio: 'pipe',
    windowsHide: true,
  });
  if (res.status === 0) return;
  if (process.platform === 'win32') {
    // Fallback: PowerShell Expand-Archive. Single-quote literal paths safely.
    const psQuote = (s) => `'${s.replace(/'/g, "''")}'`;
    const script =
      `Expand-Archive -LiteralPath ${psQuote(archive)} ` +
      `-DestinationPath ${psQuote(destDir)} -Force`;
    res = spawnSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      { stdio: 'pipe', windowsHide: true },
    );
    if (res.status === 0) return;
  }
  const detail = res.error ? res.error.message : String(res.stderr || '').trim();
  throw new Error(`could not extract ${path.basename(archive)}: ${detail || 'failed'}`);
}

function ensureExecutable(bin) {
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(bin, fs.statSync(bin).mode | 0o111);
    } catch {
      // Best effort; the spawn below reports a clear error if it is not runnable.
    }
  }
}

async function downloadRelease(cacheDir) {
  const target = platformAsset();
  if (!target) {
    throw new Error(
      `no prebuilt QAT release asset exists for ${process.platform}/${process.arch}`,
    );
  }

  process.stderr.write(`[qat-proxy] Looking up QAT release v${VERSION}...\n`);
  let release;
  try {
    release = await getJson(releaseApi());
  } catch (err) {
    throw new Error(`could not query GitHub release v${VERSION}: ${err.message}`);
  }

  const tag = release && typeof release.tag_name === 'string' ? release.tag_name : '';
  if (!SAFE_TAG.test(tag)) {
    throw new Error('GitHub API returned an unexpected release tag');
  }
  if (tag !== `v${VERSION}`) {
    throw new Error(`release tag ${tag} does not match launcher version ${VERSION}`);
  }
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const asset = assets.find(
    (a) =>
      a &&
      typeof a.name === 'string' &&
      a.name.endsWith(target.suffix) &&
      typeof a.browser_download_url === 'string',
  );
  if (!asset) {
    throw new Error(
      `release ${tag} has no ${target.suffix} asset for ${process.platform}/${process.arch}`,
    );
  }
  const sums = assets.find(
    (a) => a && a.name === 'SHA256SUMS.txt' && typeof a.browser_download_url === 'string',
  );
  if (!sums) {
    throw new Error(`release ${tag} has no SHA256SUMS.txt asset`);
  }
  const signature = assets.find(
    (a) => a && (a.name === 'SHA256SUMS.txt.sig' || a.name === 'SHA256SUMS.txt.asc'),
  );
  if (signature) {
    throw new Error(
      `release ${tag} publishes ${signature.name}, but this launcher does not yet verify a release signature`,
    );
  }
  if (!allowedUrl(asset.browser_download_url) || !allowedUrl(sums.browser_download_url)) {
    throw new Error('refusing to download a release asset over a disallowed URL');
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const destDir = path.join(cacheDir, tag);
  const currentFile = path.join(cacheDir, 'current');

  const already = findQatBinary(destDir);
  if (already && fs.existsSync(verifiedMarker(cacheDir, tag))) {
    fs.writeFileSync(currentFile, `${tag}\n`);
    ensureExecutable(already);
    return already;
  }

  const tmpDir = fs.mkdtempSync(path.join(cacheDir, `.download-${tag}-`));
  try {
    const archive = path.join(tmpDir, asset.name);
    process.stderr.write(`[qat-proxy] Downloading ${asset.name} (${tag})...\n`);
    try {
      await downloadFile(asset.browser_download_url, archive);
    } catch (err) {
      throw new Error(`download failed: ${err.message}`);
    }
    let sumsText;
    try {
      const sumsRes = await httpGet(sums.browser_download_url);
      const chunks = [];
      for await (const chunk of sumsRes) chunks.push(chunk);
      sumsText = Buffer.concat(chunks).toString('utf8');
    } catch (err) {
      throw new Error(`checksum download failed: ${err.message}`);
    }
    const expected = expectedSha256(sumsText, asset.name);
    const actual = sha256File(archive);
    if (actual !== expected) {
      throw new Error(`SHA-256 mismatch for ${asset.name}: expected ${expected}, got ${actual}`);
    }
    process.stderr.write(`[qat-proxy] SHA-256 matched SHA256SUMS.txt for ${asset.name}\n`);

    const extractDir = path.join(tmpDir, 'extract');
    extractArchive(archive, extractDir, target.kind);
    const staged = findQatBinary(extractDir);
    if (!staged) {
      throw new Error(`could not find a qat binary inside ${asset.name}`);
    }

    fs.rmSync(destDir, { recursive: true, force: true });
    fs.renameSync(extractDir, destDir);
    const binary = findQatBinary(destDir);
    if (!binary) {
      throw new Error('extracted release did not contain a qat binary');
    }
    ensureExecutable(binary);
    fs.writeFileSync(currentFile, `${tag}\n`);
    fs.writeFileSync(verifiedMarker(cacheDir, tag), `${tag}\n`);
    process.stderr.write(`[qat-proxy] Cached qat ${tag} at ${destDir}\n`);
    return binary;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function resolveQat() {
  const envBin = (process.env.QAT_BIN || '').trim();
  if (envBin) {
    const candidate = path.resolve(expandHome(envBin));
    if (isFile(candidate)) return candidate;
    throw new Error(`QAT_BIN is set to "${envBin}" but no file exists at that path.`);
  }

  const fromPath = findOnPath('qat');
  if (fromPath) return fromPath;

  const cacheDir = getCacheDir();
  const cached = findCachedBinary(cacheDir);
  if (cached) return cached;

  return downloadRelease(cacheDir);
}

async function main() {
  const rawArgs = process.argv.slice(2);

  if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
    process.stdout.write(helpText());
    return 0;
  }
  if (rawArgs[0] === '--version' || rawArgs[0] === '-V') {
    process.stdout.write(`qat-proxy ${VERSION}\n`);
    return 0;
  }
  // A leading `--` is the conventional separator; everything after it is
  // forwarded verbatim to `qat proxy`. (npx may consume the first `--` itself,
  // so both `-- <args>` and `<args>` work.)
  const args = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;

  let bin;
  try {
    bin = await resolveQat();
  } catch (err) {
    process.stderr.write(`qat-proxy: ${err.message}\n`);
    printHints();
    return 1;
  }

  const result = spawnSync(bin, ['proxy', ...args], { stdio: 'inherit' });
  if (result.error) {
    process.stderr.write(`qat-proxy: failed to launch ${bin}: ${result.error.message}\n`);
    return 1;
  }
  if (result.signal) {
    const signo = os.constants.signals[result.signal] || 1;
    return 128 + signo;
  }
  return result.status === null ? 1 : result.status;
}

if (require.main === module) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`qat-proxy: unexpected error: ${err && err.message ? err.message : err}\n`);
      process.exitCode = 1;
    },
  );
}

module.exports = { platformAsset };
