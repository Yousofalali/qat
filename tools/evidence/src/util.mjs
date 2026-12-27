import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { EvidenceError, EXIT } from './errors.mjs';

export const posix = (p) => p.split(path.sep).join('/');

export function sortByCodePoint(values) {
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

export function sha256Hex(data) {
  return sha256(data).toString('hex');
}

/**
 * QAT canonical JSON v1: RFC 8785-style subset.
 * - object keys sorted by UTF-16 code units (default Array#sort), no insignificant whitespace
 * - UTF-8 bytes when hashed/signed, JSON string escaping via JSON.stringify
 * - arrays keep order; `undefined` object members are omitted; non-finite numbers are refused
 * The predicate data uses integers, booleans, strings, arrays and plain objects only.
 */
export function canonicalJson(value) {
  if (value === null) return 'null';
  const type = typeof value;
  if (type === 'boolean') return value ? 'true' : 'false';
  if (type === 'number') {
    if (!Number.isFinite(value)) throw new EvidenceError('canonical JSON refuses non-finite numbers', EXIT.USAGE);
    if (Object.is(value, -0)) return '0';
    return JSON.stringify(value);
  }
  if (type === 'string') return JSON.stringify(value);
  if (type === 'undefined') throw new EvidenceError('canonical JSON refuses undefined at the top level', EXIT.USAGE);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (type === 'object') {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new EvidenceError(`canonical JSON refuses value of type ${type}`, EXIT.USAGE);
}

export function jsonEqual(left, right) {
  try {
    return canonicalJson(left) === canonicalJson(right);
  } catch {
    return false;
  }
}

export function prettyJson(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

export function readJsonFile(filePath, label = filePath, exitCode = EXIT.USAGE) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    throw new EvidenceError(`${label}: cannot read (${error.code ?? error.message})`, exitCode);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new EvidenceError(`${label}: invalid JSON (${error.message})`, exitCode);
  }
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

export function writeFileEnsured(filePath, content) {
  ensureDir(path.dirname(filePath));
  if (Buffer.isBuffer(content)) fs.writeFileSync(filePath, content);
  else fs.writeFileSync(filePath, content, 'utf8');
}

export function readFileMaybe(filePath) {
  try {
    return fs.readFileSync(filePath);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

/** Recursively list regular files under `root`; refuses symlinks. Returns POSIX relative paths sorted. */
export function walkFiles(root, { ignoreDirs = [] } = {}) {
  const ignored = new Set(ignoreDirs);
  const files = [];
  const symlinks = [];
  const visit = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const rel = posix(path.relative(root, abs));
      if (entry.isSymbolicLink()) {
        symlinks.push(rel);
      } else if (entry.isDirectory()) {
        if (ignored.has(entry.name)) continue;
        visit(abs);
      } else if (entry.isFile()) {
        files.push(rel);
      } else {
        symlinks.push(rel);
      }
    }
  };
  visit(root);
  return { files: sortByCodePoint(files), symlinks: sortByCodePoint(symlinks) };
}

export function hashFileExact(absPath) {
  const bytes = fs.readFileSync(absPath);
  return { sha256: sha256Hex(bytes), size: bytes.length };
}

export function describeFileExact(root, relPath) {
  const abs = path.join(root, ...relPath.split('/'));
  const stat = fs.lstatSync(abs);
  if (!stat.isFile()) throw new EvidenceError(`not a regular file: ${relPath}`, EXIT.INTEGRITY);
  const bytes = fs.readFileSync(abs);
  return {
    path: posix(relPath),
    sha256: sha256Hex(bytes),
    size: bytes.length,
    mediaType: mediaTypeForPath(relPath),
  };
}

const MEDIA_TYPES = new Map([
  ['.json', 'application/json'],
  ['.jsonl', 'application/x-ndjson'],
  ['.md', 'text/markdown'],
  ['.txt', 'text/plain'],
  ['.log', 'text/plain'],
  ['.sarif', 'application/sarif+json'],
  ['.xml', 'application/xml'],
  ['.html', 'text/html'],
  ['.qat-proof', 'application/json'],
]);

export function mediaTypeForPath(relPath) {
  const lower = relPath.toLowerCase();
  if (lower.endsWith('.aegis.json')) return 'application/json';
  if (lower.endsWith('.sig.json')) return 'application/json';
  return MEDIA_TYPES.get(path.extname(lower)) ?? 'application/octet-stream';
}

const IGNORED_SOURCE_DIRS = new Set(['.git', 'target', 'node_modules', '.state']);
const TEXT_EXTENSIONS = new Set([
  '.rs', '.toml', '.lock', '.json', '.jsonl', '.md', '.mjs', '.js', '.cjs', '.txt', '.yml', '.yaml',
  '.c', '.h',
  '.html', '.css', '.ps1', '.sh', '.py', '.gitattributes', '.gitignore', '.qat-proof',
]);

export function isTextPath(relPath) {
  const base = relPath.split('/').pop() ?? relPath;
  if (base === '.gitattributes' || base === '.gitignore') return true;
  return TEXT_EXTENSIONS.has(path.extname(base).toLowerCase());
}

/** Source-tree digest normalises CRLF/CR to LF for text files (see source-tree.json `normalization`). */
export function hashFileForTree(absPath, relPath) {
  const bytes = fs.readFileSync(absPath);
  if (!isTextPath(relPath)) return { sha256: sha256Hex(bytes), size: bytes.length, normalized: 'exact' };
  const normalized = Buffer.from(bytes.toString('utf8').replace(/\r\n?/g, '\n'), 'utf8');
  return { sha256: sha256Hex(normalized), size: normalized.length, normalized: 'lf' };
}

function globToRegExp(pattern) {
  let out = '^';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i += 1;
        if (pattern[i + 1] === '/') {
          i += 1;
          out += '(?:.*/)?';
        } else {
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`${out}$`);
}

export function normalizeRelPath(value, label = 'path') {
  if (typeof value !== 'string' || value.length === 0) throw new EvidenceError(`${label}: path must be a non-empty string`, EXIT.USAGE);
  if (value.includes('\0')) throw new EvidenceError(`${label}: path contains NUL`, EXIT.USAGE);
  if (value.includes('\\')) throw new EvidenceError(`${label}: use forward slashes in path ${JSON.stringify(value)}`, EXIT.USAGE);
  if (value.startsWith('/') || /^[A-Za-z]:/.test(value)) throw new EvidenceError(`${label}: path must be relative: ${JSON.stringify(value)}`, EXIT.USAGE);
  if (value.split('/').some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new EvidenceError(`${label}: path must not contain empty, "." or ".." segments: ${JSON.stringify(value)}`, EXIT.USAGE);
  }
  const normalized = path.posix.normalize(value);
  if (normalized === '..' || normalized.startsWith('../') || normalized === '.') {
    throw new EvidenceError(`${label}: path escapes its root: ${JSON.stringify(value)}`, EXIT.USAGE);
  }
  return normalized;
}

/** Resolve `relPath` inside `root`, refusing traversal, backslashes, absolute paths and symlinks in the path. */
export function resolveInside(root, relPath, label = 'path') {
  const normalized = normalizeRelPath(relPath, label);
  const absRoot = path.resolve(root);
  const abs = path.resolve(absRoot, ...normalized.split('/'));
  if (abs !== absRoot && !abs.startsWith(absRoot + path.sep)) {
    throw new EvidenceError(`${label}: path escapes its root: ${JSON.stringify(relPath)}`, EXIT.USAGE);
  }
  return abs;
}

/**
 * Collect regular files matching simple POSIX globs (`*`, `**`, `?`, exact paths) beneath `root`.
 * Skips ignored build/VCS directories. Used only for the LF-normalised source-tree digest.
 */
export function collectFilesByPatterns(root, patterns) {
  const found = new Map();
  const absRoot = path.resolve(root);
  const add = (abs) => {
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) throw new EvidenceError(`source-tree: refusing symlink ${posix(path.relative(absRoot, abs))}`, EXIT.INTEGRITY);
    if (!stat.isFile()) return;
    const rel = posix(path.relative(absRoot, abs));
    found.set(rel, abs);
  };
  for (const pattern of patterns) {
    const pat = normalizeRelPath(pattern, 'sourcePaths');
    const wildcard = pat.includes('*') || pat.includes('?');
    if (!wildcard) {
      const abs = resolveInside(absRoot, pat, 'sourcePaths');
      if (fs.existsSync(abs)) add(abs);
      continue;
    }
    const segments = pat.split('/');
    const firstWild = segments.findIndex((segment) => segment.includes('*') || segment.includes('?'));
    const baseSegments = segments.slice(0, firstWild);
    const baseAbs = path.resolve(absRoot, ...baseSegments);
    if (!fs.existsSync(baseAbs) || !fs.statSync(baseAbs).isDirectory()) continue;
    const regex = globToRegExp(pat);
    const visit = (dir) => {
      const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const entry of entries) {
        const abs = path.join(dir, entry.name);
        const rel = posix(path.relative(absRoot, abs));
        if (entry.isSymbolicLink()) {
          if (regex.test(rel)) throw new EvidenceError(`source-tree: refusing symlink ${rel}`, EXIT.INTEGRITY);
          continue;
        }
        if (entry.isDirectory()) {
          if (IGNORED_SOURCE_DIRS.has(entry.name)) continue;
          visit(abs);
        } else if (entry.isFile() && regex.test(rel)) {
          add(abs);
        }
      }
    };
    visit(baseAbs);
  }
  return sortByCodePoint([...found.keys()]).map((rel) => ({ rel, abs: found.get(rel) }));
}

export function crockfordBase32(buffer) {
  const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

export function isoNow(date = new Date()) {
  return date.toISOString();
}

export function parseIsoTimestamp(value, label) {
  if (typeof value !== 'string') throw new EvidenceError(`${label}: timestamp must be a string`, EXIT.INTEGRITY);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new EvidenceError(`${label}: invalid timestamp ${JSON.stringify(value)}`, EXIT.INTEGRITY);
  return ms;
}

export function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

export function clampText(value, max = 160) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

export function findRepoRoot(startDir) {
  let current = path.resolve(startDir);
  for (;;) {
    if (fs.existsSync(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

export function platformTag() {
  return `${process.platform}-${process.arch}`;
}

export function osDescription() {
  return `${os.type()} ${os.release()}`;
}
