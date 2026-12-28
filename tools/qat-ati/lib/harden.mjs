import { canonicalize } from './canonical.mjs';

/**
 * Adversarial-input hardening for the verifier.
 *
 * The model under observation is an adversary: it can craft JSON with
 * duplicate keys, prototype-polluting keys, out-of-range numbers, deep
 * nesting, and parser-differential payloads. The verifier must reject or
 * normalize identically everywhere, or it becomes the attack surface.
 */
export function strictParse(text, { maxDepth = 64, maxKeys = 10000, maxString = 1_000_000 } = {}) {
  function walk(value, depth) {
    if (depth > maxDepth) throw new Error('json depth limit exceeded');
    if (value !== null && typeof value === 'object') {
      const keys = Object.keys(value);
      if (keys.length > maxKeys) throw new Error('json key limit exceeded');
      for (const k of keys) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') throw new Error('unsafe key: ' + k);
        if (typeof value[k] === 'string' && value[k].length > maxString) throw new Error('string too long');
        walk(value[k], depth + 1);
      }
    }
    if (typeof value === 'number' && (Object.is(value, -0) || !Number.isSafeInteger(value))) throw new Error('non-safe integer in untrusted input');
    return value;
  }
  detectDuplicateKeys(text);
  const obj = JSON.parse(text);
  walk(obj, 0);
  return obj;
}

function detectDuplicateKeys(text) {
  // State machine over the raw text: track object scopes and keys.
  const stack = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"') {
      // read string
      let j = i + 1;
      while (j < n && text[j] !== '"') {
        if (text[j] === '\\') j++;
        j++;
      }
      const str = text.slice(i, j + 1);
      i = j + 1;
      // after string, skip whitespace, expect ':' for keys
      let k = i;
      while (k < n && /\s/.test(text[k])) k++;
      if (text[k] === ':') {
        const scope = stack[stack.length - 1];
        if (scope) {
          if (scope.has(str)) throw new Error('duplicate key: ' + JSON.parse(str));
          scope.add(str);
        }
      }
      continue;
    }
    if (ch === '{') { stack.push(new Set()); i++; continue; }
    if (ch === '}') { stack.pop(); i++; continue; }
    if (ch === '[') { stack.push(null); i++; continue; }
    if (ch === ']') { stack.pop(); i++; continue; }
    if (ch === '/' && text[i + 1] === '/') { throw new Error('comments not allowed'); }
    i++;
  }
  if (stack.length !== 0) throw new Error('unbalanced json');
}

export function safeMerge(target, source) {
  const out = { ...target };
  for (const k of Object.keys(source)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    Object.defineProperty(out, k, { value: source[k], enumerable: true, writable: true, configurable: true });
  }
  return out;
}

export function validateTimestamp(text) {
  if (typeof text !== 'string') throw new Error('timestamp not a string');
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/.test(text)) throw new Error('bad ISO8601 UTC timestamp');
  const d = new Date(text);
  if (Number.isNaN(d.getTime())) throw new Error('unparseable timestamp');
  return text;
}

export function validateBase64(text, label = 'signature') {
  if (typeof text !== 'string' || text.length === 0 || text.length > 1_000_000) throw new Error(label + ' invalid base64');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) throw new Error(label + ' invalid base64 charset/padding');
  return text;
}

export function hardenReceipt(obj) {
  // Top-level sanity: canonicalization must be defined and stable.
  const bytes = Buffer.from(canonicalize(obj), 'utf8');
  if (bytes.length > 8_000_000) throw new Error('receipt too large');
  return obj;
}
