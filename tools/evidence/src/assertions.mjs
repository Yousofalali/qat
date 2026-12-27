import { EvidenceError, EXIT } from './errors.mjs';
import { jsonEqual, sortByCodePoint } from './util.mjs';

export const ASSERTION_KINDS = Object.freeze(['equals', 'gte', 'lte', 'count_zero', 'contains', 'matches', 'set_equals']);

export const DEFAULT_SUPERLATIVE_TERMS = Object.freeze([
  'first', 'only', 'fastest', 'best', 'most', 'least', 'always', 'never', 'unmatched', 'unrivaled',
  'world-class', 'leading', 'guaranteed', '100%', 'better', 'faster', 'slowest', 'largest', 'smallest',
  'cheapest', 'revolutionary', 'first-ever', 'zero-downtime',
]);

const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Strict JSONPath subset: `result.failed`, `result.checks[0].ok`, `issues.length`.
 * No wildcards, filters, eval, or prototype-chain access. Throws EvidenceError(USAGE) on malformed paths.
 */
export function parsePath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 200) {
    throw new EvidenceError(`assertion path must be a non-empty string of at most 200 characters: ${JSON.stringify(path)}`, EXIT.USAGE);
  }
  const tokens = [];
  let index = 0;
  const ident = () => {
    const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(path.slice(index));
    if (!match) throw new EvidenceError(`assertion path has an invalid identifier at ${index}: ${JSON.stringify(path)}`, EXIT.USAGE);
    index += match[0].length;
    return match[0];
  };
  tokens.push(ident());
  while (index < path.length) {
    const ch = path[index];
    if (ch === '.') {
      index += 1;
      tokens.push(ident());
    } else if (ch === '[') {
      const match = /^\[(\d{1,6})\]/.exec(path.slice(index));
      if (!match) throw new EvidenceError(`assertion path has an invalid index at ${index}: ${JSON.stringify(path)}`, EXIT.USAGE);
      tokens.push(match[1]);
      index += match[0].length;
    } else {
      throw new EvidenceError(`assertion path has an unexpected character at ${index}: ${JSON.stringify(path)}`, EXIT.USAGE);
    }
  }
  if (tokens.length > 16) throw new EvidenceError(`assertion path is too deep: ${JSON.stringify(path)}`, EXIT.USAGE);
  for (const token of tokens) {
    if (FORBIDDEN_SEGMENTS.has(token)) throw new EvidenceError(`assertion path uses a forbidden segment ${JSON.stringify(token)}`, EXIT.USAGE);
  }
  return tokens;
}

export function resolvePath(context, path) {
  const tokens = parsePath(path);
  let current = context;
  for (const token of tokens) {
    if (current === null || current === undefined) return { found: false, value: undefined };
    if (Array.isArray(current)) {
      if (token === 'length') {
        current = current.length;
        continue;
      }
      if (!/^\d+$/.test(token)) return { found: false, value: undefined };
      const index = Number(token);
      if (index < 0 || index >= current.length) return { found: false, value: undefined };
      current = current[index];
      continue;
    }
    if (typeof current !== 'object') return { found: false, value: undefined };
    if (FORBIDDEN_SEGMENTS.has(token)) return { found: false, value: undefined };
    if (!Object.prototype.hasOwnProperty.call(current, token)) return { found: false, value: undefined };
    current = current[token];
  }
  return { found: true, value: current };
}

function lengthOf(value) {
  if (Array.isArray(value) || typeof value === 'string') return value.length;
  if (value && typeof value === 'object') return Object.keys(value).length;
  return null;
}

/** Evaluate one assertion against a context object. Returns `{ holds, actual, found }`. */
export function evaluateAssertion(assertion, context) {
  if (!assertion || typeof assertion !== 'object') throw new EvidenceError('assertion must be an object', EXIT.USAGE);
  if (!ASSERTION_KINDS.includes(assertion.kind)) throw new EvidenceError(`unknown assertion kind ${JSON.stringify(assertion.kind)}`, EXIT.USAGE);
  const { found, value: actual } = resolvePath(context, assertion.path);
  const expected = assertion.value;
  let holds = false;
  switch (assertion.kind) {
    case 'equals':
      holds = found && jsonEqual(actual, expected);
      break;
    case 'gte':
      holds = found && typeof actual === 'number' && typeof expected === 'number' && Number.isFinite(actual) && actual >= expected;
      break;
    case 'lte':
      holds = found && typeof actual === 'number' && typeof expected === 'number' && Number.isFinite(actual) && actual <= expected;
      break;
    case 'count_zero': {
      if (!found) {
        holds = false;
        break;
      }
      const length = lengthOf(actual);
      holds = length !== null ? length === 0 : typeof actual === 'number' && actual === 0;
      break;
    }
    case 'contains':
      if (!found) {
        holds = false;
      } else if (typeof actual === 'string' && typeof expected === 'string') {
        holds = actual.includes(expected);
      } else if (Array.isArray(actual)) {
        holds = actual.some((item) => jsonEqual(item, expected));
      } else {
        holds = false;
      }
      break;
    case 'matches':
      if (found && typeof actual === 'string' && typeof expected === 'string' && expected.length <= 500) {
        try {
          holds = new RegExp(expected).test(actual);
        } catch {
          holds = false;
        }
      }
      break;
    case 'set_equals': {
      if (found && Array.isArray(actual) && Array.isArray(expected)) {
        const left = sortByCodePoint([...new Set(actual.map((item) => JSON.stringify(item)))]);
        const right = sortByCodePoint([...new Set(expected.map((item) => JSON.stringify(item)))]);
        holds = left.length === right.length && left.every((item, i) => item === right[i]);
      }
      break;
    }
    default:
      holds = false;
  }
  return { holds, actual: found ? actual : null, found };
}

/** Normalise a numeric literal for coverage comparison: commas removed, leading zeros and trailing decimal zeros dropped. */
export function normalizeNumericLiteral(literal) {
  let text = String(literal).replace(/,/g, '');
  if (text.includes('.')) {
    let [integer, fraction] = text.split('.');
    integer = integer.replace(/^0+(?=\d)/, '') || '0';
    fraction = fraction.replace(/0+$/, '');
    text = fraction ? `${integer}.${fraction}` : integer;
  } else {
    text = text.replace(/^0+(?=\d)/, '') || '0';
  }
  return text;
}

/** Extract every numeric token from prose. `-` is not treated as a sign; negatives are not used in claims. */
export function numericTokens(text) {
  const matches = String(text ?? '').match(/\d+(?:[.,]\d+)*/g) ?? [];
  const seen = new Set();
  const tokens = [];
  for (const match of matches) {
    const token = normalizeNumericLiteral(match);
    if (!seen.has(token)) {
      seen.add(token);
      tokens.push(token);
    }
  }
  return tokens;
}

function collectValueNumbers(value, out) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    out.add(normalizeNumericLiteral(String(value)));
  } else if (typeof value === 'string') {
    for (const token of numericTokens(value)) out.add(token);
  } else if (Array.isArray(value)) {
    for (const item of value) collectValueNumbers(item, out);
  } else if (value && typeof value === 'object') {
    for (const item of Object.values(value)) collectValueNumbers(item, out);
  }
}

/** Numbers covered by assertion values (numbers, or numeric tokens inside short expected strings). */
export function coveredNumericTokens(assertions) {
  const out = new Set();
  for (const assertion of assertions ?? []) collectValueNumbers(assertion?.value, out);
  return [...out].sort();
}

/** Every digit token in the prose must be covered by an assertion value. */
export function numericCoverage(texts, assertions) {
  const joined = texts.filter((text) => typeof text === 'string').join('\n');
  const tokens = numericTokens(joined);
  const covered = coveredNumericTokens(assertions);
  const coveredSet = new Set(covered);
  const missing = tokens.filter((token) => !coveredSet.has(token));
  return { tokens, covered, missing };
}

/** Superlatives/comparatives require L3 + a named reviewer (and are still subject to policy max level). */
export function findSuperlatives(text, terms = DEFAULT_SUPERLATIVE_TERMS) {
  const source = String(text ?? '');
  const found = [];
  const seen = new Set();
  const add = (term) => {
    const key = term.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      found.push(key);
    }
  };
  for (const term of terms) {
    if (term === '100%') {
      if (/100\s*%/i.test(source)) add('100%');
      continue;
    }
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`, 'i');
    if (pattern.test(source)) add(term);
  }
  const multipliers = source.match(/\b\d+(?:\.\d+)?x\b/gi) ?? [];
  for (const match of multipliers) add(match.toLowerCase());
  return found;
}
