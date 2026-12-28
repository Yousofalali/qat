import crypto from 'node:crypto';
import { canonicalize, hashCanonical, b64, deepClone } from '../lib/canonical.mjs';

export const PASSPORT_SCHEMA = 'qat-compute.passport/v1';

function merkleRoot(leafMap) {
  const entries = Object.entries(leafMap).sort(([a], [b]) => (a < b ? -1 : 1));
  const leaves = entries.map(([k, v]) => ({ path: k, hash: hashCanonical({ path: k, value: v }) }));
  let level = leaves.map((l) => l.hash);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const l = level[i];
      const r = level[i + 1] !== undefined ? level[i + 1] : l;
      next.push(crypto.createHash('sha256').update('node|' + l + '|' + r).digest('hex'));
    }
    level = next;
  }
  return { root: level[0], leaves };
}

/**
 * Sovereign AI Compute Passport — the geopolitical/regulated unlock document.
 *
 * Binds: operator sovereignty claims (jurisdiction, residency, export zone),
 * hardware root (TPM root commitment), build/model digests, containment
 * profile, post-quantum root, and framework claims — all with explicit
 * claim status (self-asserted / attested / independently verified). The
 * document supports selective disclosure: any field can be revealed with
 * sibling hashes while the rest stays hidden.
 */
export function buildPassport({ subject, hardware_root, build, containment, pq, framework_claims, issuer, issued_at, expires_at }) {
  const body = {
    schema: PASSPORT_SCHEMA,
    subject,
    hardware_root,
    build,
    containment,
    pq,
    framework_claims,
    issuer,
    issued_at,
    expires_at
  };
  const root = hashCanonical(body);
  if (!issuer.privatePem) return { ...body, root_hash: root, signature_b64: null };
  const sig = crypto.sign(null, Buffer.from(root, 'hex'), issuer.privatePem);
  return { ...body, root_hash: root, signature_b64: b64(sig) };
}

export function verifyPassport(p, issuerPublicPem, { now = new Date().toISOString() } = {}) {
  const body = deepClone(p);
  delete body.root_hash;
  delete body.signature_b64;
  const root = hashCanonical(body);
  let sigOk = false;
  try { sigOk = crypto.verify(null, Buffer.from(root, 'hex'), issuerPublicPem, Buffer.from(p.signature_b64, 'base64')); } catch {}
  const expired = p.expires_at && now > p.expires_at;
  const claims = (p.framework_claims || []).map((c) => ({ id: c.id, status: c.status || 'self-asserted', evidence_ref: c.evidence_ref || null }));
  return { signature_valid: sigOk, root_recomputed: root === p.root_hash, expired, claims };
}

export function revealField(p, fieldPath) {
  const val = fieldPath.split('.').reduce((acc, k) => (acc == null ? acc : acc[k]), p);
  const leafMap = flattenPaths(p);
  const { root, leaves } = merkleRoot(leafMap);
  const idx = leaves.findIndex((l) => l.path === fieldPath);
  if (idx < 0) throw new Error('field not found: ' + fieldPath);
  const siblings = [];
  const sides = [];
  let level = leaves.map((l) => l.hash);
  let i = idx;
  while (level.length > 1) {
    const sibIdx = i % 2 === 0 ? i + 1 : i - 1;
    if (sibIdx < level.length) {
      siblings.push(level[sibIdx]);
      sides.push(sibIdx > i ? 'r' : 'l');
    }
    i = Math.floor(i / 2);
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(crypto.createHash('sha256').update('node|' + level[j] + '|' + (level[j + 1] !== undefined ? level[j + 1] : level[j])).digest('hex'));
    }
    level = next;
  }
  return { field: fieldPath, value: val, siblings, sides, root };
}

export function verifyReveal(disclosure, passport) {
  let h = hashCanonical({ path: disclosure.field, value: disclosure.value });
  let i = 0;
  const path = disclosure.siblings;
  // reconstruction needs position bits; store side markers in disclosure
  const sides = disclosure.sides || [];
  for (const sib of path) {
    h = sides[i] === 'r' ? crypto.createHash('sha256').update('node|' + h + '|' + sib).digest('hex') : crypto.createHash('sha256').update('node|' + sib + '|' + h).digest('hex');
    i++;
  }
  const expected = merkleRoot(flattenPaths(passport)).root;
  return h === expected && h === disclosure.root;
}

function flattenPaths(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'root_hash' || k === 'signature_b64') continue;
    const key = prefix ? prefix + '.' + k : k;
    if (Array.isArray(v) || v === null || typeof v !== 'object') { out[key] = v; continue; }
    if (typeof v === 'object') flattenPaths(v, key, out);
    else out[key] = v;
  }
  return out;
}
