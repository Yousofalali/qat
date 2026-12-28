import crypto from 'node:crypto';
import { canonicalize, sha256Hex, b64, deepClone } from '../lib/canonical.mjs';

// RFC 9162-style Merkle tree: leaf = SHA-256(0x00 || data), node = SHA-256(0x01 || l || r).
export function leafHash(data) {
  return sha256Hex(Buffer.concat([Buffer.from([0x00]), data]));
}

export function nodeHash(leftHex, rightHex) {
  return sha256Hex(Buffer.concat([Buffer.from([0x01]), Buffer.from(leftHex, 'hex'), Buffer.from(rightHex, 'hex')]));
}

export class TransparencyLog {
  constructor() {
    this.entries = [];
  }

  append(entry) {
    const data = Buffer.from(canonicalize(entry), 'utf8');
    const leaf = leafHash(data);
    const index = this.entries.length;
    this.entries.push({ index, leaf, data_b64: b64(data), entry: deepClone(entry) });
    return { index, leaf };
  }

  treeSize() {
    return this.entries.length;
  }

  root(size = this.entries.length) {
    const hashes = this.entries.slice(0, size).map((e) => e.leaf);
    return computeRoot(hashes);
  }

  inclusionProof(index, size = this.entries.length) {
    const hashes = this.entries.slice(0, size).map((e) => e.leaf);
    const path = [];
    buildPath(hashes, index, path);
    return { index, size, root: computeRoot(hashes), path };
  }

  sth(privatePem) {
    const body = { tree_size: this.entries.length, root_hash: this.root(), timestamp: new Date().toISOString(), log: 'qat-rekor-demo' };
    const sig = crypto.sign(null, Buffer.from(canonicalize(body), 'utf8'), privatePem);
    return { ...body, signature_b64: b64(sig) };
  }
}

function computeRoot(hashes) {
  if (hashes.length === 0) return sha256Hex(Buffer.alloc(0));
  if (hashes.length === 1) return hashes[0];
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  return nodeHash(computeRoot(hashes.slice(0, k)), computeRoot(hashes.slice(k)));
}

function buildPath(hashes, index, path) {
  if (hashes.length === 1) return;
  if (hashes.length === 0) throw new Error('empty proof path');
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  if (index < k) {
    buildPath(hashes.slice(0, k), index, path);
    path.push(computeRoot(hashes.slice(k)));
  } else {
    buildPath(hashes.slice(k), index - k, path);
    path.push(computeRoot(hashes.slice(0, k)));
  }
}

export function verifyInclusion(leafHex, proof) {
  const { index, size, path, root } = proof;
  if (!Number.isInteger(index) || index < 0 || index >= size || !Array.isArray(path)) return false;
  let fn = index;
  let sn = size - 1;
  let r = leafHex;
  for (const p of path) {
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn = fn >> 1;
        sn = sn >> 1;
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = fn >> 1;
    sn = sn >> 1;
  }
  return sn === 0 && r === root;
}

export function verifySth(sth, publicPem) {
  const copy = deepClone(sth);
  delete copy.signature_b64;
  return crypto.verify(null, Buffer.from(canonicalize(copy), 'utf8'), publicPem, Buffer.from(sth.signature_b64, 'base64'));
}
