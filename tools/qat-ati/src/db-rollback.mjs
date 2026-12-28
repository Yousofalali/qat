import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { sha256Hex } from '../lib/canonical.mjs';

/**
 * Live transactional rollback beyond local files: copy-on-write snapshot of
 * a SQLite database, constrained mutations, hash-verifiable rollback.
 *
 * The "physics" is deterministic: before-hash -> constrained operation ->
 * after-hash, and rollback restores the exact before-hash bytes. No operation
 * is admitted that the small op whitelist does not name.
 */
export const OPS = {
  set_status: (db, a) => db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(a.status, a.id),
  insert_refund: (db, a) => db.prepare('INSERT INTO refunds (order_id, amount_minor, reason) VALUES (?, ?, ?)').run(a.order_id, a.amount_minor, a.reason)
};

export function fileHash(p) {
  return sha256Hex(fs.readFileSync(p));
}

export function snapshot(dbPath) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-cow-'));
  const snap = path.join(dir, 'snapshot.db');
  fs.copyFileSync(dbPath, snap);
  return { snap, before_hash: fileHash(dbPath) };
}

export function runOps(dbPath, ops) {
  const db = new DatabaseSync(dbPath);
  try {
    for (const op of ops) {
      const fn = OPS[op.op];
      if (!fn) throw new Error('unregistered op ' + op.op);
      fn(db, op.args);
    }
  } finally {
    db.close();
  }
}

export function rollback(dbPath, snap) {
  fs.copyFileSync(snap.snap, dbPath);
  return { restored_hash: fileHash(dbPath), matches_before: fileHash(dbPath) === snap.before_hash };
}

export function effectTransaction(dbPath, ops, { keep = false } = {}) {
  const s = snapshot(dbPath);
  try {
    runOps(dbPath, ops);
    const afterHash = fileHash(dbPath);
    if (keep) {
      return { outcome: 'committed', before_hash: s.before_hash, after_hash: afterHash, rolled_back: false };
    }
    const rb = rollback(dbPath, s);
    return { outcome: 'rolled_back', before_hash: s.before_hash, after_hash: afterHash, rolled_back: rb.matches_before };
  } catch (e) {
    rollback(dbPath, s);
    return { outcome: 'failed_rolled_back', error: e.message, rolled_back: fileHash(dbPath) === s.before_hash };
  }
}
