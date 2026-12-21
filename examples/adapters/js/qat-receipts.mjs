/** Shared SHA-256 receipt-chain helpers for Node tests and the browser verifier. */

export const SCHEMA = "qat.receipt-chain/1";
export const GENESIS = "0".repeat(64);

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function receiptPreimage(receipt) {
  const out = {};
  for (const key of Object.keys(receipt)) {
    if (key !== "entry_hash") out[key] = receipt[key];
  }
  return out;
}

export async function computeEntryHash(receipt) {
  return sha256Hex(canonicalJson(receiptPreimage(receipt)));
}

export async function verifyChain(bundle) {
  const issues = [];
  if (!bundle || bundle.schema !== SCHEMA) issues.push(`schema must be ${SCHEMA}`);
  if (!bundle || bundle.genesis !== GENESIS) issues.push("genesis must be 64 zero hex chars");
  const receipts = bundle && Array.isArray(bundle.receipts) ? bundle.receipts : null;
  if (!receipts) {
    return { ok: false, status: "TAMPER DETECTED", issues: ["receipts must be a list"], head: null };
  }
  let prev = GENESIS;
  for (let i = 0; i < receipts.length; i += 1) {
    const receipt = receipts[i];
    const n = i + 1;
    if (!receipt || typeof receipt !== "object") {
      issues.push(`receipt ${n} is not an object`);
      continue;
    }
    if (receipt.seq !== n) issues.push(`receipt ${n} has seq ${receipt.seq}`);
    if (receipt.prev_hash !== prev) issues.push(`receipt ${n} prev_hash does not match the previous entry`);
    const expected = await computeEntryHash(receipt);
    if (receipt.entry_hash !== expected) issues.push(`receipt ${n} entry_hash mismatch`);
    if (typeof receipt.args_sha256 !== "string" || receipt.args_sha256.length !== 64) {
      issues.push(`receipt ${n} args_sha256 is not a SHA-256 hex digest`);
    }
    prev = String(receipt.entry_hash || "");
  }
  if (receipts.length && bundle.head != null && bundle.head !== prev) {
    issues.push("bundle head does not match the last entry_hash");
  }
  const ok = issues.length === 0;
  return {
    ok,
    status: ok ? "PASS" : "TAMPER DETECTED",
    issues,
    head: receipts.length ? prev : GENESIS,
    count: receipts.length,
  };
}

export function tamperOneByte(bundle, receiptIndex = 0) {
  const clone = JSON.parse(JSON.stringify(bundle));
  const receipt = clone.receipts[receiptIndex];
  const digest = String(receipt.args_sha256 || "");
  receipt.args_sha256 = (digest[0] === "0" ? "1" : "0") + digest.slice(1);
  return clone;
}
