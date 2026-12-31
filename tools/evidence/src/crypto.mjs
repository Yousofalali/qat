import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { EvidenceError, EXIT } from './errors.mjs';
import { canonicalJson, sha256Hex, sortByCodePoint } from './util.mjs';

/** Domain separation for every Ed25519 signature produced by this engine. */
export const SIGNATURE_DOMAIN = 'qat-evidence-signature.v1';

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;

export const SIGNING_ORIGINS = Object.freeze(['ephemeral-demo', 'ci-env']);

export function publicKeyInfo(publicKey) {
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new EvidenceError(`signing key must be Ed25519, got ${publicKey.asymmetricKeyType ?? 'unknown'}`, EXIT.USAGE);
  }
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const fingerprint = sha256Hex(der);
  return {
    keyId: `ed25519-${fingerprint.slice(0, 16)}`,
    fingerprintSha256: fingerprint,
    publicKeyDerBase64: der.toString('base64'),
  };
}

export function exportPublicKeyPem(publicKey) {
  return publicKey.export({ format: 'pem', type: 'spki' });
}

function decodeSeed(text) {
  const trimmed = text.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return Buffer.from(trimmed, 'hex');
  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new EvidenceError(
      'QAT_EVIDENCE_SIGNING_KEY must be a PKCS#8 Ed25519 PEM, 64 hex characters, or base64/base64url of a 32-byte seed',
      EXIT.USAGE,
    );
  }
  const seed = Buffer.from(normalized, 'base64');
  if (seed.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new EvidenceError(`QAT_EVIDENCE_SIGNING_KEY seed must decode to 32 bytes, got ${seed.length}`, EXIT.USAGE);
  }
  return seed;
}

/** Load an Ed25519 private key from QAT_EVIDENCE_SIGNING_KEY, or return null when unset. */
export function loadPrivateKeyFromEnv(env = process.env) {
  const raw = env?.QAT_EVIDENCE_SIGNING_KEY;
  if (typeof raw !== 'string' || raw.trim() === '') return null;
  let privateKey;
  if (raw.includes('-----BEGIN')) {
    const pem = raw.trim().replace(/\\n/g, '\n');
    try {
      privateKey = crypto.createPrivateKey(pem);
    } catch (error) {
      throw new EvidenceError(`QAT_EVIDENCE_SIGNING_KEY PEM is not a valid private key (${error.message})`, EXIT.USAGE);
    }
  } else {
    const seed = decodeSeed(raw);
    try {
      privateKey = crypto.createPrivateKey({
        key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
        format: 'der',
        type: 'pkcs8',
      });
    } catch (error) {
      throw new EvidenceError(`QAT_EVIDENCE_SIGNING_KEY seed could not be loaded (${error.message})`, EXIT.USAGE);
    }
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new EvidenceError(`QAT_EVIDENCE_SIGNING_KEY must be an Ed25519 key, got ${privateKey.asymmetricKeyType ?? 'unknown'}`, EXIT.USAGE);
  }
  return privateKey;
}

/** Load `*.pub` PEM files from a trust directory. Malformed keys fail closed. */
export function loadTrustedKeys(trustedKeysDir) {
  if (!trustedKeysDir || !fs.existsSync(trustedKeysDir)) return [];
  const entries = sortByCodePoint(fs.readdirSync(trustedKeysDir).filter((name) => name.endsWith('.pub')));
  return entries.map((name) => {
    const filePath = path.join(trustedKeysDir, name);
    let publicKey;
    try {
      publicKey = crypto.createPublicKey(fs.readFileSync(filePath, 'utf8'));
    } catch (error) {
      throw new EvidenceError(`trusted key ${name} is not a valid public key (${error.message})`, EXIT.INTEGRITY);
    }
    const info = publicKeyInfo(publicKey);
    return { file: name, publicKey, ...info };
  });
}

function matchTrustedKey(trustedKeys, publicKeyDerBase64) {
  return trustedKeys.find((key) => key.publicKeyDerBase64 === publicKeyDerBase64) ?? null;
}

/**
 * Create the signing identity for a build.
 * - QAT_EVIDENCE_SIGNING_KEY present: use that Ed25519 key (`origin: ci-env`).
 * - otherwise: generate a fresh ephemeral key (`origin: ephemeral-demo`) that is embedded in the bundle.
 * Anchoring is decided only by `verify/keys/*.pub` (or --trusted-keys), never by the origin label.
 */
export function createSigningContext({ env = process.env, trustedKeysDir = null } = {}) {
  const trustedKeys = loadTrustedKeys(trustedKeysDir);
  const envPrivateKey = loadPrivateKeyFromEnv(env);
  if (envPrivateKey) {
    const publicKey = crypto.createPublicKey(envPrivateKey);
    const info = publicKeyInfo(publicKey);
    const match = matchTrustedKey(trustedKeys, info.publicKeyDerBase64);
    return {
      privateKey: envPrivateKey,
      publicKey,
      ...info,
      origin: 'ci-env',
      anchored: Boolean(match),
      anchoredBy: match?.file ?? null,
      label: 'Ed25519 key supplied via QAT_EVIDENCE_SIGNING_KEY',
      warning: match
        ? `Anchored: the public key matches verify/keys/${match.file}.`
        : 'Self-consistent only: the key came from the environment but does not match any pinned key in verify/keys (or --trusted-keys).',
    };
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const info = publicKeyInfo(publicKey);
  return {
    privateKey,
    publicKey,
    ...info,
    origin: 'ephemeral-demo',
    anchored: false,
    anchoredBy: null,
    label: 'ephemeral demo Ed25519 key generated for this run',
    warning:
      'Ephemeral demo key: it is not a CI identity, is not persisted, and is not pinned in verify/keys. ' +
      'A valid signature proves internal consistency since this run, not who produced the evidence. ' +
      'Set QAT_EVIDENCE_SIGNING_KEY and pin its public key in verify/keys for anchored evidence.',
  };
}

/** Public, signed description of the key stored in MANIFEST.json. Never contains private material. */
export function signingInfoForManifest(signing) {
  if (!SIGNING_ORIGINS.includes(signing.origin)) throw new EvidenceError(`unknown signing origin ${signing.origin}`, EXIT.USAGE);
  return {
    algorithm: 'ed25519',
    keyId: signing.keyId,
    publicKey: signing.publicKeyDerBase64,
    publicKeyFormat: 'spki-der-base64',
    origin: signing.origin,
    anchored: Boolean(signing.anchored),
    label: signing.label,
    warning: signing.warning,
  };
}

export function receiptSigningPayload({ keyId, receiptSha256, signedAt }) {
  return Buffer.from(`${SIGNATURE_DOMAIN}\nreceipt\n${keyId}\n${receiptSha256}\n${signedAt}`, 'utf8');
}

export function manifestSigningPayload({ keyId, manifestDigest }) {
  return Buffer.from(`${SIGNATURE_DOMAIN}\nmanifest\n${keyId}\n${manifestDigest}`, 'utf8');
}

export function signBytes(privateKey, payload) {
  return crypto.sign(null, payload, privateKey).toString('base64url');
}

export function verifyBytes(publicKey, payload, signatureBase64Url) {
  if (typeof signatureBase64Url !== 'string' || !/^[A-Za-z0-9_-]+$/.test(signatureBase64Url)) return false;
  let signature;
  try {
    signature = Buffer.from(signatureBase64Url, 'base64url');
  } catch {
    return false;
  }
  if (signature.length !== ED25519_SIGNATURE_LENGTH) return false;
  try {
    return crypto.verify(null, payload, publicKey, signature);
  } catch {
    return false;
  }
}

/** Detached signature file for one in-toto receipt statement (see receipts/<id>.sig.json). */
export function signReceiptFile({ statementBytes, keyId, privateKey, signedAt }) {
  const receiptSha256 = sha256Hex(statementBytes);
  const signature = signBytes(privateKey, receiptSigningPayload({ keyId, receiptSha256, signedAt }));
  return {
    schema: 'qat.ed25519-signature.v1',
    algorithm: 'ed25519',
    keyId,
    receipt: { sha256: receiptSha256, size: statementBytes.length },
    signedAt,
    signature,
  };
}

/** Verify a receipt signature file against the manifest signing identity. */
export function verifyReceiptSignature({ sig, statementBytes, expectedKeyId, publicKey, expectedPath }) {
  const errors = [];
  if (!sig || typeof sig !== 'object' || Array.isArray(sig)) return { ok: false, errors: ['signature file is not an object'] };
  if (sig.schema !== 'qat.ed25519-signature.v1') errors.push(`signature schema is ${JSON.stringify(sig.schema)}`);
  if (sig.algorithm !== 'ed25519') errors.push(`signature algorithm is ${JSON.stringify(sig.algorithm)}`);
  if (sig.keyId !== expectedKeyId) errors.push(`signature keyId ${JSON.stringify(sig.keyId)} does not match manifest key ${expectedKeyId}`);
  const receiptSha256 = sha256Hex(statementBytes);
  if (!sig.receipt || sig.receipt.sha256 !== receiptSha256) errors.push('signature receipt.sha256 does not match receipt bytes');
  if (sig.receipt && sig.receipt.size !== statementBytes.length) errors.push('signature receipt.size does not match receipt bytes');
  if (expectedPath && sig.receipt && typeof sig.receipt.path === 'string' && sig.receipt.path !== expectedPath) {
    errors.push(`signature receipt.path ${JSON.stringify(sig.receipt.path)} does not match ${expectedPath}`);
  }
  if (typeof sig.signedAt !== 'string' || !Number.isFinite(Date.parse(sig.signedAt))) {
    errors.push('signature signedAt is not a valid timestamp');
  }
  if (errors.length === 0) {
    const payload = receiptSigningPayload({ keyId: expectedKeyId, receiptSha256, signedAt: sig.signedAt });
    if (!verifyBytes(publicKey, payload, sig.signature)) errors.push('Ed25519 receipt signature does not verify');
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Add the manifest signature. The signed bytes are the canonical JSON of the manifest without `signature`,
 * domain-separated with the signing key id.
 */
export function signManifest(manifest, signing) {
  if (!signing.privateKey) throw new EvidenceError('signManifest requires a private key', EXIT.USAGE);
  const unsigned = { ...manifest };
  delete unsigned.signature;
  if (unsigned.signing?.keyId !== signing.keyId) {
    throw new EvidenceError('manifest.signing.keyId does not match the signing context', EXIT.USAGE);
  }
  const payloadSha256 = sha256Hex(canonicalJson(unsigned));
  const payload = manifestSigningPayload({ keyId: signing.keyId, manifestDigest: payloadSha256 });
  return {
    ...unsigned,
    signature: {
      schema: 'qat.ed25519-signature.v1',
      algorithm: 'ed25519',
      keyId: signing.keyId,
      covers: 'canonical-json(manifest without signature)',
      payloadSha256,
      signature: signBytes(signing.privateKey, payload),
    },
  };
}

/** Verify the manifest signature and derive the embedded public key. */
export function verifyManifestSignature(manifest) {
  const errors = [];
  const signing = manifest?.signing;
  const signature = manifest?.signature;
  if (!signing || typeof signing !== 'object') return { ok: false, errors: ['manifest.signing is missing'], publicKey: null, info: null };
  if (signing.algorithm !== 'ed25519') errors.push(`signing.algorithm is ${JSON.stringify(signing.algorithm)}`);
  if (signing.publicKeyFormat !== 'spki-der-base64') errors.push(`signing.publicKeyFormat is ${JSON.stringify(signing.publicKeyFormat)}`);
  if (!SIGNING_ORIGINS.includes(signing.origin)) errors.push(`signing.origin is ${JSON.stringify(signing.origin)}`);
  if (typeof signing.anchored !== 'boolean') errors.push('signing.anchored must be a boolean');
  let publicKey = null;
  let info = null;
  try {
    publicKey = crypto.createPublicKey({ key: Buffer.from(String(signing.publicKey ?? ''), 'base64'), format: 'der', type: 'spki' });
    info = publicKeyInfo(publicKey);
    if (info.keyId !== signing.keyId) errors.push(`signing.keyId ${JSON.stringify(signing.keyId)} does not match public key (${info.keyId})`);
  } catch (error) {
    errors.push(`signing.publicKey is not a valid Ed25519 SPKI key (${error.message})`);
  }
  if (!signature || typeof signature !== 'object') {
    errors.push('manifest.signature is missing');
    return { ok: false, errors, publicKey, info };
  }
  if (signature.schema !== 'qat.ed25519-signature.v1') errors.push(`signature.schema is ${JSON.stringify(signature.schema)}`);
  if (signature.algorithm !== 'ed25519') errors.push(`signature.algorithm is ${JSON.stringify(signature.algorithm)}`);
  if (signature.keyId !== signing.keyId) errors.push('signature.keyId does not match signing.keyId');
  if (signature.covers !== 'canonical-json(manifest without signature)') errors.push('signature.covers is not the supported canonical manifest payload');
  const unsigned = { ...manifest };
  delete unsigned.signature;
  const digest = sha256Hex(canonicalJson(unsigned));
  if (signature.payloadSha256 !== digest) errors.push('signature.payloadSha256 does not match canonical manifest bytes');
  if (publicKey && errors.length === 0) {
    const payload = manifestSigningPayload({ keyId: signing.keyId, manifestDigest: digest });
    if (!verifyBytes(publicKey, payload, signature.signature)) errors.push('Ed25519 manifest signature does not verify');
  }
  return { ok: errors.length === 0, errors, publicKey, info };
}

export function anchoredStatus({ signing, publicKeyDerBase64, trustedKeysDir }) {
  const trustedKeys = loadTrustedKeys(trustedKeysDir);
  const match = matchTrustedKey(trustedKeys, publicKeyDerBase64);
  return {
    anchored: Boolean(match),
    anchoredBy: match?.file ?? null,
    trustedKeyCount: trustedKeys.length,
    trustedKeysPresent: trustedKeys.length > 0,
  };
}
