import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import {
  anchoredStatus,
  createSigningContext,
  loadPrivateKeyFromEnv,
  loadTrustedKeys,
  signManifest,
  signReceiptFile,
  signingInfoForManifest,
  verifyManifestSignature,
  verifyReceiptSignature,
} from '../src/crypto.mjs';
import { makeTempDir, sha256Hex, testKeyMaterial } from './helpers.mjs';

function baseManifest(signing) {
  return {
    schema: 'qat.release-evidence-manifest.v1',
    generatedAt: '2026-01-03T00:00:00.000Z',
    signing: signingInfoForManifest(signing),
    files: [],
  };
}

test('ephemeral demo key is clearly labelled and generates a stable key id', () => {
  const signing = createSigningContext({ env: {}, trustedKeysDir: null });
  assert.equal(signing.origin, 'ephemeral-demo');
  assert.equal(signing.anchored, false);
  assert.match(signing.keyId, /^ed25519-[0-9a-f]{16}$/);
  assert.match(signing.warning, /Ephemeral demo key/);
  assert.equal(signing.publicKey.asymmetricKeyType, 'ed25519');
  const info = signingInfoForManifest(signing);
  assert.equal(info.algorithm, 'ed25519');
  assert.equal(info.publicKeyFormat, 'spki-der-base64');
  assert.equal(info.anchored, false);
  assert.equal(info.privateKey, undefined);
});

test('receipt Ed25519 signature verifies and rejects tampering with any covered input', () => {
  const signing = createSigningContext({ env: {}, trustedKeysDir: null });
  const other = createSigningContext({ env: {}, trustedKeysDir: null });
  const statementBytes = Buffer.from('{"statement":"fixture"}', 'utf8');
  const signedAt = '2026-01-03T00:00:00.000Z';
  const sig = signReceiptFile({ statementBytes, keyId: signing.keyId, privateKey: signing.privateKey, signedAt });
  const verify = (overrides = {}) =>
    verifyReceiptSignature({
      sig: overrides.sig ?? sig,
      statementBytes: overrides.statementBytes ?? statementBytes,
      expectedKeyId: overrides.expectedKeyId ?? signing.keyId,
      publicKey: overrides.publicKey ?? signing.publicKey,
      expectedPath: overrides.expectedPath,
    });

  assert.equal(sig.receipt.sha256, sha256Hex(statementBytes));
  assert.equal(verify().ok, true);
  assert.equal(verify({ statementBytes: Buffer.from('{"statement":"tampered"}') }).ok, false);

  const badSignature = { ...sig, signature: `${sig.signature.slice(0, -4)}AAAA` };
  assert.equal(verify({ sig: badSignature }).ok, false);

  const wrongKey = verify({ publicKey: other.publicKey, expectedKeyId: other.keyId });
  assert.equal(wrongKey.ok, false);
  assert.ok(wrongKey.errors.some((message) => message.includes('keyId')));

  const wrongKeySameId = verify({ publicKey: other.publicKey });
  assert.equal(wrongKeySameId.ok, false);
  assert.ok(wrongKeySameId.errors.some((message) => message.includes('does not verify')));

  const shiftedTime = verify({ sig: { ...sig, signedAt: '2026-01-03T00:00:01.000Z' } });
  assert.equal(shiftedTime.ok, false);
  assert.ok(shiftedTime.errors.some((message) => message.includes('does not verify')));

  const wrongPath = verify({ expectedPath: 'receipts/other.json' });
  assert.equal(wrongPath.ok, true); // sig.receipt.path is nil here; path binding is checked when present
  const withPath = verify({ sig: { ...sig, receipt: { ...sig.receipt, path: 'receipts/fixture.json' } }, expectedPath: 'receipts/other.json' });
  assert.equal(withPath.ok, false);
});

test('manifest signature covers canonical manifest bytes and rejects tampering', () => {
  const signing = createSigningContext({ env: {}, trustedKeysDir: null });
  const other = createSigningContext({ env: {}, trustedKeysDir: null });
  const manifest = baseManifest(signing);
  const signed = signManifest(manifest, signing);
  assert.equal(verifyManifestSignature(signed).ok, true);

  const tampered = { ...signed, generatedAt: '2026-01-04T00:00:00.000Z' };
  const tamperedResult = verifyManifestSignature(tampered);
  assert.equal(tamperedResult.ok, false);
  assert.ok(tamperedResult.errors.some((message) => message.includes('payloadSha256') || message.includes('does not verify')));

  const badSig = {
    ...signed,
    signature: { ...signed.signature, signature: `${signed.signature.signature.slice(0, -4)}AAAA` },
  };
  assert.equal(verifyManifestSignature(badSig).ok, false);

  const substituted = {
    ...signed,
    signing: { ...signed.signing, keyId: other.keyId, publicKey: other.publicKeyDerBase64 },
    signature: { ...signed.signature, keyId: other.keyId },
  };
  assert.equal(verifyManifestSignature(substituted).ok, false);

  // Reordering keys must not matter (canonical JSON); re-signing is not possible without the key.
  const reordered = { files: signed.files, signing: signed.signing, generatedAt: signed.generatedAt, schema: signed.schema, signature: signed.signature };
  assert.equal(verifyManifestSignature(reordered).ok, true);

  assert.throws(() => signManifest({ ...manifest, signing: { ...manifest.signing, keyId: other.keyId } }, signing), /keyId/);
});

test('env-provided Ed25519 key loads from base64, base64url, hex and PKCS#8 PEM', () => {
  const material = testKeyMaterial(7);
  const forms = [material.base64, material.base64url, material.hex, material.pem, material.pem.replace(/\n/g, '\\n')];
  const keyIds = [];
  for (const form of forms) {
    const signing = createSigningContext({ env: { QAT_EVIDENCE_SIGNING_KEY: form }, trustedKeysDir: null });
    assert.equal(signing.origin, 'ci-env');
    assert.equal(signing.anchored, false);
    keyIds.push(signing.keyId);
    assert.match(signing.warning, /does not match any pinned key/);
  }
  assert.equal(new Set(keyIds).size, 1);
  assert.equal(loadPrivateKeyFromEnv({}), null);
  assert.throws(() => loadPrivateKeyFromEnv({ QAT_EVIDENCE_SIGNING_KEY: 'not-a-key' }), /QAT_EVIDENCE_SIGNING_KEY/);
  assert.throws(() => loadPrivateKeyFromEnv({ QAT_EVIDENCE_SIGNING_KEY: 'abcd' }), /QAT_EVIDENCE_SIGNING_KEY/);
});

test('anchoring is decided by verify/keys/*.pub, not by the origin label', () => {
  const material = testKeyMaterial(11);
  const dir = makeTempDir('qat-evidence-keys-');
  try {
    const env = { QAT_EVIDENCE_SIGNING_KEY: material.base64 };
    const unanchored = createSigningContext({ env, trustedKeysDir: dir });
    assert.equal(unanchored.anchored, false);
    assert.equal(anchoredStatus({ signing: signingInfoForManifest(unanchored), publicKeyDerBase64: unanchored.publicKeyDerBase64, trustedKeysDir: dir }).anchored, false);

    fs.writeFileSync(path.join(dir, 'ci-ed25519-test.pub'), material.publicPem, 'utf8');
    const anchored = createSigningContext({ env, trustedKeysDir: dir });
    assert.equal(anchored.anchored, true);
    assert.equal(anchored.anchoredBy, 'ci-ed25519-test.pub');
    assert.match(anchored.warning, /Anchored/);
    const status = anchoredStatus({ signing: signingInfoForManifest(anchored), publicKeyDerBase64: anchored.publicKeyDerBase64, trustedKeysDir: dir });
    assert.equal(status.anchored, true);
    assert.equal(status.anchoredBy, 'ci-ed25519-test.pub');
    assert.equal(loadTrustedKeys(dir)[0].keyId, anchored.keyId);

    fs.writeFileSync(path.join(dir, 'broken.pub'), 'not a pem', 'utf8');
    assert.throws(() => loadTrustedKeys(dir), /not a valid public key/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
