import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { canonicalize, sha256Hex, b64, deepClone } from '../lib/canonical.mjs';

export const HWROOT_SCHEMA = 'qat-hwroot.binding/v0.1';

/**
 * Hardware-rooted identity binding for this machine.
 *
 * Reads the real TPM 2.0 device information and current PCR bank values via
 * Windows tpmtool (silicon attestation state, not a software claim), hashes
 * them into a root commitment, and signs the binding with the QAT device key.
 * A verifier that trusts the device key and the TPM vendor root can check that
 * the software identity is anchored to this silicon.
 */
export function parseTpmtool(text) {
  const grab = (key) => {
    const m = text.match(new RegExp('^-' + key + ':\\s*(.+)$', 'm'));
    return m ? m[1].trim() : null;
  };
  const out = {
    tpm_present: grab('TPM Present'),
    tpm_version: grab('TPM Version'),
    manufacturer_id: grab('TPM Manufacturer ID'),
    manufacturer_full: grab('TPM Manufacturer Full Name'),
    vendor_id: grab('TPM Vendor Id'),
    manufacturer_version: grab('TPM Manufacturer Version'),
    ppi_version: grab('PPI Version'),
    is_initialized: grab('Is Initialized'),
    ready_for_storage: grab('Ready For Storage'),
    ready_for_attestation: grab('Ready For Attestation'),
    capable_for_attestation: grab('Is Capable For Attestation')
  };
  return out;
}

export function parsePcr(text) {
  // Prefer the hardware bank values over the TCG event-log reconstruction.
  const hwIdx = text.indexOf('Hardware Value');
  const src = hwIdx >= 0 ? text.slice(hwIdx) : text;
  const digests = [];
  for (const m of src.matchAll(/PCR\[(\d+)\]:\s+([0-9a-fA-F]{40,96})/g)) {
    digests.push({ index: Number(m[1]), digest: m[2].toLowerCase() });
  }
  return digests;
}

export function tpmRootCommitment(info, pcrDigests) {
  return sha256Hex(Buffer.from(canonicalize({ ...info, pcr_sha256: pcrDigests }), 'utf8'));
}

export function makeHwBinding(info, pcrDigests, keyId, privatePem) {
  const root = tpmRootCommitment(info, pcrDigests);
  const unsigned = {
    schema: HWROOT_SCHEMA,
    ts: new Date().toISOString(),
    key_id: keyId,
    tpm: info,
    pcr_sha256: pcrDigests,
    root_commitment: root,
    attestation_capable: info.capable_for_attestation === 'True'
  };
  const sig = crypto.sign(null, Buffer.from(canonicalize(unsigned), 'utf8'), privatePem);
  return { ...unsigned, signature_b64: b64(sig) };
}

export function verifyHwBinding(binding, publicPem) {
  const copy = deepClone(binding);
  delete copy.signature_b64;
  const root = tpmRootCommitment(binding.tpm, binding.pcr_sha256);
  const sigOk = crypto.verify(null, Buffer.from(canonicalize(copy), 'utf8'), publicPem, Buffer.from(binding.signature_b64, 'base64'));
  return { signature_valid: sigOk, root_recomputed: root === binding.root_commitment, root_commitment: root, attestation_capable: binding.attestation_capable };
}

export function readLiveTpm() {
  const infoText = execFileSync('tpmtool', ['getdeviceinformation'], { encoding: 'utf8' });
  let pcrText = '';
  try {
    pcrText = execFileSync('tpmtool', ['printpcr', 'sha256'], { encoding: 'utf8', timeout: 60000 });
  } catch (e) {
    pcrText = '';
  }
  return { info: parseTpmtool(infoText), pcr: parsePcr(pcrText) };
}
