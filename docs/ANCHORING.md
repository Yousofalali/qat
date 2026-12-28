# Experimental anchoring (`qat anchor`)

Status: **experimental, offline, opt-in**. `qat anchor` adds deterministic
RFC 6962 / RFC 9162 Merkle checkpoints and proofs, plus a narrow RFC 3161
timestamp-token parser/verifier. It is not wired into the default proof,
approval, or ledger paths and does not make QAT externally anchored by itself.
No network request, TSA submission, private key, or network secret is used.

Two separate experimental bridges make the optional external path testable
without changing the default: `tools/qat-gateway/post_seal_timestamp.py`
optionally requests a TSA token over the network after a proof is sealed and
verifies it offline with caller-pinned roots; unanchored proofs stay explicitly
`anchored: false`. No receipt/proof is modified by the bridge.

All code is in [`crates/qat-cli/src/anchor.rs`](../crates/qat-cli/src/anchor.rs)
with CLI wiring in [`crates/qat-cli/src/lib.rs`](../crates/qat-cli/src/lib.rs).

## What is implemented

### Deterministic Merkle checkpoints and proofs

* Hash scheme: RFC 6962 SHA-256 with domain separation.
  * leaf: `SHA-256(0x00 || digest)` where `digest` is a raw 32-byte receipt or
    checkpoint digest;
  * node: `SHA-256(0x01 || left || right)`;
  * empty tree: `SHA-256("")`.
* Input digests (leaf preimages) can be:
  * a JSON array of 64-hex digests;
  * `{"digests": ["<64-hex>", ...]}`;
  * plain text, one 64-hex digest per line (`#` comments allowed);
  * a signed `qat-sijill/1` `.qat-proof` file. The Sijill bundle is verified
    with `qat_core_lib::ledger::SijillBundle::verify_json` before its ordered
    `snapshot.records[].node/edge.id` values are used as digests. A tampered
    proof fails before a checkpoint is produced. This runs Sijill verification,
    not the Aegis-specific semantic checks.
* Checkpoint JSON `qat-anchor-checkpoint/1` fields:
  `format`, `scheme` (`rfc6962-sha256`), `tree_size`, `root`,
  `digests_sha256`, `source`, optional `source_head`.
  * `digests_sha256 = SHA-256("qat-anchor/digests/v1\0" || u64_be(len) || digest[0] || ...)`.
  * The checkpoint is compact and does **not** contain leaves; proof-building
    commands take the original digest source again.
  * The same ordered digests always produce byte-identical JSON. Reordering
    digests changes the root and commitment.
  * `checkpoint_sha256` in proof documents is SHA-256 over the compact
    `serde_json::to_vec` encoding of the checkpoint struct, independent of file
    whitespace.
* Inclusion proof JSON `qat-anchor-inclusion/1` carries tree size, leaf index,
  leaf digest/hash, root, checkpoint SHA-256, and bottom-up audit path.
* Consistency proof JSON `qat-anchor-consistency/1` carries old/new sizes and
  roots, both checkpoint hashes, and the RFC 6962 consistency path.
  * `old_size == 0` is the empty tree: empty proof, old root must be
    `SHA-256("")`.
  * `old_size == new_size`: empty proof and identical roots required.
  * `old_size > new_size`: rejected.
* Roots and consistency proofs are cross-checked for interoperability against
  the existing `qat-witness` crate in the unit tests.

### RFC 3161 timestamp profile

This is **cryptographic verification of a narrow profile**, not a general CMS
or RFC 5280 implementation.

Supported and tested path (ephemeral generated ECDSA P-256 keys/certs in
tests):

* Strict DER `TimeStampReq`, `TimeStampResp`, `TimeStampToken` (CMS
  `ContentInfo`/`SignedData`), and `TSTInfo` parsing with definite lengths,
  minimal integer/length encodings, bounded inputs, and no trailing bytes.
* `TimeStampReq` builder/parser (offline only) for a SHA-256 message imprint,
  optional policy OID, nonce, and `certReq`.
* `TimeStampResp` status and optional token; verification requires status
  `granted` (0) or `grantedWithMods` (1) and a token.
* Bare CMS `TimeStampToken` is also accepted.
* Single `SignerInfo`; `SignedAttributes` must be DER-sorted and include
  `contentType = id-ct-TSTInfo` and `messageDigest`.
* `messageDigest` is checked against the digest of encapsulated `TSTInfo`
  octets.
* CMS signature is verified over the DER `SET OF` form of `SignedAttributes`.
* TSTInfo `messageImprint`, `genTime`, `policy`, `nonce`, `accuracy`, and
  `ordering` are parsed. Caller can require the expected checkpoint/imprint,
  nonce, and policy.
* Signer certificate requirements: validity at `genTime`; critical
  `extendedKeyUsage` containing `id-kp-timeStamping`; if `keyUsage` is present
  it must include `digitalSignature`.
* Minimal certificate path check from the embedded signer certificate to one
  of the caller's pinned TSA trust certificates (PEM bundle or single DER
  file, repeatable `--tsa-root`). Chain links verify the child certificate
  signature with the candidate issuer key; issuer certificates must be CA
  certificates, valid at `genTime`, and (when present) allow `keyCertSign`.
  A pinned trust certificate is trusted by pin; direct self-signed TSA pins
  are accepted without requiring a separate root.
* Optional `--now` / verification clock rejects `genTime` more than 300 seconds
  after verification time; CLI defaults to the local clock.

Algorithms accepted/checked by the implementation:

* ECDSA P-256 with SHA-256: **covered by generated-key tests** (valid,
  tampered signature, tampered content, wrong roots, certificate failures).
* ECDSA P-256 SHA-384, P-384 SHA-256/SHA-384 and RSA PKCS#1 v1.5
  SHA-256/384/512 code paths exist, but the current tests do not generate
  fixtures for them. ECDSA with SHA-512, RSA-PSS, Ed25519, DSA, SHA-1 and
  multi-signer tokens are rejected.
* Only SHA-256/384/512 message-imprint OIDs are accepted.

## What is NOT implemented / trust limits

* `qat anchor` itself has no network client, TSA discovery, account, API key, or
  secret storage. The optional `tools/qat-gateway/post_seal_timestamp.py`
  bridge performs an explicit caller-supplied HTTP POST and stores the raw
  request/response; it does not discover a TSA or change the signed proof.
  `request` only writes a DER request locally.
* `inspect` is structural only. It prints `verified: false`,
  `verification: "not-performed: structural DER parse only"`, and
  `structure_only: true`; never treat it as TSA verification.
* No revocation (CRL/OCSP/SCITT), no certificate transparency, no trust-list
  or CA policy validation beyond pinning, no name constraints, no path length
  constraint enforcement, no policy mapping, no separate TSA qualification or
  eIDAS/legal-time claim.
* No independent clock. `genTime` comes from the TSA; the future-time check
  uses local wall clock (or `--now`) and is not a trusted-time source.
* Not full CMS: one signer, embedded signer certificate required, signed
  attributes required, no counter-signatures, no BER indefinite lengths, no
  unsupported `CertificateChoices`, no RSA-PSS/EdDSA, and CRLs are ignored.
* Merkle proofs are only as trustworthy as the root/tree-size checkpoint the
  verifier pins. `verify-inclusion` without `--checkpoint`, `--root`, or
  `--tree-size` checks internal proof arithmetic only. Pin `--checkpoint` (or
  both root and tree size) when tree size/root matter. This is a property of
  Merkle audit paths: the same path can reconstruct an older root under a
  different claimed tree size unless the verifier pins the checkpoint pair.
* No external timestamp is embedded into checkpoints automatically. A caller
  can submit `anchor request` output to a TSA and verify the returned token
  against a checkpoint with `anchor verify-timestamp`.

### Live external TSA fixture (2026-12-28)

`crates/qat-cli/tests/fixtures/tsa-live-digicert-20261228/` records a real
DigiCert RFC 3161 TimeStampResp for the deterministic checkpoint of
`examples/aegis-demo/allowed.qat-proof` (tree size 4, imprint
`991042e98ba0f4b36d02f2eba7c70d4900205940a5dfb47bb1e1216b43c6266d`), captured
via `http://timestamp.digicert.com` at `2026-12-28T15:26:02Z` with nonce
`1798471509212` and serial `3f7479f791fd998879870729ef6665a8`. The pinned
DigiCert Trusted Root G4 certificate was fetched from
`https://cacerts.digicert.com/DigiCertTrustedRootG4.crt`.

Offline verification passes the CMS signature, certificate-chain-to-pinned-root,
message imprint, nonce, `id-kp-timeStamping` EKU, and `genTime` checks. The
integration test `anchor_cli_verifies_live_digicert_timestamp_offline_with_pinned_root`
also checks wrong-nonce and mutated-checkpoint rejection. The capture proves
real interoperability with one TSA; it does not add revocation/OCSP/CRL,
general RFC 5280 validation, independent clock trust, or a transparency witness.
The default receipt path remains honestly unanchored unless a caller opts in.
* `qat-witness`, `qat-ledger` Sijill signing, approval/WebAuthn, and existing
  proof verification are unchanged.

## Commands

Run from the repository root (`qat` below means the built binary, e.g.
`target\debug\qat.exe` on Windows).

### Checkpoint from a signed Sijill proof

```powershell
qat anchor checkpoint `
  --input examples\aegis-demo\allowed.qat-proof `
  --out anchor-checkpoint.json
```

For this sample: `tree_size = 4`, `source = qat-sijill/1`, root
`6a6c2aca94f508eb151fa086084444c005f0bb930884b6ef9d575f7adf96c30c`.

### Inclusion proof and offline verification

```powershell
qat anchor include `
  --input examples\aegis-demo\allowed.qat-proof `
  --index 2 `
  --checkpoint anchor-checkpoint.json `
  --out inclusion.json

qat anchor verify-inclusion `
  --proof inclusion.json `
  --checkpoint anchor-checkpoint.json
```

Optional explicit pins: `--root <64-hex>` and `--tree-size <n>`.
`verify-inclusion` exits non-zero and prints `"valid": false` plus the error on
failure.

### Consistency proof and offline verification

```powershell
qat anchor consistency `
  --input examples\aegis-demo\allowed.qat-proof `
  --old-size 2 `
  --checkpoint anchor-checkpoint.json `
  --out consistency.json

qat anchor verify-consistency `
  --proof consistency.json `
  --new-checkpoint anchor-checkpoint.json
```

Use `--old-checkpoint old.json` / `--new-checkpoint new.json` to pin the older
and newer checkpoints. For `old-size 0`, the empty tree is accepted with an
empty proof.

### RFC 3161 request / inspect / verify

```powershell
# Local DER TimeStampReq; SHA-256 is over the raw bytes of the checkpoint file.
qat anchor request `
  --input anchor-checkpoint.json `
  --nonce 42 `
  --cert-req `
  --out request.tsr

# After a TSA returns a TimeStampResp or bare TimeStampToken:
qat anchor inspect --token response.tsr          # structural only, never verified

qat anchor verify-timestamp `
  --token response.tsr `
  --tsa-root tsa-root.pem `
  --checkpoint anchor-checkpoint.json `
  --nonce 42
```

`verify-timestamp` requires `--tsa-root` and at least one of `--checkpoint` or
`--imprint-hex`. `--policy <OID>` pins the TSA policy; `--now <unix-seconds>`
overrides the local verification clock for reproducible checks. A response may
also be verified as a bare token DER file.

## Negative cases covered by tests

* Inclusion: wrong root, explicit root pin mismatch, wrong tree-size pin, leaf
  hash mismatch, wrong leaf, wrong index/path, truncated or extended path,
  swapped/mutated sibling, checkpoint root/size/commitment mismatch, changed
  checkpoint metadata (`checkpoint_sha256` binding), malformed index/empty
  tree. Exhaustive round-trip for every leaf in trees of size 1..17.
* Consistency: exhaustive valid pairs for sizes 0..17; forked history/wrong old
  root, wrong new root, old size larger than new, missing/truncated/extended
  path, mutated sibling, equal-size mismatch or non-empty proof, non-empty
  proof from size zero, wrong size-zero root, wrong checkpoint pin.
* Digest source: tampered Sijill proof rejected before checkpointing.
* Timestamp request: round-trip, trailing/truncated DER, wrong imprint length,
  bad policy OID.
* Timestamp token: valid self-signed pinned TSA and CA-signed leaf chain
  (ECDSA P-256, ephemeral generated keys); tampered signature; tampered
  `TSTInfo` content (messageDigest mismatch); trailing/truncated DER; wrong
  expected imprint, nonce, missing nonce, policy; future `genTime`;
  non-granted response; granted response without token; wrong pinned root;
  empty roots; missing/non-critical/wrong-purpose EKU; expired signer cert at
  `genTime`; tampered CA-signed leaf certificate; PEM extra text/unterminated
  block; `TimeStampReq` rejected by `inspect` and `verify-timestamp`.

## Tests

```powershell
cargo test -p qat-cli --lib anchor::tests
cargo test -p qat-cli --test anchor
```

Unit tests live in `anchor.rs` (`#[cfg(test)] mod tests`), generate all keys
and RFC 3161 fixtures in memory via `rcgen`, and never read a real private key.
CLI integration tests live in `crates/qat-cli/tests/anchor.rs` and use only
temporary files plus the repository's committed Sijill sample.
