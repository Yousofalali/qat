# Fixture layout for the independent reproduction kit

`repro/verify.py --all` discovers fixtures in these locations. Missing optional
sections are reported as **SKIPPED** rather than failed. Never commit private
keys, seeds, opening files, or unrelated host data here.

## Aegis (already present)

- `aegis/allowed.aegis.json`, `aegis/blocked.aegis.json` — small captured fresh
  demo bundles with measured Windows AppContainer evidence (public keys only;
  no private keys are stored in these bundles). They are verified on every run
  as an offline regression fixture, in addition to the fresh demo generated in
  `D:\SteadyWrk\qat-repro-work\aegis-fresh` (or `$TMPDIR/qat-repro-work`).

## EAT/CWT fixtures (`eat/` or `attest/`)

Any of these forms is discovered:

1. **Binding JSON** (preferred): `*.binding.json` with
   `"schema": "qat-attestation-binding/1"` — the embedded
   `evidence_base64` token is re-verified with its pinned `appraisal.trusted_key`
   (ES256 P-256 or EdDSA Ed25519), claims are re-parsed, policy values are
   re-appraised, and binding copies/digest are checked.
2. **Manifest JSON**:
   ```json
   {
     "token_file": "token.cbor",
     "trust_key": "<hex: 65-byte uncompressed P-256 point or 32-byte Ed25519 key>",
     "algorithm": "es256",
     "expected_nonce": "<hex>",
     "expected_measurement": "<hex>",
     "expected_subject_digest": "<hex>",
     "require_secure": true,
     "now_unix_secs": 1900000000,
     "clock_skew_secs": 0
   }
   ```
   `trust_key_file` / `public_key_file` are also accepted (relative to the
   manifest). `policy` may be nested instead.
3. **Raw token**: `token.cbor` (or any `*.cbor`) beside `policy.json` (or
   `<token>.json`) containing `algorithm`, `trust_key`/`trust_key_file`, and
   optional expected values/`now_unix_secs`.

After merging `feat/ati-eat`:

```bash
cargo build -p qat-attest --bin qat-attest
# Example: emit a public binding from an existing software-test token + pinned key.
qat-attest bind \
  --token repro/fixtures/eat/token.cbor \
  --trust-key <TRUST_KEY_HEX> --algorithm es256 \
  --expect-nonce <HEX> --expect-measurement <HEX> --expect-subject-digest <HEX> \
  [--require-secure] > repro/fixtures/eat/binding.json
python repro/verify.py --all
```

All EAT fixtures in this repository are software test attesters, not hardware
TEE evidence.

## Passport fixtures (`passport/`)

Discovered JSON schemas:

- `qat-passport/2` — full passport: metadata, attributes digest, subject
  digest, all attribute leaves, Merkle root recomputation, issuer Ed25519
  signature.
- `qat-passport.disclosure/1` — public disclosure: proof path, metadata
  binding/inclusion, issuer signature, public leaf + Merkle inclusion.
- `qat-passport.presentation/1` — disclosures and/or range statements.
- `qat-passport.range/1` — range statement: issuer signature, metadata and
  commitment-leaf Merkle inclusion. **Bulletproofs are not verified in
  Python**; the browser/WASM verifier remains their independent verifier.

Optional `policy.json` in `repro/fixtures/passport/` (or next to a fixture):

```json
{
  "now_unix": 1900000000,
  "expected_issuer_public_key": "<64 hex>",
  "expected_root": "<64 hex>",
  "expected_nonce": "demo-nonce"
}
```

`now_unix` is strongly recommended so freshness is deterministic. Numeric
private disclosures: Python checks Merkle inclusion of the *stated* commitment
and reports the Pedersen opening as not independently re-verified.

After merging `feat/ati-zk`:

```bash
cargo build -p qat-passport --bin qat-passport
# Generate the seed/opening files in D:\SteadyWrk\qat-repro-work, never in git.
qat-passport issue --spec crates/qat-passport/examples/spec.standard.json \
  --issuer-key <SEED_HEX_OR_FILE> --out-dir D:/SteadyWrk/qat-repro-work/passport --issued-at <UNIX>
qat-passport prove-disclosure \
  --passport D:/SteadyWrk/qat-repro-work/passport/passport.json \
  --path jurisdiction --nonce demo-nonce \
  --out repro/fixtures/passport/disclosure.json
qat-passport prove \
  --passport D:/SteadyWrk/qat-repro-work/passport/passport.json \
  --openings D:/SteadyWrk/qat-repro-work/passport/openings.json \
  --request crates/qat-passport/examples/request.combined.json --nonce demo-nonce \
  --out repro/fixtures/passport/presentation.json
# Copy only public artifacts (passport/disclosure/presentation/range + policy.json).
python repro/verify.py --all
```

## VM receipt fixtures (`vm/` or `tools/qat-vm/evidence/`)

Receipts must have schema `qat-vm.receipt/1`. Keep the signature's companion
files in the same directory:

```text
receipt.json
qat-vm-public.pem          # optional but preferred: pin compared to embedded key_id
serial_summary.txt         # name from receipt.serial.summary_file
```

The Python verifier independently checks: canonical unsigned receipt SHA-256,
embedded/pinned Ed25519 key-id and signature, transcript SHA-256, guest-probe
raw-output SHA-256, and the companion serial summary SHA-256/bytes. It does not
re-run QEMU or the full guest probe/rollback state machine.

After merging `feat/ati-vm`, `tools/qat-vm/evidence/receipt.json` (with its PEM
and serial summary) is automatically discovered. Otherwise copy the three
public files into `repro/fixtures/vm/`. Do not commit VM private keys or raw
serial logs. Then run:

```bash
python repro/verify.py --all
python repro/scorecard.py
```
