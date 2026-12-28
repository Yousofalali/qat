# QAT Passport ZK — `qat-passport/2`

**Status:** working prototype in `crates/qat-passport` (library + `qat-passport` CLI) with a verifier-only WebAssembly build and an offline browser page, `docs/passport-zk.html`.

This crate implements two different things and keeps their labels separate:

1. **Selective disclosure (not zero-knowledge).** An issuer-signed Merkle root commits public claims and Pedersen commitments. A holder can disclose a public claim or a complete `numeric_private` opening (`value` + `blinding`). The verifier reconstructs the issuer root from leaves and sibling hashes and verifies the issuer's Ed25519 signature. It never needs the full passport.
2. **Zero-knowledge range predicates.** A holder of a `numeric_private` opening proves `min <= value <= max` with two real single Bulletproofs range proofs over Ristretto Pedersen commitments. The verifier checks the issuer signature, Merkle inclusion of the commitment leaf, and both Bulletproofs. The value and blinding are not disclosed.

`qat-passport.presentation/1` combines multiple range proofs and/or plaintext disclosures under one signed header. This is **not** a general ZK circuit, not a zkVM, and not an anonymous credential system. Details and limits are in §7–§8.

---

## 1. Relation

### 1.1 Issued passport

`qat-passport/2` contains:

```json
{
  "schema": "qat-passport/2",
  "version": 2,
  "issuer": { "id": "optional label", "public_key": "<32-byte Ed25519 public key, hex>" },
  "subject": "optional subject label",
  "issued_at": 1800000000,
  "expires_at": 1802592000,
  "attributes": [
    { "kind": "numeric_private", "path": "clearance", "bits": 8,
      "range": { "min": 3, "max": 10 }, "commitment": "<32-byte compressed Ristretto point, hex>" },
    { "kind": "public", "path": "jurisdiction", "value": "JO" }
  ],
  "issuer_root": "<32-byte Merkle root, hex>",
  "signature": "<64-byte Ed25519 signature, hex>"
}
```

Times are Unix seconds. Validity is the half-open interval `[issued_at, expires_at)`; a verifier rejects `now < issued_at` or `now >= expires_at`.

`numeric_private` attributes carry a Pedersen commitment

```
C = v * B + r * B_blinding
```

where `v` is a `u64`, `r` is a 32-byte blinding encoding (reduced modulo the Ristretto scalar order), and `B`, `B_blinding` are `bulletproofs::PedersenGens::default()`. `bits` is one of `{8, 16, 32, 64}` (the range widths Bulletproofs 5.0 supports) and bounds the committed value: `v < 2^bits` (for `bits = 64`, any `u64`). `range` is the issuer-allowed predicate window; issuance requires `range.max < 2^bits` and `range.min <= range.max`, but does **not** require `v` itself to lie inside `range`. An out-of-range value can be issued; `prove-range` then refuses to prove it inside the window.

Private value and blinding are written only to `qat-passport.openings/1`; they never appear in the passport.

### 1.2 Canonical encoding and Merkle tree

JSON hashed by the protocol uses deterministic canonical JSON: sorted object keys, no insignificant whitespace, integer numbers only (floating point is rejected). Paths are ASCII `[A-Za-z0-9_.-]`, 1–128 bytes, not starting with `$`.

Domain-separated SHA-256:

```
leaf_hash(path, kind, value_bytes) =
  SHA256( "qat-passport/v2/leaf" || 0x00
       || u32be(len(path)) || path
       || 0x00 || u32be(len(kind)) || kind
       || 0x00 || u32be(len(value_bytes)) || value_bytes )

node_hash(left, right) =
  SHA256( "qat-passport/v2/node" || 0x00 || left || right )
```

Leaves are sorted by `path` byte order. An unpaired node at any level is paired with itself. The root of a single-leaf tree is that leaf's hash.

Leaves committed by the root:

| Path | Kind | `value_bytes` |
|---|---|---|
| `$metadata` | `metadata` | `metadata_digest = SHA256("qat-passport/v2/metadata" \|\| 0x00 \|\| canonical_json(Metadata))` |
| `$attributes` | `attributes` | `SHA256("qat-passport/v2/attributes" \|\| 0x00 \|\| canonical_json(attributes_descriptor_array))` |
| `$subject` (if present) | `subject` | `SHA256("qat-passport/v2/subject" \|\| 0x00 \|\| subject_utf8)` |
| `<path>` | `public` | `canonical_json(value)` UTF-8 bytes |
| `<path>` | `numeric_private` | 32-byte compressed Ristretto commitment |

`Metadata` contains only `schema`, `version`, `issuer`, `issued_at`, `expires_at`. Subject label, attribute descriptors and claims live in their own leaves. A range-only presentation reveals the metadata leaf preimage (signed header) and a Merkle path to the commitment leaf, but no subject/attribute metadata hashes and no other attrs.

### 1.3 Root signature

The issuer signs the 32-byte root with Ed25519 over:

```
qat-passport/v2/root || 0x00 || issuer_root[32]
```

Verification uses `verify_strict` on the Ed25519 public key carried in the header. The same key bytes must appear in `header.issuer`, `metadata.issuer` and the `$metadata` preimage, otherwise metadata binding fails.

### 1.4 Range predicate statement and witness

For a `qat-passport.range/1` or one range item in a presentation, the public statement is:

```
x = (issuer_pk, issuer_root, signature, issuer_issued_at, issuer_expires_at,
     path, commitment C, min, max, bits)
```

The relation proved is:

```
issuer_signature_ok(issuer_pk, issuer_root, signature)
AND metadata leaf is in issuer_root
AND leaf(path, "numeric_private", C) is in issuer_root
AND bits ∈ {8,16,32,64} AND min <= max AND (max - min) < 2^bits
AND ∃ v ∈ u64, r : C = v·B + r·B_blinding AND min <= v <= max
```

The public verifier also enforces passport time validity and optional caller pins (issuer key, root, nonce). The issuer's declared `range`/`bits` policy window is enforced by the honest prover CLI before proving; the standalone verifier verifies the bounds stated in the proof transcript (see §8).

---

## 2. Bulletproofs construction

Library: `bulletproofs = "=5.0.0"` (Ristretto), `curve25519-dalek 4.1.4` resolved transitively — no trusted setup.

### 2.1 Why two single Bulletproofs

`bulletproofs` 5.0 accepts only range widths `n ∈ {8, 16, 32, 64}` (`ProofError::InvalidBitsize` otherwise). A single shifted proof of `v - min ∈ [0, 2^bits)` would leave slack whenever `max - min < 2^bits - 1`: for example, `3 <= v <= 10` proven with `n = 8` would only prove `v < 259`, so a commitment to `v = 50` could pass. That is unsound for the claimed upper bound.

To enforce both ends of an arbitrary interval with real Bulletproofs, a predicate generates **two** single proofs using `RangeProof::prove_single` and checks both with `RangeProof::verify_single` (native):

* **lower side:** `C_lo = C - min·B` commits to `v - min` with blinding `r`; prove `v - min ∈ [0, 2^n)`.
* **upper side:** `C_hi = max·B - C` commits to `max - v` with blinding `-r`; prove `max - v ∈ [0, 2^n)`.

Here `n = bits`, and `2^bits > max - min` by validation. The lower proof yields `v >= min`; the upper proof yields `v <= max` (a witness outside the bound wraps to a near-order scalar and cannot satisfy `[0, 2^n)`). Both proofs are stored hex-encoded as `proof_lower` and `proof_upper` in `qat-passport.range/1`. Proving checks that Bulletproofs' returned compressed commitment equals the expected shifted commitment.

This is real Bulletproofs range proof cryptography: Ristretto Pedersen commitments, inner-product argument, Fiat-Shamir challenges, soundness error bounded by the scalar field; no proof is faked in JavaScript.

### 2.2 Transcript binding

Each side uses Merlin `Transcript::new(b"qat-passport/v2/range")` and appends:

```
key:   "qat-passport/v2/range-context"
value: "qat-passport/v2/range|issuer_root|<root_hex>|path|<path>|min|<min>|max|<max>|bits|<bits>|commitment|<commitment_hex>|side|<lower|upper>"
```

All hex is lowercase; numbers are decimal. Since the challenge scalar depends on this context, a proof cannot be replayed across passports/roots, attribute paths, bounds, bit widths, commitments, or lower/upper side. The verifier rebuilds the same transcript from the public statement.

The `|side|lower` / `|side|upper` suffix separates the two proofs sharing one statement.

### 2.3 WASM verifier randomness

Native verifiers call `RangeProof::verify_single`, which draws batching randomness from `rand::thread_rng()`. The `wasm32-unknown-unknown` build is compiled with `--no-default-features` (verifier-only, no `rand`/`getrandom`) and calls the same `RangeProof::verify_single_with_rng` routine with a SHA-256 counter-mode PRNG. The browser page and Node bridge generate a fresh 32-byte `rng_seed` (`crypto.getRandomValues` / `crypto.randomBytes`) for every verification and pass it in the verification envelope; the PRNG seed is `SHA256("qat-passport/v2/verify-rng-secret" || 0x00 || rng_seed || 0x00 || context || 0x00 || proof_bytes)`. If `rng_seed` is omitted (tests only), a deterministic fallback is used and the verifier remains functional but batching is predictable; callers verifying untrusted proofs should supply fresh `rng_seed`.

### 2.4 Reference

* Benedikt Bünz, Jonathan Bootle, Dan Boneh, Andrew Poelstra, Pieter Wuille, Greg Maxwell. **“Bulletproofs: Short Proofs for Confidential Transactions and More.”** IEEE Symposium on Security and Privacy, 2018. DOI: [10.1109/SP.2018.00020](https://doi.org/10.1109/SP.2018.00020); ePrint: [2017/1066](https://eprint.iacr.org/2017/1066).
* `bulletproofs` crate 5.0.0: <https://crates.io/crates/bulletproofs/5.0.0>.
* Merlin transcript: <https://docs.rs/merlin/3.0.0/merlin/>.

This is the Bulletproofs range-proof construction; it is **not** a zkVM, SNARK, or general circuit.

---

## 3. Schemas

| Schema | Purpose | Key fields |
|---|---|---|
| `qat-passport/2` | Full issued passport | `issuer.public_key`, optional `subject`, `issued_at`, `expires_at`, `attributes[]`, `issuer_root`, `signature` |
| `qat-passport.openings/1` | Private openings; never distribute | `issuer_root`, `openings[{path,kind,value,blinding,commitment}]` |
| `qat-passport.disclosure/1` | Plaintext selective disclosure | `schema`, `proof_path`, `nonce`, `issuer`, `issuer_root`, `signature`, `expires_at`, `metadata`, `metadata_proof`, `reveals[]` |
| `qat-passport.range/1` | Zero-knowledge range predicate | shared header + `path`, `commitment`, `min`, `max`, `bits`, `proof_lower`, `proof_upper`, `siblings[]` |
| `qat-passport.presentation/1` | Combined presentation | shared header + `nonce`, `disclosures[]`, `range_proofs[]` |
| `qat-passport.verify-report/1` | Verifier report | typed booleans, `verdict`, `mode`, `checks`, `range_proofs[]`, `errors[]` |

Shared header fields: `issuer`, `issuer_root`, `signature`, `expires_at`, `metadata`, `metadata_proof.siblings[]`. Each sibling is `{ "side": "left" | "right", "hash": "<32-byte hex>" }`, ordered from leaf level to root. Each disclosure reveal has `path`, `kind`, `value`, optional `blinding`, `commitment`, `leaf_hash`, and `siblings`. For `numeric_private` disclosures the reveal includes `value` and `blinding` (and the recomputed `commitment`); a public reveal carries no blinding.

`proof_path` is the single revealed path, or `"*"` when multiple paths are revealed. `nonce` is a caller-chosen presentation nonce (auto-generated 16 bytes hex if omitted); it is **not** issuer-signed. Use `verify --expected-nonce` to enforce freshness/uniqueness at the verifier.

### Verifier report semantics

`qat-passport verify` prints `qat-passport.verify-report/1` and exits `0` only for `verdict: "valid"`; it exits `1` for an invalid/expired proof (still printing the report) and `2` for usage/I/O errors.

Top-level fields:

| Field | Meaning |
|---|---|
| `issuer_signature_valid` | Ed25519 signature over `qat-passport/v2/root \|\| 0x00 \|\| issuer_root` verifies under `issuer` |
| `merkle_inclusion_valid` | metadata leaf + every disclosure leaf/opening + every range commitment leaf reconstructs `issuer_root` |
| `zk_range_proof_valid` | true iff at least one range item exists and every item passes Merkle inclusion, geometry and both Bulletproofs |
| `zero_knowledge` | true only when a presentation with range proofs and no plaintext disclosures passes every check (including signature, Merkle, freshness, pins) |
| `disclosures_are_plaintext` | true whenever any disclosure is present, even if the document is otherwise invalid |
| `expired` | `checked_at >= metadata.expires_at` |
| `verdict` | `"valid"` or `"invalid"`; every failure/expiry/pin mismatch yields `"invalid"` |
| `mode` | `zk_range`, `disclosure`, `presentation`, or `unknown` |
| `checks` | `schema_supported`, `metadata_binding_valid`, `metadata_inclusion_valid`, `issuer_signature_valid`, `leaf_inclusions_valid`, `range_proofs_valid`, `not_expired`, `issued_at_not_in_future`, optional pin results |
| `errors[]` | human/machine readable failure reasons |
| `checked_at` | Unix seconds actually used for freshness |

A disclosure-only verification reports `zk_range_proof_valid: false`, `zero_knowledge: false`, `disclosures_are_plaintext: true`. A mixed presentation with valid ranges also reports `zk_range_proof_valid: true`, `zero_knowledge: false`, `disclosures_are_plaintext: true`.

---

## 4. Commands

Build:

```powershell
cargo build -p qat-passport --bin qat-passport
```

### Issue

```powershell
.\target\debug\qat-passport.exe keygen --seed-out issuer.hex --public-out issuer.pub
.\target\debug\qat-passport.exe issue `
  --spec crates\qat-passport\examples\spec.standard.json `
  --issuer-key (Get-Content issuer.hex -Raw).Trim() `
  --issued-at 1800000000 --out-dir out
```

`--issuer-key` accepts the 64-hex seed directly or a path to a file containing it. `issue` writes `out/passport.json` and `out/openings.json` (or `--passport-out` / `--openings-out`); the private openings file must **not** be distributed. The spec supports `subject` (optional), `issuer` label (optional), `expires_in_days` or absolute `expires_at`, and attributes with `kind` optional (inferred as `numeric_private` when `bits`/`range` are present, otherwise `public`).

### Selective disclosure (plaintext, not ZK)

```powershell
.\target\debug\qat-passport.exe prove-disclosure `
  --passport out\passport.json --openings out\openings.json `
  --path jurisdiction --out out\disclosure.json --nonce demo-nonce

.\target\debug\qat-passport.exe verify out\disclosure.json `
  --now 1800000100 --expected-nonce demo-nonce
```

Use `--path clearance` to reveal a numeric opening (value + blinding). Multiple `--path` flags produce a multi-reveal disclosure (`proof_path: "*"`). `--openings` may be omitted for public-only disclosures. Verification needs only the disclosure JSON.

### Zero-knowledge range proof

```powershell
.\target\debug\qat-passport.exe prove-range `
  --passport out\passport.json --openings out\openings.json `
  --path clearance --min 3 --max 10 --out out\range.json

.\target\debug\qat-passport.exe verify out\range.json --now 1800000100 `
  --issuer-public-key (Get-Content issuer.pub -Raw).Trim() `
  --expected-root <root-from-issue>
```

`prove-range` refuses when the opening does not open the passport commitment, when the value is outside `[min,max]`, when bounds exceed the issuer-allowed `range`, or when geometry is invalid.

### Combined presentation

Request JSON (`crates/qat-passport/examples/request.combined.json`):

```json
{
  "disclose": ["jurisdiction"],
  "ranges": [
    { "path": "clearance", "min": 3, "max": 10 },
    { "path": "residency_years", "min": 5, "max": 60 }
  ]
}
```

```powershell
.\target\debug\qat-passport.exe prove `
  --passport out\passport.json --openings out\openings.json `
  --request crates\qat-passport\examples\request.combined.json `
  --out out\presentation.json --nonce demo-presentation

.\target\debug\qat-passport.exe verify out\presentation.json --now 1800000100
```

`request.zk-only.json` produces a presentation with two range proofs and no disclosures (`zero_knowledge: true`).

### Verify flags

```text
qat-passport verify <file> [--now <unix>] [--issuer-public-key <64-hex>]
                    [--expected-root <64-hex>] [--expected-nonce <text>]
```

`--input <file>` and `--presentation <file>` are accepted aliases for the positional file. Pin `--issuer-public-key` / `--expected-root` out of band when issuer identity matters.

### Examples and demo samples

| Path | Contents |
|---|---|
| `crates/qat-passport/examples/spec.standard.json` | 3-attribute spec matching the brief (`clearance` 5 in 3..10 bits 8; `residency_years` 12 in 5..60 bits 16; public `jurisdiction` `"JO"`) |
| `crates/qat-passport/examples/spec.browser-sample.json` | demo spec used for browser samples (10-year validity) |
| `crates/qat-passport/examples/request.combined.json` | public disclosure + two range proofs |
| `crates/qat-passport/examples/request.zk-only.json` | two range proofs, no disclosure |
| `docs/wasm/passport-sample-zk.json` | committed demo ZK-only presentation (two ranges) |
| `docs/wasm/passport-sample-mixed.json` | committed demo mixed presentation (public disclosure + range) |
| `docs/wasm/passport-sample-disclosure.json` | committed demo numeric disclosure (value 5 + demo blinding; demo only) |
| `docs/wasm/passport-sample-range.json` | committed demo standalone range proof |
| `docs/wasm/passport-sample-issuer.pub` | demo issuer public key (`d04ab232…8737`) |

Committed samples use demo seed `0x11 × 32` and are clearly test data; do not reuse demo keys or openings.

---

## 5. Node bridge and tests

`tools/qat-ati/src/passport-zk.mjs` is an ESM bridge that calls the real `qat-passport` CLI (`keygen`, `issue`, `proveDisclosure`, `proveRange`, `provePresentation`, `verify`) and loads the verifier-only WASM module for parity checks (`loadWasmVerifier`). It does not re-implement cryptography in JavaScript and does not modify the legacy `computepassport.mjs`.

`tools/qat-ati/test13.mjs` is the end-to-end suite (real binary + real WASM):

```powershell
node tools/qat-ati/test13.mjs
```

It covers: keygen/issue, sorted attributes, no value/blinding in passport, public disclosure verified without passport, wrong nonce, tampered value/sibling/proof_path/metadata/issuer, wrong issuer pin, expired, numeric opening disclosure and tampering, valid range proof + all typed report fields, tampered lower/upper proof/commitment/path/min/max/bits/siblings/header expiry/truncated proof, wrong root pin, prove-time satisfaction and issuer-window refusals, min/max boundary values, out-of-range witnesses, privacy scan on a distinctive 9-digit value and blinding/subject/other-claim leak scan, mixed and ZK-only presentations, cross-passport replay, WASM-to-native report equality on 7 cases, committed browser samples, and HTML embedding/hash checks.

Latest evidence on this branch:

| Check | Result |
|---|---|
| `cargo test -p qat-passport` | **19 passed, 0 failed** (6 unit + 12 integration + 1 CLI) |
| Rust assertion macro call sites | 277 across `merkle.rs`, `range.rs`, `tests/passport.rs`, `tests/cli.rs` |
| `node tools/qat-ati/test13.mjs` | **228 passed, 0 failed** |
| WASM artifact `docs/wasm/qat_passport_verify.wasm` | **379,892 bytes**, SHA-256 `44419509a23fc3149a152741bf1f124032acd515cf112499c87401f972588aa4`; imports: none; exports: `memory`, `qat_passport_alloc`, `qat_passport_dealloc`, `qat_passport_verify`, `qat_passport_result_free` |
| Offline page `docs/passport-zk.html` | 553,670 bytes (WASM embedded as base64), no external URLs; SHA-256 `0cee76a4ee3850ee61d7a117dede8f1f2d10e98dbdea113be519af6b0fabc774` |
| Headless browser check | Chrome for Testing 160 headless: page renders `VALID` / `zero_knowledge: true` on load; clicking Mixed → `VALID` / `zero_knowledge: false · plaintext disclosure`; clicking Plaintext opening → same; clicking ZK again → `zero_knowledge: true` |

Rust tests include real crypto negative cases: tampered proof/commitment/path/bounds rejected; wrong issuer key rejected; expired/not-yet-valid rejected; cross-passport header replay rejected; min/max boundary accepted; out-of-window witness refused; privacy scan checks serialized range JSON does not contain the 9-digit value, blinding hex, subject label, or other claim paths/values.

---

## 6. Browser verifier

Open `docs/passport-zk.html` directly from disk (double-click or `file:///...`). It embeds the verifier-only WASM as base64 and makes no network requests, loads no external scripts or fonts, and uses no server.

* The JS UI only decodes base64, allocates WASM memory, builds the verification envelope with `now_unix` and fresh `rng_seed`, calls `qat_passport_verify`, and renders the returned JSON report. It does not verify cryptography itself and never substitutes JS checks for ZK verification.
* Buttons load three embedded demo samples generated by the real CLI: **ZK range sample** (two Bulletproofs, no plaintext disclosures), **Mixed sample** (public `JO` disclosure + one Bulletproof), **Plaintext opening sample** (`numeric_private` value + blinding). `Open file` loads any local JSON proof.
* Optional caller pins: issuer public key, expected root, expected nonce, and a checked-at Unix seconds override.
* Report shows `verdict`, `zero_knowledge`, `disclosures_are_plaintext`, `issuer_signature_valid`, `merkle_inclusion_valid`, `zk_range_proof_valid`, `expired`, per-claim reveal/range cards, detailed checks, signed header and raw JSON.

Rebuild:

```powershell
rustup target add wasm32-unknown-unknown
cargo build -p qat-passport --lib --no-default-features --target wasm32-unknown-unknown --release
node crates/qat-passport/scripts/build-browser.mjs
# or: node crates/qat-passport/scripts/build-browser.mjs --build
```

The template is `crates/qat-passport/web/passport-zk.template.html`; the build script embeds `docs/wasm/qat_passport_verify.wasm`, the three sample files, byte count and SHA-256 into the single HTML file. `docs/wasm/passport-zk-screenshot.png` is a headless screenshot of the working page.

The wasm build uses `default-features = false` so `rand`, `clap` and `bulletproofs/std` are not linked; `clear_on_drop`'s `no_cc` feature avoids a C compiler dependency on wasm. Verification uses `RangeProof::verify_single_with_rng` with fresh `rng_seed` because `wasm32-unknown-unknown` has no thread RNG.

---

## 7. Trust assumptions

* **Issuer key:** Ed25519 key from a 32-byte seed. This prototype stores it as software/CLI input (`--issuer-key`), with no HSM, password protection, rotation or revocation. The verifier trusts the public key only if pinned out of band; a self-consistent proof under an unpinned key proves possession of that key, not the issuer's real-world identity.
* **Root signature:** Ed25519 unforgeability; the signature binds only `issuer_root` via the domain string. Metadata binding is enforced by requiring the signed `$metadata` leaf inside the root and equal issuer/expiry fields.
* **Merkle tree:** SHA-256 second-preimage/collision resistance with domain-separated leaf/node hashing, length-framed leaves and sorted unique paths.
* **Pedersen commitments:** Ristretto group hardness (discrete-log relation between `B` and `B_blinding`); generators are deterministic defaults from `bulletproofs` 5.0.0, so no trusted setup.
* **Bulletproofs:** the two range proofs are bound to the full public statement by Merlin Fiat-Shamir; soundness error is negligible in the Ristretto scalar field. Native verification uses thread RNG batching (`verify_single`); WASM callers must supply fresh `rng_seed` for unpredictable batching (browser and Node bridge do).
* **Clock:** `expired` is computed from the verifier-supplied `now_unix` (`--now` or device clock); no trusted timestamping or external anchor exists.
* **Freshness/unlinkability:** `nonce` is not signed by the issuer. `issuer_root`, `issuer`, commitment, attribute path, signed header and proof transcript make presentations linkable across uses. This is not an anonymous credential scheme.
* **Issuer-signed metadata/descriptors:** `$attributes` leaf commits the descriptors and `$subject` leaf commits a subject digest, but range-only presentations do not reveal those preimages. A holder who discloses an attribute reveals only that leaf and its opening.

---

## 8. Limits (what this is not)

* **Range predicates only.** No equality, set membership, arbitrary policy circuit, multi-attribute arithmetic (`age + residency > …`), threshold signatures, or predicate combinations inside one proof. A `presentation` simply bundles independent range proofs and disclosures; every included item must verify.
* **Not a zkVM / general zero-knowledge system.** The ZK proof is specifically Bulletproofs for range statements. No arbitrary program execution is proven.
* **Issuer-allowed window is not checked cryptographically by the verifier.** The issuer commits `bits` and `range` in the passport/`$attributes` leaf, and honest `prove-range` refuses requested bounds outside that window. The range proof object reveals only the requested `min`/`max`/`bits`/commitment and the verifier checks the Bulletproofs for those public bounds. A holder with a valid opening could produce a true proof for a different window (for example a weaker lower bound) and the verifier would accept that different statement. Verifiers with compliance-specific bounds should pin the exact bounds separately (out of band) or treat the proof as a statement about the transcript-bound bounds. Closing this inside the proof would need a per-attribute descriptor leaf/proof, which is not implemented.
* **No revocation, status list, expiry refresh, issuer key rotation, transparency log or witness.** Expiry is checked only from signed metadata and local clock.
* **No subject binding beyond a digest in `$subject`.** Subject labels are optional and unverified; there is no holder binding, biometric, wallet key or presentation signature. Nonce is caller-chosen and not issuer-signed.
* **Linkability/privacy leakage.** Range proofs reveal issuer key, root/signature, signed header (`issued_at`, `expires_at`), attribute path, commitment, bounds, bits, proof bytes and Merkle paths. Values and blindings, subject label, and other attributes remain hidden. Pedersen values with low entropy could be brute-forced only if blinding/opening is known or if commitment equality leaks (not from Bulletproofs alone).
* **Plaintext disclosure is not ZK.** Revealing a `numeric_private` attribute exposes its value and blinding; any holder of that opening can recompute the commitment and disclose it. Public claims are plaintext by definition. The verifier sets `zero_knowledge: false` whenever any disclosure is present.
* **Software prototype.** Not audited, not a standard, no constant-time side-channel review of the wrapper, no HSM, no production key management, no formal verification. Uses `bulletproofs 5.0.0` and `curve25519-dalek 4.1.4`; `ed25519-dalek 3.0` uses its own `curve25519-dalek 5.x` for signatures.

---

## 9. Repository integration notes

* Root `Cargo.toml` added `crates/qat-passport` to workspace members and `qat-passport = { path = "crates/qat-passport" }` to workspace dependencies; workspace package version is unchanged (`2.7.0`). `Cargo.lock` was updated by Cargo (adds `bulletproofs 5.0.0`, `curve25519-dalek 4.1.4`, `merlin 3.0.0`, `sha3 0.10.9`, `group 0.13.0`, `ff 0.13.1`, etc.). No `crates/qat-aegis`, `qat-sandbox`, `qat-cli`, legacy `qat-zk`, or `tools/qat-ati/src/computepassport.mjs` files were modified.
* `verify/checks/aegis-preview.json` (per `AGENTS.md`) hashes root `Cargo.toml`/`Cargo.lock` and other evidence-covered paths. The Aegis evidence bundle was **not** rebuilt here; it is already out of sync on this branch (e.g. `CHANGELOG.md` digest/size mismatch) and `node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source` returns exit 2. A separate evidence refresh is required by the release/evidence owner; this crate's tests do not claim Aegis evidence status.
* `tools/qat-ati/test13.mjs` is standalone and was not wired into `run-all.mjs`; run it directly with `node tools/qat-ati/test13.mjs`.

---

## 10. Evidence log

```text
$ cargo test -p qat-passport
running 6 tests   (unit: merkle.rs, range.rs)               6 passed; 0 failed
running 1 test    (tests/cli.rs)                             1 passed; 0 failed
running 12 tests  (tests/passport.rs)                       12 passed; 0 failed
Doc-tests qat_passport                                        0 tests

$ node tools/qat-ati/test13.mjs
{ "suite": "qat-passport-zk", "assertions_passed": 228, "assertions_failed": 0, "wasm_bytes": 379892 }

$ cargo build -p qat-passport --lib --no-default-features --target wasm32-unknown-unknown --release
Finished `release` profile [optimized] target(s)
docs/wasm/qat_passport_verify.wasm  379892 bytes
sha256  44419509a23fc3149a152741bf1f124032acd515cf112499c87401f972588aa4
imports [] ; exports [memory, qat_passport_alloc, qat_passport_dealloc, qat_passport_verify, qat_passport_result_free]

$ node crates/qat-passport/scripts/build-browser.mjs
docs/passport-zk.html  553670 bytes
sha256  0cee76a4ee3850ee61d7a117dede8f1f2d10e98dbdea113be519af6b0fabc774
headless Chromium 160: initial VALID / zero_knowledge: true; Mixed -> zero_knowledge: false · plaintext disclosure; Plaintext opening -> zero_knowledge: false · plaintext disclosure
```

The headless screenshot is saved at `docs/wasm/passport-zk-screenshot.png` (1440×1480, 500827 bytes at the time of writing).
