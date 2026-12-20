# ZK Status — QAT v2.2.0

**Date:** 2026-12-20
**Status unchanged since v2.0.0; re-checked at v2.2.0.**
**Short version:** QAT v2.2.0 does **not** ship a zero-knowledge prover or an
in-browser zero-knowledge verifier. It ships **commitment-based
selective-disclosure compliance receipts** (`qat-zk`) with optional Ed25519
issuer attestation. Calling that "ZK" would be false. This page records what
is real, what is not, and what a genuine ZK-QAT prover would require.

The crate and binary are named `qat-zk` for continuity with the requested
interface. The name is legacy; every receipt carries `zero_knowledge: false`
and a fixed notice, and `qat-zk verify` rejects any receipt that claims
`zero_knowledge: true`.

## 1. What shipped

New crate `crates/qat-zk` (workspace member; `qat-cli` and existing docs pages
were not modified):

| File | Purpose |
|---|---|
| `crates/qat-zk/src/lib.rs` | policy, receipt, canonical JSON, commitments, attestation, `prove_from_proof`, `verify_receipt`, unit tests |
| `crates/qat-zk/src/main.rs` | `qat-zk prove` / `qat-zk verify` CLI |
| `crates/qat-zk/tests/cli.rs` | end-to-end CLI tests over the real `qat-verify-wasm` Sijill fixture |
| `crates/qat-zk/examples/policy.observed-host-min-1.json` | example `qat-compliance-policy/1` |

### Commands

```text
qat-zk prove  --proof <sijill.json> --policy <policy.json> --out zk-receipt.json
              [--reveal none|all|0,2] [--salt-seed <hex-file>] [--sign-key <hex-file>]
qat-zk verify --receipt zk-receipt.json --policy <policy.json>
              [--proof <sijill.json>] [--issuer-public-key <64-hex>]
```

`prove` refuses to issue a receipt when the source records do not satisfy the
policy. `verify` prints a `qat-zk-verify-report/1` JSON report to stdout and
exits `0` only when the receipt is signed, the issuer key is pinned with
`--issuer-public-key`, and the other checks pass (`1` for invalid, `2` for I/O
or usage errors). An unsigned or unpinned receipt is invalid. `--salt-seed` is a 32-byte hex seed; with it you can re-open
more records later with the same commitment root. Without it, a random seed
is used and hidden records cannot be re-opened from that receipt later.
`--sign-key` is a 32-byte hex Ed25519 seed.

### Policy (`qat-compliance-policy/1`)

Fields: `format`, `id`, `min_records`, `require_all_observed` (default true),
`allowed_kinds` (empty = all kinds in scope; for edges the kind is `"edge"`),
`max_out_of_scope` (default 0). Compliance = `total_records >= min_records`
AND (if required) `observed_records == total_records`
AND `out_of_scope_records <= max_out_of_scope`. The policy hash is
`BLAKE3("qat-zk/v1/policy" || 0x00 || canonical_json(normalized policy))`.

### Receipt (`qat-zk-receipt/1`)

* `zero_knowledge: false` and a fixed `notice` — enforced by `verify`.
* `policy_hash`, `policy_id`.
* `source`: `format: "qat-sijill/1"`, `bundle_hash`, `ledger_public_key`,
  `record_count` (a reference; Sijill signatures are not re-checked here).
* `claims`: total / observed / inferred / in-scope / out-of-scope counts and
  policy flags, including `compliant`. **These are issuer claims unless every
  record is disclosed or the source proof is supplied to `verify`.**
* `commitments`: one `qat-hide-commit/1` commitment per record, in index order:
  `BLAKE3("qat-hide-commit/1/record" || 0x00 || salt[32] || 0x00 ||
  canonical_json({index, record_type, record}))`. The same scheme commits
  redacted fields, with domain `qat-hide-commit/1/field` and descriptor
  `{path, value}`. Salts come from a per-receipt seed:
  `salt_i = BLAKE3("qat-zk/v1/salt" || 0x00 || seed[32] || 0x00 ||
  le64(i))`. The seed is secret; only disclosed records reveal their salt.
  While the salt stays secret, a reader cannot confirm a guess of an
  undisclosed record by hashing candidates. The receipt still does not prove
  that an undisclosed commitment belongs to a signed chain.
* `records_root`: `BLAKE3("qat-zk/v1/root" || 0x00 || commitment[0] || ... ||
  commitment[n-1])` over the raw 32-byte commitments.
* `disclosures`: zero or more `{index, record_type, salt, record}` openings.
* optional `attestation`: Ed25519 over
  `BLAKE3("qat-zk/v1/attestation" || 0x00 || canonical_json(receipt without attestation))`.
* `verifier_recipe`: the fixed recipe; `verify` rejects any modified recipe.

### What `verify` actually does

| Verdict | Meaning |
|---|---|
| `verified-against-source` | `--proof` supplied: bundle hash, ledger key, record count match; all claims and compliance recomputed from the source; disclosed records equal source records. No privacy from this verifier. |
| `verified-full-disclosure` | Every record is disclosed; all claims and compliance recomputed from openings. Fully transparent. |
| `verified-openings-claims-trusted` | Some disclosed records match their commitments; counts for undisclosed records are trusted issuer claims. |
| `verified-claims-trusted` | No records disclosed; only policy hash and receipt consistency checked; compliance is a trusted issuer claim. |
| `invalid` | Any check failed (policy hash, arithmetic, flags, root, opening, source binding, attestation, mislabeled `zero_knowledge`, modified recipe, ...). |

Recomputed by the verifier: policy hash, commitment root, every disclosed
opening, counts when all records are disclosed or the source is supplied,
and the Ed25519 attestation if present. **Not** recomputed for undisclosed
records: that they exist, their contents, their counts, or their compliance.
The report lists these separately under `cryptographically_verified`,
`trusted_issuer_claims` and `not_verified`.

Sijill signature/hash-chain validation is **out of scope** for `qat-zk`; use
`qat-verify-wasm` (or `qat proof verify`). `qat-zk verify --proof` only binds
the receipt to the proof's declared `bundle_hash`, `ledger_public_key` and
record contents.

### Tests

`cargo test -p qat-zk` — 18 unit tests + 4 CLI integration tests (all passing
at time of writing). Covered: canonical JSON, policy hash stability, full /
partial / no disclosure round trips, tampered disclosure, tampered commitment,
tampered claims, mismatched policy, mislabeled `zero_knowledge`, refusal to
issue non-compliant receipts, out-of-scope/inferred counting, source binding
and source tampering, signed receipts and pinned issuer keys, deterministic
salt re-opening.

## 2. What is NOT zero-knowledge (read this before claiming ZK)

* There is **no circuit, no zkVM, no SNARK/STARK, no sigma protocol, no range
  proof, no proving key, no verification key, and no soundness argument** for
  hidden records. "Commit to the data and hash the policy" is not a proof
  about the data.
* With `--reveal none` or partial disclosure, the verifier trusts the issuer
  for every aggregate count and for compliance of every undisclosed record.
  A dishonest issuer can put arbitrary counts in a receipt. The only
  protection is an optional Ed25519 attestation by a key the verifier pins.
* An unsigned receipt is rejected. A signed receipt whose issuer key is not
  pinned with `--issuer-public-key` is also rejected. Neither result is a pass.
  `qat-zk verify` exits 0 only when the receipt is signed and the pinned issuer
  key matches.
* Salted hashes hide a value only while the salt is secret and the value has
  enough entropy. Low-entropy fields (e.g. `kind`, `evidence`, labels, small
  counts) can be guessed by anyone who learns the salt. Disclosed records and
  their salts are public by design.
* The receipt leaks the total count, the evidence breakdown, the scope
  breakdown, the policy id/hash, and any disclosed record payloads. It is not
  zero-knowledge and not unlinkable (the same source produces the same
  commitment root when the same salt seed is used).
* Composing commitments with an Ed25519 signature gives an *authenticated
  attestation with selective openings*, not a zero-knowledge proof.
* There is **no in-browser verifier** for any of this. The only verifier is
  the native Rust library/CLI. `qat-verify-wasm` verifies Sijill bundles; it is
  not a ZK verifier and was not changed. A JS/WASM port of `qat-zk verify` was
  not attempted.
* `qat-zk` is intentionally not wired into `qat-cli` in this change; invoke the
  `qat-zk` binary directly.

### Honest wording (use this)

> "QAT v2.0.0 ships commitment-based selective-disclosure compliance receipts
> for Sijill proofs, with optional Ed25519 issuer attestation and offline
> verification of disclosed record openings. When all records are disclosed or
> the source proof is supplied, the verifier recomputes the policy verdict.
> When records are withheld, policy compliance is an issuer attestation, not a
> proof. This is not a zero-knowledge proof."

If a one-liner is needed: **"selective-disclosure commitment receipts (not
ZK)"**.

### Wording that would be lying (do not use)

* "ZK-QAT compliance prover", "zero-knowledge proof of policy compliance",
  "proves trace compliance without revealing data", "trustless compliance",
  "in-browser ZK verifier".
* "The commitments prove the hidden records are compliant." They do not; the
  issuer's word (optionally signed) does.
* Presenting `qat-zk` next to `qat-verify-wasm` as "the ZK verifier".
* Any claim of "ZK soundness", "succinctness", "zero-knowledge" or
  "trusted setup" for this crate.

## 3. What real ZK would require

A genuine "working ZK-QAT compliance prover & in-browser verifier" needs at
minimum:

1. **A formal relation.** Public statement `x` = policy hash (or the policy
   itself), a source commitment (e.g. bundle hash or a trace Merkle root),
   claimed aggregates and/or a compliance bit. Witness `w` = the full trace,
   salts/randomness. Relation `R(x, w)` = "the trace satisfies the policy
   under the policy hash, and its commitment equals `x`".
2. **A circuit or zkVM guest program** that runs the same logic `qat-zk`
   currently runs off-circuit: parse the canonical trace, validate
   evidence/kind, compute counts and the policy predicate, recompute the
   trace commitment/root, expose public outputs (policy hash, root, counts or
   just `compliant`). BLAKE3 is expensive in a circuit; a real design would
   likely switch trace commitments to a circuit-friendly hash (Poseidon,
   Rescue, ...) or accept heavy proving cost. Note that switching hashes
   changes the commitment format.
3. **A proving/verification key and setup story.** STARK-based zkVMs need no
   trusted setup but have larger proofs and prover cost; Groth16 is small and
   fast to verify but needs a per-circuit trusted setup ceremony (or a
   universal SRS with a wrapper) and careful key distribution. The
   verification key must be bound to the receipt/verifier release.
4. **A prover** that actually runs: zkVM builds take minutes, proofs take
   seconds to minutes per trace (and BLAKE3-heavy traces are slower), plus
   memory. This is a separate project, not a version bump or a weekend patch.
5. **An in-browser verifier**: the verifier (STARK verifier or Groth16 with a
   BN254/BLS12-381 pairing implementation) compiled to WASM and delivered
   with the VK; WASM bundle size and verify time measured. `qat-verify-wasm`
   is not that verifier today.
6. **Soundness and privacy review**: trusted setup assumptions (if any),
   public-input binding (policy hash, root, counts), non-malleability,
   domain separation, side channels, test vectors, and an audit. None of that
   exists for this crate.

### Feasibility probe (time-boxed, 2026-12-20)

* Local cargo cache had no `risc0-zkvm`, `sp1`, `ark-groth16`, `bulletproofs`,
  `halo2`, `plonk` or similar crates — only `curve25519-dalek` /
  `ed25519-dalek` (used for signatures).
* `cargo search ark-groth16` could reach crates.io (network available), so a
  dependency could be fetched. Even so, a real circuit for trace compliance
  (BLAKE3 preimage/aggregate counts), setup, prover and browser verifier is
  far beyond the available time box; a toy proof (e.g. hash preimage or a
  range proof) would not prove the compliance statement and would risk being
  misrepresented as such.
* Decision: ship the strongest **honest** artifact — authenticated
  selective-disclosure commitments with an explicit refusal to call it ZK —
  and document the gap rather than fake a ZK proof.

### Real ZK alternatives (not shipped)

* zkVM (RISC Zero, SP1, ...): Rust guest over the trace; the prover is real
  but heavy; verifier is a program-id-bound receipt check.
* Circuit frameworks (arkworks + Groth16, Halo2, Plonky2): compact verifier,
  larger engineering effort; in-circuit hashing dominates.
* BBS+ signatures / SD-JWT: real selective disclosure and (for BBS+) unlinkability,
  but not general predicate ZK; see prior art below. These are credential
  formats, not trace-compliance provers.

## 4. Prior art (no conformance claimed)

* **IETF SCITT** (Supply Chain Integrity, Transparency and Trust) — signed
  statements plus transparency-service receipts; the *AI Agent Execution
  Profile of SCITT* defines an AgentInteractionRecord (AIR) as a COSE_Sign1
  payload with selective-disclosure/redaction support. Structurally the
  closest model for signed, redactable agent action records. QAT implements
  neither COSE nor SCITT.
* **SD-JWT / SD-JWT VC** — salted-hash-based selective disclosure of JWT
  claims with separate disclosure objects. QAT's salted BLAKE3 record
  commitments plus openings resemble this pattern at a high level; QAT does
  not implement JWT, SD-JWT or any of its conformance requirements. SD-JWT
  does not claim zero-knowledge.
* **BBS signatures** (IRTF CFRG `draft-irtf-cfrg-bbs-signatures`, W3C BBS
  cryptosuite work) — genuine cryptographic selective disclosure; still not a
  general zero-knowledge predicate proof. Not implemented in QAT.
* **zkVM / SNARK ecosystems** (RISC Zero, SP1, arkworks, Halo2, Plonky2) —
  what a real ZK-QAT prover would build on. Not used here.
* Commitment + signature + openings is a well-known pattern (e.g. signed
  Merkle commitments, redactable receipts). Nothing in `qat-zk` is novel
  cryptography, and no formal security proof is claimed.

## 5. Limits and follow-ups

* Not integrated into `qat-cli`, not shipped in the web UI, no browser
  verifier, no WASM build.
* Policy language is four simple fields, not a general trace-compliance DSL.
* Only `qat-sijill/1` node/edge records; edge kind is the literal `"edge"`.
* Sijill signature/hash-chain validity is assumed, not verified, by `qat-zk`.
* Key management is file-based (`--salt-seed`, `--sign-key`); no HSM, no
  revocation, no transparency log, no external timestamping. `created_at_us`
  is self-reported.
* Follow-up for real ZK: pick a zkVM, write a guest that reproduces
  `compute_claims`/commitment logic in-circuit, publish program ID/VK, add a
  WASM verifier, and re-label only after proof verification passes in CI.
* Until then, any external description must use the wording in §2.

## 6. Evidence

```
cargo test -p qat-zk
# 18 unit tests (src/lib.rs) + 4 CLI integration tests (tests/cli.rs): all pass

# issuer.hex is a 32-byte Ed25519 seed. issuer.pub is the matching public key.
qat-zk prove --proof crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof \
  --policy crates/qat-zk/examples/policy.observed-host-min-1.json \
  --out zk-receipt.json --reveal all --sign-key issuer.hex
# writes qat-zk-receipt/1: zero_knowledge=false, 1 commitment, 1 disclosure,
# claims total=1 observed=1 in_scope=1 out_of_scope=0 compliant=true

qat-zk verify --receipt zk-receipt.json \
  --policy crates/qat-zk/examples/policy.observed-host-min-1.json \
  --issuer-public-key "$(cat issuer.pub)"
# {"verdict":"verified-full-disclosure","ok":true,"zero_knowledge":false,...}

qat-zk verify --receipt zk-receipt.json \
  --policy crates/qat-zk/examples/policy.observed-host-min-1.json \
  --issuer-public-key "$(cat issuer.pub)" \
  --proof crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof
# {"verdict":"verified-against-source","ok":true,"zero_knowledge":false,...}
# Omitting --sign-key or --issuer-public-key is invalid and exits 1.
```
