# QAT Quorum — k-of-n threshold authorization for high-risk actions

`crates/qat-quorum` (library `qat_quorum`, binary `qat-quorum`) is a small,
offline-verifiable **quorum authorization** primitive for v2.0.0. A
certificate is a portable bundle of Ed25519 attestations over one
`(decision_hash, nonce)` pair: `k` distinct allowed verifier keys must each
sign `allow`, inside a policy-bounded validity window. Verification is
fail-closed and enumerates every rejection reason.

This is an authorization *artifact*, not a consensus protocol, not a multisig
wallet, and not a substitute for independent verifiers. `k` of `n` signatures
is only as trustworthy as the `k` signers are. Read
[Threat model](#threat-model-what-k-of-n-does-and-does-not-solve) before
relying on it.

No `qat-cli` or `qat-scope` code is modified by this change: the crate ships
as a library, a standalone binary and the PCTC embedding shape documented
below. Wiring a certificate into an actual high-risk gate is the caller's
job.

## Quick start

```text
# Build and self-verify the 2-of-3 demo; emit the certificate JSON.
qat-quorum --gen-demo --out quorum-cert.json

# Verify it later (embedded policy, current time).
qat-quorum --verify quorum-cert.json

# Verify against a policy you pinned out of band, at a chosen instant.
qat-quorum --verify quorum-cert.json --policy policy.json --now 1797789330
```

`--gen-demo` prints the certificate JSON (pretty, no wrapper) on **stdout**
and writes the same JSON to `--out`; the human summary, verification result
and a demo-key warning go to **stderr**. `--verify` prints the
`VerificationReport` JSON on stdout and the summary on stderr. Exit codes:
`0` = generated and verified / certificate valid; `1` = certificate rejected;
`2` = usage or IO/parse error.

Demo run output (stderr, one snapshot):

```text
qat-quorum: demo: 2-of-3 policy; 3 attestations from T0, classifier, critic; decision_hash=a3effd8c91cd31ded3eea5e422a75f0cd2fc088b66519c0401df8e2cece253e4; nonce=f62aea3fd9f5841107e7e7042a3f1ca355ef69e940084d07169aee99d28aded6
qat-quorum: verify (now=1797789325): valid=true allow=3 deny=0 invalid=0 violations=[]
qat-quorum: verification report: {"valid":true,"decision_hash":"a3effd8c91cd31ded3eea5e422a75f0cd2fc088b66519c0401df8e2cece253e4","nonce":"f62aea3fd9f5841107e7e7042a3f1ca355ef69e940084d07169aee99d28aded6","policy_hash":"83ca2c7b94a054b1edb53f89f999ec242662115945cdbf44c2663923afc3fc4c","k":2,"n":3,"allow_count":3,"deny_count":0,"invalid_count":0,"violations":[]}
qat-quorum: wrote quorum-cert.json
qat-quorum: note: the demo keys are public stand-ins, NOT independent verifiers; do not use them for real authorization
```

`--verify quorum-cert.json` on that snapshot:

```text
qat-quorum: verifying quorum-cert.json against the policy EMBEDDED IN THE CERTIFICATE at now=1797789326; pass --policy FILE to pin trusted keys
qat-quorum: VALID 2-of-3: allow=3 deny=0 invalid=0
```

The snapshot `quorum-cert.json` at the repository root was produced by the
first command and is a real, verifiable certificate (valid until
`issued_at + 3600`). It is an artifact of a demo run and will expire; regenerate
it with `--gen-demo`. `--now` reproduces or time-travels verification:

```text
qat-quorum --verify quorum-cert.json --now 1797792925   # -> exit 1, all attestations expired
```

### Demo keys and stand-ins

The demo provisions three **simulated** verifiers, one Ed25519 key each,
derived from public, hard-coded seeds:

| verifier_id | role stand-in | demo seed (public!) |
| --- | --- | --- |
| `T0` | symbolic deterministic T0 gate | `0x11` × 32 bytes |
| `classifier` | local classifier | `0x22` × 32 bytes |
| `critic` | critic | `0x33` × 32 bytes |

Policy: `k = 2`, `n = 3`, `ttl = 3600`. All three stand-ins sign `allow` for
the demo decision; any two already satisfy the threshold (remove one
attestation and the certificate still verifies). The keys are in
`crates/qat-quorum/src/lib.rs` and are **public knowledge**: they demonstrate
signature and threshold mechanics only and must never be used for real
authorization. "Isolated" here means only "three separate Ed25519 keys in
one process, not three independent parties".

## JSON shapes

### `Attestation`

```json
{
  "verifier_id": "T0",
  "decision_hash": "a3effd8c91cd31ded3eea5e422a75f0cd2fc088b66519c0401df8e2cece253e4",
  "verdict": "allow",
  "nonce": "f62aea3fd9f5841107e7e7042a3f1ca355ef69e940084d07169aee99d28aded6",
  "issued_at": 1797789325,
  "expires_at": 1797792925,
  "sig": "2084aab7be48a86cafc60e0ec6fb50ca48aeac11a54f12f8144a58549729ce809d626c9ccd4512947b9407012c314e1e434a086d16190b1c48244ec33f86730a"
}
```

| field | meaning |
| --- | --- |
| `verifier_id` | signer name; must be a key of `policy.allowed_verifiers` |
| `decision_hash` | hex digest of the decision being authorized (BLAKE3 for QAT decisions) |
| `verdict` | `"allow"` or `"deny"` (lowercase) |
| `nonce` | caller-chosen uniqueness value binding the attestation to one attempt |
| `issued_at` | Unix seconds (UTC), inclusive start of validity |
| `expires_at` | Unix seconds (UTC), **exclusive** end of validity |
| `sig` | hex-encoded 64-byte Ed25519 signature (128 hex chars) |

**Signed preimage.** The signature is Ed25519 (PureEdDSA, verified with
`ed25519-dalek`'s `verify_strict`) over:

```text
b"qat-quorum-attestation/1\n" || canonical_json({
  "verifier_id": <string>,
  "decision_hash": <string>,
  "verdict": "allow" | "deny",
  "nonce": <string>,
  "issued_at": <integer>,
  "expires_at": <integer>
})
```

`canonical_json` is compact UTF-8 JSON with object keys sorted
lexicographically at every level (the same encoding the T0 decision hash and
`qat capsule` use; a self-contained copy lives in
`crates/qat-quorum/src/canonical.rs`). `sig` is not part of the preimage. The
domain separator keeps a quorum signature from being replayed as a signature
of a capsule, ledger node or any other QAT artifact. Only these six fields
are signed: unknown extra JSON fields are ignored and are not covered.

### `QuorumPolicy`

```json
{
  "k": 2,
  "n": 3,
  "allowed_verifiers": {
    "T0": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    "classifier": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
    "critic": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
  },
  "ttl": 3600
}
```

* `k` — minimum number of distinct valid `allow` attestations.
* `n` — expected number of allowed verifiers; **must equal**
  `allowed_verifiers.len()`.
* `allowed_verifiers` — `verifier_id -> Ed25519 public key` (64 hex chars).
* `ttl` — maximum attestation lifetime in seconds.

`QuorumPolicy::validate()` (run again inside every `verify_quorum`) rejects:
`k == 0`; `n == 0`; `k > n`; `n != allowed_verifiers.len()`; `ttl == 0`;
empty verifier ids; non-hex, wrong-length or non-point public keys; and
**two verifier ids sharing the same public key** (one signing key must never
count twice). `policy_hash()` is the BLAKE3 hex digest of the canonical
policy JSON.

### `QuorumCertificate`

```json
{
  "format": "qat-quorum-cert/1",
  "decision_hash": "a3effd8c91cd31ded3eea5e422a75f0cd2fc088b66519c0401df8e2cece253e4",
  "nonce": "f62aea3fd9f5841107e7e7042a3f1ca355ef69e940084d07169aee99d28aded6",
  "policy": { "k": 2, "n": 3, "allowed_verifiers": { "...": "..." }, "ttl": 3600 },
  "attestations": [ { "verifier_id": "T0", "...": "..." }, { "...": "..." } ]
}
```

`format` must be `qat-quorum-cert/1`; it is defaulted on deserialization but
checked during verification (missing `format` in input is treated as the
current format; any other value is `unsupported_format`).

The embedded `policy` makes the certificate self-describing for transport,
but it is **not a trust anchor**: `verify_quorum` compares it to the pinned
`trusted_policy` and rejects any difference (`policy_mismatch`). The CLI's
`--verify` without `--policy` is a convenience that trusts the embedded copy
(and warns on stderr); production verifiers must pin the policy.

## Verification rules

`verify_quorum(cert, &trusted_policy, now_unix) -> VerificationReport` is
deterministic, offline, and fail-closed. It checks, in order:

1. `cert.format == "qat-quorum-cert/1"` (else `unsupported_format`).
2. `trusted_policy.validate()` (else `invalid_policy`, return immediately).
3. `cert.policy == trusted_policy` (else `policy_mismatch`; evaluation then
   continues against the pinned policy).
4. `decision_hash` and `nonce` are non-empty (`empty_decision_hash`,
   `empty_nonce`).
5. For every submitted attestation, in order:
   * `verifier_id` must be in `allowed_verifiers` (`unknown_verifier`).
   * `verifier_id` must not have appeared earlier (`duplicate_verifier`).
   * `sig` must be 64 bytes of hex (`malformed_signature`) and verify under
     the allowed key over the domain-separated canonical body
     (`invalid_signature`).
   * `decision_hash` and `nonce` must equal the certificate's fields
     (`decision_hash_mismatch`, `nonce_mismatch`).
   * `expires_at > issued_at` (`invalid_validity_window`) and
     `expires_at - issued_at <= ttl` (`ttl_exceeded`).
   * `issued_at <= now < expires_at` (`attestation_not_yet_valid`,
     `attestation_expired`). The window is half-open.
   * `verdict == allow` (`verdict_not_allow`; counted in `deny_count`).
6. At least `k` attestations must have been counted as valid allows
   (`insufficient_quorum { allow, k }`).

### Strictness: every submitted attestation must be a valid allow

A certificate is valid only if **all** of its attestations are distinct,
allowed, correctly signed allows over the same decision and nonce and inside
the window. A `deny`, an unknown signer, a duplicate, a bad signature or a
stale attestation invalidates the whole certificate even if `k` valid allows
are also present. This blocks padding an artifact with junk or conflicting
votes and makes equivocation visible; an issuer that has more attestations
than it needs simply includes only the ones it wants to rely on. The trade-off
is that a submission relay could append a junk attestation to force rejection
(denial of service); availability is not a guarantee of this primitive.

### Report fields and counts

```json
{
  "valid": false,
  "decision_hash": "aaaa...",
  "nonce": "nonce-0001",
  "policy_hash": "70f6...",
  "k": 2,
  "n": 3,
  "allow_count": 1,
  "deny_count": 0,
  "invalid_count": 1,
  "violations": [
    { "code": "unknown_verifier", "verifier_id": "mallory" },
    { "code": "insufficient_quorum", "allow": 1, "k": 2 }
  ]
}
```

`allow_count` = distinct, allowed, fully valid `allow` attestations.
`deny_count` = otherwise-valid `deny` attestations. `invalid_count` =
attestations rejected for any other reason. These partition the submitted
attestations. `valid` is true only when `violations` is empty and
`allow_count >= k` (equivalently: no `insufficient_quorum` either).
`violation_codes()` returns the stable codes; each violation serializes with
a `code` field.

### Fail reasons (stable codes)

| code | meaning |
| --- | --- |
| `unsupported_format` | certificate `format` is not `qat-quorum-cert/1` |
| `invalid_policy` | pinned policy failed structural validation (reason included) |
| `policy_mismatch` | certificate's embedded policy differs from the pinned policy |
| `empty_decision_hash` | certificate `decision_hash` is empty |
| `empty_nonce` | certificate `nonce` is empty |
| `duplicate_verifier` | same `verifier_id` submitted more than once |
| `unknown_verifier` | `verifier_id` is not in `allowed_verifiers` |
| `invalid_verifier_key` | allowed key could not be parsed (guarded by policy validation) |
| `malformed_signature` | `sig` is not 64 bytes of hex |
| `invalid_signature` | Ed25519 signature does not verify over the canonical body |
| `decision_hash_mismatch` | attestation was signed over another decision |
| `nonce_mismatch` | attestation was signed over another nonce |
| `verdict_not_allow` | verifier signed `deny` |
| `attestation_expired` | `now >= expires_at` |
| `attestation_not_yet_valid` | `issued_at > now` |
| `invalid_validity_window` | `expires_at <= issued_at` |
| `ttl_exceeded` | `expires_at - issued_at > policy.ttl` |
| `insufficient_quorum` | fewer than `k` distinct valid allows (`allow`, `k` included) |

## Fault tolerance: n = 3, k = 2

With three allowed keys and a threshold of two, one faulty or equivocating
signer cannot stop the two honest signers from producing a valid certificate
and cannot make a conflicting certificate valid by itself. Two colluding
signers are a quorum — `k`-of-`n` tolerates at most `k - 1` bad signers for
*acceptance* and assumes the honest signers can still assemble `k` votes.

Exact outcomes (all in `crates/qat-quorum/tests/quorum.rs`; `T0`, `classifier`
and `critic` are assumed honest unless stated):

| scenario | submitted attestations | result | violations (in order) |
| --- | --- | --- | --- |
| honest majority | `T0 allow`, `classifier allow` | valid, `allow=2` | — |
| unanimous | all three `allow` (any order) | valid, `allow=3` | — |
| honest quorum ignoring an equivocator | `classifier allow`, `critic allow` | valid, `allow=2` | — |
| 1 equivocating signer bundled | `T0 allow`, `T0 deny`, `classifier allow` | invalid, `allow=2, invalid=1` | `duplicate_verifier(T0)` |
| 1 equivocating signer alone | `T0 allow`, `T0 deny` | invalid, `allow=1, invalid=1` | `duplicate_verifier(T0)`, `insufficient_quorum{1,2}` |
| duplicate signer | `T0 allow` × 2 | invalid, `allow=1, invalid=1` | `duplicate_verifier(T0)`, `insufficient_quorum{1,2}` |
| deny majority | `T0 allow`, `classifier deny`, `critic deny` | invalid, `allow=1, deny=2` | `verdict_not_allow(classifier)`, `verdict_not_allow(critic)`, `insufficient_quorum{1,2}` |
| one deny alongside `k` allows | `T0 allow`, `classifier allow`, `critic deny` | invalid, `allow=2, deny=1` | `verdict_not_allow(critic)` |
| expired at boundary | `T0` expires exactly at `now`, `classifier allow` | invalid, `allow=1, invalid=1` | `attestation_expired(T0)`, `insufficient_quorum{1,2}` |
| wrong nonce | `T0 allow`, `classifier` signed over `other-nonce` | invalid, `allow=1, invalid=1` | `nonce_mismatch(classifier)`, `insufficient_quorum{1,2}` |
| wrong decision hash | `T0 allow`, `classifier` signed over another decision | invalid, `allow=1, invalid=1` | `decision_hash_mismatch(classifier)`, `insufficient_quorum{1,2}` |
| unknown verifier | `T0 allow`, `mallory allow` | invalid, `allow=1, invalid=1` | `unknown_verifier(mallory)`, `insufficient_quorum{1,2}` |
| unknown verifier with `k` allows | `T0`, `classifier`, `mallory allow` | invalid, `allow=2, invalid=1` | `unknown_verifier(mallory)` |
| any signed field tampered | e.g. `verdict`, `nonce`, timestamps, `decision_hash`, `verifier_id` | invalid | `invalid_signature`, `insufficient_quorum{1,2}` |
| malformed signature | `T0 sig` not 64 bytes of hex | invalid | `malformed_signature(T0)`, `insufficient_quorum{1,2}` |
| TTL exceeded | `T0` lifetime 301 s with `ttl=300` | invalid | `ttl_exceeded(T0)`, `insufficient_quorum{1,2}` |
| future / inverted window | `issued_at > now`; `expires_at <= issued_at` | invalid | `attestation_not_yet_valid` / `invalid_validity_window`, then `insufficient_quorum{1,2}` |
| policy swapped | pinned policy has `k=3` or a different key | invalid | `policy_mismatch` (+ `insufficient_quorum` or `invalid_signature`) |

The expiry window is half-open: an attestation with `expires_at == now` is
expired; at `now = expires_at - 1` the same certificate is valid.

## Integrating with a PCTC: `_meta.qat_cert`

A quorum certificate can travel inside a PCTC as **`_meta.qat_cert`**. This
crate does not change PCTC code; it fixes the embedding shape and the
verification obligations:

```json
{
  "_meta": {
    "qat_cert": {
      "format": "qat-quorum-cert/1",
      "decision_hash": "<the same decision hash the PCTC authorizes>",
      "nonce": "<nonce>",
      "policy": {
        "k": 2,
        "n": 3,
        "allowed_verifiers": {
          "T0": "<64-hex Ed25519 public key>",
          "classifier": "<64-hex Ed25519 public key>",
          "critic": "<64-hex Ed25519 public key>"
        },
        "ttl": 3600
      },
      "attestations": [
        { "verifier_id": "T0", "decision_hash": "<...>", "verdict": "allow", "nonce": "<...>", "issued_at": 0, "expires_at": 0, "sig": "<128-hex>" }
      ]
    }
  }
}
```

Rules for an embedder/verifier:

* `_meta.qat_cert` is the `QuorumCertificate` object **as-is** (not a string,
  not an array, no extra wrapper). The surrounding PCTC fields are unchanged;
  only the `_meta.qat_cert` shape is defined here.
* `qat_cert.decision_hash` must equal the PCTC's own decision/action hash
  (the BLAKE3 hex digest over the canonical decision preimage used by the
  embedding PCTC). A certificate over a different action must be rejected
  even though it verifies on its own; after `verify_quorum`, also check
  `report.valid && report.decision_hash == expected_decision_hash && report.nonce == expected_nonce`.
* Pin `QuorumPolicy` out of band (allowed keys, `k`, `ttl`); never take the
  embedded `policy` as the trust anchor. `policy_hash()` identifies the
  pinned policy.
* Verify independently at acceptance time against the pinned policy and the
  current clock: `verify_quorum(&cert, &pinned_policy, now)`. Do not treat
  the presence of `_meta.qat_cert` as permission; only `report.valid == true`
  is an authorization. Missing `_meta.qat_cert` means "no quorum
  authorization presented" — fail closed for high-risk actions.
* If the PCTC has its own signature/canonicalization, `_meta` should be
  inside the authenticated/signed extent so the certificate cannot be
  swapped, and that PCTC signature still has to verify. The quorum
  signatures and the PCTC signature are separate domains; neither replaces
  the other.
* Do not re-serialize/re-canonicalize an attestation before checking its
  signature: decode into `Attestation` and let the library build the exact
  signing preimage. Unknown extra JSON fields are ignored and unsigned.

Rust extraction sketch:

```rust
use qat_quorum::{verify_quorum, QuorumCertificate};

let cert: QuorumCertificate =
    serde_json::from_value(pctc["_meta"]["qat_cert"].clone())?;
let report = verify_quorum(&cert, &pinned_policy, now_unix);
if !report.valid
    || report.decision_hash != expected_decision_hash
    || report.nonce != expected_nonce
{
    return Err(/* reject high-risk action */);
}
```

## Threat model: what k-of-n does and does not solve

### What it does solve (under the assumptions below)

* **Single signer fault.** One compromised, buggy, or malicious verifier
  cannot authorize alone when `k >= 2`: the certificate needs `k` distinct
  allowed keys and every submitted attestation must be a valid allow.
* **Sybil-by-identifier / duplicate counting.** A verifier id can count at
  most once, and the policy refuses two ids that share a public key, so
  replaying one signature under several names never reaches the threshold.
* **Equivocation inside an artifact.** An equivocator that signs both `allow`
  and `deny` cannot have both counted; bundling both is rejected
  (`duplicate_verifier`), and the honest signers can still issue a
  certificate without the equivocator.
* **Cross-decision and cross-attempt replay.** Every attestation is bound to
  the exact `decision_hash` and `nonce`; wrong binding, tampering with any
  signed field, and signatures from unknown keys are rejected.
* **Freshness.** Expired, not-yet-valid, and over-long (beyond `ttl`)
  attestations are rejected; expiry is inclusive/exclusive at a precise
  boundary.
* **Policy pinning and transparent failure.** The pinned policy is compared
  to the embedded copy; every rejection has a stable, enumerated code rather
  than a boolean.

### What it does NOT solve

* **Collusion.** `k` signers (or `k` compromised keys) can authorize anything
  and produce a perfectly valid certificate. `k`-of-`n` is not BFT consensus
  and offers no safety against `k` Byzantine signers: with `n=3, k=2`, two
  colluding verifiers have full authority. The threshold protects against
  *up to `k - 1`* faulty signers only while enough honest signers remain
  available to assemble `k` allows.
* **Key compromise.** Identity is an Ed25519 key and nothing more. There is
  no HSM, no key custody, no rotation protocol, no revocation list, and no
  transparency log. A stolen verifier key signs valid attestations until the
  policy changes; a stolen policy-pinned signing key is full compromise of
  that vote. The demo keys are public seeds.
* **Same-host verifiers are not independent.** The demo's T0, classifier and
  critic live in one process with one binary and fixed seeds. If all
  "independent" verifiers run on the same host, under the same user, in one
  container/CI runner, or derive from the same key material, a single
  compromise, bug, or operator controls every vote, and correlated
  model/prompt/data failures make them agree on the same wrong answer.
  `k`-of-`n` only means something with genuinely separate administrative
  domains, accounts/hosts, key custody and ideally heterogeneous
  implementations. "Isolated" in the demo is a key-per-stand-in simulation,
  not real isolation.
* **Verdict correctness.** A signature attests "this key signed `allow`", not
  that the action is safe or the decision is right. The verifiers can be
  wrong, poisoned by the same input, or rubber-stamp; adding more signers
  does not fix a bad decision procedure.
* **Liveness and availability.** Signers can refuse or be offline; there is
  no timeout, retry, fallback or leader election. `k`-of-`n` can block
  authorization (intended), and the strict all-attestation rule lets anyone
  who can append an attestation to a submission force rejection. No ordering
  or consensus is provided.
* **Replay of a whole certificate.** A nonce binds attestations to one
  attempt, but `verify_quorum` does not keep a used-nonce set and does not
  know your expected nonce unless you compare it. A captured valid
  certificate can be replayed within its TTL (at most `ttl` seconds) unless
  the caller enforces one-time nonce state. `verify_quorum` checks that all
  attestations agree with the certificate's nonce, not that the nonce is
  fresh or unused.
* **Clock trust.** Validity is checked against a caller-supplied `now_unix`
  (current host clock in the CLI). There is no trusted timestamp; clock skew
  or rollback changes what is accepted.
* **Policy trust.** The allow-list, `k`, `n`, and `ttl` are only as trustworthy
  as the pinned policy source. The embedded certificate policy is transport
  metadata. `qat-quorum --verify` without `--policy` trusts the embedded
  policy and is a demo convenience, not a trust anchor.
* **Identity, legal non-repudiation and governance.** No CA, no real-world
  identity binding, no ledger/audit trail, no coercion resistance, no
  revocation of a signer's authority beyond changing the pinned policy.
* **Enforcement.** Embedding `_meta.qat_cert` in a PCTC is a convention
  documented here; no production gate in `qat-cli`/`qat-scope` reads it yet,
  and nothing in this crate stops a caller from ignoring `report.valid`.

### Assumptions for the n=3, k=2 configuration

* At most one allowed signer is faulty/Byzantine, and the two honest signers
  are reachable and willing to sign the same decision.
* The three public keys are distinct and the verifier pins the intended
  policy (keys, `k`, `ttl`) out of band.
* Verifiers' clocks are roughly synchronized; the nonce is unique per attempt
  and checked by the caller; the decision hash identifies exactly one action.
* The verifier processes are actually independent (see above); otherwise
  `k=2` is a formality.

## Library API

```rust
use qat_quorum::{
    verify_quorum, Attestation, QuorumCertificate, QuorumPolicy, Verdict,
};

let nonce = "attempt-42";
let issued_at = 1_800_000_000;
let expires_at = issued_at + 300;

let mut attestations = Vec::new();
for (id, key) in &signing_keys {
    attestations.push(Attestation::sign(
        key, *id, &decision_hash, Verdict::Allow, nonce, issued_at, expires_at,
    ));
}
let cert = QuorumCertificate::new(decision_hash.clone(), nonce, pinned_policy.clone(), attestations);
let report = verify_quorum(&cert, &pinned_policy, now_unix);
if !report.valid {
    eprintln!("rejected: {:?}", report.violation_codes());
}
```

Other public items: `attestation_signing_bytes`, `attestation_payload`,
`verify_attestation_signature`, `public_key_hex`, `policy.policy_hash()`,
`policy.validate()`, `report.violation_codes()`, `report.has_code(code)`,
`demo_certificate(now)`, `demo_policy()`, `demo_decision()`,
`demo_decision_hash()`, `demo_signing_keys()`, and the `Violation` enum
(serde-tagged by `code`).

## Tests

`cargo test -p qat-quorum` — **29 tests, 0 failures**:

* `tests/quorum.rs` — 22 scenario tests for the n=3, k=2 policy: honest
  majority, 3-of-3/order independence, equivocator (alone, bundled, honest
  quorum without it), duplicate signer, deny majority, deny poisoning,
  expiry boundary, wrong nonce, wrong decision hash, unknown verifier (with
  and without `k` allows), tampering of every signed field, malformed
  signatures, policy pin mismatch, invalid policies (including shared keys),
  TTL exceeded, future/inverted windows, format, empty fields, JSON
  round-trip, report codes, and the built-in demo (including threshold-2
  subset and expiry).
* `tests/cli.rs` — 4 end-to-end binary tests: `--gen-demo --out` (stdout JSON
  == file, verify exit 0), tampered signature (exit 1 + JSON report),
  `--policy` pinning (mismatch rejected, matching accepted), expired cert
  (exit 1 + `attestation_expired`).
* `src/canonical.rs` — 2 unit tests for canonical JSON; `src/lib.rs` — 1
  doctest.

## Files

| path | purpose |
| --- | --- |
| `crates/qat-quorum/Cargo.toml` | crate manifest (lib + bin) |
| `crates/qat-quorum/src/lib.rs` | attestation, policy, certificate, verification, demo |
| `crates/qat-quorum/src/canonical.rs` | deterministic canonical JSON preimage |
| `crates/qat-quorum/src/main.rs` | `qat-quorum` CLI (`--gen-demo`, `--out`, `--verify`, `--policy`, `--now`) |
| `crates/qat-quorum/tests/quorum.rs` | fault-tolerance + exact-result tests |
| `crates/qat-quorum/tests/cli.rs` | binary end-to-end tests |
| `docs/QUORUM.md` | this document |
| `quorum-cert.json` | generated demo certificate snapshot (expires 3600 s after issuance; regenerate with `--gen-demo`) |
| `Cargo.toml` | `crates/qat-quorum` added to workspace members |
