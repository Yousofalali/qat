# Privacy: redacted proof projections and hardware-attestation honesty

**Applies to:** QAT v2.2.0 (`qat proof redact`, `qat proof verify-redacted`,
`qat doctor`).

This page states exactly what the redaction tooling and the doctor hardware
report prove, and what they do not. Two rules drive the design:

1. **A signed record cannot be edited without breaking its signature.** QAT
   never claims a modified proof is still signed by the ledger.
2. **Presence is not attestation.** A host having a TPM does not mean QAT's
   signing key is in it, and QAT never claims hardware attestation it did not
   perform.

---

## 1. Why redaction is a separate projection, not an edited proof

A Sijill `.qat-proof` is a canonical JSON payload signed with Ed25519, plus a
BLAKE3 hash chain: each record carries `blake3`, `sha256` and `signature`
covered by `bundle_hash` and the bundle signature. Changing any covered value
invalidates the record hashes, the chain and the signature. "Redacting" a
signed proof in place and keeping its signature valid is cryptographically
impossible without invalidating the evidence.

`qat proof redact` therefore writes a **separate** `qat.redacted-proof/2`
document: a *redacted projection* of an original proof. The original file is
not modified and not erased. The Ed25519 signature and BLAKE3 chain are
verified on the **original**; they never cover the redacted projection.
Holder salts are written beside the projection and are not part of the public
document.

## 2. Commands

```text
qat proof redact --proof <IN.qat-proof> --out <OUT.redacted.json>
                 [--fields <SELECTOR>[,<SELECTOR>...]]...
                 [--reveal <SELECTOR>[,<SELECTOR>...]]...

qat proof verify-redacted <OUT.redacted.json>
                 [--original <IN.qat-proof>]
                 [--public-key <LEDGER_HEX>]
```

* `redact` first verifies the input proof end to end. An invalid original is
  refused and nothing is written. It then writes the projection and prints a
  JSON summary (counts, original head/key/bundle hash/proof SHA-256, and the
  exact verify command).
* `verify-redacted` prints a `qat.redacted-proof-verify/1` JSON report and
  exits `0` only when `ok == true`. A pass requires both `--original` and
  `--public-key`. Omitting either is `rejected`; see §4.
* `--public-key` pins the ledger Ed25519 key. Signature verification of the
  original must use that key. A matching key string without `--original` is
  not a pass.

### Field selectors

`--fields` accepts repeatable and/or comma-separated selectors in three forms:

| Form | Example | Meaning |
|---|---|---|
| RFC 6901 JSON Pointer | `/snapshot/records/0/node/label` | That exact value (use this for keys containing `.`). |
| Dotted path | `snapshot.records.0.node.label` | Same value; `.` separates object keys and array indices. |
| Bare object key name | `label`, `command` | **Every** object member with that key at any depth; the whole matched value is committed. |

What gets redacted:

* The selected values are replaced in the `projection` tree by
  `{"$qat_redacted": "<commitment>"}`.
* A selected container (for example
  `snapshot.records.0.node.attributes`) is committed as **one** value; its
  internal structure is not separately committed.
* **Mirror copies are redacted together.** Sijill duplicates each node/edge
  payload in `snapshot.records[*].node|edge` and in
  `snapshot.nodes|edges[id]`. Selecting either copy adds the equivalent path in
  the other (both appear in the manifest). Selecting `snapshot.records` or
  `snapshot.nodes`/`snapshot.edges` as a whole mirrors the corresponding other
  side as well.
* With **no `--fields`**, every leaf value in the proof is redacted
  (privacy-maximal default). Object keys and array lengths remain visible.
* `--reveal` takes the same selector forms:
  * for a redacted value, it adds an `openings` entry
    (`path`, `salt`, original `value`) and marks `revealed: true` in the
    manifest;
  * for an enclosing container, its whole subtree is kept **in the clear**
    (removed from the redaction set) — no opening is emitted for it;
  * revealing a path that lies **inside** a redacted container is an error.
    Redact the finer fields rather than their container.

`--fields` and `--reveal` are resolved against the original proof; a selector
that matches nothing is an error. There is no wildcard and no regex selector.

---

## 3. Document format exactness

Every document carries the fixed `notice`, the fixed `recipe` (checked by the
verifier) and this fixed commitment scheme:

```text
scheme      = qat-hide-commit/1 (the same scheme qat-zk uses for records)
salt        = 32 random bytes from the OS RNG (OsRng), lowercase hex (64 chars)
descriptor  = canonical_json({"path": <JSON Pointer>, "value": <original JSON value>})
commitment  = hex( BLAKE3( "qat-hide-commit/1/field" || 0x00 || salt[32]
                           || 0x00 || descriptor_utf8 ) )
```

`canonical_json` is compact UTF-8 JSON with object keys sorted by code point
and numbers rendered by `serde_json` — the same canonical form `qat-ledger`
uses. The descriptor binds the commitment to the **path** and to the JSON
**value** (including its type), so a commitment cannot be moved to another
path or reinterpreted as another type.

`redactions[]` entries: `path`, `commitment`, `value_type`
(`null|boolean|number|string|array|object`), `revealed`, and `salt` only when
`revealed` is true. A hidden redaction omits the salt. The holder keeps every
salt in the sibling salts file.

`openings[]` entries: `path`, `salt`, `value` (the original value).

The `original` block references the signed source:

| Field | Meaning |
|---|---|
| `format` | Original proof format, `qat-sijill/1`. |
| `head` | Original `snapshot.head` (record id). Empty when that head id is hidden, because the head is a record hash. |
| `ledger_public_key` | Original ledger Ed25519 public key (hex). |
| `bundle_hash` | Original BLAKE3 hash of the canonical signed payload. Empty while any field stays hidden: the hash would confirm a guess of the hidden field. |
| `issued_at_us` | Original export timestamp. |
| `record_count` | Number of original records. |
| `proof_sha256` | SHA-256 of the **exact original proof file bytes**. Empty while any field stays hidden, for the same reason as `bundle_hash`. |

`projection` is the original proof JSON with exactly the listed redaction paths
replaced by `{"$qat_redacted": "<commitment>"}`. When any field stays hidden,
`bundle_hash` and `signature` in the projection are blank, and
`snapshot.nodes` / `snapshot.edges` are committed as whole maps because their
keys are record ids. A verifier who has the original still checks those
commitments with the holder salts. A verifier who has only the projection
cannot.

The document also carries `format`, `kind: redacted-projection`,
`verifier: qat-redact/1`, `created_at_us`, `notice` and `recipe`.

---

## 4. What verification actually proves

`qat proof verify-redacted` recomputes; it does not trust the issuer.

**Always checked (no `--original` needed):**

1. Schema, fixed notice/recipe/verifier string, commitment scheme description.
2. Every redaction path is a unique JSON Pointer with no redaction nested in
   another; the commitment is 64 lowercase hex; a revealed redaction carries
   its salt and a hidden redaction does not; `value_type` is known.
3. The projection value at each redaction path is exactly the
   `{"$qat_redacted": commitment}` marker.
4. Every opening has a matching `revealed: true` redaction and the same salt;
   recomputing `commitment` from `(path, salt, value)` equals the manifest
   commitment; every revealed redaction has exactly one opening and every
   hidden one has none.
5. Unredacted copies of `format`, `issued_at_us`, `ledger_public_key`,
   `bundle_hash` and `snapshot.head` in `projection` agree with the `original`
   block.
6. If `--public-key` is given, it equals the ledger key named in the document.

**Additional checks with `--original <proof>`:**

7. The original proof passes full offline verification: BLAKE3 record chain,
   every record signature and the bundle Ed25519 signature. If `--public-key`
   is given, the original must be signed by exactly that key.
8. When `original.proof_sha256` is present, SHA-256 of the exact `--original`
   bytes equals it. The original's format, ledger key, `issued_at_us` and
   record count equal the `original` block. Head and bundle hash are compared
   when the document still publishes them.
9. For every redaction, the commitment recomputed from the **original** value
   at that path equals the manifest commitment. The salt comes from the
   opening when the field is revealed, and from the holder salts file when it
   is hidden. Without that salt a hidden commitment is not checked, and the
   result is rejected. The original value's type equals `value_type`, and
   every revealed `opening` value equals the original value.
10. Rebuilding from the original — replacing exactly the listed redaction
    paths with their markers — equals `projection` exactly. This binds every
    unredacted value (and the absence of extra content) to the signed original.

**Verdicts**

| `verdict` | `ok` | `anchored` | Meaning |
|---|---|---|---|
| `verified-against-original` | true | true | Steps 1–10 passed, `--original` was supplied, and `--public-key` pinned the ledger key. |
| `rejected` | false | false | At least one check failed, or `--original` was omitted, or `--public-key` was omitted. Internal consistency alone is not a pass. `errors` lists each failure. |

A missing `--original` or a missing `--public-key` is `rejected` with `ok: false`. The previous `self-consistent-only` verdict is no longer a successful result.

`signature_verification` is `performed-on-original` when `--original` was
supplied (whether or not it passed), otherwise `not-performed`. `anchored` is
true only for `verified-against-original`.

**Trust model.** The verifier trusts the original `.qat-proof` (and the pinned
key, if given) — and nothing else. The redactor's metadata, commitments and
openings are all recomputed. Without the original, the verifier explicitly
cannot tell whether the unredacted projection or the commitments came from any
signed proof; that is why the result is `rejected`.

**Freshness, completeness and identity** carry the same limits as
`qat proof verify`: a valid signed snapshot is not proof that nothing was
omitted, and identity requires pinning the ledger key out of band.

---

## 5. What it does NOT guarantee

* **The redacted projection is not signed.** The original Ed25519 signature
  does not cover it. Do not pass the projection to `qat proof verify` expecting
  a valid proof; it is a different format and is rejected there. Only the
  **original** retains signature validity.
* **No encryption, no zero knowledge.** Commitments are salted BLAKE3 hashes,
  not ciphertext. A hidden salt is not in the public document, so a reader
  who sees only the projection cannot confirm a guess of a low-entropy value
  by hashing candidates. Publishing the salts file destroys that hiding.
  This is not a zero-knowledge proof: a verifier who lacks the original
  cannot confirm that a hidden commitment belongs to the signed proof, and
  the document does not prove any statement about the hidden records.
* **Hiding covers the selected field and the bindings that would reopen it.**
  If any field of a record stays hidden, that record's `id`, `blake3`,
  `sha256` and `signature` are committed, the `snapshot.nodes` and
  `snapshot.edges` maps are committed because their keys are record ids, and
  a later `prev_hash` or `snapshot.head` that repeats a hidden id is
  committed. Object keys and array lengths outside those maps, record count,
  timestamps, and `value_type` stay visible. A copy of the same secret
  outside the selected paths and these bindings stays visible. Review the
  output and its `redactions` manifest before sharing.
* **No semantic redaction.** QAT does not detect secrets, infer that another
  field reveals the same fact, or scrub free-form text for PII. A label such as
  `"token=secret"` stays visible unless you select it.
* **The original is untouched.** Redaction does not delete, encrypt or revoke
  the original proof. Anyone with the original still sees everything; erase or
  protect it separately. `proof_sha256` binds the exact original bytes, so a
  pretty-printed or re-saved original fails the SHA-256 check (fail closed).
* **No re-signing and no issuer attestation of the projection.** An owner may
  sign the projection separately with their own key, but QAT v2.2.0 does not do
  that, and that signature would attest the projection, not the ledger's
  original evidence. `qat-zk` is a separate, record-level compliance-receipt
  tool; it is also commitment-based, not zero-knowledge.
* **No DLP, retention, secure-deletion or access-control guarantee.** This is
  a selective-disclosure artifact generator, not a data-loss-prevention suite.
* **No guarantee about what others can infer** from metadata and correlations
  (timestamps, graph shape, record count, the fact that a field exists).

If a field's value space is small, do not rely on its commitment for secrecy.

---

## 6. `qat doctor`: TPM presence and hardware-attestation honesty

`qat doctor` reports what it observed, and no more:

* `tpm`: `ready | present | absent | unknown`.
  * On Windows it runs `tpmtool getdeviceinformation` (bounded by a 4-second
    timeout) and parses `TPM Present`, `TPM Ready`, `Is Initialized`,
    `Ready For Storage`, `Ready For Attestation`, `TpmEnabled`/`TpmActivated`,
    and related fields. If that is inconclusive or reports `present` without a
    readiness signal it also tries PowerShell `Get-Tpm` (4-second timeout;
    usually requires an elevated shell).
  * `ready` requires an explicit readiness signal (e.g. `TPM Present: True`
    plus `Ready For Attestation: True` / `Is Initialized: True` / `TpmReady:
    True`); `present` means present but not confirmed ready; `absent` means the
    probe explicitly reported no TPM; everything else (tool missing, timeout,
    access denied, unparseable output, non-Windows) is `unknown`.
  * `attestation.tpm.raw_presence` prints the raw presence/readiness lines
    from the winning probe (not a paraphrase), and `sources` records each
    probe's tool, exit code, timeout and parsed-field count.
* `signing_key`: **`software-ed25519 (not hardware-bound)`**. `qat-ledger`
  loads an Ed25519 seed from a plain JSON key file under the QAT home
  (`keys/ledger.ed25519`, or the documented sibling compatibility path) or
  uses an ephemeral in-memory key. On Unix the file is created `0600` and a
  group- or other-accessible key is refused on load. It is **not** created
  in, wrapped by, or bound to a TPM, CNG key handle, or DPAPI blob. The
  report includes `hardware_bound: false` and the resolved key path.
* `hardware_attestation`: `{"performed": false, "status": "not_performed"}`.
  No TPM quote is requested, no remote-attestation statement is verified, and
  no key is attested as hardware-bound. Doctor reports this explicitly on
  every run.
* `windows_key_store` (Windows only): whether the CNG platform key-storage
  provider (`Microsoft Platform Crypto Provider`) and software provider are
  registered (from the registry provider list), and whether user-scope DPAPI
  completes a throwaway protect/unprotect round trip. These are **host
  capabilities, not attestation**, and the signing key does not use them.

JSON keys (`qat doctor --json`): top-level `tpm` (state string) and
`signing_key` (label string), plus the detailed `attestation` object
(`attestation.tpm.{state,present,ready,detector,detail,raw_presence,sources}`,
`attestation.signing_key`, `attestation.hardware_attestation`,
`attestation.windows_key_store`). Text output shows the same facts under
`HARDWARE`. A non-ready TPM is an optional `WARN` check and does not change
the doctor exit status.

**Limits of this reporting.** TPM presence/readiness is what Windows tools
say; it is not an attestation that the TPM is genuine, healthy, or used by
QAT. A registered Platform Crypto Provider does not mean a usable TPM-backed
key exists. `Get-Tpm` output often requires administrator rights. On
non-Windows platforms no TPM probe is run and the state is `unknown`.

---

## 7. Quick reference

```text
# Redact one field and its node-index mirror; reveal nothing.
qat proof redact --proof session.qat-proof --out session.redacted.json \
  --fields snapshot.records.0.node.attributes.note

# Commit every leaf, but open the record label for disclosure.
qat proof redact --proof session.qat-proof --out session.open.json \
  --reveal snapshot.records.0.node.label

# Verify against the signed original (recommended; pin the key for identity).
qat proof verify-redacted session.open.json --original session.qat-proof \
  --public-key <64-hex-ledger-key>

# Without the original or the pinned key: rejected, exit 1.
qat proof verify-redacted session.open.json
```

See also: [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) for the Sijill format,
[ZK_STATUS.md](ZK_STATUS.md) for the separate commitment-based compliance
receipts and why QAT does not call them zero-knowledge,
[THREAT_MODEL.md](THREAT_MODEL.md), and [FAQ.md](FAQ.md).
