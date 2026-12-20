# QAT Proof Spec — Sijill bundle `qat-sijill/1`

**Status:** describes the format implemented by `qat-cli` / `qat-ledger` and
verified in QAT Bench v0 QB-01/QB-02 (2026-12-20). It is a QATT-native format,
**not** Sigstore, in-toto, SCITT, COSE or a transparency log; no such
conformance is claimed. JSON Schema: [`schemas/sijill-proof.schema.json`](../schemas/sijill-proof.schema.json).

A *Sijill* (سِجِلّ, "register/record") proof is a portable, self-contained signed
snapshot of a ledger at a point in time. It is produced by
`qat replay [TARGET] --proof <path>` (a `.md`/`.markdown` extension renders a
human report; any other extension writes JSON) and verified offline by
`qat proof verify <path> --public-key <64-hex>`. An unpinned check is
self-consistency only.

- Exporter: `Ledger::export_sijill` / `write_sijill` in `crates/qat-ledger/src/sijill.rs`.
- Verifier: `qat proof verify` → `SijillBundle::verify_json` → `SijillBundle::verify`.
- Independent implementation helper: `record_preimage()` (public in `qat-ledger`)
  rebuilds exactly the bytes that were hashed and signed.

## 1. Top-level JSON object

The JSON form is the authoritative representation. A bundle has exactly these
fields (the Markdown rendering is a convenience view of the same data):

| Field | Type | Meaning |
|---|---|---|
| `format` | string | Constant `"qat-sijill/1"`. |
| `issued_at_us` | integer | Export time, Unix microseconds (UTC). Not covered by any external timestamp authority. |
| `ledger_public_key` | 64 lowercase hex chars | Ed25519 public key of the exporting ledger. |
| `snapshot` | object | The signed point-in-time snapshot (§2). |
| `bundle_hash` | 64 lowercase hex chars | BLAKE3-256 hex of the canonical bundle payload (§4). |
| `signature` | 128 lowercase hex chars | Ed25519 signature over the 32 raw BLAKE3 payload-digest bytes. |

There is **no private key** in a bundle: only the public key and signatures.
The ledger key lives separately under `$QAT_HOME/keys/ledger.ed25519`; the
QB-01/QB-02 graders read that file and assert neither the `secret_key` literal
nor the secret hex occurs in the proof text.

## 2. Snapshot

```
snapshot = {
  "as_of_us": <i64>,          // instant this snapshot describes (Unix us)
  "head": "<64 hex>" | "",    // id of the last included record, "" when empty
  "records": [<record>, ...], // ordered replay log of every included record
  "nodes": { "<id>": <node>, ... },
  "edges": { "<id>": <edge>, ... }
}
```

`records` is the authoritative replay log; `nodes` and `edges` are id-indexed
mirrors of the node/edge payloads that the verifier checks for exact equality.
`head` must equal the last record id. For a timestamp target, `as_of_us` is the
requested microsecond timestamp and only records with `created_at_us <= T` are
included; for a hash/prefix/head target, `as_of_us` is the head record's
timestamp (one record at sequence 124 in the QB-02 fixture for the
between-events timestamp anchor).

### Records

A record is a tagged JSON object:

```json
{"record_type": "node", "prev_hash": "<64 hex>", "node": { ...node... }}
{"record_type": "edge", "prev_hash": "<64 hex>", "edge": { ...edge... }}
```

Node payload fields:

| Field | Type | Notes |
|---|---|---|
| `id` | 64 hex | Equal to `blake3` (BLAKE3-256 of the canonical preimage). |
| `kind` | enum | `host`, `service`, `binary`, `symbol`, `vulnerability`, `exploit_chain`, `patch`, `decoy_node`, `syscall_event`, `skill_artifact`, `operator_decision`. |
| `label` | string | Human-readable label. |
| `attributes` | object | Arbitrary JSON attributes; canonically ordered when hashed. |
| `evidence` | `"observed"` \| `"inferred"` | Evidence class. |
| `parents` | array of 64-hex ids | Full ids of earlier nodes in the same chain. |
| `sequence` | integer | One-based position in the global chain. |
| `created_at_us` | integer | Unix microseconds; non-decreasing along the chain. |
| `blake3`, `sha256` | 64 hex | Digests of the canonical preimage. |
| `signature` | 128 hex | Ed25519 signature over the 32 raw BLAKE3 preimage-digest bytes. |
| `public_key` | 64 hex | Must equal the bundle's `ledger_public_key`. |

Edge payload fields: `id`, `from`, `to`, `relation`, `evidence`, `sequence`,
`created_at_us`, `blake3`, `sha256`, `signature`, `public_key` (same rules; `from`
and `to` must name earlier nodes in the same sequence).

## 3. Canonical preimage and per-record digests

Every record is hashed and signed over compact **canonical JSON**: UTF-8, no
whitespace, object keys sorted by Unicode code point at every nesting level,
arrays in their given order, numbers in the formatting produced by `serde_json`
(`1`, `1.5`, ...), strings escaped with the standard JSON escapes. The
canonical preimage is a single object:

- **Node:** `attributes`, `created_at_us`, `evidence`, `kind`, `label`,
  `parents`, `prev_hash`, `public_key`, `record_type` (`"node"`), `sequence`,
  `version` (`1`).
- **Edge:** `created_at_us`, `evidence`, `from`, `prev_hash`, `public_key`,
  `record_type` (`"edge"`), `relation`, `sequence`, `to`, `version` (`1`).

Then, for each record over `P = utf8(preimage)`:

```
id       = blake3_hex(P)                     // 32-byte BLAKE3-256, lowercase hex
blake3   = id
sha256   = sha256_hex(P)
signature = Ed25519.sign(ledger_key, blake3_digest_bytes(P))   // 64-byte signature
```

The signature is over the 32 raw digest bytes, not over the hex text. The
genesis `prev_hash` is 64 zero hex characters; each later `prev_hash` is the
previous record's `id`. `version` is record format version `1`.

## 4. Bundle hash and signature

The **bundle payload** is canonical JSON of the object containing exactly
`format`, `issued_at_us`, `ledger_public_key` and `snapshot` (the snapshot
includes the full record log and the id maps). It excludes `bundle_hash` and
`signature`.

```
payload      = canonical_json({"format", "issued_at_us", "ledger_public_key", "snapshot"})
bundle_hash  = blake3_hex(utf8(payload))
signature    = Ed25519.sign(ledger_key, blake3_digest_bytes(utf8(payload)))
```

`bundle_hash` is a hex string; the signature is computed over the 32 raw bytes
of the payload digest. `ledger_public_key` is used for both the per-record
signature check and the bundle signature check.

## 5. Verification algorithm (`SijillBundle::verify`)

`qat proof verify <path>` checks the bundle end to end **without touching the
ledger database, QAT_HOME or any private key**. A full pass is exit 0 with
`"ok": true` only when `--public-key <64-hex>` matches. Without a pin, a
self-consistent bundle exits 2 with `"ok": false` and `"trust": "unpinned"`.
An invalid bundle or a pin mismatch exits 1 with `{"ok": false, "error": ...}`.
The checks, in implementation order, are:

1. `format == "qat-sijill/1"`; `ledger_public_key` is 64 lowercase hex.
2. For every record in `snapshot.records` (`verify_record_sequence`):
   - sequence is contiguous from 1 and equals its position;
   - `id` is 64 lowercase hex, equals `blake3`, ids are unique;
   - `prev_hash` links to the previous record id (genesis for the first);
   - `public_key` equals the bundle's `ledger_public_key`;
   - timestamps do not go backwards;
   - recomputing the canonical preimage gives `id`/`blake3` and `sha256`;
   - the Ed25519 signature verifies over the 32-byte BLAKE3 digest;
   - every node parent is an earlier node; every edge `from`/`to` is an earlier
     node; no duplicate parent.
3. `snapshot.nodes` and `snapshot.edges` exactly mirror the records.
4. `snapshot.head` equals the last record id (or `""` when empty); `as_of_us`
   is not earlier than the newest included record timestamp.
5. Recompute `bundle_hash` and the Ed25519 bundle signature from the canonical
   payload; both must verify with `ledger_public_key`.

`SijillBundle::verify_json` / `verify` check internal consistency and **trust the
public key embedded in the bundle**. A self-consistent bundle signed by any key
therefore passes that library check. That is not a full pass.

`qat proof verify` reports the two results separately:

- Exit `0`, `"ok": true`, `"trust": "pinned"`, `"identity_verified": true` only
  when `--public-key <64-hex>` (alias `--pin-key`) matches the bundle key and
  the bundle verifies.
- Exit `2`, `"ok": false`, `"self_consistent": true`, `"trust": "unpinned"`
  when the bundle is internally consistent and no key was pinned. This is not
  a full pass.
- Exit `1`, `"ok": false` when the bundle is invalid or signed by a different
  key than the pin.

`qat dossier` and `qat escrow check` require `--public-key`. Escrow refuses
`--allow-embedded-key`. The GitHub Action requires a `public-key` input and
treats only a pinned CLI pass as verified.

Library callers that need an identity check must use
`SijillBundle::verify_with_public_key`. The QB-01/QB-02 checks pin the emitting
ledger's `public_key` from `$QAT_HOME/keys/ledger.ed25519`, not the key copied
out of the proof.

## 6. What tampering breaks (and what it does not)

- Any covered byte change to a record, label, attribute, parent, edge endpoint
  or timestamp breaks that record's canonical preimage → `id`/`blake3`/`sha256`
  and/or signature, and the sequence/chain checks then localise it by position.
  QB-01 applies three such edits (label character at position 7, `role`
  attribute at 42, parent hash at 150) and `qat proof verify` rejects the
  modified proof.
- Changing a snapshot field, the record log, `snapshot.nodes`/`edges` map or
  `snapshot.head` without recomputing hashes breaks the mirror/head checks, a
  record digest, or the bundle hash/signature. A one-character label edit in the
  QB-02 proof is rejected.
- Canonicalisation is covered, not the on-disk whitespace of the proof file:
  re-indenting or re-ordering JSON keys does not change the canonical payload.
  This is intentional (JSON is a carrier; the canonical bytes are what is
  signed).
- `issued_at_us` is covered by the bundle signature but no external time
  authority attests it; it is the exporter's clock. `as_of_us` is covered as
  part of the snapshot.
- Verification does not fetch anything and cannot detect a signer that was
  compromised before export. The bundle exposes its snapshot content to anyone
  holding it; it is not encrypted. It provides no revocation, freshness or
  transparency-log inclusion proof.

## 7. Recorded test vector

The QAT Bench v0 run contains a 300-record proof exported from the clean ledger
before any tampering:

- Path: [`bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof)
- SHA-256 of the proof file: `3b0972f61636b16a89276ed6eff71892dd08ded38773f9e5ec300c29095ab9c2`
- Contents: 300 records, 250 nodes, 50 edges; `format` `qat-sijill/1`;
  `bundle_hash` and `ledger_public_key` are in the file.
- Verify with `qat proof verify <path> --public-key <64-hex>`, using the
  ledger public key recorded in the trial's raw evidence. The proof was
  produced with the per-QAT_HOME key of that trial. An unpinned check of the
  same file is self-consistency only.
- A tampered copy (same three semantic edits) is stored beside it as
  `tampered-proof.qat-proof` and is rejected; the QB-02 artifacts contain the
  timestamp-anchor proof and its one-character-tampered copy.

## 8. Versioning

`format` is the version marker (`qat-sijill/1`). A change to fields,
canonicalisation or cryptographic construction must bump the marker and the
JSON schema `$id`, and must invalidate old comparisons until re-verified.
`schemas/sijill-proof.schema.json` is a JSON Schema 2020-12 description of this
document; the stdlib structural validator used in tests covers the keywords it
uses, not the full 2020-12 metaschema (see [`STANDARDS.md`](STANDARDS.md)).

**Redacted projections are not Sijill proofs.** `qat proof redact` writes a
separate `qat.redacted-proof/1` document that replaces selected original values
with salted BLAKE3 commitments; the original signature covers the original
proof only and never the projection. See [PRIVACY.md](PRIVACY.md) for the exact
format, verifier recipe and non-guarantees.
