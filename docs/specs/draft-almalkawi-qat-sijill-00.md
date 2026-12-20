# Sijill Proof Wire Format — `qat-sijill/1`

**Status:** Draft — not an IETF submission · **Author:** Yousof Almalkawi, STEADYWORK · **Date:** 2026-12-20 · **Version:** draft-00
**Format:** `qat-sijill/1` · **Describes:** QAT v1.2.0 (`qat-ledger`, `qat-verify-wasm`) · **Vectors:** [fixtures](../../crates/qat-verify-wasm/tests/fixtures/), [tamper tests](../../crates/qat-verify-wasm/tests/tamper.rs)

> **v2.2.0 note (2026-12-20).** This draft describes the `qat-sijill/1` wire format as implemented in the v1.2.0 tree; the format is unchanged in v2.2.0. Two capabilities this draft correctly says do not exist at v1.2.0 have since shipped in the CLI, *outside* the wire format: `qat proof verify --public-key` (v2.0.0) and `qat proof redact` / `qat proof verify-redacted` (v2.2.0), which write a **separate** `qat.redacted-proof/1` projection (salted BLAKE3 commitments, optional openings; not signed, not encryption). The `qat-sijill/1` bundle itself still has no redaction extension, no encryption and no revocation/freshness field. See [PRIVACY.md](../PRIVACY.md) and the §8 notes below.

**Abstract.** A `.qat-proof` file is a self-contained, signed snapshot of a QAT ledger (a *Sijill*). This document specifies its JSON wire format, canonical JSON and preimage construction, BLAKE3/SHA-256 content addressing, Ed25519 signatures, and the verification algorithm.

## 1. Introduction and Scope
A `.qat-proof` file is a Sijill (*سِجِلّ*, "register/record") proof: a portable, self-contained, signed point-in-time snapshot of a QAT ledger. It carries the complete ordered replay log, id-indexed node and edge mirrors, the exporting ledger's Ed25519 public key, and two levels of signatures (per-record and per-bundle).

This document is the formal wire specification for format version `qat-sijill/1`. It defines the JSON structure (§3), canonical JSON and preimages (§3.4), hashing and chain construction (§4), signatures (§5), the verification algorithm and tamper localisation (§6), and conformance vectors (§7). It does not define the ledger database, exporter CLI/UX, local key storage, escrow/wargame grading, or the JSON Schema. The schema at [`schemas/sijill-proof.schema.json`](../../schemas/sijill-proof.schema.json) is informative; the runtime parser is described in §3.1.

The format is QATT-native. It is **not** Sigstore, in-toto, SCITT, COSE, or a transparency log, and no conformance to those is claimed.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in [RFC2119] and [RFC8174]. This draft describes the implementation in the v1.2.0 source tree; the source files in §10 are authoritative for details this prose omits. This document sets no maximum input size, record count, or JSON depth; implementations SHOULD bound parse/verification resources for untrusted inputs.

## 2. Terminology
- **Proof / bundle** — a `.qat-proof` JSON document of the shape in §3; equivalently a `SijillBundle`. The two terms are used interchangeably.
- **Record** — one entry of `snapshot.records`: a tagged object carrying `record_type` (`node` or `edge`), `prev_hash`, and exactly one payload (`node` or `edge`, §3.2). Records form a totally ordered hash chain.
- **Node** — a record whose payload is a `node`: a host, service, binary, symbol, vulnerability, exploit chain, patch, decoy, syscall event, skill artifact, or operator decision. It has a `kind`, `label`, `attributes`, `evidence`, and `parents`.
- **Edge** — a record whose payload is an `edge`: a directed, typed relation `from` → `to` over earlier nodes (§3.2).
- **Decision** — a node whose `kind` is `operator_decision`: a signed operator allow/deny decision. It is a node kind, not a separate record type. Attribute names used by decision producers (for example `verdict` in [sample.qat-proof](../wasm/sample.qat-proof)) are application data and are not fixed by this wire format.
- **Evidence class** — the required `evidence` string on every node and edge: `observed` (a fact recorded at a boundary, e.g. a mediated tool result or signed decision) or `inferred` (a hypothesis, correlation, or model claim). It is a writer-declared class that the signature binds but cannot independently prove ([AGENT_FLIGHT_RECORDER.md](../AGENT_FLIGHT_RECORDER.md)).
- **Snapshot** — the object holding `as_of_us`, `head`, `records`, `nodes`, and `edges` (§3.2).
- **Content id and preimage** — the content id is the lowercase 64-hex BLAKE3-256 digest of a record's canonical preimage (equal to `id` and `blake3`, §4.1); the preimage is the canonical JSON byte string that is hashed and signed for one record or for the bundle payload (§3.4, §4).
- **Head and genesis hash** — `snapshot.head` is the content id of the last record, or `""` for an empty snapshot; the genesis hash is 64 lowercase zero hex characters, the `prev_hash` of the first record (`model.rs:17`).
- **Verifier** — any implementation of §6 that emits `qat-verify-report/1` (§6.3, §7.1).

## 3. Wire Format
### 3.1 JSON document and top-level object
A proof MUST be a single UTF-8 JSON object conforming to [RFC8259]. The verifier rejects invalid UTF-8 before parsing (`main.rs:115-125`); the reference parser (`serde_json` into the typed model, `model.rs:280-295`; `verify.rs:50-58`) rejects a leading UTF-8 BOM, trailing data, duplicate fields of a struct, missing required fields, wrong value types, and unknown enum variants; it **ignores unknown object members**, and both verifiers rely on that behaviour (`tamper.rs:590-737`, `differential.rs:650-715`). Whitespace and member order are not significant. The JSON Schema uses `additionalProperties: false` and is therefore stricter than the runtime parser; use the parser rules in this section for conformance.

The top-level object has these six required members (order irrelevant; `model.rs:280-295`):

| Member | Type | Meaning |
|---|---|---|
| `format` | string | MUST be `"qat-sijill/1"`. |
| `issued_at_us` | integer (i64) | Export time in Unix microseconds, from the exporter's clock. Self-asserted; covered by the bundle signature. |
| `ledger_public_key` | string | 32-byte Ed25519 public key as 64 lowercase hex characters. |
| `snapshot` | object | The signed point-in-time snapshot (§3.2). |
| `bundle_hash` | string | 64 lowercase hex: BLAKE3-256 of the canonical bundle payload (§4.3). |
| `signature` | string | 128 lowercase hex: Ed25519 signature over the raw 32-byte BLAKE3 payload digest (§5). |

No private key, seed, or secret material is part of the format. `ledger_public_key` and every record's `public_key` MUST be 64 lowercase hex characters (`is_hash_hex`, `canonical.rs:196-202`).

### 3.2 Snapshot, records, nodes, and edges
`snapshot` has these five required members (`model.rs:242-255`):

| Member | Type | Meaning |
|---|---|---|
| `as_of_us` | integer (i64) | Instant the snapshot describes, Unix microseconds. |
| `head` | string | Id of the last included record; `""` when `records` is empty. |
| `records` | array of record | Ordered replay log; the authoritative content. |
| `nodes` | object (id → node) | Mirror of all node records, keyed by content id; MUST equal the derived map exactly. |
| `edges` | object (id → edge) | Mirror of all edge records, keyed by content id; MUST equal the derived map exactly. |

`records` is ordered by its one-based `sequence`; a record at position *i* MUST have `sequence` *i*. Arrays (`records`, `parents`) are ordered; JSON object member order (including within `nodes` and `edges`) is not significant and is not signed. `parents` order is hashed, so it is significant.

A record is internally tagged by `record_type` (`model.rs:144-166`):

```json
{"record_type": "node", "prev_hash": "<64 lower hex>", "node": { "...node payload..." }}
{"record_type": "edge", "prev_hash": "<64 lower hex>", "edge": { "...edge payload..." }}
```

`prev_hash` is the previous record's `id`; the first record uses the genesis hash. A `node` record MUST carry `node` and an `edge` record MUST carry `edge`.

**Node payload** — 12 required members (`model.rs:88-115`): `id` (64 lower hex), `kind` (string enum), `label` (string), `attributes` (object of string keys to arbitrary JSON values), `evidence` (`observed` or `inferred`), `parents` (array of 64-lower-hex ids), `sequence` (integer, u64), `created_at_us` (integer, i64), `blake3` (64 lower hex), `sha256` (64 lower hex), `signature` (128 lower hex), `public_key` (64 lower hex).

**Edge payload** — 11 required members (`model.rs:117-142`): `id`, `from`, `to`, `relation` (arbitrary string), `evidence`, `sequence`, `created_at_us`, `blake3`, `sha256`, `signature`, `public_key` — same types and rules as the correspondingly named node members.

`kind` is one of exactly eleven `snake_case` values (`model.rs:41-85`): `host`, `service`, `binary`, `symbol`, `vulnerability`, `exploit_chain`, `patch`, `decoy_node`, `syscall_event`, `skill_artifact`, `operator_decision`. `evidence` is exactly `observed` or `inferred` (`model.rs:22-39`).

### 3.3 Ordering and structural requirements
- `sequence` MUST equal the record's one-based position in `records`; `id`s MUST be unique, 64 lowercase hex, and `blake3` MUST equal `id`; for record *i* > 1 `prev_hash` MUST equal record *i*−1's `id`, and for *i* = 1 the genesis hash.
- `public_key` MUST equal `ledger_public_key`; `created_at_us` MUST NOT decrease along the replay log; `as_of_us` MUST be greater than or equal to the newest included record's `created_at_us` (when non-empty); `head` MUST equal the last record's `id`, or `""` when `records` is empty.
- Every node `parent` MUST be a 64-lower-hex id of a node appearing **earlier** in `records`; a `parents` array MUST NOT contain duplicates. Every edge `from` and `to` MUST be a 64-lower-hex id of an earlier node. A node cannot be its own parent.
- `snapshot.nodes` and `snapshot.edges` MUST be exactly the id-keyed maps derived from the records (same ids, same payload values; no missing or extra entries). They are mirrors, not an independent source of truth.
- An empty snapshot (`records: []`, both maps `{}`, `head: ""`) is valid when the bundle is correctly sealed.

### 3.4 Canonical JSON
Canonical JSON is used only to build preimages; it is not the on-disk formatting of the proof file. It is produced by `canonical_json` (`canonical.rs:51-109`, mirrored byte-for-byte by `crates/qat-ledger/src/canonical.rs:37-95`). An implementation MUST apply these rules:

1. Encode as UTF-8 with no BOM and no trailing newline, and emit compact JSON: no whitespace; member separator `,`; name/value separator `:`.
2. Sort object members ascending by Unicode code point at **every** nesting level (Rust `String::cmp`; for valid UTF-8 this is UTF-8 byte order). This applies to `attributes` and any nested object.
3. Preserve array order; canonicalise each element recursively.
4. Emit `null`, `true`, `false` literally. Emit numbers with `serde_json::Number::to_string()` — for example `1` and `1.5`; non-integer formatting follows `serde_json` (shortest round-trip) and MUST be reproduced exactly.
5. Escape strings as follows: `"` → `\"`, `\` → `\\`, U+0008 → `\b`, U+0009 → `\t`, U+000A → `\n`, U+000C → `\f`, U+000D → `\r`; any other code point in U+0000–U+001F → `\u00xx` with lowercase hex. Emit every other Unicode scalar value literally as UTF-8. Do not escape `/` and do not use `\u` escapes for non-ASCII text.
6. Do not normalise Unicode (no NFC/NFD) or alter numbers/strings in any other way; the code-point sequence is part of the signed data.

Test vector (`canonical.rs:269-287`): input `{"z":1,"a":{"y":[3,{"b":2,"a":1}],"x":"line\nbreak"}}` canonicalises to `{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}`; the string `quote" slash\ tab\t ctrl\u0001 unicodeé` becomes `"quote\" slash\\ tab\t ctrl\u0001 unicodeé"`.

## 4. Hashing
Let `B(x)` be BLAKE3-256 of byte string *x* and `S(x)` be SHA-256 of *x* ([BLAKE3], [FIPS180-4]); digest fields carry `hex()` lowercase. The reference digest vectors are `B("abc") = 6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85` and `S("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` (`canonical.rs:364-378`).

There is no prefix, length prefix, or domain-separation tag: the bytes hashed are exactly the UTF-8 encoding of the canonical JSON preimage. Separation between record preimages and the bundle payload is structural (their member sets differ), not a domain string.

### 4.1 Record preimage and content ids
The **node preimage** is the canonical JSON of an object with exactly these 11 members (`canonical.rs:127-161`): `attributes`, `created_at_us`, `evidence`, `kind`, `label`, `parents`, `prev_hash`, `public_key`, `record_type` (`"node"`), `sequence`, `version` (`1`).

The **edge preimage** has exactly these 10 members (`canonical.rs:162-177`): `created_at_us`, `evidence`, `from`, `prev_hash`, `public_key`, `record_type` (`"edge"`), `relation`, `sequence`, `to`, `version` (`1`).

`attributes` is the node's attribute object; `parents` is the record's array in order; `version` is `BODY_VERSION = 1` (`model.rs:19`). The derived fields `id`, `blake3`, `sha256`, and `signature` are **not** in the preimage. For a record with preimage bytes `P`:

```
id        = hex(B(P))          // MUST equal blake3
blake3    = id
sha256    = hex(S(P))
signature = Ed25519.sign(record.public_key, B(P))   // over the 32 raw digest bytes (§5)
```

### 4.2 Chain links, parent DAG, and head
Each record's `prev_hash` is inside its preimage, so it is covered by that record's id, `blake3`, `sha256`, and signature. Record *i*'s `prev_hash` MUST equal record *i*−1's `id`; record 1's MUST be the genesis hash. `head` MUST equal the last record's `id` or `""` for an empty log. `sequence` numbers MUST be contiguous from 1 and equal the record's array position.

The parent DAG is validated incrementally over `records` in order: a node's `parents` may reference only nodes already seen (ids registered as earlier node records), with no duplicates; an edge's `from` and `to` may reference only earlier node ids. A `parent`/`from`/`to` that is malformed or not an earlier node is a verification failure. Node ids are registered after their own parents are checked, so self-reference and forward references fail.

### 4.3 Bundle payload and bundle hash
The **bundle payload** is the canonical JSON of the object with exactly four members (`canonical.rs:21-45`; `crates/qat-ledger/src/sijill.rs:67-112`): `format`, `issued_at_us`, `ledger_public_key`, `snapshot`. It excludes `bundle_hash` and `signature`; it includes the complete snapshot (record log and both mirrors). It is rebuilt from the parsed typed fields, so unknown JSON members and on-disk whitespace/key order are not covered. Consequently re-indenting, reordering members, or adding ignored fields leaves a valid proof valid (`tamper.rs:590-619`), while no security decision may depend on an unknown member.

```
payload     = canonical_json({"format", "issued_at_us", "ledger_public_key", "snapshot"})
bundle_hash = hex(B(utf8(payload)))
signature   = Ed25519.sign(ledger_private_key, B(utf8(payload)))   // raw 32-byte digest
```

There is no SHA-256 bundle field. Digests are unkeyed; both signature levels use the same embedded ledger key.

## 5. Signatures
Signatures are Ed25519 as specified in [RFC8032]. The signed message is always the **32 raw bytes** of a BLAKE3-256 digest — never its hex text and never the preimage bytes.

- **Record signature** — `record.signature`, 128 lowercase hex chars (64 bytes), is an Ed25519 signature over `B(P_record)` under `record.public_key`. `record.public_key` MUST equal `ledger_public_key` (checked separately, §6.2).
- **Bundle signature** — top-level `signature`, 128 lowercase hex chars, is an Ed25519 signature over `B(utf8(payload))` under `ledger_public_key`.
- **Public key encoding** — the 32-byte raw Ed25519 verifying key encoded as 64 lowercase hex characters. `ledger_public_key` and every record `public_key` use this encoding; there is no PEM, DER, or multicodec framing. The proof carries no private key or seed.
- **Verification** — decode the hex; the public key MUST be exactly 32 bytes and decode to a valid Ed25519 point; the signature MUST be exactly 64 bytes; verify with `verify_strict` (cofactorless equation), which rejects malleable and small-order signatures (`canonical.rs:204-229`). Reference failure reasons include `public_key is not valid hex`, `public_key must be 32 bytes`, `public_key is not a valid Ed25519 point`, `signature is not valid hex`, `signature must be 64 bytes`, and `Ed25519 signature does not verify`.

The envelope-level `ledger_public_key` check verifies only 64-lowercase-hex syntax; an invalid curve point surfaces when signatures are checked. Signature verification with the embedded key proves possession of the corresponding private key, not who owns it (§8). **Case note:** the reference writer emits lowercase signature hex and the schema requires it, but the reference verifier's `hex::decode` accepts either case for the two signature fields (signatures are not part of any preimage); digest fields and `ledger_public_key` are compared as lowercase strings.

## 6. Verification Algorithm
### 6.1 Stages and verdicts
The verifier accepts the bytes of one proof file. Decode UTF-8, parse JSON into the typed model (§3.1), then run the checks below **in order without short-circuiting**. Any parse/shape error yields verdict `error`. If the document parses but at least one check fails, the verdict is `invalid`; if every check passes, `valid`. `ok` is true only for `valid`.

Verdicts: `error` when parsing/shape fails (`issues[0]` is the parse diagnostic, starting `record codec error: `; `checks`, `records`, `flagged_records`, and `snapshot` are empty/null); `invalid` when the bundle parses but at least one check fails (`issues` is the ordered diagnostic list and `error` is `sijill proof verification failed: ` + the issues joined with `"; "`); `valid` when every check passes (`issues` empty, `error` null).

The wasm CLI (`qat_verify`, `main.rs:115-143`) exits `0` only for `valid` and `1` otherwise; it always prints one JSON object.

### 6.2 Checks
1. **Envelope.** `format` MUST equal `"qat-sijill/1"`. `ledger_public_key` MUST be 64 lowercase hex characters (`verify.rs:124-160`).
2. **Each record, in replay-log order** at position *i* = 1..*N* (`verify.rs:173-391`):
    a. `sequence` MUST equal *i*.
    b. `id` MUST be 64 lowercase hex.
    c. `blake3` MUST equal `id`.
    d. `id` MUST NOT have appeared on an earlier record.
    e. `prev_hash` MUST equal the previous record's id (genesis hash at *i* = 1).
    f. `public_key` MUST equal `ledger_public_key`.
    g. `created_at_us` MUST NOT be less than the previous record's.
    h. Rebuild the canonical preimage and compute `B(P)` and `S(P)`; the declared `blake3` (hence `id`) MUST equal `hex(B(P))`, and `sha256` MUST equal `hex(S(P))`.
    i. The record signature MUST verify over the raw 32-byte `B(P)` under `record.public_key`.
    j. **DAG.** For a node: each parent in array order MUST be non-duplicate, 64 lowercase hex, and an already-seen node id; then register this node id. For an edge: `from` MUST be 64 lowercase hex and an earlier node id, then `to` MUST likewise.
    k. Set the expected previous id to this record's `id` and continue.
3. **Mirrors.** `snapshot.nodes` MUST equal the map `{node.id → node}` over all node records; `snapshot.edges` MUST equal the map `{edge.id → edge}` over all edge records (`verify.rs:393-426`).
4. **Head and `as_of_us`.** `snapshot.head` MUST equal the last record's `id` (or `""` when empty). If `records` is non-empty, `snapshot.as_of_us` MUST be greater than or equal to the last record's `created_at_us` (`verify.rs:428-486`).
5. **Bundle.** Rebuild the canonical payload; `bundle_hash` MUST equal `hex(B(utf8(payload)))`, and `signature` MUST verify over the raw 32-byte `B(utf8(payload))` under `ledger_public_key` (`verify.rs:488-538`).
6. The proof is `valid` if and only if no diagnostic was produced.

### 6.3 Report and tamper localisation
The verifier emits a report with schema tag `qat-verify-report/1` (`report.rs:12`). Top-level fields: `schema`, `verifier`, `ok`, `verdict`, `error`, `format`, `issued_at_us`, `ledger_public_key`, `bundle_hash`, `computed_bundle_hash`, `snapshot`, `checks`, `records`, `flagged_records`, `issues` (`report.rs:169-203`). Bundle-level `checks` appear in this order: `format`, `ledger_public_key`, `nodes_mirror`, `edges_mirror`, `head`, `as_of`, `bundle_hash`, `bundle_signature`. Each per-record row carries `position`, `seq`, `record_type`, `status` (`ok` or `flagged`), `checks` booleans, `flags`, recomputed hashes, and `issues`; `flagged_records` lists the one-based positions of records with at least one diagnostic. Record issue strings begin `record at position <P> (sequence <S>): `.

The `flags` values are stable strings, pushed once each in check order (`verify.rs:183-350`): `sequence`, `id-format`, `blake3-field`, `duplicate-id`, `prev-hash`, `public-key`, `timestamp`, `content-blake3`, `content-sha256`, `signature`, `duplicate-parent`, `parent-format`, `parent-not-earlier`, `edge-source-format`, `edge-source-not-earlier`, `edge-target-format`, `edge-target-not-earlier`.

Localisation is by record position and check, not by field. For example, a label edit fails `content-blake3`, `content-sha256`, and `signature` on that record (then `nodes_mirror`, `bundle_hash`, `bundle_signature` if the mirror was not edited too); a `prev_hash` edit also fails content hashes and signature because it is in the preimage; a mirror-only edit sets no record flag and fails only the mirror and bundle checks. The report is an unsigned forensic aid, not an attestation of intent.

## 7. Conformance
### 7.1 Version strings and identifiers
| Identifier | Value | Source |
|---|---|---|
| Proof wire format | `qat-sijill/1` | `model.rs:14-19` |
| Record body `version` (in every preimage) | `1` | `model.rs:19` |
| Verifier report schema | `qat-verify-report/1` | `report.rs:12` |
| Report `verifier` | `qat-verify-wasm <crate version>` (`qat-verify-wasm 1.2.0` for the v1.2.0 workspace) | `report.rs:14`; `Cargo.toml:25` |
| Verdicts | `valid`, `invalid`, `error` | `report.rs:16-21` |
| Local key file format (out of band) | `qat-ledger-key/1` | `crates/qat-ledger/src/keys.rs:47` |

The `verifier` string identifies the build, not the wire format: the currently checked-in [`docs/wasm/qat_verify.wasm`](../wasm/qat_verify.wasm) is built from this source tree by `scripts/build_verify_wasm.sh` and embeds the workspace version (`qat-verify-wasm 2.4.0` at the time of writing); CI fails if the checked-in file differs from a rebuild. A verifier implementation MUST bump `qat-sijill/1` if any field, canonicalisation rule, preimage, digest, signature, or check changes; it MUST bump `qat-verify-report/1` if the report shape or meaning changes. Record `version` is `1` and is signed.

The wasm CLI's stdout wrapper (`main.rs`) keeps the `qat-verify-report/1` fields, replaces the `records` array with its integer count, moves per-record rows to `record_reports`, and adds `ok`, `records`, `head`, `verified`, `errors`, and `first_invalid` (`{position, sequence, id, record_type, reason}`, or `null` for a pinned full pass and for an unpinned self-consistent proof). A pin mismatch leaves `issues` empty and still copies the mismatch reason into `errors` and `first_invalid.reason`.

### 7.2 Checked-in vectors
All paths below are repository-relative. "Valid" means verdict `valid`, `ok: true`, all eight bundle checks passing, `flagged_records: []`, and `issues: []`.

| File | Contents | Expected |
|---|---|---|
| [`docs/wasm/sample.qat-proof`](../wasm/sample.qat-proof) | 7 records: 4 nodes (operator_decision, skill_artifact, syscall_event, host) then 3 edges (grants, authorizes, reads); `head` `6a1e165b…`; `bundle_hash` `b9620417…`; key `4d140bbc…` | Valid |
| [`docs/wasm/sample-tampered.qat-proof`](../wasm/sample-tampered.qat-proof) | Same bundle hash and signature as sample; record 3 node label and the matching `snapshot.nodes` mirror label changed from `…read workspace/notes.md` to `…read workspace/payroll.csv` | `invalid`; flagged record 3 with `content-blake3`, `content-sha256`, `signature`; `nodes_mirror` passes; failed `bundle_hash`, `bundle_signature`; 5 issues |
| [`clean-vector.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof) | 10 records (6 nodes, 4 edges); `head` `bc8f4168…`; `bundle_hash` `1dca1324…`; key `de8112f2…`; file SHA-256 `43ac6d10…` | Valid; `as_of_us` 1797785384655434, `issued_at_us` 1797785384736282 |
| [`smoke-05-proof.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof) | 1 record (1 node, 0 edges); `head` `62f6898c…`; `bundle_hash` `0f6afd9a…`; key `e4dab17b…`; file SHA-256 `c4a220bf…` | Valid |
| [`smoke-05-proof-bom-tampered.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof-bom-tampered.qat-proof) | The smoke proof with a leading U+FEFF; file SHA-256 `c3a5c340…` | `error`; empty checks/records; issue starts `record codec error: cannot parse sijill proof JSON:` |
| [QB-01 clean 300-record proof](../../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof) | 300 records (250 nodes, 50 edges); file SHA-256 `3b0972f6…` | Valid; 300 rows all `ok`; contiguous sequence, head = record 300 id |
| [QB-01 tampered proof](../../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/tampered-proof.qat-proof) | 300 records; three edits only in `snapshot.nodes` (sequence 7 label, sequence 42 `role` attribute, sequence 150 parent hash) | `invalid`; 300 records all `ok`, no flagged records; failed `nodes_mirror`, `bundle_hash`, `bundle_signature`; 3 issues |

The differential suite additionally verifies an empty-ledger export (valid, zero records), all eleven node kinds and both evidence classes, and independently re-sealed bundles built with a fresh Ed25519 key — showing that the canonicalisation and signing rules above are byte-compatible (`differential.rs:375-471`, `757-783`). It compares every accept/reject decision and joined diagnostic list against `qat-ledger`'s `SijillBundle::verify_json`.

### 7.3 The 24 tamper vectors
These are the 24 `#[test]` functions in [`crates/qat-verify-wasm/tests/tamper.rs`](../../crates/qat-verify-wasm/tests/tamper.rs). They are not separate files: each mutates the parsed 10-record `clean-vector.qat-proof` and runs `inspect_json`. "Flags" are per-record `flags` on the listed one-based flagged position(s); "failed" are failed bundle-level check ids. The full count is checked by `cargo test -p qat-verify-wasm --test tamper`.

| # | Test function | Mutation | Expected |
|---|---|---|---|
| 1 | `label_tamper_in_the_record_is_localised_to_record_one` | `records[0].node.label` → `"TAMPERED gateway — Aqaba"` | flagged 1: `content-blake3`, `content-sha256`, `signature`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature`; 6 issues |
| 2 | `label_tamper_in_record_and_mirror_still_fails_record_crypto_and_bundle` | Same label edit in record and `snapshot.nodes` mirror | flagged 1: `content-blake3`, `content-sha256`, `signature`; failed `bundle_hash`, `bundle_signature`; `nodes_mirror` passes; 5 issues |
| 3 | `sha256_field_tamper_flags_exactly_content_sha256` | First hex char of `records[2].node.sha256` flipped | flagged 3: `content-sha256`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 4 | `blake3_field_tamper_flags_field_equality_and_content_hash` | First hex char of `records[2].node.blake3` flipped | flagged 3: `blake3-field`, `content-blake3`; SHA-256 and signature checks pass; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 5 | `record_signature_tamper_flags_exactly_signature` | First hex char of `records[3].node.signature` flipped | flagged 4: `signature`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 6 | `prev_hash_tamper_flags_the_chain_link_and_invalidates_the_preimage` | First hex char of `records[2].prev_hash` flipped | flagged 3: `prev-hash`, `content-blake3`, `content-sha256`, `signature`; mirrors pass; failed `bundle_hash`, `bundle_signature` |
| 7 | `parent_dag_tamper_flags_parent_not_earlier_alongside_content_failures` | First hex char of `records[3].node.parents[0]` flipped | flagged 4: `content-blake3`, `content-sha256`, `signature`, `parent-not-earlier`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 8 | `edge_source_tamper_flags_earlier_node_violation_and_edges_mirror` | First hex char of `records[6].edge.from` flipped | flagged 7: `content-blake3`, `content-sha256`, `signature`, `edge-source-not-earlier`; failed `edges_mirror`, `bundle_hash`, `bundle_signature` |
| 9 | `edge_target_tamper_flags_earlier_node_violation` | First hex char of `records[7].edge.to` flipped | flagged 8: `content-blake3`, `content-sha256`, `signature`, `edge-target-not-earlier`; failed `edges_mirror`, `bundle_hash`, `bundle_signature` |
| 10 | `bundle_signature_tamper_fails_only_the_bundle_signature` | First hex char of top-level `signature` flipped | no flagged records; failed `bundle_signature`; 1 issue |
| 11 | `bundle_hash_tamper_fails_only_the_bundle_hash` | First hex char of `bundle_hash` flipped | no flagged records; failed `bundle_hash`; 1 issue |
| 12 | `issued_at_tamper_breaks_bundle_hash_and_signature_only` | `issued_at_us` + 1 | no flagged records; failed `bundle_hash`, `bundle_signature`; 2 issues |
| 13 | `swapping_the_embedded_ledger_key_flags_every_record_public_key` | `ledger_public_key` = `"11"` × 32 | flagged 1–10: `public-key`; record-own signatures still pass; failed `bundle_hash`, `bundle_signature`; 12 issues |
| 14 | `sequence_tamper_flags_sequence_and_invalidates_content_hashes` | `records[4].node.sequence` = 99 | flagged 5: `sequence`, `content-blake3`, `content-sha256`, `signature`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 15 | `timestamp_regression_flags_the_record_whose_timestamp_goes_backwards` | `records[2].node.created_at_us` = 1 | flagged 3: `timestamp`, `content-blake3`, `content-sha256`, `signature`; failed `nodes_mirror`, `bundle_hash`, `bundle_signature` |
| 16 | `dropping_the_last_record_flags_head_and_edge_mirror_but_no_record_row` | Last entry popped from `records` | 9 records, none flagged; failed `edges_mirror`, `head`, `bundle_hash`, `bundle_signature`; 4 issues |
| 17 | `mirror_only_tamper_leaves_every_record_ok_like_qb01` | `snapshot.nodes[id].label` edited only | no flagged records; failed `nodes_mirror`, `bundle_hash`, `bundle_signature`; 3 issues |
| 18 | `head_only_tamper_fails_head_and_bundle_checks` | `snapshot.head` = `"cd"` × 32 | no flagged records; failed `head`, `bundle_hash`, `bundle_signature` |
| 19 | `as_of_tamper_fails_as_of_and_bundle_checks` | `snapshot.as_of_us` = 1 | no flagged records; failed `as_of`, `bundle_hash`, `bundle_signature` |
| 20 | `unknown_fields_are_ignored_and_whitespace_key_order_does_not_matter` | Unknown members added at top level, snapshot, record, node, and mirror; then pretty-printed/reordered | Valid; 10 records; `bundle_hash` unchanged |
| 21 | `malformed_inputs_produce_an_error_verdict_not_a_false_invalid` | `""`, `"   "`, `"not json"`, `"{"`, `"[]"`, `"null"`, `"{}"`, clean proof + trailing text | `error`; empty checks/records/flagged/snapshot; error starts `record codec error: cannot parse sijill proof JSON:`; `issues` = `[error]` |
| 22 | `schema_violations_are_codec_errors_with_serde_diagnostics` | Missing `bundle_hash`; unknown kind; unknown evidence; wrong `record_type`; negative `sequence`; null `bundle_hash`; duplicate top-level `format` member | `error` with serde diagnostics (`missing field`, `unknown variant`, `invalid type: null`, `duplicate field`) |
| 23 | `empty_record_array_yields_no_record_rows_and_no_record_issues` | `records: []`, maps `{}`, `head: ""`, `as_of_us: 0` without re-signing | 0 records; no record issues; failed `bundle_hash`, `bundle_signature` |
| 24 | `clean_vector_key_and_hash_constants_are_the_ones_in_the_fixture` | None (fixture self-check) | Key `de8112f2…`, `bundle_hash` `1dca1324…`, `head` `bc8f4168…`, genesis `00…00`; fixture itself valid |

## 8. Security Considerations and Limits
- **Embedded-key trust.** `SijillBundle::verify_self_consistency` and `verify_json` trust the key embedded in the proof. Anyone can generate an Ed25519 key, build a self-consistent chain, and produce a proof that passes §6. That result is self-consistency, not a full pass. `SijillBundle::verify` has no pin and refuses to return `Ok` for an unpinned proof. To authenticate, compare `ledger_public_key` with a value obtained out of band, or use `SijillBundle::check_trust` or `SijillBundle::verify_with_public_key`, which check the bundle and compare the expected key (trimmed, ASCII-lowercased) with the embedded key. Callers that treat `verify_json` `Ok` as a full pass must switch to `check_trust`: `qat proof verify` when no pin is supplied, `qat dossier`, `qat proof redact`, escrow when no pin is supplied, and the proxy/wargame chain checks. The v1.2.0 `qat proof verify` CLI has no `--public-key` flag; pinning is a library/consumer-side step. **v2.0.0 update:** the CLI now exposes `qat proof verify <path> --public-key <64-hex>` for the same pinning check.
- **No redaction in v1.2.0.** Every field is plaintext JSON: labels, attributes, paths, timestamps, public keys, IPs and notes are readable by anyone holding the file. No proof redaction, encryption, DLP, or retention mechanism is implemented in `qat-ledger`, `qat-verify-wasm`, or the wire format. (Security docs citing v1.0.0 still hold for the 1.2.0 tree; `Cargo.toml:25`.) Producers must remove sensitive data before appending it or must not export the proof; hashing or omitting a field changes the signed preimage and is not a confidentiality control. The format has no redaction extension. **v2.2.0 update:** `qat proof redact` now writes a separate `qat.redacted-proof/1` projection (salted BLAKE3 per-field commitments, optional openings) and `qat proof verify-redacted` recomputes them; the projection is unsigned and the `qat-sijill/1` format is unchanged. See [PRIVACY.md](../PRIVACY.md).
- **Replay and rollback.** A valid proof remains valid forever: there is no nonce, challenge, expiry, freshness check, revocation list, or transparency-log inclusion proof, and `issued_at_us` is never compared with the current time. An old proof, or a correctly signed truncated snapshot with its own valid head, can be replayed out of context. Bind the bundle hash/key/head to an external trusted record when freshness matters.
- **Clock.** `issued_at_us`, `as_of_us`, and `created_at_us` are i64 Unix microseconds from the exporter's clock. They are signed but no trusted timestamp authority attests them. The monotonicity check is purely internal; future timestamps, back-dated logs, and skew are not detected. Treat all times as claims.
- **Key compromise.** One Ed25519 ledger key signs every record and the bundle. An attacker holding the private seed can rewrite the whole history and re-seal a self-consistent proof; verification cannot detect this. The format specifies no revocation, key rotation, certificate, or transparency mechanism. Protect the key file and pin keys out of band.
- **Finite wargame.** A proof whose signed summary claims zero escapes is evidence about the exact signed wargame vector set, not proof of zero escapes universally. The escrow grader checks summary/record consistency only; it does not re-run the wargame ([ESCROW.md](../ESCROW.md)). More generally, the `observed`/`inferred` class, labels, attributes, and relations are writer-declared; signatures bind the declaration, not its truth.
- **What the signature covers.** Unknown members, on-disk whitespace/member order, the report, and verifier metadata are not covered. `id`, `blake3`, `sha256`, and `signature` are checked against the preimage rather than included in it. There is no domain-separation tag; the same ledger key signs BLAKE3 digests of record preimages and bundle payloads, separated only by their distinct canonical object shapes. Do not reuse the ledger key to sign arbitrary digests or other protocols' data.

## 9. IANA Considerations
This document requests no IANA actions and creates no registry. No media type, URI scheme, algorithm identifier, or COSE header is registered. `qat-sijill/1`, `qat-verify-report/1`, and `qat-ledger-key/1` are local identifiers of this specification; no external registration or IETF status is implied.

## 10. References
### 10.1 Normative
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", RFC 2119, 1997.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", RFC 8174, 2017.
- [RFC8259] Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, 2017.
- [RFC8032] Josefsson, S. and Liusvaara, I., "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, 2017.
- [BLAKE3] O'Connor, J., Aumasson, J.-P., Neves, S., and Wilcox-O'Hearn, Z., "BLAKE3: one function, fast everywhere" (specification).
- [FIPS180-4] NIST, "Secure Hash Standard (SHS)", FIPS PUB 180-4, 2015.

### 10.2 Source and repository references
- Verifier crate: [model.rs](../../crates/qat-verify-wasm/src/model.rs) — constants (14–19), enums (22–86), payloads (88–142), record (144–166), snapshot (242–255), bundle (280–295); [canonical.rs](../../crates/qat-verify-wasm/src/canonical.rs) — canonical JSON (47–109), preimages (127–179), digests (181–202), signature verification (204–229), vectors (269–378); [verify.rs](../../crates/qat-verify-wasm/src/verify.rs) — envelope (124–160), record loop (173–391), mirrors/head/as_of (393–486), bundle (488–538), report assembly (540–574); [report.rs](../../crates/qat-verify-wasm/src/report.rs) — constants (12–21), checks (57–82), report (169–203); [main.rs](../../crates/qat-verify-wasm/src/main.rs) — wasm CLI contract (85–143).
- Ledger crate: [sijill.rs](../../crates/qat-ledger/src/sijill.rs) — sealing (76–112), verify (119–211), `verify_with_public_key` (213–229), pretty JSON (249–257); [canonical.rs](../../crates/qat-ledger/src/canonical.rs) — canonical JSON/preimages (37–130); [ledger.rs](../../crates/qat-ledger/src/ledger.rs) — `export_sijill`/`write_sijill` (615–647), snapshots (789–813); [keys.rs](../../crates/qat-ledger/src/keys.rs) — `qat-ledger-key/1` (47), key encoding (64–87).
- Tests and vectors: [tamper.rs](../../crates/qat-verify-wasm/tests/tamper.rs) — the 24 tamper vectors (§7.3); [fixtures.rs](../../crates/qat-verify-wasm/tests/fixtures.rs) — real-file vectors; [differential.rs](../../crates/qat-verify-wasm/tests/differential.rs) — parity/re-sealing; [docs/wasm/sample.qat-proof](../wasm/sample.qat-proof) and [docs/wasm/sample-tampered.qat-proof](../wasm/sample-tampered.qat-proof).
- Informative: [QAT_PROOF_SPEC.md](../QAT_PROOF_SPEC.md) (prior prose description), [schemas/sijill-proof.schema.json](../../schemas/sijill-proof.schema.json) (JSON Schema 2020-12), [ESCROW.md](../ESCROW.md) (wargame/escrow limits), [AGENT_FLIGHT_RECORDER.md](../AGENT_FLIGHT_RECORDER.md) (evidence-class policy).
