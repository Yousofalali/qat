# Sijill Proof Wire Format — `qat-sijill/1` and Proposed `qat-sijill/2` Suites

**Status:** Working revision, **not submitted yet**. Version 00 is an individual Internet-Draft on the [IETF Datatracker](https://datatracker.ietf.org/doc/draft-almalkawi-qat-sijill/) since 20 December 2026. Not adopted by any working group, no IETF consensus, no IANA action. **Author:** Yousof Almalkawi, STEADYWRK. **Date:** 2026-12-27. **Version:** draft-01. **Format:** `qat-sijill/1` (implemented; unchanged in this revision) and `qat-sijill/2` suites (proposed; not implemented). **Implementation baseline:** QAT 2.7.0. **Vectors:** v1 fixtures under [`crates/qat-verify-wasm/tests/fixtures/`](../../crates/qat-verify-wasm/tests/fixtures/) and [tamper tests](../../crates/qat-verify-wasm/tests/tamper.rs); **no v2 vectors exist**.

> **Status note — read this first.** The only implemented wire format in the current tree is `qat-sijill/1` with Ed25519, BLAKE3-256, SHA-256 and canonical JSON. Everything in §§5–9 about `qat-sijill/2`, hybrid/CNSA post-quantum suites, the full WAG/Agent Passport binding, retention/erasure claims, TEE evidence and COSE/EAT envelopes is **proposed design and is not implemented**. `qat-zk` is commitment-based selective disclosure, not zero-knowledge; there is no TEE, zkVM, DPoP, OAuth, cross-call Merkle chain or post-quantum code in the tree. This draft does not change the `qat-sijill/1` wire format; a format change requires a new version and verifier, as §10 explains.
>
> **Implementation-status update (optional preview binding).** The full `qat-authorization-binding/1` / receipt-v2 profile in §7 remains **proposed and unimplemented**. A separate, deliberately small **optional preview subset** is implemented inside the existing `qat-aegis.receipt/1` under schema **`qat-aegis.authorization-binding/1`**: fields `kind` (`wag-token` or `agent-passport`), `algorithm` (`sha-256`), `digest` (64 lowercase hex; SHA-256 of the artifact), plus optional `action_id` and `issuer` (1–256 characters, unverified metadata). It is covered by the receipt id, the transaction node and the Sijill ledger signatures. It has **no** `nonce`, `expires_at`, `dpop_jkt`, `htm`/`htu`, `passport_format`, issuer validation/pinning, action-id equality or mandatory-by-default enforcement, and raw tokens are never accepted. Unbound receipts verify with 14 checks; a bound receipt adds an `authorization-binding` check (15). See [`docs/AUTH_BINDING.md`](../AUTH_BINDING.md) and the `qat-aegis` tests (48 passed: 22 unit + 15 integration + 11 composition). The preview is not the §7 profile and must not be described as full WAG/Agent Passport binding.

**Abstract.** A `.qat-proof` file is a self-contained, signed snapshot of a QAT ledger (a *Sijill*). This revision restates the implemented `qat-sijill/1` format (canonical JSON, BLAKE3/SHA-256 content addressing, Ed25519 signatures, hash chain and parent DAG, bundle hash and offline verification) and adds three substantive design sections that are explicitly **not implemented**: (1) a **Hybrid Post-Quantum & CNSA 2.0 Profile** for a proposed `qat-sijill/2` (exact suite identifiers, wire layout, preimages, downgrade protection, verification, COSE/EAT binding and migration stages); (2) a **Platform Retention & Ephemerality Attestation** claim set for bounded derived-data retention (for example 30 days), TEE-measurement binding and the limits of "cryptographic erasure"; and (3) a **direct contrast with `draft-yossif-psea-03` and RATS/EAT**, positioning Sijill as an execution/effect ledger that complements human-gated approval profiles. It also adds a proposed, mandatory **WAG Token / Agent Passport binding** for post-action receipts (§7) and the framing **"authorization is not evidence; WAG + Passport = Half a System."** The full §7 profile is proposed; the optional preview subset described in the status note is implemented in existing receipt v1 under `qat-aegis.authorization-binding/1`.

**Citation correction.** EAT is RFC 9711 (April 2025), not RFC 9398; RFC 9398 is a YANG data model for IGMP/MLD proxy devices. RATS is RFC 9334, COSE is RFC 9052, DPoP is RFC 9449.

---

## 1. Introduction and Scope

### 1.1 What `qat-sijill/1` is

`qat-sijill/1` is the implemented proof bundle exported by QAT. It is a canonical-JSON snapshot of a ledger: an ordered replay log of `node` and `edge` records, id-indexed mirrors, the exporting Ed25519 public key, per-record signatures and a bundle signature. It proves internal consistency of what the ledger key signed; it does **not** prove the recorder observed everything, that a host was uncompromised, or that a human approved anything. The format is QATT-native; it is **not** Sigstore, in-toto, SCITT, COSE, EAT or a transparency log, and no conformance to those is claimed.

This revision leaves that format byte-for-byte compatible and describes it in §§3–4 so that implementers can read one document. The authoritative source for v1 remains the v1.2.0 tree and the earlier [draft-00](draft-almalkawi-qat-sijill-00.md); line references and exhaustive tamper tables are in draft-00 §7.

### 1.2 What draft-01 adds — and what it does not implement

1. **§6 Hybrid Post-Quantum & CNSA 2.0 Profile.** A proposed `qat-sijill/2` crypto suite with Ed25519+ML-DSA-65 hybrid, an ML-DSA-87 CNSA 2.0-aligned profile, and a PQ/PQ diversity hedge; suite identifiers, wire layout, preimages, signature inputs, downgrade protection, verification and migration stages. **Proposed, not implemented.**
2. **§7 WAG Token / Agent Passport Binding for Post-Action Receipts.** A mandatory proposed binding object for a receipt that claims to be tied to call-time authorization. **Full profile proposed and not implemented.** An optional preview subset — hash-only `qat-aegis.authorization-binding/1` inside the existing receipt v1 (kind + SHA-256 digest + optional unverified metadata; no nonce, expiry, DPoP, issuer validation or action-id equality) — is implemented; see [`AUTH_BINDING.md`](../AUTH_BINDING.md).
3. **§8 Platform Retention & Ephemerality Attestation.** Proposed claims and TEE-binding rules for bounded retention and erasure; limits of cryptographic erasure and attestation. **Proposed, not implemented.**
4. **§9 Contrast with PSEA, RATS and EAT.** Sijill is an execution/effect ledger; PSEA is a human-gated approval token; RATS/EAT describe attestation evidence and results. They are complementary, not interchangeable. **No conformance or endorsement.**

### 1.3 "Authorization is not evidence" and "WAG + Passport = Half a System"

A WAG — the IETF **Workload Authorization Grant** (`draft-carleton-workload-authz-grant-02`, WIMSE-adopted 2026-12-22; a call-time OAuth grant, not a generic agent/MCP gateway) — plus an **Agent Passport** (individual IETF draft `draft-le-agent-passport-03`; holder key, controller/build binding and delegation receipts, not a generic credential token) answers a **call-time authorization** question: *may this caller attempt this action now?* It does not answer the **post-execution evidence** question: *what did the run actually touch or do, and can a third party recompute that after the token expired and the issuer is offline?* A short-lived token is intentionally perishable; a receipt must outlive it. **Authorization is not evidence.** QAT's Aegis receipts and signed proxy records are an attempt at the second half; the DPoP/token-context binding and cross-call chain needed to connect the two are proposals (§7 and below).

Concretely, a post-action receipt must remain verifiable when the WAG, IdP and token are gone. It therefore must be self-contained with pinned keys, must not require token introspection, and must bind the authorization context only by **hash** (never the token itself). The proposed components are (i) a `qat-authorization-binding/1` object (§7) carried inside the receipt and covered by the receipt id and Sijill signatures; (ii) a per-call receipt hash (proposed `qat-mcp-call-receipt/1`; the relevant existing receipt is `qat-aegis.receipt/1`); and (iii) a proposed per-call Merkle chain over receipt hashes whose batch root is recorded in a Sijill checkpoint, so that calls remain linked after token expiry without relying on transport sessions. **The full components (i)–(iii) are not implemented in the current tree.** A narrow **optional preview subset of (i)** is implemented inside the existing `qat-aegis.receipt/1` under `qat-aegis.authorization-binding/1`: a hash-only kind + SHA-256 digest + optional unverified `action_id`/`issuer`, with no nonce, expiry, DPoP context, issuer validation or action-id equality ([`AUTH_BINDING.md`](../AUTH_BINDING.md)); the full `qat-authorization-binding/1` object remains proposed. Aegis v0 binds actor, command digest, before/after roots, observed file effects, policy, verdict, and commit, and may optionally carry that digest commitment; it does not validate a WAG token or passport, binds no DPoP thumbprint, and binds no predecessor call. The existing proxy records bind tool decisions and result digests, not authorizations.

### 1.4 Public comparison invitation

Any WAG, Agent Passport, identity or agent-platform vendor — including Anthropic, OpenAI and Okta — is invited to submit or compare post-action receipts under a common, public scenario. This is an invitation to compare evidence, not a claim about any vendor's product; we do not characterize products we have not tested and the comparison must not become mockery. A fair scenario: a short-lived sender-constrained token authorizes a tool call that changes a file and makes an outbound request; the token expires and the issuer is offline; a third party verifies, without the vendor, what was authorized, what was observed, and what remains unobserved. QAT's own submission would disclose its current gaps: local Ed25519 effect receipts for file effects; an optional preview digest commitment to a token/passport artifact, not DPoP validation or sender-constraint; no DPoP binding; no cross-call chain; no TEE; no coverage of the outbound request. Participation by any named party is not implied.

### 1.5 Conventions and non-goals

MUST/MUST NOT/SHOULD/SHOULD NOT/MAY are BCP 14 [RFC2119] [RFC8174]. This document does not define the ledger database, CLI, key storage, transport, UI, RATS verifier or zkVM. It does not request IANA actions. It does not claim SCITT, COSE, EAT, RATS, CNSA 2.0, CoSAI or AAIF conformance, certification, membership or endorsement. A plain-text rendition of this file is at [draft-almalkawi-qat-sijill-01.txt](draft-almalkawi-qat-sijill-01.txt).

## 2. Terminology

- **Proof / bundle** — a `.qat-proof` JSON document of §3 (v1) or the proposed §5 shape (v2).
- **Record** — one entry of `snapshot.records`: a tagged `node` or `edge` with `prev_hash` and payload; records form a totally ordered chain. In v2, each record carries a suite-determined `digest_aux` and a `signatures` array.
- **Node / Edge** — v1: a node has `kind`, `label`, `attributes`, `evidence`, `parents`; an edge has `from`, `to`, `relation`, `evidence`. v1 `kind` is one of `host`, `service`, `binary`, `symbol`, `vulnerability`, `exploit_chain`, `patch`, `decoy_node`, `syscall_event`, `skill_artifact`, `operator_decision`. `evidence` is `observed` or `inferred`; it is writer-declared.
- **Snapshot / Head / Genesis** — `snapshot` holds `as_of_us`, `head`, `records`, `nodes`, `edges`; `head` is the last record id or `""`; genesis is 64 zero hex chars in v1 and an all-zero id of suite length in v2.
- **Content id / preimage** — a lowercase-hex digest of a canonical preimage; v1 uses BLAKE3-256; v2 uses the suite's id hash.
- **Verifier** — an implementation of §4 (v1) or §6/§10 (v2). The report is an unsigned forensic aid, not an attestation.
- **v2 terms (proposed):** **suite** — the fixed algorithm set of §6; **kid** — a suite-determined key identifier; **H_id/H_aux** — the suite's primary and auxiliary hashes; **P_record/P_bundle** — canonical preimages; **authorization binding** — the §7 object; **retention claim** — the §8 object; **attestation evidence** — a TEE/EAT evidence attachment referenced by a claim (not appraised by the base verifier).

## 3. `qat-sijill/1` Wire Format (implemented; unchanged)

### 3.1 Top level

A proof MUST be one UTF-8 JSON object [RFC8259]. The reference parser rejects invalid UTF-8, a BOM, trailing data, duplicate struct fields, missing required fields, wrong types and unknown enum variants; it **ignores unknown members**, which are therefore not covered and MUST NOT be used for security decisions. Whitespace and member order are insignificant. The schema at [`schemas/sijill-proof.schema.json`](../../schemas/sijill-proof.schema.json) is informative and stricter (`additionalProperties: false`) than the parser.

| Member | Type | Meaning |
|---|---|---|
| `format` | string | MUST be `"qat-sijill/1"`. |
| `issued_at_us` | i64 | Export time, Unix microseconds, exporter clock. Self-asserted. |
| `ledger_public_key` | string | 32-byte Ed25519 key as 64 lowercase hex. |
| `snapshot` | object | Signed point-in-time snapshot (§3.2). |
| `bundle_hash` | string | BLAKE3-256 of the canonical bundle payload (§3.4). |
| `signature` | string | 128 lowercase hex Ed25519 signature over the raw 32-byte payload digest. |

### 3.2 Snapshot, records and payloads

`snapshot` has exactly `as_of_us` (i64), `head` (string), `records` (array), `nodes` (id→node map), `edges` (id→edge map). `records` is ordered; the one-based `sequence` MUST equal the array position. Mirrors MUST equal the id-keyed maps derived from the records; they are not an independent source of truth.

A record is internally tagged: `{"record_type":"node","prev_hash":"<64 hex>","node":{…}}` or the edge equivalent. `prev_hash` is the previous record's id, or the genesis hash for the first record.

**Node** (12 required members): `id`, `kind` (one of the 11 values above), `label`, `attributes` (object of string keys to arbitrary JSON), `evidence`, `parents` (array of earlier node ids, order significant), `sequence`, `created_at_us`, `blake3`, `sha256`, `signature` (128 hex), `public_key` (64 hex). **Edge** (11 required members): `id`, `from`, `to`, `relation`, `evidence`, `sequence`, `created_at_us`, `blake3`, `sha256`, `signature`, `public_key`.

Structural rules: ids unique, 64 lowercase hex, `blake3 == id`; `prev_hash` links; `created_at_us` non-decreasing; `as_of_us >=` newest record time; `head` = last id or `""`; every parent/`from`/`to` is a strictly earlier node id; no duplicate parents; `public_key` = `ledger_public_key`; mirrors exact. An empty snapshot is valid when sealed.

### 3.3 Canonical JSON

Canonical JSON is used only for preimages, not on-disk formatting. Implementations MUST: encode UTF-8, no BOM, no trailing newline, compact separators; sort object members ascending by Unicode code point (for valid UTF-8, UTF-8 byte order; Rust `String::cmp`) at every level; preserve array order; emit `null`/`true`/`false`; emit numbers with `serde_json::Number::to_string()` (shortest round-trip); escape `"`, `\`, U+0008/9/A/C/D as `\b\t\n\f\r`, other U+0000–U+001F as lowercase `\u00xx`, emit all other scalars literally, do not escape `/`, do not use `\u` for non-ASCII; do not normalize Unicode. This is **not** RFC 8785 JCS; implementations MUST NOT substitute a generic JCS library. Test vector: `{"z":1,"a":{"y":[3,{"b":2,"a":1}],"x":"line\nbreak"}}` → `{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}`.

### 3.4 Hashing, preimages and signatures

Let `B(x)` be BLAKE3-256 and `S(x)` SHA-256 of bytes. There is **no domain-separation tag in v1**; separation is structural. Record preimages:

- **node**: canonical JSON of exactly `{attributes, created_at_us, evidence, kind, label, parents, prev_hash, public_key, record_type:"node", sequence, version:1}` (11 members);
- **edge**: exactly `{created_at_us, evidence, from, prev_hash, public_key, record_type:"edge", relation, sequence, to, version:1}` (10 members).

Derived fields `id`, `blake3`, `sha256`, `signature` are not in the preimage. For preimage bytes `P`: `id = hex(B(P))`, `blake3 = id`, `sha256 = hex(S(P))`, `signature = Ed25519.sign(public_key, B(P))` over the raw 32-byte digest. **Bundle payload** is canonical JSON of exactly `{format, issued_at_us, ledger_public_key, snapshot}`; `bundle_hash = hex(B(payload))`; `signature = Ed25519.sign(ledger_private_key, B(payload))` over the raw digest. Ed25519 is RFC 8032; public keys are raw 64-hex (32 bytes); signatures are 128-hex; verification uses `verify_strict` (rejects malleable/small-order signatures). The envelope-level key check is syntax-only; an invalid curve point fails when signatures are checked.

## 4. `qat-sijill/1` Verification, Report and Conformance

### 4.1 Algorithm

Decode UTF-8, parse strictly, then run all checks in order without short-circuiting. Verdicts: `error` (parse/shape; some `record codec error:` diagnostic), `invalid` (parsed but a check failed), `valid` (all pass). The verifier MUST:

1. Check `format` and 64-lowercase-hex `ledger_public_key`.
2. For each record at position *i*: `sequence == i`; `id` format; `blake3 == id`; no earlier duplicate id; `prev_hash` = previous id (genesis at 1); `public_key == ledger_public_key`; non-decreasing `created_at_us`; rebuild P, recompute `B(P)` and `S(P)` and compare `blake3`/`sha256`; verify the record signature over raw `B(P)`; validate the DAG (node parents: non-duplicate, earlier node ids; edge `from`/`to`: earlier node ids); register node ids after their own parent checks.
3. Check node and edge mirrors exactly.
4. Check `head` and `as_of_us`.
5. Rebuild the bundle payload; check `bundle_hash`; verify the bundle signature over raw `B(payload)`.
6. Emit `qat-verify-report/1` with bundle checks (`format`, `ledger_public_key`, `nodes_mirror`, `edges_mirror`, `head`, `as_of`, `bundle_hash`, `bundle_signature`), per-record rows, stable `flags` (e.g. `sequence`, `id-format`, `blake3-field`, `duplicate-id`, `prev-hash`, `public-key`, `timestamp`, `content-blake3`, `content-sha256`, `signature`, `duplicate-parent`, `parent-format`, `parent-not-earlier`, edge source/target variants) and `flagged_records`.

### 4.2 Checked-in vectors (v1)

The v1 fixtures remain valid under draft-01: `docs/wasm/sample.qat-proof` (7 records; valid), `sample-tampered.qat-proof` (invalid; record 3 flagged, bundle checks fail), `clean-vector.qat-proof` (10 records; valid; key `de8112f2…`, bundle hash `1dca1324…`), `smoke-05-proof.qat-proof` (1 record; valid), `smoke-05-proof-bom-tampered.qat-proof` (`error` on a leading BOM). The 24 mutation tests in [tamper.rs](../../crates/qat-verify-wasm/tests/tamper.rs) are the v1 negative suite; the differential suite compares the WASM verifier with `qat-ledger` and re-seals with a fresh Ed25519 key. The v2 vectors do **not** exist yet; see Appendix A.

### 4.3 Limits relevant to this revision

Verification trusts the embedded key unless the caller pins it (`qat proof verify --public-key` exists in the CLI; `verify_with_public_key` in the library). Anyone can generate a key and produce a self-consistent v1 proof. A proof is valid forever: there is no freshness, nonce, expiry, revocation or transparency-log inclusion. All fields are plaintext; there is no encryption, redaction extension or retention mechanism in the v1 wire format. `qat proof redact` (v2.2.0) writes a separate **unsigned** `qat.redacted-proof/1` projection (salted BLAKE3 commitments, optional openings); it is not encryption and the original is unchanged. `qat-zk` is a separate commitment-based selective-disclosure receipt with `zero_knowledge: false`. `qat doctor` TPM presence is not attestation.

## 5. Proposed `qat-sijill/2` Framework (not implemented)

### 5.1 Why a version bump is required

v1 has no suite/algorithm field, no explicit domain separation, ignores unknown members, and its id/preimage rules are fixed. Adding fields inside v1 would be ignored by old verifiers and would not be covered; declaring a suite in an unsigned or unknown member is a downgrade hole. `qat-sijill/2` is therefore a new format identifier. No change in this section is implemented.

### 5.2 Envelope and general rules

A v2 bundle is one UTF-8 JSON object with:

| Member | Type | Meaning |
|---|---|---|
| `format` | string | MUST be `"qat-sijill/2"`. |
| `issued_at_us` | i64 | As v1. |
| `suite` | string | One of §6 suite identifiers. Immutable for the bundle. |
| `keys` | object | Exactly one entry per suite signature component, keyed by algorithm name (§6.3). |
| `snapshot` | object | Same five members as v1; records use v2 payloads (§5.3). |
| `bundle_hash` | string | `hex(H_id(P_bundle))`; length follows the suite (64 hex hybrid; 96 hex CNSA/diversity). |
| `signatures` | array | One entry per suite component, in suite order; `{alg, value}`. |
| `previous_bundle_hash` | string, optional | Hash of the preceding bundle; 64 hex for a v1 predecessor or suite length for v2. Included in `P_bundle`; gives cross-bundle ordering only, not proof of completeness. |
| `attestations` | array, optional | Proposed TEE/EAT evidence objects (§8.3); included in `P_bundle`; base verifier does not appraise them. |
| `retention` | array, optional | Proposed retention claims (§8); included in `P_bundle`. |

Unknown members are ignored and unsigned, as in v1; security data MUST NOT live there. On-disk whitespace/member order are insignificant. Canonical JSON rules of §3.3 apply; array order (`records`, `parents`, `signatures`, `attestations`, `retention`) is significant.

### 5.3 Records and keys

A v2 record has the nested shape `{"record_type":"node"|"edge","prev_hash":…,"node"|"edge":{…}}`. Node payload: `id`, `kind`, `label`, `attributes`, `evidence`, `parents`, `sequence`, `created_at_us`, `digest_aux`, `signatures`. Edge payload: `id`, `from`, `to`, `relation`, `evidence`, `sequence`, `created_at_us`, `digest_aux`, `signatures`. The v1 fields `blake3`, `sha256`, `signature` and `public_key` are **not** present. `digest_aux` is the suite's auxiliary hash over the preimage; `id` is the primary hash; `signatures` is the array of `{alg,value}` in suite order.

`keys` is an object keyed by the exact algorithm names of the suite. Each value is `{"kid":"qat2:<hex>","public_key":"<base64url>"}`. `public_key` is base64url (no padding, RFC 4648 §5) of the raw key. `kid` MUST equal `"qat2:" || lowercase_hex(H_aux(ASCII("qat-key-id/2") || 0x00 || ASCII(alg) || 0x00 || public_key_bytes))`. Keys MUST have the exact suite lengths, be valid for the algorithm (Ed25519 point check; ML-DSA/SLH-DSA public-key validation per FIPS 204/205), and MUST NOT carry private material. A bundle uses one key per algorithm; key rotation is across bundles, not within one.

### 5.4 Preimages, ids and signature inputs

For a record, `P_record` is the canonical JSON of:

```json
{"domain":"qat-sijill/2/record","suite":"<suite>","version":2,"record_type":"node",
 "prev_hash":"<id>","sequence":1,"created_at_us":0,"evidence":"observed",
 "kind":"<kind>","label":"<label>","attributes":{},"parents":[]}
```

For an edge, replace `kind`/`label`/`attributes`/`parents` with `from`/`to`/`relation` (and keep `record_type:"edge"`). Then `id = hex(H_id(P_record))`; `digest_aux = hex(H_aux(P_record))`; and each component signs

```text
M_record = ASCII("qat-sijill/2/record") || 0x00 || H_id(P_record)   (raw digest bytes)
```

Ed25519 signs `M_record` directly (PureEdDSA). ML-DSA-65/87 and SLH-DSA sign `M_record` in pure mode with the **empty context string** (this matches RFC 9964 and draft-ietf-cose-sphincs-plus; no HashML-DSA/HashSLH-DSA is used). This native profile signs a digest; security therefore also depends on collision resistance of `H_id` (BLAKE3-256 for the hybrid suite; SHA-384 for the CNSA/diversity suites).

For the bundle, `P_bundle` is the canonical JSON of `{domain:"qat-sijill/2/bundle", suite, format:"qat-sijill/2", issued_at_us, keys, snapshot}` plus `previous_bundle_hash`, `attestations`, `retention` when present (members included exactly when present). Then `bundle_hash = hex(H_id(P_bundle))` and each component signs

```text
M_bundle = ASCII("qat-sijill/2/bundle") || 0x00 || H_id(P_bundle)
```

Top-level `signatures` is `[{"alg":"<first component>","value":"<base64url>"},…]` in the suite's component order. Every component MUST be present and verify; extra, missing, reordered or unknown-algorithm signatures are a verification failure. Values are base64url no-padding; digests/ids are lowercase hex. There is no SHA-256 bundle field in the hybrid suite; the auxiliary digest is per record (§5.4) only.

### 5.5 Domain and downgrade posture

Every v2 preimage and signature input carries `qat-sijill/2` and the suite; record and bundle domains are distinct. No in-band algorithm negotiation exists. A verifier MUST derive the expected component algorithms from the suite and reject any `alg` that differs. A v1 proof presented under a PQ-required policy MUST be rejected as `legacy_suite_not_accepted`; a v2 bundle is never treated as v1. `previous_bundle_hash` never upgrades or downgrades the suite of the current bundle. Relying-party policy (which suites are accepted for which evidence) is out of band and is the only legal place to make a downgrade decision.

## 6. Hybrid Post-Quantum & CNSA 2.0 Profile (proposed; not implemented)

> **Status.** This section defines a proposed `qat-sijill/2` profile. No ML-DSA, SLH-DSA, hybrid verifier, CNSA 2.0 certification or post-quantum code exists in the current tree. Current evidence is Ed25519-only. A design is not a migration.

### 6.1 Suite identifiers and algorithms

| Suite identifier (exact string) | Signature components (all required) | ID hash `H_id` | Aux hash `H_aux` | COSE alg (export) | Intended use / caution |
|---|---|---|---|---|---|
| `qat2-hybrid-ed25519-ml-dsa-65` | Ed25519 [RFC8032] + ML-DSA-65 [FIPS204] | BLAKE3-256 | SHA-256 | EdDSA −8 + ML-DSA-65 −49 | Proposed **commercial hybrid default**. Both verify; no classical-only fallback. BLAKE3 is not FIPS-validated. |
| `qat2-cnsa2-ml-dsa-87` | ML-DSA-87 [FIPS204] only | SHA-384 | SHA-512 | ML-DSA-87 −50 | Proposed **CNSA 2.0-aligned** signature profile. No classical component; no BLAKE3/SHA-256 in ids. Alignment is with the algorithm set, not a certification. |
| `qat2-diversity-ml-dsa-65-slh-dsa-sha2-128s` | ML-DSA-65 + SLH-DSA-SHA2-128s [FIPS205] | SHA-384 | SHA-512 | ML-DSA-65 −49 + SLH-DSA-SHA2-128s requested −61 (not final) | Proposed **PQ/PQ diversity hedge** (lattice + hash-based). **Not CNSA 2.0**; SLH-DSA is not approved for NSS. COSE identifier provisional. |
| `qat-sijill/1` (legacy, no suite field) | Ed25519 | BLAKE3-256 | SHA-256 | EdDSA −8 | **Implemented today.** Accepted only under an explicit legacy policy; never emitted by the v2 rules of this draft. |

**Normative notes.** (1) Hybrid here means **parallel, all-required** signatures over the same signature input, not a composite key/signature type. A verifier MUST reject if any required component is missing or fails; accepting only one component is a downgrade and is invalid. (2) ML-DSA and SLH-DSA are used in **pure** mode with the **empty context string**, as required for the RFC 9964 algorithms; HashML-DSA/HashSLH-DSA are not used. (3) The native profile signs a domain-separated digest (`H_id(P)`), not the full preimage; security relies on collision resistance of `H_id`. (4) Algorithm identifier `ed25519` = Ed25519; `ml-dsa-65`; `ml-dsa-87`; `slh-dsa-sha2-128s`. These are native identifiers; COSE alg values in the table are only for §6.8 export.

**CNSA 2.0 caveats (external, not a QAT claim).** NSA's CNSA 2.0 algorithm set is ML-DSA-87 for general-purpose signatures, ML-KEM-1024 for key establishment, AES-256, SHA-384/SHA-512 and LMS/XMSS for software/firmware signing. SLH-DSA is **not** approved for NSS use. CNSA 2.0 does not approve ML-DSA-65 or BLAKE3/SHA-256 for the NSS suite; the hybrid suite is therefore **not** a CNSA 2.0 profile. Verify current NSA guidance (algorithm revisions and dates have changed) before making any compliance statement.

### 6.2 Sizes and costs

| Algorithm | Public key | Signature | Encoding in Sijill |
|---|---:|---:|---|
| Ed25519 | 32 B | 64 B | base64url (keys/signatures) |
| ML-DSA-65 | 1,952 B | 3,309 B | base64url; key ≈ 2.6 kB text, signature ≈ 4.4 kB text |
| ML-DSA-87 | 2,592 B | 4,627 B | base64url; signature ≈ 6.2 kB text |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | base64url; signature ≈ 10.5 kB text |

A hybrid v2 proof carries Ed25519+ML-DSA-65 signatures and keys on every record and the bundle; a record-heavy ledger becomes substantially larger and slower to verify. ML-DSA-87 is larger again; SLH-DSA signing is slow. This is a deliberate trade-off for offline evidence (not a hot path). Do not put hybrid signatures on every MCP call without measuring; a common design is Ed25519 per call plus a hybrid checkpoints/bundle (see §10.3), but that is a policy choice to be specified, not something this draft silently assumes.

### 6.3 Wire layout (schematic; placeholders are not vectors)

```json
{
  "format": "qat-sijill/2",
  "issued_at_us": 0,
  "suite": "qat2-hybrid-ed25519-ml-dsa-65",
  "keys": {
    "ed25519": { "kid": "qat2:<hex>", "public_key": "<base64url(32 B)>" },
    "ml-dsa-65": { "kid": "qat2:<hex>", "public_key": "<base64url(1952 B)>" }
  },
  "snapshot": {
    "as_of_us": 0, "head": "<64-or-96 hex>",
    "records": [
      { "record_type": "node", "prev_hash": "<all-zero gen>", "node": {
        "id": "<hex>", "kind": "operator_decision", "label": "…",
        "attributes": {}, "evidence": "observed", "parents": [],
        "sequence": 1, "created_at_us": 0,
        "digest_aux": "<hex>",
        "signatures": [
          { "alg": "ed25519", "value": "<base64url(64 B)>" },
          { "alg": "ml-dsa-65", "value": "<base64url(3309 B)>" }
        ]
      } }
    ],
    "nodes": { "<id>": { "…": "same node payload" } }, "edges": {}
  },
  "previous_bundle_hash": "<optional>",
  "bundle_hash": "<hex>",
  "signatures": [
    { "alg": "ed25519", "value": "<base64url(64 B)>" },
    { "alg": "ml-dsa-65", "value": "<base64url(3309 B)>" }
  ]
}
```

For `qat2-cnsa2-ml-dsa-87`, `keys`/`signatures` contain only `ml-dsa-87`; ids/hashes are 96 hex (`H_id` = SHA-384); `digest_aux` is SHA-512 (128 hex). For the diversity suite, keys/signatures are ML-DSA-65 and SLH-DSA-SHA2-128s in that order; ids are 96 hex; `digest_aux` is SHA-512. `attestations` and `retention` may appear (included in `P_bundle`); they are not part of this schema example.

### 6.4 Verification algorithm for a v2 suite

1. Parse strictly; require `format == "qat-sijill/2"` and a suite in §6.1. Reject unknown suites (`unsupported_suite`) and v1 under a PQ-required policy.
2. Derive `H_id`, `H_aux`, component list/order and id length from the suite. Determine genesis (all-zero of id length).
3. Validate `keys`: exact set of component algorithms (no extra/missing); each `public_key` base64url-decodes to the exact length; recompute `kid` and compare; validate public key (Ed25519 point; ML-DSA/SLH-DSA per FIPS); reject private material; reject duplicate/unknown algs.
4. For each record at position *i*: `sequence == i`; id hex length/format; no earlier duplicate; `prev_hash` equals previous id (genesis at 1); non-decreasing `created_at_us`; rebuild `P_record` from typed fields (unknown members ignored, unsigned); recompute `id` and `digest_aux`; verify **every** component signature over `M_record` in suite order; validate DAG (parents/from/to are strictly earlier node ids; no duplicate parents); register node ids.
5. Check node and edge mirrors exactly; `head`; `as_of_us`.
6. Rebuild `P_bundle`; check `bundle_hash`; verify **every** component bundle signature over `M_bundle`; require exact signature set/order.
7. If `previous_bundle_hash` is present, it is covered by the bundle signatures; whether it points to a trusted predecessor is a relying-party check, not proven by this bundle. If `attestations`/`retention` are present, verify their syntax/integrity and report whether they were appraised (base verifier: not appraised; §8).
8. Report per-suite booleans and stable failure codes; accept only if no failure. Never fall back to v1 or to a subset of components.

### 6.5 Explicit v2 failure codes (proposed)

`unsupported_format`, `unsupported_suite`, `invalid_keys`, `kid_mismatch`, `key_length_invalid`, `signature_count_mismatch`, `signature_alg_mismatch`, `signature_invalid`, `record_id_invalid`, `digest_aux_invalid`, `prev_hash_invalid`, `signature_domain_mismatch`, `bundle_hash_invalid`, `bundle_signature_invalid`, `legacy_suite_not_accepted`, `downgrade_not_allowed`, `attestation_format_unknown`, `retention_claim_invalid`. Codes are stable strings in the report; a verifier MUST NOT collapse a component failure into a generic boolean without naming it.

### 6.6 Downgrade protection

- The suite and domain are inside every record and bundle preimage/signature input. A v2 suite cannot be relabelled by an unsigned member.
- The verifier derives required components from the suite; an attacker cannot drop ML-DSA (or Ed25519) or swap algorithms. Any missing/extra/reordered signature fails.
- No in-band negotiation; a relying party pins an **acceptance policy** (for example `["qat2-hybrid-ed25519-ml-dsa-65", "qat2-cnsa2-ml-dsa-87"]` for new evidence; `qat-sijill/1` only where legacy is explicitly allowed).
- A v1 proof cannot be "upgraded" by adding a suite member; a v2 bundle cannot be verified as v1 even if it contains an Ed25519 subset.
- A suite transition MUST NOT reuse Ed25519 key material as an ML-DSA/SLH-DSA key, and MUST NOT reuse a key across suites without a new `kid`.
- `previous_bundle_hash` and any future migration certificate are advisory linkage, never a downgrade authority.

### 6.7 COSE and EAT envelopes (proposed export)

**None of this is implemented; the existing COSE code only parses a narrow SCITT AIR profile (P-256).** The native v2 JSON bundle remains the authoritative object. A proposed export envelope is:

- `qat-cose-envelope/1`: for a single-component suite (`qat2-cnsa2-ml-dsa-87`), a **COSE_Sign1** [RFC9052] whose payload is the complete serialized v2 bundle bytes; protected headers: `alg` (e.g. −50), `kid` (UTF-8 of a suite key id), `content type` = `application/qat-sijill+json` (proposed local media type; not registered). `external_aad` = ASCII `"qat-sijill/2/cose"` (with a length/domain convention to be fixed in vectors). For hybrid/diversity suites, a **COSE_Sign** with one signer per suite component over the same payload and `external_aad`; every signer must verify. The COSE layer adds transport/interop only; the inner bundle is independently verified.
- **EAT is not the Sijill envelope.** EAT [RFC9711] is a claims set about an entity, not a replay log. EAT is proposed only for *attestation/retention evidence* (§8), with a local profile URI (e.g. `https://qat.steadywrk.app/eat/retention/1`; no IANA registration) and private claims such as `qat_subject_digest` and `qat_retention_claim_hash`. EAT tokens may be protected by COSE_Sign1 or JWS using the suite's algorithms (ML-DSA per RFC 9964; SLH-DSA per the draft; note the same provisional COSE identifier issue).
- **SCITT** (RFC 9942/9943) is a possible later transport profile; this draft makes no SCITT conformance claim and defines no transparency-service receipt. Existing `qat-scitt-air-verify` is a verifier for a specific P-256 COSE_Sign1 draft, not a COSE library and not an issuer.

### 6.8 Migration stages (proposed; no code)

| Stage | What changes | Entry criteria | Exit criteria / rollback |
|---|---|---|---|
| **0 — Current** | `qat-sijill/1`, Ed25519 only. | As shipped. | Stay until stage 1 criteria are met. |
| **1 — Hybrid opt-in** | `qat-sijill/2` + `qat2-hybrid-ed25519-ml-dsa-65` for new evidence; v1 verifiers retained. Independent implementations and published test vectors (positive, wrong component, downgrade, wrong suite). | Vetted ML-DSA-65 library pinned; vectors cross-verified by at least two implementations; no change to v1. | If interoperability or failure rates fail, keep v1 and stop; do not ship a half-hybrid verifier. |
| **2 — Hybrid default / PQ-required policy** | New bundles default to hybrid; verifiers accept v1 only under explicit legacy policy; key lifecycle and `kid` rotation; COSE export tested. | At least one independent verifier passes parity; operational cost measured; key management documented. | Roll back by policy to v1 acceptance; do not rewrite old bundles. |
| **3 — CNSA 2.0 profile** | `qat2-cnsa2-ml-dsa-87` with SHA-384/SHA-512 and ML-DSA-87 only; HSM/isolated key custody; CNSA-specific vectors and guidance review. | Organizational requirement; validated module/key custody; legal/compliance review; independent crypto review. | Never mix CNSA and hybrid records in one bundle; migration is by new bundles, not relabelling. |
| **4 — Legacy sunset** | Emit only v2 suites; retain v1 verification. | Legacy policy has no remaining required consumers; public notice. | Old proofs remain verifiable; verification is not revoked. |

Cross-suite bridging (a certified link from an old v1 key to a new v2 key) is **not specified** in this draft. Until a dual-signed migration object is specified and tested, transition is by issuing new v2 evidence; an old v1 bundle remains valid on its own terms and MUST NOT be represented as PQ-protected even if a later v2 bundle references it.

### 6.9 Status and test vectors to add

No PQ code exists. Required before any claim: FIPS 204/205 known-answer and negative tests for each component; hybrid all-required tests; wrong/missing/extra/reordered signature tests; key length/encoding and `kid` tests; SHA-384/96-hex id tests; downgrade and v1-under-PQ-policy tests; cross-protocol signature-reuse tests; COSE alg/kid/content-type tests with an independent implementation; size/latency benchmarks. Do not call the design "CNSA 2.0 compliant", "post-quantum secure" or "quantum-safe"; the honest line is "Ed25519 today; proposed hybrid/CNSA migration plan".

## 7. WAG Token / Agent Passport Binding for Post-Action Receipts (full profile proposed; optional preview subset implemented in receipt v1)

> **Status.** The **full** `qat-authorization-binding/1` / receipt-v2 profile in this section is **proposed and not implemented**. An **optional preview subset** is implemented in the existing `qat-aegis.receipt/1` under schema **`qat-aegis.authorization-binding/1`**: `kind` (`wag-token` or `agent-passport`), `algorithm` (`sha-256`), a 64-lowercase-hex `digest` (SHA-256 of the artifact), plus optional `action_id`/`issuer` (1–256 characters, unverified metadata). It has no `nonce`, `expires_at`, `dpop_jkt`, `htm`/`htu`, `passport_format`, issuer pinning, action-id equality or mandatory-by-default enforcement, and raw tokens are never accepted. It is covered by the receipt id, the transaction node and the Sijill ledger signatures; see [`AUTH_BINDING.md`](../AUTH_BINDING.md). This section is **mandatory for any future QAT post-action receipt that claims full WAG or Agent Passport binding under this document**; a receipt carrying only the optional preview hash does not satisfy §7 and MUST NOT claim full binding. The rest of §7 (nonce, expiry, DPoP context, issuer pinning, action-id equality, `authorization_digest`, receipt v2) remains a design requirement. Current Aegis receipts bind actor, command digest, before/after roots, observed effects, policy, verdict and commit (see §7.7), and may carry only the optional preview digest; they do not validate a WAG token or passport, bind no DPoP thumbprint, and bind no predecessor call.

### 7.1 Purpose

Call-time authorization (a short-lived token or passport) and post-execution evidence (a receipt) are different artifacts. This section defines a hash-only binding that lets a verifier know **which authorization context was in force** for an action without storing or re-validating the token after it expires. It does not make the receipt an authorization proof; it does not prove the token was valid or the issuer honest (see §7.8). The binding is carried inside the receipt, so it is covered by the receipt's signature and by the Sijill ledger signatures. This is what makes "offline after token expiry" possible: the token itself is not needed to verify the receipt.

### 7.2 The binding object `qat-authorization-binding/1`

```json
{
  "schema": "qat-authorization-binding/1",
  "kind": "wag-token",
  "algorithm": "sha-256",
  "digest": "<64 lowercase hex>",
  "action_id": "<action/call identifier>",
  "nonce": "<authorization nonce>",
  "issuer": "<issuer or passport authority identifier>",
  "issued_at": 1798761600,
  "expires_at": 1798761900,
  "audience": "https://mcp.example",
  "subject": "<optional pseudonymous agent/workload identifier>",
  "htm": "POST",
  "htu": "https://mcp.example/mcp",
  "dpop_jkt": "<optional base64url RFC 7638 thumbprint>",
  "passport_format": "<required only when kind=agent-passport>"
}
```

| Field | Requirement | Meaning / rule |
|---|---|---|
| `schema` | MUST | `"qat-authorization-binding/1"`. |
| `kind` | MUST | Exactly `"wag-token"` or `"agent-passport"`. |
| `algorithm` | MUST | Hash algorithm for `digest`; this revision defines only `"sha-256"`. Unknown values MUST be rejected, not ignored. |
| `digest` | MUST | 64 lowercase hex. For `wag-token`: SHA-256 of the **raw bytes of the access token as presented to the WAG** (compact JWS text or opaque token bytes; not a parsed claim, not a refresh token, not the DPoP proof). For `agent-passport`: SHA-256 of the **passport digest value**: the raw digest bytes if the passport format defines a byte digest; otherwise the UTF-8 bytes of the passport's lowercase digest string exactly as issued. It is **not** a hash of the raw passport credential unless `passport_format` explicitly defines that rule. If the passport has no digest, this revision does not define the binding; do not improvise one. |
| `action_id` | MUST | Identifier of the specific action/call the authorization is bound to. For MCP, the gateway-authoritative call id (or a hash of the canonical request); it MUST equal the action identifier in the receipt (`call_id` for a call receipt; proposed `action_id` for an Aegis v2 receipt). |
| `nonce` | MUST | The authorization challenge nonce or gateway call nonce verified for this call. It MUST equal the nonce recorded in the receipt/authorization context. It is not a receipt-level freshness nonce by itself. |
| `issuer` | MUST | Token `iss` (or passport authority/issuer identifier). The verifier pins trusted issuers/authorities out of band and rejects an unlisted issuer. |
| `issued_at` | SHOULD | Unix seconds; if present, MUST be ≤ `expires_at`. |
| `expires_at` | MUST | Unix seconds; the authorization's expiry. MUST be > `issued_at` when both are present. |
| `audience` | MAY | Token audience/resource indicator; helps cross-replay checks. |
| `subject` | MAY | Optional pseudonymous subject/workload identifier; do not put a human name or raw credential here. |
| `htm`, `htu` | MAY | HTTP method and URI the authorization was bound to (for DPoP-style bindings). If the token is DPoP-bound, the gateway MUST have verified `htm`/`htu`; the receipt records them. |
| `dpop_jkt` | SHOULD when DPoP is used | RFC 7638 JWK thumbprint of the DPoP public key; MUST equal the token's `cnf.jkt` and the proof's key thumbprint. If DPoP is not used, omit it; the binding is then a plain token hash, not sender-constrained. |
| `passport_format` | MUST when `agent-passport` | Identifier/URI of the passport format and digest rule (e.g. a versioned format name). It disambiguates what bytes were hashed. |

If the same authorization covers several calls, each receipt still carries its own binding with its own `action_id`; do not treat one token hash as covering all calls without a per-action nonce/action binding. Never include the raw token, JWT claims, signature, or passport in the binding.

### 7.3 Where the binding enters the preimage and signature

**Receipt v1 changes only by an optional preview member.** The current `qat-aegis.receipt/1` may carry the optional `authorization` object under schema `qat-aegis.authorization-binding/1` (kind, algorithm, digest, optional `action_id`/`issuer`); when present it is covered by the receipt id, the transaction node and the Sijill ledger signatures. Its id preimage otherwise covers `actor`, `operation`, `workspace`, `policy`, `policy_hash`, `confinement`, `before_root`, `after_root`, `effects`, `effect_root`, `execution`, `decision` and `commit`. Unbound receipts serialize and verify exactly as before (14 checks); a bound receipt adds an `authorization-binding` check (15 checks). This preview is **not** the §7 profile: it has no `authorization_digest` member, `nonce`, `expires_at`, `dpop_jkt`, `htm`/`htu` or `passport_format`, and it is optional unless the verifier passes `--require-auth-binding`. Adding the full §7 object to receipt v1 would change the signed bytes and break the existing verifier; it requires the new receipt schema described here.

For a proposed **`qat-aegis.receipt/2`** (or a `qat-mcp-call-receipt/1`):

1. Add members `authorization` (the object in §7.2) and `authorization_digest` = lowercase hex of `SHA-256(ASCII("qat-post-action/authorization/v1") || 0x00 || canonical_json(authorization))`.
2. Compute the receipt id with a new domain that includes the whole receipt **including both members** (for Aegis v2: `SHA-256("qat-aegis/receipt/v2" || 0x00 || canonical_json(receipt without id))`; for `qat-mcp-call-receipt/1`, the receipt hash over its signed preimage including both members).
3. Embed the complete receipt in the signed Sijill transaction node (as Aegis already does with node attributes) or sign it directly as a receipt object. The digest and binding are then covered by: the receipt id, the ledger transaction node, every Sijill record signature, and the bundle signature. Under a v2 suite, they are covered by **all** required signature components.
4. Verification MUST recompute `authorization_digest` from `authorization` and compare; a missing or mismatched member is `authorization_binding_invalid` (or `absent`), never a warning.

A bare v1 Sijill node attribute carrying the same object would be signed by the ledger key but would **not** be covered by the Aegis v1 receipt id. That is not a conforming §7 binding; do not backfill it or present it as current capability. By contrast, the implemented preview carries the optional `authorization` object inside the receipt itself, so receipt-id and transaction-node cover it (and changing it after sealing breaks both).

### 7.4 Verification steps (for a receipt claiming WAG/passport binding)

1. Parse the binding strictly. Require `schema`, `kind` in the two allowed values, `algorithm == "sha-256"`, 64-lowercase-hex `digest`, non-empty `action_id`, `nonce`, `issuer`, integer `expires_at`; require `passport_format` for `agent-passport`; reject unknown members as unsigned/ignored per the enclosing receipt's rules (do not let them influence a decision).
2. Recompute `authorization_digest`; compare with the receipt's `authorization_digest`; reject on mismatch.
3. Rebuild the receipt preimage and recompute the receipt id; then verify the Sijill ledger binding and the ledger/bundle signatures (v1 or v2 suite as applicable). A valid binding on an unverified receipt is meaningless.
4. Check `action_id` equals the receipt's action/call identifier and the canonical request/action hash the receipt claims; reject cross-action reuse.
5. Check `nonce` equals the authorization nonce recorded for this call by the gateway/receipt; reject if absent or different. Check the `issuer` is in the pinned issuer/passport-authority set. If DPoP is claimed, check `dpop_jkt` equals the token thumbprint recorded at the gateway and is present; if not claimed, do not report sender-constraint.
6. If a trusted call time `T` is available (trusted timestamp/anchor or an agreed reference), compare `issued_at <= T <= expires_at` and report `authorization_in_window`; otherwise report `authorization_window_not_established`. `T` is the **call/execution time**, not the time of offline verification. Do not use the verifier's current wall clock as evidence of call-time validity.
7. A receipt that was validly bound and issued before expiry **remains valid evidence after the token expires**. Report `token_expired_at_verification` as informational only; expiry does not invalidate the signed evidence or cause the binding to be ignored.
8. Replay: the offline verifier cannot prove the nonce was not reused at call time. Report `authorization_replay_not_checked` unless the relying party supplies an authoritative nonce/`jti` registry proof or a chain/witness record; the gateway is responsible for one-time use. A receipt presented for a different action/call MUST be rejected by step 4.
9. Report the binding result separately from receipt integrity: `binding_present`, `binding_valid`, `authorization_in_window` (`yes | no | not_established`), `sender_constrained` (`claimed | verified_at_gateway | no | unknown`). Do not print "authorized" from a valid hash.

### 7.5 Anti-replay, expiry and freshness

- **Call time:** the gateway MUST validate the token/passport and DPoP proof (if any), enforce `jti`/nonce one-time use and expiry, and bind the exact action before forwarding. The receipt records the binding after that decision. This is a gateway obligation, not something the offline verifier can recreate.
- **Receipt time:** the binding does not make the receipt fresh. Freshness of the receipt/chain comes from a nonce, trusted time, witness/anchor or the checkpoint chain (see the companion [FRONTIER_STACK.md](../FRONTIER_STACK.md) §1.3). Token expiry of the authorization is independent of receipt freshness.
- **Replay of the receipt:** `action_id`+`nonce` prevent cross-action replay only if the verifier checks them against the action; the receipt's own id/chain prevents silent mutation. A captured receipt can still be re-presented as evidence for the same action; that is not a replay of the action.
- **Never accept** a receipt whose binding was added after the fact without re-signing; never "refresh" `expires_at`; never replace `digest` while keeping the signature.

### 7.6 Privacy

Store hashes only. The raw access token, refresh token, DPoP proof, passport credential and full claim set MUST NOT appear in the receipt, the ledger, logs, previews or the bundle. SHA-256 of a high-entropy token/passport digest is a commitment, not encryption; a low-entropy token/passport value can be guessed, so do not use this binding for low-entropy secrets. `issuer`, `subject`, `audience`, timestamps and `dpop_jkt` can correlate activity; prefer pseudonymous values and data minimisation. Hashing is not anonymization. The evidence bundle's own retention and disclosure rules apply to the binding too; a redacted projection must not reveal the raw token.

### 7.7 What Aegis v0 actually binds today

`qat-aegis.receipt/1` preimage binds: `created_at_us`, `actor` (free-text label), `operation` (`program`, `argv_sha256`, `argv_count`), `workspace` (label, unsalted path hash), `policy`/`policy_hash`, `confinement` (writer-declared), `before_root`, `after_root`, `effects`/`effect_root`, `execution`, `decision`, `commit`, and — only when supplied — the optional preview `authorization` object. It does **not** bind: a validated WAG token; a validated Agent Passport; an authorization `nonce`; a DPoP `jkt`; a verified `issuer`; a token expiry; a gateway decision hash; a predecessor call. (**Preview exception:** the optional `authorization.digest` commits to a WAG token or Agent Passport artifact, with unverified `action_id`/`issuer` metadata; that is a hash commitment, not validation. **No full WAG/passport binding is implemented.**) Aegis receipts remain valid local evidence of their bound fields; they must not be described as bound to a validated token or passport or as satisfying §7.

### 7.8 Limits

The binding is a signed claim **by the receipt signer** that a particular token/passport digest and authorization context was in force. It does not prove: that the token was genuine or not revoked at call time; that the issuer was honest; that the DPoP private key was protected; that the gateway saw the only action under that token; or that the agent's call was the one the human intended. Those require call-time token verification and, for human intent, a separate approval profile (PSEA/Oracle, §9). If the receipt signer is compromised, it can sign a false binding; TEE evidence (§8) can raise the cost but not eliminate it.

## 8. Platform Retention & Ephemerality Attestation (proposed; not implemented)

> **Status.** QAT does not currently support retention schedules, erasure, memory-purge claims, TEE measurements or attestation appraisal. This section defines a proposed claim set and verification contract; it is not a legal retention commitment and must not be described as "30-day erasure guaranteed". Aegis v0 receipts, Sijill bundles and proxy records have no retention field; previews and attributes are plaintext when present; the redacted projection does not erase the original.

### 8.1 Problem and scope

Platforms accumulate prompts, tool arguments, tool results, file content, caches, embeddings, indexes, logs and backups. A "30-day retention" statement is a policy, not proof: originals may be deleted while derived copies remain; keys may be backed up; backups may outlive the schedule; TEE attestations may show that a measured program *reported* deletion without proving all copies are gone. "Cryptographic erasure" (destroying the key that protects encrypted data) can make ciphertext unrecoverable **only if** the data was encrypted under that key, all relevant ciphertext/keys/backups are accounted for, and the key is truly destroyed. That is a narrower claim than "data erased". A retention attestation is evidence about a measured process and a claim; it is not proof of absence.

### 8.2 `qat-retention-claim/1` (embedded in a v2 bundle `retention[]` or referenced by a receipt)

| Member | Type | Meaning |
|---|---|---|
| `schema` | string | `"qat-retention-claim/1"`. |
| `claim_id` | string | Unique id (UUID recommended). |
| `subject` | object | `bundle_hash` and/or `record_ids`/`receipt_ids` the claim applies to. |
| `controller`, `processor` | string | Legal/operational roles; identifiers, not marketing names. |
| `data_classes` | array | e.g. `prompt`, `tool_arguments`, `tool_results`, `file_content`, `derived_index`, `embedding`, `telemetry`. Bounded enumeration; unknown classes are not silently included. |
| `bounded_retention` | object | `policy_id`, `policy_hash`, `max_days` (integer > 0), `starts_at`, `delete_by` (RFC 3339 UTC). `delete_by` MUST be at or before `starts_at + max_days`; a 30-day claim is `max_days: 30`. |
| `derived_stores` | array | Each `{store_id, kind: cache|index|embedding|log|backup|other, encrypted: bool, key_ref, retention_days, excluded: bool, exclusion_reason}`. Every known derived copy MUST be listed or explicitly excluded. |
| `erasure` | object | `method`: `crypto_shred | delete | overwrite | none`; `key_refs[]`; `covered_store_ids[]`; `excluded_store_ids[]`; `scheduled_for`; `evidence_refs[]`. For `crypto_shred`, key destruction evidence is required; for `delete`, physical/logical deletion evidence; `none` means the claim is only a schedule. |
| `attestation_refs` | array | SHA-256 digests of `qat-attestation-evidence/1` objects (§8.3). Empty means no attestation. |
| `limitations` | array | Mandatory plain-language exclusions (backups not under control, third parties, legal hold, etc.). An empty array MUST NOT be used to imply completeness. |
| `issued_at` | string | RFC 3339 UTC. |

Illustrative 30-day claim (schematic; not a vector; no implementation):

```json
{ "schema": "qat-retention-claim/1", "claim_id": "…", "subject": { "bundle_hash": "<hex>" },
  "controller": "Example operator", "processor": "Example platform",
  "data_classes": ["prompt", "tool_arguments", "derived_index"],
  "bounded_retention": { "policy_id": "ret-30d", "policy_hash": "<64 hex>", "max_days": 30,
    "starts_at": "2027-01-01T00:00:00Z", "delete_by": "2027-01-31T00:00:00Z" },
  "derived_stores": [
    { "store_id": "hot-cache", "kind": "cache", "encrypted": true, "key_ref": "kms://ret-30d/cache", "retention_days": 30, "excluded": false },
    { "store_id": "nightly-backups", "kind": "backup", "encrypted": true, "key_ref": "kms://ret-30d/backup", "retention_days": 35, "excluded": true,
      "exclusion_reason": "backup rotation exceeds policy; disclosed, not erased at day 30" }
  ],
  "erasure": { "method": "crypto_shred", "key_refs": ["kms://ret-30d/cache"], "covered_store_ids": ["hot-cache"],
    "excluded_store_ids": ["nightly-backups"], "scheduled_for": "2027-01-31T00:00:00Z", "evidence_refs": ["<sha256>"] },
  "attestation_refs": ["<sha256>"], "limitations": ["Backups excluded; key-destruction evidence covers only listed KMS keys."], "issued_at": "2027-01-01T00:00:00Z" }
```

### 8.3 TEE / EAT evidence binding (`qat-attestation-evidence/1`)

A proposed evidence object (in `attestations[]` of the bundle, or referenced by digest):

```json
{ "schema": "qat-attestation-evidence/1",
  "format": "intel-tdx-quote/v4 | amd-sev-snp-report/v2 | nvidia-nras-eat/jwt | qat-eat/cose",
  "subject_digest": "<hex>", "nonce": "<base64url ≥ 16 B>",
  "evidence": "<base64url vendor evidence bytes/token>",
  "appraisal": "not_appraised", "verifier_policy_hash": "<hex>", "reference_values_hash": "<hex>" }
```

- `format` is a closed set in this revision; vendor formats are carried opaquely and appraised by a vendor-specific verifier pinned out of band. QAT does not implement any appraisal today.
- `subject_digest = lowercase_hex(H_id(canonical_json({domain:"qat-retention-subject/1", claim_id, subject, data_classes, bounded_retention, derived_stores, erasure})))`, using the bundle suite's `H_id` (SHA-256 for v1-style hashing if no v2 suite; SHA-384 for the CNSA/diversity suites). The evidence binds the claim, not the whole bundle (avoid circularity).
- For **Intel TDX** and **AMD SEV-SNP**, the 64-byte `report_data` (for TDX, the TD report's report data field; for SEV-SNP, the attestation report's report data) SHOULD be `SHA-512(ASCII("qat-retention/1") || 0x00 || subject_digest_bytes || nonce_bytes)`. The verifier checks the vendor signature chain (Intel/AMD root/endorsement, TCB, revocation), the measurement of the QAT retention agent/build against pinned reference values, the TCB policy, the binding value and the nonce freshness. TEE.fail-class physical attacks and vendor/firmware trust remain.
- For **NVIDIA** evidence, the NRAS/EAT token's `eat_nonce` binds the nonce and a private claim `qat_subject_digest` carries the digest; GPU measurements/claims are checked against reference values. GPU attestation is not by itself bound to a specific CPU/CVM identity; require explicit binding evidence and state the limitation.
- **QAT EAT profile (proposed, local URI):** `eat_profile` = `https://qat.steadywrk.app/eat/retention/1`; claims include `iat`, `eat_nonce`, optional `ueid`, optional `submods`, `measurements`, `qat_subject_digest`, `qat_retention_claim_hash`, `qat_event` in `retention_policy_loaded | memory_purge | key_destroy | derived_store_delete`, and optional `qat_key_refs_hash`. It is an EAT-profile JSON or COSE token; the URI and claim names are not registered with IANA. A verifier MUST NOT accept an unknown `eat_profile` as this profile.
- **Memory purge:** a `memory_purge` event can attest that a measured component reported a purge/zeroization routine at a time; it cannot prove that no copy existed in RAM, swap, crash dumps, device memory or a hypervisor snapshot, nor that the routine was correct. Do not use it as "data cannot be recovered". Purge claims need the same nonce, measurement and trusted-time treatment as key destruction.

### 8.4 Verification algorithm and report

1. Parse the claim; check schema, required members, unique claim_id, data classes in the allowed set, `max_days`/`delete_by` arithmetic and UTC timestamps. Invalid → `retention_claim_invalid`.
2. Check `subject` binds the bundle/receipts actually being examined; reject a claim for another bundle.
3. Recompute `subject_digest`; for each referenced evidence object check its digest, `subject_digest`, `format`, and that `appraisal` is `appraised` by a pinned verifier (not self-reported). Unappraised evidence is reported as `evidence_not_appraised`; it does not establish anything.
4. Verify vendor evidence: signature chain/endorsements, reference measurements to the QAT retention agent build/config, TCB freshness/revocation, `report_data`/EAT binding, nonce freshness (verifier-chosen or within a bounded window with trusted time).
5. If `erasure.method == crypto_shred`, require evidence of destruction of every key in `key_refs` and coverage of all non-excluded stores; check for key backups/snapshots beyond the claim. If keys are escrowed or backed up, crypto-shred is not established.
6. Check temporal state. Before `delete_by`: report `scheduled` (not erased). At/after `delete_by`: require erasure evidence; without trusted time, report `time_not_established`; with it, report `erasure_evidence_present` only if all covered and no exclusions contradict. Excluded stores MUST be surfaced as `not_covered`.
7. Emit separate booleans: `claim_valid`, `binding_valid`, `evidence_integrity_ok`, `evidence_appraised`, `erasure_corroborated` (only for covered stores with evidence), `not_covered` list, `time_source`. **Never** emit a single "erased: true".

### 8.5 Limits: cryptographic erasure vs attestation

- **Attestation proves a measurement and a report.** A TEE quote can show that measured code ran on genuine hardware and produced the report; it does not prove the code enumerated every copy, that the operator did not copy data elsewhere, that backups were destroyed, or that the vendor/firmware/hardware is uncompromised. TEE.fail and similar physical attacks are in scope for the threat model.
- **Crypto erasure is conditional.** It works only for correctly encrypted data, only if every key (and key backup/escrow/snapshot) is destroyed, and only if no plaintext copy or reversible derived form exists. Ciphertext may remain; the claim is unreadability, not deletion. Keys in KMS/HSM need independent key-destruction evidence and access controls.
- **Derived data is the hard case.** Embeddings, indexes, caches, summaries, logs, telemetry, feature stores and backups are derivations; deleting the source does not delete them. A "bounded derived-data erasure" claim must enumerate each store and key; the schema's `excluded`/`limitations` fields exist so that what is not covered is explicit. An empty exclusions list is a red flag unless the operator truly controls every copy.
- **Time is not trusted.** `starts_at`/`delete_by` are claims. Proving deletion by day 30 needs trusted time or an external anchor; otherwise a report is only as good as the signer's clock.
- **Memory and ephemerality.** TTLs, cache eviction, container teardown and memory purge are not the same as a verified erasure. Swap, crash dumps, hypervisor snapshots, device memory and backups are common residues; a measured purge event is not a proof of absence.
- **Legal and retention conflicts.** Legal holds, statutory retention, litigation, backups and subprocessors may require keeping data; a retention claim must not override a legal obligation. This draft is not legal advice; counsel review is required before any customer-facing retention statement.
- **Evidence is data too.** A Sijill bundle can contain labels, paths, attributes, previews and retention claims; retaining the evidence can retain the very data you claim to delete. Minimize at capture (the proxy already stores digests rather than raw arguments/results), separate the signed original from any redacted projection, and define evidence retention separately. The redacted projection is unsigned and is not encryption; it does not delete the original.

### 8.6 Current status

No retention claim, attestation evidence, TEE measurement, key-destruction evidence, EAT profile or memory-purge code exists in `qat-aegis`, `qat-sijill/1`, `qat-proof` or the CLI. Aegis v0's receipt has no retention member; the bundle contains plaintext previews when opted in. Any future Aegis receipt v2 could include `retention_claim_hash` as a signed member; that is proposed only. Proposed tests: 30-day arithmetic and boundaries; excluded-store disclosure; unlisted derived store; key backup present; wrong `report_data`/nonce; appraiser unset; measurement mismatch; stale TCB; vendor evidence replay; missing trusted time; `crypto_shred` without key evidence; redacted original still present; evidence requiring legal hold. Until implemented, the only honest public wording is: **"QAT does not provide retention or erasure attestation today."**

## 9. Relationship to `draft-yossif-psea`, RATS/EAT and Adjacent Formats

### 9.1 What `draft-yossif-psea` is (verified)

`draft-yossif-psea` is an individual IETF draft by Mohamad Khalil Yossif (Yuthent), unrelated to QAT. Versions `-00`/`-01` (Informational) define Post-Session Execution Assurance as a security model; `-02` (9 June 2026) and the latest active `-03` (8 October 2026) turn it into an **EAT profile** for action-bound, user-verification-gated transaction-confirmation evidence. `-03` uses **JWS Compact Serialization** and **ES256** (P-256 + SHA-256) as the mandatory-to-implement algorithm, a strict EAT-JSON claim set (`jti`, `aud`, `iss`, `iat`, `exp`, `ueid`, `eat_profile`, `psea_tier`, `psea_op`, `psea_counter`, `psea_payload_hash`, `psea_uv`, `psea_proof_version`, optional chain/nonce/device-state claims), a fail-closed action-payload hash binding, a per-attester monotonic counter, and an **optional per-attester hash chain** (`psea_chain_prev` → length-prefixed SHA-256 `chainEntry`). It is a human-approved **authorization** token: the signing key is user-verification-gated (hardware-backed where available); it is not an execution or effect log. `-03` §6.8.4 explicitly states that nothing in a PSEA proof establishes that the signature preceded the effect, and that ordering must come from a boundary that observed both events or an independently anchored log. `-03` §9.1.2 states there is **no post-quantum suite** in that revision; ES256 is the only MTI algorithm, with ML-DSA mentioned as possible future work. These facts are from the archived `-03` text at `https://www.ietf.org/archive/id/draft-yossif-psea-03.txt`; it is an individual draft, not an IETF standard, and no conformance is claimed.

### 9.2 Direct contrast

| Dimension | PSEA (`draft-yossif-psea-03`) | Sijill v1 (implemented) / proposed v2 |
|---|---|---|
| Primary question | Did a present, user-verified human approve this specific action at this moment? | What did the recorded run observe/effect, under what policy and commit outcome, and can a third party recompute it? |
| Temporal center | Approval at execution time; ordering to the effect is explicitly **not** established. | Post-execution snapshot; a ledger record ordering of events, anchored by chain/DAG; no trusted time in v1. |
| Human presence | Central: UV-gated signing key, `psea_uv`; hardware-backed where attested. | **Absent.** Sijill nodes are recorder-signed; no human-presence proof. Oracle v0 is a separate local single-operator signed decision, not UV-gated, not PSEA-conformant. |
| Crypto | JWS, ES256, SHA-256; optional SHA-256 per-attester chain; no PQ suite in -03. | v1 Ed25519 + BLAKE3/SHA-256; proposed v2 hybrid/CNSA/diversity suites, domain separation, COSE export. |
| Authorization binding | The token *is* the authorization evidence; action payload hash bound via `psea_payload_hash`; `psea_tier`/`psea_op`/`aud`/`iss` cross-replay binding. | Receipts bind policy/effects. The **optional preview** `qat-aegis.authorization-binding/1` commits only a kind + SHA-256 digest + unverified metadata; the **full §7 hash binding** (nonce, expiry, DPoP, issuer pinning, action-id equality, receipt v2) is proposed and not implemented. |
| Serialization | JWS compact + EAT-JSON; strict lock-step profile; `additionalProperties:false`. | Canonical JSON ledger snapshot; v2 COSE is proposed export; COSE/EAT not used for the native envelope. |
| Integrity scope | One proof token per action; optional chain is per-attester and deployment-optional. | Snapshot of a ledger: hash chain + parent DAG, mirrors, per-record and bundle signatures; content-addressed receipt/effects in Aegis. |
| Execution / effects | Does not establish the action occurred or what it changed; "binds what is signed to what the Verifier executes" only. | Aegis proves an observed regular-file effect set for a bounded command; proxy records mediated calls; no network/process effects. |
| Ordering | §6.8.4: no ordering input; treat as UNSATISFIED for authorization-before-effect; get it from the surrounding system/an anchored log. | A ledger orders records it contains; cross-boundary/cross-system ordering requires a shared boundary, trusted time or witness. Neither alone solves it. |
| Privacy | Pairwise UEID, optional subject hash, data minimisation; action payload in clear in transport; EAT claims visible. | v1 plaintext; v2 could add commitments/retention claims; redaction is a separate unsigned projection; `qat-zk` not ZK. |
| PQ migration | Not specified in -03; ES256 MTI. | Proposed in §6; not implemented. |

### 9.3 Why PSEA and Sijill are complements, not competitors

PSEA answers *who approved this action*, under a hardware-gated key, and deliberately does not answer *what happened next*. Sijill/Aegis answer part of *what the execution boundary observed*, and deliberately do not claim human presence or approval. PSEA §6.8.4 names the missing ingredient exactly: an execution boundary that records both events, or an independently anchored log that orders them. A Sijill receipt is a candidate **execution-boundary record**; it is not by itself an ordering proof for PSEA, and PSEA is not by itself evidence of effects. A practical composition (not implemented) would:

1. Verify the PSEA proof (signature, action binding, `psea_uv`, freshness, counter/jti, per deployment policy).
2. Record its identifying hashes — `jti`, `psea_payload_hash`, `kid`, `iss`, `psea_tier`, `psea_op` — in the Sijill/Aegis receipt or an `operator_decision`/attachment; never copy raw tokens.
3. Execute the action at a boundary that writes the Sijill receipt/ledger on the same or a related timeline; bind the action/call id (§7) and, where available, a trusted time or witness.
4. Let the relying party verify both: PSEA for approval, Sijill for observed effects/commit; report "authorization-to-effect ordering" as established only if the shared boundary/time evidence actually establishes it.

This would give PSEA an execution/effect complement and give Sijill a human-approval complement — but the wire-level adapter is not specified here, and no PSEA/Sijill interoperability claim is made.

### 9.4 RATS and EAT mapping

RATS [RFC9334] defines roles (Attester, Verifier, Relying Party), Evidence, Endorsements, Reference Values, Appraisal Policy and Attestation Results. EAT [RFC9711] is a claims set about an entity ("a device, some hardware, or some software"; in EAT, "entity" never refers to a person or organization), encoded as CWT or JWT, with profiles and claims such as `eat_nonce`, `ueid`, `submods`, `measurements`, `eat_profile`. Sijill is **not** an EAT: its subject is a ledger snapshot/evidence bundle, not the state of an attesting entity; it has no EAT claim set, no attestation-result semantics and no RATS appraisal. Proposed TEE retention evidence (§8) *would* be EAT/COSE evidence appraised by a RATS Verifier; Sijill would carry or reference the evidence and the receipt, not replace the appraisal.

| RATS/EAT concept | QAT today | Proposed / caution |
|---|---|---|
| Attester | Recorder/ledger signer (software Ed25519), local host. | A measured TEE recorder/retention agent; not implemented. |
| Evidence | Aegis receipt/Sijill bundle are evidence-like records, not RATS/EAT Evidence. | Vendor quotes/EAT tokens as attestation attachments; appraised separately. |
| Verifier / Attestation Results | `qat-verify-wasm`/Aegis verifier check data-structure integrity; no RATS verifier, no attestation result. | Add an external appraiser; report separate booleans; don't call a verify report an attestation result. |
| Endorsements / Reference Values | None; embedded keys unless pinned. | Pin vendor roots, QAT build measurements, TCB policy; keep them out of the bundle's self-asserted data. |
| EAT profile | None. | Local URI profile for retention evidence; no IANA registration; not a Sijill envelope. |
| Non-equivocation / freshness | No trusted time/witness in v1; local witness crate only, not registered. | Use witness/anchor; EAT nonce and `iat` are not trusted time by themselves. |

### 9.5 Multi-hop, causal taint and the gap both sides share

Sijill v1 has a per-ledger hash chain and a parent DAG; it can represent causal ancestry only when a producer records parent links. It has no cross-ledger, cross-agent or cross-process completeness guarantee, and no wire-level taint labels. QAT's `qat-flow` reads a Sijill parent DAG, assigns heuristic confidentiality × integrity labels and blocks a `SECRET` + `UNTRUSTED_EXTERNAL` egress sink; it is structural replay over one proof, does **not** verify signatures, ignores edges and has no soundness claim ([TAINT_LATTICE.md](../TAINT_LATTICE.md)). The proxy's `--taint-lattice` is a single-call heuristic (client-supplied labels are untrusted hints). PSEA's optional chain is per-attester, hash-chain only (no Merkle tree, no cross-attester causality), and PSEA has no effect data. Neither profile today gives a "causal-taint ledger across agents". A future Sijill v2 could carry signed taint labels and handoff records in parent-linked receipts (see the companion [FRONTIER_STACK.md](../FRONTIER_STACK.md) §4.4 and §1.3), but that is a proposal, not this format.

### 9.6 DPoP, CoSAI and adjacent work

DPoP (RFC 9449) is an HTTP sender-constraining mechanism at call time; it is not a receipt format. Sijill does not authenticate HTTP requests, the optional preview binding does not validate anything, and the full §7 WAG binding would not re-validate DPoP. The proposed binding records `jkt`/`htm`/`htu`/token hash as context; call-time verification remains the gateway's job. CoSAI's *MCP Security v2.0* is an OASIS Open Project draft (not Linux Foundation/AAIF) with proposed L3/L4 controls (token binding, immutable logging, manifest pinning, attestation); Sijill/Aegis can be an evidence component in such a deployment, but this draft claims no CoSAI/AAIF conformance, membership or endorsement. SCITT (RFC 9942/9943), Tracekit, Agent Audit Trail and AgentInteractionRecord are adjacent receipt formats; QAT ships narrow verifiers for some (`qat-evidence-verify`), not conformance, and no COSE issuance.

### 9.7 One-paragraph positioning

Sijill is an **autonomous execution/effect ledger** for mediated actions; PSEA is a **human-gated approval token**; RATS/EAT is an **attestation evidence/claims framework**. The three answer different questions. The frontier is to compose them with explicit hashes, a shared execution boundary and honest trust statements: PSEA-like approval for "who approved", Sijill/Aegis for "what the boundary observed and committed", RATS/EAT for "which measured software/hardware was involved". None of the composition adapters is implemented today; this section defines the contrast and the requirements, not a shipped product.

## 10. Conformance and Transition Guidance

### 10.1 Conformance classes

| Class | Scope | Status today |
|---|---|---|
| **V1 producer / V1 verifier** | §3–§4; `qat-sijill/1`; 24 tamper vectors and differential re-sealing tests. | **Implemented** (`qat-ledger`, `qat-verify-wasm`; CLI `qat proof verify`; browser Lens is a companion, not a separate audit). |
| **V2-Hybrid producer / verifier** | §5–§6 with `qat2-hybrid-ed25519-ml-dsa-65`; all components required; BLAKE3-256/SHA-256. | **Proposed; no code, no vectors.** |
| **V2-CNSA producer / verifier** | §5–§6 with `qat2-cnsa2-ml-dsa-87`; SHA-384/SHA-512; ML-DSA-87 only. | **Proposed; no code, no certification.** |
| **V2-Diversity producer / verifier** | §5–§6 with `qat2-diversity-ml-dsa-65-slh-dsa-sha2-128s`. | **Proposed; no code; COSE ID provisional.** |
| **WAG binding producer / verifier** | §7; full binding inside a post-action receipt (Aegis v2 / call receipt). | **Proposed; full profile not implemented; no vectors for it.** Optional preview subset implemented in existing receipt v1 under `qat-aegis.authorization-binding/1` (hash-only; no nonce/expiry/DPoP/issuer validation; 48 Aegis tests + CLI smoke; see [`AUTH_BINDING.md`](../AUTH_BINDING.md)). |
| **Retention appraiser** | §8; retention claims + evidence + external TEE appraisal. | **Proposed; no code; no appraisal implementation.** |
| **COSE export** | §6.7; COSE_Sign1/COSE_Sign over a v2 bundle. | **Proposed; no implementation; existing COSE code is a narrow verifier only.** |

### 10.2 Test vectors required before any v2 claim

Existing v1 vectors MUST remain valid and unchanged. Required new vectors (none exist): one valid bundle per suite; wrong-suite; unsupported suite; missing each component; extra/reordered signature; tampered each component; wrong key length/point; `kid` mismatch; tampered `digest_aux`; wrong id length; modified record/bundle domain; v1 proof under a PQ-required policy; v1/v2 confusion; `previous_bundle_hash` handling; WAG binding present/absent/mismatched digest/wrong action_id/nonce/issuer/expired-at-call/auth-after-expiry; retention claim valid/expired/no evidence/excluded store/measurement mismatch/report_data mismatch/replay; COSE alg/kid/content-type; negative decode and resource-limit cases. Each vector MUST list inputs, expected verdict, failure codes and the verifier version. Until these exist and at least two independent implementations agree, `qat-sijill/2` is not a format implementers should rely on.

### 10.3 Transition guidance from v1

1. **Do not change v1 in place.** Continue to produce and verify `qat-sijill/1` with Ed25519; any suite field or binding added to v1 would be ignored by old verifiers and is not a safe extension. A change to v1 needs a new format identifier.
2. **Publish vectors and an independent verifier before enabling new issuance.** Stage 1 in §6.8 requires cross-implementation parity; a single reference implementation is not enough. The existing Lens is a browser companion for Aegis v1, not an independent audit.
3. **Make suite acceptance a relying-party policy.** Legacy, hybrid and CNSA policies are explicit; a verifier MUST NOT silently accept a weaker suite for a stronger policy. Default to hybrid only after stage-2 criteria; keep v1 verification for old evidence indefinitely.
4. **Separate keys by suite.** New keys, new `kid`s, distinct domains; never reuse Ed25519 key material for ML-DSA/SLH-DSA. Key custody (HSM/secure element/TEE-sealed key) is a separate project; do not claim hardware binding because a key lives in a TEE.
5. **Do not rewrite old evidence.** A v2 bundle may reference a v1 bundle hash (`previous_bundle_hash`), but the old bundle remains Ed25519 evidence. A dual-signed migration object is future work; do not call an old proof PQ-protected.
6. **COSE/SCITT later.** A COSE export is a transport/interop layer; it does not make Sijill conformant to SCITT or EAT. Do not add COSE alg values to a production verifier before the identifiers (especially SLH-DSA) are final and tested.
7. **Bind authorizations under the receipt schema that matches the claim.** The full §7 binding is mandatory for a receipt that claims it and belongs to a future receipt schema; do not silently add it as an unsigned attribute to Aegis v0. The separate optional preview hash binding (`qat-aegis.authorization-binding/1`) is implemented inside receipt v1 and is not the §7 profile; record "binding absent" honestly.
8. **Retention claims are not erasure proofs.** Deploy only with independent evidence, trusted time, legal review and explicit exclusions; keep the separate report booleans.

### 10.4 Implementation status summary

| Feature | Status | Evidence / note |
|---|---|---|
| `qat-sijill/1` Ed25519 + BLAKE3/SHA-256, canonical JSON, chain + DAG, bundle signature | **Implemented** | `crates/qat-ledger`, `crates/qat-verify-wasm`; 24 tamper vectors + differential suite; v1 fixtures. |
| `qat-sijill/2`, ML-DSA-65/87, SLH-DSA, hybrid suites, SHA-384 ids | **Not implemented** | Design only; no PQ code, no vectors. |
| WAG token / Agent Passport binding in a receipt | **Full §7 profile: not implemented.** Optional preview subset: implemented. | Aegis v0 binds actor/command/effects/policy/commit and may carry the optional preview `qat-aegis.authorization-binding/1` hash commitment (kind + SHA-256 digest + optional unverified `action_id`/`issuer`). No token/passport validation, nonce, expiry, DPoP context, issuer pinning or action-id equality. 48 Aegis tests (22 unit + 15 integration + 11 composition). |
| Cross-call Merkle chain / per-call receipt | **Not implemented** | Sijill is a ledger snapshot; Aegis uses a fresh in-memory ledger per transaction; proxy has sequential call records. |
| COSE export / EAT attestation evidence | **Not implemented** | Existing COSE verifier parses a narrow SCITT AIR P-256 draft; no COSE/Sijill issuance. |
| Retention/erasure/TEE measurement attestation | **Not implemented** | No retention/attestation fields in Aegis or Sijill. |
| `qat-zk` selective disclosure | **Implemented; not ZK** | `zero_knowledge:false`; 23 tests re-run 2026-12-27. |

### 10.5 Changes in draft-01 relative to draft-00

The v1 wire format, canonicalization, hash domains, signature rules and verification semantics are unchanged for unbound receipts. This revision restates v1 (§§3–4), adds the proposed `qat-sijill/2` framework (§5), the PQC/CNSA profile (§6), the WAG/Passport binding (§7), retention attestation (§8), the PSEA/RATS/EAT contrast (§9), and conformance/transition/status guidance (§10). It corrects the common EAT citation (RFC 9711, not RFC 9398), records the PSEA `-03` status and its explicit authorization-to-effect ordering limitation, and adds no new wire-format implementation claim beyond noting the optional preview subset: the full §7 profile remains proposed and unimplemented, while `qat-aegis.authorization-binding/1` is implemented as an optional hash-only member of the existing receipt v1 ([`AUTH_BINDING.md`](../AUTH_BINDING.md)). A concise change log is at [sijill-01-changes.md](sijill-01-changes.md).

## 11. Security Considerations

**v1 (implemented).** Embedded-key trust is the main limit: verification proves internal consistency and possession of the embedded key, not that a trusted ledger produced it; pin keys out of band. A valid proof is valid forever — no nonce, expiry, revocation, freshness, trusted time or transparency-log inclusion; an old or truncated proof can be replayed. One Ed25519 key signs every record and the bundle; key compromise permits rewriting history. All fields are plaintext; there is no encryption, redaction extension or retention in the wire format. `observed`/`inferred`, labels, attributes and relations are writer-declared; signatures bind the declaration, not its truth. Unknown members/whitespace are not covered. No domain-separation tag in v1; do not reuse the ledger key for other protocols. The recorder/host is trusted; `enforced` is reported, not attested; no TEE. `qat proof redact` produces an unsigned projection; it does not make the original confidential or deleted. `qat-zk` is not zero-knowledge; hidden counts/compliance are issuer claims.

**Proposed v2 suites.** Security depends on every required component verifying; accepting a subset is a downgrade. Signing a digest (`H_id(P)`) relies on collision resistance of BLAKE3-256/SHA-384; the CNSA profile avoids non-FIPS hashes, the hybrid profile does not. ML-DSA/SLH-DSA implementations are young; pin vetted libraries, validate keys, monitor side-channel advisories, and do not claim FIPS validation without it. Signature sizes enable resource-exhaustion attacks; bound input sizes, parse depth and verification work. COSE identifiers for SLH-DSA are not final; the diversity COSE export is provisional. "CNSA 2.0-aligned" is not a certification; SLH-DSA is not approved for NSS. Hybrid is not "quantum-safe" in a proof sense; it is an engineering hedge.

**WAG/Passport binding (§7).** The binding is only as good as the receipt signer and the gateway that validated the token. It does not prove token validity/revocation, issuer honesty, DPoP key custody or human intent. The gateway must enforce expiry/replay at call time; the offline verifier cannot. Hash-only storage is a commitment, not encryption; low-entropy inputs can be guessed; metadata can correlate. Do not store or log raw tokens/passports. The hash is not a nonce for receipt freshness; a receipt can be re-presented as evidence for the same action.

**Retention attribution (§8).** Attestation and cryptographic erasure are not the same; see §8.5. TEE measurement binding shifts trust to vendor silicon/firmware/attestation service and is exposed to physical and microarchitectural attacks (e.g. TEE.fail); appraisal policy and reference values are part of the TCB; trusted time and complete key destruction are unsolved assumptions unless separately evidenced. Derived stores, backups and legal holds routinely escape "30-day" claims. Do not claim erasure/memory-purge from a signed claim alone.

**Transparency and freshness.** Sijill v1 is a snapshot, not a transparency log; no inclusion/consistency proofs, no split-view detection, no revocation. A local C2SP witness exists in `qat-witness` (not public, Ed25519 type 0x04, no ML-DSA), and the `previous_bundle_hash` chain is not non-equivocation. Independent witnesses/anchors and trusted time remain future work; do not claim F3 finality.

**PSEA/RATS/EAT.** No conformance, interoperability or endorsement is claimed with `draft-yossif-psea`, RATS, EAT, SCITT, COSE, CoSAI or AAIF. A PSEA-like proof and a Sijill receipt prove different things; composition requires an execution boundary and explicit binding.

## 12. IANA Considerations

This document requests **no IANA actions** and creates no registry. `qat-sijill/1`, `qat-sijill/2`, the native suite identifiers, `qat2:` key ids, `qat-authorization-binding/1`, the implemented preview identifier `qat-aegis.authorization-binding/1`, `qat-retention-claim/1`, `qat-attestation-evidence/1`, `qat-aegis.receipt/2` and the local EAT profile URI are local identifiers of this specification; no external registration or IETF status is implied. COSE algorithm values cited for export are from existing IANA registries (EdDSA −8, ML-DSA-65 −49, ML-DSA-87 −50); the SLH-DSA-SHA2-128s COSE value is still a requested value in `draft-ietf-cose-sphincs-plus` and MUST NOT be treated as assigned. No media type (`application/qat-sijill+json` is a placeholder) and no structured syntax suffix is registered. This is a working revision of an individual Internet-Draft, not a standard.

## 13. References

### 13.1 Normative

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997. <https://www.rfc-editor.org/rfc/rfc2119.html>
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017. <https://www.rfc-editor.org/rfc/rfc8174.html>
- [RFC8259] Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017. <https://www.rfc-editor.org/rfc/rfc8259.html>
- [RFC8032] Josefsson, S. and Liusvaara, I., "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017. <https://www.rfc-editor.org/rfc/rfc8032.html>
- [RFC8785] Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020. <https://www.rfc-editor.org/rfc/rfc8785.html> (cited only for MCP manifest canonicalization in companion work; v1 Sijill does **not** use JCS).
- [BLAKE3] O'Connor, J., Aumasson, J.-P., Neves, S., and Z. Wilcox-O'Hearn, "BLAKE3: one function, fast everywhere" (specification). <https://github.com/BLAKE3-team/BLAKE3-specs>
- [FIPS180-4] NIST, "Secure Hash Standard (SHS)", FIPS PUB 180-4, August 2015. <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
- [FIPS204] NIST, "Module-Lattice-Based Digital Signature Standard", FIPS 204, August 2024. <https://csrc.nist.gov/pubs/fips/204/final>
- [FIPS205] NIST, "Stateless Hash-Based Digital Signature Standard", FIPS 205, August 2024. <https://csrc.nist.gov/pubs/fips/205/final>
- [RFC9964] Prorock, M. and O. Steele, "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)", RFC 9964, May 2026. <https://www.rfc-editor.org/rfc/rfc9964.html>
- [RFC9052] Schaad, J., "CBOR Object Signing and Encryption (COSE): Structures and Process", STD 96, RFC 9052, August 2022. <https://www.rfc-editor.org/rfc/rfc9052.html>
- [RFC9711] Lundblade, L., Mandyam, G., O'Donoghue, J., and C. Wallace, "The Entity Attestation Token (EAT)", RFC 9711, April 2025. <https://www.rfc-editor.org/rfc/rfc9711.html>
- [RFC9334] Birkholz, H., Thaler, D., Richardson, M., Smith, N., and W. Pan, "Remote ATtestation procedureS (RATS) Architecture", RFC 9334, January 2023. <https://www.rfc-editor.org/rfc/rfc9334.html>
- [RFC9449] Fett, D., Campbell, B., and J. Bradley, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)", RFC 9449, September 2023. <https://www.rfc-editor.org/rfc/rfc9449.html>
- [CNSA2] NSA, "Announcing the Commercial National Security Algorithm Suite 2.0" (CNSA 2.0), and NSA CNSA 2.0 FAQ/updates. <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF> and <https://media.defense.gov/2025/05/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>. Verify the current FAQ before any compliance statement.

### 13.2 Informative

- [SIJILL00] QAT, "Sijill Proof Wire Format — `qat-sijill/1`", draft-almalkawi-qat-sijill-00, December 2026. [Local copy](draft-almalkawi-qat-sijill-00.md).
- [AEGIS00] QAT, "QAT Aegis — Proof-of-Effect Receipts and Transaction Bundles", draft-almalkawi-qat-aegis-effect-receipts-00, December 2026. [Local copy](draft-almalkawi-qat-aegis-effect-receipts-00.md).
- [FRONTIER] QAT, "QAT Frontier Stack — architecture and gap register", December 2026. [Local copy](../FRONTIER_STACK.md).
- [PSEA03] Yossif, M. K., "PSEA Token Profile: An EAT Profile for Action-Bound, User-Verification-Gated Transaction-Confirmation Evidence", draft-yossif-psea-03, 8 October 2026 (individual; intended Standards Track). <https://datatracker.ietf.org/doc/draft-yossif-psea/03/> · archived text: <https://www.ietf.org/archive/id/draft-yossif-psea-03.txt>. Earlier security-model revision: <https://datatracker.ietf.org/doc/draft-yossif-psea/01/>.
- [PSEA-ORDER] PSEA-03 §6.8.4 "Authorization-to-Effect Ordering" (no ordering input defined; use a boundary or independently anchored log) and §9.1.2 "Post-Quantum Migration" (no PQ suite at that revision; ES256 MTI). Read in the archived text.
- [AUTHZ] `draft-hulea-wimse-agent-mandate-01`, "Verifiable Mandates for Agents Acting Across Administrative Domains", 1 November 2026. <https://datatracker.ietf.org/doc/draft-hulea-wimse-agent-mandate/01/>
- [MANDATE-PROBLEM] `draft-yossif-agent-mandate-problem-00`, "Problem Statement: Verifiable Human Mandates for Autonomous Agent Actions". <https://datatracker.ietf.org/doc/html/draft-yossif-agent-mandate-problem-00>
- [INTENT] `draft-chen-oauth-agent-intent-token-05`, "The Intent Token". <https://datatracker.ietf.org/doc/draft-chen-oauth-agent-intent-token/05/>
- [SPHINCS-PLUS] `draft-ietf-cose-sphincs-plus-12`, "SLH-DSA for JOSE and COSE", 13 December 2026. <https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/12/> (SLH-DSA-SHA2-128s: 32-byte public key, 7,856-byte signature; COSE −61 requested, not final; empty context; only category-1 small parameter sets registered in that draft).
- [SCITT] RFC 9942 (COSE Receipts) and RFC 9943 (SCITT architecture), June 2026. <https://www.rfc-editor.org/rfc/rfc9942.html> · <https://www.rfc-editor.org/rfc/rfc9943.html> (no conformance claimed).
- [COSAI] CoSAI Workstream 4, "Model Context Protocol (MCP) Security, Version 2.0", 12 August 2026 (status Draft; OASIS Open Project). <https://www.coalitionforsecureai.org/wp-content/uploads/2026/09/model-context-protocol-security-v2.0.pdf> (no certification/endorsement claimed; CoSAI is not an AAIF/Linux Foundation project).
- [AAIF] Linux Foundation, "Linux Foundation Announces the Formation of the Agentic AI Foundation (AAIF)", 9 December 2025. <https://aaif.io/news/linux-foundation-announces-formation-of-aaif> (MCP is an AAIF project; QAT has no membership or endorsement).
- [MCP] Model Context Protocol specification 2026-07-28 and roadmap (DPoP planned for the next release, targeted 2027-03-30). <https://modelcontextprotocol.io/specification/2026-07-28> · <https://modelcontextprotocol.io/development/roadmap>
- [TEEFAIL] Chuang, Seto, Berrios, van Schaik, Garman, Genkin, "TEE.fail", IEEE S&P 2026. <https://tee.fail/> (physical DDR interposer attacks on Intel TDX / AMD SEV-SNP / NVIDIA CC; attestation is not trustless).
- [NVIDIA] NVIDIA, "Hopper Single GPU Attestation Example" (JWT with EAT claims). <https://docs.nvidia.com/attestation/quick-start-guide/latest/attestation-examples/hopper_single_gpu.html>
- [INTEL] Intel Trust Authority, "TEE TDX" and TD Integrity. <https://docs.trustauthority.intel.com/main/articles/articles/ita/tee-tdx.html>
- [AMD] AMD SEV-SNP documentation. <https://www.amd.com/en/developer/sev.html>

## Appendix A. Conformance Vector Status

- **v1 (implemented):** 5 checked-in proof files (valid, invalid, error cases) plus 24 mutation tests against `clean-vector.qat-proof`; differential re-sealing tests; see draft-00 §7 and [tamper.rs](../../crates/qat-verify-wasm/tests/tamper.rs). The v1 wire format is unchanged by draft-01, so these remain the v1 conformance suite.
- **v2 (proposed):** **none**. Required vectors are listed in §10.2. Until they exist, no v2 suite, full §7 WAG binding, retention claim or COSE export should be implemented against as if final. The optional preview `qat-aegis.authorization-binding/1` is implemented and tested inside receipt v1 (48 `qat-aegis` tests + CLI smoke), but it is not the full profile and has no v2 vectors.

## Appendix B. Summary of Changes from draft-00

1. v1 wire format and verification restated; no wire change.
2. Added §5 `qat-sijill/2` envelope framework, v2 preimages, domains, keys, report/failure codes (proposed).
3. Added §6 hybrid Ed25519+ML-DSA-65, CNSA 2.0-aligned ML-DSA-87 and ML-DSA-65+SLH-DSA-SHA2-128s suites; downgrade protection; COSE/EAT export sketch; migration stages (proposed, not implemented).
4. Added §7 mandatory (for claims) WAG token / Agent Passport hash binding: fields, receipt-preimage coverage, verification, replay/expiry, privacy, Aegis v0 limits (full profile proposed, not implemented). Implementation-status update: the optional preview subset (`qat-aegis.authorization-binding/1`, hash-only, no nonce/expiry/DPoP/issuer validation) is implemented in existing receipt v1; 48 Aegis tests (22 unit + 15 integration + 11 composition). See [`AUTH_BINDING.md`](../AUTH_BINDING.md).
5. Added §8 retention/ephemerality attestation claims, TEE measurement binding, verification and erasure limits (proposed, not implemented).
6. Added §9 direct contrast with `draft-yossif-psea-03` and RATS/EAT; recorded PSEA's §6.8.4 ordering limitation and §9.1.2 no-PQ-suite statement.
7. Added §10 conformance classes, required vectors and transition guidance; corrected EAT citation (RFC 9711, not 9398).
8. No IANA actions; no implementation or conformance claims added.

**Author's Address:** Yousof Almalkawi, STEADYWRK, Aqaba, Jordan. Repository: <https://github.com/Yousofalali/qat>. Version 01 has not been submitted yet; comments via the repository are welcome.
