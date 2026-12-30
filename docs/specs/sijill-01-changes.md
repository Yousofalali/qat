# `draft-almalkawi-qat-sijill-01` — change log and open implementation items

**What this is.** The changes from [version 00](draft-almalkawi-qat-sijill-00.md) to [version 01](draft-almalkawi-qat-sijill-01.md). Version 00 was submitted on 20 December 2026 and is on the [IETF Datatracker](https://datatracker.ietf.org/doc/draft-almalkawi-qat-sijill/). Version 01 is a working revision in this repository and has not been submitted.

**Optional authorization binding.** The full `qat-authorization-binding/1` / receipt-v2 profile in §7 remains **proposed and unimplemented**. A separate, deliberately small **optional preview subset** is implemented inside the existing `qat-aegis.receipt/1` under schema **`qat-aegis.authorization-binding/1`**: `kind` (`wag-token` | `agent-passport`), `algorithm` (`sha-256`), a 64-lowercase-hex `digest` (SHA-256 of the artifact), plus optional `action_id`/`issuer` (1–256 characters, unverified metadata). No nonce, expiry, DPoP, issuer validation/pinning, action-id equality or mandatory-by-default enforcement; raw tokens are never accepted. It is covered by receipt id, transaction node and Sijill ledger signatures. Unbound receipts still verify with 14 checks; bound receipts add an `authorization-binding` check (15). `qat aegis run --auth-kind ... --auth-digest ...` records it; `qat aegis verify --require-auth-binding --expect-auth-kind ... --expect-auth-digest ...` makes it a verifier requirement. See [`AUTH_BINDING.md`](../AUTH_BINDING.md). `qat-aegis` now has **48 passed** (22 unit + 15 integration + 11 composition).

## What changed in the draft

### Wire format

- **`qat-sijill/1` is unchanged.** Ed25519, BLAKE3-256 ids, SHA-256 field, canonical JSON, hash chain + parent DAG, mirrors, bundle hash/signature, and the v1 verification rules are restated, not modified. The v1 fixtures and 24 tamper tests remain the v1 conformance suite.
- Added a proposed **`qat-sijill/2`** framework (not implemented): explicit `suite`, per-suite `keys`/`kid`, `digest_aux`, per-record and bundle `signatures` arrays, domain-separated preimages/signature inputs, `previous_bundle_hash`, optional `attestations`/`retention`, and a longer list of stable failure codes.

### Three substantive new sections (+ one required binding section)

1. **§6 Hybrid Post-Quantum & CNSA 2.0 Profile.** Proposed exact suite identifiers:
   - `qat2-hybrid-ed25519-ml-dsa-65` — Ed25519 + ML-DSA-65, both required; BLAKE3-256 ids + SHA-256; COSE EdDSA (−8) + ML-DSA-65 (−49).
   - `qat2-cnsa2-ml-dsa-87` — ML-DSA-87 only; SHA-384 ids + SHA-512; COSE −50; CNSA 2.0-aligned algorithm set, not a certification; no BLAKE3/SHA-256 in this profile.
   - `qat2-diversity-ml-dsa-65-slh-dsa-sha2-128s` — ML-DSA-65 + SLH-DSA-SHA2-128s; PQ/PQ hedge; **not** CNSA 2.0; COSE SLH-DSA value still requested in `draft-ietf-cose-sphincs-plus-12`, not assigned.
   - Includes wire layout, key-id/validation rules, preimages/signature inputs, full verification algorithm, downgrade protection, size table, COSE/EAT export sketch, and five migration stages with entry/exit criteria and rollback. All proposed; no PQ code or vectors exist.
2. **§8 Platform Retention & Ephemerality Attestation.** Proposed `qat-retention-claim/1` (bounded retention, e.g. `max_days: 30`, `delete_by`; `derived_stores[]` with explicit exclusions; `crypto_shred`/delete/overwrite methods), `qat-attestation-evidence/1` (TDX/SEV-SNP report-data binding; NVIDIA EAT; local QAT EAT profile), verification/report booleans, a worked 30-day schematic, and explicit limits: attestation ≠ erasure proof; crypto erasure is conditional on complete key destruction and copy enumeration; derived data/backups/legal holds escape; trusted time is unsolved; evidence itself retains data. **Not implemented and no current QAT support.**
3. **§9 Direct contrast with `draft-yossif-psea-03` and RATS/EAT.** Verified against the primary sources: PSEA is an individual EAT/JWS profile (ES256 MTI; no PQ suite; user-verification-gated human approval; optional per-attester SHA-256 chain; no effect/execution proof). PSEA-03 §6.8.4 explicitly states no authorization-to-effect ordering input is defined and directs deployments to an execution boundary or independently anchored log; §9.1.2 states no post-quantum suite at that revision. Sijill is positioned as an execution/effect ledger that can complement (not replace) human-gated approval; RATS/EAT roles, the fact that Sijill is not an EAT, and the proposed EAT/TEE attachment path are mapped. No conformance, interoperability or endorsement is claimed.
4. **§7 WAG Token / Agent Passport Binding for Post-Action Receipts (full profile proposed; mandatory for this profile).** Exact `qat-authorization-binding/1` fields (`kind = wag-token | agent-passport`, `algorithm`, SHA-256 `digest` of the token or passport digest, `action_id`, `nonce`, `issuer`, `expires_at`, plus optional context), where it enters the receipt preimage/id and Sijill signatures, verification steps, anti-replay/expiry rules, hash-only privacy, and the explicit statement that **the full profile is not implemented**. Aegis v0 binds actor, command digest, before/after roots, observed effects, policy, verdict and commit, and may optionally carry the separate preview `qat-aegis.authorization-binding/1` hash commitment (kind + SHA-256 digest + optional unverified metadata; no nonce/expiry/DPoP/issuer validation; see [`AUTH_BINDING.md`](../AUTH_BINDING.md)).

### Framing added

- **"Authorization is not evidence"** and **"WAG + Passport = Half a System"** in §1.3: call-time authorization (short-lived token/passport) is separated from post-execution evidence; receipts must bind the authorization context by hash and remain verifiable offline after token expiry. WAG is defined as the IETF Workload Authorization Grant and Agent Passport as the individual IETF draft. A proposed per-call receipt and Merkle chain are referenced (design lives in `docs/FRONTIER_STACK.md` §1.3); neither is implemented. The only implemented binding is the optional preview hash commitment in Aegis receipt v1.
- A public comparison invitation in §1.4 (any WAG/passport vendor may submit or compare receipts; no unverified claims about named vendors; QAT's own limits disclosed).
- Citation correction: **EAT is RFC 9711 (April 2025); RFC 9398 is not EAT** (it is an IGMP/MLD proxy YANG data model). RATS is RFC 9334; COSE is RFC 9052; DPoP is RFC 9449; ML-DSA for JOSE/COSE is RFC 9964.

## What is still unimplemented / not claimed

- **Post-quantum:** no ML-DSA-65/87 or SLH-DSA code, no hybrid verifier, no suite field in the shipped format, no PQ test vectors, no CNSA 2.0 compliance/certification. Current evidence is Ed25519 only.
- **WAG / passport / DPoP binding:** the full `qat-authorization-binding/1` profile is not implemented in Aegis v0 or the proxy; no OAuth, DPoP, workload identity, sender-constrained token handling, token/passport validation, nonce/expiry/issuer-pinned binding, per-call receipt, cross-call Merkle chain, or offline-after-expiry claim beyond existing Aegis/Sijill bundles. The **only** implemented binding is the optional preview hash-only `qat-aegis.authorization-binding/1` inside receipt v1 (SHA-256 artifact digest + optional unverified metadata; optional unless strict verify flags are used); it is not token validation and does not satisfy the full §7 profile.
- **Retention / erasure / TEE:** no retention claim, erasure, memory-purge attestation, TEE measurement, TDX/SEV-SNP/NVIDIA quote collection or appraisal in the tree. No "30-day erasure" or "crypto-shred" claim.
- **COSE/EAT:** no COSE issuance and no EAT profile implementation; existing `qat-scitt-air-verify` parses a narrow P-256 COSE_Sign1 draft only. Sijill is not a SCITT/EAT format.
- **Cross-call taint / multi-agent chain:** not in the Sijill wire format; `qat-flow` remains structural replay over one proof and does not verify signatures; no claims of dynamic causal taint. (See `docs/FRONTIER_STACK.md` §3–§4.)
- **TEE/zkVM/zero-knowledge:** none; `qat-zk` is commitment-based selective disclosure with `zero_knowledge:false`.
- **Aegis receipt v2 / call receipt / migration certificate:** proposed only. Adding the full §7 binding or suite changes requires a new receipt/bundle schema, not an in-place edit of `qat-aegis.receipt/1`; the separate optional preview binding is an additive, optional member of receipt v1 (unbound receipts unchanged).
- **Vectors:** no v2, full WAG-binding, retention, COSE or EAT vectors exist; §10.2 lists those required before relying on the design. The preview binding has unit/integration/CLI tests (48 `qat-aegis` tests total) but no v2 vectors.
- **Retention of this evidence itself:** Sijill/Aegis bundles are plaintext when they contain labels/previews; redaction is a separate unsigned projection, not encryption or erasure.

## Verification performed (27 December 2026)

- Re-ran `cargo test -p qat-quorum -p qat-flow --locked --offline`: qat-quorum **29 passed** (2 unit + 4 CLI + 22 quorum + 1 doctest); qat-flow **21 passed** (5 unit + 6 CLI + 9 flow + 1 doctest).
- Re-ran `cargo test -p qat-aegis -p qat-zk --locked --offline` : qat-aegis **48 passed** (22 unit + 15 integration + 11 composition); qat-zk **23 passed** (19 unit + 4 CLI) — commitment-based, not ZK.
- `python -m qat_bench claims check` from `python/` returns **OK** (6 claims, max L1; 123 pre-existing site-baseline violations unchanged, none new) on the updated docs. The `-01` spec files are not among the scanned inputs.
- Relative links in the new Markdown files were checked to resolve to existing repository paths (90 relative links checked, 0 broken); external URLs were opened during research where noted in `docs/FRONTIER_STACK.md` §8.
- Not re-run for this review: `qat-verify-wasm` tamper/differential suites, CLI proxy tests, release/registry workflows. v1 conformance claims rest on existing tests/docs.

## Primary sources used for the new sections

EAT RFC 9711 (<https://www.rfc-editor.org/rfc/rfc9711.html>) · RATS RFC 9334 · COSE RFC 9052 · ML-DSA for JOSE/COSE RFC 9964 · `draft-ietf-cose-sphincs-plus-12` (SLH-DSA, COSE −61 requested) · FIPS 204/205 · NSA CNSA 2.0 advisory/FAQ · DPoP RFC 9449 · `draft-yossif-psea-03` (<https://www.ietf.org/archive/id/draft-yossif-psea-03.txt>, §6.8.4 and §9.1.2) · `draft-hulea-wimse-agent-mandate-01` · CoSAI MCP Security v2.0 (OASIS Open Project draft) · AAIF/Linux Foundation formation announcement · MCP specification/roadmap. Full URLs and access notes are in `docs/FRONTIER_STACK.md` §8 and in the draft's §13.
