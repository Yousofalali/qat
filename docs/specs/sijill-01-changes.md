# `draft-almalkawi-qat-sijill-01` — change log and open implementation items

**Scope of this change.** New files only: `docs/specs/draft-almalkawi-qat-sijill-01.md`, its plain-text rendition `docs/specs/draft-almalkawi-qat-sijill-01.txt`, this change log, and the companion `docs/FRONTIER_STACK.md`. The existing `-00` drafts and all other repository files were not edited. No git commit or push was made. The document is a personal draft, **not an IETF submission**.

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
4. **§7 WAG Token / Agent Passport Binding for Post-Action Receipts (proposed; mandatory for this profile).** Added per the lead's instruction: exact `qat-authorization-binding/1` fields (`kind = wag-token | agent-passport`, `algorithm`, SHA-256 `digest` of the token or passport digest, `action_id`, `nonce`, `issuer`, `expires_at`, plus optional context), where it enters the receipt preimage/id and Sijill signatures, verification steps, anti-replay/expiry rules, hash-only privacy, and the explicit statement that **Aegis v0 does not implement it** (v0 binds actor, command digest, before/after roots, observed effects, policy, verdict, commit).

### Framing added

- **"Authorization is not evidence"** and **"WAG + Passport = Half a System"** in §1.3: call-time authorization (short-lived token/passport) is separated from post-execution evidence; receipts must bind the authorization context by hash and remain verifiable offline after token expiry. A proposed per-call receipt and Merkle chain are referenced (design lives in `docs/FRONTIER_STACK.md` §1.3); neither is implemented.
- A public comparison invitation in §1.4 (any WAG/passport vendor may submit or compare receipts; no unverified claims about named vendors; QAT's own limits disclosed). No vendor has been contacted or has endorsed anything.
- Citation correction: **EAT is RFC 9711 (April 2025); RFC 9398 is not EAT** (it is an IGMP/MLD proxy YANG data model). RATS is RFC 9334; COSE is RFC 9052; DPoP is RFC 9449; ML-DSA for JOSE/COSE is RFC 9964.

## What is still unimplemented / not claimed

- **Post-quantum:** no ML-DSA-65/87 or SLH-DSA code, no hybrid verifier, no suite field in the shipped format, no PQ test vectors, no CNSA 2.0 compliance/certification. Current evidence is Ed25519 only.
- **WAG / passport / DPoP binding:** not implemented in Aegis v0 or the proxy; no OAuth, DPoP, workload identity, sender-constrained token handling, token-to-receipt binding, per-call receipt, cross-call Merkle chain, or offline-after-expiry claim beyond existing Aegis/Sijill bundles.
- **Retention / erasure / TEE:** no retention claim, erasure, memory-purge attestation, TEE measurement, TDX/SEV-SNP/NVIDIA quote collection or appraisal in the tree. No "30-day erasure" or "crypto-shred" claim.
- **COSE/EAT:** no COSE issuance and no EAT profile implementation; existing `qat-scitt-air-verify` parses a narrow P-256 COSE_Sign1 draft only. Sijill is not a SCITT/EAT format.
- **Cross-call taint / multi-agent chain:** not in the Sijill wire format; `qat-flow` remains structural replay over one proof and does not verify signatures; no claims of dynamic causal taint. (See `docs/FRONTIER_STACK.md` §3–§4.)
- **TEE/zkVM/zero-knowledge:** none; `qat-zk` is commitment-based selective disclosure with `zero_knowledge:false`.
- **Aegis receipt v2 / call receipt / migration certificate:** proposed only. Adding the binding or suite changes requires a new receipt/bundle schema, not an in-place edit of `qat-aegis.receipt/1`.
- **Vectors:** no v2, WAG-binding, retention, COSE or EAT vectors exist; §10.2 lists those required before relying on the design.
- **Retention of this evidence itself:** Sijill/Aegis bundles are plaintext when they contain labels/previews; redaction is a separate unsigned projection, not encryption or erasure.

## Verification performed (2026-12-27, this checkout)

- Re-ran `cargo test -p qat-quorum -p qat-flow --locked --offline`: qat-quorum **29 passed** (2 unit + 4 CLI + 22 quorum + 1 doctest); qat-flow **21 passed** (5 unit + 6 CLI + 9 flow + 1 doctest).
- Re-ran `cargo test -p qat-aegis -p qat-zk --locked --offline`: qat-aegis **46 passed** (21 unit + 14 integration + 11 composition); qat-zk **23 passed** (19 unit + 4 CLI) — commitment-based, not ZK.
- `python -m qat_bench claims check` from `python/` **failed** with 6 claims at max L1 and 123 pre-existing site-baseline violations (e.g. unbacked numbers in `docs/aegis-attack-range.html`). The new files were not among the scanned inputs; this is a pre-existing failing gate, not a pass.
- Relative links in the new Markdown files were checked to resolve to existing repository paths (90 relative links checked, 0 broken); external URLs were opened during research where noted in `docs/FRONTIER_STACK.md` §9.
- Not re-run for this review: `qat-verify-wasm` tamper/differential suites, CLI proxy tests, release/registry workflows. v1 conformance claims rest on existing tests/docs.

## Primary sources used for the new sections

EAT RFC 9711 (<https://www.rfc-editor.org/rfc/rfc9711.html>) · RATS RFC 9334 · COSE RFC 9052 · ML-DSA for JOSE/COSE RFC 9964 · `draft-ietf-cose-sphincs-plus-12` (SLH-DSA, COSE −61 requested) · FIPS 204/205 · NSA CNSA 2.0 advisory/FAQ · DPoP RFC 9449 · `draft-yossif-psea-03` (<https://www.ietf.org/archive/id/draft-yossif-psea-03.txt>, §6.8.4 and §9.1.2) · `draft-hulea-wimse-agent-mandate-01` · CoSAI MCP Security v2.0 (OASIS Open Project draft) · AAIF/Linux Foundation formation announcement · MCP specification/roadmap. Full URLs and access notes are in `docs/FRONTIER_STACK.md` §9 and in the draft's §13.
