# QAT Frontier Stack — architecture and gap register

**Status:** working design agenda — **not** a claim of implementation, certification, standards status or affiliation. **Date:** 2026-12-27. **Branch:** `feat/aegis-omega`. **Companion documents:** [Sijill draft-01](specs/draft-almalkawi-qat-sijill-01.md) and its [change log](specs/sijill-01-changes.md). **Claim discipline:** [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md), [CLAIMS.md](CLAIMS.md).

**How to read this file.** The user's "frontier stack" is treated here as a design agenda: a list of capabilities worth building, testing and possibly standardising — not evidence that QAT has them. Every item is labelled **implemented** (in tree and tested), **prototype** (in tree but partial or single-path), **proposal** (design only), or **blocked** (needs hardware, an account, a dependency or another party). Where a claim rests on a test, the exact crate and test count are cited; tests we re-ran for this review are marked "re-run 2026-12-27", and documentation claims we did not re-run are marked as such. Nothing in this file should be used as a customer-facing claim without checking the claim ledger.

**One-line summary.** QAT today is a real, local, offline-verifiable evidence system for a narrow set of mediated actions: a recorded Sijill ledger, Aegis proof-of-effect receipts for regular-file effects, a signed MCP policy gate, and a structural taint replay. It is **not** a TEE-attested, zero-knowledge, post-quantum, DPoP-bound, cross-call causal system, and it has no AAIF/CoSAI membership or endorsement. The frontier stack is mostly the distance between those two sentences.

---

## 1. Authorization is not evidence: "WAG + Passport = Half a System"

> **"Zero post-execution proof. Once a short-lived token is used, there is no offline, portable cryptographic receipt proving what the agent actually touched or did."**
>
> **"WAG + Passport = Half a System."**

"WAG" is used here as a generic working term for an agent/MCP gateway, and "Passport" for an identity or credential token (human, workload or agent). Neither term refers to a specific vendor or product, and nothing in this file claims facts about a named gateway or passport implementation. The point is architectural:

**A gateway plus an identity passport answers "may this caller attempt this call now?" It does not answer "what did the run actually do, and can a third party recompute that after the token expired?"** Those are different questions, answered at different times, by different artifacts, with different trust roots.

```
call time                                         post-execution time
─────────                                         ───────────────────
issuer, subject, audience, scope                  actor / workload / build digest
DPoP proof, jkt, ath, htm, htu, nonce, expiry     command / argv digest, tool manifest hash
gateway policy decision                           before/after tree roots
allow / deny / ask                                observed effects + policy verdict + commit/rollback
short-lived access token                          signed receipt + ledger proof; verifiable offline
expires; often unstorable/unverifiable offline    must remain verifiable after token and IdP are gone
```

A short-lived token is an **authorization** artifact. It is intentionally perishable, often is not retained, and proves nothing about effects. A receipt is an **evidence** artifact. It must outlive the token, be portable, and be verifiable without calling the issuer or the gateway vendor.

**Authorization is not evidence.** QAT's contribution — where it is actually implemented — is the post-execution evidence the token cannot supply: a signed receipt binding the actor label, command digest, before/after roots, observed effects, policy, commit/rollback and ledger proof (`qat-aegis`), plus signed session records for the calls a gate observed (`qat proxy`). It does **not** currently implement DPoP, token-to-receipt binding, or a cross-call Merkle chain. Those are proposed below.

### 1.1 What QAT Aegis actually binds today (verified, narrow)

A confirmed effect transaction in the current tree is a signed `qat-aegis.bundle/1` containing an `EffectReceipt` (`qat-aegis.receipt/1`), before/after tree manifests, and a `qat-sijill/1` proof. The receipt binds, under one local Ed25519 ledger key:

- `actor` (free-text label — not authenticated and not bound to a key);
- `operation` (`program`, `argv_hash`, `argv_count` — raw argv is not stored);
- `workspace` (label plus unsalted SHA-256 of the canonical path);
- `policy` and `policy_hash`, `confinement` (backend, `enforced`, `policy_id`, `denial_reporting`, notes — writer-declared);
- `before_root`, `after_root`, `effects`, `effect_root` (regular-file create/modify/delete content effects);
- `execution` (exit code, timeout, duration, stdout/stderr digests and byte counts, optional previews, backend-reported denials);
- `decision` (allow/block + reasons) and `commit` (requested, status, post root, counts);
- `id`, the content id; and the receipt is embedded in a ledger transaction node with effect nodes and a decision node.

The offline verifier performs **14 checks** (proof, receipt id, policy hash, tree roots, diff, effect facts, effect root, policy verdict, ledger-node bindings, commit consistency, and related checks); see [AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md), [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md), and [the Aegis draft](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md). We re-ran `cargo test -p qat-aegis --locked --offline` on 2026-12-27: **21 unit + 14 integration + 11 composition = 46 passed**. `qat-zk` was also re-run: **19 unit + 4 CLI = 23 passed** (the crate is commitment-based selective disclosure, **not** zero-knowledge; see [ZK_STATUS.md](ZK_STATUS.md)).

What the receipt does **not** bind: an authenticated agent identity; an OAuth/DPoP token thumbprint; an action or authorization decision id from a gateway or passport; a cross-call predecessor; a hardware attestation; or effects outside regular-file content in the trial copy. The recorder is trusted; `enforced` is reported by the sandbox, not attested. A committed Aegis receipt is strong local evidence for **one bounded command in one workspace**, not a per-call MCP receipt and not an identity proof.

### 1.2 The missing half: requirements for a post-execution receipt

The following requirements are the design contract for "the other half" of a WAG + passport stack. They are **proposed**; none is implemented end to end today.

| ID | Requirement | Why it matters |
|---|---|---|
| **R1** | **Separate planes.** Authorization (token, DPoP, gateway policy) and evidence (receipt, effect roots, ledger proof) are distinct artifacts with distinct lifetimes. | A token cannot be the evidence; it expires and usually says nothing about effects. |
| **R2** | **Bind the authorization context, not the token.** The receipt carries the token issuer, audience, DPoP key thumbprint (`jkt`), access-token hash (`ath`), `htm`, `htu`, token `jti`, authorization nonce and policy-decision hash. Raw tokens are not persisted. | Links the action to a sender-constrained authorization without leaking the credential; lets a verifier know which authorization context was in force. |
| **R3** | **Bind the action and the tool contract.** Request hash, tool name, server identity, `tools/list` manifest hash, canonical argument hash, policy id/hash. | The receipt must be about the call that was authorized, not merely a call with the same name. |
| **R4** | **Bind the observed outcome.** Before/after state roots, observed effects (or an explicit "not observed" declaration), policy verdict, commit/rollback/blocked outcome. | Authorization is not evidence; effects are. |
| **R5** | **Chain stateless calls.** Each call receipt has a content id and links to a predecessor (`prev_receipt_hash` or a Merkle batch sibling); a per-batch root is included in a Sijill checkpoint. The chain works without transport sessions and survives token expiry and process restarts. | MCP 2026-07-28 removed protocol sessions; a per-call proof must still support multi-call and multi-agent causality. |
| **R6** | **Offline verification after expiry.** A third party can verify the receipt, chain and checkpoint with pinned keys and no token, issuer, IdP, vendor service or network. Expired-token context is data, not a prerequisite. | The user's "zero post-execution proof" gap should not reappear when the IdP is unreachable. |
| **R7** | **Freshness and non-equivocation.** A verifier can distinguish a fresh receipt from a replayed one; a witness/anchor can order checkpoint roots. Token expiry is not freshness. | A valid receipt is valid forever; without a nonce, trusted time or witness, old evidence can be replayed. |
| **R8** | **Default-on and fail-closed where mediation is claimed.** If the configured evidence path cannot record, the mediated action is not forwarded/committed. Coverage is declared explicitly. | An optional signature added later is not a control; silent evidence gaps are worse than declared limits. |
| **R9** | **Minimize and allow disclosure.** Store digests, not raw tokens, prompts or arguments; define what a preview or selective-disclosure projection reveals; keep the signed original and any redacted projection separate. | Evidence is itself sensitive; a receipt that leaks the secret is not deployable. |
| **R10** | **State the trust root.** Today the root is a local software Ed25519 key plus the trusted recorder; future TEE/DPoP add trust anchors but do not make the system "trustless". | Buyers must see which key, host and attestation they are trusting. |

### 1.3 Concrete binding design (proposed): DPoP context → per-call receipt → Merkle checkpoints

**Call-time (gateway, proposed).** The gateway validates an OAuth 2.1 access token (issuer metadata, audience/resource indicator, scope) and the DPoP proof per RFC 9449: `alg`, `jwk`, `htm`, `htu`, `iat`, `jti`, optional `nonce`, optional `ath` (hash of the access token). It confirms the token's `cnf.jkt` equals the JWK thumbprint of the DPoP public key and enforces a replay cache keyed by `(jkt, jti)`/nonce. The result is a call-time **authorization decision**, not evidence of what the call did. QAT's current proxies do not perform OAuth or DPoP; [HTTP_PROXY.md](HTTP_PROXY.md) says so explicitly for `qat proxy-http`.

**Receipt (proposed).** After the call is mediated, the evidence path emits a `qat-mcp-call-receipt/1` with at least:

```json
{
  "schema": "qat-mcp-call-receipt/1",
  "call_id": "uuid-or-content-id",
  "prev_receipt_hash": "<hex or null for the first call>",
  "workflow_id": "<caller-chosen; not a transport session>",
  "seq": 0,
  "issued_at_us": 0,
  "agent": { "workload_id": "spiffe://…", "build_digest": "sha256:…" },
  "authorization": {
    "iss": "https://idp.example", "aud": "https://mcp.example", "token_jti": "…",
    "jkt": "<RFC 7638 JWK thumbprint>", "ath": "<b64u SHA-256 of access token>",
    "htm": "POST", "htu": "https://mcp.example/mcp", "nonce": "…",
    "decision_hash": "<hash of the gateway policy decision>"
  },
  "tool": {
    "server": "…", "name": "…", "manifest_hash": "…", "schema_hash": "…",
    "args_canonical_hash": "…"
  },
  "policy": { "id": "…", "hash": "…", "verdict": "allow|deny|ask", "reasons": [] },
  "outcome": {
    "request_hash": "…", "response_hash": "…", "status": "ok|error|blocked",
    "aegis_receipt_id": "<optional; only when an Aegis transaction ran>",
    "effects": "observed | not_observed | aegis_effect_root",
    "commit": "committed|rolled_back|blocked|not_applicable"
  },
  "taint": { "labels_in": ["…"], "labels_out": ["…"], "rule_version": "…" },
  "receipt_hash": "<hex>",
  "signatures": [{ "alg": "ed25519", "value": "…" }]
}
```

The receipt's signed preimage includes every member except `receipt_hash` and `signatures`; `receipt_hash` is a domain-separated digest over the canonical preimage. Raw tokens, arguments and tool outputs are not included — only hashes. The authorization fields are **context**: they record which DPoP-bound grant was in force. Verification of the receipt does not re-validate the token. A relying party that needs to know the token was valid at call time also needs the issuer's keys/status at that time, a trusted timestamp, or a gateway attestation/signature; that is a separate appraisal.

**Cross-call Merkle chain (proposed).** For each receipt, compute a leaf `L_i = H("qat-call-receipt/leaf/v1" || receipt_hash_i)`. The gateway (or an evidence sidecar) accumulates leaves in a Merkle tree over a defined batch (for example, one workflow or checkpoint interval) and gets the root signed into a `qat-sijill/1` (or `/2`) checkpoint record. A receipt carries, or can be supplied with, an inclusion proof. `prev_receipt_hash` gives a simple linear chain for small volumes; the Merkle root gives compact inclusion proofs and batch anchoring. Neither is implemented today. The proof stays offline-verifiable after the DPoP token expires because the token is not part of the verification equation; only pinned keys, the receipts, the inclusion proofs and the checkpoint are.

**Mapping to what exists.**

| Layer | Shipped now | Proposed (not implemented) |
|---|---|---|
| Authorization | External IdP/gateway (not QAT); QAT `qat-scope` Ed25519 capability tokens for local operations; T0/scope decisions in `qat proxy`. **No DPoP, no OAuth.** | OAuth 2.1 + RFC 9449 DPoP at the gateway; `jkt`/`ath`/`htm`/`htu`/nonce binding. |
| Per-call record | `qat proxy` appends a signed `operator_decision` for each `tools/call` (allow/deny/review) and a best-effort `tool_result` record with response digest, bytes, JSON-RPC id and status; raw arguments and responses are not stored. `--proof-out` writes a `.qat-proof`. | `qat-mcp-call-receipt/1` with authorization context, manifest hash, receipt hash and chain pointers. |
| Effect evidence | `qat-aegis` receipt + bundle for one bounded command's regular-file effects; 14 checks; fresh in-memory ledger per transaction; no persistent Aegis ledger. | Bind an Aegis transaction (or an explicit "effects not observed") to the call receipt; only when the tool is run under Aegis. |
| Cross-call chain | Sijill hash chain inside one ledger, proxy `call_index` sequence, `prev_hash` links; a session proof is a snapshot of one ledger. | Per-call Merkle leaves; batch roots in checkpoints; cross-process/agent lineage; witness/anchors. |
| Offline verification | `qat proof verify`, `qat-verify-wasm`, Aegis verifier, Lens. | Verify receipts + inclusion proofs + checkpoint offline; verify authorization context separately or not at all. |
| Token expiry | Token is not involved; proxy records bake only scope-token id and decision hash. | Receipt remains verifiable; token expiry is irrelevant to integrity; freshness comes from nonce/chain/anchor. |

**What this does not fix.** A receipt proves what the gateway/recorder observed on its mediated path. A call made outside the gateway, a tool that escapes its sandbox, a malicious server, or a compromised recorder can produce a gap or a lie. Log completeness ("no call was omitted") requires host-level mediation, a trusted component or an independent witness; a hash chain alone does not prove absence. Token binding proves possession of the DPoP key at the gateway, not that the human approved the action or that the IdP was honest. Human approval is the separate, human-gated question addressed by Oracle / PSEA-class profiles; see the Sijill draft §9.

**Falsifiers to run before claiming this half works:**

1. Stolen token + no DPoP private key → gateway and receipt must reject/never issue an `allow` receipt; bearer downgrade must fail closed.
2. Replayed DPoP proof (`jti` reuse), wrong `htu`, wrong `htm`, missing/incorrect `ath`, wrong `jkt` → rejected.
3. Receipt replay across calls/workflows/batches; swapped `prev_receipt_hash`; forged Merkle inclusion proof → rejected.
4. Tamper every signed receipt member and the checkpoint; drop a receipt and try to present the reduced chain as complete (must be detectable when a checkpoint/witness commits to the sequence; otherwise document that omission is undetectable).
5. Verify the receipt with the IdP offline, the token expired, and the gateway process gone → must still verify with pinned keys.
6. Pivot the agent outside the gateway (`bash`/`curl`) → must be declared as a coverage gap or blocked by host egress controls; a receipt must not imply coverage.
7. Hold the gateway/recorder key; it can forge history — this is the residual trust root until witnesses/TEE are real.

### 1.4 Public challenge: bring a post-execution receipt

This is a **comparison invitation, not an accusation or a marketing claim**. Anthropic, OpenAI, Okta and any gateway or Agent Passport vendor may submit or compare post-execution receipts under a common test; QAT submits its own Aegis receipt (with the limits above) and does **not** claim to know, benchmark or characterize their products. We make no unverified claims about any vendor, and the comparison must not become mockery or a leaderboard built on non-public data.

A fair challenge scenario: an agent uses a short-lived, sender-constrained authorization; a tool modifies a file and makes an outbound HTTP request; the token then expires and the issuer is offline. The submitter must provide a portable artifact and an offline verifier that let a third party answer, without the vendor, IdP or token: which action was authorized (or at least which authorization context was in force), what was observed to change, under what policy, what was committed or rolled back, and what remains unobserved. The comparison should publish the scenario, raw artifacts, commands, verifier version, what each artifact proves, what it cannot prove, and negative results. QAT's own submission would honestly show: signed local Ed25519 effect receipts for the file effects; no DPoP binding; no cross-call Merkle chain; no TEE; no coverage of the HTTP effect. "May submit" does not imply that any named party has been contacted, will participate, or endorses anything.

**Browser-native verifier work.** An in-browser `verify-receipt` page (drop a receipt, recompute it locally, no upload) is a **planned surface**, not shipped in this change and not claimable until it is implemented, tested against tampered vectors and verified in the live Web GUI. Today's browser artifact is the Aegis Lens (`docs/aegis.html`), which verifies the demo Aegis bundles with WebCrypto + WASM and is documented in [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md); it is not a general post-action-receipt verifier, is not a DPoP/chain verifier, and does not change the "not a separate audit" limit. Do not announce `verify-receipt` until a shipped page exists and passes its tests.

---

## 2. Identity at the gate, blindness inside the runtime

> **"Identity at the gate, blindness inside the runtime. Proves which build called an API, not the tamper-evident causal ledger of every tool call, redaction, and boundary violation inside the run."**

This is the second half of the same category argument, and it is a good critique of identity-only gateways. A gateway can tell you which workload credential or build called an API after checking a token. It typically cannot tell you, from that fact alone, what the run then did inside: which tool calls occurred off the mediated path, what data was read, what was exfiltrated, which boundary denials happened, or how one call caused another. **Identity at a gate is not an execution record.** QAT must be honest about the mirror: it records the mediated slice it can see, and it is blind to the rest unless that slice is extended.

### 2.1 What QAT actually records

| Surface | What is recorded | Where / evidence | Limits |
|---|---|---|---|
| MCP gate (`qat proxy`, stdio) | Each `tools/call` decision (allow/deny/review) becomes a signed `operator_decision` node with tool name, argument digests (BLAKE3 + SHA-256), mapped action/target, policy, verdict, `blocked`, decision hash, reasons, scope-token id if present, optional quorum/taint/immunity layer findings; a best-effort `tool_result` node commits response digest, byte count, JSON-RPC id and ok/error. | `crates/qat-cli/src/proxy.rs`; [HTTP_PROXY.md](HTTP_PROXY.md); [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md); `qat proxy --proof-out` | Only JSON-RPC methods routed through the proxy; raw arguments/results are deliberately not stored, so the receipt proves digests and decisions, not content; `tool_result` correlation is best-effort. Non-`tools/call` methods are denied and recorded, but nothing outside the gate is seen. |
| MCP gate (`qat proxy-http`) | Same `tools/call` gate in front of an HTTP upstream; accepts MCP 2026-07-28 or earlier upstream Streamable HTTP; stdio-facing, not an HTTP server; no OAuth. | `crates/qat-cli/src/proxy_http.rs`; [HTTP_PROXY.md](HTTP_PROXY.md) | No session auth, no DPoP; an agent that can reach the upstream directly can bypass it. |
| Local scope | Ed25519-signed `qat-scope` capability tokens with TTL, revocation tombstones, operation/target grants; T0 default-deny brain. | `crates/qat-scope`; `qat-brain`; [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) §4 | Capability tokens are an authorization layer, not workload identity; they do not prove which build is calling. |
| Aegis runtime | Bounded trial copy; file-content diff; policy verdict; commit/rollback; receipt with before/after roots and observed effects; per-transaction Sijill ledger; OS confinement reported (`enforced`) and `sandbox_denials` only if the backend reports them. | `crates/qat-aegis`; [AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md); [Aegis draft](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md) | Regular-file content only; network/process/messages/payments/computer-use are not typed effects; no TEE; recorder trusted; Windows sample reports `denial_reporting=false`; no live per-call chain. |
| Offline Sijill verification | Ed25519 per record, BLAKE3 content ids + SHA-256 field, hash chain, parent DAG, mirrors, bundle hash/signature; 24 tamper vectors + differential tests documented; browser/WASM Lens. | `crates/qat-verify-wasm`; [Sijill draft-00](specs/draft-almalkawi-qat-sijill-00.md) §6–§7; [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) | Embedded-key trust; a valid proof is not evidence of completeness; v1 has no suite, no retention, no freshness/revocation field. |
| Redaction | `qat proof redact` writes a separate `qat.redacted-proof/1` projection: salted BLAKE3 per-field commitments, optional openings, original verified first; `verify-redacted` requires the original and a pinned key. | [PRIVACY.md](PRIVACY.md); `crates/qat-cli` | The projection is **not signed** and is **not encryption**; the original is not modified or erased; redaction events are not recorded in the signed original. |
| Disclosure commitments | `qat-zk` receives a policy + Sijill proof and emits `qat-zk-receipt/1` with salted BLAKE3 commitments and optional Ed25519 issuer attestation; `zero_knowledge: false`. | [ZK_STATUS.md](ZK_STATUS.md); `crates/qat-zk` | Not zero-knowledge; hidden-record counts/compliance are trusted issuer claims; no zkVM proving. |

### 2.2 What QAT does **not** have (the "blindness" side)

- **No complete tool/syscall ledger.** Only MCP calls through the gate and Aegis's bounded trial are seen. Tools invoked outside the gate — `bash`, `curl`, direct HTTP, another MCP client, a child process that keeps running — are not recorded. `qat-sandbox` confines children it starts; that is not a complete runtime ledger. The Aegis draft itself says network/process effects are outside the transaction and the recorder is trusted.
- **No identity proof at the gate.** QAT does not perform OAuth/DPoP/workload identity attestation; the actor field in an Aegis receipt is a free-text label. It cannot prove "which build called an API". That is a job for the IdP/gateway, and the receipt currently does not bind it (see §1).
- **No TEE, no hardware root, no measured recorder.** `qat doctor` reports TPM *presence/readiness* only and explicitly sets `hardware_attestation.performed=false` and `signing_key: software-ed25519 (not hardware-bound)`; TPM presence is not attestation ([PRIVACY.md](PRIVACY.md) §6, [HARDWARE_MATRIX.md](HARDWARE_MATRIX.md)). There is no TDX/SEV-SNP/NVIDIA quote collection or appraisal in the tree.
- **No cross-call causal chain.** Sijill is a hash chain within a ledger snapshot; proxy records have a sequential `call_index`; Aegis uses a fresh in-memory ledger per transaction. There is no Merkle batch over stateless calls, no cross-workflow/cross-agent lineage, no signed handoff. `qat-flow` operates over one proof's parent DAG and does not verify signatures.
- **No "every boundary violation."** Proxy denials are recorded for calls that reach the proxy; sandbox denials are recorded only when the backend reports them; OS-level denials, egress attempts outside the sandbox, and process-level behavior are not covered. A clean receipt means "no violation recorded on this path", not "no violation occurred".
- **No signed redaction event.** The proxy avoids storing raw arguments/results at capture time and commits digests. For an existing proof, redaction is an unsigned projection verified against the original; there is no in-ledger, signed "field was redacted for reason X" record.
- **Not a SIEM replacement.** QAT produces self-contained evidence bundles; it does not aggregate enterprise telemetry, correlate with identity logs, or monitor the runtime. Where a customer needs SIEM, QAT evidence can be an input; it is not the pipeline.

### 2.3 "Optional signatures + heavy enterprise SIEM plumbing" is the wrong shape

The category argument, stated without claiming anything about a specific competitor: an architecture in which signatures are optional and integrity is reconstructed later in a SIEM has three structural problems. First, the evidence of what happened is no longer self-contained — it depends on the pipeline, retention, parsers and correlation rules of whoever operated the SIEM. Second, absence of a signature or a log line is easy to make indistinguishable from absence of an event. Third, a third party cannot verify the record without access to the vendor's platform. **Mandatory signed evidence at the point of mediation, with an offline verifier, is a different design.** That is the direction QAT claims for its mediated surfaces — and the direction it has not yet extended to the whole runtime.

Requirements for that direction (proposed, and only partly met by QAT today):

1. **Default-on and fail-closed.** For a surface claimed as mediated, every action produces a signed record; if the ledger cannot be written, the action is refused. `qat proxy` already fails closed on ledger failure; Aegis requires a verifiable ledger for a valid transaction. But the surface is opt-in (you must route through the proxy or run under Aegis), and taint/quorum are optional layers.
2. **Self-contained and portable.** The receipt and verifier travel together; no vendor service is required for integrity. Aegis bundles and `.qat-proof` files are self-contained; the Lens/browser verifier is a companion. The `qat-proxy` session record is portable as `.qat-proof`; a per-call receipt chain is not built yet.
3. **Offline first.** Verification must not require the token, IdP, gateway or SIEM. This is true for current Sijill/Aegis signatures; false for anything that depends on a live authorization or attestation service unless the evidence is embedded and its appraisal policy is pinned.
4. **Explicit coverage.** The record declares what it covers: observed file effects only, calls via the gate only, typed network effects absent, unconfined runs invalid. "Not recorded" must never be read as "not done".
5. **Privacy by construction.** Do not store raw tokens/arguments by default; use digests, commitments and separate redacted projections. The proxy's digest-only decision records and the `qat.redacted-proof/1` projection are the current pieces; neither is encryption or a complete privacy story.
6. **No optional signature on the primary path.** A signature that can be turned off while the deployment still looks "protected" is not evidence. QAT's own gap list must include "this file is unsigned" for compose reports, `qat-flow` reports, benchmark output and verifier reports (those are unsigned aids, not signed evidence).

**Status of this positioning:** the critique is sound and can be used as a category argument. It is **not** a claim that QAT covers "the whole runtime" — it does not. The honest pitch is: *within the mediated surface, QAT produces evidence that is signed, portable and recomputable; here is exactly what the mediated surface is and is not.* The frontier work in §4 is largely about widening that surface without pretending it is already wide.

---

## 3. What exists in the tree today (verified baseline)

This baseline is the anchor for every gap claim below. "Re-run" means we executed the test command on 2026-12-27 in this checkout; "documented" means we read the claim/tests and did not re-run them for this review.

| Component | Where | Status and evidence | Honest boundary |
|---|---|---|---|
| **Sijill v1** | `crates/qat-ledger`, `crates/qat-verify-wasm`, `schemas/sijill-proof.schema.json` | **Implemented.** `qat-sijill/1`: canonical JSON, BLAKE3-256 ids, SHA-256 field, Ed25519 per record and bundle; hash chain + parent DAG; mirrors; report. 24 tamper vectors + differential re-sealing tests documented in [Sijill draft-00](specs/draft-almalkawi-qat-sijill-00.md) §7. | Embedded-key trust; no suite field, no PQC, no freshness/revocation, no encryption/redaction in the wire format; records are writer-declared; snapshot, not transparency log. |
| **Aegis effect transactions** | `crates/qat-aegis` | **Implemented for v0 file effects.** Re-run: 21 unit + 14 integration + 11 composition = **46 passed**. 14-check verifier; demo bundles verify offline. | Regular-file content only; recorder trusted; `enforced` self-reported; no TEE; per-transaction fresh in-memory ledger; no retention, no DPoP, no cross-call chain. |
| **qat-zk selective disclosure** | `crates/qat-zk` | **Implemented; not ZK.** Re-run: 19 unit + 4 CLI = **23 passed**. `qat-zk-receipt/1`, salted BLAKE3 commitments, optional Ed25519 issuer attestation. | `zero_knowledge: false`; hidden counts/compliance are issuer claims; no circuit, no zkVM, no browser verifier. |
| **qat-flow taint replay** | `crates/qat-flow`, `docs/TAINT_LATTICE.md` | **Implemented as structural replay.** Re-run: 5 unit + 6 CLI + 9 flow + 1 doctest = **21 passed**. Confidentiality × integrity lattice, egress-sink block, exact path-count blame. | Reads one proof; **does not verify signatures/hashes**; ignores edge records; parent DAG over-approximates data flow; labels/heuristics writer-controlled; no cross-call or OS-level dataflow. |
| **qat-quorum** | `crates/qat-quorum`, `docs/QUORUM.md` | **Implemented authorization artifact.** Re-run: 2 unit + 4 CLI + 22 quorum + 1 doctest = **29 passed**. k-of-n Ed25519 attestations over `(decision_hash, nonce)`, TTL, fail-closed; wired into `qat proxy --quorum-policy` for high-risk calls via `_meta.qat_cert`. | Not consensus/BFT; no HSM/revocation/transparency; demo keys public; whole-certificate replay within TTL; no link to tool-manifest hashes; not wired into `proxy-http` (checked). |
| **Proxy gate (stdio)** | `crates/qat-cli/src/proxy.rs` | **In tree; tested** (unit tests include `quorum_policy_requires_a_bound_certificate_for_high_risk_calls`, `taint_lattice_blocks_a_secret_flowing_to_an_egress_sink`; 5 proxy-http e2e tests documented in the white paper). | Intercepts only JSON-RPC `tools/call`; other methods denied; raw args/results not stored; no OAuth/DPoP/identity; no syscall coverage. |
| **Proxy-HTTP** | `crates/qat-cli/src/proxy_http.rs`, [HTTP_PROXY.md](HTTP_PROXY.md) | **In tree.** Upstream Streamable HTTP for MCP 2026-07-28 and earlier; stdio-facing; no HTTP listener; no OAuth. | Not an MCP gateway-as-a-service; agent can bypass if it can reach upstream; no DPoP. |
| **Witness** | `crates/qat-witness`, [OPERATING.md](../crates/qat-witness/OPERATING.md) | **In tree, local.** C2SP `add-checkpoint`, RFC 6962 consistency proof, state file, Ed25519 type 0x04 cosignature. | Not a public network; no ML-DSA; not registered; does not validate log contents; sign-subtree not implemented. |
| **External-format verifiers** | `crates/qat-evidence-verify`, `qat-scitt-air-verify`, `qat-aat-verify`, `qat-tracekit-verify` | **In tree.** Detects QAT Sijill, Tracekit v2, AAT, SCITT AIR; reports signer/key pinned/log complete/time witnessed separately. | Draft-format, first-party, not conformance-tested; SCITT AIR verifier checks P-256 COSE_Sign1 chains but not a Transparency Service receipt; not a general COSE stack. |
| **Hardware attestation** | `qat doctor`, `docs/PRIVACY.md` §6, [HARDWARE_MATRIX.md](HARDWARE_MATRIX.md) | **Not implemented / blocked.** TPM presence reporting only; `hardware_attestation.performed=false`; software Ed25519 key. | No TDX/SEV-SNP/NVIDIA quote collection, no verifier, no reference values, no key sealing. |
| **Post-quantum** | — | **Not implemented.** Ed25519 only in Sijill/Aegis/Oracle/quorum; `qat-sign`-style suite field absent. | No ML-DSA/SLH-DSA code, no hybrid verifier, no PQ test vectors. |
| **DPoP / OAuth / workload identity** | — | **Not implemented.** No DPoP, OAuth, OIDC, SPIFFE or token exchange in the MCP gates; external IdP assumed absent. | MCP roadmap targets DPoP for its next release (2027-03-30); RFC 9449 is available for HTTP. |
| **Cross-call causal chain / Merkle batches** | — | **Not implemented.** Per-ledger hash chain; per-transaction Aegis ledger; proxy `call_index`; no per-call Merkle leaves/batch roots. | Need per-call receipt format, batch builder, inclusion proof, checkpoint binding. |
| **Threat-intel/advisory feed, radar** | — | **Absent.** No "Poisoned Well", advisory feed, IOC/source provenance store or radar view in the tree (search found none). | No signed advisories, publisher model, confidence labels or UI. |
| **Distribution** | 32-crate Rust workspace, Flutter HUD, `mcp/qat_mcp_server.py`, `packaging/npm`, `packaging/pypi`, Dockerfile, workflows | **Mixed.** Windows/Linux release assets and GitHub artifact attestations in release workflow; thin npm/PyPI launchers in tree; `publish-gh-packages.yml` publishes `@yousofalali/qat-proxy` to GitHub Packages (not npmjs); `publish-mcp-registry.yml` exists. | No crates.io publish workflow, no PyPI publish workflow, no GHCR push, no npmjs publish; MCP Registry publication not verified; `server.json` as checked in has **no** `packages` or `remotes`; package metadata has no `mcpName`; registry publishing requires owner account/namespace and package ownership. |
| **Assurance positioning** | — | **None.** No CoSAI assessment, no AAIF membership, no IETF/SCITT conformance, no certification. | CoSAI v2.0 is an OASIS Open Project draft; AAIF is the Linux Foundation home of MCP. See §5. |

**Re-run note.** `python -m qat_bench claims check` from `python/` was executed on 2026-12-27 and **failed** with 6 claims at max L1 and 123 pre-existing site-baseline violations (for example unbacked numbers in `docs/aegis-attack-range.html`); the new files in this change were not among the scanned inputs. That is a pre-existing gate failure, not a pass and not a result about this document. Re-run `cargo test -p qat-verify-wasm` and the CLI suites before release if the Sijill wire format is changed.

## 4. Gap register: the frontier items

Each entry follows the same contract: status, what exists, what is missing, threat model/trust assumptions, concrete design, integration path, test plan/falsifiers, and what must not be claimed. Items 4.2 and 4.4 lean on §1 and §2 respectively; the remaining items are self-contained.

### 4.1 "Poisoned Well" live threat-intel feed + radar

**Status:** proposal. No advisory feed, source store, confidence model or radar exists in the tree. "Poisoned Well" is a working title; **recommend renaming** to something neutral such as **QAT Advisory Feed** before any public surface. A "radar" without data is a marketing screen, not a product.

**What exists now.** Adjacent primitives, not a feed: `qat-probe` produces signed proofs-of-finding for authorized local fixtures (36 tests documented; [PROBE.md](PROBE.md)); `qat-immunity` builds and verifies signed WASI filter bundles from probe findings ([IMMUNITY.md](IMMUNITY.md), not re-run); `qat-quorum` can require k-of-n approvals; `qat-witness` and Sijill provide append-only-ish evidence containers (local, not public). There is no advisory schema, no publisher/trust-anchor model, no ingestion pipeline, no UI beyond existing reports.

**What is missing.** Publisher identities and key rotation; source/provenance links (primary vs secondary, retrieval time, source digest); an explicit confidence model and criteria; separation of observation from recommendation; expiry/withdrawal/retraction; anti-poisoning and anti-spam controls; an ingestion parser with resource bounds; policy integration that never auto-applies a feed item; a local exposure/"radar" view with honest "no data" states; editorial rules against fear-mongering.

**Threat model / trust assumptions.** (a) **Feed poisoning** — an attacker publishes or mutates advisories to cause over-blocking, alert fatigue, or a denial of service, or to get a malicious rule signed. (b) **Source laundering** — circular citations, screenshots, unattributed claims, AI-generated "reports". (c) **Fear engine** — urgency language, unbacked severity, "act now", anonymous advisories. (d) **Auto-escalation** — a low-confidence item silently becoming an allow/deny rule. (e) **Stale/withdrawn** items kept to keep the radar red. (f) **Privacy** — the radar's asset inventory leaks what a customer runs; queries leak interest. Trust anchors are publisher keys and a curated allowlist, not the feed's own claims. Named publishers and counter-signatures, not token stake, are the Sybil resistance.

**Concrete design.**
- Schema `qat-advisory/1` (proposed, JSON, canonical form): `advisory_id`, `revision`, `issued_at`, `effective_from`, `expires_at`, `withdrawn_at`; `status` in `draft | published | superseded | withdrawn`; `claim_class` in `observation | vulnerability | misconfiguration | campaign | recommendation`; `affected` (product, version range, artifact digest, CPE/purl if available); `sources[]` with `{url, publisher, published_at, retrieved_at, digest, primary: bool, quote}`; `evidence_refs[]` (Sijill bundle hashes, probe PoF ids, raw artifact digests); `confidence` in `unverified | claimed | corroborated | reproduced`, with `confidence_basis` and `what_we_do_not_know[]`; `severity` only when backed by a named rubric and inputs, not adjectives; `indicators[]` with type, value, TTL; `recommendation` separate from `observation` and never imperative; `supersedes`, `correction_of`, `withdrawn_reason`; `publisher` key id and signature.
- Tiers: **T0 feed item** (signed claim, no policy effect), **T1 corroborated** (at least two independent named sources or one reproduced PoF), **T2 verified** (reproduction plus k-of-n reviewer signatures with distinct keys/hosts). Only T2 may be referenced by a shipped policy, and only after a human-signed policy change. T0/T1 appear in the radar with their confidence label and are never auto-block rules.
- **Anti-fear-mongering rules (normative for the feed):** every factual claim cites a retrievable source or a signed artifact; no anonymous advisories; no unbacked counts or "x% of agents are compromised" claims; no imperative calls to action or urgency countdowns; publish "what we do not know" and negative results; corrections are as prominent as the original; expiry is mandatory; no threat map or radar visualisation that encodes sources' unverified claims as fact. A "red" state means "an item with this confidence and this evidence matches your inventory", not "you are under attack".
- **Radar (proposed):** a read-only local view built from a signed local inventory (server identity, tool manifest hashes from §4.5, model/build digests, OS) joined against verified advisories. It shows evidence links, confidence, expiry, affected/not-affected/unknown, and an explicit "not checked" state. No geolocation of attackers, no leaderboards, no fear metrics. It stores no telemetry beyond local state unless opted in.
- **Ingestion:** HTTPS with pinned publisher keys; signed feed manifests; digest-pinned items; strict size/depth budgets; never fetch or execute URLs from advisories during ingestion; no auto-apply; quorum/allowlist for T2; audit trail of ingestion and human approvals in Sijill.

**Integration path.** New crate `qat-advisory` (proposal) + `qat` subcommands `advisory verify|show|diff|ingest`; records for advisory publication and human approval via Sijill; optional radar page/CLI reading a local inventory; policy engine consumes only signed T2 advisories through explicit rule changes. Do not wire a feed into `qat proxy` policy without the signed human gate.

**Test plan / falsifiers.** Red-team the feed: inject fabricated advisories (should never become a policy rule); unsigned or tampered source digests; revoked publisher keys; circular citations; a "campaign" item that tries to trigger mass blocking; duplicate/coordinated submissions (dedupe + rate limits); withdrawn item still displayed; missing "what we don't know"; source URL dead; low-confidence item presented as confirmed. Measure: false-block rate from advisory-derived policy, time-to-withdraw, percentage of claims with retrievable primary sources, ratio of T2 to T0. Kill criterion: if the feed cannot keep false-block rate near zero or cannot source its claims, do not ship a policy-integrated feed.

**Do not claim.** No live feed, no radar, no "early warning", no "threat intelligence" coverage, no autonomous blocking, no counts of threats, no CVE/CNA authority. Do not imply `qat-probe` findings are advisories.

### 4.2 Stateless per-call DPoP + Ed25519 causal chains

**Status:** proposal; **not implemented**. The existing Aegis receipt is real but is per-command, file-effect evidence; the proxy's `.qat-proof` is a session ledger snapshot. Neither binds a DPoP token nor Merkle-chains stateless calls. See §1 for the full framing, requirements R1–R10, the proposed `qat-mcp-call-receipt/1`, the Merkle batch design and the shipped-vs-proposed table.

**What exists now.** `qat proxy` records allow/deny/review decisions and best-effort `tool_result` digests as signed Sijill nodes; `--proof-out` produces an offline `.qat-proof`; `qat-aegis` produces a 14-check effect receipt/bundle; `qat-scope` provides local Ed25519 capability tokens; `qat-quorum` is an authorization artifact. No OAuth/DPoP; no per-call receipt; no cross-call chain.

**What is missing.** A DPoP verifier (or integration with a gateway that does it); token/authorization-context binding; a per-call receipt schema and signer distinct from the full ledger; Merkle batching and inclusion proofs; binding an Aegis transaction to a call; session-less sequencing; a verifier that checks receipts and inclusion proofs offline; replay/freshness handling.

**Threat model / trust assumptions.** Token theft/replay, confused deputy, audience/resource mismatch, JSON-RPC header/body mismatch, gateway bypass, receipt swap/replay, chain truncation/omission, DPoP key theft, clock skew, compromised gateway or ledger key. Trust: the authorization server and issuer metadata; DPoP private-key custody (hardware-backed at L4); the gateway's integrity; the recorder's honesty; pinned ledger keys; ideally a witness/anchor. None of this establishes human approval.

**Concrete design.** As in §1.3: verify DPoP at the gateway; issue `qat-mcp-call-receipt/1` binding `iss`, `aud`, `token_jti`, `jkt`, `ath`, `htm`, `htu`, nonce and the gateway policy-decision hash; bind tool manifest and action hashes; bind the outcome (Aegis receipt id/effect root or explicit `not_observed`); chain receipts with `prev_receipt_hash` and a Merkle batch root recorded in a Sijill checkpoint; verify offline after expiry. Raw tokens and raw arguments are not stored.

**Integration path.** (1) Add DPoP verifier to `qat proxy-http` (or a new HTTP gateway mode that can also be an HTTP server; currently it is stdio-facing and cannot be a URL target). (2) Emit receipts and a per-workflow Merkle batch into a constrained Sijill ledger; include the batch root in `--proof-out`. (3) Add `qat verify-receipts` offline checker. (4) Only then wire Aegis as the effect observer for tools that can run under the Aegis trial. Each step has a kill criterion: if the gateway cannot enforce that all tool calls pass through it, receipts do not establish completeness.

**Test plan / falsifiers.** Listed in §1.3. Add interoperability vectors from RFC 9449 (DPoP proof structure, `ath`, `jkt`), negative token-binding cases, Merkle inclusion/consistency vectors (RFC 9162 style), cross-implementation verifier parity, token expiry/IdP-offline verification, and gateway-bypass tests. Publish raw results including failures.

**Do not claim.** No DPoP support, no OAuth, no "sender-constrained calls", no cross-call causal chain, no per-call receipt, no "offline proof after token expiry" beyond existing Aegis/Sijill bundles. Do not call a `.qat-proof` session snapshot a per-call receipt.

### 4.3 Hardware TEE + zkVM hybrid attestation

**Status:** **TEE — blocked** (no hardware/SDK/quote verification in tree; requires confidential-computing infrastructure, vendor trust anchors, reference measurements and key-release design). **zkVM — proposal** (research spike; no code). **Hybrid — proposal.** Current QAT is software Ed25519; `qat doctor` reports TPM presence only and sets `hardware_attestation.performed=false` ([PRIVACY.md](PRIVACY.md) §6). `qat-zk` is commitment-based selective disclosure, not zero-knowledge (re-run 23 tests; [ZK_STATUS.md](ZK_STATUS.md)).

**What exists now.** Local Ed25519 keys; `enforced` as a sandbox report, not an attestation; optional attachment points documented as future work in [AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md) §4.2/§6; `qat-zk` commitments + optional issuer attestation; local witness. No TDX/SEV-SNP/NVIDIA quote collection, no EAT/RATS appraiser, no measured QAT recorder, no key sealing, no zkVM guest.

**What is missing.** A measured recorder and key; vendor evidence collection (Intel TDX quote, AMD SEV-SNP report, NVIDIA NRAS EAT); an independent Quote/EAT verifier with pinned endorsements, reference measurements and TCB policy; nonce/report-data binding; key-binding; an `attestation` attachment in the receipt/bundle; a RATS Verifier role and appraisal report; zkVM guest, program-id/VK pinning, proof verifier, and a real privacy/soundness analysis.

**Threat model / trust assumptions.** Attestation proves a measurement ran on a genuine platform under a stated trust root; it does **not** prove the code is correct, the operator honest, coverage complete, or the hardware uncompromised. Physical DDR interposers have extracted attestation keys and forged TDX quotes; NVIDIA GPU attestation has been shown not inherently bound to a CVM/CPU identity; TEE.fail and related work are relevant ([tee.fail](https://tee.fail/)). Trust shifts to silicon vendor, firmware/microcode, attestation service, physical security and the operator's configuration; do not call it trustless. For zkVM, soundness/setup and guest correctness are separate assumptions; BLAKE3-heavy traces are expensive; the zk proof does not authenticate the input data.

**Concrete design (proposed).**
- `qat-attestation-evidence/1` (JSON, carried in the bundle payload and covered by the bundle signature): `format`, `evidence_b64u`, `subject_digest`, `nonce`, `verifier_policy_hash`, `reference_values_hash`, `appraisal` (`not_appraised` by default), `appraiser`, `tcb`, `measurement`. For a TEE quote, `subject_digest` is written into `report_data` (TDX/SEV-SNP, 64 bytes) or bound via an EAT claim; `nonce` is fresh and verifier-chosen where possible. The evidence binds the **recorder key/measurement and the receipt/effect root**, not the whole signed bundle (avoid circularity).
- Roles per RFC 9334: Attester = measured QAT recorder/worker (or a retention agent); Verifier = a QAT-compatible appraiser using pinned vendor roots/endorsements and reference values; Relying Party = the consumer deciding what trust to place. An attestation result is an EAT (RFC 9711); Sijill itself is not an EAT.
- zkVM design: a guest that recomputes the policy verdict over a committed effect/claim root (for example, "this committed effect set satisfies policy P and yields decision D"), with public inputs = policy hash, commitment/root, claimed aggregate/bit; witness = full trace; program ID/VK pinned in the receipt. Start with a narrow circuit (allow/block over committed facts), not "all QAT semantics". A TEE can additionally attest that the committed inputs came from a measured recorder; zk alone cannot.
- Hybrid evidence: TEE attests the measured recorder/key; zkVM proves a policy relation over committed data without revealing the full trace. Both are optional attachments; the base receipt remains verifiable without them, with the trust statement adjusted.

**Integration path.** Stand up QAT Aegis in a confidential VM (Intel TDX or AMD SEV-SNP) with a pinned QAT binary and config; implement a collector + vendor verifier; record measurement and evidence hash in the bundle; make verifier output separate `signature_ok`, `evidence_bound`, `measurement_matches`, `tcb_fresh`, `appraised` booleans. zkVM only after a concrete predicate and a benchmark; do not put "ZK" in the product. The witness/anchor remains a separate F3 layer.

**Test plan / falsifiers.** Known-negative vectors: wrong measurement, stale TCB, revoked key, wrong nonce, subject_digest mismatch, evidence from another CPU/CVM, dropped/reordered evidence, evidence claiming a different bundle, TDX quote replay, SEV-SNP VCEK chain failure, NVIDIA token borrowed from another machine (binding check), verifier service offline; zkVM: wrong policy, wrong public inputs, satisfying only part of the trace, VK mismatch, malformed proof, private witness leakage. Measure verify latency, evidence size, and false "attested" outcomes. Falsifier: if the recorder can omit effects or lie about coverage, attestation does not fix F2.

**Do not claim.** No TEE/hardware attestation, no confidential computing, no measured boot, no remote attestation, no "attested enforcement", no zkVM, no zero-knowledge, no "trustless", no "proof the agent was honest". `qat doctor` TPM presence is not attestation. `qat-zk` is not ZK.

### 4.4 Dynamic causal taint lattices across stateless calls, child processes and multi-agent handoffs

**Status:** **mixed.** `qat-flow` is implemented as a structural replay tool (re-run: 21 tests); `qat proxy --taint-lattice` applies a single-call lattice over an assembled trace in tree. Cross-call state, real data-flow propagation through tool results, child-process/syscall coverage, multi-agent handoffs and OS-level egress enforcement are **proposal/blocked**. See §2 for the runtime-blindness framing.

**What exists now.** `qat-flow` reads one `.qat-proof`, labels nodes by heuristics, joins confidentiality (`PUBLIC < INTERNAL < SECRET`) and integrity (`UNTRUSTED_EXTERNAL < TRUSTED`), blocks `SECRET` at an `UNTRUSTED_EXTERNAL` egress sink, and computes exact path-count blame; it explicitly does not verify signatures or hashes, ignores edges for propagation, and says labels may be wrong ([TAINT_LATTICE.md](TAINT_LATTICE.md)). `qat proxy --taint-lattice` (stdio gate) assembles a two-node trace from the call's arguments, explicit `_meta.qat_labels`, URL/host arguments and tool names, runs `qat-flow` in-process, and denies on violation; malformed labels fail closed. Client-supplied labels are hints, not trusted classification. There is no persistence between calls and `proxy-http` does not expose the layer (checked).

**What is missing.** A trustable label source (classification at file/record/dataset origin, not agent-supplied); propagation through actual values (tool output → next tool argument, file read → egress); cross-call state under stateless MCP; child-process inheritance and syscall/egress telemetry; multi-agent handoff and DAG lineage; a signed handoff record; declassification with signed human authority; per-value/field granularity; OS enforcement for `bash`/`curl` pivots; completeness/coverage declarations; binding to receipts and DPoP context.

**Threat model / trust assumptions.** Label spoofing or omission (the default `INTERNAL` misses a real secret; a client can mark data `TRUSTED` to bypass a sink); unlisted egress tools; encoded/chunked/out-of-band exfiltration; parent-DAG over-approximation; false positives causing over-blocking; adversarial tool results; a compromised mediator; the gateway seeing only arguments while data flows through the server; a pivot to an unmediated shell. Sound enforcement requires the data-flow boundary and the egress boundary to be under the same trusted mediation; otherwise labels are advisory.

**Concrete design (proposed).**
- **Label object** `qat-taint-label/1`: `{confidentiality, integrity, provenance_set[], source_class, rule_id, policy_hash, issued_by, issued_at, evidence}`. Labels are signed by a trusted classifier/mediator, not by the agent. Store as signed receipt attributes/ledger attributes, not in an unsigned `_meta` hint.
- **Propagation model:** value- or artifact-level tokens. At minimum: (i) classify file/data sources at read; (ii) classify tool outputs by server identity and content policy; (iii) taint call arguments from the labels of the values that produced them; (iv) join with handoff labels; (v) apply the lattice at every egress sink. Where true data flow cannot be observed, state "propagated by policy over-approximation", not "tracked".
- **Cross-call:** per-call receipt carries `labels_in`/`labels_out`, `rule_version`, and a signed causal parent; the chain in §1.3 provides ordering; a separate `qat-handoff/1` record links agent A's output label set to agent B's input, signed by both, and is included in both ledgers/checkpoints. No declassification unless a signed operator decision (Oracle/quorum) says so.
- **Child processes / pivots:** run agent and tools under a sandbox with deny-by-default egress (or an egress proxy) and OS-level process/network telemetry; attach the sandbox identity to the label. A taint label on a process can then block egress at the OS boundary even when the tool is not MCP. This is **not** a gateway-only feature; without it, a `bash`/`curl` pivot bypasses the gate. Typed process/network effects are future Aegis adapters, not v0.
- **Policy:** default-deny on `SECRET` + `UNTRUSTED_EXTERNAL`; allow explicit trusted channels only by signed policy; log every denial as a signed boundary event; version the rule set; publish false-positive/false-negative measurements.

**Integration path.** (1) Harden label source and remove reliance on client `_meta`; add labels to Aegis/Aegis-adjacent receipts. (2) Extend `qat-flow` to analyze a set of linked proofs and handoff records; still structural, no signature claim unless verified first. (3) Add per-call taint state and causal links to receipts. (4) OS egress enforcement and process telemetry in `qat-sandbox`/worker. (5) Only then claim a dynamic causal lattice. Each stage needs an adversarial benchmark including false positives.

**Test plan / falsifiers.** Secret in an unlabelled file → not caught (must be declared); agent supplies `_meta` label `INTERNAL` on secret arguments → must be ignored or untrusted; shell pivot to `curl`; DNS exfiltration; base64/compressed/chunked exfil; tool result injected from external content → next call; multi-agent split where each holds a partial secret; label tamper; stale labels; trusted-channel override; declassification without authority; parent-DAG false positive; performance under large DAGs; cross-verifier parity. Measure block rate, false-block rate, and unmediated escape rate separately.

**Do not claim.** No "dynamic causal taint across all calls", no "blocks exfiltration even via bash/curl", no "no data leak", no "complete data-flow tracking", no "trusted labels", no "multi-agent taint" today. `qat-flow` is structural replay; a clean result means no rule found in that document.

### 4.5 Continuous `tools/list` schema-hash pinning + quorum attestation

**Status:** **mixed.** Quorum authorization exists and is wired into the stdio proxy; schema-hash pinning, per-call manifest binding, and quorum over manifest changes are **proposal**. Current docs say there is no MCP server pinning or tool-definition hash change tracking ([THREAT_MODEL.md](THREAT_MODEL.md) T-10; [OWASP_MAPPING.md](OWASP_MAPPING.md) ASI04).

**What exists now.** `qat-quorum` (re-run 29 tests) verifies k-of-n Ed25519 attestations over `(decision_hash, nonce)` with TTL and a pinned policy; the strict rule rejects any submitted deny/duplicate/invalid attestation; it is explicitly **not** consensus, has no HSM/revocation/transparency, and its demo keys are public. `qat proxy --quorum-policy` requires high-risk calls to carry a valid `_meta.qat_cert` bound to the T0 decision hash; the certificate is verified, not minted, by the proxy. `qat proxy-http` does not expose the quorum option (checked). `qat proxy-http` reads `tools/list` only to derive `x-mcp-header` parameter headers and drops tools with invalid annotations; it does not hash, pin or alert on the manifest.

**What is missing.** A canonical `tools/list` manifest hash; per-tool schema/description/annotation hashes; a server identity and auth-scope binding; pinning/approval lifecycle; per-call inclusion of the manifest hash; change detection with block/alert/re-approval; quorum bound to the manifest+mutation; a trust store for manifest approvals; a bypass-resistant architecture; tests for pagination/ordering/unknown fields/Unicode.

**Threat model / trust assumptions.** Tool poisoning and full schema poisoning (description/schema/annotations changed after approval, or a malicious server first-use); server impersonation/provider misbinding; two servers with the same tool name; auth-dependent tool lists; pagination/caching drift; MITM; an attacker who can append a signed manifest; quorum collusion (k compromised keys authorize anything); the proxy can be bypassed; first-use trust cannot be pinned in advance. Pinning proves "the manifest equals the approved manifest", not "the tool is safe". Manifest hashing must use a stable canonicalization; MCP payloads are arbitrary JSON, so QAT's v1 canonical JSON is not automatically the right function for MCP data (consider RFC 8785 JCS and explicit number/integer restrictions).

**Concrete design (proposed).**
- `qat-mcp-manifest/1`: `server` (transport, canonical URI/origin, optional TLS SPKI pin), `protocol_version`, `auth_scope_hash`, `retrieved_at`, `manifest_epoch`, `expires_at`, `tools[]` sorted by name. Each tool: `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations` (all treated as untrusted data) — every server-declared semantic field is included; pagination cursors are excluded. Compute per-tool `tool_hash` and a `manifest_hash` over the full sorted list with domain separation (e.g. `H("qat-mcp-manifest/v1", JCS(...))`). A change to a description, schema or annotation must change the hash. If the server's list is auth-dependent, include the identity/scope in the hash and never compare across scopes.
- **Pinning workflow:** first use is untrusted (`unpinned`); a human or a signed policy approves a manifest hash for a scope; store it in a signed trust store (Sijill record or local signed config). On every call, the gateway resolves the manifest the call was authorized against and includes `manifest_hash` in the receipt; on change it blocks or marks `review` until re-approved. A short-lived signed manifest can avoid a full `tools/list` per call, but its hash must be included in the call receipt and its expiry enforced. "Hash every `tools/list` payload per call" — where the call path can fetch it within budget, recompute and compare; otherwise verify the signed manifest epoch.
- **Quorum for high-impact mutations:** define `decision_hash = H("qat-mcp-mutation/v1", manifest_hash, tool_hash, call_hash, policy_hash, nonce, expires_at)`; require a `qat-quorum-cert/1` over it for irreversible/high-value actions. Reuse the existing crate/policy mechanism, with distinct operator keys on separate hosts, not the public demo keys. Bind the nonce and expiry to the exact call; verify before dispatch, and record the certificate digest in the receipt. A schema change itself can require k-of-n approval by separate reviewer keys.
- **Server identity:** a tool name is not an identity. Manifest hash should include server origin/transport and, where available, a pinned server key/cert identity; do not rely on `_meta` self-claims.

**Integration path.** Add a manifest hash/pin module consumed by both `proxy` and `proxy-http`; extend `qat proxy`/`proxy-http` to require pinned manifests under a policy; add `qat mcp manifest hash|diff|approve` (naming provisional); write approvals and receipts to the ledger; wire quorum over the mutation decision. Align with MCP 2026-07-28 `tools/list` determinism/caching rules and `server/discover` where relevant. Remember QAT still speaks 2025-06-18 on the stdio proxy; don't claim modern protocol conformance.

**Test plan / falsifiers.** Byte changes in description/schema/title/annotations; whitespace/key-order-only changes (must not change hash if canonicalization is right); schema `$ref`/composition bombs (bounded parser); duplicate names; Unicode confusables/normalization; pagination/cursor changes; tool added/removed/reordered; auth-scope-dependent lists; server B with same name/schema; MITM/SPKI change; pinned manifest replayed for another server; stale pinned version after rollback; quorum over wrong decision hash/nonce, duplicate signer, expired cert, demo keys; client bypass; manifest fetch failure (fail closed or declared). 

**Do not claim.** No tool-definition pinning, no schema-hash manifest, no "tool integrity", no "quorum-protected tool calls" for `proxy-http`, no server pinning, no immutability, no SRI-style guarantee. Quorum is an authorization artifact, not consensus; k-of-n is only as strong as the independence of the signers.

### 4.6 PQC/CNSA 2.0 dual-signing, COSE/EAT envelopes, retention and taint propagation

**Status:** **proposal.** Current wire format is classical Ed25519 with BLAKE3/SHA-256; no ML-DSA, SLH-DSA, suite field, COSE signing, EAT profile, retention claim, TEE measurement binding or memory-purge attestation exists. `qat-zk` is not ZK; no zkVM. Full proposed design and exact suite identifiers are in the [Sijill draft-01](specs/draft-almalkawi-qat-sijill-01.md) §6 (PQ/CNSA), §7 (WAG/Passport receipt binding), §8 (retention/ephemerality) and §9 (PSEA/RATS/EAT contrast), with a concise change log in [sijill-01-changes.md](specs/sijill-01-changes.md).

**What exists now.** `qat-sijill/1` Ed25519 + BLAKE3/SHA-256 (implemented); Aegis receipts use SHA-256/Ed25519 and a Sijill proof; Oracle uses Ed25519; quorum and witness use Ed25519; COSE is only parsed in the external-format verifiers (`qat-scitt-air-verify`, P-256), never produced; no EAT issuance or appraisal; no TEE measurements; no retention fields. The spec's `-00` version already says post-quantum is absent.

**Design summary.** Proposed `qat-sijill/2` suites: `qat2-hybrid-ed25519-ml-dsa-65` (Ed25519 + ML-DSA-65, both required; BLAKE3-256 + SHA-256 ids), `qat2-cnsa2-ml-dsa-87` (ML-DSA-87 only; SHA-384/SHA-512; CNSA 2.0-aligned algorithm set), and `qat2-diversity-ml-dsa-65-slh-dsa-sha2-128s` (ML-DSA-65 + SLH-DSA-SHA2-128s; not CNSA 2.0; COSE identifier for SLH-DSA is still a requested value in an Internet-Draft). All components required, suite in every signed preimage, explicit domains, no in-band downgrade, legacy v1 only under explicit policy. COSE export via COSE_Sign1/COSE_Sign; EAT is used for attestation/retention evidence referencing a Sijill bundle hash, not as the Sijill envelope. Retention claims (`qat-retention-claim/1`, e.g. a 30-day bounded-retention claim) are evidence/attestations, **not** proof of erasure; crypto erasure is bounded by key destruction and complete copy enumeration. Taint labels become signed receipt attributes; they inherit the same suite. Keep hashes strong; don't call a signature suite "quantum-safe" as a proof. CNSA 2.0: ML-DSA-87, ML-KEM-1024, AES-256, SHA-384/512, LMS/XMSS; SLH-DSA is not approved for NSS. Verify current NSA guidance before any compliance statement.

**Test plan / falsifiers.** Known-answer vectors for each suite and component; tampered-component tests (one signature bad → reject); stripped/downgraded suite; v1 proof under PQ-required policy; cross-protocol signature reuse; wrong hash length for CNSA IDs; malformed key encodings/lengths; COSE alg/kid confusion; EAT profile mix-up; performance/size benchmarks (ML-DSA-65 3,309-byte sig, 1,952-byte pk; ML-DSA-87 4,627/2,592; SLH-DSA-SHA2-128s 7,856/32); COSE interop with an independent implementation; retention negative cases (expired claim with no erasure evidence, unlisted derived store, key backup present, TEE measurement mismatch, report_data not bound, replay); taint label propagation under the new signature suite. 

**Do not claim.** No post-quantum, hybrid, CNSA 2.0 compliance, COSE, EAT, ZK/zkVM, TEE, retention/erasure, memory-purge attestation, or taint-at-wire. Current claim: Ed25519 signed, with proposed migration. Do not call a 30-day retention statement a guarantee.

### 4.7 Multi-language artifacts, Official MCP Registry sync, directory automation

**Status:** **mixed / blocked on owner accounts and missing packages.** In-tree packaging exists; crates.io/npmjs/PyPI/GHCR publication is not evidenced; the Official MCP Registry workflow exists but publication is unverified, and the checked-in `server.json` has no `packages` or `remotes`. Registry namespace ownership and upstream package ownership are the hard gates.

**What exists now (verified files).** 32-crate Rust workspace (`Cargo.toml`, workspace version 2.5.0); release workflow for Windows/Linux assets + SBOM + GitHub artifact attestations; Flutter HUD; `mcp/qat_mcp_server.py` (local stdlib Python stdio MCP server); thin launchers in `packaging/npm` (`@yousofalali/qat-proxy`) and `packaging/pypi` (`qat-proxy`); `packaging/docker` and `Dockerfile` (built/tested in the release workflow, no push found); `.github/workflows/publish-gh-packages.yml` publishes the npm launcher to **GitHub Packages**, not npmjs, and install requires a token; `.github/workflows/publish-mcp-registry.yml` verifies the pinned `mcp-publisher` with Sigstore, validates `server.json`, and publishes via GitHub Actions OIDC only when the repository is `Yousofalali/qat`; `server.json` names `io.github.yousofalali/qat`; `smithery.yaml`, `glama.json` descriptors; `.claude-plugin`/plugin distribution; [DISCOVERY.md](DISCOVERY.md) IndexNow workflow and sitemap. No crates.io publish workflow; no PyPI publish workflow; no GHCR/OCI push; no observed publication evidence for the registry or packages (we did not run publishing).

**What is missing.** Actual published packages reachable by the Registry; `server.json` `packages[]`/`remotes[]` entries pointing to real, public package/container locations (or a public remote); package-level ownership metadata (`mcpName` in npm package metadata for registry verification; equivalent per package type); matching versions; crates.io/npmjs/PyPI tokens or trusted publishing configured by the owner; GHCR image with signatures/SBOM; dependency-ordered release automation; registry publication smoke test from a clean machine; directory/awesome-list submission process (manual review, one entry per list, disclosure); anti-spam/rate-limit handling; a maintainer-approved PR bot or none at all.

**Owner-account and anti-spam constraints.** The Official MCP Registry is in preview; namespaces are authenticated (`io.github.<user-or-org>/*` for GitHub; domain reverse-DNS for domains; package ownership is verified). The workflow is correctly guarded to the canonical repository; a fork cannot publish under `io.github.yousofalali`. The registry is deliberately permissive in moderation (it removes illegal content, malware, spam and non-functioning servers, but "consumers should assume minimal-to-no moderation"); mass-created servers, duplicates under several names, marketing-stuffed descriptions and broken entries are removable. Upstream registries (npm/PyPI/Docker) do the deeper moderation. For awesome-lists and directories: each list has its own rules; submit one accurate entry, disclose authorship, never auto-open PRs, never mass-create entries, never astroturf ratings. "Directory automation" should mean a maintainer-approved, rate-limited checklist — not a bot that spams lists.

**Concrete design (proposal).** A `release-distribution` job, gated on a signed tag and maintainer approval: (1) check version consistency across Cargo, npm, PyPI, Docker, `server.json`, plugin; (2) build/test; (3) publish in order: crates.io (if chosen), npmjs/PyPI, OCI image to GHCR with SBOM + provenance/signature; (4) update `server.json` with the real package/OCI location and publish metadata to the Registry using OIDC; (5) verify installs from clean environments; (6) open directory PRs only via a human, with a template and disclosure. Keep secrets out of forked PRs; use OIDC/trusted publishing where supported. Pin third-party actions. Record the publication as evidence (not a claim of registry endorsement). Do not publish from this review.

**Test plan / falsifiers.** Clean-machine install from each channel; `mcp-publisher validate server.json` against the live schema; registry search API shows the version; package metadata ownership proof; version drift fails CI; missing SBOM/signature fails; takedown/withdrawal drill; rate-limit and duplicate-submission tests; no secrets in logs. Falsifier: if the server is local-only and has no public install path, the Registry cannot be used honestly; fix packaging first.

**Do not claim.** No "published on the Official MCP Registry", no npmjs/PyPI/crates.io/GHCR publication, no "verified publisher", no Marketplace listing, no awesome-list acceptance, no "multi-language support" claim beyond the thin launchers/existing Python server. No membership or endorsement from the MCP Registry, AAIF or any directory.

### 4.8 Platform MCP choke points and IETF agent-mandate collision

**Status:** **blocked/proposal.** QAT is a process-level gate and evidence library, not a platform. There is no mandatory platform hook, no IdP integration, no mandate parser, and no conformance to any IETF agent-authorization draft.

**What exists now.** Integrations and surfaces: `qat proxy`/`proxy-http` (process-level MCP gate), `qat wrap` (discovery), MCP stdio server (`mcp/qat_mcp_server.py`), Claude Code plugin/skill metadata, Python/Node clients and adapter recipes, GitHub Action, model/agent manager docs ([INTEGRATIONS.md](INTEGRATIONS.md), [AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md) §4.8). Enforcement exists only where the operator routes calls through QAT or runs Aegis around a command. `qat proxy-http` is not an HTTP listener, so a client that can only store a URL cannot point at it; it also does not do OAuth. These are real platform-adoption limits.

**Choke points to design for.** (1) Host/harness tool-approval and tool-dispatch hooks (Claude Code, Codex, Cursor, DSH and similar); (2) MCP gateway/sidecar (the natural WAG insertion point); (3) OS/sandbox egress and syscall mediation; (4) IdP/authorization server issuing DPoP-bound tokens and workload identity; (5) MCP server-side enforcement for direct clients; (6) registry/marketplace and CI supply chain; (7) the evidence verifier and witness as post-execution consumers. QAT's evidence should be produced at the earliest choke point that sees the call and the effect; a gateway-only deployment cannot see host-level tools.

**IETF collision (verified, moving).** Several 2026 drafts now define *authority/mandate* artifacts, not execution evidence: `draft-hulea-wimse-agent-mandate-01` (Verifiable Mandates for Agents Acting Across Administrative Domains, Nov 2026) defines signed mandate chains, authority assertions and validation profiles; `draft-yossif-agent-mandate-problem-00` scopes verifiable human mandates for autonomous agent actions; `draft-chen-oauth-agent-intent-token-05` defines an Intent Token; `draft-klrc-aiagent-auth-01` works through agent authentication/authorization; OAuth identity chaining and transaction tokens are also in flight; MCP's own roadmap targets DPoP for its next release (2027-03-30). These are individual or WG drafts, not standards to claim conformance with. The collision is practical: a receipt that invents its own authority chain duplicates the mandate layer; a mandate that never observes effects cannot answer "what did the agent do?". **QAT should be the execution-evidence complement, not a mandate issuer.** The receipt should record hashes/identifiers of the mandate/token/authorization context that was in force, and leave authority validation to the IdP/validator. Do not parse or execute mandate claims as instructions in QAT; do not call Sijill a mandate, consent record or human-presence proof.

**Concrete design.** Add a signed, optional `authorization_context` to receipts (hashes of mandate/token IDs, issuer, validator result hash), not the raw token; a hook/adapter contract per host; an HTTP gateway mode that can be a URL target and validates DPoP itself or trusts an authenticated upstream with a signed header; an egress/sandbox bridge for unmediated tools; a compatibility matrix (not conformance) against MCP 2025-06-18/2025-11-25/2026-07-28 and the IETF drafts; a policy for rejecting requests whose authorization context conflicts with the gateway's observed principal. For a public profile, contribute mappings to the relevant venues rather than self-declaring alignment.

**Test plan / falsifiers.** Host bypass (call the MCP server directly), header/body mismatch, token from wrong issuer/audience, mandate replay/expired mandate, conflicting `_meta` identity vs authenticated principal, gateway crash before ledger write (must not forward), direct tool execution outside the hook, DPoP key rotation, cross-org validation with pinned trust anchors. Measure coverage: fraction of tool calls actually routed through the choke point; an unmeasured "99% coverage" is not evidence.

**Do not claim.** No "platform-level enforcement", no "covers all agent tools", no mandate support, no OAuth/DPoP, no MCP 2026-07-28 conformance, no IETF/AAIF alignment or endorsement. State the exact integration point and what bypasses it.

### 4.9 Assurance-profile positioning

**Status:** **proposal (mapping), no certification.** See §5 for the CoSAI MCP Security v2.0 L3/L4 mapping and the AAIF relationship. QAT does not claim CoSAI compliance, membership, alignment or endorsement, and is not an AAIF member. A mapping table is a self-assessment and an implementation agenda, not an audit.

---

## 5. Standards positioning: CoSAI MCP Security v2.0 (L3/L4) and the AAIF

### 5.1 What the sources actually are

- **AAIF.** The Agentic AI Foundation is a Linux Foundation project announced 2025-12-09 with MCP, goose and AGENTS.md as founding projects. MCP is therefore governed under the AAIF/Linux Foundation ecosystem. QAT is **not** a member, contributor to AAIF governance, or endorsed project. "Position under AAIF" can only mean "implement MCP-compatible evidence and participate as an independent open-source project"; it does not mean affiliation.
- **CoSAI.** The Coalition for Secure AI is an **OASIS Open Project** (launched July 2024), separate from the Linux Foundation and AAIF. Its Workstream 4 published *Model Context Protocol (MCP) Security — Version 2.0* (PDF dated 12 August 2026, approved by the CoSAI Project Governing Board 8 January 2026; document status: Draft). It defines 12 threat categories and four cumulative assurance levels: L1 Sandbox, L2 Internal, L3 Production, L4 Regulated. L3 targets production workloads with sensitive/business-critical data, full auditability; L4 assumes active adversaries, regulatory audit obligations, strong tenant isolation and workload attestation. Controls are MUST/SHOULD across eight dimensions. The paper itself says the profiles can be verified and that automated checks are future work — it is guidance, not a certification scheme. QAT has no CoSAI assessment or endorsement.
- **Correction to a common citation.** RFC 9398 is *not* the Entity Attestation Token; it is a YANG data model for IGMP/MLD proxy devices. The EAT is RFC 9711 (April 2025), and should be cited as such. RATS is RFC 9334; COSE is RFC 9052; DPoP is RFC 9449. We verified these at the primary sources listed in §9.

### 5.2 Proposed mapping (self-assessment, not a CoSAI assessment)

The relevant L3/L4 controls and QAT's honest position:

| CoSAI dimension / control | L3 requirement (summary) | L4 requirement (summary) | QAT today | Gap / proposed direction |
|---|---|---|---|---|
| **Identity & auth — token binding** | Sender-constrained tokens (DPoP or mTLS) for all delegated operations involving sensitive data; "token binding is a hard requirement at Level 3." | Sender-constrained tokens with hardware-attested key material where supported. | **Not met.** No OAuth/mTLS/DPoP; local scope tokens only. | DPoP verifier + receipt binding (§1); hardware-backed DPoP keys at the gateway. |
| **Identity & auth — agent/workload identity** | Standardized workload identity (e.g. SPIFFE/SPIRE SVIDs) tied to code versions. | Workload identity with cryptographic attestation that the execution environment matches the declared manifest. | **Not met.** Aegis actor is a free-text label; no workload identity; no attestation. | Bind workload ID/build digest into receipts; later TEE appraisal (§4.3). |
| **Identity & auth — credential storage** | Secrets manager with automated rotation. | Long-lived signing/identity keys in hardware-backed or isolated keystores where available. | **Not met.** Local software Ed25519 files under `QAT_HOME`; no HSM/key custody story. | Key custody, rotation/revocation; never claim hardware binding. |
| **Authorization & delegation — tool-level** | ABAC/PBAC plus TBAC evaluating the specific tool request against verifiable agent identity before execution. | Continuous real-time TBAC, anomaly detection, automated revocation. | **Partial.** T0/scope gate with policy and optional quorum; no verifiable identity; no continuous evaluation. | Manifest pinning + DPoP + identity; policy engine integration; keep "T0 gate" language. |
| **Authorization & delegation — human-in-the-loop** | Centralized approval policies with step-up auth for high-impact actions; approvals traceable to initiating request. | Multi-party approval workflows for irreversible/high-value operations with continuous context validation. | **Partial/prototype.** Oracle v0 single operator, signed request/response, TTL; quorum artifact exists and proxy requires a cert for high-risk calls under `--quorum-policy`; no step-up auth, no multi-party UX, no continuous validation, no identity binding. | Bind approvals/mandates into receipts; independent operator keys/hosts; no claim of "multi-party approval" until deployed. |
| **Tool definition integrity** | Cryptographically pin approved tool definitions; changes require review and re-approval. | Signed tool-definition manifests with change approval and rollback; unsigned definitions rejected at runtime. | **Not met.** No manifest hashing/pinning; proxy-http only reads tools/list for headers. | §4.5 manifest schema + pinning; quorum over manifest change. |
| **Transport — message integrity** | Application-layer digital signatures over the full JSON-RPC message body (e.g. ECDSA P-256). | Signatures with unique nonces and time-windows. | **Not met for MCP messages.** Sijill signs its own records; no JSON-RPC message signatures; no nonce/time-window binding. | Per-call receipt/chain; if message signing is adopted, use the same suite policy and DPoP context. |
| **Logging & observability — action logging** | Comprehensive logging of tool invocations, auth decisions, cache/header mismatches and security failures, with full parameter redaction. | Immutable, tamper-evident logging of all interactions. | **Partial.** Signed proxy records + Aegis receipts; raw args/results not stored; but only mediated calls, no auth/cache/header decisions, and a single key can rewrite history (not immutable). | Coverage expansion; witnesses/anchors; per-call receipts; don't claim "tamper-evident logging of all interactions". |
| **Tool schema integrity** | Safe JSON Schema 2020-12, strict validation, no undeclared fields where feasible. | Signed schema manifests, bounded validation budgets, policy review of widening constructs. | **Partial/not met.** Proxy-http parses tool schemas for headers and drops invalid annotations; RSI/probe schemas exist; no signed manifest. | Manifest canonicalization + bounded validation; separate schema-integrity tests. |
| **Supply chain — server provenance** | Code-signing verification before installation; SBOM tracking. | Code signing, SBOM, reproducible builds, binary authorization; block servers without signed SBOM in window. | **Partial.** Release artifacts + GitHub artifact attestations and SBOM; no MCP server signing, no reproducible-build claim, no binary authorization. | Distribution hardening (§4.7); signed tool packages; don't claim SLSA level. |
| **Isolation & sandboxing** | Strong container isolation (e.g. gVisor, Kata), no shared runtime across trust boundaries. | Strong tenant isolation with attested workload identity; TEE/confidential containers where threat model/regulation supports. | **Partial.** Aegis OS confinement (Windows AppContainer + Job Object; Linux Landlock + seccomp) for the trial child; proxy is not a sandbox. No TEE. | Worker/microVM path; TEE optional; don't claim L3/L4 isolation for MCP gateways. |
| **Agent identity / attestation** | — | Cryptographic attestation verifying execution environment matches declared manifest. | **Not met.** No attestation; `qat doctor` TPM presence only. | §4.3. |

**Conclusion of the mapping.** QAT is currently a **component supplier** for parts of L3 (traceability/redaction patterns, signed records, a gate, a quorum artifact, an offline verifier) and has **no** evidence for satisfying L3 or L4 as an MCP deployment. A deployment could use QAT as one input to an L3/L4 programme alongside DPoP/mTLS, workload identity, gateway policy, SIEM/monitoring, code signing/SBOM and (for L4) attestation and multi-party approval. Do not print "CoSAI L3/L4 compliant", "AAIF member", "MCP Certified" or "official alignment". If a mapping is published, label it: "Proposed mapping to the CoSAI MCP Security v2.0 draft; not reviewed, certified or endorsed by CoSAI/OASIS or AAIF/LF."

---

## 6. Priority matrix (impact × effort × dependency)

Impact = evidence/security value if real; effort = engineering + validation + external dependencies; dependencies are on other items or outside parties. Priority is a recommendation for the next 90 days, not a product roadmap commitment.

| # | Item | Impact | Effort | Depends on | Priority | Recommended move |
|---|---|---|---|---|---|---|
| 1 | `tools/list` manifest hash + pinning in proxy/proxy-http | High | Medium | Manifest schema, JCS/canonicalization, ≤4.1 server policy | **P0** | Build + test now; no external account needed. |
| 2 | Per-call receipt + authorization context + cross-call Merkle chain | High | Medium–High | DPoP verifier or gateway integration; receipt schema; Sijill checkpoint; Aegis hook | **P0** | Spec (done in draft), prototype receipt/chain in a branch; do not claim until independently verified. |
| 3 | DPoP/OAuth verification in an HTTP gateway mode | High | High | OAuth 2.1/DPoP library, IdP test setup, HTTP server role (proxy-http currently stdio-facing) | **P1** | Pair with an auth team; RFC 9449 test vectors; no custom crypto. |
| 4 | Cross-call taint + label provenance + OS egress for pivots | High | Very high | Trusted labels, receipts chain, sandbox/egress, process telemetry | **P1/P2** | Narrow experiment: one data class, one egress sink, one OS backend; publish false positives. |
| 5 | PQC suite v2 + hybrid/ML-DSA-87/CNSA + COSE export | High (long-term) | Medium–High | Vetted FIPS 204/205 libraries, test vectors, independent verifier, format bump | **P1** | Prototype format + vectors offline; no production claim until independent parity. |
| 6 | Retention/ephemerality claims + TEE measurement binding | Medium–High | High | TEE/attestation (§4.3), KMS/key destruction, trusted time, legal review | **P2** | Spec claims (done); pilot in a confidential VM; keep "attested claim, not erasure proof" wording. |
| 7 | TEE attested recorder / key custody | High | Very high | Hardware, vendor verifiers, reference measurements, physical trust | **P2** | Design partner + confidential-VM spike; no "trustless" claims. |
| 8 | zkVM policy-compliance proofs | Medium | Very high | Circuit/guest, policy semantics, crypto review, performance | **P3** | Research spike only; no product claim. |
| 9 | Advisory feed + radar ("Poisoned Well") | Medium | Medium | Publisher trust, sources, editorial policy, moderation | **P2** | Write schema + guardrails; do not ship a policy-integrated feed before evidence quality exists. |
| 10 | Registry/packages/directories | Medium | Low–Medium | Owner accounts, real packages, `server.json` packages/remotes, `mcpName`, clean installs | **P1** (owner-gated) | Fix packaging/metadata; only then publish; no automated list spam. |
| 11 | Platform choke points + mandate-context binding | High | High | Host hooks, IdP/mandate drafts, HTTP gateway role | **P2** | Track drafts; add `authorization_context` fields; avoid duplicating mandate logic. |
| 12 | CoSAI mapping / security report | Medium | Low | Evidence for each row, legal review | **P1** (cheap) | Publish as "proposed mapping"; never as certification. |

**Dependency graph (short):** 1 → 2 → 3 (manifest + receipt first; DPoP supplies the authorization context); 2 → 4 (chain + labels); 2 → 5 (suite covers receipts/checkpoints); 7 → 6 (TEE evidence); 9 has its own trust chain; 10 is independent but owner-gated. Do not build zkVM before 2/5/7 have concrete objects to prove.

---

## 7. 30/60/90-day experimental plan

Assumes a small team with one owner account and one Windows + one Linux host; no hardware budget assumed in days 0–90. Every phase ends with written results, including failures; claims change only at the end of a phase.

### Days 0–30 — make the missing half concrete without external dependencies

- Freeze the claim register for this work: no DPoP, TEE, PQ, TEE-retention or registry publication claims. Add a "frontier not implemented" row to the claim ledger if product copy references it.
- Implement and test **tool-manifest hashing** (`qat-mcp-manifest/1`) in a branch: JCS/canonicalization choice, per-tool and root hashes, negative vectors; integrate pin/alert into `qat proxy` (stdio) first.
- Write the **`qat-mcp-call-receipt/1`** schema and a reference signer/verifier in a prototype crate; produce valid and tampered vectors; test offline verification with the IdP/token absent.
- Prototype a **per-workflow Merkle batch** over receipt leaves and record the root as a Sijill node; test inclusion proofs and tamper/omission cases. Do not claim cross-call causality yet.
- Publish the **CoSAI L3/L4 mapping** as a proposed self-assessment (this table), with evidence links and an explicit non-certification statement.
- **Kill criteria:** if manifest hashing cannot be made deterministic across JS/Python/Rust on hostile schemas, stop and redesign before integrating; if receipt verification requires the gateway, the "offline" requirement fails.

### Days 31–60 — authorization binding and crypto-agility prototype

- Add a **DPoP verification prototype** in a new HTTP gateway mode (or alongside an existing gateway): RFC 9449 proofs, `jkt`/`ath`/`htm`/`htu`/nonce, replay cache; integrate the validated authorization context into the call receipt. Use an open-source OAuth/OIDC test issuer; no custom crypto.
- Wire **Aegis as an optional effect observer** for one tool that runs in a bounded trial; map its receipt id/effect root into the call receipt; keep `not_observed` explicit for tools not under Aegis.
- Build **PQC prototype vectors** in a branch using vetted FIPS 204/205 libraries: one Ed25519+ML-DSA-65 hybrid vector, one ML-DSA-87/CNSA-style vector, one ML-DSA-65+SLH-DSA-SHA2-128s vector; implement verifier rules and downgrade tests; benchmark sizes and verify latency. No production release.
- Start a **confidential-VM spike** for Aegis: run in TDX or SEV-SNP, measure the QAT binary/config, verify a quote with the vendor verifier against pinned reference values; produce a negative test for wrong measurement. If no infrastructure, document as blocked.
- Triage **advisory feed** requirements with one security researcher; do not ingest live untrusted feeds yet.

### Days 61–90 — adversarial evaluation and go/no-go decisions

- Run a **red-team of the receipt chain**: token replay, cross-call receipt swap, Merkle inclusion forgery, dropped-call detection, gateway bypass, evidence failure during commit, Aegis recorder omission. Publish raw results and the limits (log completeness is not solved by hashing alone).
- Run a **taint experiment**: one secret class, one tool-output→argument path, one egress sink, one shell pivot attempt; measure detection, false positives and unmediated escapes. The expected result may be "gateway-only taint is insufficient"; say so.
- Evaluate **one retention claim** with a 30-day policy in a lab: crypto-shred a test key, enumerate derived copies, test whether the appraiser can distinguish "erased" from "attested claim"; involve counsel on what a 30-day statement may legally mean. Do not put it in a product claim.
- Decide one of: (a) promote a per-call receipt + manifest pinning to a preview after independent review; (b) keep it research; (c) kill it if the gateway cannot be mandatory. Decide whether PQC v2 gets an implementation track based on measured cost and library maturity.
- **Owner-account track (parallel):** fix `server.json` packages/remotes + package ownership metadata, verify clean installs, and only then run the Registry workflow from the canonical repo; make directory submissions manual and dated. If the owner account is unavailable, mark the item blocked and do not simulate publication.

**Kill criteria for the whole frontier half:** if the only way to make the receipt complete is to trust the same host/agent that is being audited, the honest claim is "evidence of what the recorder observed", not "proof of what the agent did"; do not build marketing that elides that.

---

## 8. "Do not claim yet"

- **Authorization/post-execution:** no DPoP, OAuth, workload identity, sender-constrained tokens, token-to-receipt binding, per-call receipt, Merkle/cross-call causal chain, or "offline proof after token expiry" for MCP calls. Aegis/Sijill bundles are offline-verifiable, but they are per-transaction/local and do not bind DPoP.
- **Runtime coverage:** no complete tool-call/syscall ledger, no "every boundary violation", no coverage of `bash`/`curl` pivots, no egress control, no identity at the gate, no "tamper-evident ledger of every tool call, redaction and boundary violation". QAT records the mediated slice; raw args/results are not stored; redaction is a separate unsigned projection.
- **Hardware/verification:** no TEE, TDX/SEV-SNP/NVIDIA attestation, measured boot/recorder, hardware-bound key, zkVM, SNARK/STARK, zero-knowledge, or "trustless" anything. `qat doctor` TPM presence is not attestation; `qat-zk` is commitment-based selective disclosure.
- **Post-quantum:** no ML-DSA, SLH-DSA, hybrid, CNSA 2.0 compliance, PQC migration completion, or "quantum-safe". The Sijill v2 suites are proposed, not implemented.
- **Standards/positioning:** no IETF standard, RFC, SCITT conformance, IANA registration, CoSAI L3/L4 compliance, CoSAI/OASIS membership or endorsement, AAIF/Linux Foundation membership or endorsement, MCP Registry publication, "official alignment", or "certified".
- **Threat intelligence:** no live feed, no radar, no advisory blocklist, no threat counts, no "early warning", no CVE/CNA/severity authority. "Poisoned Well" is not a shipped component.
- **Quorum:** no consensus, BFT, HSM, revocation, stake, SLA or independence claim for `qat-quorum`; demo keys are public; the proxy can require a certificate but does not mint one; no quorum for `proxy-http` or for tool manifests yet.
- **Taint:** no sound dynamic data-flow tracking, no cross-call/cross-agent taint, no "blocks exfiltration", no "blocks bash/curl"; `qat-flow` is structural replay and does not verify signatures.
- **Distribution:** no published crates.io/PyPI/npmjs/GHCR artifacts or Registry entry verified; no Marketplace listing; no awesome-list acceptance. Thin launchers are not the product.
- **Retention:** no erasure, deletion, memory-purge, 30-day retention, crypto-shred or TEE measurement binding implemented; a retention claim would be an attestation of a policy/event, never proof that every copy is gone.
- **Challenge/verifier surfaces:** no claim that any named vendor (Anthropic, OpenAI, Okta or any WAG/passport vendor) has reviewed, compared, endorsed or participated; no comparison results; no "industry-leading" framing. The in-browser `verify-receipt` page is **not shipped** until implemented and verified; do not list it among deliverables.
- **General:** no "production-ready", "audited", "enterprise-ready", "unbreakable", "best", "#1", customer/revenue/design-partner claims, or "all agent effects covered".

---

## 9. Sources

### Internal (verified in this tree)

- [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) · [AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md) · [WHITEPAPER.md](WHITEPAPER.md) · [CLAIMS.md](CLAIMS.md) · [ZK_STATUS.md](ZK_STATUS.md) · [TAINT_LATTICE.md](TAINT_LATTICE.md) · [QUORUM.md](QUORUM.md) · [PRIVACY.md](PRIVACY.md) · [HTTP_PROXY.md](HTTP_PROXY.md) · [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [HARDWARE_MATRIX.md](HARDWARE_MATRIX.md) · [DISCOVERY.md](DISCOVERY.md) · [PROBE.md](PROBE.md) · [IMMUNITY.md](IMMUNITY.md)
- [Sijill draft-00](specs/draft-almalkawi-qat-sijill-00.md) · [Sijill draft-01](specs/draft-almalkawi-qat-sijill-01.md) · [Aegis draft-00](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md) · [sijill-01-changes.md](specs/sijill-01-changes.md)
- Code: [`qat-aegis`](../crates/qat-aegis) · [`qat-verify-wasm`](../crates/qat-verify-wasm) · [`qat-ledger`](../crates/qat-ledger) · [`qat-cli/src/proxy.rs`](../crates/qat-cli/src/proxy.rs) · [`qat-cli/src/proxy_http.rs`](../crates/qat-cli/src/proxy_http.rs) · [`qat-flow`](../crates/qat-flow) · [`qat-quorum`](../crates/qat-quorum) · [`qat-zk`](../crates/qat-zk) · [`qat-witness`](../crates/qat-witness) · [`qat-evidence-verify`](../crates/qat-evidence-verify)
- Distribution: [`Cargo.toml`](../Cargo.toml) · [`server.json`](../server.json) · [`publish-mcp-registry.yml`](../.github/workflows/publish-mcp-registry.yml) · [`publish-gh-packages.yml`](../.github/workflows/publish-gh-packages.yml) · [`packaging/npm/package.json`](../packaging/npm/package.json) · [`packaging/pypi/pyproject.toml`](../packaging/pypi/pyproject.toml)
- Research: [01 — frontier cryptography and receipts](../research/01-frontier-cryptography-and-receipts.md) · [04 — agent security and MCP fuzzing](../research/04-agent-security-and-mcp-fuzzing.md)

### Primary external (accessed 2026-12-27)

**Identity, attestation, crypto**
- RFC 9449, *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*: <https://www.rfc-editor.org/rfc/rfc9449.html>
- RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*: <https://www.rfc-editor.org/rfc/rfc9334.html>
- RFC 9711, *The Entity Attestation Token (EAT)* (April 2025): <https://www.rfc-editor.org/rfc/rfc9711.html> — **EAT is RFC 9711; RFC 9398 is a YANG/IGMP data model and is not EAT.**
- RFC 9052, *CBOR Object Signing and Encryption (COSE): Structures and Process*: <https://www.rfc-editor.org/rfc/rfc9052.html>
- RFC 9964, *ML-DSA for JOSE and COSE* (May 2026): <https://www.rfc-editor.org/rfc/rfc9964.html> · IANA COSE algorithms (`ML-DSA-65` = −49, `ML-DSA-87` = −50): <https://www.iana.org/assignments/cose/cose.xhtml>
- `draft-ietf-cose-sphincs-plus-12`, *SLH-DSA for JOSE and COSE* (Dec 2026; requested COSE values −61/−62, not final): <https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/12/>
- FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final> · FIPS 205 (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
- NSA CNSA 2.0: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF> · NSA algorithms advisory (PDF): <https://media.defense.gov/2025/05/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF> · CoSAI PQC addendum (2026) summary of ML-DSA-87/ML-KEM-1024 and the 2027/2033 dates: <https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/whitepapers/Addendum-MCP-and-PQC.md>. *Verify current NSA guidance before any compliance statement; algorithm names/dates have changed across revisions.*
- TEE.fail (physical DDR interposer attacks on TDX/SEV-SNP/NVIDIA CC): <https://tee.fail/>
- Intel TDX attestation (Intel Trust Authority): <https://docs.trustauthority.intel.com/main/articles/articles/ita/tee-tdx.html>
- AMD SEV-SNP attestation (AMD developer docs): <https://www.amd.com/en/developer/sev.html>
- NVIDIA confidential computing attestation examples (JWT with EAT claims): <https://docs.nvidia.com/attestation/quick-start-guide/latest/attestation-examples/hopper_single_gpu.html>

**Agent profiles and adjacent work**
- `draft-yossif-psea-03`, *PSEA Token Profile: An EAT Profile for Action-Bound, User-Verification-Gated Transaction-Confirmation Evidence* (8 Oct 2026; individual, intended Standards Track): <https://datatracker.ietf.org/doc/draft-yossif-psea/03/> · §6.8.4 *Authorization-to-Effect Ordering* and §9.1.2 *Post-Quantum Migration* were read in the archived text: <https://www.ietf.org/archive/id/draft-yossif-psea-03.txt>. Earlier `-00`/`-01` are the Informational security-model revisions: <https://datatracker.ietf.org/doc/draft-yossif-psea/01/>.
- `draft-hulea-wimse-agent-mandate-01`, *Verifiable Mandates for Agents Acting Across Administrative Domains* (1 Nov 2026): <https://datatracker.ietf.org/doc/draft-hulea-wimse-agent-mandate/01/>
- `draft-yossif-agent-mandate-problem-00`, *Problem Statement: Verifiable Human Mandates for Autonomous Agent Actions*: <https://datatracker.ietf.org/doc/html/draft-yossif-agent-mandate-problem-00>
- `draft-chen-oauth-agent-intent-token-05`, *The Intent Token*: <https://datatracker.ietf.org/doc/draft-chen-oauth-agent-intent-token/05/>
- `draft-klrc-aiagent-auth-01`, *AI Agent Authentication and Authorization* (cited by CoSAI v2.0 as an emerging standard): <https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/>
- RFC 9942 (COSE Receipts) and RFC 9943 (SCITT architecture), June 2026: <https://www.rfc-editor.org/rfc/rfc9942.html> · <https://www.rfc-editor.org/rfc/rfc9943.html>

**MCP, CoSAI, AAIF, registry**
- MCP specification 2026-07-28 (stateless requests; `server/discover`): <https://modelcontextprotocol.io/specification/2026-07-28> · MCP roadmap (last updated 2026-11-16; next release 2027-03-30, DPoP planned): <https://modelcontextprotocol.io/development/roadmap>
- CoSAI, *Model Context Protocol (MCP) Security, Version 2.0* (12 Aug 2026; status Draft; OASIS Open Project): <https://www.coalitionforsecureai.org/wp-content/uploads/2026/09/model-context-protocol-security-v2.0.pdf> · announcement: <https://www.coalitionforsecureai.org/mcp-security-version-2-0-from-threat-taxonomy-to-a-model-you-can-actually-audit-against/> · CoSAI is an OASIS Open Project: <https://www.oasis-open.org/2024/07/18/introducing-cosai/>
- AAIF formation (Linux Foundation, 2025-12-09; MCP, goose, AGENTS.md): <https://aaif.io/news/linux-foundation-announces-formation-of-aaif>
- Official MCP Registry — about, trust/spam, preview status: <https://modelcontextprotocol.io/registry/about> · publishing quickstart: <https://modelcontextprotocol.io/registry/quickstart> · authentication/namespace rules: <https://modelcontextprotocol.io/registry/authentication> · moderation policy: <https://modelcontextprotocol.io/registry/moderation-policy>
- Registry server schema (name, packages, remotes, required fields): <https://raw.githubusercontent.com/modelcontextprotocol/registry/main/docs/reference/server-json/draft/server.schema.json>

**Claim-check result (not a source):** `python -m qat_bench claims check` (run from `python/`, 2026-12-27) failed with 6 claims at max L1 and 123 pre-existing site-baseline violations; the new files were not scanned. Treat as a pre-existing failing gate.

---

**Bottom line.** The honest frontier statement is: QAT has the post-execution evidence primitive for a narrow, local, file-effect slice (Aegis + Sijill + offline verifiers) and a signed record of mediated MCP calls. It does not yet have the call-time authorization binding (DPoP), the cross-call Merkle chain, the runtime-wide causal taint, the hardware root, the post-quantum suites, or the distribution/registry footprint. Build the first two concretely, test them adversarially, and keep the claim register narrower than the ambition.
