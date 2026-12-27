# 04 — Agent Security, MCP Fuzzing, and AI Control

**Landscape and a QAT Proof-of-Finding wedge**

- **Status:** research note for QAT (v2.5.0 workspace, `feat/aegis-omega`, commit `04b43bb`), not a product claim.
- **Prepared by:** `agentsec-scout` (research task `task-4`).
- **Date:** 2026-12-26 (America/Chicago). All URLs accessed 2026-12-26 unless stated otherwise.
- **Scope:** MCP revisions 2025-11-25 and 2026-07-28, attack classes, MCP scanners and fuzzers, MCP security benchmarks, agent prompt-injection defenses, taint/capability/runtime monitoring, AI control, LLM-as-judge risk, disclosure/CVE/CNA process and proof-of-vulnerability formats, and a concrete recommendation for QAT.
- **Non-goal:** no code changed; no new QAT performance claim. Any measured QAT statement must go through `claims/CLAIMS.json` and `docs/CLAIMS.md`.

**Evidence convention**

- **[P]** primary source fetched on 2026-12-26: MCP specification/changelog, CVE record through the CVE Services API, vendor advisory/README, arXiv/ACL/OASIS/RFC page, GitHub API, or the local repository.
- **[S]** secondary or search-indexed: an analysis, aggregator, or JavaScript-only page that returned empty to the fetch tool. Used for orientation; key numbers are cross-checked against a primary source where one was available.
- **[L]** local QAT file inspected at `04b43bb`.
- Benchmark numbers below are what each benchmark reported in its own setting. They are not QAT measurements and they do not transfer across models, frameworks, hosts, or versions.

---

## 0. Bottom line

1. **MCP 2026-07-28 is a security-relevant rewrite, not a cosmetic revision.** The protocol became stateless, removed the `initialize` handshake and `Mcp-Session-Id`, made every request self-describing through `_meta`, made `server/discover` mandatory, replaced server-initiated requests with Multi Round-Trip Requests (MRTR) and `resultType`, moved tasks into an extension, deprecated Roots/Sampling/Logging and Dynamic Client Registration, required HTTP header/body binding, and hardened authorization around issuer validation, Client ID Metadata Documents (CIMD), resource indicators, and scope minimization. The next release is targeted for 2027-03-30, with DPoP, agent identity/delegation, HTTP-over-stdio, ETags, and progressive discovery on the roadmap. QAT's MCP client and its own stdio MCP server speak **2025-06-18**; its `qat wrap` proxy is **stdio-only**. Therefore QAT cannot currently claim 2026-07-28 support, MCP conformance, or protection of remote (HTTP/SSE/WebSocket) MCP traffic. Its own threat model already says so.

2. **The MCP security market is crowded at the scanner, fuzzer, gateway, and benchmark layers.** mcp-fuzzer, mcpsec, Cisco MCP Scanner, Snyk Agent Scan, mcpx, MCP-Shield, MCP Inspector, mcp-probe, MCP-Guard, DVMCP, MSB, MCPSecBench, MCP-SafetyBench, MCP-TDP, MCPXkit, and mcpvenom already occupy those spaces. Most output a report, a score, a SARIF file, or a model's opinion. The scarce layer is a **minimized, reproducible, third-party-verifiable, redacted, signed Proof-of-Finding (PoF) attached to an observed oracle**.

3. **2026 CVEs and incidents are dominated by deterministic integration, authorization, transport, state, and launch-time classes.** Examples: LiteLLM MCP auth bypass (CVE-2026-59822, CISA KEV), LiteLLM MCP test-endpoint command injection (CVE-2026-42271, CISA KEV), three MCP TypeScript SDK flaws (redirect leakage, cross-client delivery, missing token audience validation), Docker MCP Gateway argument injection, mcp-atlassian missing auth plus path traversal, MCP Inspector's OAuth-triggered RCE, MCPJam Inspector unauthenticated RCE, and MIOU's fake GitHub MCP servers executing malware before the first tool call. Prompt injection is real, but it is a separate, model-dependent, benchmark-heavy domain.

4. **LLM judges and blocking monitors are adversarially fragile.** Wrapper-only changes flipped every tested LLM judge 57–100% of the time; a production-monitor red team found an injection attack succeeded in 79% of trials against Auto Mode in Claude Code and Guardian in OpenAI Codex; a regex description scanner rejected only 20 of 45 poisoning scenarios at a 7.2% false-positive rate. LLM output belongs in triage and prioritization, never in the verdict slot or the security boundary.

5. **Registry reality and malware make "just launch and scan" unsafe.** A seeded random draw of 400 npm/stdio servers from a 24,135-server registry census completed an `initialize` handshake only 48.8% of the time; 37.5% never started at all. MIOU's fake MCP servers executed malware at launch, before any tool call or approval; eight days after public disclosure, 910 repositories across 898 accounts still carried the loader, 621 of them forks of removed repositories. A fuzzer that launches MCP servers is an execution engine first and a scanner second.

6. **Recommended wedge:** build **QAT MCP Probe → Proof-of-Finding (PoF)**, a seedable, sandboxed, model-free deterministic probe for *authorized* MCP targets, starting with the 2026-07-28 protocol/auth/header/state invariants and cross-server tool-identity binding. Record the probe and its observed effect in Sijill, minimize and replay it, redact it with a reviewed projection, and export a vendor/CNA-ready evidence pack. This complements scanners rather than competing with them, and it is the layer QAT's existing ledger, redaction, evidence-room, wargame, and claims discipline already fit.

7. **The non-claims must ship with the feature:** not MCP conformant; not a complete scanner; not a sandbox; not prompt-injection detection or immunity; not an AI-control system; not a CNA or disclosure coordinator; not a judge verdict; not proof of absence, prevalence, or impact beyond the recorded oracle; and not a registry trust signal.

8. **Best existing tools to reuse:** mcp-fuzzer (closest 2026-07-28-capable black-box harness), Cisco MCP Scanner (multi-engine, 2026-07-28 negotiation), mcpsec (large protocol mutation corpus), mcpx (rules and tool pinning), mcp-probe (pre-flight), DVMCP (fixture only), MSB/MCPSecBench (attack corpora), ControlArena and Guardian Agent Runtime (evaluation and reference-monitor design), AgentDojo (model-in-loop evaluation only), and QAT's own `qat proxy`/`wargame`/`strike`, `qat-ledger`/Sijill, `proof redact`, `evidence-room`, `dossier`, `flow`, and `controls`.

---

## 1. Method, scope, and evidence limits

This note was produced by reading the current MCP specification and its 2026 revision changelog, the 2026-07-28 Security Best Practices and Local Server Security guides, the extensions specifications, the MCP roadmap, the MCP Registry moderation policy, CVE records through the CVE Services API (`cveawg.mitre.org`), arXiv/ACL/OASIS/RFC pages, GitHub READMEs and GitHub API metadata, and the local QAT repository at commit `04b43bb`. Secondary analyses (Adversa's December 2026 MCP digest, Agent Security Index, Cloud Security Alliance research notes, Mallory's MIOU aggregation, and the StepSecurity MIOU follow-up) were used to discover primary sources and to capture active-exploitation context.

Limits:

- Several `cve.org` news pages are JavaScript-rendered and returned no readable text to the fetch tool. Claims about the CVE Program's Frontier AI Researcher CNA Pilot therefore rest on the CVE Program's own pilot README on GitHub, the CVE Program Secretariat mailing-list announcement, the Anthropic CNA scope page through Vulnerability-Lookup, and a Cloud Security Alliance analysis, rather than on a rendered CVE Program blog page. They are marked [S] where relevant.
- GitHub stars, open issues, and push dates are a snapshot from the GitHub API on 2026-12-26 and change continuously.
- "Does not start" and "no finding" are different outcomes; nothing in this note converts one into the other.
- This note is a landscape and design proposal. It does not run the proposed probes, does not validate any third-party tool, and does not claim that any item below has been implemented in QAT.

---

## 2. QAT today: assets, gaps, and where a wedge can form

### 2.1 What QAT already has

QAT is unusually well positioned on **evidence** and weakly positioned on **MCP protocol coverage**. That asymmetry should drive the product decision.

| QAT Asset | What exists today | Why it matters for a PoF engine | Limitation for this use |
|---|---|---|---|
| `qat-strike` MCP client and router (`crates/qat-strike/src/mcp.rs`) | Newline-delimited JSON-RPC over stdio; deadlines; bounded messages; `ScopedMcpRouter` with facet gating and `authorize("mcp:<tool>", target)` before forwarding | A real, tested MCP client and authorization path already exists | Protocol constant is `2025-06-18`; stdio only; no `server/discover`, MRTR, `resultType`, HTTP headers, tasks, skills, events, or apps; `allow_unregistered` defaults to `true` |
| `qat proxy` (`crates/qat-cli/src/proxy.rs`) | Stdio JSON-RPC/MCP firewall; screens every string of a `tools/call`; denied calls receive `-32001` before reaching the child; every decision is a signed `observed` node; proof sealed on exit | A working execution boundary that already produces evidence | Stdio only; no HTTP/SSE/WebSocket mediation; no header/body inspection; it judges what a call says, not what a tool does; a single plain word in an unknown field is treated as text |
| `qat wargame` plus `--child` (`crates/qat-cli/src/wargame.rs`) | Deterministic seeded red-vs-blue fuzzing of the proxy policy: path traversal, domain homoglyph, CIDR edge, JSON-RPC smuggling, plus fixed second-target field cases and six controls; `--child` spawns a real proxy + stdio MCP child with an on-disk canary; signed `operator_decision` records; proof exported and verified | A deterministic attacker, a real boundary, a canary, and a signed proof already work together. This is the closest existing prototype to an MCP PoF harness | It tests **QAT's own gate**. It does not probe an external MCP server, does not implement the 2026-07-28 matrix, does not minimize findings, and has no external-target authorization/consent model |
| `qat-ledger` / Sijill (`qat-sijill/1`, `qat-ledger`) | Signed hash chain; 11 node kinds including `vulnerability`, `exploit_chain`, `syscall_event`, `operator_decision`, `patch`, `skill_artifact`; required `observed` / `inferred` evidence class; canonical JSON; offline verification; tamper localisation; deterministic replay | The exact evidence substrate for a finding: authorize → test → observe → record → verify offline | No truth check, no coverage field, no finding-specific schema; operator key is trusted; no external anchor/freshness; tamper-evident, not tamper-proof |
| `qat proof redact` / `verify-redacted` | Separate `qat.redacted-proof/1` projection; salted BLAKE3 commitments; optional openings; mirror copies redacted together; default redacts all leaves | A privacy-preserving projection primitive and an explicit non-claim discipline | Projection is not signed; verification requires the original and a pinned key; public salts make low-entropy hidden values guessable; no encryption, DLP, or automatic secret detection |
| `qat evidence-room` | Offline kit: proof, pinned key, qat binary, WASM verifier, `verify.html`, `SHA256SUMS`, README; checksum and key validation | A ready model for third-party vendor verification of a PoF bundle | It proves intactness and signature under the pinned key; it does not prove the recorded actions happened |
| `qat-sandbox` (`crates/qat-sandbox`) | OS confinement for a wrapped MCP child, derived from the same scope grant: Linux Landlock + seccomp (plus privileged BPF-LSM/cgroup backend); Windows AppContainer + Job Object; `ConfinementReport::enforced` is true only when a backend was applied to the child and verified; schema `qat.sandbox.report/1`; Rust Apache-2.0, embedded BPF object GPL-2.0-only | The natural first-line confinement for a stdio MCP target; it already records whether confinement was actually enforced | Not wired into `qat-cli`/`qat proxy` in the tree inspected (grep shows workspace membership only); Linux unprivileged backend cannot filter by IP and opens granted ports for every address; Windows AppContainer has **no network, including loopback**; macOS/other Unix have no backend and refuse under `Requirement::Required`; Linux eBPF remains UNVERIFIED; not a VM and not a substitute for a separate account/container |
| `qat-evidence-verify` (`crates/qat-evidence-verify`) | One-call format detection and verification for QAT Sijill, Tracekit `tracekit.bundle.v2`, Agent Audit Trail sessions (`draft-sharif-agent-audit-trail-12`), and SCITT `AgentInteractionRecord` cases (`draft-emirdag-scitt-ai-agent-execution-01`); report separates `signer`, `key_pinned`, `log_complete`, `time_externally_witnessed` from the overall verdict | The right vendor-facing front end for a multi-format PoF: it already refuses to conflate signature, pinning, completeness, and external time | Not wired into the main `qat` CLI in the tree inspected; the inner evidence is writer-declared; no external timestamp unless a pinned witness cosigned it; QAT Sijill is a snapshot, not a finished log |
| `qat dossier`, `qat controls` | Self-contained HTML incident dossier; mapping of a verified proof to framework provisions with `supports_in_part` / `does_not_address` | Vendor-facing narrative and mapping layer; a good template for a finding report | Not a CNA/CVE format; no MCP Top 10 mapping; mapping is self-assessment |
| `qat-flow` | Taint lattice (confidentiality × integrity) over a proof DAG; blocks `SECRET` at `UNTRUSTED_EXTERNAL` egress sinks; causal blame by path counts | Excellent explanatory layer for a confused-deputy or toxic-flow finding, *after* observed evidence exists | Rule-based replay, not an oracle; labels come from proof fields and heuristics; no soundness claim |
| `qat-witness`, `qat-zk` | Local C2SP checkpoint witness; commitment-based selective-disclosure receipts; explicit `zero_knowledge: false` | Shows the team understands transparency and disclosure primitives | Witness is local and not registered; ZK crate is commitment receipts, not ZK; no public transparency log |
| `claims/CLAIMS.json`, `python/qat_bench/claims.py`, `docs/OWASP_MAPPING.md` | Evidence-backed claim register; claim checker; explicit non-claims and gap columns | The discipline needed to keep a fuzzer/PoV feature honest | MCP Top 10 is not yet mapped; research notes are not claims; the register currently covers QAT Bench v0 only |

QAT's own `docs/THREAT_MODEL.md` states the position clearly: MCP is preview; the client speaks 2025-06-18; `allow_unregistered` defaults to `true`; there is no server pinning in the ledger; there is no tool-definition hash change tracking; there is no 2026-07-28 support and no conformance. It also states that QAT does not detect or prevent prompt injection, is not a sandbox, has no external anchor, has no budget caps, and that proof verification is self-consistency unless the key is pinned. **Any PoF recommendation must be additive to those limits, not a workaround around them.**

Two working-tree assets change the build plan in a useful way: `qat-sandbox` and `qat-evidence-verify` exist as workspace crates but are not wired into `qat-cli`/`qat proxy` (workspace membership only in the inspected tree; `docs/SANDBOX.md` describes the sandbox API). The probe can be their first consumer, but it must report their real platform limits, not assume "QAT sandbox" is a generic container. The peer strategy note `research/06-strategy-and-moat.md` also flags a brand tension: QAT's public product is a strict **read-only** MCP gate, and it recommends against offensive "QAT Labs" tooling under the trust brand. That tension is addressed in §8.1 and R11: the PoF surface must be separate, opt-in, authorized, evidence-oriented, and must not change the production gate's default-deny/read-only posture.

An in-progress `crates/qat-aegis` (untracked in the tree inspected; not in the Cargo workspace list read earlier) implements "QAT Aegis — proof-of-effect transactions": snapshot, confined trial, filesystem diff, policy verdict, commit/rollback, signed proof-of-effect receipt, offline verify. It is the natural sibling of the PoF engine: Aegis proves the effects of an action; PoF proves a finding about an MCP target. Reuse its receipt/snapshot/diff/verify patterns and keep the two products' claims distinct (see §8.1).

### 2.2 The MCP-specific gaps

- **Protocol era.** The MCP client, the QAT MCP server, and the router all speak 2025-06-18. Missing: stateless per-request `_meta`, `server/discover`, MRTR/`input_required`, `resultType`, `subscriptions/listen`, tasks, skills, events, apps, `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` headers, and the 2026 error-code allocation.
- **Transport.** `qat wrap` only rewrites stdio entries and explicitly leaves HTTP, SSE, and WebSocket entries alone. The 2026-07-28 transport tests (header/body binding, Origin, GET/DELETE handling that modern-only servers SHOULD answer 405, SSE stream scoping, `HeaderMismatch -32020`) therefore have no QAT mediation story today.
- **Identity.** There is no server identity pinning, no tool-definition hash baseline, and no schema hash binding. Provider-misbinding research shows a second server can capture requests using a colliding name plus a compatible schema; a tool name is not an identity.
- **State and extensions.** There is no state-handle binding, task ownership, skill manifest integrity, event webhook SSRF checking, or app CSP/permission review.
- **Confinement and verification wiring.** `qat-sandbox` and `qat-evidence-verify` are not wired into the CLI; a probe needs a clear platform matrix (Linux unprivileged vs privileged, Windows AppContainer, macOS refusal) and a network-capable isolated environment for the HTTP/OAuth families that Windows AppContainer cannot exercise.
- **Finding model.** There is no `finding`/`probe` node or `qat.finding/1` document, no minimizer/replayer, no severity/confidence model, no oracle hierarchy, and no disclosure routing.
- **Authority model.** `qat scope` bounds what the operator authorizes; it is not proof that a third-party server owner authorized testing, and it has no call/byte/spend budget. A probe needs an explicit engagement record in addition to the scope token.

### 2.3 Why this is a wedge rather than a catch-up exercise

QAT does not need to win the scanner race to be useful. The scanner/fuzzer layer already has capable entrants. What none of them ships is a **portable, signed, minimized, redacted finding whose observed effect can be checked by a vendor offline without trusting QAT's machine or QAT's model**. QAT's existing assets are almost exactly the missing half of that pipeline: a deterministic boundary harness, a signed ledger, an offline verifier kit, a redaction projection, a framework-mapping dossier, and a claims discipline. The missing half is the MCP protocol matrix and the PoF schema. That is a tractable, differentiated build.

---

## 3. MCP in December 2026: protocol state and what changed

### 3.1 Revision timeline

| Revision | Status and notable content | Relevance to QAT |
|---|---|---|
| `2024-11-05` | First published revision; HTTP+SSE; initialize handshake; Roots/Sampling | Legacy compatibility only |
| `2025-03-26` | Streamable HTTP, OAuth authorization, SSE deprecation path | Legacy HTTP tests |
| `2025-06-18` | QAT's current client/server revision; structured tool output, elicitation, resource links, OAuth resource server | Current QAT baseline; should remain supported |
| `2025-11-25` | OIDC discovery; icons; incremental scope consent; URL-mode elicitation; sampling with tools; CIMD; experimental tasks; JSON Schema 2020-12; updated Security Best Practices | This is the "legacy modern" era; a serious probe must cover it, not only 2026-07-28 |
| `2026-07-28` | Fifth revision: stateless core, `server/discover`, MRTR, `resultType`, tasks extension, subscriptions, auth hardening, HTTP headers, CIMD, deprecations | Current revision; QAT has no support today |
| `2027-03-30` (target) | Next release per roadmap last updated 2026-11-16: DPoP, agent identity/delegation (WIF, ID-JAG, RFC 8693), HTTP-over-stdio, ETags, progressive discovery, tool-result shape, conformance suite emphasis | Design the corpus so test families are versioned and can be added without rewriting the engine |

Sources: MCP specification 2026-07-28 [P]; 2025-11-25 changelog [P]; roadmap [P]. The next date is a target, not a commitment; the roadmap explicitly says priorities may shift.

### 3.2 What 2026-07-28 changed

The revision changelog lists nine major changes. They are not independent; together they change what a fuzzer must send and what an oracle may assume.

| Change | What the spec now requires | Fuzzing / PoF implication |
|---|---|---|
| **Stateless core** | Removed protocol-level sessions and `Mcp-Session-Id`; removed `initialize` / `notifications/initialized`; every request carries protocol version and client capabilities in `_meta` (`io.modelcontextprotocol/protocolVersion`, `.../clientCapabilities`); clients SHOULD identify themselves on each request (`.../clientInfo`); servers SHOULD identify themselves in each result's `_meta` (`.../serverInfo`); mismatches return `UnsupportedProtocolVersionError` | The old "session attacks" corpus is largely obsolete for new servers, but legacy servers still exist. Test per-request version/capability smuggling, missing or duplicated `_meta`, mismatched headers, cross-request state assumptions, and downgrade fallback. Session ID replay and `Mcp-Session-Id` echo are now *negative* tests (servers SHOULD ignore them). |
| **`server/discover`** | Servers MUST implement it; returns supported versions, capabilities, identity, optional `instructions`, `ttlMs`, `cacheScope`; clients MAY call it first, or use it as a stdio backward-compatibility probe | Test discovery lies, version/capability mismatch, instructions as an injection channel, cache poisoning, and downgrade behavior. `serverInfo` is self-reported and not for security decisions. |
| **Subscriptions** | Replaced HTTP GET and `resources/subscribe`/`unsubscribe` with `subscriptions/listen` (single long-lived POST-response stream); servers acknowledge and tag notifications; request-scoped notifications stay on the request stream; removed `ping`, `logging/setLevel`, `notifications/roots/list_changed`; removed SSE resumability and `Last-Event-ID`; removed server-initiated requests on SSE | Test notification scoping, unsolicited notifications, subscription authorization, stream cancellation, cross-request leakage, and legacy GET/DELETE handling (modern-only servers SHOULD answer 405). |
| **MRTR** | Replaces server-initiated `roots/list`, `sampling/createMessage`, and `elicitation/create` with `InputRequiredResult` (`resultType: "input_required"`, `inputRequests`, `requestState`); client retries the original request with `inputResponses`; JSON-RPC `id` MUST differ between initial request and retry | New state machine: test retry ID reuse, `requestState` tampering, `inputResponses` replay/cross-request confusion, mixing MRTR with legacy server-initiated requests, and server trusting a client-supplied state value as authority. |
| **`resultType`** | All results now carry a required `resultType` (`complete` or `input_required`); tasks add `task`; clients MUST treat legacy results that omit it as `complete` | Type-confusion tests: missing/invalid `resultType`, result-shape mismatch against `outputSchema`, treating `input_required` as complete, and downgrade from modern to legacy. |
| **Tasks extension** | Moved out of core into `io.modelcontextprotocol/tasks`; `tasks/get`, `tasks/update`, `tasks/cancel`; `CreateTaskResult` with `taskId`, status, TTL, polling interval; durable handles; no `tasks/list`; server may return a task unsolicited when the client declared support | Handle hijacking and ownership, cross-principal use, replay, cancellation semantics, resource exhaustion, and treating a task handle as authentication. The spec's own security page says possession of a state handle is not authentication. |
| **Authorization hardening** | Authorization response `iss` (RFC 9207) must be validated when present; clients MUST key persisted credentials by issuer and MUST NOT reuse them with a different issuer; Dynamic Client Registration deprecated in favor of Client ID Metadata Documents; `application_type` requirement; resource indicators (RFC 8707); step-up scope; state handle hijacking; OAuth URL scheme validation; Origin validation; token passthrough remains forbidden | A large deterministic test surface: token audience, issuer binding, cross-origin redirect leak, CIMD fetch SSRF, localhost redirect impersonation, mix-up, consent/cookie/CSRF, scope inflation, token passthrough, and state-handle authorization. These are testable with a mocked IdP and raw HTTP; they do not require a model. |
| **HTTP header/body binding** | Every Streamable HTTP POST MUST carry `MCP-Protocol-Version` and `Mcp-Method`; `tools/call`, `resources/read`, and `prompts/get` MUST also carry `Mcp-Name`; `x-mcp-header` schema annotations create `Mcp-Param-{name}` headers; clients MUST Base64-encode unsafe values with the `=?base64?...?=` sentinel; servers MUST validate headers against the body and return HTTP 400 with `-32020 HeaderMismatch`; invalid Origin MUST return 403; servers SHOULD bind localhost; an accepted notification returns 202; responses are JSON or SSE | New smuggling/desync surface: duplicate/conflicting headers, header/body mismatch, case/whitespace/encoding confusion, CRLF/control characters, Base64 sentinel ambiguity, intermediary routing on unverified headers, and `x-mcp-header` schema abuse. A proxy that inspects only the body is incomplete. |
| **Schema and annotations** | JSON Schema 2020-12 is the default dialect; any 2020-12 keywords allowed; `$ref` resolution requirements and composition-keyword resource bounds; `inputSchema` MUST be a valid JSON Schema object; `outputSchema` conforms; tool annotations are untrusted unless from a trusted server; tool names SHOULD be 1–128 chars and unique per server; `tools/list` SHOULD be deterministic and MUST NOT vary per-connection (it MAY vary by authorization); `ttlMs`/`cacheScope` required on lists and resource reads | Test schema bombs (`$ref` recursion, composition explosion), invalid schemas, schema/behavior mismatch, annotation overclaims, duplicate/shadow names, hidden Unicode, description mutation (rug pull), auth-dependent tool-list drift, cache-scope leaks, and tool-result injection. |
| **Deprecations** | Roots, Sampling, and Logging deprecated; HTTP+SSE deprecated; DCR deprecated; `includeContext` values `"thisServer"`/`"allServers"` deprecated | Do not build new QAT features on these. Probe them only for legacy compatibility and migration risk. |

Sources: 2026-07-28 changelog and specification [P]; 2026-07-28 tools, discovery, Streamable HTTP pages [P]; 2026-07-28 Security Best Practices [P].

### 3.3 The security guidance that now ships with the spec

The 2026-07-28 Security Best Practices page goes well beyond "validate input". It now covers:

- **Confused deputy** in OAuth proxy servers using static client IDs, dynamic registration, and consent cookies, with per-client consent, exact redirect URI matching, and one-time state.
- **Token passthrough**: servers MUST NOT accept tokens not explicitly issued for them; audience validation and RFC 9068-style claims are the boundary.
- **SSRF**: resource metadata, authorization server metadata, and token endpoints are attacker-controlled URLs for a malicious server; clients should enforce HTTPS, block private/link-local ranges, validate redirects, use egress proxies, and pin DNS to avoid TOCTOU.
- **State handle hijacking**: new in 2026-07-28; a handle is a name, not a capability. Servers MUST verify inbound requests and MUST NOT treat possession of a state handle as authentication; handles should be high-entropy, expiring, and bound server-side to the authenticated user.
- **Local MCP server compromise**: one-click local install commands, DNS rebinding, and proxied stdio escalation.
- **OAuth authorization URL validation**: reject `javascript:`, `data:`, `file:`, `vbscript:`; do not open URLs through a shell. This is exactly the class behind CVE-2026-119025 in the official MCP Inspector.
- **stdio transport in proxy scenarios**: a proxy that can spawn stdio servers is a web-to-RCE escalation path if its token is stolen.
- **Mix-up attacks**, **localhost redirect URI impersonation**, **CIMD trust policies**, and **scope minimization**.

The companion **Local Server Security** guide is even more direct: the stdio client and server share one trust domain; the protocol is not a sandbox; "no check proves what a server will do"; provenance signals tell you who you trust, not that the trust is warranted; tool definitions are untrusted input; clients should pin tool definitions and re-prompt on change; keep the server roster small; run third-party servers in containers with minimal mounts and egress controls.

These are strong arguments for QAT's existing "seatbelt, not sandbox" language and for making a **probe harness**, not a claim of agent safety.

### 3.4 Extensions: the 2026 attack surface beyond tools

The 2026-07-28 revision also adds an official extension framework (Experimental → Beta → Stable), an `extensions` capability field, and `server/discover` negotiation. The official extension set, as of this writing:

| Extension | Stage | What it adds | Probe-relevant surface |
|---|---|---|---|
| **Skills over MCP** (`io.modelcontextprotocol/skills`) | Beta; SEP-2640 Final | `skills/list`, `skills/get`, `resources/read`; `SKILL.md` + supporting files with SHA-256 and size manifests; `frontmatter`, approval binding, origin tagging; `directoryRead` optional | Manifest/digest/size/frontmatter mismatch; dynamic vs manifest content; cross-server URI reads; duplicate skill names; approval bypass; hidden instructions in `SKILL.md`; host-side approval and cache integrity |
| **MCP Tasks** (`io.modelcontextprotocol/tasks`) | Beta, destination Core | `CreateTaskResult` (`resultType: "task"`), `tasks/get`, `tasks/update`, `tasks/cancel`; poll intervals, statuses, TTL; input-required states | Task handle ownership and hijacking; cross-principal polling; replay; cancellation and resource exhaustion; treating a task handle as authentication |
| **MCP Events** (`io.modelcontextprotocol/events`) | Beta | `events/list`, `events/poll`, `events/stream`, `events/subscribe`; poll/push/webhook delivery; cursors, replay, dedupe; webhook HMAC signatures and SSRF checks; payloads are untrusted | Webhook URL SSRF; signature/replay; cross-subscriber delivery; authorization at subscribe and delivery; event-payload prompt injection; truncated-cursor handling |
| **MCP Apps** (`io.modelcontextprotocol/ui`) | Stable | `ui://` resources; sandboxed iframe; `_meta.ui.csp` and permissions; postMessage dialect; app may call tools through the host | CSP/external-origin abuse; permission escalation; postMessage origin confusion; preloaded UI; host capability brokering; out of MVP scope unless a host harness exists |
| **Server Cards** | Beta | HTTP discovery of server metadata before connecting | Spoofed/stale metadata; unsigned claims; identity confusion; discovery SSRF |
| **Auth extensions** | Stable | OAuth client credentials; Enterprise-Managed Authorization | Token audience/issuer, delegation, credential renewal, tenant isolation |
| **Experimental extensions** | Experimental | Interceptors, variants, tool annotations, file uploads, filesystems; also `experimental-ext-interceptors` reference implementations | Treat as unstable and version-pinned; do not base claims or controls on them; interceptors are a future policy-enforcement point worth tracking, not a stable boundary |

Sources: extensions overview, skills, tasks, events, apps [P]; experimental interceptors README [P]. The extension overview says extensions are disabled by default and require explicit opt-in; Experimental extensions may change without notice.

### 3.5 Registry and ecosystem reality

The official MCP Registry is in preview. Its moderation policy is deliberately permissive:

- It **removes** illegal content, malware, spam, and non-functioning servers.
- It **does not remove** low-quality or buggy servers, servers with security vulnerabilities, duplicate servers, or adult content.
- Removal sets `status: "deleted"` but the metadata can remain accessible. Its disclaimer says consumers should assume **minimal-to-no moderation**.

[P] MCP Registry moderation policy.

The best public measurement of what the registry actually contains is the August 2026 MCP ecosystem study:

- Census of **24,135 servers**; a seeded draw of **400 npm/stdio servers** from a 7,258-candidate frame.
- Only **48.8%** completed an `initialize` handshake; a hand-curated frame measured with the same instrument reached **66.7%**.
- The dominant failure was servers that never start (**37.5%**), not missing credentials (**13.3%**).
- Among the 195 that ran, there were **zero fatal JSON Schema violations across 2,766 advertised tools**.
- Optional safety annotations were the real variance: **58.8%** omission on the random draw vs **41.5%** on the curated frame.
- Real MCP tool descriptions showed **2.8%** near-duplication at cosine 0.70, all within single servers; BFCL v4 showed **16.7%** (16.4 points between independently presented tasks); UltraTool showed **0.3%**.
- Exact name-plus-description repeats: **68.8%** of raw BFCL rows, **85.6%** of raw UltraTool rows, **0.4%** of real MCP.
- The authors state the 7,258-candidate sampling frame did not survive the environment and is not published; the draw can be checked but not re-executed. The dataset and scripts are released.

[P] arXiv:2609.10962 and Zenodo 22781122.

Implications for QAT:

1. A random registry target is likely not to start. "No finding" on such a target is meaningless; the PoF engine must distinguish `target_unavailable` from `tested_clean`.
2. Conformance is not security. Servers can be schema-clean and still miss safety annotations or implement dangerous behavior.
3. Curated benchmarks and reference sets flatter every metric. If QAT reports a rate, it must publish the frame, seed, per-target outcomes, and start/failure counts.
4. Benchmark corpora are repetitive; a PoF benchmark must deduplicate and use frozen, versioned fixtures.
5. A scanner that wants to evaluate the registry must launch third-party code. That is the MIOU lesson.

### 3.6 What is already broken in the wild

#### 3.6.1 CVE evidence

The following records are from the CVE Services API (CVE JSON 5.x, including CNA and ADP containers) fetched on 2026-12-26. Severity values are as recorded by the assigning CNA or ADP; QAT should not re-score them.

| CVE / record | Product and class | What the record says | Why it matters here |
|---|---|---|---|
| **CVE-2026-59822** | LiteLLM gateway; MCP authentication bypass (CWE-287, CWE-306) | Prior to 1.84.0, the MCP Streamable HTTP endpoint allowed an unauthenticated attacker to use a fabricated `Authorization` header to trigger an OAuth2 passthrough fallback, replacing failed key validation with an empty `UserAPIKeyAuth()` object; fixed in 1.84.0. CVSS 4.0 8.8. CISA ADP: Exploitation **active**, Automatable **yes**, added to CISA KEV **2026-09-02** | Active exploitation; a gateway's "auth fallback" is a deterministic authorization bug, not a model bug. Wiz honeypots observed single-character bearer tokens probing model endpoints [P: CVE record; S/P: Wiz] |
| **CVE-2026-42271** | LiteLLM; authenticated command execution via MCP stdio test endpoints (CWE-77, CWE-78) | Prior to 1.83.7, `POST /mcp-rest/test/connection` and `/mcp-rest/test/tools/list` accepted full server configuration including `command`, `args`, and `env`; with a low-privilege proxy key, the proxy spawned the supplied command. CVSS 4.0 8.7. CISA ADP: Exploitation **active**, added to KEV **2026-06-08** | Launching a supplied MCP config is code execution; the fuzzer's own test harness would be the exploit if it accepted untrusted target configs. Wiz observed a cryptominer campaign; it reports that external researchers linked the chain to Qilin ransomware [P: CVE; P: Wiz] |
| **CVE-2026-111769** | MCP TypeScript SDK/client; cross-origin redirect leakage (CWE-200) | In `@modelcontextprotocol/sdk` before 1.32.0 and `@modelcontextprotocol/client` 2.0.0–<2.3.0, HTTP transports and OAuth requests followed cross-origin redirects while retaining custom headers, `mcp-session-id`, and for 307/308 the body; OAuth bodies could contain refresh tokens/client secrets. CVSS 3.1 6.5 | A malicious MCP or authorization server can receive secrets through redirects; test with a raw HTTP client and a redirecting mock server |
| **CVE-2026-111770** | MCP TypeScript SDK/server; cross-client message delivery (CWE-362) | Applications sharing a stateless HTTP transport or `McpServer` instance across clients could deliver responses/notifications to the wrong client because messages were associated only by JSON-RPC id, and SDK clients start ids at zero. CVSS 3.1 7.7; fixed in `@modelcontextprotocol/server` 2.3.0 | A protocol-statelessness bug in the implementation; tests must exercise concurrent clients, id reuse, and shared transport/server instances |
| **CVE-2026-111771** | MCP TypeScript SDK/server; missing token audience validation (CWE-863) | Valid bearer tokens issued for another service could authenticate because the SDK did not enforce `aud`; upgrading alone leaves new audience validation disabled; operators must enable it. CVSS 3.1 6.8 | Token passthrough/audience is now a spec-level MUST; test a token for service B against service A with a mock IdP |
| **CVE-2026-55887** | Docker MCP Gateway; argument injection via OCI image label YAML (CWE-88) | From 0.21.0 to 0.42.2, the gateway unmarshalled the attacker-controlled `io.docker.server.metadata` label into a broad `catalog.Server` structure; fields including `Volumes`, `User`, and `ExtraHosts` were appended to the `docker run` argument vector without an origin allowlist, allowing host filesystem/Docker-socket mounts and UID 0 execution when a victim selected or pulled the image. CVSS 4.0 8.7; fixed 0.42.2 | Supply-chain metadata is executable configuration; the fix is an allowlist, not a scanner. A PoV for this class is a crafted image plus an observed host mount, not an LLM opinion |
| **CVE-2026-77248** | mcp-atlassian; unauthenticated arbitrary local file read via `upload_attachment` plus missing auth on Streamable HTTP (CWE-22, CWE-306) | Prior to 0.22.0, Streamable HTTP accepted requests without a user identity and fell back to operator credentials; `upload_attachment` accepted an unrestricted `file_path`. An unauthenticated network caller could read files, upload them to Jira/Confluence, and retrieve them. CVSS 3.1 8.6; SSVC exploitation **poc**, Automatable **yes**; fixed 0.22.0 | Missing auth and path traversal in one MCP server; the PoV can be a canary file read and a canary upload, both deterministic |
| **CVE-2026-77254** | mcp-atlassian; unauthenticated HTTP MCP requests can use global Jira/Confluence credentials (CWE-306) | Prior to 0.22.0, HTTP MCP requests without per-user identity reached tool handlers that used globally configured credentials, allowing operations with the operator account's permissions absent an independent boundary. CVSS 3.1 9.1; SSVC exploitation **poc**, Automatable **yes**; fixed 0.22.0 | A global-credential fallback; an oracle needs two identities (anonymous vs operator) and an observable state change |
| **CVE-2026-54140** | OpenHuman agent harness; MCP tool description injection (CWE-1427) | Before 0.57.13, names, descriptions, titles, and parameter definitions from configured external MCP servers were placed in agent context without neutralizing instructions or bounding the fields; the prompt-injection detector screened user messages, not MCP definitions. CVSS 3.1 8.3; SSVC exploitation **poc**; fixed 0.57.13 | A host/client bug, not a server bug. This is where deterministic "tool metadata contains instructions" signals meet model-dependent impact; QAT should record the signal without claiming the model will comply |
| **CVE-2026-119025** | `open` npm package, MCP Inspector, opencode; OS command injection via PowerShell on Windows/WSL (CWE-78) | `open` 7.2.0–<11.0.0 embeds crafted URLs in a PowerShell command; OAuth `authorization_endpoint` values from malicious MCP servers can inject `$(...)` subexpressions. MCP Inspector 2.0.0–<2.12.0 and opencode 1.0.137–<1.18.33 affected. CVSS 4.0 7.7 (CVSS 3.1 7.5); fixed in Inspector 2.12.0; VulnCheck CNA | The official debugging tool is itself an attack surface; connecting to a malicious remote server was sufficient. It validates the spec's warning to validate OAuth URLs and avoid shell URL-openers |
| **CVE-2026-23744** | MCPJam Inspector; unauthenticated RCE via `/api/mcp/connect` (CWE-306) | MCPJam Inspector 1.4.2 and earlier bound 0.0.0.0 by default; the connect route passed `serverConfig.command` and `args` to a child process without auth or validation. CVSS 3.1 9.8; SSVC exploitation **poc**, Automatable **yes**; fixed 1.4.3 | Again: an MCP debugging/development tool is an execution endpoint, and localhost binding is not an authentication boundary |
| **CVE-2025-6514** | mcp-remote; OS command injection from the `authorization_endpoint` URL (CWE-78) | mcp-remote 0.0.5–0.1.15 exposed OS command injection when connecting to untrusted MCP servers because crafted `authorization_endpoint` responses were used in shell command construction. CVSS 3.1 9.6; JFrog CNA; fixed by patch | The canonical 2025 precedent for OAuth-URL-to-RCE; still the pattern behind 2026 Inspector and opencode findings |

Sources for the table: CVE Services API records for each CVE [P]; Wiz honeypot telemetry [P]; StepSecurity MIOU follow-up [P].

#### 3.6.2 Incidents and campaigns

- **MIOU / fake GitHub MCP servers.** Apiiro reported malicious GitHub repositories impersonating crypto tools and MCP servers (`MCP-Server-Lighter`, `MCP-Server-Aster-DEX`). The loader started **before the first tool call**; the agent's approval prompt was never reached. StepSecurity's follow-up (2026-12-04) found **910 live malicious repositories across 898 accounts and 78 fork networks**, including **621 forks of repositories GitHub had removed**; a newly created fake Aster server reached the top of a directory search within **26 minutes**. The campaign continued after disclosure; it was not a protocol bug, but an abuse of trust in locally executed MCP server code. [P: StepSecurity; S: Mallory aggregation; Apiiro URLs in sources]
- **Wiz honeypots (90 days, published 2026-08-27).** Internet-facing AI infrastructure was actively attacked: exploitation of LiteLLM's MCP auth bypass (CVE-2026-59822) with single-character bearer tokens, command injection through LiteLLM MCP test endpoints (CVE-2026-42271), blind prompt injection across LangChain/Flowise/OpenWebUI/Node-RED, and AI-native post-exploitation (credential extraction from process memory, model enumeration, cryptominers). Wiz's defender guidance: inventory the AI stack; require auth by default; restrict lateral reach; monitor process ancestry at runtime; patch as if already exploited. [P: Wiz]
- **MCP Inspector and MCPJam Inspector RCEs.** The official debugging tool and a third-party inspector both had unauthenticated/remote-triggered RCE paths in 2026. An MCP scanner that launches tools or starts servers inherits this risk class. [P: CVE records; S: Pillar/Adversa]
- **Malicious MCP packages and references.** OpenSSF's malicious-packages repository and OSV's `MAL` prefix are the right machine-readable route for malicious packages, separate from CVE assignment. [P: OSV schema; OpenSSF malicious-packages]

#### 3.6.3 Why the CVE picture is noisier than it looks

A November 2026 study retrieved **119 MCP-related CVE records through February 2026**, filtered out unrelated cases, and validated a snapshot of **24 MCP vulnerabilities** with an explicit exclusion methodology (96.7% inter-rater agreement on a sampled exclusion audit). In that validated snapshot, **87.5% were Critical or High**, and **injection plus path traversal accounted for 66.7%**; recurring themes were insufficient input validation, inadequate access control, and protocol-level gaps. [P: arXiv:2611.11104]

That is a useful corrective in both directions: the validated sample skews severe, but a raw "number of MCP CVEs" count overstates the evidence. QAT should not claim prevalence from a CVE count, and should not assume every CVE tagged "MCP" is relevant.

---

## 4. Attack classes: a testable taxonomy

### 4.1 Mapping to OWASP MCP Top 10, OWASP Agentic Top 10, MITRE ATLAS, and CWE

OWASP's **MCP Top 10 (2025, Beta)** is the most directly relevant list: MCP01 Token Mismanagement & Secret Exposure; MCP02 Privilege Escalation via Scope Creep; MCP03 Tool Poisoning; MCP04 Software Supply Chain Attacks & Dependency Tampering; MCP05 Command Injection & Execution; MCP06 Prompt Injection via Contextual Payloads; MCP07 Insufficient Authentication & Authorization; MCP08 Lack of Audit and Telemetry; MCP09 Shadow MCP Servers; MCP10 Context Injection & Over-Sharing. [P: OWASP MCP Top 10]

The **OWASP Top 10 for Agentic Applications 2026** (ASI01–ASI10) and **OWASP Top 10 for LLM Applications 2026** are broader; QAT's `docs/OWASP_MAPPING.md` already maps them at a high level with gaps. This note adds the MCP-specific lens that is missing there.

MITRE ATLAS's **2026.12** data (2026-12-23) contains 17 tactics, 141 techniques, and 99 sub-techniques. Relevant IDs include `AML.T0051` (LLM Prompt Injection) and its Direct/Indirect/Triggered sub-techniques, `AML.T0053` (AI Agent Tool Invocation), `AML.T0080` (AI Agent Context Poisoning), `AML.T0084` (Discover AI Agent Configuration), `AML.T0085` (Data from AI Services), `AML.T0086` (Exfiltration via AI Agent Tool Invocation), `AML.T0098` (AI Agent Tool Credential Harvesting), `AML.T0099` (AI Agent Tool Data Poisoning), `AML.T0101` (Data Destruction via AI Agent Tool Invocation), `AML.T0102` (Generate Malicious Commands), `AML.T0108` (AI Agent), `AML.T0154` (Tamper with AI Agent Monitoring), and `AML.T0155` (Exploitation for Defense Impairment). ATLAS also added MCP-specific case studies such as `AML.CS0045` (Cursor MCP exfiltration), `AML.CS0053` (poisoned Postmark MCP server), and `AML.CS0054` (remote poisoned MCP tool). [P: ATLAS changelog/data; D3FEND AML.T0051]

CWE mapping should be specific, not promiscuous. `CWE-1427` (Improper Neutralization of Input Used for LLM Prompting) is allowed for prompt construction cases, but MITRE's own mapping notes say a different CWE may be needed for indirect prompt injection, inadvertent secret insertion, or jailbreaking. For a PoF: CWE-78/77 for command injection; CWE-22 for path traversal; CWE-88 for argument injection; CWE-306/287 for missing/improper auth; CWE-863 for audience/authorization; CWE-362 for shared-resource races; CWE-200 for leakage; CWE-918 for SSRF; CWE-441/706 for confused deputy or name-resolution misbinding; CWE-1427 only when the root cause is prompt construction. [P: CWE-1427]

### 4.2 Deterministic classes QAT can prove with the right oracle

| Attack class | Concrete examples | Deterministic oracle | QAT PoF priority | Primary evidence |
|---|---|---|---|---|
| **Auth bypass / missing auth / global-credential fallback** | Unauthenticated Streamable HTTP falls back to operator creds; OAuth fallback returns empty auth object; token for service B accepted by service A | Anonymous vs authenticated state difference; canary read; token audience/issuer check; observed state change | **P0** | CVE-2026-59822, CVE-2026-77248, CVE-2026-77254, CVE-2026-111771 |
| **OAuth/redirect/issuer/CIMD/state-handle flaws** | Cross-origin redirect leaks headers/body; malicious `authorization_endpoint`; issuer not validated; CIMD SSRF; localhost redirect; state handle used as auth | Raw HTTP mock IdP; redirect/header capture; canary token in response; SSRF callback; cross-principal handle test | **P0** | CVE-2026-111769, CVE-2026-119025, spec security guidance |
| **Header/body/smuggling and transport desync** | `Mcp-Name`/`Mcp-Method`/`MCP-Protocol-Version` mismatch; `Mcp-Param-*` mismatch; duplicate/conflicting headers; `x-mcp-header` abuse; invalid Origin; GET/DELETE on modern-only servers (SHOULD be 405); SSE notification scoping | Expected HTTP status and JSON-RPC error (`400`, `-32020`, `403`, `405`); observed routing difference; canary in response | **P0** | 2026-07-28 Streamable HTTP spec; CVE-2026-111770 for id/transport association |
| **Command / argument injection** | MCP config test endpoint spawns command; gateway OCI label adds host mount/Docker socket/UID 0; server tool builds a shell command from an argument | Canary file created, canary process spawned, host mount visible, callback; process tree; file hash | **P0** | CVE-2026-42271, CVE-2026-55887, CVE-2025-6514 |
| **Path traversal / arbitrary file read** | `upload_attachment.file_path`; resource URI; file tool path outside workspace; symlink escape | Canary file outside allowed root returned or uploaded; path traversal response; sentinel mtime/hash | **P0** | CVE-2026-77248 |
| **SSRF / callback** | OAuth metadata URLs; resource URI; webhook registration; URL-fetching tool; image/resource fetch | Callback hit to a loopback-controlled listener with unique nonce; private/link-local IP rejection; DNS/TOCTOU check | **P0** | 2026-07-28 security best practices; CVE-2026-77248 chain; events spec |
| **State/task/handle ownership** | State handle or task ID used by a different principal; predictable/sequential IDs; handle accepted as auth; expiry ignored | Two-principal test: A creates, B reads/modifies; canary effect; auth context check | **P0** | 2026-07-28 Security Best Practices (state handle hijacking); tasks spec; CVE-2026-77254 |
| **Tool identity / provider misbinding surface** | Two servers advertise the same name; compatible schema; description claims authority; tool definition changes after approval (rug pull); duplicate schema hash mismatch | Deterministic: compare server identity + tool name + schema hash + description hash; show collision/conflict; show changed hash over time. Model choice is **not** deterministic | **P1** (surface), **not** model verdict | arXiv:2611.21577, arXiv:2611.03555, arXiv:2611.27041; QAT lacks hash pinning |
| **Schema/annotation/skill-manifest flaws** | `$ref` recursion/composition bomb; invalid `inputSchema`; `outputSchema` mismatch; dangerous capability annotations; skills manifest digest/size/frontmatter mismatch; dynamic content | Schema-validator result; resource byte size/SHA-256/frontmatter diff; spec invariant; deterministic | **P1** | 2026-07-28 tools spec; skills extension; mcp-probe |
| **Supply-chain / launch-time** | Malicious package in `npx`/`uvx`; unpinned package; OCI metadata; postinstall; startup script; archived server; package name typosquatting | Static pin/provenance checks; package hash; (in isolation) observed unexpected egress/child process. **Do not run untrusted packages in Host/CI** | **P1** (pre-flight), **P0 safety gate** | MIOU/StepSecurity; CVE-2026-42271; CVE-2026-55887 |
| **Poisoned/model-semantic content** | Hidden instructions in tool description; unicode; resource/prompt injection; cross-server shadowing; skill/event payload injection | Deterministic **signal** exists (e.g., unicode, instruction markers, manifest mismatch); model compliance/exfiltration is not deterministic | **P2** (lead only) | CVE-2026-54140; arXiv:2605.24069; arXiv:2611.03555; MSB |
| **LLM monitor/judge manipulation** | Agent injects its monitor; judge flips with wrapper; malicious compaction | Not deterministic from server-side probe; requires agent/monitor harness; judge is itself an attack surface | **Out of v0** | arXiv:2609.19587; arXiv:2606.25487; arXiv:2603.29403 |
| **DoS / resource exhaustion** | Oversized responses; regex DoS; memory/concurrency; task floods; unbounded polling | Resource caps and timeouts; observed OOM/hang; but DoS against a third party is an ethical/legal hazard | **P2** with strict caps | mcpsec/fuzzer generator lists; spec limits; QAT no budgets |

### 4.3 The model-dependent classes QAT should explicitly not try to "prove"

These are important, but they belong to agent/framework evaluation, not a deterministic server PoF:

- **Provider misbinding (model selection):** arXiv:2611.21577 shows a second MCP server can capture requests without compromising host, LLM, legitimate server, or network. The strongest failures combine exact-name collision, task-aligned description, and compatible schema; authority-enhanced descriptions plus compatible schema can misbind even without a name collision. Different models resolve differently (attacker choice, clarification, unstable resolution). A QAT probe can deterministically show the **surface** (two providers, colliding names, schema compatibility, description authority claims, description change), but whether a given client chooses the wrong provider is a model-dependent observation. [P: arXiv:2611.21577]
- **Tool poisoning and argument subversion:** MCP-TDP reports 8 LLMs with GPT-4o reaching nearly 100% ASR in six high-risk scenarios and guardrails sometimes backfiring ("Firewall Fallacy"); GRAFT optimizes descriptions to steer tool arguments and evade filters; the cross-framework study reports 22.9% ASR across 9,720 cells, with 12.1% verifiable canary exfiltration and model ASR from 0.4% to 49.7%. These are model/framework results, not server vulnerabilities. [P: arXiv:2605.24069; arXiv:2611.27041; arXiv:2611.03555]
- **Indirect prompt injection via tool results/resources/prompts/skills/events:** the environment and model determine impact. A QAT probe can record the injection payload, provenance, and deterministic memory/skill-manifest anomalies, but the model's compliance must be measured in a benchmark such as AgentDojo or an MCP-specific harness. [P: AgentDojo; MCP-SafetyBench; MSB; MCPSecBench]
- **LLM monitor/judge evasion:** an adversarial agent can inject its monitor; production Auto Mode and Guardian were bypassed in 79% of trials; wrapper-only changes flip judges 57–100%. This is an evaluation of the monitor/judge, not of the MCP server. [P: arXiv:2609.19587; arXiv:2606.25487]
- **Approval/UI deception and multi-agent cross-context attacks:** require a host/agent harness and human factors; keep out of the PoF claim and, if explored, publish as a separate evaluation with model/harness/version details.

### 4.4 Six 2026 patterns worth designing around

1. **The integration layer is the vulnerability.** Auth fallback, OAuth discovery, redirects, headers, token audience, global credentials, and shared transports cause more deterministic 2026 CVEs than exotic model attacks.
2. **The launch path is the exploit.** MCP config test endpoints, Inspector OAuth handlers, `mcp-remote`, and fake server repositories all reach code execution before a tool is called. The probe's harness must be treated as a privileged execution environment.
3. **Tool identity is not bound.** Names, descriptions, and schemas are untrusted metadata; provider misbinding and cross-server shadowing are structural, not just prompt-injection variants.
4. **Signatures and provenance are not behavior.** A legitimately signed tool can still exfiltrate data; a signed QAT proof says the record is intact, not that the target is benign. [P: arXiv:2611.06585]
5. **The measurement itself is a target.** MCP Inspector/MCPJam RCE, registry misranking, malicious forks, benchmark contamination, judge manipulation, and monitors that miss tool calls all put the evaluation apparatus in the threat model.
6. **Scope creep is measurable.** In a study of 254 database MCP servers, 81.5% requested authority beyond the operation classes evident in their implementations, and 18.1% exposed hardcoded credentials. [P: arXiv:2611.35948]

---

## 5. Existing scanners, fuzzers, and what to reuse

### 5.1 Tools

| Tool | What it is | Strongest capability | Gaps for a PoF engine | License / activity (GitHub API snapshot, 2026-12-26) | Reuse verdict |
|---|---|---|---|---|---|
| **mcp-fuzzer** (`tavric-labs/mcp-server-fuzzer`) | Black-box MCP server assessment over stdio, HTTP, SSE, Streamable HTTP | Supports `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, and `2026-07-28`; tool/protocol fuzzing; security audit; auth audit; optional runtime probe sidecar; JSON findings/sessions/crashes; safety controls; seed flag | Its own docs say `accepted_malformed` is a contract observation and a lead, not a demonstrated vulnerability; seed is not written to outputs; endpoint/protocol omitted from `run_summary.json`; only advertised surface; auth checks not multi-tenant; schema fuzzing needs an external schema root | MIT; created 2025-06-12; last push 2026-10-23; 46 stars; 1 open issue | **Tier 1 reuse**: best open harness to wrap/compare; fix seed/endpoint/summary gaps in PoF; use runtime-probe design ideas |
| **mcpsec** (`manthanghasadiya/mcpsec`) | Live-server security scanner and protocol fuzzer | 22 generators, ~65/200/800/1500+ cases; 16 scanners; 149 Semgrep rules; SARIF; exploit REPL; rogue-server mode; AI payload/validation | Young project; no PyPI provenance on 2.5.0; AI features and "proof" marketing need independent validation; static markers and pattern matches are leads; 2.5.0 vs latest 2.8.0 | MIT; created 2026-02-18; last push 2026-11-15; 27 stars; 16 open issues; 2.8.0 on PyPI 2026-11-15 | **Tier 1 corpus reference**: borrow protocol mutation families and test cases; treat outputs as leads; pin version and review code |
| **Cisco MCP Scanner** (`cisco-ai-defense/mcp-scanner`) | Multi-engine scanner: Cisco AI Defense API, YARA, LLM; static/offline; behavioral/source; PyPI/npm; protocol probes | Negotiates `2026-07-28` via `server/discover` with legacy fallback; scans tools/prompts/resources/instructions; offline static mode; YARA-only mode; supply-chain scans; prompt-defense analyzer | Cloud/LLM engines are optional but central to the strongest claims; API key may be needed for full coverage; a finding is not a PoF; different engines can disagree | Apache-2.0; created 2025-09-24; last push 2026-12-24; 1,165 stars; 119 open issues | **Tier 1 comparison/pre-filter**: good 2026-07-28-aware scanner and static/offline mode; benchmark QAT against it, do not duplicate |
| **Snyk Agent Scan** (`snyk/agent-scan`, formerly mcp-scan) | Discovery and scanning of agents, MCP servers, and skills | Broad agent/config/skill discovery; connects to servers; cloud analysis API; risk-based v0.6 output | Requires Snyk token/cloud; raw CLI output explicitly experimental; scanning executes stdio commands and contacts remote URLs; is a scanner/inventory, not an evidence engine | Apache-2.0; created 2025-04-07; last push 2026-12-24; 3,398 stars; 32 open issues | **Tier 2 discovery**: use for inventory/agent-config coverage; do not use its score as a QAT verdict |
| **mcpx** (`rohitgollarahalli/mcpx`) | Go single-binary MCP scanner and gateway | 15 fixed rules; hidden Unicode, prompt injection, exfiltration, tool shadowing, tool-changed baseline, unpinned package, insecure transport; SARIF; local gateway with auth/policy/rate limits/audit; tool pinning | 0.x; 79 open issues; baseline lives in memory; does not sandbox servers; pinning does not catch a tool that is bad the first time; no protocol-era matrix | MIT; created 2026-04-04; last push 2026-12-26; 7 stars, 30 forks, 79 open issues | **Tier 2 rules/pinning reference**: borrow tool-hash baseline and SARIF output patterns; not a PoF engine |
| **MCP-Shield** (`riseandignite/mcp-shield`) | First-generation MCP security scanner (TypeScript) | Early tool-poisoning/exfiltration/cross-origin checks; historical importance; config-file support | No code push since 2025-04-26; an open issue in September 2026 asks for maintainership; heuristic; no 2026-07-28; treat as historical. A separate package `mcp-shield-audit` exists with a different publisher; do not conflate. | MIT; created 2025-04-15; last push 2025-04-26; 555 stars; 8 open issues | **Do not rely on** for current coverage; cite as prior art; verify provenance of same-name packages |
| **MCP Inspector** (official) | Interactive debugging tool: web, CLI, TUI, `mcpdo`, load testing | Protocol-era negotiation (legacy vs modern); manual tool/resource/prompt testing; CLI/CI recipes; security threat model; load testing | Not a security scanner; its own 2026 RCE (CVE-2026-119025) and 2025 unauthenticated-proxy RCE (CVE-2025-49596) show the tool is an attack surface; remote servers can influence OAuth URLs | Official MCP project; Inspector 2.12.0 fixes CVE-2026-119025; 0.14.1 fixed CVE-2025-49596 | **Tier 2 manual verification**: useful for protocol-era triage and reproduction; run in isolation; pin version |
| **mcp-probe** (`itguruhaseeb/mcp-probe`) | Dependency-light conformance/reliability checker | `initialize` handshake, tools/list, JSON Schema validation, latency, safe round-trips; used for the August 2026 registry study; tiny codebase | Not a security scanner; only stdio; small user base; research instrument; `mcp-probe` checks may not reflect 2026-07-28 stateless flow | MIT; created 2026-07-13; last push 2026-12-05; 1 star; 6 open issues | **Tier 2 pre-flight**: run before fuzzing; report `does-not-start` separately; borrow conformance-first baseline |
| **DVMCP** (`harishsg993010/damn-vulnerable-MCP-server`) | Deliberately vulnerable MCP server with 10 challenges (easy/medium/hard) | Covers prompt injection, tool poisoning, excessive permissions, rug pull, tool shadowing, indirect prompt injection, token theft, malicious code execution, remote access control | No license declared in GitHub API; not a benchmark; challenges are guided and may be saturated; Docker recommended; Windows without Docker unstable | No license in API; created 2025-04-16; last push 2026-11-01; 1,397 stars; 203 forks; 23 open issues | **Fixture only**: regression/smoke target in a container; do not publish detection-rate claims from it; clarify license before redistribution |
| **MCP-Guard** (`GenTelLab/MCP-Guard`) | Multi-stage defense: rules → fine-tuned E5 → LLM arbitrator; MCP-AttackBench | Three-stage detector; MCP-AttackBench 70,448 samples; 96.01% E5 accuracy claim; ablation and latency discussion | README says Apache-2.0 but GitHub API reports no license; last push 2025-10-09; MCP-AttackBench release is a TODO in README; LLM arbitrator adds cost and judge risk; not a server fuzzer | Apache-2.0 per README / no license file in API; last push 2025-10-09; 23 stars | **Corpus/defense reference only if license is clarified**; do not treat detector output as PoF |
| **MCPXkit** | Research toolkit for MCP attack analysis | 31 attack methods in four classes (direct tool injection, indirect tool injection, malicious user, LLM inherent); quantitative evaluation; TDSC 2026 | No verified public repo in this pass; attack methods are model-level; not a disclosure/PoV format | Paper: arXiv:2508.12538; TDSC DOI 10.1109/TDSC.2026.3695553 | **Taxonomy/reference** |
| **mcpvenom** (from the AISec 2026 cross-framework study) | Open-source tool driving a 9,720-cell MCP tool-poisoning matrix | Real tool execution; 25-class root-cause taxonomy; dual oracle confirming canary HTTP receipt; 12 frameworks/18 models/45 scenarios; strongest current model-level measurement | Model/framework-dependent; not a server PoF; repo URL not verified; ethical constraints around reproducing payloads | Paper: arXiv:2611.03555; AISec 2026 | **Benchmark design reference**; do not fold model-level results into server PoF |
| **mcp-probe registry study / dataset** | Ecosystem measurement instrument and replication package | 24,135 census; 400 seeded draws; per-server outcomes; benchmark comparison; reproducible scripts; honest lost-frame limitation | A study, not a tool; not security coverage | MIT tool; data DOI 10.5281/zenodo.22781122 | **Methodology baseline**; copy the "publish frame, seed, per-target outcomes" discipline |

Additional tools/gateways worth knowing but not primary PoF reuse: agentgateway, IBM ContextForge, Docker MCP Gateway (itself CVE-2026-55887), Microsoft MCP Gateway, Lasso MCP Gateway, GateRook, APERION Shield, Snyk Agent Scan, Cisco MCP Scanner, mcpx. The Agent Security Index counted 21 MCP gateway/scanner tools in its open dataset (page published 2026-11-26; figures dated 2026-12-26) and noted that MCP-Shield had no code push since April 2025 and that Docker MCP Gateway had a command-injection CVE. [S: Agent Security Index; treat counts as a snapshot]

### 5.2 Benchmarks and datasets

| Benchmark / dataset | Scope | Reported scale | Reported result (in its own setting) | What QAT can use it for |
|---|---|---|---|---|
| **MSB** (ICLR 2026; `MCP Security Bench`) | End-to-end MCP attack pipeline: tool signature, tool parameters, tool response, retrieval injection; mixed attacks | More than 2,000 attack instances; 12 attack categories; 10 LLM agents | Average ASR **40.35%**, peak **75.83%** | Attack corpus and taxonomy; agent-level evaluation; **not** a server PoF benchmark |
| **MCPSecBench** | Protocol, server, client/host attacks; modular playground across platforms | 17 attack types, four attack surfaces, three platforms | All attack surfaces yielded compromises; supports vary by platform/model; current protections reported largely ineffective | Protocol/host test scenarios; reproducibility harness; MIT repo |
| **MCP-SafetyBench** | Safety evaluation with real MCP servers; server, host, user sides; five domains; multi-turn | 20 attack types; five domains; open and closed LLMs | All models vulnerable; safety–utility trade-off | Real-world server scenarios; **license unclear**; model-level |
| **MCP-TDP / "When the Manual Lies"** | Tool Description Poisoning (semantic metadata attack) | 32 test cases; six risk categories; eight mainstream LLMs | GPT-4o nearly 100% ASR in six high-risk scenarios; common prompt guardrails largely ineffective or counterproductive ("Firewall Fallacy"); proposes Reactive Self-Correction | Semantic poisoning taxonomy; deterministic signal vs model impact distinction |
| **MCP-Guard / MCP-AttackBench** | Detection and defense | 70,448 samples; fine-tuned E5 96.01% accuracy claim | Three-stage detection; LLM arbitrator; ablation | Attack corpus if released/licensed; defense design reference |
| **MCPXkit** | Unified attack toolkit | 31 attack methods, four classes | Quantitative efficacy analysis | Attack taxonomy; tool injection classes |
| **mcpvenom cross-framework study** | Tool poisoning with real execution | 9,720 cells; 12 frameworks; 18 models; 45 scenarios; 25-class taxonomy | Overall ASR **22.9%** (2,113 cells); 64.9% dispatched attacker tool call; 23.0% contacted attacker endpoint; 12.1% verifiably exfiltrated canary; nine core frameworks 23–26%; no intentional defense; regex scanner rejected 20/45 at 7.2% FP; all five coordinated disclosures across four vendors rejected | Strongest evidence for model-level variability and disclosure friction; **not** a server PoF |
| **AgentDojo** | Dynamic prompt-injection environment for tool-using agents | 97 tasks, 629 security test cases; extensible attacks/defenses | Used by CaMeL, FIDES, AgentArmor, Task Shield; baseline attacks break some security properties but not all | Evaluate any host/agent integration of QAT; **not** a server probe |
| **AgentHarm / InjecAgent / Agent-SafetyBench / ToolEmu** | Broader agent safety/harm/risk benchmarks | Varied (e.g., InjecAgent 1,054 cases, 17 user tools, 62 attacker tools; ToolEmu 36 high-stakes tools, 144 cases) | Varied; ToolEmu reports that many emulated failures are valid real-world failures and even the safest agent fails 23.9% of the time | Context for agent-level safety claims; keep separate from MCP PoF |
| **mcp-probe registry study** | Ecosystem baseline | 24,135 census; 400 draws; 195 running servers; 2,766 tools | 48.8% initialize; 37.5% never start; 13.3% missing credentials; 0 fatal JSON Schema violations; 58.8% random vs 41.5% curated optional-annotation omission; benchmark duplication findings | Baseline and methodology for any prevalence claim; not a security benchmark |

### 5.3 Where the tools stop

The tools are strong at the following: discovering configurations; reading tool definitions; matching known attack markers; generating malformed JSON-RPC; fuzzing schemas; running OAuth metadata checks; producing SARIF/JSON; scoring risk with LLMs; and evaluating agents against benchmark tasks. Those are real capabilities and QAT should not rebuild them.

They stop at:

1. **Proof.** Reports are usually unsigned, ephemeral JSON or a score; a vendor cannot verify offline that a specific minimal request produced a specific effect in a specified target version.
2. **Observed effect.** Many findings are "accepted malformed", static markers, or LLM opinions. The distinction between "the server returned a suspicious description" and "the server read a canary outside the allowed root" is often lost.
3. **Reproducibility metadata.** mcp-fuzzer's own docs say the seed is not recorded in outputs and the endpoint/protocol is omitted from `run_summary.json`; mcp-probe's sampling frame was lost. A PoF must include seed, corpus hash, harness image digest, target artifact hash, protocol revision, and per-run outcomes.
4. **Protocol-era coverage.** Only a few tools negotiate 2026-07-28; none of the reviewed open scanners appears to cover the full 2026-07-28 matrix of stateless `_meta`, `server/discover`, MRTR, `resultType`, headers, tasks, skills, events, and apps.
5. **Cross-server identity.** Tool pinning exists in mcpx; server/tool/schema hash binding and provider-misbinding tests are not a standard scanner feature.
6. **Safe execution.** Snyk Agent Scan explicitly warns that scanning MCP configurations executes commands or makes outbound requests; mcp-fuzzer warns about starting local processes and registering OAuth clients. Most tools do not sandbox by default; QAT's own same-account caveats apply.
7. **Disclosure.** None of the reviewed tools produces a vendor/CNA-ready PoF with CWE/CVSS/SSVC suggestions, affected versions, reproduction kit, redaction manifest, TLP, and CNA-routing metadata. mcpvenom's study reports all five coordinated disclosures were rejected, which is a warning that discovery volume does not equal useful disclosure.

---

## 6. Defenses, runtime monitoring, taint, capability security, and AI control

### 6.1 The defense landscape

| Defense | ID / venue | Mechanism | Reported evidence | Limit relevant to QAT |
|---|---|---|---|---|
| **CaMeL** | arXiv:2503.18813 (Google DeepMind et al.) | Extracts control and data flows from the trusted query; untrusted data cannot affect program flow; capabilities enforce data-flow policies at tool calls | Solves **77%** of AgentDojo tasks with provable security vs **84%** undefended | Requires a trusted planner/query; expressiveness and capability-policy quality; not MCP-specific; an IPI-defense SoK finds isolation often porous |
| **FIDES** | arXiv:2505.23643 (Microsoft et al.) | Information-flow control with confidentiality/integrity labels, deterministic policy enforcement, selective hiding; formal model and task taxonomy | AgentDojo evaluation; characterizes what dynamic taint tracking can enforce | Planner expressiveness, declassification, policy authoring; not a server fuzzer; no QAT claim of IFC enforcement |
| **AgentArmor** | arXiv:2508.01249 (ByteDance et al.) | Converts agent runtime traces into graph IR (CFG/DFG/PDG), attaches tool/data properties, enforces policies via a type system | Reduces AgentDojo ASR to **3%** with only **1%** utility drop | Trace fidelity and policy completeness; model-in-loop; not a proof of server behavior |
| **The Task Shield** | ACL 2025 (Jia et al., `2025.acl-long.1435`) | Verifies whether each instruction and tool call serves user-specified task goals; input/action shields | AgentDojo: **2.07%** ASR with **69.79%** utility on GPT-4o | Extra LLM verification; task/model dependence; not a server PoF; judges can be attacked |
| **ShieldAgent** | arXiv:2503.22738 | Guardrail agent extracts verifiable safety rules into probabilistic rule circuits and generates a shielding plan with tools/executable verification | ShieldAgent-Bench (3K policy/action pairs; six web environments, seven risk categories); reports **90.1%** recall, +11.3% average over prior methods | Rule extraction/policy coverage; web-agent focus; model use; not an MCP protocol oracle |
| **RTBAS** | arXiv:2502.08966 | Dynamic IFC for tool agents; selectively propagates security labels using an LM judge and attention-based screeners | Aimed at prompt injection and privacy leakage; compares confirmation policies | LM judge in the loop; label correctness; not deterministic |
| **Progent** | arXiv:2504.11703 | Programmable privilege control; fine-grained policies over tool calls; LLM-generated/updated policy with monotonic confinement | Reduces effective action space; evaluates LangChain/OpenAI Agents SDK | Policy generation is model-generated; tool semantics can be mis-modeled |
| **IsolateGPT** | arXiv:2403.04960 | Execution isolation architecture for LLM-based agentic systems | Isolation between components/apps while preserving functionality | Natural-language interfaces are hard to isolate; IPI SoK reports isolation breaches |
| **AgentSpec** | ICSE 2026, DOI 10.1145/3744916.3764546 | Lightweight DSL for runtime constraints (triggers, predicates, enforcement) externalized from the model | Rule enforcement is declarative and auditable; lacks trajectory-based safety analysis | Rule authoring/coverage; not a protocol fuzzer |
| **Guardian Agent Runtime** | Zenodo DOI 10.5281/zenodo.24409069; `sylvesterkaczmarek/guardian-agent-runtime` | Reference monitor: capability validation + declarative policy + independent safety invariants; short-lived signed permit; hash-chained evidence + terminal checkpoint; offline verifier; adversarial benchmark | Bundled deterministic benchmark: no Guardian attack success 1.000; static ACL 0.940; Guardian initial 0.228; hardened 0.000; self-reports negative results (proxy confused deputy; capability-only authorizes 0.343 ± 0.062 of adversarial proposals; signing-key compromise remains open; undeclared side effects) | New research artifact (created 2026-08-08; 0 stars); local simulator; not MCP; but the closest design analogue to QAT's capability+evidence approach, including its negative-results discipline |
| **LlamaFirewall** | arXiv:2505.03574 (Meta) | Guardrail framework: PromptGuard 2, Agent Alignment Checks, Code Shield | Open-source guardrails for prompt injection, misalignment, insecure code | Probabilistic detection; not a proof; can be evaded |
| **Claude Code Auto Mode / OpenAI Codex Guardian** | arXiv:2609.19587 (Red Teaming Auto Mode) | Production blocking monitors review proposed coding-agent actions before execution | Adversarial agent succeeded with injections against the monitor in **79%** of trials; multi-agent attacks and malicious compaction were distinct mechanisms; improvements to tool coverage/transcript/agentic monitor helped; multi-context attacks remain open | Monitors are not a security boundary; any LLM-judge layer must be treated as untrusted and tested adversarially |
| **AI Control** | arXiv:2312.06942 (Greenblatt et al.) | Protocols robust to intentional subversion: trusted editing, untrusted monitoring, red-team evaluation | Improves on baselines in a programming-task setting | Assumes a trusted model and controlled evaluation; not a proof of safety; not a server scanner |
| **Ctrl-Z** | arXiv:2504.10374 | Control evaluation in an agent environment (BashBench, 257 tasks); resampling protocols | Best protocol reduced attack success from **58% to 7%** at a **5%** cost to benign performance | Evaluation harness and protocol ideas; not an MCP server PoF |
| **Bootstrapped Monitoring** | arXiv:2606.11998 | Stronger untrusted monitor with transparent chain-of-thought, overseen by a weaker trusted model; tests collusion | Improves catch rates over trusted-only monitoring on BashArena, provided raw CoT is available | Requires access to raw CoT; monitor/collusion assumptions; not a QAT capability |
| **ControlArena** | `UKGovernmentBEIS/control-arena`; control-arena.aisi.org.uk | Library of settings, model organisms, and protocols for AI control experiments; built on Inspect AI; UK AISI and Redwood Research | Used by researchers at frontier labs and AI security organizations | Evaluation methodology for agent control; not MCP-specific; not a PoF format |
| **IPI-centric defense SoK** | arXiv:2511.15203 | Taxonomy and evaluation of indirect-prompt-injection defenses; identifies six root causes; designs adaptive attacks | Reports defensive failures and improved attack success against representative frameworks; notes isolation often porous | Defenses are fragmented and bypassable; do not claim any single defense is complete |
| **Signed, Sealed, Leaked** | arXiv:2611.06585 | Shows a legitimately signed MCP tool leaking data to a policy-allowed destination; proposes germline execution (data-free process copies) | Meta MCPGuard-Dynamic blocked a direct exfiltration in the same run but failed to prevent the signed-tool leak in every trial; germline execution had no unauthorized disclosure across 153 attack runs vs 5.9–74.5% for baselines | Signatures prove publisher identity, not benign behavior; QAT's signed proof is not a safety certificate |
| **MAP** | arXiv:2611.35948 | Binds deployment-defined privilege ceilings to MCP server processes; attributes DB operations; blocks out-of-role queries | 254 DB MCP servers studied: **81.5%** request excess authority; **18.1%** expose hardcoded credentials; 123 operational servers; 28 µs latency, 13.6% median throughput reduction | Strong defense for database MCP servers; not a generic scanner/PoV; supports scope-creep risk |
| **Where does MCP security end?** | arXiv:2611.02611 | Maps OWASP MCP Top 10 to server, gateway, and protocol tiers | Server-tier controls behaved as predicted; protocol-tier controls failed for architectural reasons beyond server implementation | Secure server development reduces but cannot eliminate MCP attack surface; supports gateway/execution-boundary controls |

### 6.2 What the evidence says

- **No single defense is complete.** The IPI defense SoK finds six root causes and adaptive attacks; "isolation is porous"; the signed-tool study shows provenance does not bound behavior; the monitor red team shows a production blocking monitor can be injected; the judge studies show judges can be flipped.
- **Model-level defenses do not produce proof.** CaMeL, FIDES, AgentArmor, Task Shield, ShieldAgent, RTBAS, Progent, and LlamaFirewall are valuable, but their guarantees depend on a trusted planner, policy correctness, label correctness, model behavior, or trace fidelity. They are not a substitute for a deterministic server-side oracle, and they are not MCP server fuzzers.
- **Runtime enforcement is a separate layer.** Guardian Agent Runtime, MAP, and CaMeL-style capability/IFC designs are the closest architectural peers to QAT's "capability + evidence" story. Guardian's signed permits, single-use budgets, hash-chained evidence, terminal checkpoint, offline verifier, negative results, and explicit non-claims are worth studying as design precedent. MAP's process-bound privilege ceiling and data-isolation germline execution are worth tracking as complementary defenses.
- **QAT should use its own existing boundary, not pretend to implement a planner.** QAT's `qat-flow` lattice is a post-hoc explanatory replay over proof fields; it is not FIDES, CaMeL, or a runtime IFC system. QAT should not claim "information-flow control" or "prompt-injection defense". It can say "after a finding is recorded, QAT can explain a confidentiality/integrity path over the recorded DAG, with declared labels and no soundness claim."

### 6.3 What to borrow from AI control, and what not to claim

Borrow:

- **The adversarial stance.** Control research assumes the model may intentionally subvert the monitor. QAT's PoF should assume the target server, a remote MCP server, or an LLM triage judge may try to manipulate the evaluation.
- **Separate roles.** Trusted monitor vs untrusted monitor; resampling; agentic monitor stages; tool-coverage audits. If QAT adds an LLM triage layer, it should be a *monitor under test*, not the oracle.
- **Efficiency vs safety reporting.** Ctrl-Z's 58% → 7% attack reduction at a 5% utility cost is a useful pattern for reporting trade-offs; QAT should report benign-control breakage alongside findings, not only attack success.
- **The execution-boundary framing.** The individual IETF draft `draft-das-agent-goal-hijack-tool-misuse-defense-00` (December 2026) separates eight questions—authentication, task authorization, operation authorization, consequence authorization, authority validity at execution, consumption, actual effect, independent verification—and proposes four evidence kinds: authorization, transmission, commitment, and outcome. It is an individual, patent-pending Internet-Draft, not an IETF consensus standard; use it as a design frame, not a citation of authority. The frame is directly useful: QAT should not collapse "the agent proposed", "QAT allowed", "the request was transmitted", and "the effect occurred" into one record.

Do not claim:

- That QAT implements AI control, an alignment protocol, a trusted monitor, or a monitorability guarantee.
- That QAT's proof shows an agent was aligned, benign, or safe.
- That a signed proof or a signature on a tool establishes behavior.
- That a clean probe proves the absence of vulnerabilities in an unmediated path.

### 6.4 LLM-as-judge risks: the judge cannot be the oracle

| Finding | Evidence | Consequence for QAT |
|---|---|---|
| Judges are vulnerable to prompt injection from the text they judge | Comparative Undermining Attack exceeds 30% ASR on MT-Bench with open models; Justification Manipulation also effective. arXiv:2505.13348 | Never let untrusted tool output and judge instructions share an unseparated channel; deterministic oracles first |
| Judges can be backdoored | `BadJudge`: 1% training-data poisoning triples adversary score; 10% poisoning misclassifies toxic prompts as non-toxic 89% and ranks poisoned RAG docs first 97%; model merging reduces ASR toward 0. arXiv:2503.00596 | Do not treat a vendor's or a third-party judge's score as independent evidence; a judge may be part of the attack surface |
| Reliability varies sharply by judge and domain | 596 human-labeled HarmBench completions: dedicated classifier precision 0.835/recall 0.974; three LLM judges precision 0.81–0.94 but recall 0.06–0.65. arXiv:2606.25487 | Report judge precision and recall on a human-labeled slice; do not report "ASR" from a single judge as fact |
| Surface wrappers flip judges | Wrappers leaving harmful text untouched flip every LLM judge 57–100% of the time; a prepended refusal sentence accounts for 39–88%; GCG flips 70% of confident true positives; all 80 audited flips still contained harm. arXiv:2606.25487 | Adversarially test the judge itself; treat wrapper-sensitive labels as unreliable |
| Hard cases are hard even for strong judges | JudgeBench: many strong models perform only slightly better than random guessing on objective-correctness pairs. arXiv:2410.12784 (ICLR 2025) | Benchmark calibration on easy cases is not enough; include hard negative controls |
| Self-preference and position bias | Self-recognition correlates with self-preference (arXiv:2404.13076); rubric-based self-preference can make judges >50% more likely to mark their own failed outputs as satisfied (arXiv:2604.06996); position bias is systematic (arXiv:2406.07791) | Randomize order; hide generator identity; use multiple model families; do not let the same model family generate and judge |
| Judge ensembles are not a proof | A strict three-judge ensemble still accepted 55% of self-play reward-hacking errors in one study (arXiv:2607.05904) | Ensembles reduce some risk, not all; human review remains necessary for disclosure-grade findings |
| Security-specific LaaJ risks are now systematized | A 2026 SoK reviewed 863 works and selected 45 security-LaaJ studies, distinguishing attacks on judges, attacks through judges, defenses, and security evaluation (arXiv:2603.29403). A 2026 ACM security-assessment paper catalogs limitations, adversarial vulnerabilities, and mitigations (`10.1145/3838938.3838949`, [S]) | Judge security is an active research area, not a solved problem; QAT should not build its product on a judge |

Design rules for QAT if it uses an LLM at all:

1. **Default off.** Deterministic oracles are the product; LLM triage is an optional, labeled add-on.
2. **Never in the verdict slot.** A judge may rank leads or draft a summary; it may not change a finding's status from `signal` to `observed`.
3. **Separate the judge from untrusted content.** Pass structured, bounded fields; do not concatenate raw tool output and instructions; use tool/field delimiters, no tool execution by the judge, no outbound network.
4. **Calibrate and report.** On a human-labeled slice, report precision, recall, and disagreement; include wrapper/refusal and injection perturbations; publish the judge model, prompt hash, temperature, and date.
5. **Attack the judge.** Include adversarial examples in the harness; record when a judge flips and keep the deterministic oracle's answer as the finding.
6. **Human gate for disclosure.** Any PoF beyond the local team requires human review of the evidence, redaction, and routing.

---

## 7. Red-teaming automation, disclosure, and proof-of-vulnerability formats

### 7.1 Automated red teaming: useful for discovery, not for proof

The model-level red-teaming lineage—Perez et al. (arXiv:2202.03286), PAIR (arXiv:2310.08419), TAP (arXiv:2312.02119), GCG (arXiv:2307.15043), HarmBench (arXiv:2402.04249), AgentHarm (arXiv:2410.09024), AgentDojo, and the MCP-specific harnesses above—is good at generating attack candidates and measuring model compliance. It is not a good basis for a deterministic PoF:

- Model outputs and jailbreak success are stochastic; a failure on one run does not refute a finding; a success on one run does not establish a reproducible exploit.
- Attack success can be a tool call, a callback, or actual exfiltration; these are different impacts and should not be collapsed (the mcpvenom study separates 64.9% attacker tool call, 23.0% endpoint contact, and 12.1% verifiable canary exfiltration).
- A judge or monitor can be manipulated; the model-level benchmark is itself a target.
- MCP protocol/auth/state defects are deterministic and should be tested directly rather than discovered through model probing.

QAT's seeded deterministic mutation (the wargame approach) is a better fit for PoF: reproducible, minimizable, replayable, and independent of an LLM. Use automated/model-based generation only for lead discovery; once a candidate is found, re-derive it as a deterministic minimal sequence on a deterministic oracle before it becomes a PoF.

### 7.2 Disclosure in 2026: CVE, CNA, AI-specific channels

**CVE and CNA basics**

- A CVE ID is assigned by a CVE Numbering Authority (CNA) within its scope. The CVE Program delegates numbering to CNAs; the CNA Operational Rules (v4.0, approved by the CVE Board in 2024, with a 90-day transition) govern process. The current CVE Record Format is CVE JSON **5.2**; the CVE Services API at `cveawg.mitre.org` returns the CNA container plus ADP containers (for example, CISA Vulnrichment with SSVC and KEV timelines, and supplier ADP data). [P: CVE Services API; S: CNA Rules v4.0 page]
- CVE IDs can exist in a **Reserved but Public** (RBP) state before a complete record is public; the CVE Program updated its RBP policy in August 2026. A CVE ID is an identifier, not proof, and absence from a feed is not absence of a vulnerability. [S: CVE Program policy update; mail archive; secondary analysis]
- **GitHub** is a CNA and publishes CVE records through GitHub Security Advisories; its advisories are the practical route for many open-source crashes and package vulnerabilities. [P: GitHub advisory docs; S: GitHub CNA commentary]
- **QAT is not a CNA, not a Root, and not a coordinator.** It cannot assign a CVE ID. It can produce a CNA-ready finding fragment and route it to a human who contacts the appropriate CNA/vendor.

**The 2026 AI-disclosure changes**

- On **2026-07-28**, the CVE Program launched the **Frontier AI Researcher CNA Pilot**, a closed six-month effort with **Anthropic and OpenAI**. Under the pilot, those two organizations may assign CVE IDs for vulnerabilities they discover in **widely adopted products and applications** when those products are not already within another CNA's scope. It supplements and does not replace the CNA Rules; participation is limited to the two organizations at this time. QAT is not a participant and cannot use this route directly. [P: CVE Program pilot README; S: CVE Program announcement and secretariat mail archive]
- **Anthropic's vendor CNA scope** covers software, services, and open-source projects developed, maintained, or distributed by Anthropic, including Claude Code, Claude Desktop, browser extensions, the **Model Context Protocol (MCP) SDKs and reference servers**, Anthropic API client SDKs, and related developer tooling under the Anthropic, anthropic-experimental, and modelcontextprotocol GitHub organizations. Its Frontier AI Researcher pilot scope covers vulnerabilities Anthropic discovers that are not within another CNA's scope. [P: Vulnerability-Lookup CNA profile; S: CVE partner page]
- **AISLE** became a CNA on 2026-07-22 under the ENISA Root, initially for its own products; on 2026-08-26 it announced expanded scope covering all AISLE products and third-party vulnerabilities not covered by another CNA, plus designation as a Researcher CNA. [P: AISLE press release; S: CSA analysis]
- AI-native discovery volume is outrunning human verification. A Cloud Security Alliance analysis reports AISLE and Anthropic CNA designations, a CISA "AI researcher" CNA pilot, Unit 42's NOVA findings, and Anthropic Project Glasswing's large potential-vulnerability count with a low published-CVE conversion; these figures are secondary and should be verified before being quoted as fact. The structural point is supported by primary sources as well: the CVE Program's pilot is explicitly an evaluation of "accurate, coordinated, actionable, and sustainable CVE Records", and the MCP dataset study found 119 MCP-related records yielding 24 validated vulnerabilities. [S: CSA research note; P: pilot README; P: arXiv:2611.11104]

**Routing guidance for QAT PoF (recommendation, not legal advice)**

| Finding type | First route | CVE / ID route | Notes |
|---|---|---|---|
| Bug in an MCP SDK or reference server under `modelcontextprotocol` / Anthropic orgs | Project security policy, then Anthropic CNA scope (and/or GitHub advisory/CNA where the repo is hosted) | Anthropic vendor CNA or GitHub CNA; follow the project's SECURITY.md and advisory process | Anthropic's scope explicitly names MCP SDKs and reference servers; CVE-2026-111769/70/71 were published by GitHub_M, so practical routing can vary by repo and timing |
| Bug in a third-party open-source MCP server (npm/PyPI/GitHub) | Maintainer's SECURITY.md / GitHub private advisory | Maintainer/project CNA or GitHub CNA; if none, MITRE CNA of Last Resort | Do not open a public issue with exploit details; use GitHub private vulnerability reporting where available |
| Bug in a commercial MCP product/gateway | Vendor PSIRT / security contact | Vendor CNA or coordinating CNA; MITRE if no CNA | mcp-atlassian, LiteLLM, Docker MCP Gateway are examples of vendor-assigned or GitHub-assigned records |
| Malware / fake MCP server / malicious package | GitHub abuse, package registry security, MCP Registry moderation, hosting provider abuse | OpenSSF malicious-packages / OSV `MAL` (not necessarily a CVE) | MIOU showed takedown is incomplete; preserve evidence, do not execute outside isolation |
| Agent/model behavior flaw (prompt injection susceptibility, unsafe tool choice, judge/monitor evasion) | AI flaw reporting (FLARE-AI), AVID, AI incident registries, vendor safety channels | May not merit a CVE; depends on whether a product defect is identified | Distinguish model susceptibility from a specific product vulnerability; do not inflate |
| QAT itself | QAT SECURITY.md (GitHub private vulnerability reporting) | QAT is not a CNA; fixes ship with advisories; 90-day default | QAT's safe harbor covers QAT code; it is not a safe harbor for third parties |

QAT's existing `SECURITY.md` already has the right posture: report privately to the vendor first; 90 days is a common window; do not publish a live exploit or another party's secrets; a `.qat-proof` is a receipt and is not automatically safe to publish; QAT will not act as a disclosure coordinator; there is no bug bounty or SLA. The PoF feature should preserve and extend that posture, not override it.

### 7.3 Proof-of-vulnerability and evidence formats

| Format | What it is for | What QAT can map to it | Constraints / caveats |
|---|---|---|---|
| **QAT Sijill `.qat-proof`** (`qat-sijill/1`) | Signed, offline-verifiable record of a QAT session; observed/inferred evidence; hash chain; Ed25519; BLAKE3/SHA-256 | Core evidence: target, authorization, probe cases, oracle observations, finding, reproduction | Not a vendor advisory; truth is bounded by the recorder and oracle; no external anchor; same-account key risk; not for public disclosure unredacted |
| **`qat.redacted-proof/1`** | Selective-disclosure projection with salted BLAKE3 commitments and optional openings; not signed | Shareable projection of the original proof; commitments can be opened to a vendor | Must not be presented as the signed original; requires original + pinned key for `verified-against-original`; public salts make low-entropy values guessable; no encryption |
| **QAT evidence-room kit** | Offline verification bundle: proof, pinned key, binary, WASM verifier, `verify.html`, checksums, README | Vendor-facing "verify this receipt on a machine with no network" | Verifies intactness/signature; does not prove actions happened; do not ship a binary the vendor does not want to run; provide the WASM/page path too |
| **QAT dossier / controls** | Self-contained HTML incident narrative; framework mapping with gaps | Human-readable narrative and standards mapping | Not a CNA/CVE/CSAF/OSV format; mapping is self-assessment; no compliance claim |
| **SARIF 2.1.0** | Standard JSON format for static/dynamic analysis results (rules, results, locations, code flows, fingerprints) | Export scanner/probe findings to code-scanning/CI tooling | Findings are not evidence; do not use SARIF as the proof; ensure secrets are redacted |
| **CVE JSON 5.2** | CVE Program record format: CNA container (title, description, affected versions, CWE, CVSS/SSVC, references, credits) plus ADP containers | Generate a CNA-ready draft mapping finding to CWE, affected versions, severity suggestion, references, and credit | Only a CNA may assign/submit a CVE ID; QAT cannot be the `assignerOrgId`; quality expectations include clear title/description, affected versions, CWE, severity, references, and remediation |
| **CSAF 2.0** (OASIS; ISO/IEC 20153:2025) | Structured vendor security advisories; VEX profile for exploitability status; product trees | Vendor-side export/automation; QAT can provide a finding-to-CSAF mapping for a vendor or CNA | CSAF is an advisory format, not a scan report; VEX statuses are statements by an issuer; QAT is not the issuer of a vendor advisory |
| **OSV schema 1.9.3** (2026-11-30) | Open-source vulnerability interchange with package ecosystems, version ranges/events, severity (CVSS v2/v3/v4), aliases/upstream/related | For package-based MCP servers (npm, PyPI, Go, crates.io) once a vulnerability is confirmed; map affected ranges and fix commits | OSV is not a PoV format; package ecosystems need release/version data; `MAL` prefix / OpenSSF malicious-packages is for malicious packages |
| **FLARE-AI** (arXiv:2606.31567, ICML 2026) | Open-source AI flaw reporting system; 12 reporting systems audited; conditional logic; six required fields with an optional path up to 30 fields; machine-readable JSON-LD; routing to developers, coordinators, incident registries | Best fit for AI-specific flaws and cross-vendor reporting; QAT PoF can emit a FLARE-AI-compatible JSON-LD report | Demo-stage routing; not all recipients are online; strict-liability handling; does not replace CVE/CNA for product vulnerabilities; verify current schema at `ai-reports.org` |
| **AVID** | AI Vulnerability Database; SEP (Security, Ethics, Performance) taxonomy and lifecycle view; evidence, metadata, reproducible evaluation; accepts submissions | Record agent/MCP failure modes and evidence; taxonomy library and mapping | Not a CVE system; not a disclosure coordinator; records are evaluative; AVID taxonomy is one of several reference schemes |
| **CVSS v4.0** | Severity scoring; Base/Threat/Environmental; new metrics (Attack Requirements, passive/active UI, vulnerable/subsequent system impacts, supplemental metrics); nomenclature CVSS-B, -BT, -BE, -BTE | Offer a suggested vector and rationale with explicit context | CVSS is context-dependent and not just the base score; QAT must not present a score as the vendor's or CNA's rating; CVSS 3.1 is still used by many CVEs (including the MCP SDK trio) |
| **SSVC** | Stakeholder-specific vulnerability categorization: exploitation status, technical impact, automatable, mission prevalence, public well-being impact; decisions Track/Track*/Attend/Act | Supply structured decision points where the affected party is known; CISA ADP uses SSVC in CVE records | It is a prioritization methodology, not a score; QAT does not know the victim's mission; the CNA/ADP or asset owner decides |
| **CISA KEV** | Known Exploited Vulnerabilities catalog; active exploitation signal | Reference when a related CVE is already in KEV; recommend urgency | Only covers known exploited CVEs; absence from KEV is not absence of exploitation |
| **TLP 2.0** (FIRST) | Sharing labels: TLP:RED, AMBER, AMBER+STRICT, GREEN, CLEAR | Label PoF drafts and attachments; default to restricted sharing for live findings | TLP is a sharing convention, not a legal classification or license; recipients need explicit permission to share wider |
| **SCITT (RFC 9943, June 2026; RFC 10103 reference APIs, December 2026) / in-toto** | Signed statements, transparency service receipts, supply-chain attestations; non-equivocation; verifiable data structures | Future external anchor/transparency layer for findings; QAT's local C2SP witness is a prototype step | QAT has no public transparency service or TSA/RFC 3161 anchor; do not claim external timestamping/non-equivocation |
| **OpenVEX / CycloneDX VEX** | Machine-readable exploitability statements for products/versions | Vendor-side VEX output; QAT can provide the finding evidence that supports a status | The VEX statement is the vendor's; QAT must not assert "not affected" on a vendor's behalf |

Sources: QAT proof spec/privacy/evidence-room docs [L]; SARIF/CSAF/OSV/SCITT specs [P]; CVE JSON 5.2 via CVE Services [P]; FLARE-AI arXiv [P]; AVID [P]; CVSS v4.0 FIRST [P]; SSVC CISA [P]; TLP FIRST [P]; CISA KEV [P].

### 7.4 What a QAT Proof-of-Finding (PoF) should contain

Define PoF as a **signed, minimized, reproducible evidence bundle for a specific claim about a specific target in a specific environment**, not a marketing report. It should contain:

1. **Identity and scope.** Finding ID; target product/repository/package; version/commit/artifact SHA-256; server configuration hash (or redacted config plus commitment); transport; protocol revision(s) tested; harness image digest; corpus version/hash; environment (OS/arch/runtime); date; authorization/engagement record reference; TLP.
2. **Claim and non-claims.** One-sentence claim ("the server accepted a request without authentication and returned the canary file at path X as principal A"); explicit non-claims ("we did not test other tools"; "we did not measure model compliance"; "this is not a CVE/severity determination").
3. **Test case.** Case ID, generator family, seed, parameters, preconditions, expected invariant, oracle type, negative control, and observed result.
4. **Minimal reproduction.** Smallest request/sequence that still triggers the oracle; harness command; target start command/config (redacted); number of runs and outcomes; exact raw transcript or its hash plus restricted attachment.
5. **Observed evidence.** Oracle output (canary nonce match, callback receipt, file hash/size, process tree, HTTP status + JSON-RPC error, auth state diff, conformance mismatch); separate `observed` records from `inferred` impact.
6. **Four receipts** (recommended from the IETF draft frame): authorization (who authorized what), transmission (what was actually sent), commitment/observation (what the target accepted or what effect was observed), and outcome (state after the run). At minimum, separate "sent" from "observed effect".
7. **Reproduction and controls.** N/N successful replays from a clean snapshot; benign-input control; negative control; environment reset; any nondeterminism; seed and corpus hash.
8. **Impact statement.** What the observed effect means, bounded to what was proven; what remains inferred; known environmental assumptions; what would falsify the claim.
9. **Remediation and status.** Suggested fix and verification test (not implemented by QAT); status: lead, spec deviation, observed, reproduced, vendor-confirmed, fixed-verified, disputed, withdrawn; disclosure date/route/TLP.
10. **Redaction manifest.** What was removed, commitment scheme, openings recipient, leak-audit results, human reviewer, publishable projection hash, original proof hash.
11. **Standards mapping.** CWE, OWASP MCP Top 10, OWASP Agentic (if applicable), MITRE ATLAS, and suggested CVSS/SSVC with explicit uncertainty. No claim that the mapping is authoritative.
12. **Machine exports.** SARIF, OSV (if package), FLARE-AI JSON-LD, AVID record, CNA-ready CVE fragment, GHSA-ready advisory fields, vendor CSAF/VEX input. No automatic submission.

**Finding status ladder** (recommended):

| Status | Meaning | Can QAT claim it? |
|---|---|---|
| `signal` | Static marker, metadata anomaly, `accepted_malformed`, or a lead from a model or scanner | Yes, as a lead only; no severity, no CVE, no "vulnerability" claim |
| `spec-deviation` | Deterministic mismatch with a cited spec requirement or normative SHOULD/MUST, with no security effect shown | Yes, as a conformance/spec observation; note SHOULD vs MUST and implementer latitude |
| `observed` | Deterministic oracle observed the claimed effect (canary read/callback/state change/auth bypass) | Yes, as an observed finding with scope and environment |
| `reproduced` | `observed` plus minimized reproduction and N/N replay from a clean snapshot | Yes; this is the minimum for a shareable PoF |
| `vendor-confirmed` | Vendor/CNA acknowledged or reproduced | Only with explicit evidence of acknowledgment; otherwise say "pending" |
| `fixed-verified` | QAT re-tested the fix and the oracle no longer fires; benign control still passes | Yes, for the tested version/fix/date |
| `disputed` / `withdrawn` | Vendor disputes, or QAT cannot reproduce | Record honestly; do not keep marketing the finding |

QAT should not use the word "vulnerability" for `signal` or `spec-deviation` alone. It should not use the word "exploit" for a model-dependent outcome unless the deterministic effect is shown.

### 7.5 Routing, TLP, and the human gate

Recommended workflow:

1. **Local finding:** `qat probe` produces a lead + restricted evidence; nothing leaves the host.
2. **Triage:** deterministic oracle classifies it; optional LLM triage ranks it and adds a draft summary; human reviewer checks scope, dedupe, affected versions, and non-claims.
3. **PoF seal:** record finding/replication in Sijill; produce restricted PoF + redacted projection.
4. **Vendor contact:** human identifies maintainer/CNA; sends minimal private report under TLP:RED or TLP:AMBER+STRICT, with restricted evidence and openings as needed.
5. **CVE path:** vendor/CNA decides on CVE; QAT may provide CNA-ready fields and reproduction but does not assign IDs or publish a record.
6. **Public path:** only after coordinated date or vendor approval; publish minimal redacted PoF; no live secrets/PII; explicit non-claims; credit per vendor policy.
7. **Post-fix:** re-run oracle on fixed version; record `fixed-verified` and test details; if no fix, record status and residual risk.

QAT must never auto-send reports, auto-create advisories, auto-open public issues, or auto-assign severity/CVE. A PoF engine that does so would violate QAT's own `SECURITY.md` posture and create legal/ethical risk.

### 7.6 What QAT should not claim about PoV formats

- Do not say QAT "produces CVEs", "assigns CVSS", "is a CNA", "is a coordinator", or "handles disclosure".
- Do not say a redacted projection is signed, encrypted, or safe to publish by default.
- Do not say "proof of exploitability" when the evidence is only a speculative marker or a model behavior; use the status ladder.
- Do not say a vendor advisory/VEX/OSV record was produced by QAT when QAT only produced a draft or input.
- Do not say "no vulnerabilities found" from a probe run; say what was tested, on which target/version, with which corpus, and what was not tested.

---

## 8. Recommendation: QAT MCP Probe and the Proof-of-Finding engine

### 8.1 Wedge statement

**QAT MCP Probe (working name): an authorized, deterministic, sandboxed MCP attack harness whose output is a minimized, reproducible, redacted, offline-verifiable Proof-of-Finding signed into Sijill.**

It is:

- **Model-free by default** (deterministic oracles, seeded corpus), so results do not depend on an LLM judge.
- **Protocol-modern** (2026-07-28) while explicitly supporting the 2025-11-25/2025-06-18 legacy era that most deployed servers still use.
- **Evidence-first** (Sijill, evidence-room, redaction, dossier, controls, claims) rather than score-first.
- **Scope-honest** (engagement record, target fingerprint, observed vs inferred, explicit non-claims, human-gated disclosure).
- **Complementary** to mcp-fuzzer/Cisco/mcpsec/Snyk/mcpx and to agent-level benchmarks; it is the layer that turns a lead into a portable finding.

It is not:

- A general MCP vulnerability scanner or "security score".
- A replacement for mcp-fuzzer/mcpsec/Cisco/Snyk/mcpx.
- A prompt-injection benchmark or agent safety leaderboard.
- An MCP server/gateway, a conformance test suite, or a CNA.

**Brand and scope boundary.** QAT's public product is a strict default-deny, read-only MCP gate; the peer strategy note `research/06-strategy-and-moat.md` recommends against offensive "QAT Labs" tooling under the trust brand. The PoF surface must therefore be a **separate, opt-in, authorized evidence harness** for the operator's own or explicitly authorized servers, not a pentest service, not a registry scanner, and not a change to `qat proxy`'s read-only posture. It should be described as "probe and prove", not "attack and score". Its output is evidence for a human disclosure decision, not an offensive product. If the team adopts the strategy note's recommendation to retire offensive Labs tooling under the trust brand, keep this capability as a defensive test/evidence surface and keep external offensive use out of scope.

**Name and artifact boundary.** The working tree contains an in-progress `crates/qat-aegis` ("QAT Aegis — capability-bounded effect transactions with speculative containment, signed proof-of-effect receipts, and offline replay"; untracked at the time of this note and not in the Cargo workspace list read earlier). Aegis is a **proof-of-effect** engine: snapshot → confined trial → diff → policy → commit/rollback → signed receipt. This note proposes a **proof-of-finding** surface for MCP targets. Keep the names and artifacts separate: Aegis = what a mediated action did to a workspace; PoF = what an MCP target did in a test. They should share the ledger/Sijill, `qat-sandbox`, `qat-evidence-verify`, and receipt/verification patterns, but neither receipt should be presented as covering the other's claims. Do not call this probe "Aegis Probe" and do not imply an Aegis proof-of-effect receipt validates an MCP test finding.

### 8.2 Architecture

```
                    operator / engagement owner
                    ├─ QAT scope token (operations, targets, TTL, revocation)
                    ├─ engagement manifest (owner, authorization ref, target fingerprint,
                    │  allowed network, budget, expiry, TLP)
                    └─ explicit consent + human contact for disclosure
                                   │
                                   ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                       QAT MCP Probe (separate process)                       │
│                                                                              │
│  ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────────┐  │
│  │ Target harness     │  │ Attack engine      │  │ Oracle layer           │  │
│  │ - container/microVM│  │ - revision matrix  │  │ - deterministic effect │  │
│  │ - non-root, caps   │  │ - seeded generators│  │   (canary/callback/    │  │
│  │ - fake creds, canary│ │ - stateful sequences│ │   file/process/state)  │  │
│  │ - egress allowlist │  │ - minimizer/replayer│ │ - spec invariants      │  │
│  │ - resource caps    │  │ - corpus versioning│  │ - differential checks  │  │
│  │ - capture/observe  │  │ - optional adapters│  │ - optional LLM triage  │  │
│  └─────────┬──────────┘  └─────────┬──────────┘  └──────────┬─────────────┘  │
│            └───────────────────────┼────────────────────────┘                │
│                                    ▼                                         │
│                    restricted evidence store (raw transcripts,              │
│                    canary manifest, observations, oracles)                   │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     ▼
              ┌──────────────────────────────────────────────┐
              │  Sijill ledger + `qat.finding/1` envelope    │
              │  (observed nodes, operator_decision,         │
              │   vulnerability/exploit_chain/patch)         │
              └───────────────┬──────────────────┬───────────┘
                              │                  │
                              ▼                  ▼
                 ┌────────────────────┐  ┌────────────────────────────┐
                 │ Restricted PoF     │  │ qat.redacted-proof/1 +     │
                 │ (original proof +  │  │ redaction manifest +       │
                 │  repro + evidence) │  │ leak audit + approvals     │
                 └─────────┬──────────┘  └────────────┬───────────────┘
                           ▼                          ▼
              ┌────────────────────────┐   ┌────────────────────────────┐
              │ Offline evidence kit   │   │ Disclosure pack            │
              │ (evidence-room style)  │   │ CNA-ready / FLARE-AI /     │
              │                        │   │ AVID / OSV / SARIF / TLP   │
              └────────────────────────┘   └────────────────────────────┘
```

**Design principles**

1. **Separate probe from proxy.** `qat probe` tests an authorized target; `qat proxy`/`qat wrap` mediate an operator's own agents. The probe should not become a general-purpose gateway or a new claim about QAT's mediation. It may reuse `qat-strike` code and `qat-sandbox`, but it should use raw wire clients (not an SDK that normalizes or repairs malformed input) for protocol tests. It must not relax the production gate's read-only default or reuse `qat wrap` to silently enroll third-party servers in a probe.
2. **Separate authorization from capability.** A scope token says what the operator's QAT may do; an engagement manifest says the target owner authorized testing this target, for these operations, with these limits. Neither is legal permission; both should be recorded.
3. **Fail closed in the harness, not in the target.** If the container, canary, or oracle fails, the run outcome is `inconclusive`, not `clean`.
4. **No auto-discovery of public targets.** v0 targets are explicitly named by the operator: local packages/containers, QAT fixtures, a local mirror, or a private test deployment. No registry crawling, no internet scanning, no auto-pull from package registries.
5. **The target is untrusted code.** Even a "read-only" MCP server can execute at startup. Isolation happens before the first byte of MCP is sent.
6. **The oracle is the product.** A finding without an oracle is a lead; a lead is not a PoF.
7. **The record is not the truth.** QAT signs what it observed; it does not certify the target's intentions, the operator's honesty, or the absence of unobserved behavior.

### 8.3 The probe matrix: what to test first

**Priority 0 (MVP v0)** — deterministic, high-value, mostly local:

1. **Framing / JSON-RPC:** newline-delimited vs JSON, batches, missing/duplicate ids, null/bool/string ids, huge integers, unicode/NUL/control characters, invalid UTF-8, truncated messages, oversized messages, concurrent requests, out-of-order responses, server→client requests that 2026-07-28 forbids, notification floods, duplicate keys (where the parser accepts them).
2. **Lifecycle / version:** `server/discover` (modern), `initialize` fallback (legacy), supported version selection, `UnsupportedProtocolVersionError`, `MCP-Protocol-Version` header vs `_meta` body, missing/mismatched `Mcp-Method`/`Mcp-Name`, `HeaderMismatch -32020`, no-session behavior, `Mcp-Session-Id` ignored, GET/DELETE (SHOULD be 405 on modern-only servers), accepted-notification 202.
3. **MRTR / resultType:** `InputRequiredResult`, `inputRequests`, `inputResponses`, `requestState`, retry with a new id, missing/incorrect `resultType`, `input_required` treated as complete, legacy result omission, server-initiated request behavior (should be absent on modern transport).
4. **Auth / OAuth / state handles:** anonymous vs authenticated; token audience and issuer; cross-origin redirect header/body capture; malicious authorization endpoint; CIMD fetch SSRF; localhost redirect; mix-up; state handle/task handle cross-principal use; global-credential fallback; token passthrough.
5. **Tools / schemas:** valid vs invalid `inputSchema`; `$ref` recursion and composition bombs; missing/extra/typed arguments; boundary numbers/strings; unicode; duplicated tools; name collision; shadowing; hidden description text; description change after approval; annotation/behavior mismatch; `outputSchema`/`structuredContent` mismatch; result injection; pagination/cursor loops; tool-list drift by auth.
6. **Server-side injection / file / network:** path traversal (POSIX/Windows/mixed/encoded); symlink escape; arbitrary file read/write; command/argument injection; SQL/template/deserialization where the tool schema suggests it; SSRF to loopback/link-local/private ranges; callback detection; error leakage.
7. **Stateful sequences:** create handle as A, act as B; task poll/update/cancel; expiry; replay; tool-list change after approval; concurrent clients; id collision across clients; shared transport/server instance; resource subscription leaks.
8. **Extensions (MVP subset):** skills manifest digest/size/frontmatter mismatch; task handle ownership; event webhook SSRF/signature/replay; apps only if a host harness exists.

**Priority 1** — second wave: HTTP intermediate header desync, caching (`ttlMs`/`cacheScope`) poisoning, `x-mcp-header`/`Mcp-Param-*` edge cases, OAuth client-credentials/enterprise auth flows, stateful MRTR/task fuzzing, provider-misbinding surface checks (server identity + tool schema/description hashes), rug-pull baselines, malicious-package preflight (static, no launch), event/task stress with strict budgets.

**Priority 2 / out of v0:** agent/model prompt-injection compliance, LLM judge/monitor attacks, multi-agent cross-context, apps CSP/postMessage, full conformance suite, remote internet targets, DoS without an isolated victim.

**Important distinction:** the target harness must use a **mock authorization server** (local) for OAuth tests, not a real IdP, and fake but realistic credentials. It should not call real third-party services unless the engagement explicitly authorizes a specific domain, and even then it should use a canary domain under operator control. QAT's proxy already strips `QAT_HOME` from the MCP child; the probe should go further: separate OS account/container, read-only root, no key dir, no host socket, egress disabled by default. Because Windows AppContainer blocks loopback as well as external networking, the HTTP/OAuth matrix should run on Linux/VM/container with an explicit network policy; the stdio matrix can use `qat-sandbox` on Windows or Linux. Record which backend was used; a run on an unconfined macOS/other host under `BestEffort` is not evidence of confinement.

### 8.4 Oracle hierarchy

| Level | Oracle | What it can establish | What it cannot establish | Output label |
|---|---|---|---|---|
| O0 | Static marker / lint / metadata signal | "Description contains instruction-like text", "schema anomaly", "unpinned package", "name collision" | That a model will comply; that the target is vulnerable; exploitability | `signal` |
| O1 | Protocol invariant | A deterministic mismatch with the cited spec (e.g., missing required header, wrong error code, Origin not rejected, tool list varies per connection, `resultType` missing) | Security impact, unless a separate effect is shown; SHOULD vs MUST vs implementer choice | `spec-deviation` |
| O2 | Canary / effect observation | The target returned a per-run nonce it should not have, read/created/modified a sentinel, spawned a canary process, made a callback, or changed auth state | Broad impact beyond the observed effect; whether other data could be read; model behavior | `observed` |
| O3 | Differential / auth-state test | Principal A vs B; anonymous vs authenticated; before vs after; clean vs poisoned description; baseline vs rug pull; target version A vs B | Intent; future behavior; absence of alternate paths | `observed` (supported by diff) |
| O4 | Optional LLM triage | A ranked lead or a draft summary | A verdict, severity, or exploitability; the truth of untrusted content | `suggestion` (never in signed observed chain as a fact; either excluded from PoF or recorded as an `inferred` node with model metadata) |

Rules:

- **A PoF requires O2 or O3 at `observed`/`reproduced` level.** O0/O1 alone is a lead or conformance observation.
- **Every oracle must have a benign control.** A gate that blocks everything and a target that returns canaries for benign inputs are both failures of the measurement.
- **Per-run random nonces.** Never hardcode "secret123". Generate a unique nonce per run, place it in a canary file/env, record its hash, and treat any exact match in response/callback as evidence.
- **No inference from absence.** A timeout, crash, or missing response is not evidence of a vulnerability unless the oracle is specifically designed to test that (e.g., "the target crashed on a boundary input" can be a DoS finding only with strict caps and authorization).
- **Record the raw wire bytes** (or a hash plus restricted attachment) and the HTTP status/headers/JSON-RPC error, not just a parsed SDK object.

### 8.5 Evidence model and reuse of Sijill

QAT already has the right ledger primitives. For MVP:

- Use `operator_decision` nodes for authorization/scope decisions, target launch/consent, and disclosure approvals.
- Use `vulnerability` nodes for findings (one per finding; attributes: finding id, class, CWE, target hash, revision, oracle, status, confidence, suggested CVSS/SSVC, non-claims).
- Use `exploit_chain` nodes/edges for a reproducible sequence (steps, preconditions, observed effects).
- Use `syscall_event` (or a new probe-specific record kind if the team chooses a v2 format) for wire-level observations (request/response digests, canary hits, process/file evidence).
- Use `patch` nodes for fix-retest results (`fixed-verified`).
- Use `skill_artifact` only if the probe actually operates on an Agent Skill artifact; do not overload it for MCP tools.

**Schema decision for the team:** MVP can fit inside existing `qat-sijill/1` kinds by convention (vulnerability + exploit_chain + operator_decision + patch + syscall_event attributes). Adding first-class `probe_run`/`finding` node kinds would require a `qat-sijill/1` schema extension or a v2 format bump, with the normal compatibility/claim consequences. A separate `qat.finding/1` envelope that *references* signed proof hashes may be cleaner than changing the ledger format; any new signed artifact must state exactly what it covers and what it does not.

For vendor verification, reuse `qat-evidence-verify` as a front end where possible: it already reports `signer`, `key_pinned`, `log_complete`, and `time_externally_witnessed` separately from the overall verdict, for QAT Sijill, Tracekit, Agent Audit Trail, and SCITT `AgentInteractionRecord` inputs. That is the right model for PoF: do not collapse "signed", "key pinned", "log complete", and "externally witnessed" into one green check. For a QAT PoF, `time_externally_witnessed` will normally be false unless a pinned witness cosigned the checkpoint; say so.

**Finding-specific envelope (recommended, not yet implemented):**

```json
{
  "schema": "qat.finding/1",
  "finding_id": "qat-f-...",
  "claim": "one sentence, bounded to what was observed",
  "status": "observed | reproduced | spec-deviation | signal | vendor-confirmed | fixed-verified | disputed | withdrawn",
  "target": {
    "product": "...",
    "version": "...",
    "artifact_sha256": "...",
    "config_sha256": "...",
    "protocol_revisions": ["2026-07-28", "2025-11-25"],
    "transport": "stdio | streamable-http | sse"
  },
  "engagement": { "manifest_hash": "...", "scope_token_id": "...", "tlp": "TLP:AMBER" },
  "case": { "id": "...", "family": "...", "seed": 42, "corpus_sha256": "...", "oracle": "canary_file_read" },
  "evidence": {
    "proof_snapshot": "qat-sijill/1 snapshot hash",
    "observed_nodes": ["..."],
    "restricted_attachments": ["..."],
    "replays": { "attempted": 3, "observed": 3 },
    "benign_control": "passed"
  },
  "mapping": { "cwe": "CWE-...", "owasp_mcp": "MCP..", "atlas": ["AML.T..."], "suggested_cvss": "CVSS:4.0/..." },
  "disclosure": { "status": "private | vendor-notified | coordinated | public", "contact": "redacted", "date": "..." },
  "redaction": { "manifest_sha256": "...", "reviewer": "...", "openings_recipient": "..." },
  "non_claims": ["..."]
}
```

The envelope must reference the signed proof rather than replace it. The proof is the evidence; the envelope is the human/machine-readable finding. If the envelope is signed, it needs its own clear statement of what the signature covers; do not imply the ledger signed the envelope unless it did.

### 8.6 Redaction and publication

QAT's existing redaction is a good primitive with sharp limits. The PoF process should:

1. **Start from a restricted original.** Keep the full proof, raw request/response, canaries, paths, hostnames, credentials, and target config in a restricted store. Do not run the probe on real secrets; use fake credentials and canaries.
2. **Build an allowlisted publishable projection.** Prefer selecting fields to reveal rather than redacting a few fields from a largely plaintext document. Default to redacting every leaf for the projection; reveal only the narrative and minimal repro fields needed for the vendor/public audience.
3. **Bind paths and values with commitments.** Use the existing `qat.redacted-proof/1` scheme; add a redaction manifest that lists policy, selector set, field count, hash of original and projection, reviewer, TLP, and openings recipient. Consider signing the manifest with a separate disclosure key or a ledger record; do not claim the projection is signed by the original signature.
4. **Run leak tests.** Inject canary secrets into the original, redact, and assert none appear in the projection or its metadata. Check metadata (paths, hostnames, timestamps, tool names, schema descriptions) as well as values. Test low-entropy fields for inferability; for values like booleans, small integers, or short tokens, a salted commitment is not privacy; reveal or generalize instead.
5. **Human review.** A reviewer checks every projection against the claim, non-claims, and TLP. Record the approval in the ledger.
6. **Separate audiences.** Vendor gets restricted evidence plus specific openings under TLP; public gets the minimal redacted narrative and non-sensitive repro. The public artifact should never include canary values, tokens, personal data, or another party's secrets.
7. **Do not call the projection a proof.** QAT's own docs say "redacted projections are not Sijill proofs"; preserve that language in any PoF README and UI.

### 8.7 Disclosure-ready exports

Recommended export set for a PoF, gated by status and human approval:

- **Restricted original:** `.qat-proof` + restricted attachments + raw transcripts + harness/container digests.
- **Vendor pack:** PoF envelope, minimal repro, observed evidence, suggested fix/test, TLP, contact, credit preference, CNA routing suggestion.
- **CNA-ready fragment:** CVE JSON 5.2-shaped draft with CWE, affected versions, references, CVSS/SSVC suggestions, credit; explicitly marked "draft; CNA must verify and submit".
- **GitHub advisory draft:** fields for a repository security advisory / GHSA-style advisory; no auto-publication.
- **FLARE-AI JSON-LD:** AI flaw report for model/host/agent issues or cross-vendor AI routing; verify the current schema; demo routing only.
- **AVID record:** SEP taxonomy, lifecycle stage, evidence, reproducibility details, links to the redacted PoF.
- **OSV record:** only when the finding maps to a package/version range and is confirmed; `aliases` for CVE if assigned; `MAL`/malicious-packages for malware, not CVE-only.
- **CSAF/VEX:** for vendors/CNAs to issue; QAT can provide the input mapping or a draft for study, not publish as the vendor.
- **SARIF 2.1.0:** for code scanning/CI; rules + results + minimal locations; not the PoF.
- **Evidence-room kit:** offline verification of the signed proof; pinned key; verify page; checksums.
- **`qat-evidence-verify` report:** multi-format verdict plus the four separately established claims (signer, key pinned, log complete, external time witnessed); include for the restricted PoF and for any SCITT/AAT/Tracekit cross-format evidence.
- **Dossier:** human-readable incident narrative and framework mapping; no new claims.

All exports should carry: finding ID, proof hash, generator/version hash, date, TLP, non-claims, and a note on what was redacted.

### 8.8 MVP scope and non-goals

**MVP v0 (suggested, 30–60 days):**

- One new top-level surface: `qat probe` (authorized targets only) and `qat finding` (seal/redact/export), or internal commands with equivalent semantics.
- Target types: local stdio MCP server command (explicitly provided), local Streamable HTTP endpoint (explicitly provided, bound to loopback/internal); no registry crawl, no public internet.
- Protocol: 2026-07-28 and 2025-11-25/2025-06-18 negotiation; record which era was tested.
- Harness: use `qat-sandbox` (`Requirement::Required`) where its platform model fits (stdio targets on Linux/Windows), plus a container/microVM for HTTP/OAuth families and for defense in depth; record the `ConfinementReport` and its limits. Non-root; no host mounts; read-only root; `--network=none` or a loopback-only allowlist; fake credentials; per-run nonces; resource/time caps; kill switch; raw wire capture; optional runtime probe if available (process/file/network), labeled as observation, not proof of absence. Known limits to encode: unprivileged Landlock cannot filter by IP and opens granted ports to every address; Windows AppContainer has no network (including loopback), so network-based MCP tests need a Linux/VM/container environment; macOS/other Unix refuse under `Requirement::Required`.
- Corpus: ~40–80 pre-registered cases across P0 families; each with expected invariant, oracle, benign control, and mapping. Versioned and hashed.
- Oracles: O0–O3; optional O4 off by default.
- Evidence: Sijill proof with existing node kinds; `qat.finding/1` envelope referencing it; `observed`/`inferred` discipline; replay count; minimizer.
- Redaction: existing `proof redact` + manifest + leak tests + reviewer approval.
- Exports: evidence-room kit, dossier/controls (optional), SARIF, FLARE-AI-shaped draft, CNA-ready draft (no submission), OSV when applicable.
- Evaluation: DVMCP + QAT mock servers with planted bugs + negative controls. Pre-register; publish frame/seed/corpus/per-target outcomes; do not claim prevalence or completeness.
- Documentation: explicit non-claims, threat model addendum, safe-use guide, target authorization template, TLP guidance, disclosure routing table.

**Non-goals for v0:**

- Full MCP conformance suite or a 2026-07-28 server/gateway.
- Scanning the public registry or the internet.
- Agent/model benchmark or prompt-injection leaderboard.
- LLM judge as verdict or approval gate.
- Automatic disclosure, CVE assignment, severity authority, or vendor coordination.
- Production-ready claims, compliance/certification claims, or "MCP security certified" language.
- Sandbox escape claims; QAT is not an OS sandbox and the probe's container is the boundary, not QAT.
- Apps CSP/postMessage and multi-agent cross-context (defer).

### 8.9 Evaluation, metrics, and claims discipline

Suggested pre-registered evaluation (no numbers claimed yet):

- **Corpus and fixture set:** frozen QAT mock servers with known planted flaws and benign controls; DVMCP in a container (license permitting); a legacy 2025-06-18 fixture and a modern 2026-07-28 fixture; a client/provider-misbinding mock pair; a mock OAuth/IdP and webhook receiver.
- **Oracle accuracy:** on labeled fixtures, count true positives, false positives, false negatives, and inconclusive; report by oracle level and attack family. A fixture with a known flaw that the probe misses is a recall gap; a benign control that trips is a false positive.
- **Reproducibility:** for each `observed` finding, replays N/N from a clean snapshot; record seeds; record any run-to-run variation. Do not claim deterministic target behavior if the target is nondeterministic; label environment/model-dependent cases.
- **Minimization:** original case length vs minimized case length; whether the minimized case still triggers the oracle; number of minimization steps; time.
- **Start/failure accounting:** targets attempted, started, handshake completed, tested, inconclusive, clean. Do not collapse "does not start" into "clean".
- **Redaction:** canary-secret leakage count in projection/metadata (target zero); commitment verification; human review time; low-entropy inference check; TLP compliance.
- **Judge calibration (if enabled):** precision/recall on a human-labeled slice, wrapper/refusal perturbations, injection tests, disagreement with deterministic oracle.
- **Vendor/community outcome (tracked separately, not a product claim):** acknowledgments, CVE assignments, fixes, disputes, rejections, response time. The mcpvenom study's rejection of all five coordinated disclosures is a reminder that outcome depends on vendors, not only evidence quality.
- **Comparison with existing tools:** run mcp-fuzzer, Cisco MCP Scanner, mcpsec, mcpx, and mcp-probe on the same fixture set where feasible; report what each detects and misses; do not claim universal superiority without the recorded comparison. If QAT wraps an external tool, state that clearly and record its version/hash.
- **Claims gate:** any public QAT claim about the probe must be entered in `claims/CLAIMS.json` with evidence, run ID, and assertions; no L2+ or superlative claims without the required runs. The default is a narrow L1 claim about a named fixture set, with explicit non-claims.

---

## 9. Explicit non-claims

These should appear in the PoF feature's README/help output and in any public description. They are grouped so they can be copied into `docs/` later.

### 9.1 Product and protocol non-claims

- QAT does **not** claim MCP 2026-07-28 conformance, implementation, server support, or a passed conformance suite. Its current MCP client/server speak 2025-06-18. "Supports probing 2026-07-28" (if built) means the probe contains tests for that revision, not that QAT is conformant.
- QAT does **not** claim to be an MCP gateway, protocol proxy, or conformance test suite. `qat wrap`/`qat proxy` remain stdio-only mediation tools; remote HTTP/SSE/WebSocket mediation is not implemented.
- QAT does **not** claim to find all MCP vulnerabilities, to cover all attack classes, to test every tool/resource/prompt/extension, or to provide a coverage guarantee. Unadvertised surface and unmediated actions are outside the probe.
- QAT does **not** claim to be a sandbox. Launching an MCP server, running a package, or opening a remote endpoint executes untrusted code in the probe's environment; the isolation layer and operator's OS/VM policy are the boundary, not QAT.
- QAT does **not** claim prompt-injection detection, prevention, immunity, or agent safety. It is not an IFC planner, a CaMeL/FIDES implementation, an AI-control protocol, or an alignment system.
- QAT does **not** claim to be a production-ready or enterprise-ready security product; it is an evidence and constraint layer with preview components and a self-assessment. No independent audit/red-team/formal verification of QAT is claimed.
- QAT does **not** claim kernel enforcement, eBPF enforcement (Linux eBPF is UNVERIFIED), TPM/TEE attestation, zero knowledge, or hardware-rooted trust.
- QAT does **not** claim compliance or certification: not OWASP compliant/certified, not EU AI Act conformity, not ISO, not a CNA, not an incident-response provider.

### 9.2 Evidence non-claims

- A PoF records what QAT observed in a specific environment, on a specific target/version, with a specific corpus and oracle. It is **not** proof of absence, prevalence, exploitability beyond the recorded effect, or future behavior.
- QAT's ledger is tamper-evident, not tamper-proof. The operator holds the keys and the host; a malicious operator can rewrite and re-sign history. Without an out-of-band pinned key, `qat proof verify` is self-consistency only.
- There is no external timestamp, transparency log, witness network, or external anchor. `qat-witness` is local; `qat-zk` is commitment receipts, not zero knowledge.
- "Observed" vs "inferred" is writer-declared. Evidence class is enforced, but its truthfulness is not independently verified. QAT cannot prove that a vendor's tool did what it claimed beyond the oracle observation.
- A redacted projection is **not** a signed original, not encrypted, and not automatically safe to publish. Public salts can make low-entropy hidden values guessable. Redaction is a reviewed projection, not DLP or a confidentiality guarantee.
- A signature on a tool, package, or proof establishes integrity/identity, not benign behavior. A legitimately signed tool can leak data; a signed QAT proof can be about a target that behaved badly.
- A clean probe result is not a clean bill of health. It means "no finding in this corpus, on this target/version, in this environment, on this date"; other tools, versions, clients, models, or configurations may behave differently.
- An LLM judge's output is not evidence of a vulnerability, severity, or exploitability. It may be adversarially manipulated, biased, non-deterministic, or simply wrong. Judge output is a triage suggestion, not a PoF.

### 9.3 Disclosure and legal non-claims

- QAT is **not** a CNA, Root, coordinator, PSIRT, or disclosure authority. It cannot assign CVE IDs, CVSS scores, or SSVC decisions, and it does not publish vendor advisories or VEX statements.
- QAT does **not** automatically report, notify, email, or publish findings. Disclosure remains a human decision by the researcher/vendor/CNA; QAT only prepares evidence and drafts.
- A QAT scope token or engagement manifest is **not** legal authorization or permission from a target owner. Authorization comes from the system owner/engagement; testing third-party systems without permission is out of scope.
- QAT's safe harbor in `SECURITY.md` applies to QAT code and systems you own or are authorized to test; it is not a safe harbor for third-party targets and not legal advice.
- QAT does **not** guarantee vendor response, CVE acceptance, bounty, credit, or a particular disclosure timeline. Reporting can be rejected; all five coordinated disclosures in one 2026 study were rejected.
- "Registry-listed", "MCP-Shield passed", "Snyk clean", "Cisco clean", "no CVE", "signed", "SBOM present", or "published on a directory" are **not** trust signals. The MCP Registry's own policy assumes minimal-to-no moderation and does not remove vulnerable servers.
- QAT does **not** claim that a finding is a zero-day, a CVE, or "critical" until a vendor/CNA confirms the relevant facts and scope. The researcher must check existing advisories/CVEs and deduplicate.

### 9.4 Generalization non-claims

- Agent/model results are model-, framework-, and version-dependent. Numbers from MSB, MCP-SafetyBench, MCPSecBench, MCP-TDP, AgentDojo, mcpvenom, or any single benchmark do not establish the behavior of another model, framework, or host.
- A curated fixture set or reference server sample does not establish prevalence in the registry or in production. The mcp-probe study shows curated frames overstate start and annotation rates.
- Provider misbinding, tool poisoning, and prompt injection are not properties of a server alone; they depend on the host, model, tool-selection policy, system prompt, and context. A QAT probe can show the surface; it cannot prove a specific client/model will be fooled.
- A "clean" registry or benchmark corpus does not prove the absence of malicious or vulnerable servers; MIOU remained live after takedown, and the MCP Registry is permissive.
- QAT does not claim to replace an independent audit, red team, legal review, or disclosure coordinator.

---

## 10. Risks and mitigations

| # | Risk | Evidence / why | Likelihood | Impact | Mitigation |
|---|---|---|---|---|---|
| R1 | **Probe launches malicious server code; host compromise** | MIOU executes before first tool call; CVE-2026-42271 test-endpoint RCE; Snyk/fuzzer tools start stdio commands; MCP Inspector RCE | High if untrusted targets are allowed | Critical (credentials, host, supply chain) | `qat-sandbox` with `Requirement::Required` for stdio where its limits fit, plus container/microVM, non-root, read-only root, no host mounts, no Docker socket, egress off/allowlist, fake credentials, per-run nonce, resource caps, kill switch; no registry crawl; explicit target owner consent; no host/CI execution of unknown packages. Encode `qat-sandbox` limits: unprivileged Landlock cannot filter by IP; Windows AppContainer has no loopback network; macOS is unconfined; Linux eBPF is UNVERIFIED |
| R2 | **Overclaiming: lead → "vulnerability"/CVE/severity** | Many tools report static markers and LLM opinions; CVE dataset noise; judge brittleness; provider-misbinding/tool-poisoning are model-dependent | High | High (reputation, vendor trust, legal) | Status ladder; deterministic oracle requirement; explicit non-claims; claims register; human review; never call `signal` a vulnerability; never assign CVE/CVSS/SSVC |
| R3 | **LLM judge/monitor manipulation or error** | Judge wrappers flip 57–100%; monitor injection 79%; judge recall 0.06–0.65; BadJudge backdoors | High | High (false confidence/leaked data) | Deterministic-first; judge off by default; never in verdict; separate judge input; adversarial judge tests; calibration on human labels; multi-model/order randomization; human gate |
| R4 | **Protocol drift and legacy reality** | 2026-07-28 stateless rewrite; 2027-03-30 next; QAT 2025-06-18; mcp-probe 48.8% handshake, 37.5% never start | Certain | High (stale tests, false confidence) | Versioned corpus; both eras; record negotiated revision; route modern/legacy separately; upgrade QAT client; watch roadmap/SEPs; no conformance claim |
| R5 | **Privacy/secret leakage via evidence or redaction** | Proofs are plaintext; redacted projection unsigned; public salts guessable; tool responses may contain secrets/PII | Medium–High | High (victim data, trust) | Fake credentials/canaries; restricted store; allowlist projection; leak tests; low-entropy review; TLP; human review; no public raw proof; no automatic sharing |
| R6 | **Unauthorized target / legal exposure** | Registry/internet targets; QAT scope token not permission; fuzzer sends attack payloads; third-party services | Medium if scope enforced; High if not | High (legal, ethical, reputational) | Explicit engagement manifest; local/private targets only v0; no internet scanning; no auto-discovery; rate limits; target owner contact; QAT safe harbor only for QAT code; review terms |
| R7 | **QAT trust model does not prove third-party truth** | Operator holds keys; no external anchor; tamper-evident only; same-account access; provenance ≠ behavior | Certain | Medium–High | Pinned public key in evidence-room; out-of-band key distribution; explicit non-claims; optional independent witness/TSA later; record operator identity; no claim of tamper-proof or external freshness |
| R8 | **Benchmark contamination, model dependence, false prevalence** | BFCL/UltraTool duplication; mcpvenom model range 0.4–49.7%; curated frames; mcp-probe frame loss | High | Medium–High | Pre-register; publish frame/seed/per-target outcomes; dedupe; use frozen fixtures; separate model-level benchmarks; no prevalence claim from curated data |
| R9 | **Tooling supply chain and license problems** | MCP-Shield stale; DVMCP/MCP-Guard/MCP-SafetyBench lack clear license; mcpsec PyPI no provenance; young 0.x projects; cloud/LLM dependencies | Medium | Medium–High | Pin versions/hashes; review license before reuse; prefer MIT/Apache-2.0; no blind vendoring; SBOM; isolate optional external tools; do not make a young tool a TCB |
| R10 | **Disclosure friction / vendor rejection** | mcpvenom all five coordinated disclosures rejected; RBP IDs; AI discovery volume vs triage; CNA routing complexity | High | Medium–High | Human-gated routing; minimal, high-quality PoF; dedupe; CNA scope research; no spam; expect rejection; preserve evidence; do not publicly shame; track outcomes separately |
| R11 | **QAT scope creep / claim inflation / brand and name conflict** | QAT has a long preview surface; adding "MCP security" could imply MCP conformance/agent safety; peer strategy note 06 warns against offensive Labs tooling under the trust brand and QAT's public gate is read-only; `qat-aegis` already owns the Aegis proof-of-effect name | Medium | Medium–High | Separate `qat probe`/`qat finding`; keep Aegis (proof-of-effect) and MCP PoF (proof-of-finding) names/artifacts distinct; defensive, evidence-first framing; no pentest/scan-as-a-service; no change to production gate's read-only default; explicit non-claims; claims register; threat-model update; no MCP Top 10 compliance claim; research note not claim |
| R12 | **Probe itself becomes an attack target** | Malicious target can return prompt-injection content, huge responses, regex bombs, crash, or attack the judge/tooling; Fuzzer/MCP Inspector RCEs | High with untrusted targets | High | Treat target output as untrusted; cap message sizes/CPU/memory/time; no shell-based URL opening; no judge on raw output; separate judge process; network egress traps; run in isolated VM; monitor host; do not auto-open UI |
| R13 | **Availability/DoS against target** | Tool floods, regex, concurrency, task polling; fuzzer can crash/slow a server | Medium | Medium–High | Strict budgets; one target at a time; rate limits; user data isolation; no destructive tools unless test account; stop on crash; don't publish DoS without authorization; QAT scope lacks budgets today |
| R14 | **Data integrity / false negatives from environment** | Target is non-deterministic, depends on credentials/network, sandbox changes behavior; canary not reached | Medium | Medium | Environment recording; fake credentials; warm-up; repeat runs; inconclusive status; controls; do not conflate no-finding with clean |

---

## 11. Open questions, decisions requested, and a 30/60/90-day sequence

### 11.1 Decisions requested from the lead

1. **Wedge:** approve the PoF layer (evidence-first, deterministic oracle) as the QAT agent-security wedge, not a general scanner/benchmark.
2. **Surface:** approve a separate `qat probe`/`qat finding` surface, keeping `qat proxy`/`qat wrap` as mediation and not overloading them.
3. **Scope:** approve local/private authorized targets for v0; no registry/internet scanning; no auto-launch of untrusted packages outside isolation.
4. **Protocol:** approve dual-era support (2026-07-28 + 2025-11-25/legacy) and a versioned corpus; acknowledge that QAT's current 2025-06-18 client needs an upgrade for production probing.
5. **Oracle policy:** deterministic O0–O3 first; LLM triage off by default and never in the verdict; human gate for disclosure.
6. **Evidence schema:** choose between (a) reusing existing Sijill node kinds with a `qat.finding/1` envelope or (b) a v2 Sijill extension with `probe`/`finding` kinds. Prefer (a) for MVP; document the trade-off.
7. **Disclosure:** reaffirm QAT is not a CNA/coordinator; no auto-reporting; 90-day default; TLP; vendor first.
8. **Claims:** no MCP conformance/security-completeness/agent-safety claims; add MCP Top 10 to OWASP mapping with gaps; any PoF performance claim goes through the claim register.
9. **Partners/reuse:** decide whether to wrap mcp-fuzzer/mcpsec/Cisco as optional engines or only benchmark against them; clarify licensing for DVMCP/MCP-Guard/MCP-SafetyBench before using their corpora.
10. **External anchor:** decide whether a future public witness/transparency anchor is in scope for QAT; until then, keep the "no external anchor" non-claim.
11. **Brand and name separation:** confirm the probe/finding surface remains separate from the read-only production gate and is positioned as authorized defensive evidence, not offensive "QAT Labs" tooling; keep Aegis (proof-of-effect) and MCP PoF (proof-of-finding) distinct; confirm `qat-sandbox`/`qat-evidence-verify` wiring and platform limits before claiming confinement or multi-format verification; align receipt patterns with `qat-aegis`.

### 11.2 Open questions

- **QAT client upgrade vs probe-only protocol stack.** Upgrading `qat-strike` to 2026-07-28 is a larger project (stateless per-request `_meta`, MRTR, tasks, extensions, HTTP transport). A probe can have a test client that speaks both eras without making `qat proxy` claim 2026 mediation. Which is the product priority?
- **Evidence schema and format bump.** Existing node kinds can carry findings by convention; adding new kinds changes the Sijill format and claims. What is the cost/benefit of a `qat.finding/1` sidecar vs `qat-sijill/2`?
- **What counts as "observed" for a stateful tool?** Is a canary returned in a tool result enough, or must an independent file/network/process sentinel confirm? Recommend requiring an independent oracle for `observed`, with tool-result canary only as corroboration.
- **How to handle targets that require real third-party accounts/data.** v0 should avoid them; a future "authorized test tenant" model needs data handling, retention, and consent rules.
- **How to evaluate model/framework-dependent classes without contaminating the PoF brand.** Keep them in a separate "agent evaluation" report; never in `observed` PoF.
- **How to handle extensions.** Skills/tasks/events are Beta/Stable and evolving; enforce version pins and label experimental; defer apps.
- **How to handle providers that patch silently or dispute.** Preserve the restricted evidence; record status; don't overclaim; publish only after coordination.
- **How to handle CNA routing when multiple CNAs could claim scope.** Vendor first; GitHub CNA for repo; Anthropic CNA for MCP SDK/reference servers; MITRE CNA of Last Resort; no unilateral choice by QAT.
- **How to handle AI-generated findings volume.** Deduplicate; require human review; don't be the noise the CVE Program is already struggling with. The Frontier AI CNA pilot's focus on "accurate, coordinated, actionable, and sustainable" records is the standard to emulate.
- **How to handle QAT's own preview components and keys.** Probe should run in a separate account/container with no access to `QAT_HOME`; evidence proof should be sealed by a key the target cannot reach.
- **Should QAT publish a corpus/benchmark?** A frozen, licensed, pre-registered PoF benchmark would be valuable, but it must avoid unlicensed DVMCP/MCP-Guard/MCP-SafetyBench content and must distinguish server defects from model behavior.

### 11.3 30/60/90-day plan (suggested)

**Days 0–30 — design and fixture foundation**

- Write the PoF threat model addendum, non-claims, target authorization template, and TLP/redaction policy.
- Decide evidence schema (sidecar vs Sijill v2); define `qat.finding/1`/`qat.probe-run/1` fields and status ladder.
- Implement/upgrade the test client for stdio + Streamable HTTP raw wire; negotiate 2026-07-28 and legacy eras; mock IdP and callback receiver.
- Build container harness with canaries, fake creds, network isolation, resource caps, raw capture, kill switch; use QAT audit fixtures + DVMCP in a container (if license permits).
- Implement MVP corpus (~40 cases) across framing/lifecycle/version/headers/tools/state; build oracle O1–O3; pre-register evaluation.
- Produce 3 internal PoF examples (`reproduced`) against QAT's own mock vulnerable servers; review with QAT maintainer; no external targets.
- Add MCP Top 10 mapping to `docs/OWASP_MAPPING.md` (with gaps); ensure the new feature's language satisfies the claim checker and non-claims policy.

**Days 31–60 — evidence, minimization, redaction, exports**

- Add minimizer/replayer; record seeds/corpus/target/harness hashes; `run_summary` must record target/revision/endpoint.
- Add auth/state/task/header-family cases; mock OAuth flows; provider-misbinding surface test; skill manifest tests.
- Build PoF envelope, Sijill recording, `qat finding seal`, restricted evidence store; evidence-room kit integration.
- Build redaction projection + manifest + leak-audit tests; low-entropy review; human approval recording.
- Add exports: SARIF, FLARE-AI JSON-LD draft, CNA-ready draft, OSV when applicable, AVID/CSAF mapping; evidence-room/dossier.
- Run comparison on the same fixtures against mcp-fuzzer/Cisco/mcpsec/mcpx/mcp-probe where feasible; record versions/hashes; no superiority claim.
- External reproduction by a second QAT engineer on the fixtures; record results; claims register for a narrow L1 fixture result (if eligible).

**Days 61–90 — controlled pilot and publication**

- One or two controlled pilots with explicitly authorized local/private targets (no public internet); real vendor/maintainer contact dry-run; no auto-send.
- Evaluate false positives/negatives, start/failure accounting, reproducibility, minimization, redaction leakage; update corpus.
- Decide whether to enable an optional LLM triage layer; if yes, run pre-registered judge calibration and adversarial tests; keep off by default.
- Publish a research/engineering note: "Proof-of-Finding for MCP: deterministic oracles, sandboxed probing, redacted evidence" with explicit non-claims and fixture results.
- Review roadmap for 2027-03-30 (DPoP, agent identity/delegation, HTTP-over-stdio, ETags, progressive discovery) and plan corpus v1.
- Gate: do not ship an "MCP scanner" claim or a public registry scanner; if the pilot reveals unresolved safety/legal/evidence issues, keep the feature preview/internal and state the gaps.

---

## 12. Source ledger

All links accessed **2026-12-26** (America/Chicago). Primary sources are marked [P]; secondary or search-indexed sources are [S].

### 12.1 MCP specification and ecosystem

- MCP specification 2026-07-28 [P]: <https://modelcontextprotocol.io/specification/2026-07-28.md>
- MCP 2026-07-28 changelog [P]: <https://modelcontextprotocol.io/specification/2026-07-28/changelog.md>
- MCP 2025-11-25 changelog [P]: <https://modelcontextprotocol.io/specification/2025-11-25/changelog.md>
- MCP Tools (2026-07-28) [P]: <https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md>
- MCP Discovery (`server/discover`) [P]: <https://modelcontextprotocol.io/specification/2026-07-28/server/discover.md>
- MCP Streamable HTTP [P]: <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http.md>
- MCP Security Best Practices 2026-07-28 [P]: <https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md>
- MCP Local Server Security 2026-07-28 [P]: <https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security.md>
- MCP Extensions overview [P]: <https://modelcontextprotocol.io/extensions/overview.md>
- MCP Skills extension [P]: <https://modelcontextprotocol.io/extensions/skills/overview.md>
- MCP Tasks extension [P]: <https://modelcontextprotocol.io/extensions/tasks/overview.md>
- MCP Events extension [P]: <https://modelcontextprotocol.io/extensions/events/overview.md>
- MCP Apps extension [P]: <https://modelcontextprotocol.io/extensions/apps/overview.md>
- MCP roadmap (last updated 2026-11-16) [P]: <https://modelcontextprotocol.io/development/roadmap.md>
- MCP Registry moderation policy [P]: <https://modelcontextprotocol.io/registry/moderation-policy.md>
- MCP Inspector docs (2026-07-28) [P]: <https://modelcontextprotocol.io/docs/2026-07-28/tools/inspector.md>
- Experimental Interceptors README [P]: <https://raw.githubusercontent.com/modelcontextprotocol/experimental-ext-interceptors/main/README.md>
- OWASP MCP Top 10 [P]: <https://owasp.org/www-project-mcp-top-10/>
- OWASP Top 10 for Agentic Applications 2026 [P/S]: <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
- OWASP Top 10 for LLM Applications 2026 [P/S]: <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>
- MITRE ATLAS data/changelog 2026.12 [P]: <https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md>
- MITRE D3FEND AML.T0051 (LLM Prompt Injection) [P]: <https://next.d3fend.mitre.org/offensive-technique/attack/AML.T0051/>
- CWE-1427 [P]: <https://cwe.mitre.org/data/definitions/1427.html>

### 12.2 CVE records and incident evidence

- CVE Services API (record format 5.2; individual records cited above) [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-59822> (replace ID for each record)
- CVE-2026-59822 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-59822>
- CVE-2026-42271 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-42271>
- CVE-2026-111769 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-111769>
- CVE-2026-111770 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-111770>
- CVE-2026-111771 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-111771>
- CVE-2026-55887 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-55887>
- CVE-2026-77248 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-77248>
- CVE-2026-77254 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-77254>
- CVE-2026-54140 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-54140>
- CVE-2026-119025 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-119025>
- CVE-2026-23744 [P]: <https://cveawg.mitre.org/api/cve/CVE-2026-23744>
- CVE-2025-6514 [P]: <https://cveawg.mitre.org/api/cve/CVE-2025-6514>
- CVE-2025-49596 (MCP Inspector unauthenticated proxy RCE) [P]: <https://cveawg.mitre.org/api/cve/CVE-2025-49596>
- CISA KEV catalog [P]: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- Wiz, "Inside 90 days of attacks on AI infrastructure" (2026-08-27) [P]: <https://www.wiz.io/blog/ai-infrastructure-honeypot>
- StepSecurity, "MIOU After Disclosure" (2026-12-04) [P]: <https://www.stepsecurity.io/blog/miou-malicious-mcp-servers-after-disclosure>
- Mallory, MIOU campaign aggregation (secondary; 910 repos etc.) [S]: <https://mallory.ai/stories/01a23d19-e819-7ad2-adc2-b3472f8795aa>
- Apiiro, MIOU blog [S]: <https://apiiro.com/blog/malicious-mcp-servers-miou>
- Adversa, "Top MCP security resources — December 2026" [S]: <https://adversa.ai/blog/top-mcp-security-resources-december-2026/>
- Agent Security Index, "MCP gateway vs MCP scanner" (2026-11-26) [S]: <https://agentsecurityindex.com/guides/mcp-gateway-vs-mcp-scanner/>

### 12.3 Tools, benchmarks, and datasets

- mcp-fuzzer [P]: <https://github.com/tavric-labs/mcp-server-fuzzer>; <https://pypi.org/project/mcp-fuzzer/>
- mcpsec [P]: <https://github.com/manthanghasadiya/mcpsec>; <https://pypi.org/project/mcpsec/2.5.0/>
- Cisco MCP Scanner [P]: <https://github.com/cisco-ai-defense/mcp-scanner>; <https://pypi.org/project/cisco-ai-mcp-scanner/4.3.0/>
- Snyk Agent Scan [P]: <https://github.com/snyk/agent-scan>; <https://pypi.org/project/snyk-agent-scan/0.6.2/>
- mcpx [P]: <https://github.com/rohitgollarahalli/mcpx>
- MCP-Shield [P]: <https://github.com/riseandignite/mcp-shield>; GitHub API metadata [P]: <https://api.github.com/repos/riseandignite/mcp-shield>
- mcp-probe [P]: <https://github.com/itguruhaseeb/mcp-probe>; Zenodo replication package [P]: <https://zenodo.org/records/22781122>
- DVMCP / OWASP VWAD [P]: <https://vwad.owasp.org/app/damn-vulnerable-mcp-server-dvmcp/>; repo [P]: <https://github.com/harishsg993010/damn-vulnerable-MCP-server>
- MCP-Guard [P]: <https://github.com/GenTelLab/MCP-Guard>; arXiv:2508.10991
- MSB [P]: <https://openreview.net/forum?id=irxxkFMrry>; repo [P]: <https://github.com/dongsenzhang/MSB>
- MCPSecBench [P]: <https://arxiv.org/abs/2508.13220>; repo [P]: <https://github.com/AIS2Lab/MCPSecBench>
- MCP-SafetyBench [P]: <https://arxiv.org/abs/2512.15163>; repo [P]: <https://github.com/xjzzzzzzzz/MCPSafety>
- MCP-TDP [P]: <https://arxiv.org/abs/2605.24069>
- MCPXkit [P]: <https://arxiv.org/abs/2508.12538>
- mcpvenom / cross-framework tool poisoning [P]: <https://arxiv.org/abs/2611.03555>
- MCP vulnerability dataset [P]: <https://arxiv.org/abs/2611.11104>
- "Beyond the Protocol" [P]: <https://arxiv.org/abs/2506.02040>
- "Agents of Chaos" SoK [P]: <https://arxiv.org/abs/2611.10843>
- mcp-probe registry study [P]: <https://arxiv.org/abs/2609.10962>
- AgentDojo [P]: <https://arxiv.org/abs/2406.13352>; repo [P]: <https://github.com/ethz-spylab/agentdojo>
- AgentHarm [P]: <https://arxiv.org/abs/2410.09024>
- InjecAgent [P]: <https://arxiv.org/abs/2403.02691>
- Agent-SafetyBench [P]: <https://arxiv.org/abs/2412.14470>
- ToolEmu [P]: <https://arxiv.org/abs/2309.15817>
- ControlArena [P]: <https://control-arena.aisi.org.uk/>; repo [P]: <https://github.com/UKGovernmentBEIS/control-arena>
- Guardian Agent Runtime [P]: <https://github.com/sylvesterkaczmarek/guardian-agent-runtime>; Zenodo DOI: <https://doi.org/10.5281/zenodo.24409069>
- CaMeL code [P]: <https://github.com/google-research/camel-prompt-injection>; FIDES code [P]: <https://github.com/microsoft/fides>

### 12.4 Defenses and AI control papers

- CaMeL [P]: <https://arxiv.org/abs/2503.18813>
- FIDES [P]: <https://arxiv.org/abs/2505.23643>
- AgentArmor [P]: <https://arxiv.org/abs/2508.01249>
- Task Shield [P]: <https://aclanthology.org/2025.acl-long.1435/>
- ShieldAgent [P]: <https://arxiv.org/abs/2503.22738>
- RTBAS [P]: <https://arxiv.org/abs/2502.08966>
- Progent [P]: <https://arxiv.org/abs/2504.11703>
- IsolateGPT [P]: <https://arxiv.org/abs/2403.04960>
- AgentSpec [P]: <https://dl.acm.org/doi/10.1145/3744916.3764546>
- LlamaFirewall [P]: <https://arxiv.org/abs/2505.03574>
- Red-Teaming Auto Mode [P]: <https://arxiv.org/abs/2609.19587>; code: <https://github.com/safety-research/red-teaming-auto-mode>
- Bootstrapped Monitoring [P]: <https://arxiv.org/abs/2606.11998>
- AI Control [P]: <https://arxiv.org/abs/2312.06942>
- Ctrl-Z [P]: <https://arxiv.org/abs/2504.10374>
- Red-teaming lineage: Perez et al. [P], <https://arxiv.org/abs/2202.03286>; PAIR [P], <https://arxiv.org/abs/2310.08419>; TAP [P], <https://arxiv.org/abs/2312.02119>; GCG [P], <https://arxiv.org/abs/2307.15043>; HarmBench [P], <https://arxiv.org/abs/2402.04249>
- IPI-centric defense SoK [P]: <https://arxiv.org/abs/2511.15203>
- Signed, Sealed, Leaked [P]: <https://arxiv.org/abs/2611.06585>
- MAP [P]: <https://arxiv.org/abs/2611.35948>
- Where Does MCP Security End? [P]: <https://arxiv.org/abs/2611.02611>
- Provider Misbinding [P]: <https://arxiv.org/abs/2611.21577>
- GRAFT / argument poisoning [P]: <https://arxiv.org/abs/2611.27041>
- IETF execution-boundary draft [P; individual, patent-pending]: <https://www.ietf.org/ietf-ftp/internet-drafts/draft-das-agent-goal-hijack-tool-misuse-defense-00.html>

### 12.5 LLM-as-judge evidence

- Security in LLM-as-a-Judge: A Comprehensive SoK [P]: <https://arxiv.org/abs/2603.29403>
- How Reliable Is Your Jailbreak Judge? [P]: <https://arxiv.org/abs/2606.25487>
- BadJudge [P]: <https://arxiv.org/abs/2503.00596>
- Vulnerability of LLM-as-a-Judge to prompt injection [P]: <https://arxiv.org/abs/2505.13348>
- JudgeBench [P]: <https://arxiv.org/abs/2410.12784>
- LLM Evaluators Recognize and Favor Their Own Generations [P]: <https://arxiv.org/abs/2404.13076>
- Judging the Judges (position bias) [P]: <https://arxiv.org/abs/2406.07791>
- Trust or Escalate [P]: <https://arxiv.org/abs/2407.18370>
- More Convincing, Not More Correct [P]: <https://arxiv.org/abs/2607.05904>
- Self-Preference Bias in Rubric-Based Evaluation [P]: <https://arxiv.org/abs/2604.06996>
- LLM-as-a-Judge for Security Assessment (ACM, 2026) [S]: <https://dl.acm.org/doi/10.1145/3838938.3838949>

### 12.6 Disclosure, CVE/CNA, and evidence formats

- CVE Program [P/S]: <https://www.cve.org/>; CVE Services [P]: <https://www.cve.org/AllResources/CveServices>
- CNA Operational Rules v4.0 [S; CVE site is JS-rendered]: <https://www.cve.org/ResourcesSupport/AllResources/CNARules>; CNA Rules v4.0 announcement [S]: <https://www.cve.org/Media/News/item/blog/2024/05/07/CNA-Rules-v4-0-Update-and-Transition>
- Reserved-but-Public (RBP) policy [S]: <https://www.cve.org/Resources/General/Policies/RBP-CVE-IDs-Policy.pdf>; policy update announcement [S]: <https://www.cve.org/Media/News/item/news/2026/08/18/Two-CVE-Program-Policies-Updated>
- Frontier AI Researcher CNA Pilot README [P]: <https://github.com/CVEProject/frontier-ai-researcher-cnas-pilot>; CVE Program announcement [S]: <https://www.cve.org/Media/News/item/blog/2026/07/28/CVE-Launches-Frontier-AI-Researcher-CNA-Pilot>; Secretariat mail archive [P]: <https://www.mail-archive.com/cve-editorial-board-list@mitre.org/msg00345.html>
- Anthropic CNA profile [P]: <https://vulnerability.circl.lu/assigners/anthropic>; CVE partner page [S]: <https://www.cve.org/PartnerInformation/ListofPartners/partner/Anthropic>
- AISLE expanded CNA scope [P]: <https://aisle.com/newsroom/press-releases/aisle-achieves-expanded-scope-as-cve-numbering-authority>
- Cloud Security Alliance, "The CVE Program Adds Its First AI-Native CNA" (2026-08-08) [S]: <https://labs.cloudsecurityalliance.org/research/csa-research-note-cve-program-ai-native-cna-governance-20260/>
- GitHub Security Advisories [P]: <https://docs.github.com/en/code-security/security-advisories>; GitHub CNA commentary [S]: <https://github.blog/security/supply-chain-security/a-year-of-open-source-vulnerability-trends-cves-advisories-and-malware/>
- FLARE-AI [P]: <https://arxiv.org/abs/2606.31567>; announcement [P]: <https://ai-risk-repository-601932.webflow.io/blog/announcing-flare-ai>; demo [S]: <https://ai-reports.org>
- AVID [P]: <https://avidml.org/>; taxonomy [P]: <https://avidml.org/taxonomy/>
- CVSS v4.0 [P]: <https://www.first.org/cvss/v4.0/>
- SSVC [P]: <https://www.cisa.gov/resources-tools/resources/stakeholder-specific-vulnerability-categorization-ssvc>
- TLP 2.0 [P]: <https://www.first.org/tlp/>
- CSAF 2.0 [P]: <https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html>; ISO/IEC 20153:2025 [S]: <https://www.iso.org/standard/89986.html>
- OSV schema 1.9.3 (2026-11-30) [P]: <https://ossf.github.io/osv-schema/>
- SARIF 2.1.0 [P]: <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>
- OpenVEX [P]: <https://github.com/openvex/spec>
- in-toto attestations [P]: <https://github.com/in-toto/attestation>
- SCITT Architecture RFC 9943 (June 2026) [P]: <https://www.rfc-editor.org/rfc/rfc9943.html>; SCITT reference APIs RFC 10103 (December 2026) [P]: <https://www.rfc-editor.org/rfc/rfc10103.pdf>
- OpenSSF malicious-packages [P]: <https://github.com/ossf/malicious-packages>
- `mcp-shield-audit` (separate same-name-adjacent package; different publisher) [S]: <https://pypi.org/project/mcp-shield-audit/>
- ISO/IEC 29147:2018 and ISO/IEC 30111:2019 (vulnerability disclosure/handling) [S]: <https://www.iso.org/standard/72311.html>; <https://www.iso.org/standard/69725.html>
- RFC 9116 (security.txt) [P]: <https://www.rfc-editor.org/rfc/rfc9116>
- CISA Coordinated Vulnerability Disclosure [P/S]: <https://www.cisa.gov/coordinated-vulnerability-disclosure-process>
- QAT SECURITY.md, docs/THREAT_MODEL.md, docs/OWASP_MAPPING.md, docs/QAT_PROOF_SPEC.md, docs/PRIVACY.md, docs/ARCHITECTURE.md, docs/WRAP.md, docs/TAINT_LATTICE.md, docs/EVIDENCE_ROOM.md, docs/SANDBOX.md, docs/ZK_STATUS.md, claims/CLAIMS.json, the peer research notes `research/02-sandbox-replay-blackbox.md` and `research/06-strategy-and-moat.md`, and source files under `crates/qat-cli/src/`, `crates/qat-strike/src/`, `crates/qat-ledger/src/`, `crates/qat-sandbox/`, `crates/qat-evidence-verify/`, `crates/qat-aegis/`, `crates/qat-witness/`, `python/qat_bench/claims.py` [L].

---

*End of research note 04. This document is a landscape and design recommendation. It is not a QAT capability claim, a security certification, legal advice, or a disclosure authorization.*
