# QAT Aegis — architecture of the proof-of-effect layer

**Status:** working architecture, 2026-12-27 · **Implementation:** `qat-aegis`, `qat-oracle`, `qat-probe`, the browser Lens, the evidence engine and `qat proxy-http` are in this tree and tested on one Windows host; each is marked **in tree**, **prototype**, or **planned/not claimed**. Not independently audited.

> **Intent is a claim. Effect is evidence.**

QAT Aegis turns a consequential agent action into an **effect transaction**:
the action is attempted inside a bounded trial, the real effects are observed,
a declared policy rules on those effects, allowed effects are committed with
optimistic preconditions, everything is sealed into an offline-verifiable
proof, and a human can add signed finality where a machine decision is not
enough.

The consumer-facing promise is deliberately narrow:

> **Run the action in a bound trial. Observe the real effects. Rule on them. Commit or roll back. Let a stranger recompute the verdict.**

Everything else in this document is the stack that makes that promise survive
contact with gateways, harnesses, adversaries, regulators and money.

---

## 1. The gap in the current stack

The market has four strong layers, and each stops before the effect:

| Layer | Examples | What it owns | What it stops at |
|---|---|---|---|
| Pre-action gateway | Busbar, Bifrost, model gateways, MCP gateways | Routing, credentials, budgets, allowlists, preflight authority | It decides before dispatch; it does not prove what the action changed. |
| Agent harness | Claude Code, Codex, Cursor, ECC, Pane, T3 Code | Planning, tools, skills, memory, approvals, UX | The harness observes its own session; evidence is not portable, recomputable, or independently signed. |
| Sandbox / VM | AppContainer, Landlock, gVisor, Firecracker, Agent Sandbox, WebContainers | Isolation and resource limits | Isolation is not settlement: none of them gives a portable trial → observe → commit/rollback → proof primitive. |
| Receipt / transparency | SCITT, C2PA, in-toto, SLSA, transparency logs | Signed statements, provenance, inclusion proofs | A receipt says what a signer asserted; it does not by itself prove the observed effect set or the policy verdict. |

The missing object is the **effect transaction** — a first-class record that
binds an authority envelope, a trial environment, an observed effect set, a
policy verdict, a commit/rollback result, and a proof a third party can
recompute. Without it, "agent observability" is a log, "agent security" is a
filter before the action, and "human in the loop" is a button in a vendor's
UI.

---

## 2. The recourse equation

High-stakes autonomy is not a single security feature. It is a product:

> **Recourse = Authority × Isolation × Observation × Settlement × Proof × Finality**

The factors multiply. A zero anywhere collapses the product for consequential
work:

- **Authority** — who may attempt what, under which capability, for how long.
- **Isolation** — where the attempt runs before it is allowed to touch reality.
- **Observation** — what actually changed, including attempted operations the
  sandbox refused.
- **Settlement** — commit all allowed effects or roll them back; compensate
  where atomicity is impossible.
- **Proof** — a content-addressed, signed, offline-recomputable record.
- **Finality** — whose signature and whose liability count when the machine
  decision is not enough.

Most agent-security products sell one or two factors and call it done. Aegis
is designed around the product and makes the boundaries explicit.

The six design laws follow:

1. **Intent is a claim; effect is evidence.** Parse the command only to run
   it. Judge the world it left behind.
2. **Authority is not outcome.** A valid capability token is permission to
   attempt, not proof of what happened.
3. **Isolation precedes settlement.** No trial, no commit. A commit request
   must not run against an unconfined child.
4. **Evidence must be recomputable by an unwilling stranger.** A verifier
   needs the proof, a public key pin and a browser or CLI — not QAT's database.
5. **Finality is layered and named.** Do not pretend a signed log is a human
   decision, or a human decision is a legal judgment.
6. **Every coverage gap is declared.** A proof is valid only for the effect
   surfaces and time window it actually covered.

---

## 3. The primitive: an effect transaction (ETX)

An **Effect Transaction** is:

```
S0  -- authority A, policy P, isolation I, action X -->  S1
```

where the observed effect set `E = diff(S0, S1)`, the policy verdict
`V = P(E, execution facts)`, the settlement `C` is commit / rollback / dry-run /
failed / blocked, and the receipt `R` binds:

```
R = sign( H(
      schema, created_at, actor,
      program, argv_digest,
      policy, policy_hash,
      confinement(backend, enforced, policy_id),
      before_root, after_root,
      effects, effect_root,
      execution(stdout_digest, stderr_digest, exit, duration, timeout),
      decision(outcome, reasons),
      commit(requested, status, post_root)
    ) )
```

The receipt is content-addressed and embedded in a signed ledger node; the
ledger proof is exported with the tree manifests and the receipt as one
portable bundle. This is the object that makes the rest of the architecture
possible.

### 3.1 ACID for agent actions

Effect transactions borrow the vocabulary of databases, without claiming to
be a general ACID database:

| Property | Agent-action meaning | v0 status |
|---|---|---|
| Atomicity | Allowed effects are committed together; a detected failure rolls back; irreversible external effects need compensation | **Partial** — preconditions + rollback on detected failure; no crash-atomic multi-file journal yet |
| Consistency | Policy and budget invariants hold; the final tree is checked against the predicted after-root | **Shipped** for file effects; policy is declarative |
| Isolation | The attempt runs in a trial copy; no original file is touched before commit | **Shipped** for the workspace copy; OS confinement enforces outside boundaries where a backend exists |
| Durability | Signed receipt + ledger + offline proof | **Shipped** for v0; external anchoring is future |

The honest boundary matters: commit is optimistic and best-effort across
files, not a filesystem atomic-commit primitive. A production kernel needs a
write-ahead intent journal, crash recovery and per-adapter compensation.

### 3.2 Effect classes

A complete effect transaction eventually covers more than files:

| Class | Examples | Current v0 | Next adapter |
|---|---|---|---|
| Filesystem | create, modify, delete, rename, mode, xattr | **v0 core: create/modify/delete of regular-file content only; metadata and ADS are not effects; ADS are refused on Windows** | CoW snapshots, rename-aware diff, metadata-aware schema, symlink/junction-safe walker (Windows commit lock exists) |
| Process | spawn, signal, ptrace, privileged syscalls | **observed/denied by sandbox**, not a typed effect yet | eBPF/seccomp event stream; typed process tree |
| Network | connect, bind, DNS, HTTP request/response, upload | **denied/limited by sandbox; not typed** | local egress proxy with exact-host allowlists and recorded attempts |
| Messages | email, chat, comments, SMS, social post | policy/rules exist in older local work; not in Aegis v0 | draft → approval → send with recipient/channel binding |
| Payments | amount, payee, asset, rail, idempotency | out of scope for custody; older escrow gate exists | pre-authorization + release condition + settlement receipt; never hold funds |
| Computer use | click, type, navigate, upload, download, submit, clipboard, settings | **not yet** | browser/desktop action transcript + DOM/screenshot/diff evidence + policy |
| Model/inference | which model produced the action; proof of inference | **not part of the effect** | optional FlashProve/TEE/model-commitment attachments; never conflated with effect proof |

### 3.3 The finality ladder

Not all evidence carries the same weight. QAT names five rungs:

| Rung | Name | What is proven | Residual trust | v0 |
|---|---|---|---|---|
| **F0** | Observed | A process emitted telemetry or a log | The producer and its storage | Logs exist in QAT's older tools |
| **F1** | Signed record | One key signed a record; tamper is detectable | Signer identity and key custody | **Shipped** (Sijill) |
| **F2** | Recomputable effect proof | Ledger signatures, tree roots, effect diff, policy verdict and commit state recompute offline | The recorder's observation is truthful; host is not compromised | **In tree** (native + browser verifier, 40 Lens tests, 35 Aegis tests; red-team remediation applied, residuals declared) |
| **F3** | Witnessed proof | F2 plus external time, transparency inclusion, or independent witness signatures | No single log can equivocate or backdate unnoticed | Planned — SCITT/RFC 3161/witness node |
| **F4** | Final decision | A named authority signed a decision bound to the exact action/policy/effect digests, with a remedy path | The human/operator and institution are accountable; legal effect | **Oracle v0 in tree** (47 checks); quorum/liability/insurance later |

F2 is the technical core. F3 makes it non-equivocal. F4 makes it useful when
the answer is "no" or "this needs a person". A product that sells only F1 or
only F4 is easy to dismiss; the ladder is the moat.

---

## 4. The stack

```
                         ┌──────────────────────────────────────────────┐
   AUTHORITY             │  ORACLE · human finality                      │
   capabilities, policy, │  risk tiers, role-bound operator keys,       │
   governance envelope    │  quorum, expiry, SLA, appeal, remedy         │
                         └──────────────────────┬───────────────────────┘
                                                │ signed decision
   ┌──────────────────┐    ┌────────────────────▼──────────────────────┐
   │  AEGIS KERNEL    │    │  SIJILL EVIDENCE FABRIC                   │
   │  trial snapshot  │───▶│  ledger · effect receipts · proof bundles  │
   │  OS confinement  │    │  SCITT mapping · witnesses · F3 anchors    │
   │  effect diff     │    └────────────────────┬──────────────────────┘
   │  policy verdict  │                         │
   │  commit/rollback │    ┌────────────────────▼──────────────────────┐
   └───────┬──────────┘    │  LENS · verify + time-travel               │
           │               │  native, browser WASM, phone, offline       │
           │               └────────────────────────────────────────────┘
   ┌───────▼──────────┐    ┌────────────────────────────────────────────┐
   │  STRIKE ENGINE   │    │  CONTINUUM · proof-carrying delivery        │
   │  MCP/agent probe │───▶│  claims-as-code · receipts · changelog      │
   │  canary oracle   │    │  reproducible release evidence bundles      │
   │  PoF receipts    │    └────────────────────────────────────────────┘
   │  immune loop     │
   └──────────────────┘
                         ┌──────────────────────────────────────────────┐
   FABRIC · adapters     │  MCP (stdio + Streamable HTTP) · A2A · x402   │
   gateways, harnesses,  │  AP2/ACP · Busbar · Bifrost · ECC · Claude    │
   agent managers,       │  Codex · Cursor · DSH · Pane · T3 · RAE       │
   web ingestion         │  Agent-Reach · Decepticon · computer-use      │
                         └──────────────────────────────────────────────┘
```

### 4.1 Aegis Kernel — **shipped v0, active hardening**

**In tree:** workspace snapshot; secret/build excludes; trial copy; Windows
AppContainer + Job Object or Linux Landlock + seccomp; timeout with bounded
output capture (Windows Job Object kills its tree; unprivileged Linux still
kills only the direct child); effect diff; declarative policy; optimistic
preconditions; Windows commit-time ancestor locking; rollback on detected
failure; confinement-reported result; signed receipt; per-transaction
in-memory Sijill ledger; `.qat-proof`; `.aegis.json`; native verifier;
zero-setup `qat aegis demo`. Commit requires OS confinement; an unconfined
trial is dry-run only and does not verify as a valid proof. NTFS alternate
streams, in-workspace targets and home/output paths inside the workspace are
refused.

**Known v0 limits (declared):**

- file effects only; network/process/message/payment/computer-use effects are
  outside the transaction;
- copy-based trial is bounded by default (2,000 files / 64 MiB) and excludes
  `.git`, `target`, `node_modules`, and common secret files;
- symlinks are refused except excluded tree entries; non-file entries are
  refused; ADS are refused on Windows;
- no crash-atomic multi-file commit or intent journal yet;
- file modes, read-only attributes, owners, ACLs and xattrs are not recorded
  or restored; empty directories are not represented;
- the Windows commit lock blocks the reproduced ancestor-swap attack; Linux and
  macOS commit still have a residual ancestor-swap race;
- a target program's parent directory outside workspace/home is still granted
  read+execute for startup; keep tools away from sensitive siblings;
- each transaction has a fresh in-memory ledger, so there is no persistent
  Aegis ledger, cross-run history or external anchor in v0;
- no external timestamp or transparency anchor;
- previews are opt-in signed display hints, not recomputable facts;
- the recorder is trusted: a compromised host can lie. TEE attestation and
  independent witnesses are future rungs, not v0 claims.

**Next:** metadata-aware tree schema v2 and safe commit normalization;
handle-relative commit on Unix; a write-ahead commit journal with recovery;
file-watcher/trace-based no-copy mode; Linux worker pool using
gVisor/Firecracker for stronger isolation and checkpoint/restore; deterministic
WASM replay for guest actions; typed network/process effects; browser and
desktop adapters. Red-team findings and residual risks are tracked in
[`research/08-aegis-redteam-remediation.md`](../research/08-aegis-redteam-remediation.md).

### 4.2 Sijill Evidence Fabric — **F1 shipped; F3 planned**

QAT's ledger is a signed, hash-chained Merkle-DAG with BLAKE3/SHA-256 content
addresses and Ed25519 signatures. Sijill bundles carry a full replay log and
verify offline. Aegis v0 embeds the receipt and per-effect nodes into a fresh
in-memory ledger per transaction (so prior previews cannot leak into a new
bundle); it exports a self-contained proof. A persistent Aegis ledger with
scoped exports or privacy-preserving anchoring is future work.

**Next, in order:**

1. **External anchor:** RFC 3161 timestamp and/or SCITT registration/COSE
   receipt (RFC 9942/9943); C2SP witness cosignatures as an optional step.
2. **Crypto agility:** `sig_suite` with Ed25519 + ML-DSA-65 hybrid default for
   new exports; migration plan and vectors before any emergency.
3. **Interop profiles:** SCITT agent-receipt draft mapping, NoA receipt export,
   AP2/x402 settlement references; C2PA only where content provenance is
   relevant.
4. **Selective disclosure:** SD-JWT-style openings for low-entropy fields;
   the existing `qat-zk` crate is commitment-based selective disclosure and is
   explicitly **not** zero-knowledge. A real ZK effect-policy proof is a
   research milestone, not a marketing word.
5. **Key custody:** hardware-backed operator/ledger keys, rotation, revocation,
   split custody; never reuse the ledger key for arbitrary protocols.

An F2 receipt is a durable object. F3 is what makes it safe to rely on for
settlement between parties who do not trust each other's logs.

### 4.3 Oracle — **v0 in tree (local single-operator prototype; 47 checks)**

A human signature is only meaningful if it is bound to the right question,
the right authority and the right moment. QAT Oracle therefore signs:

- the request: question, action digest, context digest, risk tier (R0–R3),
  queue, agent identity, options, expiry;
- the response: decision, operator identity/role, reason, request hash,
  timestamp, nonce, expiry;
- a verification path: request and response keys are separate; a response
  under the wrong key, for a changed question/action, after expiry, or with a
  broken chain must fail.

**v0 honest limit:** local operator, single key, no stake, no quorum, no SLA,
no hardware attestation, no appeal. It proves a signed decision, not that the
operator was competent, sober, or free of conflict.

**Next:**

1. **Authority receipts:** operator role, jurisdiction, training/attestation,
   conflict-of-interest declaration, scope of authority.
2. **Queues and SLA:** Bench OS shift queue, reminders, expiry, escalation,
   fallback operator, bilingual (Arabic/English).
3. **Quorum:** k-of-n operator signatures for R3 actions; separation of
   request/decision/execution keys; replay protection.
4. **Appeal and correction:** superseding signed decisions, visible history,
   no silent edits.
5. **Remedy:** link the decision to a contract, escrow release condition,
   insurer notification, or incident report. Never claim legal finality
   without counsel.

**Bench OS × Ghazal reviewer cell (planned):** Bench OS supplies named,
shift-bound bilingual operators (Aqaba first) with an escalation queue; a
second reviewer, whose job is adversarial/coherence challenge rather than
agreement, reviews every R3 and sampled R2 decision. The request's evidence
digest, both signed decisions, the policy version, the risk tier and any
expiry are joined in Sijill. The second reviewer is not a rubber stamp and does
not replace the operator of record; the pairing is designed so that one
coerced, tired or conflicted reviewer cannot silently release an irreversible
action. This is a design requirement for the paid Oracle, not a v0 claim.

The target is not "human in the loop" theatre. It is **a named human whose
decision is bound to one exact effect and carries a remedy**.

### 4.4 Strike Engine — **Proof-of-Finding v0 in tree (36 tests)**

QAT Probe is not a general scanner and not an autonomous kill-chain agent. It
is a deterministic, authorized stdio-MCP probe harness that confirms findings
with an **effect oracle** (a canary leak/change) or a clear protocol deviation,
minimizes the reproducer, redacts it, and signs a proof-of-finding into Sijill.

The loop is the immune system:

```
probe → confirmed finding (PoF) → signed regression vector → policy/immunity
      capsule → re-probe → verified fix → changelog + proof
```

Non-claims: not a CNA, no auto-assignment of CVE/CVSS/SSVC, no LLM judge in
the verdict, no proof of absence/prevalence, no registry trust signal, no
target without explicit authorization. The O0–O4 oracle hierarchy from the
research memo is the roadmap; v0 stays at deterministic O1/O2.

### 4.5 Continuum — **prototype in tree (56 evidence tests; signed demo bundle)**

Every release claim becomes a signed verification receipt tied to a command,
commit, artifact hashes and raw output hashes. A claims manifest names what
each receipt proves; the changelog renders only claims whose receipts verify.
Unverified or waived claims are explicit and gate the release.

Principles:

- AI may propose a proof or write a test; it never signs as the evidence.
- The release gate re-runs; cached verdicts never count as fresh evidence.
- An assertion names its property, bounds, platform and assumptions.
- A waiver is visible; it is not a pass.
- The demo/CI key is self-consistent unless pinned by an external identity.

The full research memo (`research/03-verification-and-changelog-engine.md`)
lists the longer toolchain: Kani/proptest/differential conformance on the
trust spine, cargo-mutants in-diff, Linux fuzzing, TLA+/Alloy for escrow/quorum,
cargo-semver-checks and supply-chain attestations.

### 4.6 Lens — **browser verifier in tree (40 tests including headless Chromium)**

The Lens page takes an `.aegis.json` bundle and:

1. verifies the Sijill proof with the same WASM verifier QAT already ships;
2. independently recomputes SHA-256 receipt id, policy hash, tree roots, tree
   diff, effect facts, effect root, policy verdict, ledger-node bindings and
   commit consistency in the browser;
3. plays a timeline of before → effects → decision → commit, with a scrubber
   and before/after previews;
4. demonstrates tamper rejection rather than asking the viewer to trust a
   green check.

A proof that cannot be checked by a stranger on a phone is a PDF with extra
steps. The Lens is the distribution of trust.

### 4.7 Witness network — **planned, not claimed**

The F3 layer must not be a single vendor's log. The plan:

- one or more independent verifier/witness nodes in Aqaba and elsewhere;
- periodic Merkle roots anchored to a public transparency log or RFC 3161;
- witness cosignatures over roots, with consistency proofs;
- cross-org receipts verifiable by both parties;
- no token, no ICO, no financial speculation in the trust layer;
- a public QAT Witness node as a neutral good, with a paid SLA tier for
  enterprises that need retention and availability.

Sybil resistance comes from named institutional operators and contracts, not
from an invented token.

### 4.8 Fabric — **integration layer**

The Fabric is how QAT reaches people without asking them to leave their tools:

- **MCP:** stdio now; Streamable HTTP (open PR #22) is the gap for remote
  servers such as Agent-Reach Cloud.
- **Gateways:** Busbar/Bifrost sidecar/hook; pre-action authority from the
  gateway, post-action proof from Aegis.
- **Harnesses:** Claude Code, Codex, Cursor, DSH, ECC and others via the QAT
  skill, MCP server and plugin marketplace.
- **Agent managers:** Pane, T3 Code, and similar products via MCP tools and a
  signed escalation endpoint.
- **Generated tools:** reverse-api-engineer / generated MCP servers can be
  wrapped by the gate and tested by the probe before first use.
- **Web ingestion:** Agent-Reach and browser agents after untrusted content
  must route writes/payments/messages through Aegis and escalate when policy
  says so.
- **Red teams:** Decepticon findings and QAT PoF receipts can share an
  evidence vocabulary; never without authorization.
- **Computer use:** first-class effect surface, not a bolted-on screenshot
  logger.

---

## 5. Computer use is an effect surface, not a feature

A browser or desktop agent can move money, send a message, delete a file,
change a setting, upload private data or grant OAuth scope. A screenshot is
not a proof. The Aegis treatment:

- **Action transcript:** typed actions (`navigate`, `click`, `type`, `upload`,
  `download`, `submit`, `clipboard`, `settings`) with target coordinates/DOM
  selectors, before/after DOM snapshots and screenshot hashes.
- **Effect classes:** navigation, data read, data write, communication,
  payment, permission/identity change, download/install. Policy can allow
  reading while refusing submission, or allow a draft while escalating send.
- **Isolation:** a clean browser profile; test credentials; no personal
  cookies unless explicitly granted; no host filesystem mount; egress allowlist.
  OS/VM isolation for the browser process is the honest baseline; the browser
  itself is not a security boundary.
- **Settlement:** navigations may be reversible; sends/payments/uploads are
  not. The transaction's commit point is the irreversible action, not the end
  of the session. Irreversible actions require explicit authority, effect
  binding and, above R1, a signed human decision.
- **Proof:** store action transcript hash, DOM/state roots, screenshot
  digests, policy verdict, and the exact approval. Replay is L0 evidence +
  optional L1 re-execution only in a deterministic Wasm/browser harness.
- **No overclaim:** a TLS-encrypted request's semantic content may be opaque
  unless a typed adapter observes it. A click can trigger a server-side effect
  that no local sandbox can undo. The receipt binds what was observed and
  what was attempted; it is not a guarantee about the remote service.

The first computer-use adapter should be a browser harness over a dedicated
profile, with read-only browsing allowed, submissions escalated, and every
action sealed as a proof-of-effect. The QAT HUD's relay/theme is not the
product; the proof is.

---

## 6. Security and trust analysis

### 6.1 What an F2 receipt does prove

Given a pinned ledger key and a verified bundle:

- the proof was signed by that key;
- the receipt embedded in the signed ledger node equals the bundle receipt;
- the receipt id, policy hash, tree roots, effect root and policy verdict
  recompute;
- the observed before/after trees differ by exactly the receipt's effects;
- the effect list is consistent with the declared policy;
- the commit record is consistent with the receipt's outcome (committed vs
  rolled back, post-tree root, file counts);
- the ledger proof's records form the stated chain and parent DAG.

### 6.2 What it does not prove

- that the host was not compromised;
- that the recorder did not omit effects outside the observed surface (e.g.
  network call, another process, a path excluded from the copy);
- that a preview or stdout text is truthful beyond being signed;
- that a commit was crash-atomic or that a remote service can be rolled back;
- that a human operator was competent, sober, unbiased, or had authority
  beyond the role they signed;
- that the model's inference was honest (that is FlashProve/TEE territory, an
  optional attachment);
- that the policy is good. A proof of a bad policy's verdict is still a valid
  proof of that verdict.

### 6.3 Threat table

| Threat | v0 | Next |
|---|---|---|
| Command escapes the trial via absolute path/network | OS sandbox (Windows/Linux); commit requires enforced; unconfined dry-run is marked | typed egress proxy; microVM workers; process-tree attestation |
| Symlink/junction swap during snapshot or commit | symlinks refused at snapshot; clean-ancestor checks at commit | descriptor-relative operations; Windows reparse-point checks; fuzz tests |
| Concurrent external change | preconditions on before hashes; commit fails if changed | write-ahead intent journal; resource-level optimistic locks |
| Recorder lies / host compromise | F2 relies on recorder; not hidden | TEE attestation as optional evidence; independent witness re-execution; published limits |
| Key theft | local Ed25519 keys; 0600/ACL intent | hardware keys, split custody, rotation, revocation, threshold signing |
| Proof replay / truncation | proof is self-contained; no freshness in v0 | nonce/challenge, external timestamp, SCITT inclusion, witness |
| Policy evasion by text obfuscation | policy judges effects, not text | coverage declarations; typed effect adapters; fuzzing of path canonicalization |
| Hidden excluded-path effect | excluded paths are not observable or committable; declare it | witness/observer outside recorder; full-tree audit on request |
| Preview leaks secrets | previews opt-in; signed display hints | redaction policy; encrypted previews; DLP scanning; selective disclosure |
| Human-oracle collusion / bribery | not addressed in v0 | independent operator network, role separation, quorum, audit, insurance, appeal |
| Multi-agent “pack hunt” / split attack | out of scope for one trial | cross-transaction lineage, composed-effect policy, aggregate limits, human escalation |
| Model-side guardrail bypass / prompt injection | not relied on; policy judges effects | deterministic policy + canary oracles; no LLM judge in verdict; Probe injection corpus |
| Denial of service / huge files | bounded files/bytes; timeout; process kill | quotas, streaming hashes, admission control, budget caps |
| Dependency compromise | cargo audit/SBOM in repo workflows | SLSA/in-toto, signed releases, reproducible builds, independent rebuilds |
| Legal/regulatory overclaim | docs explicitly disclaim | counsel-reviewed claims; insurance/liability partnership; never sell the verdict |

### 6.4 The "no one needs a big README" rule

The first five minutes are:

```bash
qat aegis demo
```

That must show an allowed commit, a blocked rollback, two verified proofs and
the path to the browser Lens. If a user has to understand the ledger first,
the product has failed. Depth belongs in the spec; the first action belongs on
the command line.

---

## 7. What makes this defensible

The code can be copied. The compounding assets are harder:

1. **The receipt format + independent verifiers + conformance vectors.** A
   format is only real when a second implementation accepts and rejects the
   same vectors. QAT should fund independent verifiers before it funds a
   badge.
2. **The adversarial corpus and immune loop.** Every confirmed finding becomes
   a signed regression vector; the corpus grows with every engagement and is
   useful to everyone who adopts the format.
3. **The human-finality network.** Named, bilingual operators with role-bound
   keys, SLAs, escalation and insurance data are not a weekend clone.
4. **Loss data.** Anonymised effect/refusal/incident data across customers can
   make QAT evidence the language insurers and auditors request. That is data
   network effect, not model weights.
5. **Gateway/harness distribution.** Being the default proof layer inside
   Busbar/Bifrost/ECC/Agent-Reach/Pane/T3/Claude/Codex workflows beats being
   another dashboard.
6. **Standards and neutrality.** Aqaba-based custody and human review, open
   protocol, no token, no custody of funds, no selling of verdicts.

The wrong moat: "more features than Busbar", "more agents than ECC", "more
exploits than Decepticon". Those are losing races.

---

## 8. Delivery model and money

**Free forever:** the protocol, kernel, verifier, browser Lens, basic ledger,
proof export, conformance vectors and skill/plugin.

**Paid, tied to liability and time:**

- **Oracle SLA** — Bench OS shift coverage, risk-tiered response, bilingual
  operator network, escalation and audit;
- **Witness / anchoring** — independent F3 witnesses, retention, transparency
  inclusion, availability;
- **Enterprise control plane** — policy inheritance, SSO/SCIM, retention,
  SIEM/SOAR, private deployment, evidence-room retention;
- **Insurance/compliance evidence** — evidence packs and loss data for
  insurers, brokers, auditors and regulated buyers; never a certification
  sold by the vendor;
- **Settlement/escrow orchestration** — release conditions for agent payments
  (x402/AP2/ACP), never holding customer funds or acting as an escrow agent
  without licensed partners;
- **Integration/support** — gateway/harness adapters, custom effect surfaces,
  incident response.

The commercial wedge is **recourse-grade evidence**: the first customer is not
buying a scanner; they are buying the ability to say, with a straight face and
a portable proof, "this agent changed exactly these things, under this
authority, and a named human approved the exception."

Do not promise revenue. The internal 2027 target from the strategy memo is
8–12 paying customers and $150k–$300k ARR + services, gated on 2 design
partners, 1 gateway integration, 2 independent verifiers and 1 insurer live
use. Treat it as a falsifiable plan, not a forecast.

---

## 9. 12-month sequence (from 2027-01)

| Window | Must ship | Proof it worked |
|---|---|---|
| **Now → Jan 2027** | Aegis v0 verified + Lens; Oracle v0; Probe v0; Continuum prototype; QAT skill/plugin; 2.5.1 security release; Busbar-sidecar/remote-MCP design; public spec | Fresh-clone tests; browser verification; plugin install; no overclaims |
| **Q1 2027** | Remote MCP proxy; Busbar/Bifrost evidence hook; ECC/Agent-Reach/Pane/T3 integration recipes; hosted Oracle queue pilot; independent verifier #1 | 2 design partners; 10 operator decisions; 1 external reproduction |
| **Q2 2027** | Network/message/payment/computer-use effect adapters; gVisor/microVM worker; SCITT/RFC 3161 anchor; witness pilot; AEGIS-Bench v0 | 5 design partners; 1 insurer/broker MOU; public benchmark results |
| **Q3 2027** | Quorum/role-bound Oracle + appeal; SLSA/in-toto release evidence; Kani/proptest/differential CI; crypto agility (ML-DSA hybrid); independent verifier #2 | 10 paying customers; 2 independent verifiers; 1 external audit scoped |
| **Q4 2027** | Hosted control plane; Aqaba evidence custody pilot; loss-data index; selective-disclosure/SD-JWT profile; ZK research prototype (not a product claim) | ≥ $150k ARR; insurer live use; public correction log and review |

Each gate has a kill criterion: if design partners do not convert, if no
insurer will touch the evidence, if operators cannot meet SLA, or if a
gateway bundles proof for free, re-scope rather than add features.

---

## 10. Research agenda (what would earn frontier attention)

1. **Formal semantics of effect transactions.** TLA+/Alloy model of
   begin/speculate/commit/rollback with concurrent external writers and
   crash cut-points; prove what "no unauthorized effect" means under each
   adapter. Publish the model, not a badge.
2. **AEGIS-Bench.** A benchmark of real effects with canary targets, policy
   specs, expected allow/block/ask outcomes, and a verifier. Measure escapes,
   useful work allowed, false blocks, proof size, verification time, and
   replay determinism. Include prompt-injection-to-effect tasks. This is more
   useful to frontier labs than another scanner leaderboard.
3. **Deterministic replay under OS nondeterminism.** What can be re-executed
   exactly (Wasm guests, container checkpoints, pure functions) versus what can
   only be evidence-replayed? Define the boundary and test it.
4. **Proof-carrying policy.** Can a policy verdict be proven inside a zkVM or
   verified evaluator without revealing the full effect set? Start with
   selective disclosure; do not call commitments "zero knowledge".
5. **Attested recorders.** Which TEE/remote-attestation findings actually
   survive (DDR interposers, quote forgery)? Treat attestation as an evidence
   attachment with a stated trust root, not a magic word.
6. **Human finality mechanism design.** What makes an operator network
   resistant to collusion and bribery? Quorum, stake, reputation, conflicts,
   appeals, sampling audits; run experiments and publish negative results.
7. **Inference-to-effect binding.** How can FlashProve-style model commitments
   and an effect receipt be composed without conflating them? What does
   "the committed model, under this prompt, produced an action that changed
   exactly these effects" require?

The paper outline: *"Proof-of-Effect Transactions: Recomputable Evidence for
Consequential Agent Actions"* — definition, model, implementation, security
analysis, benchmark, related work (SCITT, FlashProve, effect systems, AI
control, capability security, durable execution), limitations. The contribution
is the primitive and its evaluation, not a new blockchain.

### 10.1 Prior-art honesty and the narrower delta

The 2026 literature contains close neighbours, and a serious reviewer will find
them. We name them rather than pretend otherwise:

- **Cordon** (arXiv:2606.17573) — semantic transactions: shadow state, staged
  outward effects, delegated authority and recovery metadata before commit.
- **Atomix** (arXiv:2602.14849) — effect-gated speculative execution with
  bufferable / reversible-external / irreversible classes and per-resource
  frontiers.
- **SagaLLM** (PVLDB 2025 / arXiv:2503.11951) — sagas, checkpoints and
  compensable multi-agent plans; explicitly not strict ACID.
- **AGAC** (arXiv:2611.40914), **DelegateGuard** (arXiv:2610.16005), and
  **OSAP capability-tokens** (IETF draft) — task-scoped authority, delegation
  and attenuation.
- **SCITT RFC 9942/9943**, AI-agent receipt drafts, **AAC+OTel**, **Signed
  Decision Receipts**, **Receipt-Bound Capabilities** — receipt formats and
  transparency machinery.
- **Redwood Simulated Control Evaluations** (Oct 2026), **Ctrl-Z**, and the
  **AI-Control Games** — control-evaluation methodology.
- **agrepl** (arXiv:2607.16200) — deterministic replay for agent debugging.

Relative to that art, QAT's defensible delta is a **verified, compact
implementation of the settlement intersection**: trial → observed effect set →
deterministic policy verdict → optimistic local commit/rollback → signed
ledger proof → independent native and browser recomputation, with explicit
evidence classes and a human-finality protocol. We should claim verified
implementation, settlement semantics, measurement and independent verifier —
not "the first agent transaction architecture" and not "the first receipt
format".

The same honesty applies to language:

- **No ACID/serializability claim.** QAT does not coordinate a global
  transaction manager, does not include reads in the conflict set, and does
  not serialize concurrent agents. Say "optimistic local commit with
  precondition checks and rollback on detected failure".
- **No exactly-once claim.** External APIs need receiver-side idempotency and
  an outbox; an "unknown" outcome exists. Say "at-most-once where an
  idempotency key is enforced; best-effort compensation; durable receipt".
- **No rollback of external effects.** Sent mail, paid money and a remote
  delete may be irreversible. The honest word is *compensation*, and some
  residue can remain.
- **No new chain/consensus/token.** Interoperate with SCITT, RFC 3161,
  transparency logs and witnesses; the moat is evidence and recourse, not a
  ledger network.

### 10.2 The strongest fusions beyond v0

1. **Evidence-Carrying Effect Transactions (ETX) + AgentJepsen.** Add a formal
   settlement anomaly taxonomy (stale-effect commit, partial commit, duplicate
   external effect, unknown orphan, dirty visibility, compensation residue,
   approval TOCTOU, read staleness, receipt/effect mismatch, authority drift)
   and a fault-injection suite that crashes before/after intent, between
   external call and receipt, during concurrent writes and during rollback.
   The benchmark is the contribution as much as the feature.
2. **Proof-Carrying Evaluations (PCE).** For every policy verdict and Probe
   finding, emit a compact certificate (facts, rule trace, policy hash,
   evidence class; seed, target digest, minimized trace, canary observation)
   that an independent checker recomputes. This upgrades F2 from "recompute
   the diff and verdict" to "recompute the rule trace" for the predicates
   that support it.
3. **Evidence-Carrying Control Evaluations (ECCE).** Build a hybrid harness
   for AI-control research: effect-critical steps run in a real Aegis sandbox;
   the rest is simulated and labelled; every action, monitor decision and
   human escalation is receipted and replayable. Redwood's Simulated Control
   Evaluations explicitly leave untrusted simulators, multi-agent exploit
   chains and hybrid real/simulated environments open. This needs a partner
   (Redwood, UK AISI, academic lab) and should be framed as a collaboration,
   not a solo safety result.
4. **Effect-Mined Capabilities (EMC).** Use a trial's observed effect set to
   synthesize the narrowest reusable capability, show a human-readable consent
   diff, verify child ⊆ parent attenuation, and measure authority reduction
   against task success and false blocks. Novel-in-combination; check IAM
   policy-mining prior art before claiming novelty.
5. **Shadow-Trial Promotion (the honest “immune system”).** Probe finds a
   candidate rule; run it in shadow mode against held-out traffic; enforce a
   false-positive budget; require human approval; version and deploy; record
   every promotion and rollback. No auto-deploy, no LLM judge in the verdict,
   no "self-healing" claim.
6. **Replay-as-Oracle.** Replay a recorded trace in a deterministic harness
   and treat mismatches as evidence of unrecorded dependencies. Limit exact
   re-execution to Wasm guests or controlled Linux checkpoints; never promise
   bit-identical replay for arbitrary native Windows/macOS or model sampling.

### 10.3 Pack-hunt and multi-agent composition

Adversarial research and public “pack hunt” reporting in 2026 point at a
threat per-call gates cannot see: several agents/tools each perform a small,
apparently benign step that composes into an unauthorized outcome. Aegis v0 is
single-transaction and single-workspace. The architecture needs:

- session/transaction lineage (`parent_tx`, `session_id`, agent identity) in
  the ledger;
- a composition policy over the union of effects across a workflow, including
  aggregate limits (e.g. cumulative spend);
- duplicates and replay detection across agents;
- escalation when the composed decision exceeds the per-step policy;
- Probe scenarios that split a canary attack across agents/tools, and
  AEGIS-Bench tasks that test composition.

This is a concrete roadmap item driven by the adversarial literature, not a
rebrand. A first **composition report** is now in tree: `qat aegis compose`
verifies a set of bundles, counts only committed transactions, aggregates
effects, and applies cumulative path/byte/file/transaction/actor/duplicate
policy to their union (`docs/COMPOSITION.md`, 11 tests). It is a deterministic
report, not yet a signed proof or a live pre-action gate; lineage, signed
composition receipts, live aggregate budgets and Oracle escalation remain the
next steps.

BT6 — the independent frontier red-team collective associated with Pliny the
Liberator — states the same quality bar in its public doctrine: "Prove the
effect. Separate what the model said, what it attempted and what happened.
Check the receiving system." That is not an endorsement of QAT, and QAT has no
partnership with BT6; it is evidence that serious offensive researchers
already demand effect-level, reproducible evidence. QAT should be the neutral,
machine-verifiable layer that standard implies. See
[research/11-pliny-liberation.md](../research/11-pliny-liberation.md) for the
primary interviews, the June 2026 Fable 5 dispute and the evidence gaps.

### 10.4 From evidence of effects to evidence of claims

The June 2026 Fable 5 episode showed a second gap next to agent effects: a
disputed jailbreak claim became a public-policy event, while neither the
researcher's screenshots nor the vendor's internal review were reproducible
from a shared protocol and no neutral severity rubric existed. QAT's next
product surface can be **Trust Receipts for AI red-team claims** — a scoped,
signed bundle recording target configuration, protocol, negative controls, raw
observation digests, baseline comparison, severity *inputs* (not verdicts),
replication status and non-claims. This would not be an attack generator, CVE
authority or IETF standard; it is a way to make claims like the Fable 5
dispute settleable by scrutiny instead of press statements.

Design brief: [docs/AI_REDTEAM_EVIDENCE.md](AI_REDTEAM_EVIDENCE.md). It is
explicitly **not implemented** today; current `qat-probe` v0 covers
deterministic MCP proof-of-finding, not model-capability or jailbreak claims.

---

## 11. Anthropic-specific brief (why this is worth their attention)

Anthropic's own 2026 work points at the same gap from two directions:

- **FlashProve** makes inference more accountable by committing to a model and
  proving properties of its output. It does not produce an effect receipt for
  the tool call the model chose.
- **SCITT/agent-receipt work** makes evidence portable, but a receipt is only
  as good as the observation it encodes. Agent-receipt drafts explicitly do
  not claim the agent was correct.

An agent that can take consequential actions needs the composition:
committed model/inference (optional), bounded authority, isolated trial,
observed effects, recomputable proof, and human finality. QAT Aegis is an
open, testable implementation of that missing middle. It is complementary to
FlashProve, not competitive with it.

The public dispute around the June 2026 Fable 5 jailbreak claim is a concrete
illustration of the same evidence gap at the model/safety layer: a claim and a
vendor denial were argued through screenshots and press statements, external
observers could not reproduce either side, and there was no shared protocol for
capability gain, breadth, weaponization difficulty or discoverability. QAT
would welcome a review of both the effect-receipt model and the separate
[AI red-team claim-receipt design](AI_REDTEAM_EVIDENCE.md), including its
limits and failure modes.

The specific ask is not funding or endorsement:

- a **technical review** of the effect-receipt model and its security claims;
- a **pilot** wrapping a Claude Code / Agent SDK workflow with a QAT Aegis
  boundary and measuring safe-completion vs containment escape;
- **joint evaluation** on AEGIS-Bench and honest publication of failures;
- guidance on **inference-attestation composition** and policy semantics.

The bar is simple: if the primitive is useful, it should survive hostile
review and become a standard; if it is not, the proofs and benchmark should
show that quickly.

---

## 12. What QAT will not claim

- "Unbreakable", "zero vulnerabilities", "fully secure", "audited" without a
  named reviewer and public report.
- "Zero-knowledge" while `qat-zk` is commitment-based selective disclosure.
- "Hardware-attested" while the receipt says software Ed25519.
- "IETF standard" or "SCITT conformant" before an actual submission,
  independent implementation and review.
- "Sandbox" for a gate that only parses text.
- "Compliant", "certified", or "insured" without a licensed/authorized third
  party and counsel.
- "Proves the agent was correct." It proves what the recorder observed and
  signed; correctness is a separate question.
- "Proves a jailbreak/safety breach", "assigns a CVE/CVSS/severity", or
  "independently audits a model" — QAT can record and verify a claim's evidence
  envelope, not adjudicate the claim's truth, novelty or harm.
- "Revenue", "users", "market leader", "$X ARR" before receipts from paying
  customers exist.

The honest limits are not a weakness in the pitch. In a market where every
agent product says "trust us", a proof that states exactly what it proves and
what it does not is the differentiator.

---

## 13. References and deeper reading

- `research/01-frontier-cryptography-and-receipts.md` — FlashProve, SCITT,
  agent-receipt drafts, AP2/x402, PQ, TEEs.
- `research/02-sandbox-replay-blackbox.md` — containment, checkpoint/restore,
  deterministic replay, Atomix, gVisor/Firecracker, Windows/Linux specifics.
- `research/03-verification-and-changelog-engine.md` — proof-carrying CI,
  Kani, mutation, differential, release evidence.
- `research/04-agent-security-and-mcp-fuzzing.md` — MCP 2026-07-28, probe
  corpus, oracle hierarchy, disclosure and non-claims.
- `research/05-local-shiny-hunt.md` — unmerged local work and stale PRs.
- `research/06-strategy-and-moat.md` — recourse-grade evidence, market,
  insurance, Aqaba, pricing, falsifiers.
- `research/07-sandbagging-audit.md` — evidence audit; no deliberate sabotage
  found; real overclaims and over-caution documented.
- `research/08-aegis-redteam.md` — adversarial findings against v0.
- `research/08-aegis-redteam-remediation.md` — what was fixed, with rerun
  evidence and residual risks.
- `research/09-time-skipping-techniques.md` — cross-domain fusions.
- `research/10-repo-hunt.md` — Busbar, ECC, Decepticon, Agent-Reach, RAE,
  Pane, T3 Code, bloodshot, LiteLoaderCC, build-your-own-x.
- `research/11-pliny-liberation.md` — Pliny the Liberator, BT6/BASI, the Fable 5
  dispute, academic validation and QAT product implications.
- `research/12-maha-teardown.md` — Maha governance-envelope teardown and QAT
  delta.
- `docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md` — wire format.
- `docs/AEGIS.md` — user guide; `docs/ORACLE.md`; `docs/PROBE.md`;
  `docs/AI_REDTEAM_EVIDENCE.md`; `docs/INTEGRATIONS.md`.

**One sentence:** QAT Aegis is an open, offline-verifiable proof-of-effect
kernel for agent actions, plus the human and institutional finality needed
to make that evidence worth something.
