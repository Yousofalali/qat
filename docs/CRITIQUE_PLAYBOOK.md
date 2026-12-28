# QAT Critique Playbook — how to attack QAT honestly, and what we can actually defend

**Status:** public working document for QAT v3.0.0 (research preview, not audited) · **Updated:** 2026-12-28

**Registers win.** This is a review aid, not a claim register. Where this document and [`docs/CLAIMS.md`](CLAIMS.md), [`docs/AEGIS_CLAIMS.md`](AEGIS_CLAIMS.md), or [`ROADMAP.md`](../ROADMAP.md) disagree, the registers and the tree win. Every "shipped" statement below means code in the tree with a command, test, or receipt. Everything else is marked planned or not shipped.

> **Short version.** QAT produces signed, offline-recomputable evidence for the mediated slice it can see: MCP tool-call decisions, bounded regular-file effect transactions under OS confinement, a signed ledger, and a narrow passport range-proof prototype. It is not a sandbox for arbitrary code, not a hardware-attested system, not a general zero-knowledge system, not independently audited, and not externally anchored. Its claims are narrow by design; its roadmap is not its resume. Attack the claims first; the limits are already written down.

## 1. Shipped vs planned — the reading we stand behind

### Shipped in v3.0.0 (first-party, scope-bound)

| Plane | What is in the tree | Evidence to check |
|---|---|---|
| Decide | signed default-deny `qat-scope`; MCP stdio gate `qat proxy`; `qat-brain` T0 policy; signed ledger decisions | `crates/qat-scope`, `crates/qat-cli/src/proxy.rs`, `bench/proofbench/README.md`, `docs/FRONTIER_STACK.md` §2.1 |
| Contain & observe | Windows AppContainer + Job Object (memory ceiling); Linux Landlock + seccomp, plus privileged cgroup-scoped BPF-LSM path; measured confinement fields signed into fresh Aegis receipts; QEMU guest/netns/overlay proof layer | `cargo test -p qat-sandbox --locked`; `cargo test -p qat-aegis --locked`; `docs/KERNEL_EVIDENCE.md`; `docs/LINUX_SANDBOX_EVIDENCE.md`; `tools/qat-vm/README.md` |
| Prove — files | Aegis bounded trial, regular-file diff, policy verdict, commit/rollback, signed bundle; offline verifier; optional hash-only authorization binding; optional pinned-key EAT/CWT binding | `qat aegis demo`; `qat aegis verify examples/aegis-demo/allowed.aegis.json`; `docs/AEGIS_CLAIMS.md`; `docs/AUTH_BINDING.md`; `docs/ATTESTATION_BINDING.md` |
| Prove — predicates | `qat-passport/2`: signed Merkle commitments, fixed sibling disclosure, two-sided Bulletproofs 5.0 range proofs over Ristretto, verifier-only WASM of 379,892 bytes | `cargo test -p qat-passport`; `node tools/qat-ati/test13.mjs`; `docs/PASSPORT_ZK.md` |
| Reproduce | project-run cross-language Python kit: 170 checks, 166 passed, 0 failed, 4 skipped; 17/17 tamper rejections; 30 self-tests; ATI suite: 14 suites, 392 assertions, 192 adversarial attacks | `repro/README.md`; `repro/RESULTS.md`; `node tools/qat-ati/run-all.mjs` |
| Benchmarks | QAT Bench v0: 4/12 tasks, 5/5 trials each, one host, no baseline; ProofBench deterministic baseline: 128/128 seeded attacks contained, 6/6 benign controls allowed | `docs/BENCHMARKS.md`; `bench/proofbench/README.md` |
| Distribution | v3.0.0 release archives and checksum-verified install scripts; GitHub Packages npm launcher; metadata-only MCP Registry entry | `docs/status.json`; `README.md`; `ROADMAP.md` known limits |

### Planned / not shipped (v3.1, v4.0 and later; do not cite as capability)

- Public npmjs / PyPI / crates.io distribution and a one-command clean install on every supported OS.
- External timestamp and transparency anchoring (RFC 3161, Sigstore Rekor, SCITT), witness/checkpoint publishing, split-view detection.
- Evidence completeness and terminal outcomes: monotonic sequence numbers, explicit completeness statement, pre-execution intent record, `done | refused | failed | unknown`, optional cross-check against an independent target-system record.
- Hardware-rooted attestation: TDX / SEV-SNP / TPM 2.0 / NVIDIA quote collection and verification, vendor endorsement and TCB checks, key sealing, recorded real-hardware evidence.
- External security review with named independent reviewers; external reproduction.
- HTTP / Streamable HTTP MCP gate with stdio-equivalent receipt semantics. (A stdio-facing `qat proxy-http` for HTTP upstreams exists; it is not an HTTP server or gateway.)
- WAG-aware authorization binding with token validation, issuer/audience/expiry/replay checks and DPoP.
- Typed computer-use evidence adapter; exact-call approvals and idempotency; egress-capability records; per-workload coverage statement.
- Performance and scale evidence at 10k/100k/1M receipts; continuous fuzzing; broader policy classes; post-quantum signatures.

Full rows and "done requires" in [ROADMAP.md](../ROADMAP.md) (§ "v3.1 — every stack, externally anchored", § "v4.0 — the effect-evidence bus"). Architecture gaps in [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §8 "Do not claim yet".

## 2. Thirteen critiques, steelmanned

Each entry follows the same shape: **strongest objection → what the evidence supports → founder answer → still open → what would change our mind**.

### C1. Proof-of-effect tools merely trust the recorder

**Strongest objection.** Aegis verifies internal consistency of a record the recorder wrote. If the recorder lies about the trial, omits an effect, or runs the action outside the trial, a valid receipt attests a false history. A signature and a hash chain make the lie durable, not impossible.

**What the evidence supports.** Aegis diffs regular-file content in a trial copy and signs before/after roots, effects, policy and commit in an Ed25519-signed ledger; the verifier recomputes those checks offline (`qat aegis verify`, `cargo test -p qat-aegis --locked`). Recorder trust is explicit: [docs/AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) says "Recorder is trusted; `enforced` is reported by the sandbox, not attested", and [docs/KERNEL_EVIDENCE.md](KERNEL_EVIDENCE.md) calls the confinement fields "the recorder's signed copy of the sandbox report for this child". Our own red team found four critical Windows issues in the first build (an ancestor/junction swap, hidden NTFS alternate streams, an over-broad program-directory grant, and a QAT home inside the workspace leaking the signing key); they were fixed and regression scripts published, while the Linux/macOS commit race and metadata still remain open ([research/08-aegis-redteam.md](../research/08-aegis-redteam.md), [README.md](../README.md) "What QAT does not prove").

**Founder answer.** "Yes: Aegis is tamper-evident evidence of what the recorder observed for one bounded command, not ground truth about the machine. It makes the record hard to change after the fact and independently recomputable. If your threat model includes a compromised host or a dishonest recorder, Aegis alone is not enough; you need an independent observer or a hardware root — both on the roadmap, neither shipped."

**Still open.** Recorder/host compromise; omitted or out-of-trial effects; file metadata, owners, ACLs, xattrs, alternate data streams; non-Windows commit race.

**What would change our mind.** A bundle that `qat aegis verify` accepts while claiming a false or omitted effect, supplied with exact bytes, command, and a benign control that still verifies. Or a dual-sided / independent-observer receipt design that passes adversarial tests.

### C2. QAT is not a sandbox

**Strongest objection.** QAT sits in front of MCP `tools/call` JSON-RPC. An agent can use its built-in shell, direct HTTP, another client, or a server's own subprocesses and never touch the gate. `qat-sandbox` confines only children QAT starts; Windows ring0 is advisory. Selling this as containment is misleading.

**What the evidence supports.** [README.md](../README.md) says the gate covers routed calls only and is "not a sandbox for arbitrary code"; [ROADMAP.md](../ROADMAP.md) lists "Not an arbitrary-code sandbox" under known limits. When QAT does launch a child, `qat-sandbox` applies real OS confinement on supported backends and sets `enforced` only when a backend was applied to that child and the parent verified it ([docs/SANDBOX.md](SANDBOX.md)). Measured confinement fields are signed into fresh Aegis receipts. ProofBench's 128/128 contained and 6/6 benign controls is explicitly a deterministic stdio JSON-RPC policy baseline, not a frontier model, not syscall-level interception, and not a kernel sandbox ([bench/proofbench/README.md](../bench/proofbench/README.md)).

**Founder answer.** "Correct — QAT is a gate and evidence layer for mediated actions, not a containment boundary for arbitrary code. Inside `qat-sandbox` or `qat aegis`, confinement is real on the tested backends. Put QAT inside a real sandbox or harness; do not use it instead of one."

**Still open.** Anything outside routed paths is invisible; Windows `denial_reporting=false`; unprivileged Linux Landlock cannot filter TCP by destination IP; no macOS sandbox backend (`--confine required` refuses); no complete runtime ledger.

**What would change our mind.** A call that QAT claims to mediate reaching the server without a recorded decision, or a documented confined-child escape on a supported host, with exact reproduction and a benign control. Independent review of each sandbox backend.

### C3. A signed receipt can be valid yet record an action nobody intended (signed-but-wrong)

**Strongest objection.** Signatures authenticate bytes, not intent. A prompt-injected agent can choose arguments; the recorder signs `actor: <free text>`, command, files. The optional authorization binding is a hash of a blob with unverified `action_id` / `issuer`, and no human approval is bound to the exact call. A verifier cannot distinguish "the principal asked for this" from "the agent did this and got a receipt".

**What the evidence supports.** Aegis binds `actor` as a free-text label, not an authenticated identity; [docs/AUTH_BINDING.md](AUTH_BINDING.md) describes the optional `authorization` field as a hash commitment, not token validation or an authorization decision, and notes `action_id` / `issuer` are unverified metadata ([docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §1.1). A signed escalation path exists (`qat-oracle`, 47 checks), and a k-of-n `qat-quorum` certificate can gate high-risk calls in the stdio proxy; both are local primitives without HSM, trusted time, or a default exact-call intent binding ([docs/AEGIS_CLAIMS.md](AEGIS_CLAIMS.md); [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §3). Exact-call approval is a v3.1 plan.

**Founder answer.** "A QAT receipt proves the recorder key signed a specific record of a mediated action and its observed effects. It does not prove a human intended, understood, or approved the action. Bind exact-call approval and an intent artifact if that is your question; today we ship only an optional digest commitment and signed-escalation primitives, not consent."

**Still open.** Intent binding; exact-call approval bound to argument digest, target state, expiry and single use; authenticated agent/build identity; token/issuer validation; mandatory binding. Live gap: [ROADMAP.md](../ROADMAP.md) v3.1 rows "Evidence completeness and terminal outcomes" and "Exact-call approvals and idempotency"; design draft [docs/EXACT_CALL_APPROVAL.md](EXACT_CALL_APPROVAL.md).

**What would change our mind.** A verifier or runtime that accepts a receipt as "approved by human X for action Y" when the approval was absent or for a different argument or target; or a verified exact-call approval artifact with replay and argument-swap tests.

### C4. Local file-diff evidence does not cover remote messages, browser, or computer-use effects

**Strongest objection.** Consequential agent actions are often emails, chat messages, API calls, payments, or clicks. Aegis diffs regular files in a trial copy; network calls, process effects, message sends, payments and screen actions are not typed effects. Those can happen outside the observed surface, or produce no receipt at all, while the file record looks clean.

**What the evidence supports.** [README.md](../README.md) says Aegis observes regular-file contents only — "not network calls, process trees, messages, payments or screen actions" — and metadata, ACLs, xattrs and alternate streams are outside the effect list and rollback. The [Aegis guide](AEGIS.md) §6 says these unobserved effects "can happen outside the observed surface unless the OS sandbox denies them"; the default trial is confined (`--confine required`), but the receipt still types only file effects. [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §2.2 says QAT has no complete tool/syscall ledger, no egress control, and no runtime-wide coverage. [docs/FRONTIER_SIGNALS_2027.md](FRONTIER_SIGNALS_2027.md) §5 lists typed computer-use effect evidence as a gap.

**Founder answer.** "Yes. Aegis is a file-effect proof transaction, not a universal effect bus. If the consequence is a sent message, a payment, or a browser state change, we do not currently issue a typed receipt for it. A typed computer-use adapter and egress-capability records are v3.1 work; neither is shipped."

**Still open.** Typed remote/message/payment/database/browser/GUI effects; observation-bound action receipts; uncertain-outcome reconciliation for timeouts; per-workload coverage statements. Live gap: [ROADMAP.md](../ROADMAP.md) v3.1 "Computer-use evidence adapter", P2 "Egress-capability evidence" and "Per-workload coverage statement"; draft [docs/REMOTE_EFFECT_EVIDENCE.md](REMOTE_EFFECT_EVIDENCE.md).

**What would change our mind.** A remote or computer-use effect that Aegis claims to prove today; or an adapter that passes observation-identity, stale-observation, uncertain-outcome and exact-call negative tests on a real harness.

### C5. Attestation is pinned-key, not hardware TEE

**Strongest objection.** "Attestation binding" sounds hardware-rooted. In fact `qat-attest` verifies a COSE token under a pinned software key: no TDX/SEV-SNP/TPM/NVIDIA quote, no vendor endorsement chain, no proof the measurement ran. A software attester can sign any claims.

**What the evidence supports.** `qat-attest` appraises COSE_Sign1 ES256/EdDSA CWT/EAT tokens under a caller-pinned key, checking RFC 9711 `dbgstat`, nonce, measurement, subject digest and time; Aegis binds it to a 32-byte pre-execution digest over before-root, policy, operation and workspace ([docs/EAT_ATTESTATION.md](EAT_ATTESTATION.md); [docs/ATTESTATION_BINDING.md](ATTESTATION_BINDING.md)). Evidence includes 17 appraisal tests plus 1 CLI test and 4 Aegis binding integration tests ([docs/status.json](status.json)). Fixtures are explicitly software test attesters, "NOT HARDWARE TEE" ([docs/EAT_ATTESTATION.md](EAT_ATTESTATION.md) § "Tests and fixtures"). Both docs state that the key may be a software key that can sign any claim.

**Founder answer.** "We call it pinned-key EAT/CWT appraisal bound to a pre-execution context, not hardware attestation. It proves the pinned key signed the exact token, its claims matched our policy, and its subject digest commits to the Aegis context. It does not prove the key is hardware-bound, that a TEE quote was verified, or that the measured code ran. Real quote collection and vendor-chain verification are roadmap."

**Still open.** Hardware quote parsers and reference values; vendor endorsement, TCB and revocation checks; key sealing; trusted time; replay window; hardware-bound keys.

**What would change our mind.** A software-key fixture accepted as hardware evidence by any surface (a bug we would fix), or a real-hardware quote-verification path tested against a known-bad TCB or vendor-chain vector and independently reviewed.

### C6. ZK is numeric-range only

**Strongest objection.** "Real zero-knowledge passport" invites comparison to anonymous credentials or general policy proofs. It proves `min <= value <= max` with two Bulletproofs over one committed attribute; presentations reveal issuer, root, attribute path, commitment, bounds and bits, and are linkable. The issuer-allowed window is not cryptographically enforced by the verifier. Legacy `qat-zk` is not ZK at all.

**What the evidence supports.** [docs/PASSPORT_ZK.md](PASSPORT_ZK.md) specifies `qat-passport/2`: signed Merkle commitments, fixed sibling-path selective disclosure, two-sided Bulletproofs 5.0 range proofs over Ristretto, a verifier-only WASM build of 379,892 bytes, 19 Rust tests and 228 Node assertions. §8 of the same doc says: range predicates only; not a zkVM or general circuit; the issuer-allowed window is not checked by the verifier, so compliance bounds must be pinned out of band; no revocation, status list or holder binding; presentations are linkable; software prototype, not audited. `zero_knowledge: true` is reported only when a range-only presentation with no plaintext disclosures passes every check. Legacy `qat-zk` remains commitment selective disclosure with `zero_knowledge: false` ([docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §3).

**Founder answer.** "The scope is exact: Bulletproofs range predicates plus Merkle selective disclosure. It is real cryptography, not a general ZK system, and it is not anonymous — presentations are linkable, bounds must be pinned out of band, and there is no revocation. Legacy commitment disclosure stays labelled `zero_knowledge: false`."

**Still open.** Proof of the issuer-allowed window; revocation; unlinkable credentials; arbitrary policy circuits; holder binding; independent cryptographic review; production key management.

**What would change our mind.** A false range statement accepted by the native or WASM verifier, a value or blinding leak from a ZK-only presentation, or a cross-context proof replay, with bytes and command. An independent cryptographic review is the largest missing artifact in this row.

### C7. Python repro is same-project and skips ZK checks

**Strongest objection.** "Independent reproduction" is written and run by the same project: same authors, same threat model, same repo. It also skips four Bulletproof ZK subchecks, so the ZK portion is not independently verified at all. The word "independent" is doing marketing work.

**What the evidence supports.** [repro/README.md](../repro/README.md) separates three classes: independent Python checks (reimplemented from public formats; never calls the Rust verifier for those decisions), first-party cross-checks (Rust verifier and Node ATI, excluded from totals), and verifier self-tests (30). [repro/RESULTS.md](../repro/RESULTS.md) records 170 checks — 166 passed, 0 failed, 4 skipped — and 17/17 tamper rejections; the 4 skips are Bulletproof-only subchecks in the passport section (39/43 passed) delegated to the browser/WASM verifier. [README.md](../README.md) states the kit is "maintained in the same project — it is not an external audit or third-party validation". The recorded run is scoped to one Windows host and the recorded binary hash (`repro/RESULTS.md`).

**Founder answer.** "It is a separate-language reimplementation maintained by the same project — cross-language, not third-party. It discloses the four Bulletproof skips and names the WASM verifier that covers them. We do not count it as an audit; external reproduction is still missing and on the roadmap."

**Still open.** External party writing or rerunning an independent verifier; clean-room and clean-tag reproduction; Python parity for Bulletproofs and Pedersen openings; independent cryptographic review.

**What would change our mind.** A third-party verifier or reproduction report (named external maintainer, clean checkout, conformance vectors plus adversarial fixtures). Also any parity bug where Python and Rust/WASM disagree on a clean fixture.

### C8. Benchmark and evidence are self-run, not third-party audited

**Strongest objection.** Every number is first-party. QAT Bench v0 ran 4 of 12 tasks, n=5, one host, no baseline. ProofBench's baseline is QAT's own deterministic policy; no model has run. AEGIS-Bench and the 25-case attack range are self-run. An internal red team is not external audit. "Evidence" here means "the vendor tested itself".

**What the evidence supports.** [docs/BENCHMARKS.md](BENCHMARKS.md) labels every result L1, scoped to one host, one runner, n=5 and recorded commit/binary, with no baseline; QB-01..QB-04 pass, QB-07 is BLOCKED, seven tasks are `not_run`. [bench/proofbench/README.md](../bench/proofbench/README.md) records 128/128 seeded attacks contained and 6/6 benign controls allowed, explicitly "deterministic policy baseline (not a frontier model)", no model run, one honest row. [docs/AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) describes AEGIS-Bench v0 (11/11 local scenarios) and the 25-case tamper range (25 rejected, valid control accepted) as self-measurements. [docs/status.json](status.json) records `external_audit: false`, `independent_reproduction: false`, `peer_review: false`, and evidence level L1; v3.0.0 GitHub build-provenance and SBOM attestations cover artifacts, not a product audit and not an SLSA level claim.

**Founder answer.** "Yes — all current evidence is first-party and labelled L1, scoped to the recorded host, suite and binary. It is reproducible and open to falsification, not an audit. For a regulated or high-stakes decision, commission an external review and run the reproduction yourself; nothing here replaces that."

**Still open.** External security audit; third-party reproduction; external benchmark entrants and baseline; peer review; named independent verifier.

**What would change our mind.** A named third party reproduces the results, or reports a discrepancy; an external audit publishes scope, findings, fixes and residual risk; a non-QAT evaluator verifies a model-backed ProofBench entry.

### C9. Windows ring0 is advisory, and the Linux evidence is one host

**Strongest objection.** "Signed kernel evidence" papers over the reality: on Windows `qat-ring0` is advisory (`enforced=false`), the Linux ring0 runtime is unverified, and the Linux Landlock/seccomp/BPF-LSM result is one CI runner, one kernel version, one commit. There is no multi-host matrix, no hostile-kernel model, and no independent rerun.

**What the evidence supports.** [docs/THREAT_MODEL.md](THREAT_MODEL.md) T-15 and [docs/SANDBOX.md](SANDBOX.md) say Windows ring0 decisions are `enforced=false` / `backend="advisory"`, and Linux ring0 runtime is `UNVERIFIED` (the doctor probe always reports `linux_ring0.status = UNVERIFIED`). The shipped Linux evidence is for `qat-sandbox` backends: on Ubuntu 24.04 kernel `7.0.0-1018-aws` (Landlock ABI 8, active `bpf` LSM, cgroup2), 5/5 unprivileged Landlock + seccomp tests and 1/1 privileged cgroup-scoped BPF-LSM test passed, with logs, kernel facts and sha256 hashes in [docs/LINUX_SANDBOX_EVIDENCE.md](LINUX_SANDBOX_EVIDENCE.md) and its artifact copy. That document also states the limits: not Windows AppContainer, not a hardened hostile-kernel model, not remote attestation, not full syscall/network completeness; the first failed CI attempt is retained. The Windows AppContainer/Job Object path has its own 17-test suite including an over-ceiling allocation test ([docs/AEGIS_CLAIMS.md](AEGIS_CLAIMS.md); `cargo test -p qat-sandbox --locked`).

**Founder answer.** "We do not claim kernel enforcement on Windows, and Linux ring0 runtime is unverified. What we claim is narrow: on one recorded Ubuntu 24.04 kernel, `qat-sandbox` installed and enforced Landlock ABI 8 + seccomp (5/5) and a privileged cgroup-scoped BPF-LSM path (1/1), with hashed logs; on Windows the AppContainer/Job Object path passes its own suite. Generalising past those hosts is future work."

**Still open.** Multi-kernel/multi-host matrix; Linux ring0 runtime; a Windows enforcement path; hostile-kernel threat model; independent rerun; cloud/container variation; honest skip behaviour when kernel features are absent.

**What would change our mind.** An independent rerun on different hosts and kernels with the same results; a documented denial that fails to enforce on a claimed supported host; or an honest failure matrix showing where the backends stop working.

### C10. No external anchoring, transparency, or witness

**Strongest objection.** Signed receipts are still a single local key. The recorder can rewrite history and re-sign it. A verifier cannot distinguish a fresh receipt from a replayed one, cannot detect split-view, and cannot prove a checkpoint existed at a given time. Without a TSA, transparency log or independent witness, "offline-verifiable" only means "internally consistent".

**What the evidence supports.** [README.md](../README.md) says "no external transparency anchor is claimed yet", that without `--public-key` a proof is self-consistent under its embedded key, and that whoever controls the recorder key can re-sign a rewritten local history. [ROADMAP.md](../ROADMAP.md) lists external timestamp/transparency anchoring and witness/checkpoint publishing as v3.1 P0 items marked `Planned · not claimed`. [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §3 notes a local `qat-witness` crate exists (C2SP add-checkpoint, RFC 6962 consistency proof) but is not a public network, not registered, and not in the default path. [docs/status.json](status.json) records `external_anchor: false` for the release-evidence bundle.

**Founder answer.** "You are right: pinning a key answers 'who signed', not 'when' or 'was this the only history'. Today a checkpointer you control can equivocate. We ship pinned-key verification and a local witness crate, not a public transparency service. Anchoring and independent witnesses are roadmap."

**Still open.** Public transparency logs; RFC 3161 timestamps; witness quorum and cosignatures; split-view detection; offline inclusion and consistency proofs; key rotation/revocation distribution.

**What would change our mind.** An anchor path with offline fail-closed verification tests, an independent witness that catches a split view, and a reproduction run that verifies the anchor without trusting the operator. Until then, treat claims of external immutability as unsupported.

### C11. Distribution is partial

**Strongest objection.** Evidence infrastructure you cannot install is not infrastructure. There are no public npmjs, PyPI or crates.io packages; the MCP Registry entry is metadata-only; the npm launcher requires a GitHub token. Adoption language outruns packaging.

**What the evidence supports.** [ROADMAP.md](../ROADMAP.md) known limits: "Distribution is partial. Release archives and GitHub Packages paths exist; public npmjs, PyPI and crates.io publication is not yet a shipped claim." [docs/status.json](status.json) records the v3.0.0 release with 11 assets; GitHub Packages `@yousofalali/qat-proxy` 3.0.0 (installation requires a GitHub token); an MCP Registry entry that is metadata-only with no hosted endpoint and no packages. [README.md](../README.md) shows the checksum-verified `install.sh` / `install.ps1` from the pinned release. The Linux CLI is built and smoke-tested in CI; Windows 11 x64 is the verified host ([README.md](../README.md) status section).

**Founder answer.** "Today: release archives and install scripts, plus a GitHub Packages launcher that needs a GitHub token. Public npmjs/PyPI/crates.io packaging and a one-command clean install on every supported OS are not shipped. That is a v3.1 exit criterion, not a current claim."

**Still open.** Public registries; one-command verifier install; signed installers; clean-VM install tests; registry package metadata instead of a metadata-only entry.

**What would change our mind.** A clean VM/container install from a public registry with no source build and no GitHub token, passing demo and verify, with package hashes matching the release.

### C12. Completeness cannot be proven by a hash chain alone

**Strongest objection.** A chain proves consistency of what is present. A recorder can omit an action, truncate the tail, or fork the log; a timeout can leave an outcome unknown. A verifier cannot tell whether one action or a million happened. Hashing does not prove absence.

**What the evidence supports.** [ROADMAP.md](../ROADMAP.md) states "A hash chain alone must never be presented as proof the log is complete" and lists completeness/terminal outcomes as planned v3.1 work: monotonic sequence numbers and an explicit completeness statement, a pre-execution intent record, terminal `done | refused | failed | unknown` for ambiguous timeouts, and an optional cross-check against an independent target-system record. [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §1.3 and §7 say log completeness needs host-level mediation, a trusted component, or an independent witness, and that a hash chain alone does not prove absence. The Aegis draft §12.4 "Coverage and completeness are not proven" ([docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md)) says a gapless chain proves consistency of the records present, not completeness of the ledger or of the agent's actions. [docs/AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) says a proof covers what was written to the ledger, not completeness.

**Founder answer.** "Right — the chain gives integrity of the recorded slice, not completeness of the run. QAT receipts say 'the recorder observed these effects on the mediated path', not 'these were all the effects'. Completeness needs an explicit coverage statement, sequence and terminal-outcome semantics, a trusted mediator or dual-sided record, and a witness; those are roadmap, not claims."

**Still open.** Monotonic sequence plus explicit completeness statement; terminal `unknown`; pre-execution intent record; dual-sided or independent target-system cross-check; dropped-call detection; witness.

**What would change our mind.** A verifier test that flags omitted, truncated or dropped calls and ambiguous timeouts using the planned sequence/completeness fields, plus an independent witness or target-system record that exposes a missing call.

### C13. Roadmap language is not shipped capability

**Strongest objection.** The docs mix present and future tense: "every stack, externally anchored", "effect-evidence bus", hardware TEE, DPoP/WAG binding, computer-use receipts, witness networks. Readers will assume these exist. A roadmap is not evidence, and ambitious framing erodes trust in the claims that are real.

**What the evidence supports.** [ROADMAP.md](../ROADMAP.md) opens with the rule: an item is shipped only when it is in the tree with a command, test, or other receipt; everything else is "planned · not claimed"; no dates are promised. Every v3.1 row is marked `Planned · not claimed`; v4.0 is "design targets, not promises". [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) labels itself a working design agenda and has a "Do not claim yet" section. [docs/FRONTIER_SIGNALS_2027.md](FRONTIER_SIGNALS_2027.md) is explicitly public-source analysis, not QAT measurements. This playbook's §1 is the reading we will defend.

**Founder answer.** "Agreed. Our rule is: if it is not in the tree with a command, test, or receipt, it is planned, not claimed. v3.1 and v4.0 carry no dates and no capability claim. If any sentence in our docs reads as shipped without that evidence, send us the sentence and we will correct it."

**Still open.** Docs drift is a real maintenance risk across many pages, and claim discipline is only partly automated; reviewers should prefer the claim registers and this shipped/planned table over promotional pages.

**What would change our mind.** A specific public sentence that asserts a planned capability without a command or receipt — we will fix the sentence or the evidence. A release where this playbook's shipped list is wrong against the tag would falsify this document.

## 3. What we will never claim

- "audited", "independently audited", "production-ready", "enterprise-ready", "certified", or standards conformance (MCP, A2A, AG-UI, SCITT, IETF, SLSA) or an "SLSA level".
- "sandbox", "contains arbitrary code", "blocks every path", "no bypass", or "sandbox-escape proof".
- "hardware-attested", "TEE-attested", "hardware-rooted", or "measured boot" for pinned-key EAT appraisal or software-signed receipts.
- "fully zero-knowledge", "anonymous credentials", "arbitrary policy proven in ZK", or that legacy `qat-zk` is zero-knowledge.
- "independent reproduction" or "third-party validation" for the same-project Python kit, Node ATI suite, Rust or WASM verifiers.
- "proves intent", "proves consent", "human-approved", or "authorization validated" for a receipt; the optional authorization field is a hash commitment.
- "complete", "completeness", "every action", "every boundary violation", "all agent effects covered", or "nothing happened outside the receipt".
- "proves the model was honest/safe/aligned", "prompt-injection proof", or "tamper-proof".
- "externally anchored", "transparency-logged", "witnessed", "fresh", or "non-equivocating" in the default path.
- "hardware enforcement on Windows", "Linux ring0 verified", or "kernel sandbox" for `qat-ring0`.
- "unhackable", "unbreakable", "best", "#1", "first", "only", "fastest", "secure", "zero-trust", "air-gapped", "quantum-safe", or "post-quantum".
- Any roadmap item (v3.1 or v4.0) in the present tense until code plus command, test or receipt exists.

## 4. Ten adversarial questions for any agent-evidence vendor

1. **Coverage:** Which exact channels did this run mediate, and which were open or unobserved? Show the run's coverage declaration, not a product brochure.
2. **Key custody and equivocation:** Who holds the signing key? Can the recorder rewrite history and re-sign? What external timestamp, transparency log or independent witness makes that detectable?
3. **Completeness:** How does the verifier detect an omitted, dropped or truncated action? What does the receipt say for an ambiguous timeout — `unknown`, or silence?
4. **Intent and approval:** Does the receipt bind a human or principal's approval to the exact call, arguments, target state, expiry and single use? Where is the approval artifact verified?
5. **Effect classes:** Show one end-to-end receipt each for a file change, an email/chat/API call, a payment, and a GUI/browser action. If any is untyped, say so.
6. **Attestation root:** Is the attestation hardware-rooted (quote, vendor chain, TCB freshness, key sealing) or a pinned software key? Who verifies the quote, and how is replay prevented?
7. **Independent recomputation:** Which verifier was written outside your project, and where is its parity report on your vectors and tamper cases?
8. **Benchmark rigour:** What baseline ran, on how many hosts, with what n, run by whom? Is the attacker adaptive? Where are false positives and utility?
9. **Failure behaviour:** When the ledger, sandbox or verifier is unavailable, does mediation fail closed or continue unrecorded? Show the test.
10. **Privacy and lifecycle:** What is stored raw versus hashed, how does redaction work, and are redaction events signed? What happens on key rotation, revocation and retention expiry?

## 5. A rubric frontier graders can reuse

Score each dimension 0–3 from the vendor's artifacts, not its adjectives. Self-attestation caps at 1; a 3 requires independent evidence.

| Dimension | 0 — assertion | 1 — self-run / narrow | 2 — strong first-party, externally checkable | 3 — independently established |
|---|---|---|---|---|
| Claim precision | roadmap or unqualified claims | shipped list, some drift | claims mapped to artifacts and limits | externally checked claim register |
| Reproducibility | screenshots only | commands and raw logs from vendor host | clean checkout, hashes, pinned toolchain | third party reruns and matches |
| Coverage honesty | implies all actions | names covered surface; others not discussed | explicit coverage statement plus unobserved channels | independent workload-coverage audit |
| Recorder trust | "tamper-proof" | states recorder trusted, pins keys | dual-sided/observer or hardware-root design tested | independent observer or hardware-verified recorder |
| Completeness | "hash chain proves all" | states not completeness | sequence/terminal-outcome semantics and witness design tested | external witness or target-system cross-check deployed |
| Intent binding | signed equals approved | hash commitment disclosed | exact-call, single-use, state-bound approval verified | independent approval verification and replay tests |
| Effect coverage | claims all effects | file-only disclosed | typed non-file adapters with negative tests | multiple effect classes independently tested |
| Attestation | "TEE/hardware" | pinned key disclosed | real quote, vendor chain and TCB tested | independent hardware/TCB evaluation |
| Independence and audit | "independent" same team | self-measurement disclosed | external verifier implementation | named external audit and reproduction |
| Benchmark rigour | no baseline or adversarial data | seeded corpus, defined baseline, FPs and utility | adaptive attacker, multiple hosts, preregistered | external entrants, independent run, reproducible |

Applied to QAT v3.0.0, this rubric yields low scores on independence, anchoring, completeness, intent binding and non-file effects. The evidence pages linked in §1 and §2 say the same; we accept those low scores rather than fill them with prose.

## 6. The two live reviewer gaps: intent binding and remote effects

The two questions that most reliably separate a QAT receipt from the claim a reviewer wants to test are intent and remote effects. **Intent binding:** a signed receipt proves a record of a mediated action exists, not that a person or principal intended that exact action; `actor` is a free-text label, and the optional authorization binding is a hash commitment with unverified metadata ([docs/AUTH_BINDING.md](AUTH_BINDING.md); [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §1). The public plan sits in [ROADMAP.md](../ROADMAP.md) — section "Known limits — still true at v3.0.0", and the v3.1 rows "Evidence completeness and terminal outcomes" (pre-execution intent record; terminal outcome enum) and "Exact-call approvals and idempotency" (one exact action, argument digest, target state, expiry, single use). The proposed design is the draft [docs/EXACT_CALL_APPROVAL.md](EXACT_CALL_APPROVAL.md). **Remote effects:** Aegis diffs regular-file content in a trial copy only; messages, browser state, computer-use, payments and network effects are not typed effects ([README.md](../README.md) "What QAT does not prove"; [docs/FRONTIER_STACK.md](FRONTIER_STACK.md) §2.2). The plan sits in [ROADMAP.md](../ROADMAP.md) v3.1 row "Computer-use evidence adapter" (observation identity and version, in-flight record before dispatch, uncertain-outcome reconciliation, exact-call approval binding, evidence-gated completion) and P2 "Egress-capability evidence" / "Per-workload coverage statement"; the proposed design is the draft [docs/REMOTE_EFFECT_EVIDENCE.md](REMOTE_EFFECT_EVIDENCE.md). Both drafts are relative links in this tree; until their artifacts are implemented and tested, both remain planned, not shipped. They are the two places a reviewer should aim next.

## 7. Reproduce, then try to break it

From the repository root unless noted (build the CLI first; see [docs/QUICKSTART.md](QUICKSTART.md) and [docs/INSTALL.md](INSTALL.md)):

```bash
cargo test -p qat-aegis --locked
cargo test -p qat-sandbox --locked
cargo test -p qat-attest
cargo test -p qat-passport
node tools/qat-ati/run-all.mjs
node tools/qat-ati/test13.mjs
node tests/aegis_browser.mjs
qat aegis demo
qat aegis verify examples/aegis-demo/allowed.aegis.json
qat proof verify examples/aegis-demo/allowed.qat-proof
python repro/verify.py --all        # after installing repro/requirements.txt in a venv
python repro/scorecard.py
python bench/proofbench/runner.py --dry-run
cd python && uv run python -m qat_bench verify ../bench/results/qat-bench-v0/reproduce-windows-latest-f67292cdab88
```

Read the raw artifacts before believing a summary: [repro/RESULTS.md](../repro/RESULTS.md), [bench/proofbench/RESULTS.json](../bench/proofbench/RESULTS.json), [docs/release-evidence/linux-sandbox-5a4f039/](release-evidence/linux-sandbox-5a4f039/), and [docs/status.json](status.json). If a command fails on your host, that is data: report OS, kernel, commit, exact command, and output.

If you can make a forged or mutated receipt verify, escape a confined child, bypass the gate while benign controls still pass, make two verifier implementations disagree on a clean fixture, or get a range proof accepted outside its statement, open an issue with exact bytes, command, and observed versus expected result. That is the strongest contribution to this project. Passing tests here is not a proof of security; it is the current evidence boundary.

## 8. Policy adequacy, value constraints, and surviving mutants (reviewer addition)

Public reviewer **u/Internal-Spread3467** (2026-12-28) sharpened the intent gap into two separate problems: binding a human-approved spec, and the spec being too weak to constrain the change that matters. A path-only rule can accept `timeout=30 → 300` because the file path is allowed and the edit fits the byte budget; the verdict is cryptographically sound and semantically vacuous for that intent.

Current `qat-aegis.policy/1` scope (verified against `docs/AEGIS.md` §4 and `crates/qat-aegis/src/policy.rs`): path allow/deny globs, delete permission, aggregate changed-file and changed-byte ceilings, workspace size/copy exclusions, child-process creation, and commit-on-success/timeout conditions. **It does not parse file contents or enforce field-value ranges.** Presence of opt-in preview bytes is not a policy predicate. Aegis's rollback/diff evidence applies to the local regular-file trial copy; it does not exist for egress such as a sent email or remote API write.

The reviewer proposed measuring policy adequacy by mutation testing: take an admissible change, mutate it, and re-run the policy; a receipt could carry the surviving-mutant report alongside the verdict. This is not shipped. It is a useful falsifiable direction:

1. Define typed action mutants for a bounded task (path-only, field rename, numeric value outside intended range, recipient swap, amount/ceiling change, deletion, encoding variant).
2. Report `killed / total` and list **surviving mutants** with the policy snapshot digest; never present mutants as a proof of intent.
3. Treat the 17/17 receipt-tamper checks as integrity/parity evidence only; they say nothing about whether a policy constrains the semantic change. Policy adequacy is a separate axis.
4. For files, a rule that provably catches the relevant mutants can block before commit. For egress, no trial copy exists; layers outside the model must do more work: exact-call approval, capability-scoped egress credentials, recipient/amount ceilings, provider-side limits, idempotency, independent read-back, and compensating actions. None proves meaning.

**Follow-up (2026-12-28): failure boundaries that must become vectors.** u/nuyioff added three sharper attacks on the remote-effect draft, now recorded as C13–C15 in `REMOTE_EFFECT_EVIDENCE.md`: (1) an approval is consumed at the first dispatch attempt even when the outcome is `unknown`; retry requires fresh approval; (2) existence plus a content match does not prove this dispatch caused the state — a server-supplied causal anchor is required before `done`, otherwise `effect_observed_unattributed`/`unknown`; (3) a permissive policy must not upgrade observer-asserted freshness into an unqualified `done` for irreversible effects — the verdict carries its freshness basis. Separately, u/Annual-Mastodon-9225 pressed the same integrity-vs-policy-adequacy distinction in Arabic on r/JordanDev; the answer reiterates that 17/17 tamper checks cover receipt integrity, not semantic policy sufficiency, and that value-mutation tests remain an acknowledged gap.

**Reviewer acknowledgment.** Thanks to u/Resident-Log-4754 (signed scope vs intended action; plain-language bound approval view), u/nuyioff/Toi (seven failure-mode conformance cases plus retry/causation/freshness follow-up), u/Internal-Spread3467 (vacuous conformance, surviving mutants, egress-first), and u/Annual-Mastodon-9225 (Arabic-language policy-adequacy review). Their public critiques improved these drafts; acknowledgment is not an endorsement.
