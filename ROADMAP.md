# QAT roadmap — from proof-of-effect receipts to trust infrastructure for agents

**Current release:** v3.0.0 — the ATI evidence upgrade · **Next:** v3.1 — every stack, externally anchored · **North star:** v4.0 — the effect-evidence bus  
**Maintainer:** Yousof Al-Ali Al-Malkawi · **STEADYWRK** · [qat.steadywrk.app](https://qat.steadywrk.app)

> **Intent is a claim. Effect is evidence.**
>
> QAT is being built as the layer an agent's action can be handed to when someone else — an auditor, a customer, a regulator, a court, or tomorrow's version of yourself — must be able to check what actually happened without trusting the operator.

This is the public plan. An item is **shipped** only when it is in the tree with a command, test, or other receipt. Everything else is **planned · not claimed**. No dates are promised. Release facts live in [CHANGELOG.md](CHANGELOG.md); quantitative claims live in [docs/CLAIMS.md](docs/CLAIMS.md) and [docs/AEGIS_CLAIMS.md](docs/AEGIS_CLAIMS.md); architecture gaps live in [docs/FRONTIER_STACK.md](docs/FRONTIER_STACK.md).

---

## Where QAT is now — v3.0.0

QAT is a local, offline-verifiable evidence system for mediated agent actions. It decides before a tool call, records the decision in a signed hash-chained ledger, can confine execution with OS-enforced backends, reconciles real effects against policy, and emits receipts that independent code can recompute.

**The four planes**

| Plane | What it answers | Shipped surface |
|---|---|---|
| **Decide** | May this action run? | Default-deny `qat-scope`, MCP stdio firewall (`qat proxy`), `qat-brain` T0 policy, `qat wargame` adversarial corpus, signed scope tokens |
| **Contain & observe** | What was allowed to happen, under what confinement? | Windows AppContainer + Job Object with memory ceilings; Linux Landlock + seccomp + cgroup-scoped BPF-LSM; measured confinement fields signed inside Aegis receipts; QEMU guest + network namespace + qcow2 overlay proof layer |
| **Prove** | What changed, and can a stranger check it? | Aegis proof-of-effect transactions (real-effect diff, commit/rollback, signed receipt), `.qat-proof`, EAT/CWT appraiser and execution binding, Bulletproofs ZK numeric-range passports, verifier-only WASM |
| **Reproduce** | Does a separate-language project implementation agree? | Cross-language reproduction kit (project-run, `repro/`) re-implementing Aegis/Sijill/EAT/Passport-Merkle/VM receipt checks; tamper suite; verifier self-tests |

### What v3.0.0 added (shipped, with evidence)

| Capability | Status | Evidence in tree |
|---|---|---|
| Signed measured kernel confinement in Aegis receipts | **Shipped** | `EffectReceipt.confinement` (`report_schema`, `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid`); [docs/KERNEL_EVIDENCE.md](docs/KERNEL_EVIDENCE.md) |
| Real Linux kernel runs | **Shipped** | Ubuntu 24.04, kernel `7.0.0-1018-aws`, Landlock ABI 8, active `bpf` LSM, cgroup2: **5/5** unprivileged Landlock+seccomp, **1/1** privileged BPF-LSM; [docs/LINUX_SANDBOX_EVIDENCE.md](docs/LINUX_SANDBOX_EVIDENCE.md) |
| EAT/CWT appraisal and Aegis binding | **Shipped** | `qat-attest`: COSE_Sign1 ES256/EdDSA, RFC 8392/9711 claims, pinned-key appraisal, `dbgstat`, nonce/measurement/subject-digest/time checks, pre-run challenge binding, offline re-appraisal; [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md), [docs/ATTESTATION_BINDING.md](docs/ATTESTATION_BINDING.md) |
| Real Bulletproofs ZK passport predicates | **Shipped** | `qat-passport`: two-sided Bulletproofs 5.0 range proofs over Ristretto, fixed Merkle sibling disclosure, verifier-only WASM, offline browser verifier; 19 Rust tests, 228 Node assertions; [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md) |
| QEMU guest, netns and overlay proof layer | **Shipped** | `tools/qat-vm`: pinned Alpine 3.20.9, QEMU 11.2 WHPX/TCG, `unshare -n` isolation, external TCP/DNS blocked inside ns while root ns reaches internet, overlay rollback, Ed25519 `qat-vm.receipt/1`; 25/25 self-test, 43 tests; [tools/qat-vm/README.md](tools/qat-vm/README.md) |
| Cross-language reproduction kit (project-run) | **Shipped** | Clean `v3.0.0` rerun at `bc5663b4`: **170 checks, 166 passed, 0 failed, 4 skipped** (Bulletproof-only checks delegated to browser/WASM), **17/17** tamper rejections, 30 verifier self-tests; [repro/RESULTS.md](repro/RESULTS.md) |
| ATI adversarial suite | **Shipped** | **14 suites, 392 assertions, 192 adversarial attacks, 0 failures**; `node tools/qat-ati/run-all.mjs` |
| Supply-chain hardening | **Shipped** | `curve25519-dalek 4.1.4` forced to serial backend, closing the AVX-512 path of RUSTSEC-2026-0620; narrow documented exception; local `cargo audit` passes with two unmaintained warnings |
| v3 technical report | **Shipped** | [docs/paper/qat-ati-2027.md](docs/paper/qat-ati-2027.md) · [HTML](docs/papers/qat-ati-2027.html) · [PDF](docs/papers/qat-ati-2027.pdf) · BibTeX |

### Known limits — still true at v3.0.0

- **Research preview, not audited.** No external security audit, peer-reviewed publication, certification, or standards adoption is claimed. The Zenodo DOI archives QAT v2.4.0, not v3.0.0.
- **No hardware-rooted attestation verification yet.** `qat-attest` appraises EAT/CWT under a pinned key. It does not collect TDX, SEV-SNP, TPM or NVIDIA quotes, verify vendor endorsement/TCB chains, or seal keys to a TEE.
- **Not an arbitrary-code sandbox.** QAT is a gate and evidence layer for mediated tools. Windows/Linux confinement backends are tested self-run paths, not a hostile-guest-hardened VMM. The QEMU layer proves guest network-namespace and overlay semantics on a pinned benign guest.
- **ZK scope is explicit.** Bulletproofs cover numeric-range predicates with fixed Merkle sibling disclosure. The Python reproduction kit intentionally skips four Bulletproof-only subchecks; browser/WASM verification covers them.
- **Distribution is partial.** Release archives and GitHub Packages paths exist; public `npmjs`, `PyPI` and `crates.io` publication is not yet a shipped claim.
- **External anchoring is not shipped.** Checkpoints are not yet published to RFC 3161 TSAs, Sigstore Rekor or SCITT transparency services, and there is no independent witness quorum in the default path.
- **Interop is early.** Framework adapters are source-level; `qat wrap` covers common MCP clients but not every client.

---

## v3.1 — every stack, externally anchored

**Theme:** make the evidence impossible to ignore and easy to adopt. Every improvement must ship with a test, a receipt, or a reproducible command.

| Priority | Item | Status | What "done" requires |
|---|---|---|---|
| P0 | Public package distribution | Planned · not claimed | `qat-proxy` launchers published to npmjs and PyPI; crates published where legal; each artifact hash matches a GitHub release and verifies |
| P0 | External timestamp and transparency anchoring | Planned · not claimed | Optional RFC 3161 timestamp, Sigstore Rekor and/or SCITT receipt attached to ledger checkpoints; offline verifier checks the anchor and fails closed when required |
| P0 | Witness / checkpoint publishing | Planned · not claimed | Periodic Merkle checkpoint publication; C2SP-style witness cosignatures or an independent witness service; split-view detection documented |
| P0 | Evidence completeness and terminal outcomes | Planned · not claimed | Monotonic sequence numbers and explicit completeness statement; intent record before execution; terminal outcome enum including `done`, `refused`, `failed` and `unknown` for ambiguous timeouts; optional cross-check against an independent target-system record. A hash chain alone must never be presented as proof the log is complete |
| P0 | Hardware-rooted attestation | Planned · not claimed | Real TDX / SEV-SNP / TPM 2.0 / NVIDIA quote collection path; vendor endorsement and TCB verification; pinned-policy appraisal; key sealing; recorded evidence on real hardware |
| P0 | External security review | Planned · not claimed | Named independent reviewers, published scope, raw findings, fixes and residual risks; no "audited" language before this exists |
| P1 | HTTP / Streamable HTTP MCP gate | Planned · not claimed | Scope-gated proxy with the same receipt semantics as stdio; replay, smuggling and session tests; threat-model update |
| P1 | Adapter depth | Planned · not claimed | Live end-to-end evidence for Claude Code, Codex, Cursor, Windsurf and Cline clients; async guard for OpenAI Agents SDK; per-tool effects for CrewAI and LangGraph |
| P1 | Cross-language verifier parity | Planned · not claimed | Independent JavaScript/TypeScript and Go verifiers pass the same conformance vectors; published parity matrix against Python, Rust and WASM |
| P1 | Standards bridges | Planned · not claimed | in-toto statement predicate for Aegis receipts; OpenTelemetry GenAI span export with receipt digest correlation; EAT/SCITT profile mapping; no false conformance claims |
| P1 | WAG-aware authorization binding | Planned · not claimed | Validate `oauth-wag+jwt` against configured issuer JWKS; check `typ`, `iss`, immutable `sub`, `aud`, `exp`, `iat`, `jti`, scope and replay/PoP policy; bind assertion digest and provider context into receipts. Current binding is a hash commitment only; no WAG conformance claim without tests and draft tracking |
| P1 | Computer-use evidence adapter | Planned · not claimed | Typed observation-bound action receipts for GUI/browser/terminal tooling: observation identity/version, in-flight record before dispatch, uncertain-outcome reconciliation state, exact-call approval binding, and completion only when recorded observations satisfy typed requirements; borrow the problem framing from NVIDIA NOCA, not its code or benchmark |
| P1 | Exact-call approvals and idempotency | Planned · not claimed | Bind an approval to one exact action, argument digest, target state and expiry; single use; invalidate if target or arguments change. Use stable idempotency keys and read-back/reconciliation for timeouts instead of blind retries; extend `qat-oracle` and document the limits |
| P1 | Recoverable hook policy profiles | Planned · not claimed | For coding-agent hooks provide warn-once, targeted-block and scoped-exception profiles with clear recovery instructions and versioned plugin bundles, so a guardrail does not silently waste a full agent turn or require hand-editing every settings file |
| P1 | Reproducible builds and provenance | Planned · not claimed | SLSA build provenance for release artifacts; reproducible-build check on Linux; signed SBOMs attached to every release |
| P2 | Performance and scale evidence | Planned · not claimed | Published overhead benchmarks for proxy hot path, receipt append/verify, WASM verification, and 10k/100k/1M-receipt logs; methodology and raw data checked in |
| P2 | Fuzzing and property tests | Planned · not claimed | Continuous fuzzing for parsers (JSON-RPC, CBOR/COSE, canonicalization, Merkle, WASM host); property tests for serialization and verification; crash corpus tracked |
| P2 | Policy breadth | Planned · not claimed | More deterministic T0 attack classes with false-positive/false-negative measurements; policy versioning and migration tests |
| P2 | Policy adequacy mutation reports | Planned · not claimed | For bounded file policies, generate typed action mutants (path, field/value range, recipient/amount, delete) and report killed vs surviving mutants; reference the report digest alongside the verdict without pretending the verdict proves intent. Prompted by public review on vacuous path-only conformance (2026-12-28). |
| P2 | Egress-capability evidence | Planned · not claimed | Bind destination, invoked function and credential identity into egress policy records where a cooperating proxy exposes them; integrate rather than replace egress proxies |
| P2 | Canary/honeytoken evidence bridge | Planned · not claimed | Let canary trips from `qat-probe` or external honeytokens emit signed `observed` events that can be bound into Aegis receipts; never borrow another project's effectiveness numbers for QAT |
| P2 | Per-workload coverage statement | Planned · not claimed | Every run report states which effects were mediated, which confinement fields were measured, which channels were open, and which changes were unobserved; include workload-based coverage and cost evidence instead of blanket "sandboxed" claims |

**v3.1 exit criterion:** a stranger can install a published package, produce a receipt on a supported OS, anchor it externally, verify it with two independent implementations offline, and reproduce the claim from the public tree.

---

## v4.0 — the effect-evidence bus (north star)

**Theme:** every consequential agent action, across runtimes and organizations, can carry a portable, privacy-preserving proof of what happened.

These are design targets, not promises.

1. **Universal effect transaction.** One receipt format spanning files, network calls, shell commands, database mutations, payments and messages, with per-effect adapters and a shared conformance corpus.
2. **Causal multi-action proofs.** Bind a chain of actions across tools and agents into one verifiable causal graph, with explicit delegation edges, human approvals, and revocation semantics.
3. **Selective disclosure at production quality.** Prove compliance predicates over sensitive evidence without revealing it: range, membership, policy satisfaction, authorization validity; succinct proofs, browser and server verifiers, versioned predicate catalog, independent cryptographic review.
4. **Hardware-rooted, privacy-preserving attestation.** A real TEE attestation path with vendor-chain verification, freshness, key sealing, and ZK/EAT composition so a verifier learns only the required platform claims.
5. **Decentralized witness network.** Independent checkpoint witnesses with quorum policies, split-view detection, and offline proofs of inclusion and consistency.
6. **Standards and ecosystem adoption.** Open specification with test vectors, multiple independent verifiers, mappings to in-toto/SCITT/EAT/OpenTelemetry, and real integrations in agent frameworks and gateways.
7. **Evidence operations at scale.** Retention and compaction, Merkle checkpoints, efficient redaction, privacy budgets, incident replay, and an evidence explorer that never needs to trust the server.
8. **Economic and legal legibility.** Work with insurers, auditors and counsel on recourse-grade evidence, eIDAS/RFC 3161 timestamp profiles, and settlement-bound receipts — only with named partners and honest limits.

**v4.0 exit criterion:** an external party can rely on a QAT receipt for a consequential action without installing the agent runtime, without trusting the operator, and without learning more than the policy requires.

---

## The adversarial agenda — help break it

QAT gets stronger when smart people try to make it lie. The best contributions are concrete and reproducible.

- **Attack the receipt.** Produce a forged or mutated receipt that verifies cleanly under any verifier in the tree. Open an issue with the exact bytes and command.
- **Attack the gate.** Find an MCP argument shape, path encoding, Unicode confusable, CIDR edge or JSON-RPC smuggling case that escapes the policy while a benign control still passes. Submit it to [ProofBench](bench/proofbench/SUBMISSION.md).
- **Attack the isolation evidence.** Show that a confinement field can be forged, omitted, or misrepresented without invalidating the signed receipt.
- **Attack the cryptography binding.** Find a way to substitute an attestation, replay a challenge, mix a nonce, or break the binding between attested subject digest and executed action.
- **Attack the zero-knowledge presentation.** Reuse a proof, alter a disclosed sibling, cross-openings, or produce a false range claim that the verifier accepts.
- **Attack the reproduction kit.** Make the Python verifier accept a tampered fixture or reject a clean one. Parity bugs are security bugs.
- **Add an independent verifier.** TypeScript, Go, Zig, Swift, browser-only — if it passes the vectors, it counts.

Merged adversarial cases go to the [Hall of Proof](docs/HALL_OF_PROOF.md).

---

## Metrics that matter

We optimise for evidence quality and adoption, not superlatives.

| Dimension | What we measure | Where it lands |
|---|---|---|
| Integrity | Tamper cases rejected / total; verifier parity across implementations | `repro/RESULTS.*`, conformance vectors |
| Containment | ProofBench attacks contained, benign controls passed, false positives | `bench/proofbench/`, `docs/leaderboard.html` |
| Confinement truth | Kernel features observed and signed on real hosts; stale or missing evidence rejected | kernel evidence logs, Aegis receipts |
| Reproducibility | Independent commands that pass from a clean checkout; skipped-check count always disclosed | `repro/`, CI artifacts |
| Performance | Added latency, receipt size, verification time at scale | planned v3.1 benchmark suite |
| Adoption | External reproductions, third-party integrations, merged adversarial tests, downloads | release stats, Hall of Proof, contributors |
| Assurance | Audit findings resolved; fuzzing hours; age of open high-severity issues | SECURITY.md, v3.1 review reports |

Stars, downloads and benchmarks are distribution signals, not proof of security.

---

## How work lands

1. Open the matching issue form, or start from [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md).
2. Ship the smallest change with a test or receipt.
3. Maintainers review for evidence, default-deny behavior, claim discipline and licence.
4. Merged adversarial tests go to the Hall of Proof; merged work of any kind can go to [CONTRIBUTORS.md](CONTRIBUTORS.md).

Security reports skip the public roadmap and follow [SECURITY.md](SECURITY.md).

## Out of scope

- Offensive defaults or tests against systems you do not own.
- Superlative, "unhackable", "first", "only" or comparative dominance claims without a registered receipt and fair measurement.
- Calling pinned-key appraisal "hardware TEE attestation".
- Selling roadmap control through sponsorship — see [SPONSORS.md](SPONSORS.md).

## Help

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md)
- [docs/QUICKSTART.md](docs/QUICKSTART.md)
- [docs/FRONTIER_STACK.md](docs/FRONTIER_STACK.md)
- [docs/FRONTIER_SIGNALS_2027.md](docs/FRONTIER_SIGNALS_2027.md) — what Anthropic, OpenAI and NVIDIA are converging on, the vocabulary QAT should own, and the gaps still open
- [GOVERNANCE.md](GOVERNANCE.md)
- [docs/papers.html](docs/papers.html)
