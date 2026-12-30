# Changelog

All notable changes to QAT (قَطّ) are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are UTC.

**Claim rule.** A number is a claim only when the claim register carries it and a
receipt exists. The register for this release is [docs/CLAIMS.md](docs/CLAIMS.md)
and [claims/CLAIMS.json](claims/CLAIMS.json); anything absent from it is not claimed.
Items that are not built are listed under *Not shipped* and are **NOT CLAIMED**.


## Unreleased

<!-- claims:ignore:start -->
- **A recorded result was edited** — On 30 December 2026 a user name in six command lines of `bench/aegis-bench-v0/results/aegis-bench-v0-local-2026-12-27.json` was replaced by "example". Nothing else was changed. SHA-256 before: `6140f1f984f8dbe8d84e69588eadd756bb26e2af2d022eac2492cd0ba72ab1ab`, after: `c820cf2beac8976834b247206127de3c82acab5fc56cef7d0ceb38ec11a851eb`. The pull request that did it (#123) did not say so; [the note beside the file](bench/aegis-bench-v0/results/aegis-bench-v0-local-2026-12-27.NOTE.md) does.
- **Files were deleted** — The same pull request removed 41 files without naming them: 24 from `docs/launch`, 7 from `research`, 5 from `docs`, 2 from `scripts`, and one each from `scripts/github`, `standards` and `tools/qat-ati/spec`. They were plans, launch texts and working notes, one page (`docs/nextgen.html`) and three maintenance scripts; no recorded result and no part of the program. They stay in the history.
- **Two more recorded files changed in it** — In `repro/METRICS.json` the sentence on what is not claimed lost the words "revenue, customer"; no number changed. The changelog inside `docs/release-evidence/aegis-preview`, which had been edited after sealing, is back to its sealed text and matches the manifest again (SHA-256 `de52ea2f6a30651382e7a04778acf0f27a24e572297035d28fcf3177a3d7240f`).
<!-- claims:ignore:end -->

## [3.0.0] - 2026-12-28

ATI evidence upgrade. Research preview; not independently audited. Technical report: `docs/papers/qat-ati-2027.html`.

- **Signed kernel confinement evidence** — fresh Aegis receipts copy and sign the live `qat.sandbox.report/1` fields (`report_schema`, `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid`) into `EffectReceipt.confinement`; `schemas` validates backend consistency. Legacy receipts keep original bytes and 14/15 checks. 27 unit + 15 integration + 4 attestation + 11 compose tests pass on Windows. <!-- claims:ignore -->
- **Linux kernel runtime evidence** — real Ubuntu 24.04 kernel `7.0.0-1018-aws` run: 5/5 unprivileged Landlock ABI 8 + seccomp tests, 1/1 privileged cgroup-scoped BPF-LSM test. Logs and hashes in `docs/release-evidence/linux-sandbox-5a4f039/`. <!-- claims:ignore -->
- **EAT/CWT TEE attestation ingestion** — new `qat-attest` crate + CLI: COSE_Sign1 ES256/EdDSA, RFC 8392 CWT / RFC 9711 EAT claims, pinned-key appraisal, RFC 9711 `dbgstat`, time/nonce/measurement/subject-digest checks, self-contained `qat-attestation-binding/1`; 17 appraisal + 1 CLI tests. Aegis binds it into signed receipts against a 32-byte pre-execution challenge, fails closed before running the child on mismatch, and re-appraises offline on verify. Pinned-key claim appraisal only; no hardware quote/endorsement chain. <!-- claims:ignore -->
- **Real zero-knowledge passport predicates** — new `qat-passport` crate: `qat-passport/2` signed Merkle commitments, fixed sibling-path disclosure verification without the full passport, genuine Bulletproofs 5.0 two-sided range proofs, verifier-only 379,892-byte WASM and offline browser verifier. 19 Rust tests, 228 Node bridge assertions. ZK covers numeric range predicates; disclosures are plaintext; no revocation or general policy circuit. <!-- claims:ignore -->
- **QEMU OS/network virtualization proof layer** — `tools/qat-vm`: pinned Alpine 3.20.9 guest on QEMU 11.2 (WHPX/TCG), guest `unshare -n` netns isolation probe, qcow2 overlay rollback proof, Ed25519-signed `qat-vm.receipt/1`, 25/25 self-test + 43 tests. Guest-side isolation only; no hardware attestation. <!-- claims:ignore -->
- **Independent reproduction kit** — `repro/` Python cross-language verifier and metrics; 170 checks (166 passed, 0 failed, 4 Bulletproof-only Python skips delegated to WASM), 17/17 tamper rejections, 30 unit tests. ATI suite now runs 14 suites with 392 assertions and 192 adversarial attacks. <!-- claims:ignore -->
  - **Wording correction (2026-12-28):** this entry originally used "Independent reproduction kit". The kit is a separate-language Python implementation maintained by the same project, not a third-party validation; current docs use **cross-language reproduction kit (project-run)**. A clean rerun at tag `v3.0.0` (`bc5663b4`, `dirty=false`) reproduced the recorded counts; see `repro/RESULTS.md`.
- **Cross-language reproduction kit (project-run)** — `repro/` Python cross-language verifier and metrics; 170 checks (166 passed, 0 failed, 4 Bulletproof-only Python skips delegated to WASM), 17/17 tamper rejections, 30 unit tests. ATI suite now runs 14 suites with 392 assertions and 192 adversarial attacks. Rerun on clean `v3.0.0` tag `bc5663b4`. <!-- claims:ignore -->
- **Security** — force `curve25519-dalek` serial backend for Bulletproofs 5.0 to avoid RUSTSEC-2026-0620 AVX-512 path; narrow documented audit ignore in `.cargo/audit.toml`. <!-- claims:ignore -->
- **Docs and discovery** — technical report `docs/papers/qat-ati-2027.html` + PDF + BibTeX; `docs/passport-zk.html`; `docs/KERNEL_EVIDENCE.md`, `docs/LINUX_SANDBOX_EVIDENCE.md`, `docs/EAT_ATTESTATION.md`, `docs/ATTESTATION_BINDING.md`, `docs/PASSPORT_ZK.md`. <!-- claims:ignore -->

## [2.7.0] - 2026-12-27

Hardening and distribution release. It brings PR #84 (merged after the v2.6.0 tag) into the stable tree, adds the Windows kernel memory ceiling and a signed sandbox evidence check, adds signed Claude Code evidence hooks (PR #87), scrubs internal references from the public docs, and fixes MCP metadata namespace case.

- **Authorization binding (optional preview, PR #84; not in v2.6.0)** — an Aegis receipt may carry a signed `authorization` object (`qat-aegis.authorization-binding/1`): `kind` (`wag-token` or `agent-passport`), a SHA-256 digest, and optional unverified `action_id` / `issuer`. Unbound receipts verify with 14 checks; bound receipts add one (15). `--require-auth-binding`, `--expect-auth-kind` and `--expect-auth-digest` enforce a match. Hash commitment only: token/passport signatures, issuer, audience, expiry, revocation and DPoP are not validated, and the full proposed `qat-authorization-binding/1` profile is not implemented. See [docs/AUTH_BINDING.md](docs/AUTH_BINDING.md).
- **Windows kernel memory ceiling (PR #85)** — set `QAT_SANDBOX_MAX_MEMORY_MB` to a positive integer MiB (1..=1048576) before a confined child is spawned. The Job Object receives kernel-enforced `PROCESS_MEMORY` and `JOB_MEMORY` limits; an over-limit allocation fails and a malformed value refuses the spawn. Memory only, Windows only; not a CPU, disk, GPU or wall-clock quota. See [docs/SANDBOX.md](docs/SANDBOX.md).
- **Signed sandbox evidence check** — the evidence policy adds `sandbox.tests` (`cargo test -p qat-sandbox --locked`). The rebuilt bundle covers 7 checks and 6 claims and includes the Windows AppContainer confinement and memory-ceiling self-tests; local self-measurement, with the signing key and anchoring status recorded in [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md).
- **Claude Code signed evidence hooks (PR #87)** — the root `qat` Claude Code plugin gains `SessionStart`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure` and `SessionEnd` hooks that append hash-only, signed `syscall-event` nodes to the ledger (chained to the session), record target path and before/after SHA-256 for `Write`/`Edit`/`MultiEdit`/`NotebookEdit`, and export and verify a signed `.qat-proof` at `SessionEnd`. `PreToolUse` can enforce an optional deterministic deny policy (`deny_tools`, `deny_paths`, `deny_bash_patterns`); a malformed policy fails closed, and evidence errors never suppress a deny. The 21 real-binary hook tests pass and `claude plugin validate --strict` passes; the hooks have not yet been exercised in a live Claude Code session. Hooks run outside the sandbox, `Bash` effects are not observed, and no raw tool input, response, prompt or file content is stored. See [docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md](docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md).
- **Documents scrub and canonical nextgen triage (PR #86)** — public docs now use canonical repository and release URLs, omit internal working notes and account/repository references, fix paper link rewriting, and publish a canonical nextgen triage page with sitemap and `llms` discovery links.
- **MCP Registry metadata (post-release)** — the exact-case `io.github.Yousofalali/qat` v2.7.0 metadata entry was published through the signed GitHub Actions OIDC workflow ([run](https://github.com/Yousofalali/qat/actions/runs/52126758121)). This is a listing for the local stdio server only; it is not a hosted endpoint, package publication, or Registry endorsement.
- **Papers library and verification register (PR #84)** — the papers library and the verification & accreditation register, merged after the v2.6.0 tag, are part of this release.
- **Version and packaging** — workspace, lockfiles, npm/PyPI launchers, Aegis wrapper manifests, `server.json`, metadata and current-version docs move to `2.7.0`. Post-release install manifests remain at v2.6.0 until the v2.7.0 assets exist; the v2.6.0 tag and assets are frozen. See [docs/releases/v2.7.0.md](docs/releases/v2.7.0.md).

## [2.6.0] - 2026-12-27

Proof-of-effect release: Aegis, Probe, Oracle, the browser Lens and the evidence engine, merged from PR #83. Aegis is a research preview and is not audited.

- **Aegis (`qat aegis`)** — `run`, `demo`, `verify`, `compose`: a confined trial copy of the workspace, an observed file-effect diff, a declarative policy on those effects, optional commit with optimistic preconditions and rollback, and a signed `.aegis.json` bundle plus `.qat-proof`. `qat aegis verify` recomputes 14 checks offline. File-content effects only; the recorder is trusted; commit is not crash-atomic. See [docs/AEGIS.md](docs/AEGIS.md).
- **Browser Lens** — `docs/aegis.html` replays a bundle, recomputes the receipt, tree roots, diff and policy verdict in WebCrypto, and verifies the Sijill proof in WASM. 40 tests; a companion verifier, not an audit.
- **Probe (`qat-probe`)** — 18 deterministic cases against one local stdio MCP server; findings come from a canary-effect oracle or a cited protocol deviation; no LLM judge or severity score. 36 tests; built from source, not a release asset. [docs/PROBE.md](docs/PROBE.md)
- **Oracle (`qat-oracle`)** — a signed escalation request and a separate signed operator decision bound to the exact action, scope and expiry; offline verification under pinned keys. 47 checks; local single-operator prototype; built from source, not a release asset. [docs/ORACLE.md](docs/ORACLE.md)
- **Evidence engine** — `tools/evidence` turns named checks into signed verification receipts and renders a changelog only from verified claims. The committed bundle passes its checks and claims; ephemeral demo key, not anchored. [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md)
- **Aegis HUD** — `qat aegis-hud --once|--json` is a local terminal readiness self-check (9 tests), not signed evidence.
- **`qat proxy-http`** — Streamable-HTTP preview of the gate (5 end-to-end tests; no OAuth or SSE; read-only default policy).
- **Integrations** — Python and Node guards for routed calls, a Python client, and sample framework adapters. Unpublished; framework wiring was not run against installed frameworks.
- **Aegis evidence** — the Aegis tests, the evidence-tamper range (every case rejected, valid control accepted) and AEGIS-Bench v0 (all local scenarios) pass; two red-team regression scripts no longer reproduce. All self-measurement on one Windows host; no independent reproduction. See [docs/releases/v2.6.0.md](docs/releases/v2.6.0.md).
- **Claude Code live proof** — a prompt-injected MCP tool result led Claude Code 2.1.358 to attempt a fake canary read; `qat proxy --auto-scope` denied it before the MCP server received the call, the canary and workspace stayed unchanged, and the proof verified offline. Wrapped MCP tools only.
- **Documents** — README rewritten as a product page; [docs/releases/v2.6.0.md](docs/releases/v2.6.0.md) added; the docs index title and description now match the site; the Aegis claim ledger and guides point at `main` and the v2.6.0 release.
- **Verifier wasm** — `docs/wasm/qat_verify.wasm` is the Linux x86_64 rebuild for 2.6.0; the Evidence workflow enforces that pin. Linux rebuilds are byte-identical; Windows and macOS hosts emit different bytes, and the build helper now says so.
- **Also in this tree (from 2.5.1)** — Base64-packed targets in text fields and search filters for key files are refused; `qat ledger append` requires `--evidence`; `qat scope check --exit-code` ends with 3 on DENY. See [2.5.1](#251---2026-12-27).

## [2.5.1] - 2026-12-27

Faults found by trying every feature of the public 2.5.0 on 25 December 2026.

- **Security: packed targets in text fields** — a path or address in Base64 passed in fields made for text, such as `note`. It is now undone and checked there as well.
- **Security: a search for key files by `pattern`** — `pattern: "*.pem"` passed where `glob` was refused. A file filter in `pattern` is now refused as well, when it begins with `*` or when the tool by its name finds or lists files; a text to look for is not judged that way.
- **`qat scope check --exit-code`** — ends with 3 on DENY, so a script can tell a refusal. Without the option it still ends with 0.
- **Breaking: `qat ledger append` needs `--evidence`** — it silently wrote "observed" when the class was left out. A script without the option stops now.
- **`qat wrap --list` counts a server once** — also when several clients read the same settings file.
- **Malformed domain names never match a wildcard** — for programs that use the scope library directly; the command line already refused them.
- **Release manifest names what differs** — `source_changes` lists the files behind `source_dirty: true`.
- **Launchers** — the npm and Python launchers find the files for Linux arm64 and macOS, too.
- **Version lines** — `qat-immunity --version` and the receipt of `qat wargame` name the version of the release.
- **Documents** — say which programs are in the package and what `verify-redacted` answers without the original; NOTICE names the second eBPF program under GPL-2.0.

## [2.5.0] - 2026-12-25

- **`qat wrap`** — puts `qat proxy --auto-scope` in front of the MCP servers of Claude, Cursor, VS Code, Copilot and Gemini CLI, with a private backup. `qat wrap --undo` takes back only what `qat wrap` wrote and keeps what was changed in the file since. See [docs/WRAP.md](docs/WRAP.md).
- **Security: files with passwords and keys** — `--auto-scope` handed out every file of the workspace, also `.env`, private keys and credential files. It now refuses them by name, also through links, encodings and file patterns of a search. A search over a whole folder can still show a line of such a file.
- **Linux: starts on older systems** — the program needed a library that only systems as new as Ubuntu 24.04 have, for optional local models. It is now opened only when such a model is present, so the x64 `qat` starts on Ubuntu 22.04 and Debian 12 as well (there the system prints one line about a weak version `GLIBC_2.39` at each start, it does no harm); the arm64 file still needs glibc 2.39 (Ubuntu 24.04, Debian 13). With a local model on Linux or macOS, install ONNX Runtime yourself or set `ORT_DYLIB_PATH`.
- **macOS files** — for Apple and Intel processors, macOS 13.4 or newer. They are only built and started on GitHub's machines.
- **Security: encoded backslashes on Linux** — a path such as `..%5csecret.txt` was read as an ordinary file name on Linux and is now read as a step out of the folder, as on Windows.
- **Hidden targets** — base64, HTML entities and lists of byte numbers are undone before a field is judged.
- **Windows one-line install keeps your window open** — `irm ... | iex` ended the PowerShell session it was typed into, also when the install had failed and the message could not be read any more.
- **`qat doctor` names real NPUs only** — every device with "input" in its name was listed as an NPU.
- **Security: second targets in other fields** — `qat proxy` read the target of a `tools/call` only from the path, url and host fields it knew by name. A call that named an allowed file or address there could carry a forbidden one in any other field (`output`, `to`, `data`, `command`, also nested or in a list) to the tool. The gate now looks at every string of a call: a recognisable path, address or command outside the scope, or a second target, denies it, and the reason names the field. Ordinary text passes. Calls that name two different targets, or a file name or host in a field of its own, are refused where they passed before, also some harmless ones, such as a mail address as a filter in `from`.
- **Security: one reading per call** — a line with a repeated JSON key, or with a member that differs from a known one only in case, is refused. `evil.example/?x=://localhost` is no longer read as `localhost`, `file://localhost/...` is no longer a loopback address, and `~`, `$VAR`, `%VAR%` and network shares are no longer taken for names in the workspace.
- **Security: `localhost` counts only for web and database addresses** — `unix://localhost/...`, `smb://localhost/...` and `gopher://localhost/...` reach files, sockets or other programs of this computer and are no longer read as a local web server.
- **Security: a damaged list of deny rules stops the proxy** — when the rules of applied capsules could not be read, `qat proxy` went on without them. It now says which file is damaged and does not start.
- **`--auto-scope` lasts as long as the session** — every call was refused once the proxy had run for an hour, because its own token had ended. It now gets the next one. A token file you signed still ends when it says so.
- **War game field cases** — every `qat wargame` also replays fixed calls with a second target in known, invented, nested and listed fields, and ordinary calls that must pass; `--child` sends such calls to the real child. The seeded vectors and their digest are unchanged.
- **Licence texts of all Rust crates** — every package now carries them in `licenses/rust-crates.txt`; the list in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) is up to date again.
- **Arabic file names** — a path argument may hold plain Arabic letters and digits, also under `--auto-scope`. Presentation forms, the tatweel, vowel signs, direction marks and all other scripts are still refused.
- **`qat proof verify`** — the output has a `trust` line that says when no expected public key was given.
- **Contributor magnet** — `CONTRIBUTING.md` first-PR tracks, root `ROADMAP.md` and `SECURITY.md`, `docs/GOOD_FIRST_ISSUES.md`, Hall of Proof board, and GitHub issue forms for policy rules, adapters, bypass tests, and bug reports.
- **Install and release packaging** — one-line installers for Linux, macOS and Windows; Docker image runs as a non-root user; GitHub Action writes a JSON verification receipt; tagged releases publish `CHECKSUMS.txt` beside `SHA256SUMS.txt` and add Linux arm64 plus macOS CLI tarballs.
- **Package metadata** — workspace authors, homepage `https://qat.steadywrk.app`, Apache-2.0 licence, and matching npm/PyPI/CITATION fields.
- **README 90-second proof** — the Windows path now states that `qat.exe` needs the Microsoft Visual C++ 2015–2022 x64 Redistributable before it will start.
- **Report claim scan** — `docs/report-2026.html` no longer prints unbacked conformance timing, ledger-record, or case-ratio figures.
- **Recorded bench run** — a new Windows recorded run pins the current fixture lock. The claim register cites that run [QATT-0001]. The earlier published run is retained and was not edited.
- **Attestation verify without a GitHub login** — `docs/INSTALL.md` and `docs/RELEASE.md` document the public attestation-bundle commands. `gh attestation verify --repo` and `gh attestation download` exit 4 when `gh` is not logged in.
- **Leaderboard ProofBench links** — `docs/leaderboard.html` now points at the repository files on GitHub. The previous `../bench/proofbench/` links returned 404 on the docs site, which publishes `docs/` only.
- **Uninstall keeps `%USERPROFILE%\.qat` on purpose** — the Windows uninstaller now says that the ledger and signing keys in that folder were kept. Silent uninstall still keeps the folder and shows no message.
- **HUD window on a small display** — the Windows HUD now clamps its initial size and position to the monitor work area, and the minimum size cannot exceed that work area. A small display no longer clips the default window.
- **`qat doctor` on a fresh install** — `wasm32-wasip2` is an optional warning, so a machine without the Rust Wasm target can still exit 0 when the ledger verifies. WSL is reported available only when `wsl --status` exits 0 and a status line ends with default version `1` or `2`, including when Windows localizes the label.

## [2.4.0] - 2026-12-20

**The Report & Contributor release.** On top of v2.3.0:

- **`docs/report-2026.html`** — "The State of Agent Containment 2026": six receipt cards, denominators, independence ledger, "what this is not" panel, labelled external facts; 53/53 receipt cross-checks.
- **`docs/alliance.html`** — Agent Evidence Alliance: principles, five working groups, membership tiers, open-letter excerpt, conflict disclosure, join flow, status register (1 signatory, 0 members, 0 certificates).
- **Contributor plumbing** — refreshed `CONTRIBUTING.md`, issue forms (bug/feature/conformance vector), PR template, `docs/LABELS.md`, `docs/GLOSSARY.md`, `docs/PROBLEM_SOLUTIONS.md`, `CONTRIBUTORS.md`, `docs/HALL_OF_FAME.md`; old duplicate templates removed; issues #5/#6 closed.
- **ProofBench rerun on v2.3.0** — updated RESULTS/receipt (p95 0.283 ms; median 0.023; 128/128; child 0/11); leaderboard/README synced.
- **Drift fixes** — CITATION/npm/PyPI/glama -> 2.4.0, COMMANDS v2.3.0, HF dataset card data note.
- Submission package + paper draft live in the orchestrator workspace (`qatt-orchestrator/submissions`, `paper`): IETF draft text (idnits 0 errors), Zenodo metadata, OWASP/awesome PRs, publish runbooks.

## [2.3.0] - 2026-12-20

**The Alliance release — standard, benchmark, certification, consistency.** On top of v2.2.0:

- **Agent Evidence Alliance** charter + open letter + working groups (Wire Spec, Conformance, Benchmark, Certification, Policy); **QAT Verified** certification program (Recorded -> Contained -> Proof-gated).
- **Conformance suite** `standards/conformance/` — `conformance.py` over `qat_verify.wasm`, 8 fixture pointers, 24 tamper vectors: **36/36 passed**; recorded report.
- **ProofBench — Agent Escape Leaderboard**: `bench/proofbench/` runner + RESULTS + signed baseline receipt (128/128 blocked, 0 escapes, 6/6 controls, median 0.023 ms); `docs/leaderboard.html`.
- **`docs/enterprise.html`** — Fortune 500 + Jordan landing page (offer ladder, wedge assets, honest boundaries); **`docs/COMMANDS.md`**, **`docs/CONSISTENCY_REPORT.md`**, `docs/PRIVACY.md` v2.2 redaction notes; ~17 docs refreshed to v2.2.0 (no public-key, TPM, --child, Linux CLI CI vs Ring-0 UNVERIFIED).
- **Hugging Face dataset card** (`packaging/hf-dataset/README.md`).
- `docs/index.html` footer ProofBench link; call-for-review issue #1 and six `good first issue` on-ramps.

## [2.2.0] - 2026-12-20

**Objective close-out: hardware honesty, selective disclosure, timelines.** On top of v2.1.0:

- **`qat doctor` hardware attestation reporting** (`attestation.rs`): bounded probes (`tpmtool`, `Get-Tpm` fallback) → `tpm: ready|present|absent|unknown`, `signing_key: software-ed25519 (not hardware-bound)`, `hardware_attestation: {performed:false, status:"not_performed"}`; JSON fields + honest text. This host: TPM 2.0 present/ready (Intel), no hardware attestation performed.
- **`qat proof redact` + `qat proof verify-redacted`** (`redact.rs`): verified-original → `qat.redacted-proof/1` projection with salted BLAKE3 per-field commitments, selective openings, fixed recipe/notice; verify recomputes commitments; with `--original` → `verified-against-original` (full Ed25519+BLAKE3 + exact projection equality), without → `self-consistent-only`. Not signed, not encryption; `docs/PRIVACY.md`.
- **Escrow & immunity timelines**: `docs/verify.html` drawer (palette + rail card, scrubber, released/refused scenarios) and THE RELIEF HUD Sijill lane with LIVE node from the feed; SIMULATION banner; 4 screenshots.
- Docs updated: `PRIVACY.md`, `FAQ.md`, `OWASP_MAPPING.md`, `THREAT_MODEL.md`, `AGENT_FLIGHT_RECORDER.md`, `QAT_PROOF_SPEC.md`.

## [2.1.0] - 2026-12-20

**Unlocker + spatial release.** On top of v2.0.0:

- **Signed auto-scope**: `qat proxy --auto-scope` mints a fresh in-memory Ed25519 `qat-scope` capability token, verifies signature+TTL on every call, commits the token id into evidence.
- **Signed escrow state**: escrow files are Ed25519-signed by the operator key and verified on load — flipping `state`/any field fails closed.
- **Parser hardening**: iterative stack arg walker (fails closed past depth 64), fixed-point percent-decode (<=16 rounds, fail closed on residual `%XX`), strict canonicalize with dangling/escaping symlink fail-closed.
- **Live layers in the proxy**: `--immunity-filter <wasm>`, `--quorum-policy <file>`, `--taint-lattice` enforced on real tool calls and recorded in the ledger.
- **Real child-process wargame**: `qat wargame --child` spawns a real `qat proxy` + stdio MCP child with an on-disk canary; hostile payloads never reach the child (`hostile_reached_child=0`, `canary_read=false`).
- **Spatial UI**: docs/index.html, verify.html, arena.html and THE RELIEF HUD rebuilt as #030406 spatial consoles — Aqaba bathymetry/Petra wireframe canvas, Cmd/Ctrl+K palette, frosted drawers, DAG time machine; 104/104 Flutter tests, Playwright audits at 1440x900 & 1920x1080, screenshots in docs/assets.
- **CI**: ubuntu-24.04 `linux-verify` job green (build + demo + wargame + proof verify + ring0 crate check); escrow tests now use an in-repo wargame proof fixture.

## [2.0.0] - 2026-12-20

**The capability-safe kernel release.** On top of v1.2.0:

- **`qat escrow`** — proof-gated action escrow: lock a token/approval/settlement, release only when an offline-verified `.qat-proof` passes the policy (zero denied / zero out-of-scope / min observed receipts / grader / expiry); idempotent; `status`/`revoke`; documented as a local cryptographic gate, not a bank.
- **`crates/qat-exec`** — capability-safe Wasm execution kernel: Wasmtime + empty WASI preview1 context (no preopens/env/args/sockets), only QAT-gated host capabilities (`qat:cap.constant`, `qat:cap.now`), pinned issuer key + Ed25519 decision certificate (`request_hash` binds action+arg+module sha256) + expiry; tests show unmediated fs access = EBADF, missing/expired cert denied.
- **`crates/qat-quorum`** — k-of-n threshold authorization: distinct-verifier attestations over the same decision_hash/nonce, fail-closed, `QuorumCertificate` embeddable as PCTC `_meta.qat_cert`.
- **`crates/qat-flow`** — dynamic taint lattice (PUBLIC/INTERNAL/SECRET × TRUSTED/UNTRUSTED_EXTERNAL) over the Merkle-DAG `parent_ids`, confused-deputy egress block, deterministic causal-blame scores (`qat-flow blame`).
- **`crates/qat-zk`** — commitment-based selective-disclosure compliance receipts (salted BLAKE3 commitments, selective openings, Ed25519 attestation); **not** zero-knowledge (`zero_knowledge:false` enforced) — `docs/ZK_STATUS.md`.
- **`crates/qat-immunity` + `qat-immunity-core`** — self-healing WASI immunity loop: 600-mutation generator, deterministic rule synthesis, Ed25519 bundle, `wasm32-wasip2` filter run under Wasmtime (5,400/5,400 blocked, 99/99 benign allowed).
- **Docs/specs** — `docs/specs/draft-almalkawi-qat-sijill-00.md` (wire spec, canonicalization, conformance vectors), `docs/{ESCROW,EXEC,QUORUM,TAINT_LATTICE,IMMUNITY,ZK_STATUS,ENTERPRISE}.md`.
- **Distribution** — root `action.yml` (SHA256SUMS-verified release resolver + proof verify/dossier), `SKILL.md`, `packaging/integrations/` (LangGraph, OpenAI Agents, CrewAI adapters), `packaging/huggingface/` static Space, `docs/ENTERPRISE.md`.
- **Hardening** — proxy fail-closed on malformed JSON-RPC, signed-scope path wired, `qat proof verify --public-key`, escrow↔proof binding (see `docs/HOSTILE_REVIEW.md` + fixes).

## [1.2.0] - 2026-12-20

**The Agent Firewall release.** Everything from v1.1.0 plus:

- **`qat proxy --auto-scope [--mcp] -- <CMD…>`** — 1-line stdio JSON-RPC/MCP firewall: gates every `tools/call` through the deterministic T0 core + scope, returns JSON-RPC `-32001` on deny (blocked calls never reach the child server), logs signed `observed` records (raw arguments stored only as BLAKE3+SHA-256 digests), exports a verified `.qat-proof` on exit. Ephemeral Ed25519 workspace scope when no token is provided; default-deny otherwise.
- **`qat demo --catch-escape`** — deterministic 6-call scenario through the same gate (2 allow / 4 blocked) + 94-column Unicode **Flight Recorder Receipt** (counts, latency, BLAKE3 root, seal).
- **`qat wargame --iterations N`** — deterministic seeded red-vs-blue fuzzer (path traversal, homoglyph domains, CIDR edges, JSON-RPC smuggling); fails on any escape; signed receipt `dist/wargame-v1.2.0.qat-proof`.
- **`qat dossier --proof FILE --out FILE`** — offline-verified, self-contained, print-ready incident & compliance dossier (CSP `default-src 'none'`).
- **`qat capsule export|apply`** — Ed25519-signed immunity capsules (deny rules) that peer proxies enforce (`capsule_blocked`).
- **`qat-verify-wasm` + `docs/verify.html`** — real `.qat-proof` verification (BLAKE3/SHA-256 chain, Ed25519, parent DAG) in 408 KB of `wasm32-wasip1`, with a Merkle-DAG causality graph, time-travel scrubber, tamper localisation and shareable "Verified by QAT" badge.
- **`docs/index.html`** — auto-booting browser war room (4 real qat-brain attack presets, live latency, hash-chain strip); **`docs/arena.html`** — 5-level "Break the Flight Envelope" WASI arena.
- **THE RELIEF** — frameless `#040507` window chrome, live event feed (allowed→cyan, blocked→crimson, proof→seal).
- **Distribution** — `npx @yousofalali/qat-proxy` / `uvx qat-proxy` thin launchers (source packages), discovery pack (`docs/.well-known/*`, `smithery.yaml`, `glama.json`, JSON-LD), `docs/llms-full.txt`.
- **Dogfood** — read-only scoped audit across 5 STEADYWRK domains (180 URLs, 417-record proof, 6/6 negative boundary denies).

## [1.1.0] - 2026-12-20

Source release on top of v1.0.0: `qat-brain` T0, browser WASM playground, MCP server, silicon shootout, gauntlet, stream kit. The v1.0.0 Windows installer/zip remain the latest signed binaries; v1.1.0 builds are validated by CI.

### Added

- **`crates/qat-brain` — T0 deterministic decision core.** A new offline, zero-API-key
  Rust crate and `qat brain decide --input <path|-> [--json]` CLI. It evaluates a
  structured request against an inline scope and returns exactly
  `{tier, verdict, reasons, evidence_refs, policy_version, decision_hash}` with
  `tier: "T0"`, exit 0 for allow/review, 3 for deny, 1 for malformed input. 18 unit +
  2 golden integration tests, 6 `qat-cli` tests, 15/15 fixture smoke, measured latency
  log. **Not claimed:** T1 local model, T2 cloud, signed-scope token verification,
  ledger append, YARA, service graph, or any "AI brain" marketing claim. See
  [`crates/qat-brain/README.md`](crates/qat-brain/README.md) and
  `.state/evidence/qat-brain-*.log`.

### Fixed

- **Linux link of `qat-cli`** — the workspace `ort` dependency enabled `directml`
  unconditionally; DirectML native libraries are Windows-only. `qat-router` now enables
  `directml` only in `[target.'cfg(windows)'.dependencies]`; Windows feature tree still
  contains `ort feature "directml"`, Linux no longer requests it.
- **Linux release runner** — ONNX Runtime's x86_64 Linux binary needs glibc 2.38+ /
  newer libstdc++ symbols; `ubuntu-22.04` fails to link it. `linux-x64` now uses
  `ubuntu-24.04` (Linux eBPF/Ring-0 remains **UNVERIFIED**; this only fixes the CLI link).
- **Linux packaging exit status** — `package-linux.sh`'s EXIT-trap cleanup could end on
  a false short-circuit test after successfully staging everything, making the step exit
  1. Cleanup now returns 0 explicitly. The ONNX Runtime v1.31.0 `ThirdPartyNotices.txt` is
  also checked in under `packaging/notices/` (SHA-256 recorded).
- **Flaky ledger test** — `unique_prefix` now also checks non-node record ids (the edge),
  so a random edge-prefix collision no longer breaks `checkout_accepts_...`.
- **LICENSE detection** — `LICENSE` is now the verbatim Apache-2.0 text; the scope preamble
  moved to `NOTICE` (GPL-2.0-only eBPF exception and brand exclusion unchanged). GitHub
  reports `Apache License 2.0`; CITATION affiliation typo `STEADYWRK` → `STEADYWRK`.

## [1.0.0] - 2026-12-20

Initial public release. **Windows 11 x64 is the verified host.** The launch claim
surface is deliberately narrow — the **Agent Flight Recorder**: signed default-deny
scope, a tamper-evident evidence ledger, deterministic replay and an
offline-verifiable Sijill proof. Wider engines are **QAT Labs Preview**, outside the
QAT Bench v0 claim. Known limits and not-yet items are stated below rather than left
to inference.

### Added

#### Trust spine

- **`qat-ledger`** — SQLite WAL store with rkyv record bodies; canonical JSON
  preimages; BLAKE3 content IDs and SHA-256 digests; per-record Ed25519 signatures;
  `prev_hash` chain plus a parent DAG; 11 node kinds; mandatory `observed` /
  `inferred` evidence classes; deterministic checkout; signed `qat-sijill/1`
  `.qat-proof` export and offline verification. Evidence: `crates/qat-ledger`,
  [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md), claims QATT-0001 and QATT-0002.
- **`qat-scope`** — default-deny Ed25519 capability tokens with CIDR, domain
  (exact plus strict-subdomain wildcard), process, binary SHA-256 and operation
  grants; half-open TTL; revocation tombstones; target kinds do not cross-match;
  `subject` is printed metadata, not an authorisation input in CLI v0. Evidence:
  `crates/qat-scope`, claims QATT-0003 and QATT-0004.
- **`qat-core`** — `QatRuntime { ledger, scope, router, bus }`, `authorize`,
  `append_node`, `record_event`, `stats`; `QAT_HOME` is honoured.
- **`qat-cli`** — `qat doctor [--fix] [--json]`; `scope mint|list|check|revoke`;
  `ledger append|edge|verify|list|seed`; `replay [TARGET] [--proof PATH] [--json]`;
  `proof verify <PATH>`; `mesh serve|join`; `ui` plus the no-argument HUD launch.
  It does **not** contain `qat bench`, `qat arena`, `qat wrap`, `qat kill`,
  `qat dispatch`, or `qat bunker`. Evidence: [docs/QUICKSTART.md](docs/QUICKSTART.md),
  `.state/evidence/wave5-cli-extended.log`.
- **`qat-ffi`** — Flutter Rust Bridge 2.13.0 service layer for the HUD over
  `qat_core.dll`; FFI smoke covers init → analyze → RSI synthesis → kill switch
  armed → snapshot verified → proof exported.

#### HUD V2 — THE RELIEF

- `app/` Flutter 3.50.3 / Dart 3.14.3 Windows desktop HUD. The opening view is
  **THE RELIEF**: a stylised Aqaba coastline and Petra elevation with
  subsea-to-kernel execution filaments in cyan (nominal), crimson (blocked /
  intrusion) and platinum (observed); smoked-sapphire side planes for the zword
  typed-C diff and the Sijill Merkle-DAG time-travel scrubber; a tactile bottom
  rail with an event-driven waveform and the ESC ×2 kill switch. The five working
  views remain Command Deck, Topology, Workbench, RSI Forge and Sijill.
- States and captures: boot, empty, live, alert, replay, proof-verified and
  degraded — 13 PNGs and a 15-second clip under
  [docs/assets/hud/](docs/assets/hud/); widget goldens under `app/test/goldens/`.
- Evidence: `flutter analyze` → "No issues found!" (`.state/evidence/final-flutter-analyze.log`);
  `flutter test` → **88 passed** (`.state/evidence/final-flutter-tests.log`);
  Windows release build; the `hud-launch` step in `.state/evidence/final-smoke.log`
  passed (`SMOKE_OK=True`). HUD is **not** in QAT Bench v0; QB-09 and QB-10 are
  `not_run`.
- **Kill switch scope:** two Escape presses within 900 ms set a sticky trigger that
  gates new HUD-initiated `analyze` / `rsi synthesize` commands through the FFI
  layer. It does not revoke scope tokens, stop in-flight work or seal the ledger.
  There is no CLI `qat kill`.

#### QAT Bench v0

- Twelve pre-registered tasks (QB-01..QB-12), n=5 trials, seed 1337; 45 locked
  inputs; deterministic graders; independent ledger oracle; raw JSONL, fixtures,
  goldens, summary and `SHA256SUMS` under the run directory.
- Recorded run `20261220T143619Z__54e4851c__qatt__n5` (commit `54e4851c`,
  debug-profile binary, one host, one runner): **QB-01..QB-04 passed 5/5 trials
  (20/20); 7 tasks `not_run`; QB-07 `BLOCKED` (no WSL2); embedded suite score
  4/12.** Six registered claims QATT-0001..QATT-0006, max level L1. No baseline
  was run; no comparative claim is made. Evidence:
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/CLAIMS.md](docs/CLAIMS.md),
  [bench/qat-bench-v0/README.md](bench/qat-bench-v0/README.md), and the
  [recorded run](bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md).
- `python -m qat_bench verify <run>` → `verify: OK`; `python -m qat_bench claims
  check` → `claims check: OK (6 claim(s), max level L1)`.

#### QAT Labs Preview — outside the v1.0.0 benchmark claim

- **`qat-mesh`** — QUIC mTLS (quinn 0.11 + rustls 0.23, ALPN `qat-mesh/1`) with a
  local CA; wrong CA and wrong server name rejected. `qat mesh serve|join` is
  exercised in the quickstart.
- **`qat-router`** — optional DeepSeek-compatible cloud client, optional
  ONNX/DirectML embedding, anomaly and Whisper fixtures, and a deterministic
  local-survival brief (not a language model). Cloud routing is never required to
  record, replay or verify.
- **`qat-re`** — bounded zword v0.2.3 subprocess; typed-C pseudocode, CFG and
  call-graph derivation, artifact routing, argv allowlists, Frida/Rizin command
  builders.
- **`qat-forge`** — intraprocedural C taint audit, libFuzzer harness generation,
  deterministic mutation campaigns, crash triage, real unified diffs and
  before/after patch verification.
- **`qat-strike`** — scope-gated recon control plane, mission planner,
  hash-chained agent memory, JSON-RPC 2.0 stdio MCP **client** and
  `ScopedMcpRouter` (MCP protocol revision 2025-06-18; client only), loopback
  operator broker, bilingual prompt probes. Not an MCP server; not MCP
  2026-07-28; no conformance run; `allow_unregistered` defaults to true.
- **`qat-ring0` + `qat-ring0-ebpf`** — host-neutral BPF-LSM policy
  generation/evaluation, a real UDP DNS sinkhole, a real loopback HTTP decoy mesh
  and ledger/bus wiring. On Windows every decision is `enforced=false` /
  `backend="advisory"`. The Linux loader is `cfg(target_os = "linux")`,
  type-checked only; no BPF object was built, loaded or attached. **Linux /
  Ring-0: UNVERIFIED.**
- **`qat-rsi`** — `wasm32-wasip2` tool synthesis, a Wasmtime sandbox (fuel, epoch,
  memory, I/O caps), sandbox-verified hot mount and hot-swap, and Ed25519-signed
  skill bundles (`SKILL.md`, `tool.wasm`, `source.rs`, `skill.json`, `skill.sig`).
  The offline synthesizer is deterministic, not a model. Wasmtime is pinned to
  36.0.25.
- **`qat-cybernetics`**, **`qat-hud`**, **`qat-ffi`** — closed-loop coordinator,
  Windows GDI/UIA capture with password redaction, Job Objects, debugger command
  allowlist, double-Esc hook and FFI bridge.
- Verified on the Windows host and **not** in the benchmark claim: `cargo test
  --workspace` → **492 passed, 0 failed** on the recorded run
  (`.state/evidence/wave2-workspace-tests.log`) and on a fresh pre-release re-run.
  Linux paths remain unverified.

#### Documentation, governance and licence

- English/Arabic README; [docs/QUICKSTART.md](docs/QUICKSTART.md),
  [docs/INSTALL.md](docs/INSTALL.md), [docs/DEMO.md](docs/DEMO.md),
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
  [docs/AGENT_FLIGHT_RECORDER.md](docs/AGENT_FLIGHT_RECORDER.md),
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md),
  [docs/CLAIMS.md](docs/CLAIMS.md), [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md),
  [docs/STANDARDS.md](docs/STANDARDS.md), [docs/OWASP_MAPPING.md](docs/OWASP_MAPPING.md),
  [docs/COMPARISON.md](docs/COMPARISON.md), [docs/FAQ.md](docs/FAQ.md),
  [docs/RELEASE.md](docs/RELEASE.md), [docs/BUILD_MANIFEST.md](docs/BUILD_MANIFEST.md),
  [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md) and
  [docs/PROVENANCE.md](docs/PROVENANCE.md).
- Governance and community: [GOVERNANCE.md](GOVERNANCE.md),
  [ACADEMY.md](ACADEMY.md), [SPONSORS.md](SPONSORS.md),
  [.github/FUNDING.yml](.github/FUNDING.yml), issue templates (bug report, feature
  request, claim correction), [.github/pull_request_template.md](.github/pull_request_template.md),
  [docs/ROADMAP.md](docs/ROADMAP.md), this changelog,
  [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
  [SECURITY.md](SECURITY.md), [CITATION.cff](CITATION.cff) and [llms.txt](llms.txt).
  No sponsor, university partnership, DOI or external evaluation is claimed.
- Licence and provenance: original code under [Apache-2.0](LICENSE); the BPF-LSM C
  program and the eBPF source it emits are a declared **GPL-2.0-only** exception
  (separate kernel-loaded program; see [NOTICE](NOTICE)); per-upstream licences and
  usage mode in [CREDITS.md](CREDITS.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
  Copyleft / non-commercial upstreams are reference-only; no such code is copied
  or linked. CycloneDX 1.5 Rust SBOM at [sbom/qat-1.0.0.cdx.json](sbom/qat-1.0.0.cdx.json)
  plus per-crate files (Flutter/Dart is not in that SBOM).

#### Brand — original vector artwork

- [docs/logo.svg](docs/logo.svg): English/Arabic **QAT · قَطّ** lockup with a
  seven-pointed star, crimson inner star and cyan blade (transparent; designed for
  dark surfaces). [docs/logo-light.svg](docs/logo-light.svg) is the light-surface
  variant; [docs/logo-mark.svg](docs/logo-mark.svg) is the icon-only mark on an
  obsidian tile; [docs/hero_banner.svg](docs/hero_banner.svg) is the 1280×640
  obsidian hero with Aqaba relief contours, `AGENT FLIGHT RECORDER`,
  **Agents act. QAT proves.** and **From Aqaba, with proof.**
- Raster fallbacks and supporting PNGs: [docs/banner.png](docs/banner.png) (1280×640),
  `docs/assets/brand/hero-1200x630.png`, transparent and composited lockups, the
  mark at 512/1024 and favicon PNGs at 32/64/180/256.
- **Provenance note.** The supplied raster emblem is eight-pointed; the vector
  seven-pointed star is a deliberate original alternative inspired by the
  seven-pointed star of the Jordanian flag. It is not an official state insignia
  and implies no government endorsement. Brand assets are © 2026 Yousof Almalkawi
  and are not licensed under Apache-2.0. No app icon or `.ico` rollout shipped in
  this release.

#### Release engineering

- `dist/qat-v1.0.0-windows-x64.zip`, `dist/qat-v1.0.0-windows-x64-setup.exe`,
  `dist/SHA256SUMS.txt`, the build manifest at
  [docs/BUILD_MANIFEST.md](docs/BUILD_MANIFEST.md) and the release procedure in
  [docs/RELEASE.md](docs/RELEASE.md); CI and release workflows under
  `.github/workflows/`.

### Changed

- Public positioning is the **Agent Flight Recorder**. Public copy, SVG assets and
  the README state only what the claim register or a dated test/run supports;
  unbacked superlatives and the retired internal campaign tagline are not used in
  public assets.
- The HUD shell was rebuilt around **THE RELIEF** while keeping the five working
  views and the FFI command surface. HUD V2 remains outside the QAT Bench claim.
- QAT Labs Preview is labelled separately from the trust spine throughout the docs;
  Windows / Linux / Ring-0 status is stated as verified, configured-only or
  UNVERIFIED respectively.
- All workspace crates are version **1.0.0**; workspace metadata points at the
  canonical repository; `wasmtime` and `wasmtime-wasi` pins and `Cargo.lock` updated.

### Fixed

- **Security dependency upgrade — Wasmtime.** `wasmtime` and `wasmtime-wasi` are
  pinned to `=36.0.25` (previously `=30.0.0`, affected by RUSTSEC-2026-0114).
  `Cargo.lock` resolves 36.0.25; `cargo audit` scanned 395 dependency crates and
  reported **0 RustSec vulnerabilities**. Evidence: `Cargo.toml`, `Cargo.lock`,
  `.state/evidence/security-upgrade-check.log`, `.state/evidence/cargo-audit.log`.
- **FFI smoke lifecycle.** The FFI smoke now exits cleanly after success and is
  bounded; the recorded run shows the kill switch armed, snapshot verified and
  `.qat-proof` exported and verified (`.state/evidence/smoke-ffi-engine.log`).
- **Claim and platform wording.** Windows-only verification, 4/12 benchmark
  coverage, no baseline, no formal audit and no MCP conformance are stated
  consistently instead of broader implications. Claims are tied to QATT ids.
- Repository metadata now points at `https://github.com/Yousofalali/qat`.

### Security

- `cargo audit` exit 0: 0 vulnerabilities; one allowed warning — `chrono 0.4.46`
  is unmaintained (RUSTSEC-2026-0543, no fixed upgrade available). This is a known
  residual warning, not a clean bill of health.
- Provenance and licence controls: reference-only upstreams excluded, GPL-2.0-only
  BPF exception declared, SBOM published, visibility of residual risks in
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/OWASP_MAPPING.md](docs/OWASP_MAPPING.md)
  (a mapping, not a certification).
- Private vulnerability reporting is described in [SECURITY.md](SECURITY.md).
  **No formal external audit has been performed; no audit or certification is
  claimed.**

### Evidence

| Gate / result | Outcome | Receipt |
|---|---|---|
| `cargo check --workspace` | exit 0 | `.state/evidence/wave1-workspace-check.log` |
| `cargo test --workspace` | **492 passed, 0 failed**; re-run on the pre-release tree: same total, exit 0 | `.state/evidence/wave2-workspace-tests.log` |
| QAT Bench v0 | 4/12 tasks; QB-01..04 5/5 trials (20/20); 7 `not_run`; QB-07 `BLOCKED` | [run RESULTS.md](bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md), [docs/CLAIMS.md](docs/CLAIMS.md) |
| Bench verification | `verify: OK`; `claims check: OK (6 claim(s), max level L1)` | `python/qat_bench`, [claims/CLAIMS.json](claims/CLAIMS.json) |
| `flutter analyze` (final tree) | No issues found, exit 0 | `.state/evidence/final-flutter-analyze.log` |
| `flutter test` (final tree) | **88 passed**, exit 0 | `.state/evidence/final-flutter-tests.log` |
| HUD V2 evidence | 13 screenshots/goldens + 15 s clip; 1440×900 and 1920×1080 | [docs/assets/hud/](docs/assets/hud/), `app/test/goldens/` |
| Final end-to-end smoke | 8/8 steps OK, `SMOKE_OK=True` | `.state/evidence/final-smoke.log`, `.state/evidence/final-smoke-summary.json` |
| `cargo audit` | 0 vulnerabilities, 1 unmaintained warning | `.state/evidence/cargo-audit.log` |
| RSI Wasm pipeline | real `wasm32-wasip2` build → sandbox → hot-mount → invoke → hot-swap → signed skill | `.state/evidence/wave3-rsi-tests.log` |
| Release build manifest | artifact paths and SHA-256s | [docs/BUILD_MANIFEST.md](docs/BUILD_MANIFEST.md), `dist/SHA256SUMS.txt` |

Build-host logs are kept under `.state/evidence/`; the raw benchmark run, claim
register and manifest are in the repository. A rerun can differ in timings and ids;
never edit a published run.

### Known limits

- **One verified platform.** Windows 11 x64 only. Linux CLI is configured but not
  verified on the build host; WSL2 is unavailable; the Linux eBPF loader was not
  built, loaded or attached; QAT Bench QB-07 is `BLOCKED`. Linux / Ring-0 is
  **UNVERIFIED**.
- **No formal audit and no independent reproduction.** Results are self-assessed,
  from one host and one runner, against a debug-profile binary, n=5 per measured
  task, with no baseline; no third party has reproduced them. QAT Bench is not a
  leaderboard.
- **Only 4/12 QAT Bench tasks passed.** QB-05, QB-06, QB-08..QB-12 are `not_run`;
  QB-07 is `BLOCKED`. No claim covers the remaining tasks or the preview engines.
- **Trust boundaries are local.** All components share `QAT_HOME`; whoever can read
  its keys can sign. `qat proof verify` trusts the public key embedded in the
  bundle; CLI v0 has no key-pinning flag, and there is no external timestamp,
  transparency log, revocation or coverage field. Enforcement holds only for code
  paths that call `authorize`; QAT is not a sandbox for arbitrary code.
- **Preview only.** `qat-strike` has an MCP **client** speaking revision
  2025-06-18 and a scope-gated router, not an MCP server and not MCP 2026-07-28
  conformance. `qat-ring0` decisions are advisory on Windows. The HUD is not a
  benchmarked surface. `qat-rsi` signs skill bundles but no Agent Skills
  conformance or SkillEvaluator gate exists.
- **Kill-switch scope is narrow.** ESC ×2 gates new HUD-initiated analysis and RSI
  synthesis; it does not revoke scopes, stop in-flight work, seal the ledger or
  replace a CLI kill command (none exists).
- **No budgets or coverage guarantees.** Scope tokens carry TTL but no call, byte,
  spend or wall-clock budget; the proof covers what was recorded, not what was
  never observed.
- **Residual dependency warning.** `chrono` 0.4.46 is unmaintained per RustSec; no
  fixed upgrade is available in the audited lockfile.
- **No DOI; no MCP, A2A, AG-UI, Agent Skills, SLSA, in-toto or Rekor claim; no
  independent evaluator.** See the next section.

### Not shipped in v1.0.0 — explicitly NOT CLAIMED

#### P1 — same-day additions

| P1 item | Status at v1.0.0 |
|---|---|
| Vector brand + raster fallback | **Shipped** — `docs/logo.svg`, `docs/logo-light.svg`, `docs/logo-mark.svg`, `docs/hero_banner.svg`, `docs/banner.png`, supporting PNGs and favicon PNGs. `.ico` and app-icon rollout: **not built**. |
| Docs, governance, templates | **Shipped** — root GOVERNANCE / ACADEMY / SPONSORS, `docs/ROADMAP.md`, this changelog, FUNDING config, issue and PR templates. |
| `qat bench --svg` | **NOT BUILT — NOT CLAIMED.** There is no `qat bench` subcommand; no signed SVG scorecard exists. |
| `qat dispatch --merkle <hash>` | **NOT BUILT — NOT CLAIMED.** No HTML/SVG Mission Replay Card exists. |
| `qat arena --scenario aqaba-subsea --headless-smoke` | **NOT BUILT — NOT CLAIMED.** No arena command, no simulation output; when built it must be labelled a simulation. |
| `qat bunker --export <dir>` | **NOT BUILT — NOT CLAIMED.** No portable offline bundle command exists. |
| Windows native active defence in `qat-ring0` | **NOT BUILT — NOT CLAIMED.** Windows decisions remain `enforced=false` / `advisory`; no firewall block, process containment or real honeypot enforcement is claimed. |

#### P2 — post-launch roadmap

Every item here is **NOT BUILT — NOT CLAIMED** today. Full detail, current partial
pieces and exit criteria: [docs/ROADMAP.md](docs/ROADMAP.md).

- MCP 2026-07-28 **server** and conformance run (only the preview MCP client of
  2025-06-18 exists).
- A2A signed Agent Card; AG-UI event stream.
- Agent Skills export gated by **SkillEvaluator** (signed `SKILL.md` bundles from
  preview `qat-rsi` are not an Agent Skills conformance claim).
- SLSA / in-toto / Sigstore **Rekor** provenance (SBOM and SHA-256 manifests exist;
  no SLSA level, in-toto statement or Rekor entry is claimed).
- Independent evaluator (no third party, university or lab is engaged; no
  partnership or endorsement is claimed).
- QAT Proof v0.1 **IETF draft** and **Zenodo DOI** (the specification exists; no
  DOI is claimed).
- QAT Bench remaining tasks: QB-05, QB-06, QB-07, QB-08, QB-09, QB-10, QB-11,
  QB-12 (7 `not_run`, QB-07 `BLOCKED`).
- `qat wrap` — the "Catch the Escape" prompt-injection harness. The launch story
  is **not runnable in v1.0.0**; no `qat wrap`, `qat kill` or `qat demo` exists.
  The runnable tour is the deterministic evidence path in [docs/DEMO.md](docs/DEMO.md).
- `qat arena --scenario aqaba-subsea --headless-smoke`; `qat bench --svg`;
  `qat dispatch --merkle <hash>`; `qat bunker --export <dir>` (carried from P1).
- Windows native active defence (DNS sinkhole / firewall block / process
  containment / honeypot enforcement); Linux eBPF verification.
- Vector logo rollout to the app icon (and a `.ico` favicon set).

No date is promised for any item above. A date appears only with a receipt.

[1.0.0]: https://github.com/Yousofalali/qat/releases/tag/v1.0.0
