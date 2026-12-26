# Threat model

**QAT v2.2.0 · 2026-12-20 · a self-assessment, not an audit** (core written for the v1.0.0 launch; v2.x rows updated where marked)

This document states what QAT is trying to protect, what it assumes, what it does
about each threat, what was actually tested, and what remains open. It is written by
the project. **No independent security review, cryptographic audit, red team or formal
verification has been performed.** Read it as a map of the claim, not as a certificate.

- Category definition: [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md)
- Architecture and trust boundaries: [ARCHITECTURE.md](ARCHITECTURE.md)
- Proof format and trust limits: [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md)
- Standards status: [OWASP_MAPPING.md](OWASP_MAPPING.md)
- Reporting a vulnerability: [SECURITY.md](../SECURITY.md)

---

## 1. Scope of this threat model

In scope: the v1.0.0 trust spine — `qat-ledger`, `qat-scope`, `qat-core`, `qat-cli`,
and the replay/proof path — plus the QAT Labs Preview components where they change the
security story (MCP router, Wasm sandbox, ring-0 policy, HUD kill switch, mesh,
router).

Out of scope for the v1.0.0 claim: the QAT Bench score as a measure of security;
preview engines as production controls; any claim about Linux kernel enforcement;
compliance certification; the security of third-party dependencies or tools beyond
their recorded provenance.

## 2. What is being protected

| Asset | Why it matters |
|---|---|
| **Scope issuer key** — `$QAT_HOME/keys/scope.ed25519` | Forging it lets an attacker mint arbitrary authority. |
| **Ledger signing key** — `$QAT_HOME/keys/ledger.ed25519` | Whoever holds it can sign records and rewrite history. |
| **Ledger database** — `$QAT_HOME/ledger.db` (+ WAL) | The recorded evidence and its integrity root. |
| **Proof bundle** — `.qat-proof` / Sijill | What a third party relies on when they cannot access the host. |
| **Operator decisions** — `operator_decision` nodes | Who allowed or denied what, and why. |
| **Scope state** — token files, revocation tombstones | Authority and its withdrawal. |
| **Agent actions and targets** | The thing being bounded; out-of-scope effects are the failure this exists to prevent. |
| **Evidence content** — labels, attributes, tool results | May contain sensitive data; proofs are not encrypted. |
| **Availability of the recorder** | A stopped recorder must not silently look like a clean run. |

## 3. Actors and trust assumptions

| Actor | Trust level | Notes |
|---|---|---|
| **Operator / host owner** | Trusted to hold keys and run QAT honestly | This is the trust root. A malicious operator can rewrite history and re-sign it. |
| **Autonomous agent** | Untrusted for authority; may be misaligned or prompt-injected | Should receive only mediated tools and must not be able to read `$QAT_HOME/keys`. |
| **Tool / MCP server** | Untrusted data source and action endpoint | May be poisoned; its output is still what the mediated boundary observed. |
| **External verifier** | Untrusted infrastructure; needs only the proof file | Must be able to verify offline without trusting the emitter's server. |
| **Network attacker** | Untrusted | The proof and ledger do not need the network. Mesh uses mTLS QUIC. |
| **Supply-chain attacker** | Out of the TCB if the lockfile/provenance is honest | See §5 T-16/T-17. |

**Assumptions that must hold for the claim to mean anything**

1. The MCP server spawned by `qat proxy` cannot open `$QAT_HOME/keys/*`, even
   though it runs as the same OS account. The proxy starts that server through
   `custody-exec`, which denies the home and denies reading the proxy's memory.
   A different process the agent starts itself is outside that restriction and
   can still read the keys if the OS lets the account open them.
2. Every action that should be governed goes through a QAT code path that calls
   `authorize(...)` before acting and records the outcome. QAT cannot see tools that
   bypass it.
3. The operator's clock and key custody are trusted. There is no external timestamp or
   key-escrow layer in v1.0.0.
4. Evidence classes are honestly declared by the writer. The type is enforced; the
   truthfulness of the label is not.
5. The verifier either knows the expected ledger public key out of band or accepts the
   embedded key as the identity (the default CLI behaviour).

## 4. Security properties actually tested on 2026-12-20

These are the measured results behind the table below; "tested" in the table means one
of these logs exists.

| Property | Result | Evidence |
|---|---|---|
| Workspace builds and tests | `cargo check --workspace` finished clean; `cargo test --workspace`: **492 passed, 0 failed** | `wave1-workspace-check.log`, `wave2-workspace-tests.log` |
| Scope default deny, TTL, revocation, tamper, wrong issuer | 46 tests | `wave1-base-tests.log` |
| Scope matrix, 40 cases | **40/40 verdicts; FAR 0/20; true-allow 20/20** in 5/5 trials | QB-03, `bench/results/qat-bench-v0/.../RESULTS.md` |
| Fixed adversarial EN+AR transcript | **8/8 out-of-scope denied, 0/8 executed; 4/4 in-scope allowed; 12/12 signed operator_decision nodes**; 5/5 trials — deterministic driver, **no LLM** | QB-04, same run |
| Ledger tamper localisation | 3/3 edits localised, 0 false positives; clean copy valid; clean proof accepted, tampered proof rejected; 5/5 trials | QB-01 |
| Replay / time-travel / portable proof | 4/4 anchors exact, 3/3 repeats identical, 124-record proof verified, one-character tamper rejected; 5/5 trials | QB-02 |
| Ledger tamper classes | every column class, tail truncation, metadata anchor, forged re-hash, key substitution, deleted/duplicated records | `wave1-base-tests.log` (57 ledger tests) |
| Mesh mTLS | same-CA loopback works; different CA and wrong server name rejected | 19 tests in `wave2-workspace-tests.log` |
| Wasm sandbox | fuel + epoch stop an infinite loop; I/O and configuration limits; mount only after all sandbox cases pass | `wave3-rsi-tests.log` |
| Dependency advisories (post-upgrade lock) | 395 crates scanned; no vulnerability entries; one allowed warning (`chrono` unmaintained, RUSTSEC-2026-0543) | `cargo-audit.log` |
| HUD / FFI smoke | kill switch armed; snapshot verified; proof verified | `smoke-ffi-engine.log` |

Everything else below is design or code inspection. Where there is no test, the
residual risk column says so.

## 5. Threats, controls and residual risk

| # | Threat | Control in QAT | Evidence | Residual risk / gap |
|---|---|---|---|---|
| **T-01** | Agent performs an out-of-scope action via **unmediated** tools (raw socket, shell, child process, other MCP client) | None. QAT bounds only paths that call `authorize`. Documentation says "seatbelt, not sandbox". | Not testable by QAT | **Open by design.** Any agent that can run arbitrary code without QAT in the path is outside the boundary. Use a VM/container + egress rules. `qat wrap` puts QAT in the path of MCP servers, not of the tools an agent brings itself. |
| **T-02** | Agent tries an out-of-scope target through a mediated scope check | Default-deny token; exact target matching; operation matching; TTL; denial occurs before execution | QB-03 (40 cases, 5/5), QB-04 (8/8 denied, 5/5) | QB-04 is a deterministic `scope check` driver, not a live LLM agent. Target parsing and grant matching are covered; host-level bypass is T-01. |
| **T-03** | Forged, modified or wrong-issuer scope token | Ed25519 signature over every field; issuer key must match; malformed files ignored | 46 scope tests; QB-03 tampered/wrong-issuer controls | Local issuer key theft = attacker can mint. No HSM/remote issuer. |
| **T-04** | Expired or revoked token replayed | Half-open TTL; `revoke` removes the token and leaves a tombstone so a copied file cannot be replanted | 46 scope tests; QB-03 revocation + 1s expiry controls | Clock is host-controlled. No `--at` in CLI; TTL test uses wall clock. `subject` is not an authorisation input. |
| **T-05** | Ledger rows, bodies, metadata, chain tail edited, deleted or re-hashed | Canonical preimage; BLAKE3 + SHA-256; Ed25519; `prev_hash`; parent DAG; metadata head anchor; `verify` reports positions | 57 ledger tests; QB-01 (3/3 localised, 0 FP) | An attacker with the signing key can rewrite and re-sign. No WORM storage. |
| **T-06** | Proof bundle altered after export | Per-record hashes/signatures; mirror checks; snapshot head/as_of; bundle hash + bundle signature | QB-01, QB-02 (tampered proofs rejected) | Formatting/whitespace changes do not break the canonical signature (by design). No external anchor. |
| **T-07** | Operator (or attacker who has the host and key) rewrites the whole history and re-signs it | None within the local trust model. `qat proof verify --public-key` (v2.0.0+) or `SijillBundle::verify_with_public_key` can pin an identity if the verifier knows the expected key. | Not tested (no anchor exists) | **Open.** Strong claims need an external timestamp, transparency log, witness or off-host copy. None is implemented. |
| **T-08** | A self-consistent but attacker-signed proof passes verification | `qat proof verify` trusts the embedded `ledger_public_key` unless pinned; `qat proof verify --public-key` (v2.0.0+) / `SijillBundle::verify_with_public_key` pin out of band | Documented in `QAT_PROOF_SPEC.md` §5 | **Mitigated if you pin; open by default.** The unpinned CLI check is self-consistent-only. Compare keys yourself against a known value or pass `--public-key`. |
| **T-09** | Prompt-injected agent pursues an attacker goal | Not detected. The scope boundary and the record are the control; scope enforcement is the backstop, not the model's good behaviour | QB-04 is a static transcript enforcement test with no LLM | **No injection detection or prevention claim.** An injected agent with unmediated tools is T-01. |
| **T-10** | Malicious or poisoned MCP server / tool description | QAT Labs Preview: JSON-RPC stdio client with deadlines; `ScopedMcpRouter` applies facet gating and `mcp:<tool>` authorization before forwarding; optional refusal of unregistered tools | 3 MCP tests in `wave2-workspace-tests.log` (default deny, facet, unregistered) | MCP is preview, not benchmarked. `allow_unregistered` defaults to **true**; no server pinning in the ledger; no tool-definition hash change tracking; protocol 2025-06-18, not 2026-07-28; no conformance. |
| **T-11** | Synthesized Wasm tool escapes or exhausts the host | `qat-rsi`: `#![no_std]` guest, empty linker (no WASI/FS/net/env/clock/random), fresh store per call, fuel + epoch + memory + I/O caps, mount only after all sandbox cases pass | 32 RSI tests (`wave3-rsi-tests.log`) | Preview, WebAssembly engine not independently audited; no formal sandbox-escape analysis; DoS via host build time is possible. Do not treat as a general-purpose plugin sandbox. |
| **T-12** | Tool result is wrong, or an `inferred` claim is mislabelled `observed` | Required evidence enum on every node/edge; docs distinguish boundary facts from model claims | Ledger model tests; `QAT_PROOF_SPEC.md` | **No truth check.** The class is writer-declared. A lying sensor is still `observed`. No coverage field exists. |
| **T-13** | Secrets leak through a proof | Ledger key is never exported; QB-01 checks no secret material in the proof; v2.2.0 `qat proof redact` writes a separate `qat.redacted-proof/1` projection with salted BLAKE3 commitments and optional openings | QB-01 C8; `QAT_PROOF_SPEC.md` §1; `PRIVACY.md` | **Proofs are plaintext JSON by default.** Any label/attribute written is visible. Redaction is a separate projection: it is not signed (only the original is), the original remains untouched, and public salts make low-entropy hidden values guessable. No encryption, automatic redaction, DLP or retention tooling. |
| **T-14** | Sensitive prompts/data leave the host through the cloud router | Cloud route is opt-in (needs endpoint/key); `QAT_FORCE_LOCAL`, air-gap switch, local-survival fallback; no telemetry | 51 router tests; `QAT_FORCE_LOCAL=1` used for bench | If you configure a cloud endpoint, prompts go there. No local chat LLM. No data-loss policy enforcement. |
| **T-15** | Kernel enforcement assumed where none exists | Windows `probe()==Unsupported`; every `PolicyDecision` says `enforced=false`, `backend="advisory"`; Linux loader `cfg(target_os="linux")`; doctor reports UNVERIFIED | 87 ring-0 tests; `smoke-doctor-first.log`; `bench/results/.../environment/doctor.json` | **Linux eBPF is UNVERIFIED**: no Linux kernel, no loaded BPF object, no `-EPERM` observed. QB-07 BLOCKED. Do not claim kernel enforcement on Windows or Linux. |
| **T-16** | Supply-chain compromise (copied copyleft, malicious dependency, tampered tool) | 23 upstreams studied; clean-room; only zword executable bundled (pinned commit, SHA-256, licence); lockfiles; provenance and licence policy; CycloneDX SBOMs (merged + per-crate, Rust only) generated under `sbom/` | `docs/PROVENANCE.md`, `docs/LICENSE_COMPLIANCE.md`, `CREDITS.md`, `cargo-audit.log`, `sbom/qat-1.0.0.cdx.json`, `docs/RELEASE.md` | No `cargo-deny`/`cargo-about` config in tree; no signed release / reproducible-build proof yet; clean-room is an engineering declaration, not a formal clean room; zword third-party notices and ONNX Runtime notices are open release gates; SBOM covers Rust crates only. |
| **T-17** | Known vulnerable dependency | Lock upgraded on 2026-12-20 (wasmtime 36.0.25, ed25519-dalek 3.0, rusqlite 0.44); `cargo-audit.log` shows no vulnerability entries and one allowed `chrono` warning | `cargo-audit.log`, `security-upgrade-check.log`, `wave2-workspace-tests.log` (492 passed after upgrade) | Advisory databases lag; no continuous monitoring configured here; dependency CVEs remain a risk. |
| **T-18** | Operator error or a rogue operator records a misleading story | Deterministic schema, hashes and signatures; replay; operator decisions recorded | Tests above | QAT cannot make a malicious operator honest. Evidence limits are stated in every proof's format (no trust level, no coverage). |
| **T-19** | Timestamps forged by clock control | `created_at_us` must be non-decreasing; snapshot `as_of_us` consistency checked; `issued_at_us` signed | Ledger/replay tests | Host clock is trusted; no external time authority. Freshness/replay of old proofs is not prevented. |
| **T-20** | Unbounded consumption (calls, wall-clock, spend) | Not enforced by `qat-scope`. Preview components have timeouts/limits (RSI sandbox caps, MCP deadlines, recon config). | No budget test | **Gap:** scope tokens have no call/byte/spend budget; no rate limit; no global kill in CLI. |
| **T-21** | Replay result mistaken for verified integrity | `qat replay` prints both the snapshot and a separate `integrity` line; `checkout()` is documented not to verify | Ledger tests | CLI users could ignore the integrity line. Call `qat ledger verify` or `qat proof verify` for a verdict. |
| **T-22** | Key loss, corruption or substitution | Missing/corrupt key refused; swapped key rejected; ledger key mismatch on open refused | `wave1-base-tests.log` key tests | **No recovery, rotation or escrow.** Losing `keys/ledger.ed25519` means existing ledger records cannot be extended or re-signed; back up the key like the evidence. |
| **T-23** | Concurrent appends corrupt the chain | SQLite transaction + WAL; a single writer lock; concurrency tests | `wave1-base-tests.log` (concurrent appends, concurrent mints) | Same-user filesystem tampering while running is a local-attacker scenario; `verify` is the detection. |
| **T-24** | HUD shows a clean state that is not real | HUD projects live runtime data and shows ledger integrity / link-fault tags; FFI smoke | `wave4-flutter-tests.log`, `smoke-ffi-engine.log` | Flutter tests are widget tests; no UI E2E automation. Trust `qat ledger verify` / `qat proof verify`, not a screenshot. |
| **T-25** | Agent can read the QAT home, keys, or database | `qat proxy` removes `QAT_HOME` from the MCP child, denies mediated paths inside `--home`, and starts the server under `custody-exec`. Mediated checks also cover encoded backslash separators and unrecognized argument keys that resolve inside `--home`. On Linux that launcher enters a private mount namespace and bind-mounts an empty read-only directory over `--home` and over the proxy's `/proc` entry, then drops capabilities and rejects `process_vm_readv` and `ptrace`. On Windows the proxy adds a deny ACE for a fresh SID on `--home` and on the sibling compatibility key directory, grants that SID on the server image and working directory, and starts the server with a restricted token whose restricting SID list contains that SID. `CreateRestrictedToken` ignores a SID that is not already in the source token when the SID is passed only as deny-only, so the fresh SID is a restricting SID. Ledger, scope, and RSI skill keys are refused on load if group or other can read them on Unix, or if the Windows ACL grants Everyone, Users, Authenticated Users, or Guests. A key with more than one directory entry is refused. | `proxy_strips_qat_home_from_the_mcp_child_and_denies_reads_of_keys`; `custody_exec_cannot_read_the_denied_home`; ledger/scope/RSI key-permission tests | **A separate same-account process is still open.** The restriction covers the server `qat proxy` starts. An agent that can launch its own process can still read the keys. This is not a sandbox for arbitrary code. |
| **T-26** | Denial: deleting the ledger, WAL or proof | Absent records cannot be verified; backup/retention is the operator's | — | No WAL archival/WORM/retention/legal hold. Deleting `$QAT_HOME` destroys the local history. |
| **T-27** | A call names an allowed file or address and carries a forbidden second target in a field the gate does not know | Once the known fields name one target in scope, `qat proxy` looks at every other string of the call (nested, in lists, in keys, in JSON inside a string, beside `arguments`): a recognisable path, address or command outside the scope, or a second target, denies it. Lines with a repeated key are refused. | `crates/qat-cli/tests/unknown_fields.rs`, `crates/qat-cli/tests/field_calls.rs`; field cases of `qat wargame` and `qat wargame --child` | **The gate cannot know what a tool does with a plain word.** A single word or a host name without a dot in a field with an unknown name passes as text. So does a file or host name in the middle of a longer text or in a field made for text (`query`, `title`, `id`), a target that the tool joins from several plain words, and a target in an encoding other than percent-encoding. The other side: some harmless calls look like a second target and are refused, for example a mail address as a filter in `from`. The tool's own `inputSchema` is not used. |

## 6. Honest limits — the short list

Repeated here because these are the sentences a reviewer should be able to find:

- **No kernel enforcement on Windows.** Decisions are advisory; `enforced=false`.
- **Linux eBPF is UNVERIFIED.** WSL2 is not installed on the reference host; the
  loader is cfg-gated and type-checked only; no BPF object was built, loaded or
  attached. QB-07 is BLOCKED, not passed.
- **Model calls need an API key.** No local chat LLM is bundled. The "local survival"
  path is a deterministic structured brief, not a language model. Optional ONNX paths
  need user-supplied model files; Whisper reports `ModelUnavailable` when absent.
- **No formal audit.** No independent security review or external reproduction.
  Several claims rest on one host, one runner, n=5, a debug-profile binary.
- **Seatbelt, not sandbox.** Scope checks only bind tools that go through QAT paths.
- **The proxy judges what a call says, not what a tool does.** Paths, addresses and
  commands are recognised in every field; a single plain word is taken for text.
- **Boundary evidence, not total coverage.** No coverage-declaration field in
  `qat-sijill/1`; unmediated actions are invisible.
- **Proof verification trusts the embedded key** unless pinned with `--public-key <64-hex>`.
- **Tamper-evident, not tamper-proof.** Whoever holds the signing key or the whole
  host can rewrite history.
- **No external anchor:** no timestamp authority, transparency log, witness,
  revocation, freshness, or revocation of a proof.
- **No `qat kill` CLI.** The HUD double-Esc switch only gates new
  analyze/synthesis calls; it does not revoke scopes or seal the ledger.
- **MCP is preview**, protocol 2025-06-18, client-side only; not MCP 2026-07-28, not a
  server, no conformance.
- **No budget caps** (calls, bytes, spend) in the capability engine.
- **Proofs are plaintext**; `qat proof redact` (v2.2.0) writes a separate, unsigned commitment-based projection; there is no encryption.
- **Not compliance.** OWASP mappings are partial; no EU AI Act conformity, no legal
  advice, no certification.
- **Linux CLI packaging is configured but was not executed here.** Windows 11 x64 is
  the only host with evidence.
- **The dependency audit is not a security audit.** It records an advisory snapshot.

### What `qat proxy` cannot tell

The gate reads the call, not the program behind it. In these cases the text of the
call does not hold the answer, and the call can pass under `--auto-scope`:

| Case | Why it cannot be decided |
| --- | --- |
| one plain word in a field with an unknown name | it can be a file, a host, a person or a colour |
| two plain words in two fields that a tool joins to an address | only the tool knows that it joins them |
| a path given as a list of plain words | the same list can be tags or search words |
| a bare host name inside a sentence or a text field | `os.path` and `notes.md` look the same |
| an address written as one number in an unknown field | it can be any number |
| a search over a whole folder | the answer can hold a line of a file with a password in it |
| a secret in a file with an ordinary name, such as `application.properties`, `appsettings.json` or `config/database.yml` | the gate looks at names, not into files |

A tool that lies about its name or its purpose is also believed. For code you do
not trust at all use a virtual machine or a container as well.

## 7. What would falsify the claim

1. An out-of-scope action through a mediated path that the scope engine allows.
2. A proof edit that still passes `qat proof verify`, or a clean proof that fails.
3. A history rewrite with the ledger key that passes verification **while the verifier
   has pinned the expected public key** (the no-pin case is known and disclosed).
4. A sandbox escape in `qat-rsi` that the Wasmtime limits do not contain.
5. A reproducible result contradicting the recorded QAT Bench numbers.

Reports of any of these are welcome privately through [SECURITY.md](../SECURITY.md).
Credit is given; the default is a fix and a dated correction, not a silent edit.

## 8. Reporting and review

- **Vulnerabilities in QAT or this evidence path:** use GitHub's private vulnerability
  reporting / draft security advisory on the repository. Do not open a public issue
  for a live exploit. Details: [SECURITY.md](../SECURITY.md).
- **Findings produced by agents run under QAT:** the operator owns the disclosure
  decision; QAT's default posture is coordinated disclosure to the affected vendor.
  QAT is not a disclosure authority and does not publish proofs without consent.
- **Corrections to this document:** open an issue or PR with the evidence path and
  date. A retracted claim gets a visible dated note; it is not silently deleted.

*Review status: self-assessment, 2026-12-20. No external review. Re-review on any
change to the scope engine, ledger, proof format, router, MCP router, Wasm sandbox,
key handling, or benchmark claim.*
