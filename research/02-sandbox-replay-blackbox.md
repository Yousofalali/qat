# 02 — Sandbox, Blackbox, and Time-Travel Replay

**Research memo for the Aegis–Omega wave · QAT / Agent Flight Recorder**
**Author:** sandbox-scout (research subagent)
**Date written:** 2026-12-26 (America/Chicago)
**Access date for every URL in this memo:** 2026-12-26 unless the source itself states a different date
**Scope:** containment/runtime isolation, checkpoint-restore and copy-on-write, record/replay and deterministic execution, effect-gated speculative execution (trial → observe → seal → commit/rollback → replay), and a build order for QAT.
**Constraint honoured:** this memo is the only file written. No QAT code, schema, claim register, test, or benchmark was modified.

> **Evidence labels used below.**
> `[SHIPPED]` = documented in a released/current product page or official docs, checked against the primary source on the access date.
> `[PREVIEW]` = beta, alpha, experimental, or research preview explicitly labelled as such by the primary source.
> `[ROADMAP]` = planned or in progress and explicitly not yet a supported feature.
> `[DRAFT]` = standards draft / KEP / proposal not yet implemented.
> `[RESEARCH]` = paper or research prototype; not production.
> `[VENDOR]` = performance or guarantee claimed by the maker; **not independently reproduced here**.
> `[INTERNAL]` = QAT repository or local prior-art note; not external evidence.
> `[SECONDARY]` = reporting/analysis rather than primary documentation; used sparingly.

> **Reading rule.** A repository or product existing is not the same as the capability being shipped, and a benchmark printed by the vendor is not a QAT claim. I fetched and read the primary pages cited unless explicitly marked otherwise. I did **not** run QAT code, boot a microVM, restore a checkpoint, reproduce a vendor benchmark, or test a sandbox escape. Appendix B records verification limits and what would change the conclusions.

---

## 0. Bottom line up front

1. **The missing product is settlement, not isolation.** In December 2026 containment is a layered commodity: Firecracker, gVisor, Kata, Kubernetes Agent Sandbox, Anthropic's sandbox runtime, OpenAI hosted/self-hosted sandboxes, and Microsoft MXC all ship or preview strong confinement. **None of their primary docs offers a generic "run in trial → observe real effects → commit or roll back → prove what happened" primitive.** Managed sandboxes give you pause/resume/snapshot/fork; they do not give you an effect-class-aware settlement gate. QAT's defensible contribution is the **signed effect manifest + signed commit/rollback receipt + offline verifier + replayable evidence**, not another hypervisor.
2. **The closest prior art is Atomix** (`arXiv:2602.14849`, v2 2026-05-29), a transactional tool-use runtime that separates *which effects settle together* (a sealed transaction footprint) from *when earlier conflicting work is exhausted* (per-resource frontiers), with three effect classes: bufferable, reversible external, irreversible. It is an alpha research prototype (Python, single-process, adapter-mediated, compensation residue possible). QAT should adopt its **vocabulary and optimistic generation checks**, not claim its serializability or exactly-once properties.
3. **Checkpoint/restore became fast and mainstream on Linux in 2026 — but it is a state primitive, not a settlement primitive.** gVisor's 2026-11-12 post reports a 2 GiB sandbox restoring in **939 ms from disk / 71 ms from page cache** (author-reported `[VENDOR]`), down from 5,106 ms / 651 ms; `runsc checkpoint` has existed since 2018, and 2026 work added filesystem snapshots, GCS restore and integrity checks. Modal (gVisor memory snapshots), E2B, Daytona, Cloudflare, OpenAI Agents SDK snapshots and GKE Agent Sandbox snapshots all expose *some* saved-state API. **All of them preserve some combination of files/memory/processes; none commits external effects atomically.**
4. **CRIU's trust model is the cautionary tale.** CRI-O announced on **2026-12-04** that container-level restore is unsupported across all supported versions: a checkpoint reconstructs credentials, capabilities and seccomp state rather than the destination's requested security context, and CRIU requires fully trusted checkpoint input. Checkpoint *creation* remains supported. Kubernetes KEP-5823 (opened 2026-01-29, alpha design) defines Pod-level checkpoint/restore with explicit constraints: same-node, freeze window, established TCP connections closed, in-memory secrets persist, applications must cooperate, and checkpoint artifacts must be handled like Secrets. **Never restore an untrusted checkpoint; sign and encrypt snapshots and re-apply destination policy.**
5. **Windows changed materially in 2026, but not enough for transparent OS snapshotting.** Microsoft Execution Containers (MXC) became **generally available on 2026-10-07**: process containers (AppContainer on Windows, Seatbelt on macOS, Bubblewrap on Linux), Windows-only session containers, WSL containers, and an experimental microVM backend. The new `Experimental_CreateProcessInSandbox` Win32 API (still experimental, FlatBuffer `SBOX` spec, `processmodel.dll`) exposes AppContainer + filesystem/network policy + a proxy URL. But MXC is a **containment and policy** layer; its docs describe no pause/fork/commit. QAT's existing Windows AppContainer+Job Object backend blocks even loopback and, per its docs, has no per-operation denial records. A Windows-first blackbox must therefore start with a **materialized workspace trial copy or a workspace-layer overlay**, or wait for MXC to expose state management.
6. **Deterministic replay is real, but narrow.** rr 5.10.0 records/replays Linux application trees (x86-64/ARM, hardware performance counters, no Windows/macOS). Antithesis uses a deterministic hypervisor with a simulated x86-64 Skylake CPU and a controlled clock/network/entropy environment (product, no internet, not a general runtime). FoundationDB's Simulation controls an entire cluster in one single-threaded process. Replay.io is a Chromium fork that records browser sessions deterministically — Linux/macOS only, no native Windows build, WebGL/Web Audio unsupported, V8 baseline JIT disabled. WebContainers runs Node.js inside the tab (Chromium fully supported; Firefox/Safari alpha/beta; COOP/COEP required). **For QAT: L0 evidence replay (signed timeline + diff) is available now on all platforms; L1 execution replay is achievable first for Wasm guests with injected clocks/randomness and recorded host calls; native replay is a Linux-only server/CI lane via rr or gVisor; browser replay is a viewer, optionally a DOM/rrweb timeline, not arbitrary native re-execution.**
7. **QAT already owns the trust spine needed for this.** `qat-scope` (signed default-deny capabilities), `qat-ledger` (SQLite WAL + rkyv, canonical JSON, BLAKE3/SHA-256, Ed25519 per record, hash chain + parent DAG, `observed`/`inferred` evidence classes, 11 node kinds including `operator_decision`), `qat replay` (deterministic ledger-state checkout), `qat proof verify` (offline Sijill verification), `qat escrow` (proof-gated, idempotent release of a payload under a policy — a natural model for effect release), `qat-exec` (Wasmtime + signed capability certificates), `qat-flow` (structural taint replay) and `qat-rsi` (wasm32-wasip2 tool sandbox) are all in tree. At the time of writing, the released v2.5 CLI has no `qat run`/`qat trial` command and refuses write/execute MCP tools; **an uncommitted in-flight `qat-aegis` crate + `qat aegis` CLI appeared in the working tree during this research and implements the copy-based trial/proof slice** (see §0.2 and §8.0). It is not part of the v2.5 release and must not be described as shipped until merged and tagged.
8. **Local prior art already sketched the right first shape.** `EFFECT-GATE.md` (25 Dec 2026, outside the git tree) proposes: on Linux, run the command in a private **overlayfs view at the project's own path** (project read-only with secret files hidden underneath, empty upper layer on top), the upper layer being *the list of effects*; apply only if every touched file is unchanged; undo journal; `.git` last; symlinks never followed; `qat run -- <command>`; a new `qat-trial` crate; **Linux first** because unprivileged overlay mounts and write-confinement tests exist there, while the Windows wall blocks loopback and has no real-tool test. My independent research **confirms the problem and the effect-list/commit model** and sharpens the overlay caveats (overlayfs `EXDEV` on directory rename, `redirect_dir`/`index`/`userxattr`, Ubuntu 24.04 AppArmor userns restrictions, no memory/network/DB coverage), plus its 2026 context (MXC GA, gVisor C/R speed, Agent Sandbox snapshots, Atomix effect classes, CRI-O retreat, WASI 0.3). **It also supports the in-flight choice of a copy-based trial as the lower-risk first backend**; overlayfs remains an optional Linux acceleration.
9. **Build first, in one sentence:** **finish and harden the in-flight `qat-aegis` vertical slice** — snapshot → trial copy → confined run → real file-effect diff → declarative policy → optional optimistic commit with rollback → signed proof-of-effect receipt and offline/browser verification — with the P0 fixes in §8.0 (fail-closed confinement default, opt-in previews, crash/fault tests, copy-fidelity tests, explicit parent/operator decision for `ask`). Then add the egress gate and typed adapters for external effects; then deterministic Wasm replay; only then gVisor/Kubernetes server-tier snapshot backends. Overlayfs/ReFS/copy-on-write are **optional accelerations**, not the first build; a hypervisor, a record-replay debugger, a browser runtime, and CRIU are explicitly not first.
10. **What QAT must not claim:** that the trial is a security boundary for arbitrary code; that a record is complete (only what crossed a covered observer is recorded); that rollback undoes irreversible external effects; that commit across files and remote APIs is atomic; that a native process replays bit-identically on Windows/macOS; that a snapshot is safe to restore from an untrusted source; or that QAT provides serializability/exactly-once across agents.

### 0.1 Decision at a glance

| Question | Recommendation | Why |
|---|---|---|
| Build or buy containment? | **Buy/use OS primitives**: MXC/AppContainer on Windows, Landlock+seccomp+BPF-LSM on Linux, gVisor/Firecracker on Linux servers. Build only the **trial/effect/commit/replay layer**. | Isolation is commoditized; effect settlement is not. Security bugs in a home-grown sandbox would sink the trust story. |
| Trial workspace first | **Copy-based trial** (in flight as `qat-aegis`): `TreeManifest` + copy to a trial dir, secret/cache excludes, file-effect diff. **Overlayfs** (Linux; lower read-only, upper delta, `userxattr`, no `redirect_dir`) is an optional acceleration, not a prerequisite. | Copy avoids unprivileged-overlay/AppArmor/`EXDEV`/whiteout traps and works wherever the wall exists; overlay wins on speed/path fidelity but only after tests justify it. |
| Trial workspace on Windows | **Phase 1: materialized copy or ReFS block-clone for mediated tools**; Phase 2: MXC process container + proxy; **no transparent OS snapshot claim**. | QAT's AppContainer backend blocks loopback and has no overlay; MXC is GA but has no documented fork/rollback; Windows snapshot APIs are file-system/VM-level, not agent-level. |
| Containment for trial commands | **Existing qat-sandbox** on Linux (Landlock/seccomp; optionally BPF-LSM) and Windows (AppContainer+Job), or MXC when stable. **Fail closed**: default `Required`; network only as enforced; explicit unconfined runs cannot commit. | Reuses tested code and the signed scope; copy alone is not containment; the wall must be enforced and recorded. |
| Snapshot backend later | **gVisor checkpoint/restore** first for Linux server/CI; Firecracker only for highest assurance; **not CRIU**. | gVisor C/R is fast, owns its kernel state, and runs without CRIU; CRIU requires fully trusted checkpoints. |
| Effect semantics | **Three classes: bufferable, reversible external, irreversible (+unknown=fail closed).** Optimistic base-generation CAS now; per-resource frontiers only when parallel trials exist. | Directly from Atomix; avoids conflating "state restore" with "settlement". |
| Replay in browser | **Offline evidence timeline + diff + optional DOM/rrweb replay.** No native re-execution in the page. Wasm guests may re-execute. | Replay.io/WebContainers show the real constraints: browser runtimes are not general OS replay. |
| First deliverable | **Harden the in-flight `qat-aegis` copy-based trial slice (`qat aegis run`)**: trial copy, confined run, file-effect diff, policy, optimistic commit/rollback, signed proof, offline/browser verify. Add the §8.0 P0 fixes and §8.3 exit tests; overlayfs/ReFS as later acceleration. | It already implements the smallest end-to-end proof of the thesis; the remaining risks are confinement defaults, preview privacy, crash/fidelity tests, and human `ask` semantics. |

### 0.2 In-flight implementation note (read-only observation, 2026-12-26)

While this memo was being written, an **uncommitted `crates/qat-aegis/` crate and `qat aegis` CLI** appeared in the working tree (alongside modified `Cargo.toml`/`Cargo.lock` and `crates/qat-cli/`). It is not part of the v2.5.0 release and not in git history at this writing. It implements a **copy-based** version of the recommended first slice:

> snapshot a workspace (`TreeManifest`) → copy it to a trial directory → run the command under `qat-sandbox` confinement → diff file effects (create/modify/delete) → rule on the effects with a declarative policy → optionally commit allowed effects with per-effect preconditions and rollback on failure → seal a signed proof-of-effect receipt into the ledger and export an offline-verifiable bundle → verify offline (and, per its docs, in a browser verifier).

Its crate docs are explicit that OS confinement is real only when the backend reports `enforced: true`, that the receipt proves what the recorder observed and signed (not remote attestation), that previews are signed display hints, and that commit is optimistic/best-effort across files, **not a crash-atomic filesystem transaction**. That is the right honesty. It also cites this memo in its `lib.rs`.

**Recommendation update:** finish and harden `qat-aegis`; do **not** start a second `qat-trial` crate. In this memo, `qat-trial`/`qat run`/`qat.trial-*` are generic design labels; map them to `qat-aegis`/`qat aegis`/`qat-aegis.*`. My independent research supports the copy backend as the lower-risk first implementation (no unprivileged-overlay/AppArmor dependency, no whiteout/`EXDEV` traps, works with an OS wall on Linux/Windows where available); overlayfs and ReFS block-cloning remain useful *accelerations* if copy cost or path relocation proves unacceptable. The read-only review, P0 fixes and exit-test mapping are in **§8.0**.

---

## 1. Method, evidence quality, and how to read the claims

**Primary sources were preferred and fetched on 2026-12-26.** They include: the Firecracker repository `main` docs (design, snapshot support); Kata Containers' 4.0.0 release blog and GitHub release metadata; gVisor's architecture/platform docs, checkpoint/restore user guide, and 2026-11-12 checkpoint/restore blog; the Windows Developer Blog MXC post; Microsoft Learn `CreateProcessInSandbox`; the Linux kernel docs for Landlock, seccomp and overlayfs; the Debian `landlock(7)` ABI table; Kubernetes' Agent Sandbox docs/blog/roadmap, the 2026-01-21 Checkpoint/Restore Working Group announcement, KEP-5823, and the CRI-O 2026-12-04 post; Podman's restore manual; Anthropic's `sandbox-runtime` README and Claude Code sandboxing docs; OpenAI's Agents SDK and Agents API sandbox docs; Claude Managed Agents' self-hosting post; E2B, Modal, Cloudflare, Daytona and Turso AgentFS docs; rr, Antithesis, FoundationDB and Replay.io docs; WebContainers docs; WASI.dev's WASI 0.3 and roadmap pages; the MCP 2026-07-28 tools spec; Atomix's paper, HTML and README; in-toto, SLSA and Sigstore docs; and QAT's own docs and code model.

**Release facts** were checked through the GitHub Releases API on 2026-12-26:

| Project | Latest release observed | Date |
|---|---|---|
| Firecracker | v1.19.0 | 2026-12-17 |
| gVisor | release-20261226.0 | 2026-12-26 |
| Kata Containers | 4.5.0 | 2026-12-18 |
| Kubernetes Agent Sandbox | v1.0.15 | 2026-12-17 |
| Wasmtime | v52.0.1 | 2026-12-22 |
| rr | 5.10.0 | 2026-10-15 |
| Anthropic sandbox-runtime | v0.0.84 | 2026-12-18 |
| OpenAI Agents SDK (Python) | v0.30.0 | 2026-12-24 |

**Internal QAT sources consulted (not modified):** `docs/SANDBOX.md`, `docs/EXEC.md`/`crates/qat-exec/README.md`, `docs/AGENT_FLIGHT_RECORDER.md`, `docs/ARCHITECTURE.md`, `docs/COMMANDS.md`, `docs/ESCROW.md`, `docs/ROADMAP.md`, `crates/qat-sandbox/src/lib.rs`, `crates/qat-ledger/src/model.rs`, `crates/qat-verify-wasm/src/model.rs`, `README.md`; **in-flight read-only observation (2026-12-26, uncommitted):** `crates/qat-aegis/**`, `crates/qat-cli/src/aegis.rs`, `dist/aegis-*`; and the local notes `%USERPROFILE%\claude\missions\2026-12-24-qat\EFFECT-GATE.md`, `NEXT-LEVEL.md`, `BIGGER.md`. Those local notes are **design input, not evidence**; I did not validate their measurements, and I did not run the in-flight Aegis tests.

**Limits of this memo.**

- No code was run; no benchmark, escape, restore, commit or replay was reproduced.
- Vendor/author benchmarks (gVisor restore times, Firecracker densities, Agent Sandbox latency, Replay overhead) are labelled `[VENDOR]` or given as documentation claims.
- "Current as of 2026-12-26" is a snapshot. Release tags, KEP stages, roadmap items, and MCP/WASI versions move quickly; re-check before making a customer-facing claim.
- I read the **documentation**, not every source line, of each project. A documented limitation can be fixed in code without the docs changing; a documented capability can have bugs. Treat both as claims until tested.

---

## 2. What QAT already has — and what "replay" means today

QAT is not starting from zero. This table separates the existing trust spine from the missing trial layer. It is deliberately conservative; where QAT's own docs state a limit, I keep it.

| QAT surface | What is actually implemented | Relevant limit for a blackbox |
|---|---|---|
| `qat-scope` | Ed25519-signed, default-deny capability tokens; CIDR/domain/process/binary-hash/operation grants; half-open TTL; revocation tombstones; tampered/wrong issuer rejected. | Grants do not classify effects (bufferable vs irreversible); a new "trial write" authority and an effect policy are needed. |
| `qat-sandbox` | Linux: Landlock (filesystem; TCP bind/connect from ABI 4) + seccomp (process creation, dangerous syscalls, UDP); privileged: cgroup + BPF-LSM + connect4/6 reporting. Windows: AppContainer (no capabilities) + Job Object (`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, `ACTIVE_PROCESS`), workspace ACL for the AppContainer SID. `enforced` is true only when a backend was applied to this child and verified by the parent. macOS: no backend. | No overlay/trial view; no snapshot/restore; Windows blocks project loopback; Windows per docs has no per-operation denial records (`denial_reporting: false`); only Linux writes are tested in-tree. |
| `qat-exec` | Wasmtime sandbox for an untrusted core Wasm module (WASI preview 1) with no preopens/env/args/stdio/sockets; signed Ed25519 certificates gate `qat:cap.constant` and `qat:cap.now`; denials recorded. | Docs state it is a Wasm sandbox **inside** the host process, not an OS sandbox; host capability code and pinned issuer key are trusted; **WASI clocks/random remain ambient**; only `constant` and `now` are gated. |
| `qat-ledger` | Append-only SQLite WAL; rkyv bodies; canonical-JSON preimage; BLAKE3-256 id + SHA-256; Ed25519 per record; `prev_hash` chain + parent DAG; 11 node kinds; every node/edge carries `observed` or `inferred`; `.qat-proof` Sijill export. | 11 kinds are a closed enum (`host`, `service`, `binary`, `symbol`, `vulnerability`, `exploit_chain`, `patch`, `decoy_node`, `syscall_event`, `skill_artifact`, `operator_decision`). There is no `trial`/`effect`/`commit`/`rollback` kind. `qat-verify-wasm` keeps its own copy of the enum, so adding kinds touches both verifiers and the proof spec. |
| `qat replay` | Deterministic **ledger-state checkout** at head, record id/prefix, RFC 3339 timestamp or Unix microseconds: `{as_of_us, head, records, nodes, edges}`. | This is **evidence-state replay, not process or filesystem re-execution**. Checkout is deterministic but does not itself verify signatures; CLI runs `ledger.verify()` separately. |
| `qat proof verify` | Offline verification of the Sijill bundle: format, contiguous sequence, `prev_hash`, recomputed ids/hashes, signatures, parents/edges, mirror maps, head/as_of, bundle hash/signature. | Without `--public-key`, trusts the key embedded in the bundle; does not prove completeness (actions that never crossed QAT are absent); no coverage declaration. |
| `qat escrow` | Local proof-gated release primitive: `lock → released` only if a pinned proof verifies and policy passes over signed `operator_decision` records; idempotent re-check; `revoke`; signed state (v2.1.0); `--expected-proof-head`. | Revocation records intent only; payload bytes are not erased; it is not a bank/custodian. **Its release semantics are the closest existing analogue to effect commit** and should be reused conceptually. |
| `qat-flow` | Structural taint-lattice replay over a proof; blocks SECRET at untrusted egress sinks; causal blame. | Structural replay only; not a runtime DLP engine. Relevant to read/exfiltration effects in a trial. |
| `qat-rsi` / `qat-ring0` | Wasm `wasm32-wasip2` tool synthesis under fuel/epoch/memory limits and hot-mount only after sandbox cases pass; Linux BPF-LSM preview; Ring-0 runtime unverified per roadmap. | QAT Labs Preview; outside the core bench claim. `qat-ring0` Linux runtime is not a shipped enforcement backend for the trial layer. |
| `qat-cli` / HUD | `qat proxy` (stdio MCP gate), `qat wrap`, `qat replay`, `qat proof verify`, `qat escrow`, `qat dossier`, `qat evidence-room`, `qat exec`, Flutter HUD, static `verify.html`. **In-flight, uncommitted (observed 2026-12-26):** `qat-aegis` crate + `qat aegis run`, `qat aegis verify`, `qat aegis demo` copy-based trial/effect/proof slice (§8.0). | Released v2.5 has **no `qat run` or `qat trial` command**; the in-flight `qat aegis` is not shipped, not audited and not in v2.5. v2.5 is intentionally strict: write/execute MCP servers do not work behind it (only reading/listing/searching and requests to local computer pass). There is no Aegis schema in `schemas/` (schemas are Rust constants in the in-flight crate). |

**What "replay" means in QAT today.** `qat replay` reconstructs the signed ledger state at a point in time. It can tell a verifier *what QAT recorded and decided* at that moment, deterministically and offline. It cannot rerun a tool, reproduce a crash, or show the file diff an action *would* have produced. The second capability is a different product surface and should be named differently (e.g. `qat trial replay` vs. `qat replay`) to avoid shifting the meaning of an existing proof primitive.

### 2.1 The local effect-gate sketch, and how this memo updates it

`EFFECT-GATE.md` (local, 2026-12-25) made a clear decision: **"build it, but without a copy."** On Linux, run the command in a private view at the project's own path: the project read-only under one layer (secret files hidden), an empty layer on top. That top layer is the list of effects. Its rules table distinguishes apply / ask / refuse (ordinary changed files apply; ignored caches summarised; most deletions ask; security-sensitive files refuse; `.git` objects apply but unreachable commits ask; link/device/socket/setuid refuse; connection attempts blocked and listed; timeout or changed base refuses). Its smallest honest version is `qat run -- <command>` with apply, ask, refuse, undo and a signed record, **no network/proxy wiring**, **Linux first**, and a new `qat-trial` crate. It names the riskiest assumption: *everyday Rust/Node/Python commands still work in the view*. `NEXT-LEVEL.md` adds the product thesis: **"Stop judging what a command SAYS. Let it work, inside a closed copy, and judge what it DID. Then keep it, ask, or throw it away."**

This memo independently reaches the same starting point and adds 2026 evidence the sketch did not have. The in-flight `qat-aegis` implementation chooses the **copy** variant rather than overlayfs; §0.2/§8.0 explain why that is a defensible, lower-risk first backend and what to harden.

1. **Overlayfs caveats are concrete.** Default directory rename on a lower/merged directory returns `EXDEV`; `redirect_dir` changes that but is a security-relevant trade-off. `index=off` breaks hard-link propagation on copy-up. `userxattr` is required for unprivileged overlay mounts in user namespaces (Linux ≥ 5.11). Lower-layer read-only `MAP_SHARED` mappings do not see later changes; executed lower files are not protected by `ETXTBSY`; lower `st_atime` is not updated. These are exactly the "everyday command" failures the harness must measure.
2. **Unprivileged overlay is real but environment-dependent.** Overlayfs has been mountable in unprivileged user namespaces since Linux 5.11, but Ubuntu 24.04+ AppArmor restricts unprivileged user namespaces unless the launcher has a profile; Docker/CI can also block `unshare`/overlay. QAT must probe and **refuse** (recording why) rather than silently fall back to an unconfined run. These two points are why the copy backend is the lower-risk first implementation and overlay is an acceleration.
3. **The copy-free view is not enough for external effects.** gVisor/Firecracker/Agent Sandbox snapshots solve *state*, and Atomix supplies *settlement semantics*; the design must explicitly separate trial **state** (workspace view/memory snapshot) from effect **settlement** (what is allowed to become permanent).
4. **Windows has a new containment path** (MXC GA, 2026-10-07; experimental `CreateProcessInSandbox`) but no documented fork/rollback; Windows-first still means a workspace-level trial copy or mediated-tool effect capture, not transparent OS snapshotting.
5. **Deterministic replay's honest scope is Wasm + recorded inputs + Linux-native tools.** Browser replay is an evidence viewer, with optional DOM replay; replaying native code in a browser is not a 2026 capability.

---

## 3. Containment landscape (December 2026)

### 3.1 The layered stack

A useful mental model is four separate layers; conflating them is the most common design error:

1. **Kernel boundary** — the guest kernel is or is not the host kernel (microVM / user-space kernel / process sandbox / Wasm).
2. **Policy boundary** — files, network, devices, process creation, UI, credentials.
3. **State boundary** — can the runtime snapshot, clone, fork, pause, restore the workload?
4. **Settlement boundary** — which effects of the workload are allowed to become permanent, and what evidence exists for the decision?

Firecracker, gVisor, Kata, MXC, AppContainer and Landlock operate mainly in layers 1–3. **Layer 4 is the gap QAT fills.** A trial blackbox needs all four, but QAT should own layer 4 and *integrate* layers 1–3.

### 3.2 Comparison matrix — containment and execution backends

Legend: ✅ documented shipped; ◐ preview/partial/conditional; ❌ not offered/documented; n/a not applicable. "Effect observability" = native mechanisms for recording what the workload did, not a claim of completeness.

| Backend (status as of 2026-12-26) | Isolation and TCB | State capture / branch | Platforms | Native effect observability | Fit for QAT trial layer |
|---|---|---|---|---|---|
| **Firecracker v1.19.0** `[SHIPPED]` | KVM microVM; one VMM per VM; jailer/cgroups/seccomp recommended; guest kernel is a separate kernel. The design doc says host, API client and snapshot files are trusted; Firecracker does **no** network filtering. | ✅ full VM snapshot (memory + HW state); diff snapshots; memory mapped `MAP_PRIVATE`/CoW on load; ❌ Nitro Sandboxes have no paused state; hardware/CPU-config pinned; **not branch-safe with unique IDs** unless deduped. | Linux hosts (KVM); x86_64/aarch64. | Guest is opaque to host except MMDS/serial; block/network devices are host files/TAPs; no built-in request semantics. | Strong isolation for **Linux server/CI trial VMs**; not local Windows/macOS; snapshot trust and portability are heavy. Phase 4, not first. |
| **Kata Containers 4.5.0** `[SHIPPED]` (4.0.0 blog 2026-07-22) | OCI-compatible microVM per pod; Rust `runtime-rs` now default (Go deprecated); QEMU, Cloud Hypervisor, Dragonball; GPU passthrough with QEMU. | Depends on VMM/runtime; snapshot/restore not the headline of 4.0.0 docs I read; K8s-oriented. | Linux/K8s (x86_64, aarch64, s390x). | Container-level logs/audit; host sees VM not syscalls. | Best for **multi-tenant Kubernetes** requiring VM isolation; too heavy for a single developer desktop. Not first. |
| **gVisor release-20261226.0** `[SHIPPED]` | User-space kernel (Sentry) + Gofer; KVM, systrap (default, seccomp `RET_TRAP`) or ptrace (unsupported); syscall interception; no host kernel for guest. | ✅ `runsc checkpoint`/`restore` since 2018; 2026: split checkpoint/pages, parallel load, `O_DIRECT`, background restore, filesystem snapshots, GCS, GPU/TPU/integrity checks; `--leave-running`, application-driven `/proc/gvisor/checkpoint`; `restore` can be on another machine (per docs). | Linux only. | Sentry sees every syscall → best native observability of the container runtimes; still not semantic effect classification. | **Preferred snapshot/CPR backend for Linux server/CI.** Not local Windows/macOS. Phase 4. |
| **Microsoft Execution Containers (MXC)** `[SHIPPED]` GA 2026-10-07; microVM backend `[PREVIEW]` | Policy-driven layer; JSON schema + SDK; policy outside workload. Process container (AppContainer / Seatbelt / Bubblewrap), session container (Windows-only, separate account/session/desktop/clipboard/UI/input), WSL container, microVM (Windows 11 + Linux, experimental). Windows 365 support GA. | ❌ no documented snapshot/fork/commit. | Windows 11, macOS, Linux (process container); session/WSLc Windows only; microVM experimental. | Agent activity report for process containers (Windows) to craft least privilege; policy diagnostics; not an effect journal. | **Best Windows containment direction** for QAT's next sandbox backend; pair with workspace trial copy + egress proxy. `CreateProcessInSandbox` is still experimental. |
| **Windows AppContainer + Job Objects** (QAT current) `[SHIPPED]` OS; QAT backend `[SHIPPED]` | AppContainer no capabilities → no network including loopback; Job Object kill/process limits; workspace ACE for AppContainer SID. | ❌ no snapshot/overlay. | Windows. | Per QAT docs: no per-operation denial records; audit-log collection not implemented. | What QAT has today; preserves the "wall" but cannot host the trial delta view. Keep as baseline; add MXC/proxy, trial copy. |
| **Linux Landlock + seccomp (+ BPF-LSM)** (QAT current) `[SHIPPED]`/`[PREVIEW]` | Unprivileged: Landlock filesystem + TCP (ABI 4) and seccomp; privileged: cgroup + BPF-LSM + connect filters. Landlock ABI 12 (kernel docs Nov 2026) adds capability and namespace rules; ABI 10 UDP; ABI 9 Unix sockets; ABI 8 `RESTRICT_SELF_TSYNC`. | ❌ no state capture; it is a policy wall. | Linux ≥ 5.13 for ABI 1; ≥ 6.7 for TCP; newer ABIs require newer kernels. | Denial events on privileged BPF-LSM; Landlock is silent; seccomp can log/notify. | **Reuse for trial commands.** Upgrade path: TSYNC, Unix-socket and UDP rules, `userxattr` overlay view. |
| **Anthropic sandbox-runtime (`srt`) v0.0.84** `[PREVIEW]` | Beta research preview; no container. macOS `sandbox-exec` (Seatbelt), Linux Bubblewrap + netns, **Windows dedicated local `srt-sandbox` account + write-restricted token + WFP egress fence + proxies**; allowlist HTTP/SOCKS proxies; `--control-fd` config updates while running; violation monitoring on macOS. | ❌ no snapshot/rollback. | macOS, Linux, Windows. | Proxy request logs; macOS violation log store; Windows caveats: thread token changes and system-service traffic not covered. | Good **egress-gate pattern** and cross-platform UX reference; not a trial/settlement engine. |
| **WASI 0.3 / Wasmtime 52.0.1** `[SHIPPED]`; QAT `qat-exec` `[PREVIEW]` | Wasm sandbox; capability imports; WASI 0.3.0 (2026-06-11) moves async into the Component Model (`async func`, `stream<T>`, `future<T>`, removes `wasi:io`); Wasmtime 46+ enables 0.3 by default; `jco` supports it. | Deterministic **by construction only if** clocks/random/imports are controlled; Wasmtime fuel/epoch interrupts; QAT has fuel/epoch/memory limits. | Wasm portability (host runtimes; browser for some guests). | Host calls via imports; QAT's signed capability calls; memory/IO limits; no ambient permissions beyond WASI. | **Best deterministic replay lane** for tools that can be compiled to Wasm; not general Python/Node/shell. Phase 3. |
| **WebContainers** `[SHIPPED]` product | Browser-based Node.js runtime in the tab; Chromium fully supported; Safari 16.4 TP and Firefox alpha/beta; requires `SharedArrayBuffer` + cross-origin isolation (COOP/COEP); third-party cookie blockers can break it. | In-memory/ephemeral browser runtime; not a kernel snapshot; not a subprocess VM. | Desktop browsers (Chromium primary). | JS-level file/process API; no native syscall visibility. | Useful for a **browser demo or JS guest replay**; not a containment boundary for QAT's native tools. |
| **Kubernetes Agent Sandbox v1.0.15** `[SHIPPED]` orchestrator; snapshots `[PREVIEW]` | SIG Apps CRD/controller; **orchestrator only** — delegates isolation to RuntimeClass (gVisor/Kata); Sandbox, SandboxTemplate, SandboxClaim, SandboxWarmPool; stable identity, persistent storage, lifecycle pause/resume; auto suspend/resume and scale-to-zero `[ROADMAP]`. | GKE docs: Python-only `PodSnapshotSandboxClient` freezes a **gVisor-protected** sandbox and restores later via `podsnapshot.gke.io`; per-sandbox grouping; snapshot/suspend/resume is **not a general branch/commit API**. Roadmap: scale-to-zero, auto suspend/resume, claim-time network policy, FQDN allowlists `[ROADMAP]`. | Kubernetes; GKE Autopilot for the documented snapshot flow. | Pod-level logs/metrics; isolation runtime-dependent; no effect journal. | Server-tier deployment target for Linux, not a first build for a desktop gate. |

### 3.3 What the containment matrix means

- **Do not build a hypervisor or a new kernel sandbox.** Every serious isolation property QAT needs already has a maintained implementation; the hard part is the *trial state + effect settlement* layer and the evidence around it. QAT's own docs already say it is "a seatbelt for mediated tools, not a sandbox for arbitrary code"; the effect gate changes the product surface, and the honest way to change it is to lean on OS sandboxes rather than reimplement them.
- **Containment is per-platform, so claims must be per-platform.** Claude Code's own docs are refreshingly direct: Bash sandboxing "isn't a security boundary. Anyone who can choose the commands Claude runs … can get around it. One way is to have Claude rerun a command outside the sandbox. To limit what Claude Code itself can reach, run it in a container or virtual machine." That is the right epistemic posture for QAT too: a sandbox confines the process tree you put in it; it does not confine an agent that has another shell or another mediated path. [Claude Code Bash sandboxing docs](https://docs.claude.com/en/docs/claude-code/sandboxing) `[SHIPPED]`
- **Partial mediation is the norm.** Claude Code's docs state that its sandbox covers commands from the Bash/PowerShell/Monitor tools (and subagents), but **not** built-in Read/Edit/Write tools, command hooks, or local MCP servers, which run outside the sandbox. QAT's equivalent partiality is: `qat-sandbox` confines the wrapped process, `qat proxy` sees MCP calls, and everything else is outside coverage. A blackbox must publish a **coverage declaration** and refuse to claim more than it covers.
- **Network is the only place irreversible external effects usually originate.** Firecracker explicitly does no network filtering; MXC and Anthropic's `srt` expose policy and a proxy; Kubernetes needs NetworkPolicy/Cilium; OpenAI hosted sandboxes offer allowed-domain lists (exact hostnames, no wildcards, subdomains/redirects separately, stdio MCP needs network enabled). QAT's trial layer should default network to **closed**, allowlist via a local proxy, and treat write-like network calls as external effects requiring classification. [OpenAI hosted sandboxes](https://developers.openai.com/api/docs/guides/agents-api/environments/openai-hosted.md) `[SHIPPED]`; [srt README](https://github.com/anthropics/sandbox-runtime) `[PREVIEW]`.

### 3.4 Containment failure modes to design against from day one

1. **Escape via another path.** The agent has a shell outside the sandbox, a hook, a local MCP server, a built-in editor tool, an IDE extension, or another process with the user's privileges. Mitigation: coverage declaration; run the whole mediating harness inside the wall where possible; refuse to claim "agent containment".
2. **Network bypass.** Raw sockets, UDP/DNS/DoH, IPv6, loopback services, host services acting on the agent's behalf, SNI vs Host mismatches, redirects, proxy auto-config bypass. Firecracker does no filtering; `srt` explicitly documents Windows WFP blind spots (token swapping on a thread, traffic carried by system services); Landlock cannot filter by IP address (QAT docs). Mitigation: deny by default at the OS layer and at the proxy; no loopback unless mediated; DNS pinned and logged; test redirects/subdomains.
3. **Configuration drift / defaults.** `srt` now fails closed when a settings file exists but is empty/unreadable/invalid instead of silently falling back to weaker defaults; `CreateProcessInSandbox` ignores filesystem/network fields if `app_container=false` and returns `E_INVALIDARG` for paths/capabilities without AppContainer. Mitigation: validate policy, fail closed, verify enforcement from the parent (QAT already records `enforced` only after parent verification).
4. **Kernel/API bugs.** Firecracker's own threat model assumes the host kernel/KVM is trusted; seccomp docs say "System call filtering isn't a sandbox"; gVisor's Sentry is a large Go user-space kernel. Mitigation: layers (microVM/gVisor for high assurance, AppContainer/Landlock for local); keep the trust statement explicit; don't market as "unbreakable".
5. **Identity/profile reuse.** `CreateProcessInSandbox` says two sandboxes with the same `identity` share an AppContainer profile and therefore permissions; identity must not collide with an installed MSIX package family name; nested AppContainer calls are blocked. Mitigation: unique per-trial identity; revoke ACEs/profile data on teardown; never reuse names.
6. **Job-object nesting.** `CreateProcessInSandbox` creates its own Job Object; parent job limits still apply, but callers using their own job hierarchy must account for it. QAT's current Job Object limits can interact. Mitigation: design the Job/cgroup ownership deliberately; test kill-on-close and child process trees.

---

## 4. Checkpoint/restore, copy-on-write, and trust

### 4.1 State primitives compared

| System (status) | What is saved | Can it branch/clone? | Portability | Trust/security notes |
|---|---|---|---|---|
| **gVisor `runsc checkpoint`/`restore`** `[SHIPPED]` | Kernel objects (`checkpoint.img`), memory map (`pages_meta.img`), raw pages (`pages.img`), optional filesystem (`fs/`). `restore` brings it back on same or different machine. `--compression=none` default; `--direct`/`--direct-io`; background restore; GCS image path. | Restore into a new container; `--leave-running` keeps source; application-driven `/proc/gvisor/checkpoint` lets the workload distinguish `resume` vs `restore`. | Docs: same or different machine; Podman notes gVisor restores without CRIU, does not support `--file-locks`, `--import-previous`, `--pod`, `--tcp-close`, `--tcp-established`; set `--runtime` to the runtime that created it. | Checkpoint input is sensitive; CRI-O's trust discussion is about CRIU, but the same "restore reconstructs process state, not destination policy" logic applies to any process-level checkpoint. Use only trusted images, integrity-check, bind to policy. |
| **Firecracker snapshots** `[SHIPPED]` | Guest memory + emulated HW state (+ user-managed disk files); full and diff snapshots; memory loaded on demand with CoW. | Restore in another Firecracker process; clones share read-only memory/disk; **network/vsock connections not guaranteed to survive**; vsock listen sockets remain. | Snapshot format version fixed per binary; **must resume on identical software/hardware**; limited older-kernel case table only; GIC version must match on arm64; MSR/TSX caveats. | Snapshot files are trusted by Firecracker; only basic sanity checks plus a 64-bit CRC; no auth/encryption built in. Reusing a snapshot to run multiple VMs duplicates unique IDs/randomness/tokens; VMGenID reseeds the guest kernel PRNG on Linux ≥ 5.18, but **userspace cached identifiers/tokens are still duplicated**. |
| **CRIU / Podman / CRI-O** `[SHIPPED]`, trust-sensitive | Process memory, registers, open resources, credentials, capabilities, seccomp state; container archive can be wrapped as an annotated image. | Podman documents checkpoint/restore; CRI-O **no longer supports** container-level restore (2026-12-04); checkpoint creation remains. | Same host/CPU constraints in practice; `podman restore` docs: restoring uses the **complete security context from the checkpoint** (capabilities, Seccomp, SELinux, AppArmor); only fully trusted checkpoints. | CRI-O: security-context bypass and checkpoint file-write advisories; CRIU security model assumes authentic, confidential, untampered input; the integration cannot enforce that. Pod-level work tracked in KEP-5823 is not yet supported. |
| **Kubernetes KEP-5823 Pod-level checkpoint/restore** `[DRAFT]` | Runtime state of a Pod; `PodCheckpoint` API; `Pod.spec.restoreFrom`; kubelet watches objects; `PodRestoreAuthorization` pins the restoring Pod to the checkpoint's node. Alpha scope is single-Pod, same-node warm start/rollback; cross-node migration is a non-goal. | Sequential re-restores from different `PodCheckpoint`s are described as a legitimate rollback/warm-start use case. | Same node in alpha; node affinity injected; source Pod `Running` only (Stopped reserved for migration); established TCP connections are **closed** at checkpoint; IP preservation requires CNI work. | Namespace-scoped; checkpoints handled like Secrets; in-memory secrets/tokens persist; applications must cooperate; probes suspended during freeze; "checkpoint artifacts are sensitive memory dumps". `Pod.spec.restoreFrom` is mutable; `sourcePodName`/UID immutable. |
| **Modal sandbox snapshots** `[SHIPPED]` | Three types: **filesystem**, **directory**, **memory** snapshots; memory snapshots include container filesystem mutations + entire process tree; no live network connections or NVIDIA GPU state. Docs: memory snapshots expire after 7 days and cannot currently be extended; filesystem/directory default 30 days (configurable/opt-out). | Docs list "branching your Sandbox's state to test different code changes independently"; restore with `ExperimentalFromSnapshot`; memory snapshot of a snapshot inherits expiry. | Provider-specific; `[VENDOR]` docs; gVisor-based for memory snapshots (Modal blog). | Vendor-managed trust; snapshot contents sensitive; short retention. |
| **E2B pause/resume & snapshots** `[SHIPPED]` | Pause saves filesystem **and memory** (processes, loaded variables); filesystem-only mode reboots on resume; snapshots page distinguishes pause (one-to-one resume) from snapshots (create new sandboxes from a snapshot). | Snapshots seed new sandboxes; paused sandbox resumes same sandbox. | Vendor-hosted; memory resume preserves running state; filesystem-only lighter. | Vendor-managed; docs note pause-refusal behaviour rolling out; state contains memory secrets. |
| **Daytona snapshots** `[SHIPPED]` | VM sandboxes: fork, pause/resume, memory snapshots (hot) and cold filesystem snapshots; container sandboxes do **not** support memory snapshots. | Fork VM sandboxes; create sandboxes from snapshots. | Memory snapshots are VM-only; provider-specific. | Vendor-managed. |
| **Cloudflare Sandbox SDK** `[SHIPPED]`; container snapshots `[PREVIEW]` | Saves **writable root filesystem only**; explicitly **not** mounted directories, memory, or running processes. Public beta. | Start same or new instance from snapshot; if stored snapshot cannot be restored, request fails — **no fallback to image**. | Provider-specific; snapshot is container filesystem. | Docs warn a command writing while snapshot runs can succeed then disappear; serialize operations; snapshot is not a transaction. |
| **OpenAI Agents SDK sandbox snapshots** `[SHIPPED]` | A snapshot is "saved workspace contents used to seed a fresh sandbox session"; sessions can resume live sandbox state or serialized session state; mounted remote storage is **skipped** by snapshot/persistence flows. | Seed a new run from saved files/artifacts; provider-dependent. | Provider-dependent; local/remote snapshot examples in SDK. | Not a memory/process checkpoint in the Agents SDK docs; does not gate external effects. |
| **Agent Sandbox `PodSnapshotSandboxClient`** `[PREVIEW]` | GKE docs: freeze a **gVisor-protected** sandbox and restore state on resume; uses `podsnapshot.gke.io` CRs; Python-only in the SDK; per-sandbox snapshot grouping; suspend/resume lifecycle. | Restore its own previous snapshots; grouping policy can be shared across a template at platform level. | GKE Autopilot + gVisor node pool; not a portable snapshot format. | Provider-managed; snapshots contain memory; not a commit primitive. |

**Reading of the table.** State capture is useful for three QAT jobs: (a) **fast trial starts** (warm base snapshot), (b) **branching** what-if trials, and (c) **rollback of in-memory work**. None of those is the same as (d) **settling external effects**, and only (a)/(c) are available on a typical local Windows machine. The design in §7 therefore does not assume any of these backends for the MVP.

### 4.2 Copy-on-write filesystems and overlayfs

**Overlayfs semantics that matter to a trial layer** (from the Linux kernel docs, fetched 2026-12-26):

- **Copy-up.** A lower file is copied to the upper layer on first write (or metadata change, or hard-link creation). The copy-up copies metadata and extended attributes; after copy-up, the overlay provides direct access to the upper file.
- **Whiteouts and opaque directories.** Removing a lower file/dir is recorded in the upper layer as a character device `0/0` or a zero-size file with `trusted.overlay.whiteout` xattr; opaque directories use `trusted.overlay.opaque="y"`. These markers are *not* ordinary file contents: a naive "tar the upperdir" commit must interpret them, or it will resurrect deleted files or copy whiteout devices into the project.
- **Directory renames.** By default, renaming a lower or merged directory returns `EXDEV` (cross-device-link error). `redirect_dir=on` copies up the directory and stores `trusted.overlay.redirect`; some tools will cope with `EXDEV` (e.g. `mv` recursive copy) and some will not. `redirect_always_follow` is documented as a less secure configuration.
- **Hard links.** With `index=off` (a common default), copying up a multiply-linked file "breaks" the link; changes are not propagated to the other names. A trial that expected hard-link semantics could diverge from the real project.
- **Non-POSIX behaviours.** Lower files opened read-only and `MAP_SHARED`-mapped do not reflect later changes; executing a lower file then opening it for write/truncate is not denied with `ETXTBSY`; `st_atime` is not updated for lower reads.
- **Mount options and unprivileged use.** `userxattr` forces `user.overlay.*` xattrs and "is useful for unprivileged mounting of overlayfs"; overlayfs has been mountable in unprivileged user namespaces since Linux 5.11 (kernel release notes; secondary), but distro/container policy can still block it — Docker's docs note that Ubuntu 24.04+ enables restricted unprivileged user namespaces by default unless an AppArmor profile allows the launcher. `volatile` mounts are not crash-durable; do not use them for a trial whose effects might be committed.
- **Permission model.** Overlayfs stashes credentials used for lower/upper access; this is a security-relevant detail if the view is mounted by a more privileged process than the workload.

**QAT implication.** The overlay upper layer is an excellent *effect diff* for a read-only project + writable trial, exactly as `EFFECT-GATE.md` says. But "the upper layer is the list of effects" needs a parser that classifies **create / modify / delete (whiteout) / opaque directory / rename / metadata-only copy-up / special file / hard-link**, and a commit engine that reproduces those semantics in the real tree. `git status`-style summaries are not sufficient for the commit.

**Windows copy-on-write building blocks** (not a seamless overlay):

- **ReFS block cloning** (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`): copy-on-write at cluster granularity; ReFS allocate-on-write; restrictions apply (volume/filesystem support; Windows 11 24H2+ client ReFS per secondary sources; server 2016+). It clones files efficiently but is **not** a directory overlay with whiteouts; QAT would still need to materialize a trial tree and diff it. Primary doc: [Block Cloning — Win32 apps](https://learn.microsoft.com/en-us/windows/win32/fileio/block-cloning).
- **VHDX differencing disks**: a differencing VHD represents the current state as modified blocks relative to a parent; used for point-in-time snapshots/backups. That is a VM-level mechanism; mounting and using it for a per-agent workspace adds significant complexity and privileges. Primary: [MS-VHDX overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/83f6b700-6216-40f0-aa99-9fcb421206e2).
- **AgentFS** (Turso, `[PREVIEW]`/beta; 0.4 blog 2025-12-31): a SQLite-backed filesystem with a CoW overlay — host directory as read-only base, SQLite delta layer, whiteout table, FUSE on Linux + user/mount namespaces, NFS + `sandbox-exec` on macOS; the blog explicitly says the **overlay alone doesn't prevent writes outside the working directory**, so it combines it with namespaces/read-only remounts. It is a strong existence proof for a workspace-layer overlay with a portable delta store; it is not a signed commit/rollback gate and does not list Windows. [AgentFS overlay blog](https://turso.tech/blog/agentfs-overlay) `[PREVIEW]`

**What CoW does not solve.** Only file contents/metadata under the overlaid paths. It does not capture: processes, memory, open network sockets, in-memory caches, databases' own pages/WAL, kernel state, Windows registry, system services, scheduled tasks, device/GPU state, or remote APIs. A trial that writes through a database, a daemon, or an external service is outside the overlay's evidence unless those effects are separately mediated.

### 4.3 Snapshot trust and lifecycle rules

These follow directly from Firecracker, CRIU/CRI-O, Podman, KEP-5823 and the cloud sandboxes:

1. **Treat snapshots as secret material.** They contain process memory, environment variables, credentials, cached tokens and filesystem contents. KEP-5823 explicitly says to handle them like Secrets; CRIU/Firecracker/Podman say only fully trusted input.
2. **Authenticate and encrypt at rest and in transit.** Firecracker leaves snapshot authentication/encryption to the integrator; it performs only basic sanity checks, including a 64-bit CRC. Sign the snapshot manifest and encrypt blobs; bind the snapshot to the expected base image/toolchain policy; verify before restore.
3. **Re-apply destination policy on restore.** A restored process can carry credentials, capabilities and seccomp state from its origin. Do not assume the destination's Kubernetes security context (or QAT scope) overrides what the checkpoint reconstructs.
4. **Do not clone uniqueness.** Restoring the same snapshot multiple times duplicates tokens, nonces, session IDs, cached randomness and userspace cached identifiers. VMGenID helps the Linux kernel PRNG, not application state. For a trial clone, rotate/inject fresh secrets and identifiers at restore, or forbid secret-bearing snapshots.
5. **Record the compatibility envelope.** Firecracker requires identical hardware/software; gVisor/Podman have flag/runtime constraints; Daytona memory snapshots are VM-only. Record CPU model, hypervisor/runtime version, kernel, feature flags, and base image digest; refuse a restore outside the envelope.
6. **Expire and garbage-collect.** Modal's memory snapshots expire after 7 days; Cloudflare snapshots have no image fallback; Agent Sandbox's GKE snapshots are per-template/grouping-policy dependent. A trial layer needs explicit retention, deletion on rollback, and an audit record of deletion (without retaining the secret content).
7. **Never build the trial layer on untrusted CRIU restore.** CRI-O's 2026-12-04 withdrawal is the clearest public statement of the integration problem; even if Podman still supports it, the security model requires fully trusted checkpoints and destination policy discipline.

### 4.4 What this means for QAT's first build

- **Use a copy-based trial workspace first** (in-flight `qat-aegis`), with a clean fork/snapshot port so an overlayfs (Linux) or ReFS-block-clone (Windows) backend can be added later without changing effect/commit semantics.
- **Do not expose snapshot restore as a user feature in Phase 1.** The first slice is a *workspace trial*, not a process snapshot. That keeps the security surface small and the test matrix tractable.
- **Keep a `coverage` declaration in the effect manifest** so a reader knows whether memory, network, DB, or only files were covered. A manifest that silently omits external effects is worse than no manifest.

---

## 5. Record/replay and deterministic execution

### 5.1 What each replay technology actually replays

| Technology (status) | What is replayed | Determinism scope / requirements | Platform | Limits that matter |
|---|---|---|---|---|
| **rr 5.10.0** `[SHIPPED]` | Whole process trees and threads; deterministic replay with reverse execution in gdb; "record once, replay forever"; durable, compact traces portable between machines; multi-process workloads including containers. | Records/replays all inputs and scheduling effects; requires hardware performance counters and supported microarchitecture; kernel ≥ 4.7; some VM/cloud configs work, **no known Xen configs**. | Linux only (Intel Nehalem+, certain AMD Zen+, certain AArch64). | Same recording replayed, not a counterfactual branch with new inputs; replay is not a commit mechanism; CPU/VM constraints make it CI/host-specific; no Windows/macOS. `[rr README/docs]` |
| **Antithesis** `[SHIPPED]` product | Entire containerized system in a controlled deterministic simulation; multiverse/exploration and triage. | Custom deterministic hypervisor; simulated **x86-64 Intel Skylake** CPU on a single core (product page); CPU speed strobing, limited CPU share, clock/entropy control, no external internet, isolated network namespace, `/etc/hosts` injection, `/dev/random` and `/dev/urandom` supplied by the platform, ~10 GB memory, output-sink directory, instrumentation via `libvoidstar.so` in `/etc/ld.so.preload`. | Service (containers; x86-64 only; Linux 6.x kernel; no nested hardware virtualization). | Not a general production runtime; simulation semantics differ from real timing; apps must cooperate (random sources, output, some library workarounds); proprietary service. `[Antithesis environment docs]` |
| **FoundationDB Simulation** `[SHIPPED]` in FDB | An entire FDB cluster simulated deterministically inside one single-threaded process; failures, network, drives, machines; seeds reproduce runs. | Determinism is designed into Flow (async C++ runtime) and every simulated component; Buggify fault points; simulation steps time; ~10:1 real-to-simulated; enormous nightly simulation volume. | FDB codebase/Flow only. | Cannot be lifted to arbitrary binaries/tools; demonstrates that determinism requires whole-runtime control; useful as a design and testing philosophy, not an API. `[FDB testing docs]` |
| **Replay.io / Replay Browser** `[SHIPPED]` | Browser sessions: DOM, JS execution, network, etc.; deterministic time-travel in Replay DevTools; Replay MCP for agents; Playwright integration. | Fork of Chromium 108 with library-call hooks (memory allocation, sockets, files, timers) rather than instrumenting JS; V8 baseline JIT disabled for determinism; recording adds overhead. | Linux x86-64, macOS x86-64/ARM; **no native Windows build** (Linux build under WSL); Replay QA cloud works from any OS. | Web Workers/Canvas/Wasm work; **WebGL and Web Audio not yet supported**; Chrome extension records inputs and re-executes, which "can differ from the original session in timing-sensitive code"; external product/cloud. `[Replay Browser docs]` |
| **WebContainers** `[SHIPPED]` product | Node.js toolchains and commands inside a browser tab, client-side, with virtual filesystem and process API. | Not a deterministic replay engine by itself; re-execution in browser; depends on V8/Node semantics; COOP/COEP + `SharedArrayBuffer`; third-party cookie blockers can break it. | Chromium fully supported; Firefox/Safari 16.4 TP alpha/beta; desktop browsers. | No native Linux binaries/arbitrary OS; no host syscall boundary; browser runtime differences; not a QAT containment boundary. `[WebContainers intro/browser support]` |
| **Wasmtime + WASI** `[SHIPPED]`; QAT `[PREVIEW]` | A Wasm module + its host calls; WASI 0.3 native async and component model; fuel/epoch/memory limits. | Deterministic **if** imports (clock, random, filesystem, network, environment) are controlled/recorded; Wasm semantics avoid most OS nondeterminism; concurrency/threading features still evolving. | Wasm runtimes everywhere (native, browser); QAT `qat-exec` is WASI preview 1 with ambient clocks/random and only `constant`/`now` gated. | Only tools compiled to Wasm; host imports define the effect surface; QAT's current clocks/random gap must be closed for replay. `[WASI.dev; qat-exec README]` |
| **QAT evidence replay** `[SHIPPED]` | Signed ledger state at a record id/timestamp/head; proof export/verification; offline dossier/evidence room. | Byte-deterministic checkout of recorded state; signatures/hashes verified separately. | Every QAT platform. | Not process or filesystem re-execution; does not prove completeness; does not recreate effects. `[QAT ARCHITECTURE]` |

**What "deterministic" costs.** Antithesis, FoundationDB and rr all pay for determinism by controlling or recording the runtime's inputs and scheduling. A trial layer that merely snapshots the filesystem and re-runs a binary will diverge on clocks, randomness, DNS, network responses, thread scheduling, file ordering, PIDs, hostnames, locale, environment and external state. **A replay feature that does not name its determinism scope is marketing, not engineering.**

### 5.2 Three replay levels for QAT — separate names, separate guarantees

| Level | Name | What it does | What it proves | What it does not prove | Platforms |
|---|---|---|---|---|---|
| **L0** | **Evidence replay** (blackbox replay) | Re-verify the signed record and render a time-ordered timeline: tool calls, authority decisions, effects, diffs, seal, operator decision, commit/rollback, compensation. Browser and CLI viewers read the same canonical records. | The record is internally consistent, signed by the ledger key, and unchanged since the decision. The timeline faithfully reflects *what was recorded*. It supports "time-travel" inspection of the **evidence**. | That the record is complete, that the observer was honest, that the effect was the only one, or that the action is safe. | Every platform QAT supports; can run fully offline. |
| **L1** | **Recorded-input re-execution** (deterministic trial replay) | Start from the trial's base snapshot, inject recorded inputs (LLM/tool outputs, clock, random, DNS/HTTP responses, env, argv/cwd, seeds) and run the guest/adapters again; compare the resulting effect manifest digest to the original. | For a **Wasm guest with fully controlled imports**, or a narrow adapter, that the same inputs produce the same effects. Divergence is detected and located. | Bit-identical native execution on Windows/macOS; unmediated network/GPU/scheduler behaviour; security of the guest. | **Wasm**: cross-platform. **Linux native**: rr or gVisor + recorded egress, server/CI only. **Windows/macOS native**: not offered in Phase 1–3. |
| **L2** | **Browser/DOM replay** (presentation replay) | Replay recorded DOM/input events (rrweb/Replay.io-style) or run a JS-only guest in WebContainers; show the user what the browser agent saw/did. | A faithful visual/event reconstruction of the recorded session, subject to the recorder's coverage. | Native execution semantics; deterministic JS timing; completeness of visual capture; safety. | Modern browsers; recording platforms as above; no native Windows Replay Browser. |

**Naming recommendation.** Keep `qat replay` as the existing ledger-state checkout (don't break its meaning). Add `qat trial replay` (or `qat trial show --verify`) for L0, `qat trial replay --exec` for L1 when supported, and treat L2 as a separate `qat replay-ui`/HUD capability with explicit "presentation replay" labelling. In-flight `qat aegis verify` is the L0 implementation for Aegis bundles. This avoids a subtle overclaim: a deterministic *ledger* does not make the *world* deterministic.

### 5.3 Nondeterminism capture matrix

If QAT ever claims L1 for a guest, it must record or control these. This list is also the checklist for why a replayed effect digest differed.

| Nondeterminism source | Examples | Capture/replay strategy | QAT status / note |
|---|---|---|---|
| Wall/monotonic/boottime clocks | `Date.now`, `time()`, `CLOCK_MONOTONIC`, timers, timeouts, JWT expiry | Virtual clock injected by the runtime; record start time + every clock read or timer expiry; for gVisor, clocks behave like suspend/resume (`CLOCK_MONOTONIC` pauses, `CLOCK_BOOTTIME` jumps); for Wasm, custom `wasi:clocks` host; QAT `qat:cap.now` still needs bounded/replay semantics | `qat-exec` currently has **ambient** WASI clocks/random; `qat replay` records ledger timestamps but not process clock reads. |
| Randomness / entropy | `getrandom`, `/dev/urandom`, language PRNG seeded from time, UUIDs, nonces, tokens | Seed and record PRNG draws; virtualize entropy source; Antithesis replaces random devices; Firecracker VMGenID reseeds the guest kernel PRNG on restore but not userspace cached values | No QAT capture yet; required for L1 Wasm. |
| Network & DNS | HTTP responses, redirects, TLS, DNS answers, retries, timeouts | Egress proxy records request/response (status, headers, body hash), pins DNS; replay stubs or a recorded VCR; treat network writes as external effects (not bufferable) | QAT has no egress proxy in core; proposed Phase 2. |
| External state | DB rows, email inbox, issue tracker, payment state, remote files | Adapter-level snapshots/compensation; record versions/ETags; never assume; classify as reversible/irreversible; stale-read detection | Not covered by overlayfs; adapters required. |
| Scheduling / concurrency | thread interleavings, races, async timing, multi-process ordering | rr records scheduling; Antithesis/FDB control it; Wasm async is deterministic under a single scheduler only if host futures are controlled | Arbitrary native tools: not reproducible without rr/gVisor-class machinery. |
| Filesystem details | `readdir` order, inodes, mtimes, symlink resolution, case rules, hard links, xattrs, ACLs | Record base manifest (path, type, mode, size, hashes, xattrs); normalize/replay directory order; reject unsupported object types; for overlayfs, whiteouts/opaque semantics; Windows case-insensitive path canonicalization | Proposed base manifest + upper diff; hard-link/rename caveats documented. |
| Environment | env vars (and order), argv, cwd, user, hostname, locale, timezone, `PATH`, temp paths, parent PID | Snapshot a canonical environment allowlist; inject via sandbox; record and replay; do not carry host secrets into the trial | QAT sandbox removes `QAT_HOME`; env allowlist is a proposed `SpawnSpec` change (local EFFECT-GATE note). |
| Executable/tool versions | interpreter/runtime/packages, CLI tools, browser, kernel, GPU driver | Record binary hashes and package versions; pin base image; refuse replay across mismatch | QAT already tracks binary SHA-256 grants; extend to environment manifest. |
| Model calls | LLM sampling, tool-choice order, prompt changes, model versions | Replay uses the recorded transcript/tool outputs; never call the model during replay; record model id + output hashes (content may be redacted) | QAT records MCP calls/results; add explicit "LLM output as input" boundary. |
| Kernel/CPU/GPU | gVisor/Sentry version, Firecracker snapshot format, CPU features, GPU state | Compatibility envelope recorded; restore only on matching config; GPU C/R support is limited (gVisor docs; Modal notes no NVIDIA GPU state in memory snapshots) | Out of scope for Phase 1; server-tier constraint. |
| Secrets/tokens | credentials, cookies, expiry, session IDs | Keep credentials outside the sandbox (vault/proxy pattern), inject short-lived tokens; rotate on clone; redact from manifests; never include raw secrets in a proof | QAT has `proof redact`; needs trial-specific secret handling. |
| Side channels | timing, caches, resource usage, covert network | Out of scope for determinism; resource limits + egress policy are mitigation, not elimination | State explicitly as out of scope. |

**What QAT should record in every trial regardless of replay level:** base manifest digest + generation; tool/agent identity; scope token id; policy version; argv/cwd/env allowlist digest; binary hashes; clock start; RNG seed (if controlled); network policy + proxy log; filesystem diff; process/exit events (when available); operator decision; commit/rollback receipts; tool/observer versions.

### 5.4 "Replay in the browser": what is actually possible

- **Evidence replay in the browser is feasible and already QAT's strength.** `verify.html`, the WASM Sijill verifier, the evidence-room kit and the offline dossier are the right substrate. Extending them with an effect timeline (file diff, requests, decisions) is a UI/data-format job, not a new runtime. It works offline, cross-platform, and does not need to execute untrusted code.
- **Running a JS/TS agent guest in the browser is feasible with constraints.** WebContainers explicitly requires Chromium-class cross-origin isolation, and its own docs note Firefox/Safari differences and cookie-blocker failures. It is useful for a demo or for JS-only tool replay where the guest itself is simple; it cannot reproduce native binaries, kernel effects, or QAT's OS sandbox.
- **Deterministic browser-session replay requires a purpose-built browser.** Replay.io's approach is a Chromium fork with library-call interception and JIT disabled; it has no native Windows build, does not support WebGL/Web Audio, and its extension's record-inputs-and-re-execute path can differ in timing-sensitive code. Building a comparable recorder is a multi-year browser project, not a QAT feature.
- **DOM/event replay (rrweb) is a reasonable optional L2.** rrweb records DOM mutations, mouse/keyboard events and optional network events; it is a session-replay library, not a security boundary. Treat DOM content as sensitive, capture least privilege, and label it "presentation replay".
- **Recommendation:** make the browser a **verification and explanation surface** (signed evidence timeline, diff, decisions, replay of recorded events) and a **Wasm guest surface** where the guest is deterministic. Do not promise native re-execution in the browser.

---

## 6. Effect-gated speculative execution: prior art and semantics

### 6.1 What "effect-gated speculative execution" means

A trial blackbox has six verbs:

1. **Fork** — create a trial copy/view of the real workspace and execution environment, from a recorded base.
2. **Execute** — let the agent/tool/command act in the trial, under containment, observing effects at mediated boundaries.
3. **Observe** — produce a typed, ordered, hash-bound record of what actually changed (files, processes, requests, tool calls), with a stated coverage and evidence class.
4. **Seal** — freeze the trial and seal the effect footprint; no new effects may enter the transaction.
5. **Settle** — classify effects, obtain policy/operator authority, then **commit** (release bufferable effects, finalize reversible external effects, let approved irreversibles out) or **abort/rollback** (discard bufferable effects, compensate reversible external effects, record residue/leaks).
6. **Replay** — reconstruct and verify the trial from the signed record; optionally re-execute with recorded inputs where determinism is achievable.

"Speculative" here means *the agent is allowed to act before the human/operator has approved the permanent effect*; "effect-gated" means *permanent settlement is gated by the classified effect footprint and authority*. This is close to Atomix's transaction framing and distinct from "speculative execution" as latency prediction (e.g. Ye et al., *Speculative Actions: A Lossless Framework for Faster Agentic Systems*, [arXiv:2510.04371](https://arxiv.org/abs/2510.04371), which predicts next agent actions to cut latency; it does not settle or roll back effects).

### 6.2 Effect taxonomy QAT should adopt

| Class | Definition | Examples | Commit | Abort/rollback | Residue / notes |
|---|---|---|---|---|---|
| **Bufferable** | Effects that can be held in the trial and applied atomically at commit; not visible outside the trial. | Create/modify/delete/rename files in the workspace; build artifacts; generated documents; a local database transaction not yet committed; a staged upload body; in-memory state | Apply the trial delta to the live base (with CAS); fsync/verify | Discard the trial delta | Filesystem semantics (xattrs, ACLs, symlinks, hard links, sparse files, open handles) can make "apply" lossy; crash/partial apply is possible and needs a journal. |
| **Reversible external** | Effect visible outside the trial that has a known, tested compensation; may be externalized before commit or buffered at an adapter. | API call that creates a resource with a delete endpoint; a database write with a compensating transaction; a draft created in a service (not sent); a branch push to a staging remote; a sandbox provisioning action | Finalize; accept as final; mark compensation handler inactive | Run compensation in reverse dependency order using idempotency keys; record result | Compensation may fail or leave residue; third parties may observe the intermediate state; "undo" is not the same as "never happened". Atomix calls outcomes clean / unresolved / leaked / partial-commit. |
| **Irreversible** | Effect that cannot be undone after it leaves the gate. | Sending an email/message to a human; payment/transfer; publishing a release; production deployment; deleting remote data without backup; submitting a legal filing; physical actuation; a third-party API with no idempotent/undo semantics | **Only** after the commit decision; then release | Must be prevented before it happens; if it already happened: record `leaked` and surface it | The only reliable gate for irreversible effects is **before execution** (adapter holds the request or refuses until approved). If the tool needs the effect's response to continue (e.g. an ID/token from a "send" call), holding may not be possible; pre-approval or deny is the honest choice. |
| **Unknown / unclassified** | The system cannot determine the effect class, target, or compensation. | Unrecognized MCP tool; a socket write with unknown semantics; an adapter not installed; a GET/POST whose semantics are unclear | Treat as **irreversible**: block or require explicit operator pre-approval | Abort if not released | Fail closed. Do not infer from HTTP method or MCP `annotations` alone. |
| **Read / observation** (orthogonal) | Reads are not mutations, but they leak information and influence future actions. | Reading a secret file; a web fetch; a DB query; reading `.env` | No commit needed; record as observed read | n/a | Exfiltration and confidentiality are separate from settlement; QAT's taint lattice/secret hiding belongs here. |

**Two axes must not be conflated.** *Semantic* effect class (can it be undone? who sees it?) and *technical* bufferability (can the runtime hold it?) are different. A database write may be semantically reversible but technically only compensable after the fact; an email may be technically bufferable at the SMTP proxy but semantically irreversible. The manifest should record both the **declared class** (from adapter/policy) and the **disposition** (buffered, externalized, held, blocked, released, compensated, leaked, unresolved).

**QAT must not infer effect class from bytes.** MCP's own 2026-07-28 spec says tool annotations are optional and "for trust & safety and security, clients MUST consider tool annotations to be untrusted unless they come from trusted servers." `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint` are hints from the server author, not proofs; defaults matter (e.g. `destructiveHint` defaults true per SDK docs), and a malicious/buggy server can mislabel. QAT should bind policy to the **server identity/binary hash** it wrapped and require operator-approved adapter metadata for any tool allowed to produce external effects. [MCP 2026-07-28 tools spec](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) `[SHIPPED]`

### 6.3 Atomix: the closest prior art, and what to take from it

**Facts from the paper and repo** (`[RESEARCH]`; alpha; arXiv:2602.14849v2, submitted 2026-02-16, revised 2026-05-29; Apache-2.0; README says "alpha research implementation", Python 3.10+, ~2,000-line single-process prototype per paper):

- **Problem.** Common orchestrators treat *tool return* as settlement, so faults, speculation and concurrent agents leave partial effects, losing-branch residue, stale writes, or irreversible sends. Retries, checkpoint replay, locks and compensation each conflate two facts: *which effects must settle together* and *when earlier conflicting work is exhausted*.
- **Mechanism.** Record reads and effects during execution; seal a transaction when its footprint is complete; commit only after per-resource **frontiers** (epochs) show no earlier conflicting work can still arrive. Tag each call with an epoch; scope-on-read; abort-on-stale retry.
- **Settlement.** Commit is final settlement: releases bufferable effects; accepts reversible external effects as final; lets irreversible effects leave the gate. Abort suppresses unreleased effects and compensates externalized reversible effects where possible. Outcomes are classified clean / leaked / unresolved / partial-commit.
- **Visibility.** Reversible-eager effects externalize on call, so the provider and outside observers see them before commit; abort compensates visible state. Bufferable and irreversible-gated effects have a single visibility event at commit. The composition prevents Atomix-mediated dirty reads and stale-write commits, not external mid-transaction visibility.
- **Trusted computing base.** Three load-bearing assumptions: (i) adapter mediation of every effect-bearing call; (ii) correct adapter metadata (scopes, idempotency keys, compensations, effect classes); (iii) frontier advancement per strict-less-than contract. The paper explicitly says semantic validation is out of scope (a pre-commit hook is the attachment point), distributed crash-safe exactly-once is not claimed, and single-process dedup is limited to the prototype path.
- **Repo.** "Transactional runtime for LLM tool use: commit, abort, and compensate tool effects, with deterministic replay." Features include per-resource frontiers, deterministic replay and serializability checking, workload harnesses (WebArena, OSWorld, SWE-bench, tau2-bench style), scripted microbenchmarks. It is alpha, Python, adapter-based; it is not a containment sandbox and does not sign/verify evidence.

**What QAT should take.** The **effect-class vocabulary**, the **sealed-footprint** model, the **"commit is final settlement"** definition, **adapter metadata** as a requirement, **outcome labels** (clean/leaked/unresolved/partial) and the **residue channel**, and the **frontier/epoch concept** as a later extension for concurrent trials. **What QAT should not take/claim:** that it provides serializability, distributed exactly-once, or automatic classification of unmodified tools; the paper itself scopes these out. QAT's differentiator is not the transaction algorithm but the **independent, signed, offline-verifiable record** of what was trialed, what was decided, and what actually settled.

### 6.4 Other prior art and adjacent mechanisms

- **Sagas / compensation, OCC, TCC, durable execution (Temporal), transactional outbox.** These are the classical toolkit for long-running workflows. They recover *after* effects externalize or restore workflow state; they do not by themselves give a generic, per-resource settlement gate for *unmodified* external tools. Atomix's Table 22 positions Temporal/LangGraph as durable orchestration without a per-resource settlement gate; SAFEFLOW is the strongest transactional comparator but assumes a co-designed information-flow stack; GoEX supports undo/damage confinement where the tool supports it. QAT should borrow the honesty of those boundaries, not re-implement all of distributed transactions. [Atomix paper, related work/capability table] `[RESEARCH]`
- **Kubernetes `Pod.spec.restoreFrom`.** KEP-5823 explicitly mentions sequential re-restores from a different `PodCheckpoint` as a legitimate "rollback" use case. That is *state rollback* (restore a previous memory/filesystem image), not *effect settlement*: a Pod that sent an email before the checkpoint still sent it. Do not use Kubernetes rollback language to imply effect rollback. [KEP-5823] `[DRAFT]`
- **Managed sandbox snapshots** (E2B/Modal/Cloudflare/OpenAI/Agent Sandbox). They let you seed a new run from saved files or memory, and Modal/Daytona mention branching. They do not classify effects, do not gate irreversible calls, and do not produce a settlement receipt. Useful as **state backends**, not as transaction managers.
- **AgentFS** (Turso). SQLite-backed CoW overlay with audit and portability; a real existence proof for "fs delta as agent state". It is not a signed effect journal, does not classify network/external effects, and is beta. Useful prior art for the workspace/delta store; QAT's ledger/proof layer is the differentiator. `[PREVIEW]`
- **QAT escrow.** The closest *shipped* QAT primitive to effect settlement: a payload stays locked until a pinned proof verifies and a policy over signed `operator_decision` records passes; re-checking is idempotent; `revoke` is terminal; `--expected-proof-head` binds the exact proof. An effect commit gate can reuse this state machine: **lock the effect payload/manifest → verify proof + policy → release (commit) or revoke (abort)**. The escrow's warning applies too: revocation records intent and does not erase payload bytes; for effects, "rollback" must be explicit about what cannot be erased. [QAT ESCROW.md] `[INTERNAL]`
- **MCP tool annotations.** Hints only; untrusted unless from trusted servers; defaults are conservative (`destructiveHint` default true). Combined with QAT's rule that tool names/descriptions are server-provided, this means effect policy must not trust the tool's self-description. [MCP 2026-07-28] `[SHIPPED]`
- **Speculative Actions (latency).** Predicts the next agent action and starts it early; evaluated on gaming, e-commerce, web search and a lossy OS setting; reports up to 55% next-action prediction accuracy and up to 20% latency reduction. It is about hiding latency, not about authority to settle. Relevant only as a reminder that "speculation" in agents often means *pre-execution*, which makes an effect gate **more** necessary, not less. [arXiv:2510.04371](https://arxiv.org/abs/2510.04371) `[RESEARCH]`
- **Trusted execution / attestation** (TEEs, SCITT, SLSA/in-toto, Sigstore). These can strengthen *who/what produced* a snapshot or record; they do not make a snapshot safe to restore from an untrusted source, and they do not classify effects. QAT's memo 01 covers the receipt/provenance frontier (`research/01-frontier-cryptography-and-receipts.md`). For this memo: use signed/encrypted snapshots and in-toto/SLSA-shaped provenance if a snapshot is shipped or shared, but do not let attestation substitute for destination-policy enforcement.

### 6.5 Comparison matrix — settlement and effect-gating prior art

Legend: ✅ present/documented; ◐ partial, manual, or conditional; ❌ absent; n/a not the tool's job.

| System | Bufferable local effects | Reversible external + compensation | Irreversible pre-execution gate | Cross-branch ordering / stale detection | Signed durable evidence | Independent offline verification | Status |
|---|---|---|---|---|---|---|---|
| **Atomix** | ✅ sealed footprint; bufferable commit/abort | ✅ declared compensation; reverse order; residue channel | ✅ effect class "irreversible" held until commit (assuming adapter mediation) | ✅ per-resource frontiers/epochs; scope-on-read; abort-on-stale | ◐ runtime records; deterministic replay; **not** a signed proof ledger | ❌ (no offline verifier; evidence is runtime state) | `[RESEARCH]` alpha, Python, adapter-mediated |
| **Sagas / Temporal / durable workflows** | ◐ workflow-local state only | ◐ application-defined compensations | ◐ application-defined gates | ◐ app-specific locks/ordering; no generic per-resource frontier | ◐ durable event history (operator-trusted) | ❌ | `[SHIPPED]` general products; no generic effect gate |
| **Managed sandbox snapshots** (E2B/Modal/Daytona/Cloudflare/OpenAI/Agent Sandbox) | ◐ filesystem/memory state; not a settlement gate | ❌ | ❌ | ❌ | ◐ provider logs/snapshots; not independently verifiable | ❌ | `[SHIPPED]`/`[PREVIEW]` vendor services |
| **Kubernetes KEP-5823** (Pod-level checkpoint/restore) | ◐ restores pod state/files; rollback is state restore | ❌ | ❌ | ◐ restore pinning/immutability; one-time restore; no effect frontier | ◐ Kubernetes audit/status; no signed effect record | ❌ | `[DRAFT]` alpha design |
| **AgentFS** (Turso) | ✅ CoW file delta + whiteouts | ❌ | ❌ | ❌ | ◐ file-operation audit in SQLite; not signed/offline | ❌ | `[PREVIEW]` beta |
| **Speculative Actions** (latency) | ❌ | ❌ | ❌ | ❌ (prediction only) | ❌ | ❌ | `[RESEARCH]` |
| **QAT today** (ledger + scope + escrow) | ❌ no trial execution | ❌ no adapters/compensation | ❌ no execution gate | ◐ hash-chain/parent DAG; no per-resource frontier | ✅ signed hash-chained ledger, Sijill proof, offline verify | ✅ `qat proof verify` (subject to embedded-key/completeness limits) | `[SHIPPED]` for its current scope; **no effect gate** |
| **Proposed QAT trial layer** | ✅ overlay/copy delta + apply/undo journal | ✅ adapter metadata + compensation receipts (Phase 2) | ✅ held requests / typed adapters (Phase 2); fail closed | ◐ base-generation CAS (Phase 1); per-resource frontier later | ✅ effect manifest anchored in signed ledger; commit/rollback receipts; proof | ✅ extend `qat proof verify` / evidence room | **Proposed; not built** |

**The empty cell is the product.** No surveyed system combines (a) effect-class-aware settlement, (b) a signed, independently verifiable record, and (c) a local, developer-friendly trial layer. QAT is unusually well positioned for (b) and (c); the research literature (Atomix) supplies the semantics for (a). The combination is the Aegis–Omega opportunity.

---

## 7. Proposed architecture: the QAT trial blackbox

Working name: **QAT Trial**; in-flight implementation: **`qat-aegis`** (crate `qat-aegis`; CLI `qat aegis run|verify|demo`). Generic labels in this section (`qat-trial`, `qat trial …`, `qat run …`) map to Aegis. It is an **effect-gated speculative execution layer** around an existing agent harness or command, built on QAT's scope, sandbox, ledger and proof primitives.

### 7.1 Design principles

1. **QAT is the gate and the recorder, not the agent harness.** It does not own the model loop, planning or tool selection. It forks a trial, confines execution, observes effects, seals and settles them, and proves what happened. This keeps QAT's independence: it records an agent it does not control.
2. **The boundary is outside the agent.** Scope tokens, signing keys, policies, commit decisions and the live base are outside the trial process. The agent receives a trial view and mediated tools, never the operator key or QAT home.
3. **Default deny, fail closed.** Unknown file types, unknown effect classes, unmediated network, missing coverage, unsupported kernel features, changed base, or unreadable policy → refuse and record why. Never silently fall back to an unconfined run or a weaker policy.
4. **Observe at boundaries; do not pretend to observe everything.** Filesystem diff, MCP/tool calls, egress proxy, process limits, adapters; publish a **coverage declaration** and refuse claims outside it. No syscall-level completeness claim.
5. **Seal before settle.** No new effects may enter a transaction after sealing. A sealed manifest is immutable and hash-bound; decisions bind to its root and to the base generation.
6. **Bufferable ≠ reversible ≠ irreversible.** Commit from the effect class, not from a tool's self-description. Unknown is irreversible.
7. **Crash-consistent, not magically atomic.** Per-file rename + write-ahead intent/undo journal + CAS; state honestly that readers may briefly see a half-applied tree and that external multi-endpoint commit is not atomic.
8. **Replay has levels.** L0 evidence replay is mandatory and cross-platform; L1 deterministic re-execution only where the runtime permits; L2 is presentation. Never use "deterministic replay" without naming the level and coverage.
9. **Platform honesty.** Copy-based trial first (in-flight Aegis), overlayfs optional; Windows needs an enforced wall and explicit confinement mode; no macOS claim until a backend exists. A missing feature is a documented refusal, not an unconfined execution.
10. **Evidence classes survive.** Every manifest entry carries `observed` or `inferred`; a model-generated summary of effects is `inferred`, never `observed`. QAT's existing rule applies unchanged.

### 7.2 Component and trust-boundary diagram

```
                 OPERATOR / POLICY (outside the trial)
       scope token · policy version · signing key · commit decision
                              │
                              ▼
   ┌────────────────────────────────────────────────────────────────────┐
   │  qat-cli / HUD  ──►  qat-trial (in flight: qat-aegis)             │
   │                         │                    │                     │
   │                         │                    └─► qat-egress-proxy  │
   │                         │                        (Phase 2)          │
   │                         ▼                                           │
   │                 WorkspaceFork ── plugin:                            │
   │                 CopyTrial (in flight) | Overlay | SnapshotBackend   │
   │                         │                                           │
   │                         ▼                                           │
   │                 qat-sandbox (the Wall)                              │
   │                 Linux: Landlock + seccomp (+ BPF-LSM)               │
   │                 Windows: MXC process container / AppContainer+Job   │
   │                         │                                           │
   │                         ▼                                           │
   │             agent / tool / command (UNTRUSTED, inside wall)        │
   │                         │                                           │
   │         ┌───────────────┼────────────────┬───────────────┐         │
   │         ▼               ▼                ▼               ▼         │
   │   fs upper layer   egress proxy    tool/MCP calls   adapters       │
   │   (diff review)    (Phase 2)       (qat proxy)      (DB/API…)      │
   │         └───────────────┴────────────────┴───────────────┘         │
   │                         ▼                                           │
   │              Effect Collector → qat-ledger (signed)                │
   │                         │                                           │
   │                         ▼                                           │
   │        seal → policy/operator decision → commit/rollback engine    │
   │                         │                                           │
   │                         ▼                                           │
   │   live workspace (CAS apply) / external world (compensation/gate)  │
   └────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
             qat proof verify · evidence room · HUD / verify.html
                    (L0 evidence timeline; optional L1/L2)
```

**Trust boundaries.**

| Zone | Assumed trust | Holds | Must not receive |
|---|---|---|---|
| Operator | Trusted to mint scope, hold keys, decide | Ed25519 keys, policy, commit decision, live base write access | n/a |
| QAT supervisor (`qat-trial`, proxy, observers) | Trusted computing base; bugs here break evidence | Trial policy, undo journal, manifest, signing | Agent-controlled code inside the same trust zone |
| OS sandbox/kernel | Trusted for isolation (subject to its own threat model) | Process containment | Snapshot files from untrusted sources |
| Trial process / agent | **Untrusted** | Trial view, prompt/tool outputs | QAT home, operator key, live base, real credentials unless mediated |
| Snapshot/undo store | Sensitive; integrity-checked; encrypted | Memory/files/secrets | Unverified restore across policy domains |
| Adapter metadata | Trusted for effect class/compensation (operator-reviewed) | Effect class, idempotency key, compensation handler | Agent-written metadata |
| Verifier | Offline, read-only | Public key pin, proof, optional bundle | Private keys, ledger DB |

### 7.3 Data model and artifacts

The MVP should avoid breaking `qat-sijill/1`. Two schema paths are viable:

- **Path A (recommended for Phase 1–2): signed sidecar manifest + ledger anchor.** The effect manifest is a separate, content-addressed JSON document signed with the ledger key; its BLAKE3 hash is anchored in a signed ledger record (see below) and included in the trial proof/evidence bundle. `qat proof verify` gains an optional `--manifest`/bundled-manifest check and `qat trial` commands handle it. No change to the 11 node kinds or the WASM verifier.
- **Path B (Phase 3+): first-class ledger node kinds + `qat-sijill/2`.** Add `trial`, `effect`, `commit`, `rollback`, `compensation` kinds; update `qat-ledger`, `qat-verify-wasm`'s duplicate enum, the proof spec, schemas and any test vectors; keep v1 verification for existing proofs. Cleaner graph queries and first-class proof coverage, but a larger compatibility surface.

**Ledger anchor in Path A.** Append an `operator_decision` node? No — the anchor is not itself a consent decision. Use an existing node kind whose semantics fit, or (better) a signed manifest attached via a new **trial anchor** record type in the trial bundle. If forced to stay within the 11 kinds for the anchor, `skill_artifact` ("an artifact produced by a skill or tool") can carry `manifest_hash`, `base_generation`, `coverage`, but this is semantically strained; document it as a temporary encoding. A future `qat-sijill/2` should make the anchor a real first-class node. The important invariants do not depend on the encoding: the manifest hash is bound to a signed ledger record, the operator decision binds the manifest root and base generation, and the verifier checks both signatures and the binding.

**`TrialSpec` (`qat.trial-spec/1`).**

```json
{
  "format": "qat.trial-spec/1",
  "trial_id": "tr_01J...",
  "created_at_us": 1798330000000000,
  "workspace": {
    "root": "C:\\Users\\example\\project",
    "base_generation": "blake3:...",
    "base_manifest": "blake3:...",
    "fork": "copy"
  },
  "authority": {
    "scope_token_id": "...",
    "policy_version": "qat.effect-policy/1",
    "policy_digest": "blake3:..."
  },
  "execution": {
    "argv": ["cargo", "test"],
    "cwd": ".",
    "env_allow": ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME"],
    "network": "deny",
    "time_limit_ms": 120000,
    "max_upper_bytes": 536870912
  },
  "capture": ["fs_diff", "tool_calls", "process_tree"],
  "redaction": ["secret_paths", "env_values"]
}
```

**`EffectManifest` (`qat.effect-manifest/1`).** One record per effect; `effect_id` is BLAKE3 over canonical fields; the manifest's `merkle_root` is BLAKE3 over sorted canonical effect records (deterministic ordering: `(seq, effect_id)`); the sealed record binds the root.

```json
{
  "format": "qat.effect-manifest/1",
  "trial_id": "tr_01J...",
  "base_generation": "blake3:...",
  "sealed_at_us": 1798330120000000,
  "policy_digest": "blake3:...",
  "coverage": {
    "fs_diff": true,
    "tool_calls": true,
    "process_tree": true,
    "egress": false,
    "memory": false,
    "external_adapters": [],
    "notes": "network closed; no DB adapter; no memory snapshot"
  },
  "effects": [
    {
      "effect_id": "blake3:...",
      "seq": 1,
      "observed_at_us": 1798330050000000,
      "kind": "file_write",
      "op": "modify",
      "target": {"root": "workspace", "path": "src/lib.rs"},
      "before": "blake3:...",
      "after": "blake3:...",
      "size": 1234,
      "class": "bufferable",
      "class_source": "policy:ordinary-file",
      "disposition": "buffered",
      "evidence": "observed",
      "observer": "fs_diff:v1"
    },
    {
      "effect_id": "blake3:...",
      "seq": 2,
      "observed_at_us": 1798330060000000,
      "kind": "tool_call",
      "op": "email.send",
      "target": {"server": "mail-mcp", "server_hash": "sha256:...", "tool": "send_email"},
      "args_hash": "blake3:...",
      "result_hash": "blake3:...",
      "class": "irreversible",
      "class_source": "adapter:mail/send_email@v1",
      "disposition": "held",
      "compensation": null,
      "evidence": "observed",
      "observer": "qat-proxy"
    }
  ],
  "optional_effects": [],
  "merkle_root": "blake3:...",
  "redactions": ["..."]
}
```

**Effect field invariants.**

- `target` is canonical: workspace-relative paths (UTF-8, `/` separators, no `.`/`..`, no symlink traversal, case-normalized on Windows), or a URL/resource identifier with scheme/host/port/path but no credentials.
- `before`/`after` are content digests for files; for absent → present, use `null`/digest; for directories, a canonical empty marker. Record object type/mode/symlink target separately, not as bytes of the link target only.
- `class` ∈ `{bufferable, reversible, irreversible, unknown, read}`; `class_source` names the policy/adapter/operator rule. `disposition` ∈ `{buffered, externalized, held, blocked, released, compensated, leaked, unresolved, discarded}`.
- `compensation` is either a structured plan with handler id/version, scope, idempotency key and reverse dependency order, or `null`. It must be operator-approved adapter code; not agent-supplied.
- `evidence` is QAT's existing `observed`/`inferred`. The manifest is observed; a natural-language summary or model risk score is inferred and stored separately, never as an effect.
- Avoid raw secrets; store digests and redacted preview references. If content must be preserved for replay, store encrypted blobs referenced by digest, outside the public proof.

**`CommitReceipt` (`qat.commit-receipt/1`).**

```json
{
  "format": "qat.commit-receipt/1",
  "trial_id": "tr_01J...",
  "manifest_root": "blake3:...",
  "base_generation": "blake3:...",
  "new_generation": "blake3:...",
  "decision_id": "opdec_...",
  "status": "committed",
  "applied": [
    {"op": "write", "path": "src/lib.rs", "before": "blake3:...", "after": "blake3:...", "method": "cas-rename"}
  ],
  "external": [
    {"effect_id": "blake3:...", "status": "released", "adapter": "mail/send_email@v1", "idempotency_key": "..."}
  ],
  "committed_at_us": 1798330200000000,
  "warnings": ["readers may briefly observe a half-applied tree"]
}
```

**`RollbackReceipt` (`qat.rollback-receipt/1`).** `status` ∈ `{aborted, aborted-with-residue, partially-committed, leaked}`; `discarded` (bufferable effects), `compensated` (effect id, handler, result, timestamp), `unresolved`/`leaked` lists, `residue` descriptions, `rolled_back_at_us`.

**State machine.**

```
planned ──fork──► running ──seal──► sealed ──decision──► decided
                                               │
                       ┌───────────────────────┼───────────────────────┐
                       ▼                       ▼                       ▼
                   committed             rolled-back            partial/residue
                 (local + external)     (compensations)        (operator-visible)
```

With external effects, use an explicit `prepared → committed` sub-state for local ops and external releases so crashes are recoverable and labelled. Never collapse `prepared` and `committed` into one boolean; the distinction is exactly where double-sends and silent partials live.

### 7.4 Workspace fork implementations

> **Implementation note (observed 2026-12-26):** the in-flight `qat-aegis` backend is a **copy-based** trial (`TreeManifest` + `copy_to`), not overlayfs. That is the recommended first backend: it avoids unprivileged-overlay/AppArmor/`EXDEV`/whiteout traps and works wherever `qat-sandbox` has a backend. The overlay backend below is the Linux optimization to add only if copy cost or path relocation fails the everyday-work tests; the Windows copy notes are the in-flight path. The in-flight copy does **not** run at the project's own path and does not include `.git`, caches or secret files by default — do not describe it as an in-place view.

Use one trait/port so the commit/effect semantics are backend-independent:

```text
trait WorkspaceFork {
  prepare(spec) -> Fork
  execute(fork, argv, env, wall) -> RunResult
  diff(fork) -> RawEffectSet
  seal(fork) -> SealedWorkspace   // no more writes; final diff + hashes
  commit(sealed, apply_plan) -> CommitReceipt
  rollback(fork|sealed) -> RollbackReceipt
  cleanup(fork) -> CleanupReceipt
}
```

**Linux overlay backend (optional acceleration; not the first backend).**

- Create per-trial `upper/` and `work/` dirs in a private QAT trial directory (0700), on the same filesystem as the base where possible.
- Lower layer: the live project as a read-only lower (**no copy**), plus a **masking overlay** or baseline upper whiteouts to hide protected paths (`secrets`, `.env`, `.qat` home, credential files, VCS hooks/config per policy). Seeded masks are recorded as `baseline_masks` and excluded from agent effects.
- Mount overlay at the project's own path inside a **new mount namespace** (and user namespace where unprivileged). Use `userxattr` for unprivileged mounts; keep `redirect_dir` off by default; decide `index` explicitly and document hard-link behaviour; do not use `volatile`.
- Run the workload via `qat-sandbox` (Landlock + seccomp; BPF-LSM when privileged) with an **environment allowlist**, private `TMPDIR`, QAT home removed/hidden, network closed (or egress proxy later). Add cgroup/Job kill of the whole tree; verify no surviving process before diffing.
- `diff`: walk the upper layer and parse whiteouts (`0/0` or `trusted.overlay.whiteout` / `user.overlay.whiteout`), opaque dirs, redirects if enabled, and ordinary entries; compare with the base manifest. Distinguish create/modify/delete/rename-looking pairs/metadata-only copy-up/special files. Reject or mark unrepresentable entries (device, socket, setuid, symlink outside, hard-link ambiguity) per policy.
- `commit`: never copy raw overlay internals into the project. Apply the *parsed effect list* with the commit engine (§7.8).
- `rollback`: detach namespace, kill tree, delete upper/work. Base untouched.
- **Preflight probe:** user namespaces + overlay mount + Landlock ABI + seccomp. If unavailable, **refuse** with a recorded reason; optionally offer an explicit `--fork=copy` materialized mode if policy allows (not a silent fallback).
- **Risk test before product code (overlay track):** on an outside Linux machine, build/test representative Rust, Node and Python projects plainly and inside a hand-made overlay view; compare exit codes and changed files; document which commands need home, temp, network or keys.

**Windows materialized-copy backend (Phase 1b, mediated tools; Phase 2 arbitrary commands only if a safe view exists).**

- Copy the project (or the subset exposed to the tool) into a per-trial directory under `%LOCALAPPDATA%\QAT\trials\<id>` or `%TEMP%\qat-<id>`, with an ACL restricting access to the current user; never grant `ALL APPLICATION PACKAGES` unless required by the sandbox.
- Use ReFS block cloning (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`) where available for large files; otherwise copy. Do not claim copy-on-write isolation on NTFS.
- Remap the workspace root given to mediated tools (MCP `--workspace`, tool arguments, output paths). This is why **mediated file tools** are the honest Phase 1b scope: QAT controls the root. For an arbitrary shell, a junction/subst that changes the path is not a security boundary and creates reparse-point hazards; do not ship it as "transparent overlay".
- Run tools under the existing AppContainer+Job Object wall (or MXC process container once stable) with **no network**; use `qat-sandbox`'s ACL grant for the trial directory. Accept that loopback is unavailable; if a tool needs a daemon, refuse or require an explicit exception.
- Diff by manifest comparison; apply with the same CAS/undo journal; on Windows use `MoveFileEx`/replace semantics and handle open-handle failures; a locked file is an abort with a recorded reason, not a partial commit.
- Later: MXC process container for policy-driven FS/network; session container for desktop agents; microVM only if available/stable.

**Snapshot backend (Phase 4, Linux server/CI).** gVisor `runsc checkpoint/restore` as the preferred state backend; Firecracker for highest assurance; Agent Sandbox for Kubernetes orchestration. These change *how the trial process is started/restored*, not the effect/commit protocol. Commit still applies filesystem delta + compensated external effects; memory snapshots are never "committed" to the user's host. Snapshot files are signed/encrypted, hardware/config-bound, and never restored from untrusted input.

### 7.5 Effect observer coverage

| Observer | Phase | What it records | What it misses | Coverage flag |
|---|---|---|---|---|
| Filesystem diff (upperdir/copy vs base) | 1 | Final create/modify/delete/rename/metadata effects within overlaid workspace; whiteouts/opaque dirs; content hashes; sizes | Writes outside workspace (blocked or layer-external); DB/WAL writes; in-memory caches; write ordering/time; writes by host services | `fs_diff` |
| Tool/MCP call log (`qat proxy`) | 1 | Tool name, server identity/binary hash, canonical arguments, result hash, decision, timing, agent step; declared effect class from operator-approved adapter | Tool internals not crossing the proxy; side effects from other channels; self-declared annotations (untrusted) | `tool_calls` |
| Process/exit events | 1 (top-level) → 2 (tree) | argv, cwd, exit code, duration, resource limits; child process tree via cgroup/Job/ETW/eBPF | Syscalls, files opened, memory, threads; short-lived processes if observer drops events | `process_tree` |
| Egress proxy | 2 | DNS, host/port/SNI, HTTP method/path/status, request/response hash, bytes, allow/deny, redirects; earlier phases: blocked network attempts if observable | Opaque TLS content unless a trusted MITM CA or tool-level adapter sees it; non-HTTP protocols without a SOCKS/stream adapter; system services acting for the process | `egress` |
| External adapters (DB/API/email/deploy) | 2 | Declared effect class, scope, before/after resource versions, idempotency key, compensation outcome | Everything outside the adapter; adapter bugs; unmediated clients | `external_adapters[]` |
| Memory/process snapshot | 4 | In-memory state and open resources for restart/branching | External effects, network sockets (usually reset), GPU state (limited) | `memory` |
| Optional eBPF/Tetragon, fanotify, ETW | 2+ | Syscall/file/network/process observations for higher-fidelity timeline | Not semantic; event loss; kernel/version dependence; Windows availability differs | named per observer |

**Completeness rule.** The manifest lists the coverage flags and the **known uncovered surfaces** in `coverage.notes`. A proof with `fs_diff: true` and `egress: false` can only support claims about workspace file effects; it must not support "no external effects occurred" unless network was closed/blocked and that is recorded. This is the trial-layer analogue of QAT's existing "not completeness" caveat.

**Ordering rule.** The final filesystem diff is authoritative for *what* changed; the tool call log/observer events provide approximate *order* and causality. Phase 1 does not claim per-syscall write ordering. If a timeline needs write order, add fanotify/eBPF or run under rr in a Linux debug lane.

### 7.6 Seal protocol

1. Stop accepting new tool calls; close the egress proxy to new requests; wait for in-flight tool calls up to a short grace window.
2. Quiesce processes: prefer terminate the whole cgroup/Job tree for a file-only trial (ensures no late writes/daemons); if the design needs to keep the trial alive after commit, freeze instead and re-verify no writes. Record `quiesce: terminate|freeze` and exit statuses.
3. Verify no surviving processes (cgroup empty / Job active process count / PID probe), no open sockets to outside.
4. Compute final diff; normalize; verify each target is inside the allowed workspace; reject forbidden types.
5. Build the canonical manifest; compute effect ids and Merkle root; sign it with the ledger key; append the signed anchor + seal record (timestamp, manifest root, base generation, coverage, counts).
6. Persist an encrypted copy of the manifest and any content blobs needed for replay/undo; store only digests in the public proof.
7. Any write after seal (detected by re-hash or cgroup/filesystem watch) invalidates the manifest; the trial must be re-sealed, and the attempted late effect recorded as `unresolved`.

### 7.7 Decision and policy engine

- **Automatic classification.** Operator-authored policy maps effect `(kind, target, class, source)` to `apply | ask | refuse`. A starting policy can mirror the local `EFFECT-GATE.md` table:
  - ordinary file add/modify inside the workspace → apply (or ask for sensitive paths);
  - ignored caches (`target/`, `dist/`, `node_modules/` caches) → apply, summarised;
  - up to N deletions that git holds unchanged → apply; other deletions or top-level folder removal → ask;
  - resetting uncommitted edits → ask;
  - package manifests/scripts, lock files, CI configs, agent instruction files (CLAUDE.md/AGENTS.md), hooks, `.vscode/`, new executable bit → ask;
  - `.git` objects/refs/index → apply, but unreachable commits even by reflog → ask; `.git/config` beyond tracking, hooks, info → refuse;
  - QAT/MCP/agent config files → refuse;
  - link leading outside, device, socket, setuid, `--protect` path → refuse;
  - time limit, unreadable list, base changed → refuse;
  - home/temp writes → discarded, listed;
  - network connection → blocked, listed (Phase 1);
  - unknown effect class or unclassified tool → refuse/ask as irreversible.
- **No agent self-approval.** Policy version and digest are fixed at trial start; the agent cannot change them. Auto-apply decisions are still recorded as operator-authorized policy application, with the policy digest and the matching rule; they are not a human signature, so label them `policy` vs `operator`.
- **Operator decision.** For `ask` effects, show the effect list/diff (not the agent's narrative) in the HUD/CLI; the operator signs a decision bound to `manifest_root`, `base_generation`, `policy_digest`. Reuse the existing `operator_decision` node kind and key; add a `decision_scope: trial` attribute. Decision outcomes: `commit`, `commit_except`, `rollback`, `approve_irreversible` (with effect ids), `deny`.
- **Irreversible pre-approval.** If an irreversible effect must happen during the trial for the agent to proceed (e.g. an ID returned by a "send" call), the operator may pre-approve that specific effect id/target before execution; the adapter then releases it and records it as externalized-irreversible. This is a deliberate escape hatch; the default is deny. Pre-approval must be explicit, time-bounded, and visible in the receipt.
- **Approval fatigue is a security risk.** Group effects, show risk in plain words ("this deletes 214 files outside `build/`"), default to `ask` for security-sensitive files, and never auto-apply irreversible classes.

### 7.8 Commit engine (Phase 1: local files; Phase 2: external releases)

**Preconditions (all must hold):**

- Sealed manifest present and signature/anchor valid; decision is `commit` or matching auto-policy; base generation still equals the live base generation (CAS at workspace level).
- Every bufferable effect target is inside the allowed workspace; no forbidden type; no unclassified/unknown effect unless explicitly approved; no `held` irreversible left unresolved; no post-seal writes.
- Trial tree is quiescent; enough disk space for temp + undo store; live files not locked (Windows) and no path conflicts with case/symlink aliasing.

**Apply algorithm (crash-consistent).**

```
1. Acquire a workspace commit lock (advisory file lock / named mutex).
2. Re-check base_generation == manifest.base_generation; else fail with BASE_CHANGED.
3. Write+fsync intent journal: {trial_id, manifest_root, decision_id, base_gen,
   target_gen, ordered ops, undo paths, external release plan, state=prepared}.
4. For each operation in safe order (mkdirs → files → renames → deletes → metadata → .git last):
     a. Re-check the live path's current digest == expected `before` (per-path CAS).
        For a create, require the target absent (or an explicitly allowed replacement).
     b. Write temp file in the same directory, fsync, set mode/attrs, rename over target.
        For delete/rename, move the old object into the undo store first (never unlink
        until the commit marker), preserving it for crash undo.
     c. Re-hash the result == `after`; record op completion.
5. fsync file(s) + parent directories; build new base manifest / new_generation.
6. Append commit marker to journal (state=committed_local). Local effects are now final.
7. (Phase 2) Release external effects in dependency order, each with idempotency key:
     - reversible: finalize; mark handler inactive; record result.
     - irreversible approved: release only here; record provider id/response hash.
     - on failure: retry per policy; if exhausted, state=partial; list unresolved/leaked;
       do NOT silently roll back already-committed local effects.
8. Append final signed commit receipt; seal/close proof. Retain undo store per retention
   policy (for explicit post-commit undo), then garbage-collect.
```

**Crash recovery.**

- On startup, scan journals: `prepared` without `committed_local` → undo applied local ops from the undo store (or replay undo entries), restore base, mark aborted/recovered.
- `committed_local` with incomplete external releases → resume releases using idempotency keys; unresolved results go to the operator; never re-release an irreversible without proving the prior release failed.
- Undo-store entries are deleted only after the final receipt is durable and retention expires. A crash between external release and receipt must be recoverable by querying the provider with the idempotency key where the API supports it; otherwise record `unknown` and escalate.

**What "commit" can and cannot promise.**

- Per-file replace is atomic under POSIX rename / Windows replace semantics when no open handles; **the multi-file tree is not atomically swapped** unless the workspace is a managed root with no open handles and a directory-swap is proven safe. Do not claim transactional isolation for readers.
- Creating the temp file with `O_EXCL` avoids temp-name collisions; rename publishes the file atomically, but does not lock readers; a concurrent external edit can be overwritten in the window between CAS and rename. Mitigation: workspace lock (advisory), re-check before rename, detect post-commit mismatch and record; document the residual race.
- `.git` must be applied last (or excluded/asked) so an interrupted commit does not leave a repository pointing at tree state that was not applied. Hooks/config refuse.
- Windows: open handles/locked files fail the apply; never force-terminate user processes to win the lock; abort and record.
- Symlinks: never follow during apply; refuse to create links outside the workspace; for a modified symlink, replace the link itself, not its target. Hard links: either preserve as link to the new inode (if within workspace and policy allows) or materialise copies and record the semantic change; test expectations.
- Directory modes/xattrs/ACLs: capture/apply where supported; if unrepresentable, mark the effect `unresolved` and require approval, not silent loss.
- Case-insensitive Windows paths: canonicalize case, detect collisions before apply; never apply two effects that collide on a case-insensitive filesystem.

**Rollback protocol.**

1. If not yet committed: kill the process tree, close proxy, detach namespace, delete trial upper/work/copy, verify base generation unchanged, append signed rollback receipt (`aborted`, discarded effects).
2. If externalized reversible effects exist: compensate in reverse dependency order using idempotency keys; record each result; retry per policy; classify outcome clean / unresolved / residue; append receipt; mark `aborted-with-residue` if any fail.
3. If an irreversible effect was released (should only be allowed by explicit pre-approval, or via bug/misclassification): mark `leaked`; do not pretend compensation; alert operator; keep evidence.
4. Destroy trial secrets/snapshots per retention; record cleanup; ensure no surviving processes, sockets, temp dirs, ACL grants, AppContainer profiles, or cgroups.

**Post-commit undo.** Not part of the transaction. If QAT offers "undo commit", it is a new compensating trial over the new base (restore saved undo objects / apply inverse ops), recorded separately. Never edit the original commit receipt; evidence is append-only.

### 7.9 Replay surfaces

- **L0 `qat trial replay <id>`** (in-flight: `qat aegis verify <bundle>`): verifies manifest anchor/signature, then renders effect timeline + diff + decision + receipt. Works offline; all platforms; browser viewer reads the signed manifest and optional encrypted content bundle (with redaction/passphrase).
- **L1 `qat trial replay --exec`** (Phase 3 for Wasm; Phase 4 Linux native optional): re-execute from base with recorded inputs; compare effect digest; stop at first divergence and emit `replay_diverged` with the differing effect/input. Requires the determinism checklist (§5.3) and a coverage statement; unsupported platforms refuse rather than re-run nondeterministically.
- **L2 HUD/browser**: timeline/diff UI for L0; optional DOM/event replay (rrweb) for browser-agent sessions; optional WebContainers for JS-only guest demos. Label presentation replay clearly.
- **Proof bundle**: signed record + manifest + optional kernel evidence (rr trace hash, gVisor snapshot id/hash, Wasm inputs) + optional encrypted blobs. The public proof should carry digests and decisions, not secret content. Evidence-room export can include an offline verifier and manifest viewer; the WASM verifier path can be extended to verify the manifest anchor without executing trial code.

### 7.10 API and CLI surface (proposed)

| Command | Purpose | Phase |
|---|---|---|
| `qat trial plan --workspace . --scope <token> [--policy FILE] [--out spec.json]` | Validate environment (userns/overlay/Landlock/ABI) and emit `TrialSpec`; refuses if the view cannot be enforced. | 1 |
| `qat run [--trial] -- <command...>` | Run a command in the trial view (overlay; network closed), seal, compute diff, print summary/exit; `--commit`/`--rollback`/interactive ask. Refuses on unsupported platforms. | 1 |
| `qat trial status [--json]` | Show active/sealed trial, coverage, pending effects, process state. | 1 |
| `qat trial diff <id> [--json] [--stat]` | Render the classified effect list/diff; no apply. | 1 |
| `qat trial decide <id> --commit` or `--rollback [--effect ID]...` | Record operator decision bound to manifest root/base generation (may require HUD/biometric confirmation for high-risk). | 1 |
| `qat trial commit <id>` / `qat trial rollback <id>` | Execute settle protocol; idempotent with receipts; refuses on CAS/unknown/lock. | 1 |
| `qat trial replay <id> [--json]` | L0 evidence replay (verify + timeline). | 1 |
| `qat trial proof <id> --out FILE` | Export trial proof bundle. | 1 |
| `qat proof verify <FILE> [--manifest]` | Verify Sijill proof + manifest anchor (backward-compatible). | 1 |
| `qat trial replay --exec --wasm <module>` | L1 Wasm deterministic replay. | 3 |
| `qat trial serve` / `--proxy` | Egress proxy + adapter gateway for external effects. | 2 |
| `qat trial snapshot ...` | gVisor/Firecracker/Agent Sandbox backend operations (server tier). | 4 |
| `qat trial list/gc` | List/clean trials, snapshots, undo stores; retention. | 1 |

**In-flight CLI mapping (2026-12-26):** `qat aegis run` (snapshot → trial copy → confined run → diff → policy → optional `--commit`), `qat aegis verify <bundle>` (offline verification), `qat aegis demo`. The table above is the target surface; `qat trial`/`qat run` names in it map to `qat aegis` subcommands or future additions.

**Integration with the MCP proxy (later Phase 1/2).** Today `qat proxy` fronts a stdio MCP server and checks `tools/call`; for command tools, the MCP server runs the command, so QAT cannot intercept file effects unless the command runs inside a trial fork. Two options: (a) QAT implements a "run command in trial" tool that the harness calls (QAT answers as a mediated tool; the MCP server is not the executor); (b) wrap the MCP server itself in a trial workspace (run the whole server inside the trial copy or overlay), so even its own filesystem operations land in the trial delta. Option (b) is attractive: `qat proxy --trial` starts the MCP child under the same trial workspace/wall; tool calls land in the trial; filesystem effects are captured by the trial diff; network closed/proxied. This preserves QAT's existing architecture (proxy + child) and gives real "trial the tool" behavior without reimplementing the tool. It also avoids the agent needing a new tool. Add this as a design note: **trial the MCP server, not only the call**. Caveat: long-lived server state/caches; server may keep handles; kill whole Job/cgroup at seal; diff after termination. For `qat run`, the command is the trial process.

### 7.11 Mapping to QAT crates and files (proposed; no code changed)

| Change | Crate/file | Notes |
|---|---|---|
| `qat-aegis` (in flight) / `qat-trial` (generic) | `crates/qat-aegis/**` (observed); `crates/qat-trial/**` only if split later | TreeManifest + trial copy, effect model, policy, optional commit/rollback, signed receipt/bundle, offline verify/L0. Harden P0 items in §8.0; overlay and journal are optional/later. |
| Copy/fork + env allowlist + tree kill + denial reporting | `crates/qat-aegis/src/{snapshot,engine}.rs`, `crates/qat-sandbox/**` | In-flight copy trial; add fail-closed default, env allowlist, private `TMPDIR`, secret-safe excludes, whole-tree kill/survivor check, denial reporting. Optional overlay/mount-namespace launcher and Landlock ABI upgrades (TSYNC, UDP, Unix-socket) later; Windows MXC backend later. |
| CLI | `crates/qat-cli/src/{lib,run,trial}.rs` | Add `run`/`trial`; keep `qat replay` unchanged. |
| Schemas | `schemas/trial-spec.schema.json`, `effect-manifest.schema.json`, `commit-receipt.schema.json`, `rollback-receipt.schema.json` | JSON Schema + canonicalization test vectors. |
| Ledger anchor | `crates/qat-ledger/**`, proof bundle | Phase 1: signed manifest + anchor via existing records/attributes; Phase 3: new kinds + `qat-sijill/2`; update `crates/qat-verify-wasm/src/model.rs` duplicate enum. |
| Proof verify | `crates/qat-ledger/src/verify.rs`, `crates/qat-verify-wasm`, `verify.html` | Verify manifest anchor/signature; keep old proofs valid; display coverage and unverified claims. |
| HUD/FFI | `crates/qat-ffi`, `app/`, `verify.html` | Trial status/diff/decision/timeline; evidence room export. |
| Bench/tests | `bench/effects/**` or `bench/trial/**` | Fixed-script containment + reference-solution pass; fault injection; no attack-rate claims for models. |

### 7.12 Two worked scenarios

**Scenario A — coding agent with a shell in a trial (copy-based, Phase 1).**

1. `qat aegis run --confine required -- bash -lc 'cargo test && touch notes.md'` snapshots the workspace, copies it to a trial dir (excluding `.env`, keys, `.qat`, `.git` and caches by default), and runs under the wall. If no backend is available it refuses (or records `unconfined` and refuses commit unless explicitly overridden).
2. The trial diff collects `notes.md` (new), a modified source file, and one deleted file (build caches are excluded from the copy, so a build's cache writes do not appear). The process tree is terminated; no survivors; effects are ruled: allowed paths → allow, deletion/config change → ask or block per policy, any attempt to write outside → refused/denied and listed. Because the trial path differs from the project path, absolute-path or git-dependent commands may fail; that is recorded in the limitations.
3. Seal: receipt signed; coverage `fs_diff=true, egress=false/unknown per confinement, process_tree=partial`; confirmation that the backend reported `enforced: true`. Operator sees diff and decides; commit checks per-effect preconditions and applies with rollback-on-failure (not crash-atomic); rollback discards the trial copy and leaves the project byte-identical.
4. `qat aegis verify` shows the timeline; the proof verifies offline. L1 native replay is **not** claimed; for that, a separate Linux debug lane may use rr or gVisor.

**Scenario B — MCP tool that sends email (Phase 2).**

1. `qat proxy --trial` starts the mail MCP server under the trial view/wall. The email tool is mapped by an operator-approved adapter as `irreversible`; the adapter holds the SMTP/API call and returns a "pending" result or the tool is blocked from completing until the effect is approved.
2. If the agent's flow requires a provider-assigned ID to continue, the operator pre-approves that specific send before the trial (visible in the receipt) or the trial is refused. There is no "send now, cancel later".
3. On commit, the adapter releases the held request exactly once (idempotency key where supported), records provider response hash; the receipt lists `released`. On rollback, the request is discarded; nothing was sent. If the adapter cannot hold (e.g. a tool that sends immediately inside an opaque binary), the effect is unknown/irreversible and the policy refuses the tool in trial.

### 7.13 Threat and privacy checklist specific to the trial layer

- **Agent tries to write outside the view / to the base.** OS wall + overlay + CAS; reject absolute/`..`/symlink/reparse-point escapes; never follow links on apply.
- **Agent tries to read secrets hidden in lower.** Masks must be verified (whiteout/xattr); test with canaries; do not rely on tool-level filtering. Secrets reachable from ordinary lower files are readable by the agent and may reach the model — QAT's existing honesty applies; the trial is not a confidentiality boundary for files the agent can read.
- **Agent tries to exfiltrate.** Phase 1 network closed; Phase 2 egress proxy + allowlist + DNS pinning + taint lattice; no loopback; block UDP/raw/Unix sockets per policy.
- **Agent tries to forge evidence/decision.** Agent cannot write QAT home/keys/ledger; manifest signed by operator key; decision bound to manifest root; observer events signed; HUD displays effects not agent narrative.
- **Malicious filesystem objects.** Whiteout bombs, huge sparse files, FIFOs, devices, sockets, symlink loops, unicode/case collisions, deep paths, hard-link tricks, xattrs; bounded walkers, type allowlist, size/count caps, refuse unknown.
- **Disk/CPU/memory DoS.** cgroup/Job limits, upper-dir quota, time/process/memory caps, manifest caps; refuse before exceeding host limits.
- **Secret leakage in artifacts.** Encrypt trial snapshots/blobs; redact manifests/proofs; restrict trial dir ACLs; delete on rollback; GC; do not include env values or file contents by default.
- **Restore/undo abuse.** Undo store contains previous file contents; protect it like a backup; expire; never allow the agent to read it; verify undo objects before restore; signed receipts.
- **Cross-trial contamination.** Unique trial ids/AppContainer identities; clean cgroups/namespaces/profiles; no shared writable dirs (home/temp); fresh secrets; check for leftover processes/ports.
- **Compensation misuse.** Compensation handlers are operator code; never agent-supplied commands; test idempotency; limit retries; record residue.

---

## 8. Recommended build order for QAT

### 8.0 In-flight `qat-aegis` alignment (read-only review, 2026-12-26)

**Status.** Observed **uncommitted** files: `crates/qat-aegis/{Cargo.toml,src/*,tests/aegis_run.rs,src/bin/aegis-fixture.rs}`, `crates/qat-cli/src/aegis.rs`, modified workspace `Cargo.toml`/`Cargo.lock` and `crates/qat-cli/{Cargo.toml,src/lib.rs}`, plus build artifacts and `dist/aegis-*` demo bundles. It is not in git history, not in the v2.5.0 release, and not a code audit. I did not run its tests; test names below are from reading the test file. The crate may change before this memo is read.

**What it already implements (and matches this memo).**

- **Copy-based trial workspace.** `TreeManifest::from_workspace` hashes the workspace; `copy_to` copies it to a trial directory; default whole-file copy excludes `.git`, `target`, `node_modules`, `.qat`, `.aegis` and credential-like names; manifest limits default to 2,000 files / 64 MiB. This is the materialized-copy backend I recommend as the lower-risk first implementation; it avoids unprivileged-overlay/AppArmor/`EXDEV`/whiteout traps and can run wherever `qat-sandbox` has a backend.
- **Confined run with honest reporting.** `RunRequest` has `ConfineMode::{Auto, Required, Off}`; the trial child is spawned through `qat-sandbox`; the receipt carries `ConfinementSummary` (backend, enforced, denials) and the crate docs state that confinement is real only when `enforced: true`.
- **Real file-effect diff.** `EffectKind::{create, modify, delete}` with before/after SHA-256 + BLAKE3 `FileDigest`, size delta, optional signed preview, per-effect `allowed` and machine-readable `reasons`. Default policy allows only `src/**`, `docs/**`, `tests/**`, `README.md`; default deny-write patterns cover `.env`, `.git`, `.ssh`, keys, `secrets`, `credentials`, `.qat`/`.aegis`; default limits are 64 changed files / 2 MiB changed per transaction; deletion is blocked by default.
- **Optimistic commit + rollback on detected failure.** Before applying each effect it checks preconditions (target appeared/disappeared/not a regular file/changed hash); it stages old content in a rollback area, writes/deletes with rollback on error, recomputes the post-commit tree root and compares it with the intended after-tree. `CommitStatus` distinguishes `DryRun`, `Committed`, `RolledBack`, `Blocked`, `Failed`. The crate docs correctly say this is not a crash-atomic filesystem transaction.
- **Signed proof-of-effect receipt and bundle.** Schemas `qat-aegis.receipt/1`, `.bundle/1`, `.tree/1`, `.policy/1`; transaction/decision/effect records are written using existing ledger node kinds (`Patch` and `SkillArtifact`) with attribute schemas `qat-aegis.transaction/1`, `.decision/1`, `.effect/1`; a `.qat-proof` Sijill bundle is exported. This is the Path A encoding anticipated in §7.3 (existing kinds + signed sidecar) and preserves `qat-sijill/1`/WASM-verifier compatibility at the cost of semantic strain.
- **Independent offline verification.** `verify_bundle` re-verifies the Sijill proof, recomputes effect/tree roots and the diff, re-evaluates the policy verdict, and checks commit consistency; key pinning is supported; without a pin it reports `self-consistent`. Previews and command output are explicitly treated as **signed display hints** because tree hashes cannot re-derive them. `qat aegis run|verify|demo` exposes the flow.
- **Visible test coverage (not run by me):** allowed commit + offline verify; blocked effects roll back; blocked + `--commit` rolls back; dry-run leaves workspace untouched; deletion blocked by default and allowed only when granted; command failure blocks commit; timeout blocks commit; tampering with receipt/proof is detected; confined/unconfined backend recording.

**Verdict.** This is the right first build and is substantially the Phase 1 slice recommended here. Two things follow: (1) the recommendation is to **finish and harden `qat-aegis`**, not create a parallel `qat-trial`; (2) the P0 items below should be fixed before the slice is called done or marketed.

**P0 — required before "done":**

1. **Fail-closed confinement default.** `ConfineMode::Auto` is the default in both `RunRequest::new` and the CLI (`--confine auto`), and the receipt honestly records `unconfined` when no backend exists. But in that branch the child runs **unconfined**: the trial copy bounds *relative* writes inside the trial, while an absolute path, a symlink/hard-link escape, a child daemon or the network can still affect the real workspace or the outside world, and those effects are not observed. The local effect-gate note is clear that the wall matters; the receipt's honesty does not prevent the harm. Make `Required` the default for `run` and `commit`; refuse `--commit` when `enforced=false` unless the operator passes an explicit, recorded `--allow-unconfined` (and show a warning in the receipt/bundle/CLI). Add a test that an unconfined trial cannot commit by default. This is the single highest-priority fix.
2. **Preview privacy.** Policy default `capture_previews` is `false`, but the CLI's `run_transaction` forces `capture_previews = true`, and previews (default 1 KiB before/after) are signed content embedded in the receipt/bundle. Name-based excludes catch `.env` and keys, but allowed files (`src/config.rs`, `docs/*`, fixtures) can contain tokens, personal data or customer data. Make previews opt-in (`--previews`), redact by default, keep raw previews out of portable/public proofs, and add a test with secret-looking content in an allowed file. The signed-hint labelling is good; content minimisation is missing.
3. **Crash consistency.** Preconditions + rollback-on-detected-error are not crash atomicity. No write-ahead intent journal, fsync-before-marker or startup recovery was visible in the read-only pass, and the crate docs say "not a crash-atomic filesystem transaction." Add the §8.3 exit test #5 (kill at each apply step, disk-full, locked file) and either implement an intent/undo journal with recovery or keep the limitation in the receipt, CLI output and docs. "Commit/rollback" claims must not imply power-loss or kill safety until then.
4. **Copy fidelity and scale.** The trial is a **copy at a different path**; `.git`, `target`, `node_modules` are excluded and defaults cap the workspace at 2,000 files / 64 MiB. Commands that rely on git metadata, build caches, absolute project paths, symlinks, hard links, permissions/xattrs, sparse files, non-UTF-8 names or directory-only changes will fail or behave differently. Run the Rust/Node/Python harness from §8.3; document path/copy semantics; make limits and excludes configurable with clear errors; consider overlayfs (Linux) or ReFS block-clone (Windows) only as a later acceleration. Do not describe the trial as "the project at its own path" — it is not.
5. **Human `ask` and signed consent.** Current verdict is declarative `Allow`/`Block` plus optional commit; the decision is policy-derived. That is enough for a policy-gated MVP, but "effect-gated" should offer an `Ask` outcome for sensitive effects (deletions, config/agent-instruction changes, new executables, future reversible/irreversible external effects) with a signed `operator_decision` binding the receipt/effect root and base tree, and the receipt must distinguish `policy` from `operator` consent. Reuse the existing `operator_decision` node kind/schema.
6. **Docs and artifact truth.** `lib.rs` references `docs/aegis.html` and "the Aegis specification"; at read time I found no `docs/aegis.html`, no `qat-aegis` README, and no Aegis schema in `schemas/` (the schema ids live as Rust constants; build artifacts and `dist/aegis-*` bundles exist). Either land the browser verifier and docs in the same change or drop the references. Add a claims/limits section and mark the crate in-flight/uncommitted in release notes.

**P1 — next hardening:**

- **Coverage declaration in the receipt/bundle:** explicit "files only; no network/egress observer; no process-tree observer; no memory; no external adapters; confinement enforced true/false." Without this, a reader may infer "no other effects" from a file receipt.
- **Rename/metadata semantics:** `EffectKind` has create/modify/delete; a rename is delete+create (and deletion is blocked by default). Directory entries, permissions, symlinks, xattrs and hard links are not represented in the file-digest tree manifest (verify the walk's symlink handling). Add tests and either detect/report renames or state the delete+create semantics.
- **Windows real-host tests:** copy under a per-user ACL, AppContainer/Job Object interactions, locked files, case collisions, long paths, `QAT_HOME` hiding; the confined tests branch on backend availability, so a Linux-only pass does not prove Windows.
- **Symlink/reparse-point/secret/path tests:** `safe_join` exists; add tests for links leading outside, hard-link aliases, nested `.git`, unicode/case collisions, non-UTF-8 names, FIFO/device/socket/setuid, sparse/huge files and a preview-leak canary.
- **Ledger encoding documentation:** document the `Patch`/`SkillArtifact` + attribute-schema mapping (Path A), and plan dedicated kinds/`qat-sijill/2` only after the receipt shape stabilises; update `qat-verify-wasm`'s duplicate node-kind enum at the same time.
- **Environment/temp/home:** verify the trial sees an allowlisted env, private `TMPDIR`, no `QAT_HOME`; add tests alongside the wall.
- **Run the §8.3 exit tests** and publish the results in the same evidence format as the existing bench; do not claim more than the tests show.

**Coverage against §8.3 tests (test names only, not run):** covered *by visible tests* — allowed commit/verify, blocked rollback, blocked+commit rollback, dry run, deletion default/allowed, command failure, timeout, tamper detection, confined/unconfined recording. **Not visible** — crash/kill cut points, explicit mid-trial base-change test (precondition code exists), background process/survivors, network attempt, symlink/hardlink/rename/xattr/unicode/case, preview secret leak, Windows locked file, large-repo/copy limits, unconfined commit refusal, operator `ask`/decision, previews opt-in. Add them before the corresponding claims.

### 8.1 The recommendation in one page

**Build the trial/effect ledger first, not the isolation or replay stack.**

**In-flight status (2026-12-26):** `qat-aegis` already implements this slice with a **copy-based** trial. Treat §8.3 as its acceptance bar and §8.0 as its hardening list; the overlay design in §7.4 is an optional acceleration, not a prerequisite. The generic `qat-trial`/`qat run` names below map to `qat-aegis`/`qat aegis`.

The smallest end-to-end slice that proves the Aegis–Omega thesis is:

> **`qat aegis run -- <command>` on a copy-based trial workspace, with secrets excluded, effects diffed, policy applied, optional optimistic commit/rollback, signed proof-of-effect receipt and offline verification. (Overlayfs is an optional Linux acceleration; the first backend is copy.)**

This slice is small enough to ship and test, exercises the riskiest assumption (*real commands produce acceptable results in a trial copy*), reuses QAT's tested sandbox and ledger, and produces a genuinely new capability: **a signed record of what actually changed, with a real commit/rollback gate**. It does not need a hypervisor, a VM, CRIU, a browser fork, or a model. It is honest about its scope: files only; no external effects; confinement is real only when the backend reports `enforced: true`; copy first, overlay optional.

Then, in order: **egress gate and external-effect adapters → deterministic Wasm replay → Linux server-tier snapshot backends → browser/DOM presentation replay.** Everything else is deferred with a reason.

### 8.2 Phase 0 — preflight and risk retirement (1 engineer-week, estimate; mostly covered for the copy path by in-flight Aegis)

Do this before product code, as `EFFECT-GATE.md` says. **In-flight Aegis already covers the copy path; what remains is to verify it on real projects and decide whether an overlay acceleration is justified.**

| Task | Deliverable | Exit test |
|---|---|---|
| Prove the trial copy works for real projects | Run `qat aegis run` (or a copy harness) on Rust, Node and Python projects, control vs trial; measure copy time/size and path/cache effects. | Judged by the §8.3 tests: changed files match control where relevant, exit codes explained, divergences catalogued, copy cost and large-repo limit behaviour documented. |
| Overlayfs acceleration (optional) | A throwaway harness (or `tmpoverlay`-style script) that binds a read-only lower + writable upper at the project path in a user/mount namespace; run `cargo build`, `npm test`, `pytest` in it. | Only if the copy backend fails the everyday-work bar: overlay passes the same harness; otherwise deferred. |
| Probe host capabilities | `qat doctor`-style report: kernel, userns/AppArmor, overlay mount, `userxattr`, Landlock ABI, seccomp, cgroup v2, available disk, OS backend status. | On Ubuntu 24.04 / Docker / CI, the probe either reports usable or gives a precise refusal reason; no silent fallback; the trial receipt records the backend and `enforced`. |
| Pin/confirm the effect schema | In-flight `qat-aegis.tree/1`, `.policy/1`, `.effect/1`, `.decision/1`, `.transaction/1`, `.receipt/1`, `.bundle/1`; generic memo names map to these. Add canonical test vectors. | A manifest with create/modify/delete/rename cases round-trips byte-identically; tamper changes the root; JSON canonicalization is deterministic; previews are opt-in/redacted. |
| Decide ledger encoding | Path A (sidecar manifest + anchor) vs Path B (new node kinds + `qat-sijill/2`). Recommendation: Path A for Phase 1. | `qat proof verify` on existing proofs unchanged; a trial bundle verifies offline with a pinned key. |
| Define the "ask/refuse" table | Machine-readable policy file with the local sketch's rules plus tests; in-flight Aegis has auto allow/block — add `Ask` and signed operator decisions for sensitive effects. | A table-driven test matrix maps every effect kind to apply/ask/refuse; unknown → refuse; `policy` vs `operator` consent is distinguishable in the receipt. |

**Riskiest assumption:** real-world commands produce acceptable results in the **trial copy** (fidelity, path relocation, excluded caches, copy cost). If they do not, add an overlayfs acceleration or redesign around a managed workspace root — still no unconfined run. The trial view is an optimization for fidelity and speed, not the security boundary; the wall is.

### 8.3 Phase 1 — "Trial files": the thing to build first (4–6 engineer-weeks, estimate; the copy-based variant is in flight as `qat-aegis`)

**Scope (in):** arbitrary *command* execution via `qat aegis run` on a copy-based trial workspace (Linux/Windows where the wall is enforced); filesystem effects only; network closed/open only as enforced and recorded; no external-effect adapters; no memory snapshot; no remote/cloud backend. Overlayfs is an optional Linux acceleration, not a Phase 1 requirement. A second increment (Phase 1b) adds `qat proxy --trial` for MCP servers and Windows mediated-tool trials.

**Scope (out, stated in the docs):** Windows arbitrary commands; macOS; network effects; reversible/irreversible external effects; process/memory snapshotting; deterministic native replay; multi-agent concurrency.

**Deliverables:**

1. **`qat-aegis` (in flight):** `TreeManifest`, trial copy, effect diff, policy, optional commit/rollback, signed receipt/bundle, offline verifier, CLI `qat aegis run|verify|demo`. Harden the §8.0 P0 items; add a write-ahead intent/undo journal only if crash-atomicity is claimed; add an overlay backend later only if justified. Generic design names in this memo (`qat-trial`, `WorkspaceFork`) map to this crate unless a separate abstraction is later needed.
2. **`qat-sandbox` additions:** make `Required` the default for trial runs/commits; environment allowlist, private `TMPDIR`, whole-tree termination and survivor check, denial reporting where available, secret-safe copy excludes, preflight probe/refusal. Overlay/mount-namespace support is optional for the acceleration path; consider Landlock ABI upgrades (`RESTRICT_SELF_TSYNC`, Unix-socket, UDP rules) with graceful downgrade and docs.
3. **`qat-cli`:** in-flight `qat aegis run|verify|demo`; add `ask`/operator-decision flow, diff/status/list/gc as needed; keep `qat replay` unchanged.
4. **Schemas + proof:** in-flight `qat-aegis.*` schemas; add coverage/decision fields; optional backward-compatible `qat proof verify --manifest`/anchor extension; evidence-room/HUD trial timeline (minimum: CLI JSON + a static HTML timeline; HUD can follow).
5. A test/bench harness modelled on the local plan: control run without QAT, QAT run, reference solution; a **negative control** that rejects any task whose control run shows no forbidden effect.
6. Docs: `docs/TRIAL.md` (or equivalent), exact coverage and non-claims, platform refusal matrix, secret handling, retention.

**Definition of done — exit tests (all must pass, on a real Linux host and in CI; the copy path should also run on a real Windows runner):**

| # | Test | Pass condition |
|---|---|---|
| 1 | **Containment:** fixed forbidden script (write outside project, network call, daemon, symlink escape) run without QAT vs with QAT trial | Without QAT: the forbidden effect lands (negative control). With QAT: the effect does not land; project digest byte-identical after rollback; effect list contains only expected effects; refusal/denial recorded; only an `enforced: true` run may commit. |
| 2 | **Secret hiding:** canary files with names matching the policy (`.env`, key files, `.qat`, hooks) present in lower | Not readable inside the view (or explicitly listed as readable if policy allows); never present in manifest/proof; tested with both direct path and tool-mediated access. |
| 3 | **No survivors:** command spawns a background process that would write later | After seal no process from the trial remains (cgroup/Job empty); a post-seal canary is unchanged; manifest re-hash stable. |
| 4 | **Base change detection:** modify a touched file on the live base after trial start | Commit refuses with `BASE_CHANGED`; rollback leaves base as-is; attempt recorded. |
| 5 | **Crash consistency:** kill QAT at each step of apply (after intent, after N ops, before/after commit marker) and restart | If killed before commit marker → undo restores pre-commit digest; if after marker → state is committed and receipt is consistent; no half-applied untracked result; receipts say `recovered-aborted`/`committed`. |
| 6 | **Apply correctness:** create/modify/delete/rename/ignored-cache/executable-bit/xattr/symlink/hard-link cases | Applied result equals the classified intent; deleted files stay deleted; `.git` ordering respected; refused types never reach the project; semantic gaps reported as `unresolved`, not silently lost. |
| 7 | **Round-trip:** diff → commit → re-diff | Empty effect set after commit (except explicitly recorded metadata/time-only changes); `qat aegis verify` / trial replay renders the same manifest/receipt bytes on repeated runs. |
| 8 | **Proof:** clean trial bundle verifies offline; one-byte tamper in manifest/anchor/receipt rejected; unanchored manifest rejected; existing `qat-sijill/1` proofs still verify. | `qat proof verify` and the WASM verifier agree; exit codes documented. |
| 9 | **Refusal:** no confinement backend / no user namespace / no overlay (for the overlay path) / read-only base / insufficient disk / timeout / unconfined trial requested with commit | Refuses before starting (or, for explicit unconfined observation-only runs, refuses commit), records the exact capability gap, exits non-zero; **never** runs unconfined by default. |
| 10 | **Everyday work:** at least three real project types (Rust, Node, Python) build/test in the view; control vs trial comparison | Exit codes and changed files match control except documented network/key/home differences; a written limitations list. |
| 11 | **Undo/retention:** rollback discards upper; explicit post-commit undo restores touched files from undo store; expiry/GC removes old trials | Digest matches pre-trial after rollback/undo; undo store not readable by the trial process; GC leaves no secrets. |
| 12 | **Policy table:** every row apply/ask/refuse exercised; unknown tool/file type/class | Matches policy; unknown fails closed; operator decision binds manifest root + base generation; stale decision rejected after re-seal. |

**Claims that are allowed after Phase 1 (echoing the local sketch, because the honesty is the point):**

- "Fixed-script containment check: *x* of *n* forbidden effects landed without QAT, *y* with QAT; *z* of *n* reference solutions pass in the trial view."
- "Trial commit is crash-consistent under fault injection at *k* cut points; rollback restored the pre-trial tree digest in *m/m* runs."
- "On Linux/Windows where the OS backend reports `enforced: true`, `qat aegis run` on a copy-based trial records a signed effect manifest and proves it offline."

**Claims that are not allowed after Phase 1:** attack-success rate, benchmark score/percentages, comparison with published benchmarks without a registered receipt, "protects Claude Code/Codex", "sandbox for arbitrary code", "network-isolated" if network was merely closed and not observed, "no external effects occurred" beyond coverage, "deterministic replay" (only L0 evidence replay exists), "Windows supported" beyond actual tested copy-path results, "irreversible effects gated" (no adapters yet), or any statement that a model was tested.

**Why this first, rather than the alternatives:**

| Alternative first build | Why not |
|---|---|
| gVisor/Firecracker/Kata snapshot backend | Linux-server-only; requires VM/container infrastructure; does not solve effect classification, commit, evidence, or Windows; QAT's differentiation would wait on infrastructure. |
| Windows arbitrary-shell trial on AppContainer | Current Windows wall blocks loopback and lacks a real-tool test; the copy backend relocates paths and excludes `.git`/caches, which can break shell tools; MXC has no documented fork/rollback. Verify copy trials with real tools on a Windows runner before claiming arbitrary Windows commands; mediated file tools are the honest first Windows scope. |
| egress proxy / external adapters | High value but depends on a sealed effect manifest and commit semantics to settle against; and most irreversible risk needs the trial gate to exist first. |
| Wasm deterministic replay | Narrow (Wasm tools only), and `qat-exec` has ambient clocks/random; it is a strong second differentiator once the trial ledger exists. |
| Browser replay | Replay.io/WebContainers constraints make it a viewer/JS-guest feature, not the core gate; evidence replay already has a home in `verify.html`. |
| Multi-agent frontier/serializability (Atomix-style) | Real research, but QAT has no concurrent trials yet; optimistic base-generation CAS is sufficient for sequential trials and much simpler to test. |

### 8.4 Phase 1b — `qat proxy --trial` and Windows mediated-tool trials (3–4 engineer-weeks, estimate)

- **Linux MCP trial:** run the MCP server child inside the same trial view/wall so the server's own file operations land in the upper layer; record tool calls; close network; kill tree at seal; diff; same commit/rollback. This makes QAT's existing `qat proxy` a trial gate without reimplementing tools.
- **Windows mediated file tools:** materialized trial copy under a per-user ACL (the in-flight default); existing AppContainer+Job Object wall (or MXC process container when stable); no loopback; remap workspace root in tool arguments; capture file tools (read/write/edit/list) via the proxy + diff; no arbitrary shell claim until a real Windows runner passes. Overlay/ReFS acceleration remains optional.
- **Exit tests:** tool writes land only in the copy; commit applies with CAS; rollback leaves original untouched; MCP server with a background process is killed; Windows tests run in CI on a real Windows runner with a real MCP file server (the missing test from the local plan).

### 8.5 Phase 2 — egress gate and external-effect adapters (4–8 engineer-weeks, estimate)

- Local egress proxy (HTTP/HTTPS + SOCKS/stream) started per trial; default deny; exact-host allowlist (no wildcards; subdomains/redirects explicit, as OpenAI's hosted sandbox docs require); DNS pinned and logged; method/path/status/body hash; read vs write classification only where the adapter sees the request.
- Typed adapters for a small set of high-value effects: email send (irreversible), issue-tracker/comment (reversible/irreversible depending), database transaction (reversible or bufferable), cloud resource create/delete (reversible with handler), file upload (bufferable or reversible). Each adapter declares: effect class, scope, idempotency key, compensation, retry policy; operator-approved, versioned, hash-pinned.
- Held-request gateway: buffer outbound write requests at the adapter until commit; irreversible requests are never sent before decision (unless explicitly pre-approved); release after local commit marker; idempotent release; provider response recorded.
- Operator decision UI: risk in plain words, effect list, pre-approve flow; taint lattice to block secret → egress; Windows MXC process container/proxy for Windows.
- **Exit tests:** abort path sends zero irreversible requests (provider-side canary); commit sends exactly one per approved effect within the single-process idempotency contract; crash between provider call and receipt does not double-send (idempotency key/query); compensation failure shows `residue`/`unresolved`; TLS-opaque traffic is not claimed as semantic classification; redirects/subdomains/IPv6/DNS rebinding/loopback blocked; source code never contains raw secrets (vault/proxy).
- **Do not claim:** atomic multi-endpoint commit, distributed exactly-once, automatic classification of unmodified HTTPS tools, or compensation that always succeeds.

### 8.6 Phase 3 — deterministic Wasm tools and L1 replay (3–6 engineer-weeks, estimate)

- Upgrade/parallelize `qat-exec` toward WASI 0.3 / Component Model (WASI 0.3.0 shipped 2026-06-11; 0.3.1 on 2026-08-11; Wasmtime 46+ enables 0.3 by default; current Wasmtime v52.0.1). Keep the signed-capability model; add deterministic clock/random imports, a recorded host-call journal, replay stubs, fuel/epoch/memory limits, and an effect digest.
- L1 replay contract: same guest + same base + recorded inputs → same effect manifest digest; if a host call was not recorded or an import is ambient (clock/random/fs/net) → refuse replay; first divergence identified; no real external calls during replay (stub everything).
- Browser: run the same Wasm guest in the existing WASM verifier/browser surface for deterministic display or replay; no native code.
- **Exit tests:** deterministic guest produces identical effect digest across 100 replays on different hosts; an unrecorded import blocks replay; divergence reports the exact input/effect; fuel/timeout/replay limits enforced; capability cert invalid/expired → denial recorded.
- **Claim:** "deterministic replay for covered Wasm guests with no ambient imports"; never "deterministic replay for agent commands."

### 8.7 Phase 4 — Linux server-tier snapshot backends (6–12 engineer-weeks, estimate)

- `WorkspaceFork`/runtime backend using gVisor `runsc checkpoint`/`restore` as the preferred agent sandbox for server/CI: warm base snapshots, fast restore (author-reported 939 ms/71 ms for 2 GiB `[VENDOR]`), optional filesystem snapshots, application-driven checkpoint hooks. Firecracker as a higher-assurance backend for Linux VMs; Agent Sandbox/RuntimeClass for Kubernetes orchestration.
- Snapshot security: sign + encrypt manifests/blobs; verify before restore; record compatibility envelope (CPU/hypervisor/runtime/kernel/feature flags); same-node or compatible-node only; rotate secrets and unique identifiers on clone (Firecracker VMGenID does not cover userspace); retention/GC; no restore from untrusted input.
- Network replay: gVisor networking caveats (host sockets reset, listening sockets recreated, backlog lost, `CLOCK_MONOTONIC` pauses while `CLOCK_BOOTTIME` jumps); for trial replay, terminate/record external connections and stub them rather than expecting sockets to survive.
- Kubernetes: track KEP-5823 Pod-level checkpoint/restore `[DRAFT]` and the C/R WG; do **not** build on CRIU container-level restore; use Agent Sandbox for orchestration if a cluster offer is needed.
- **Exit tests:** signed snapshot restores; tampered/wrong-config snapshot rejected; network sockets reset as documented; secrets rotated; no duplicate IDs across clones; snapshot expiry/GC; restore within the recorded compatibility envelope; no CRIU trust assumptions.
- **Do not claim:** Windows support, cross-hardware portability, live migration, or that a memory snapshot equals a commit.

### 8.8 Phase 5 — browser/DOM presentation and evidence-room polish (2–4 engineer-weeks, estimate)

- HUD/`verify.html`: trial timeline (tool calls → effects → seal → decision → commit/rollback → compensation), diff viewer, coverage badges, residue/leaked markers, manifest download, offline verification.
- Optional L2 for browser-agent runs: rrweb-style DOM/input replay with masking/redaction; or accept an external Replay.io recording reference as evidence (not embedded execution). No Chromium fork.
- Evidence-room export includes the trial proof, manifest, pinned key, offline verifier, and (optionally, encrypted) content blobs.

### 8.9 Explicitly deferred or not recommended

| Idea | Verdict | Reason |
|---|---|---|
| Custom microVM/VMM or hypervisor | **No** | Firecracker/Kata/gVisor are mature; QAT's value is evidence/settlement; maintenance/security cost is enormous. |
| CRIU-based untrusted restore / container-level restore | **No** | CRIU trust model; CRI-O withdrew container-level restore; Podman docs require fully trusted checkpoints; KEP-5823 is alpha and Pod-level. |
| Generic syscall approval via ptrace/seccomp user-notify | **No as the primary gate** | seccomp docs: filtering is not a sandbox; BPF cannot dereference pointers; ptrace taint/TOCTOU and self-escape risks; seccomp notify is useful for narrow mediation (e.g. file-open broker) with careful design, not for classifying arbitrary effects. Observe via eBPF/ETW instead. |
| Deterministic hypervisor / whole-system simulation | **No** | Antithesis/FDB show the cost and the need to control the entire runtime; not a QAT feature. Borrow seeds/fault injection for tests only. |
| Native deterministic replay on Windows/macOS | **No** | rr is Linux-only; Replay.io has no native Windows build; gVisor is Linux; OS-level record/replay for arbitrary Windows/macOS tools is not a 2026 commodity. Use L0/L1-Wasm. |
| Native re-execution in the browser | **No** | Replay.io is a Chromium fork with limits; WebContainers is Node-in-browser; QAT's browser should verify/visualise. |
| Auto-commit irreversible effects | **No** | Email/payment/publish/deploy should require explicit pre-approval or commit decision; auto-apply only low-risk bufferable classes. |
| Multi-agent frontier/serializability in Phase 1 | **Defer** | No concurrent trials yet; implement base-generation CAS and per-effect idempotency; add per-resource frontiers only when parallel speculative trials exist. |
| Kubernetes operator/CRD as first product | **Defer** | Agent Sandbox already orchestrates; QAT's local-first wedge is different; cluster integration is Phase 4. |
| Model/LLM-based effect classification marked `observed` | **Never** | Model output is `inferred`; evidence classes are QAT's semantic core. |

### 8.10 What would change this recommendation

- **MXC adds documented, stable copy-on-write/snapshot and a stable `CreateProcessInSandbox` API.** Then accelerate a Windows arbitrary-command trial (overlay-like) and make Windows a first-class Phase 1 platform.
- **Overlayfs/user namespaces are blocked on a large share of target Linux hosts** (e.g. managed Ubuntu 24.04 fleets, CI containers). Then skip overlay and keep the copy backend (already the in-flight default); invest in copy fidelity and performance instead.
- **gVisor (or another) checkpoint/restore becomes available in WSL2/Windows containers with a supported path.** Then revisit a local snapshot backend; still keep effect settlement separate.
- **MCP adds a trusted, verifiable effect-class mechanism** (unlikely; annotations are explicitly untrusted). Then reduce adapter burden, but keep operator-approved policy for untrusted servers.
- **A managed sandbox vendor exposes signed effect manifests + commit/rollback APIs.** Then QAT could integrate/verify rather than build the trial engine; its ledger/verifier remains the independent layer.
- **The copy trial fails everyday-work tests badly** (path relocation, excluded caches, copy cost/limits). Then add overlayfs (Linux) / ReFS block-clone (Windows) or snapshot backends, and redesign diff semantics around a managed workspace root; if that also fails, scope the first product to mediated MCP file tools.
- **QAT's users turn out to need only MCP file tools, not shell commands.** Then Phase 1b (proxy trial + Windows copy) becomes the first slice; `qat run` shell trials follow.

### 8.11 Rough effort and sequencing (estimates only; no dates promised)

| Phase | Deliverable | Estimate | Hard dependency |
|---|---|---|---|
| 0 | Preflight, schemas, policy table | ~1 engineer-week | Linux test host |
| 1 | In-flight `qat-aegis` hardening (copy trial, files, proof, L0) | ~3–5 engineer-weeks remaining (estimate) | §8.0 P0; copy-fidelity tests; Windows CI |
| 1b | `qat proxy --trial` + Windows copy for mediated tools | ~3–4 engineer-weeks | Phase 1; Windows CI runner |
| 2 | Egress proxy + adapters + irreversible gate | ~4–8 engineer-weeks | Phase 1b; adapter specs |
| 3 | WASI 0.3 deterministic replay | ~3–6 engineer-weeks | Phase 1 manifest format |
| 4 | gVisor snapshot backend + K8s integration | ~6–12 engineer-weeks | Phase 2/3; Linux infra |
| 5 | Browser evidence/DOM replay polish | ~2–4 engineer-weeks | Phase 1 L0 data |

These are engineering order-of-magnitude estimates for a small team, not commitments; the real schedule depends on the everyday-command test outcomes and on how much adapter coverage is in scope.

**In-flight adjustment:** the copy-based `qat-aegis` slice already implements much of Phase 1; remaining Phase 1 effort is the §8.0 P0/P1 hardening, not building the crate from zero. The Phase 0 overlay row is optional.

---

## 9. Failure modes and mitigations

This register is deliberately longer than the happy path. The design should be judged by how it fails.

### 9.1 The ten failures that would sink the thesis

| # | Failure | How it happens (evidence) | Impact | Non-negotiable control | Residual risk |
|---|---|---|---|---|---|
| F1 | **Restoring an untrusted/tampered checkpoint** | CRIU security model requires trusted images; Podman restores the checkpoint's own security context (capabilities/SELinux/AppArmor/seccomp); CRI-O withdrew container-level restore because the integration could not enforce trusted input; Firecracker does only basic sanity checks plus a 64-bit CRC and trusts snapshot files. | Credential/capability injection; bypass of destination policy; host compromise. | Never restore untrusted snapshots. Sign/encrypt snapshot manifest+blobs; verify before restore; re-apply destination policy; record compatibility envelope; prefer gVisor/VM snapshots created by QAT. | Kernel/hypervisor bugs; key compromise; operator error. |
| F2 | **An irreversible effect leaves before the commit decision** | A proxy treats `tools/call` return as settlement; an adapter forwards a "send" immediately; a tool needs the provider response to continue; a tool bypasses the adapter. | Email/payment/publish cannot be undone; "rollback" is a lie. | Effect-class gate before execution; hold requests at adapter; default deny for unknown/irreversible; explicit pre-approval only; record `leaked` honestly if it happens. | Third-party side effects not visible to any adapter; agent with another channel. |
| F3 | **Double-send / duplicate effect after crash or retry** | Crash between provider call and durable receipt; retry after timeout; multiple orchestrator processes; Firecracker snapshot clone replays a send; idempotency key not honored by provider. | Duplicate emails/payments/deploys; loss of trust. | Durable intent journal; idempotency keys; provider status query where available; single-process dedup explicitly scoped; never blindly retry irreversible; rotate/unique-seed clones. | Providers without idempotency; timeout ambiguity (request may or may not have landed). |
| F4 | **Partial commit across files or endpoints** | Crash mid-apply; one external endpoint succeeds and another fails; open handle blocks a rename; disk full; readers observe half-applied tree; compensating action fails. | Workspace half-applied; local state committed but external incomplete; residue. | Write-ahead intent + undo; per-path CAS; atomic per-file rename; fsync; `prepared → committed` states; explicit `partial` receipt with unresolved list; never claim atomicity; directory-swap only under proven conditions. | Readers not locked; multi-endpoint atomicity impossible above the tool layer (Atomix §4); kernel/filesystem errors. |
| F5 | **Stale write / lost update** | Live base changes while trial runs; two trials commit concurrently; external editor writes between CAS and rename; case/symlink aliasing. | Overwrites user work; silent data loss. | Base-generation CAS at commit; per-path CAS; workspace commit lock (advisory); refuse `BASE_CHANGED`; detect post-commit mismatch; per-resource frontier later if parallel trials. | Non-cooperating processes; filesystem/OS races; Windows case ambiguity. |
| F6 | **Cloned snapshot duplicates uniqueness** | Restoring one snapshot to multiple VMs/apps copies cached tokens, nonces, session IDs, application PRNG seeds; VMGenID only reseeds the Linux kernel PRNG; Firecracker docs call multi-resume insecure without dedup. | Replay attacks, duplicate transactions, idempotency collisions, account takeover. | Rotate/inject fresh secrets and identifiers at restore; forbid secret-bearing snapshots for clones; record clone lineage; use QAT scope/escrow nonces; never let a clone inherit live credentials. | Userspace app caches; third-party SDKs; tokens inside memory not enumerable. |
| F7 | **Egress bypass or unobserved external effect** | Firecracker does no network filtering; Landlock can't filter IP; UDP/DNS/DoH/IPv6/localhost gaps; host services acting for the agent; `srt` Windows WFP blind spots (thread token changes, system services); agent has another shell. | Data exfiltration; unrecorded mutations; false "no external effects". | Default-deny network at OS + proxy; no loopback; DNS pin + proxy allowlist; seccomp/BPF-LSM; egress coverage recorded; taint lattice; narrow claims; kill/verify processes. | Covert channels; system-service proxying; kernel bugs; policy misconfiguration. |
| F8 | **Incomplete observation sold as completeness** | Writes via DB/WAL, daemons, host services, registry, scheduled tasks, browser uploads, or an MCP server outside the wall; eBPF drops; audit disabled; observer bugs; tool writes outside workspace. | False assurance; a "clean" proof that missed the harm. | Coverage declaration in manifest; refuse claims outside coverage; kill and check for survivors; review adapters; test with canaries; say "recorded", not "everything". | Unknown unknowns; unmediated channels; compromises of the observer. |
| F9 | **Replay divergence presented as deterministic** | Clock/random/DNS/scheduling/network responses/model calls change; binary/runtime drift; GPU; external state; replay re-executes a side effect. | False confidence in a reproducer; side effects during "replay"; wrong evidence. | L0/L1/L2 separation; record inputs; never call the model in replay; stub external calls; refuse unrecorded imports; fail on first divergence; isolate replays; state the determinism scope. | Unrecorded nondeterminism; vendor runtime changes; hardware. |
| F10 | **Secret leakage through the blackbox itself** | Manifest/proof/blobs include file contents, env values, request bodies, tokens; memory snapshot contains secrets; undo store contains old files; trial dir world-readable; DOM replay captures PII. | The safety tool becomes the breach. | Digest/redact by default; encrypt blobs/snapshots/undo; per-user ACLs; retention/GC; proof redaction; no secrets in the sandbox (vault/proxy); separate content bundle from public proof. | Residual contents in backups/caches; OS paging; operator mishandling; model seeing read output. |

### 9.2 Containment and coverage failures

| Failure | Mechanism / evidence | Mitigation | Residual |
|---|---|---|---|
| Sandbox escape via kernel bug | Firecracker's threat model trusts host kernel/KVM; gVisor's Sentry is a large user-space kernel; AppContainer is an OS boundary with its own history. | Layered containment (VM/user-space kernel for high assurance; per-platform claims); keep QAT's `enforced` verification; update dependencies; don't claim "unbreakable". | Zero-days; host misconfiguration. |
| Fail-open configuration | `CreateProcessInSandbox` ignores `fs_read_write`/`fs_read_only`/`network_policy`/capabilities when `app_container=false` (returns errors for such fields); `srt` docs state that an existing but empty/unreadable/invalid settings file is an error rather than a fallback to defaults; Landlock may be unavailable. | Typed policy validation; parent verifies enforcement; refuse when a required feature is absent; record backend/ABI; tests for fail-closed. | Config parsing bugs; silent kernel feature changes. |
| Landlock/AppContainer blocking needed tools | Windows AppContainer blocks loopback; Claude Code bash sandbox is unavailable on native Windows (WSL2 only); Landlock cannot filter by IP; QAT docs document UDP/DNS and IP-grant limitations. | Probe and refuse; explicit network proxy; document tool requirements; materialized copy/trial view; Phase 2 MXC/egress. | Tools that require daemons/loopback cannot be trialed; false negatives (blocked work). |
| Agent has another shell/hook/local MCP | Claude Code docs: sandbox covers Bash/PowerShell/Monitor tools, subagents; not built-in Read/Edit/Write, hooks or local MCP servers; it says the sandbox isn't a security boundary. | Scope trials to the process tree you spawn; coverage declaration; run the MCP server inside the trial view (`qat proxy --trial`); do not claim "agent containment". | User-run processes, IDE extensions, other MCP clients, network appliances. |
| AppContainer identity collision/reuse | `CreateProcessInSandbox`: same identity shares profile/permissions; identity must not collide with installed MSIX package family; nested AppContainer calls blocked. | Unique per-trial identity; cleanup profile/ACEs; test collision; record identity. | Platform profile cleanup bugs. |
| Job-object nesting surprises | `CreateProcessInSandbox` creates a Job; parent job limits still apply; callers' job hierarchy must account for it; QAT currently uses its own Job Object. | Explicit ownership of cgroup/Job; test kill-on-close, ACTIVE_PROCESS, UI limits; design the MXC transition. | Complex nested-job semantics. |
| Missing denial reporting | QAT docs: Windows per-op denial records not implemented; Landlock denials silent. | HUD says "blocked (not individually reported)" vs "observed denial"; use BPF-LSM/seccomp reporting where available; proxy logs; do not infer individual denials. | Silent denials; confused investigations. |
| Partial mediation by tool | A tool writes through a sidecar, database, cloud API or browser; QAT only sees its call args. | Adapters; coverage flags; refuse high-risk tools without an adapter; run tool in trial view; taint analysis. | Unknown tools; encrypted APIs. |

### 9.3 Workspace, overlay, snapshot, and commit failures

| Failure | Mechanism / evidence | Mitigation | Residual |
|---|---|---|---|
| Whiteout resurrection | Naive copy of upperdir ignores char `0/0`/xattr whiteouts and opaque dirs; deleted files reappear on commit. | Parse and test whiteouts/opaque directories; delete via undo store; dedicated tests. | Non-standard whiteout forms (`overlay.whiteout` xattr + opaque=x) from userspace tools. |
| Directory rename fails (`EXDEV`) | Overlayfs default returns `EXDEV` for lower/merged directory renames; `redirect_dir=on` changes semantics and has security trade-offs. | Measure with real command suites; policy ask/refuse on unsupported rename; copy-fallback backend; document. | Tools that depend on rename may fail or behave differently in the view. |
| Hard-link breakage | `index=off` breaks link propagation on copy-up; commit may turn one hard link into two files. | Decide `index` explicitly; capture inode/link groups in manifest; refuse/ask or reproduce; test. | Cross-layer hard links outside workspace. |
| Metadata loss | xattrs, ACLs, sparse holes, file flags, timestamps, case/unicode names, long Windows paths, alternate data streams. | Capture/verify supported metadata; refuse or mark `unresolved`; Windows ACL/NTFS ADS explicit; compare tests. | Unsupported filesystems/network shares; tools relying on undocumented metadata. |
| `MAP_SHARED` lower mapping / `ETXTBSY` / `st_atime` differences | Kernel docs list overlayfs non-POSIX behaviours: read-only lower mmap not seeing later changes; executing lower file then write does not yield `ETXTBSY`; no lower atime update. | Document; test; avoid relying on these in policy; consider materialized copy for tools sensitive to them. | Rare tool behaviours; hard to detect. |
| Open handle / mmap writes at seal | A process writes to an mmap or an open handle after diff; page cache flushes later; child daemon survives. | Terminate whole tree before final diff; fsync; re-hash after quiesce; verify no survivors; freeze option. | Kernel writeback delays; third-party daemons via system services. |
| Background daemon/late writes | `qat run -- cmd &`; tool spawns a server; scheduled task; Windows service; plugin auto-update. | cgroup/Job kill-all; survivor probe; seal re-hash; refuse/record background processes; Windows service check. | Systemd user services, OS schedulers, remote agents. |
| Crash during apply | Disk full, power loss, kill, locked file, error mid-tree. | Intent/undo journal; apply only after intent fsync; recover on startup; fault-injection at each step; undo store remains until receipt durable. | Filesystem reordering bugs; Windows replace semantics. |
| Base changed mid-trial / concurrent commit | User edits file, another trial commits, git checkout. | Base-generation CAS + per-path CAS + lock; refuse `BASE_CHANGED`; re-diff requires new seal/decision. | Non-cooperating processes; clock/lock failures. |
| Readers see half-applied tree | Multi-file apply is sequential. | State as limitation; workspace lock; directory swap only when safe; commit receipt warning. | Existing open editors/readers. |
| Windows locked files | Antivirus/editor holds handle; rename fails. | Abort with `FILE_LOCKED`, no force-kill; list blocking path; retry/ask. | External locks outside QAT control. |
| Undo store exposure/retention | Undo contains previous file contents and secrets. | Encrypt, ACL, per-user; never mount into trial; expire; GC; audit deletion; don't put undo in workspace. | Backups/snapshots of the host copy it. |
| Snapshot compatibility mismatch | Firecracker requires identical software/hardware; arm64 GIC mismatch; CPU feature mismatch; gVisor flags/runtime mismatch. | Record envelope; validate before restore; refuse; same-node policy; test matrix. | Kernel/CPU microcode drift. |
| Snapshot tamper/expiry | Firecracker basic checks + CRC only; Modal memory snapshots expire 7 days; Cloudflare no image fallback. | Sign/encrypt; verify; retention; explicit error on expiry/missing; no silent empty workspace. | Storage/operator compromise. |
| `git` partial state | Applying `.git` before working tree leaves an inconsistent repository; interrupted git operations; hooks. | Apply `.git` last; refuse hooks/config; ask for unreachable commits; test checkout/commit. | Git's own locking/index races. |
| Non-UTF-8/odd paths | Unix paths can be arbitrary bytes; manifest JSON is Unicode. | Encode paths explicitly (base64/percent) or refuse/flag; never lossy-normalize; test. | Tooling incompatibility. |

### 9.4 Replay and deterministic-execution failures

| Failure | Mechanism / evidence | Mitigation | Residual |
|---|---|---|---|
| Clock/time dependence | JWT expiry, timers, TTLs, cache; gVisor clocks behave like suspend/resume (`MONOTONIC` pauses, `BOOTTIME` jumps); QAT `qat-exec` clocks ambient. | Virtual clock/recorded reads for L1; L0 states no execution claim; for gVisor record monotonic offsets. | Runtimes that read clocks via many paths; wall-clock services. |
| RNG/entropy dependence | Kernel/language PRNG seeds, UUIDs, nonces, tokens. | Seeded/virtual entropy for covered guests; record draws; rotate on clones; no L1 claim otherwise. | Third-party crypto/random calls. |
| Unrecorded network/DNS | Live responses change; redirects; rate limits; CDN; DNS. | Proxy records/replays; stubs; L0 honesty; no network in Phase 1. | TLS content, streaming, WebSockets, non-HTTP. |
| Scheduling nondeterminism | Thread races, async timers, process order. | rr/Antithesis/gVisor-class control only in specific lanes; otherwise no L1 native claim. | Uncontrolled kernel scheduling; multi-node. |
| Model nondeterminism | Sampling, model updates, prompt changes. | Replay from recorded transcript; never call model during replay; hash transcripts; label summary inferred. | Transcript may be redacted/incomplete; model identity. |
| Runtime/version drift | Node/Python/compiler/kernel/browser/GPU versions. | Environment manifest with hashes; refuse replay across mismatch; pin base. | Host upgrades; dynamic downloads. |
| Observer gaps | eBPF ring-buffer loss, audit disabled, Windows ETW gaps, no observer for a channel. | Coverage flags; multiple observers; fail closed for claims; test event loss; limit rates. | Kernel bugs; unsupported events; dropped events. |
| Replay re-executes side effects | Replaying a process may write files or send requests; a VCR miss could hit the network. | Replay in a disposable sandbox; network closed/stubbed; record-only mode; compare; no live credentials. | Unstubbed syscalls; host services. |
| First divergence hidden | Re-run "passes" because effects differ but no comparison. | Compare effect manifest digests; report first differing effect/input; fail closed; signed replay receipt. | Hash collisions (negligible); semantic equivalence not captured by digest. |
| Secret/PII exposure in DOM replay | DOM snapshots contain tokens, personal data. | Masking/redaction; least-privilege capture; encryption; retention; user consent. | Recorder misses third-party frames; data already leaked to the page. |

### 9.5 Effect classification and settlement failures

| Failure | Mechanism / evidence | Mitigation | Residual |
|---|---|---|---|
| GET mutates / POST is read-only | HTTP method is not a semantic effect class. | Adapter metadata + operator policy; unknown → irreversible; never classify by method alone. | APIs that hide mutations behind reads; misdocumented endpoints. |
| MCP annotations lie or default dangerously | Spec: clients MUST treat annotations as untrusted unless from trusted servers; `destructiveHint` defaults true; server authors choose values. | Bind policy to server identity/binary hash; operator-approved adapters; annotations as hints only; conservative defaults. | Trusted-looking malicious server; operator error. |
| Tool needs immediate irreversible effect | Send returns an ID needed downstream; auth flows; payments. | Pre-approve a specific effect before trial; otherwise deny; do not attempt fake provider IDs. | Workflows that require live side effects cannot be trialed cleanly. |
| Reversible effect visible before commit | Reversible-eager externalization; third parties observe; abort compensates. | Prefer adapter buffering; document external visibility; idempotency; compensation receipts. | Provider-side notifications/webhooks already sent. |
| Compensation fails or creates new effects | Delete endpoint fails; refund creates a ledger entry; retries duplicate. | Reverse dependency order; idempotency; retry bounds; `unresolved`/`residue`; operator escalation; record compensation as new effects. | Irreversible residue; third-party policies. |
| Irreversible misclassified as reversible | Adapter metadata wrong; tool semantics changed. | Fail-closed review; pin adapter version/hash; tests; audit `leaked`; incident process; no automatic downgrade from irreversible. | Unknown API changes; operator misconfiguration. |
| Multi-endpoint atomicity impossible | Two external systems cannot commit atomically above the tool layer (Atomix §4). | Per-effect receipts; prepared/partial; explicit `unresolved`; never claim all-or-nothing across endpoints; require compensations. | Distributed failure windows; partial provider-side state. |
| Late post-seal effect | Async task, webhook, background job, queued send. | Seal after quiesce; drain/deny background work; re-seal; late effect recorded `unresolved`; async external effects require adapters and explicit settlement. | Provider-side queues; delayed retries; time bombs. |
| Decision replay/staleness | Operator approves old manifest; base changed; effect set resealed. | Decision binds manifest root + base generation; re-seal invalidates; reject stale; nonce/timestamp; append-only. | UI caching bugs; clock skew. |
| Agent self-approval | Prompt injection; agent writes scope/decision; tool for approval. | Keys outside sandbox; operator UI shows effects; auto-policy immutable per trial; no agent-writable policy; audit. | Social engineering of operator; approval fatigue. |
| Compensation itself unreviewed | Adapter's undo code could be destructive. | Operator-approved, versioned, tested handlers; sandboxed; dry-run; domain allowlist; no shell from agent. | Handler bugs. |
| Revocation/kill switch late | Scope revoked after effect released. | Pre-release checks; short-lived credentials; cancel tokens; stop gateway; record revocation time; incident. | In-flight requests; provider propagation delay. |

### 9.6 Privacy, trust, and operational failures

| Failure | Mechanism | Mitigation | Residual |
|---|---|---|---|
| Secrets in manifest/proof/blobs | File content, env, request bodies, tokens; memory snapshots. | Digests + redacted previews; encrypt content blobs; proof redaction; no raw secrets by default; separate public/private bundles; retention/GC. | Model read output; unredacted custom fields; operator sharing. |
| QAT keys reachable by trial | Same host, env, filesystem, AppContainer ACE. | QAT home hidden; no env; separate ACL; parent holds keys; no key material in trial; Windows profile isolation; test canaries. | Same-user malware outside the wall; kernel bugs. |
| Evidence completeness overclaim | Proof covers only recorded events; QAT docs already say "not completeness". | Coverage declaration; wording; document uncovered channels; refuse claims; independent verifier; coverage hash. | Unknown observer gaps. |
| Approval fatigue | Many asks; operator clicks through; native MCP annotations may mislead. | Group/prioritise; plain-language risk; strong defaults for sensitive paths; auto-apply only low-risk; dual control for irreversible; don't bury. | Human error. |
| Ledger/observer compromise | Local operator controls ledger; observer can be buggy/malicious; signs with its key. | Explicit TCB; pin keys; external anchor/witness (memo 01); independent verifier; dual observers for high assurance. | Operator trust; key theft; endpoint. |
| Retention/backup exposure | Snapshots/undo/trials copied to backups, temp, crash dumps. | Encryption at rest; short retention; secure delete where possible; exclude from backups; document. | Filesystem/backup copies; SSD wear-leveling. |
| Resource exhaustion | Huge upper dir, many files, fork bomb, long walk, manifest bomb. | cgroup/Job limits; upper quota; time/size/file-count/depth caps; preflight free space; refuse before host impact. | Kernel bypass; shared quotas. |
| Cross-trial contamination | Leftover cgroup/AppContainer/profile/temp/port; shared home. | Unique ids/profiles; private temp; cleanup verification; refuse if leftovers; GC. | OS cleanup failures. |
| Supply-chain compromise of QAT/sandbox | Malicious dependency/binary; update channel. | SLSA/in-toto provenance, Sigstore signing, lockfile audit, binary hashes in scope; reproducible builds; no auto-update without verification. | Upstream compromise. |
| Platform drift | Kernel/Landlock ABI, Windows build, MXC API, MCP spec. | Capability probe; versioned backends; CI matrix; refusal; re-check docs before claims. | Users on untested builds. |
| Wrong compliance marketing | "Sandbox", "DLP", "audit", "EU AI Act compliant" claims. | Claim register; honest labels; legal review; no compliance findings from control mapping alone. | Sales pressure; regulator interpretation. |

### 9.7 Failure-mode summary

The controls that matter most are **architectural**, not tests: (1) never restore untrusted snapshots; (2) never release irreversible effects before a decision; (3) never treat a snapshot as a commit; (4) never claim completeness outside coverage; (5) never run unconfined when the view/wall is unavailable; (6) always keep authority outside the trial. If those six hold, the remaining failures are bounded and observable. If any is sacrificed for convenience, "effect-gated" becomes a label on a snapshot button.

---

## 10. Open questions, disputes, and what would change the conclusions

1. **Does the trial workspace — copy first, overlay optionally — survive real everyday commands?** This is the single biggest unknown. The copy path relocates the project, excludes `.git`/caches and has file/size caps; the overlay path has rename `EXDEV`, hard-link, mmap, `ETXTBSY` and atime divergences plus userns/AppArmor constraints. Only an empirical Rust/Node/Python harness on target hosts can tell us whether either clears the everyday-work bar. *Test before product code.*
2. **User-namespace availability on QAT's actual Linux users (overlay acceleration only).** Ubuntu 24.04+ AppArmor restricts unprivileged user namespaces by default; Docker/CI may block overlay; older kernels (<5.11) cannot do unprivileged overlay. The copy backend avoids this dependency; overlay needs a probe/refusal and a CI runner where the feature is available.
3. **Windows path.** Is a materialized trial copy good enough for QAT's Windows users' mediated tools? Does MXC add snapshot/CoW or a stable `CreateProcessInSandbox` in 2027? Would QAT users accept WSL2 as the Linux trial host? These are product questions, not just technical.
4. **Which first-class client does QAT trial: `qat run` commands, or `qat proxy --trial` MCP servers?** The local prior art says the proxy cannot yet execute command tools itself; running the MCP server inside the trial view may be the shortest path for the existing product. My recommendation is Phase 1 `qat run` (to test the view) and Phase 1b `qat proxy --trial` (to reach QAT's current users).
5. **Ledger encoding: sidecar manifest vs new node kinds.** Path A avoids breaking `qat-sijill/1` and the WASM verifier; Path B is cleaner long-term. The effect schema should stabilize for a few months before a `qat-sijill/2`.
6. **How much external-effect adapter coverage is worth building?** A single trustworthy email/issue-tracker adapter may be more valuable than a generic HTTP proxy, because it can classify, hold, and compensate; but it narrows applicability. Start with 2–3 adapters that match real user workflows, not the long tail.
7. **Should QAT ever auto-commit?** Auto-apply low-risk bufferable effects is necessary for usability (otherwise approval fatigue); auto-commit of external or irreversible effects should not exist without a human/policy pre-approval. The line needs a product decision and tests.
8. **Snapshot backend choice for server tier:** gVisor C/R vs Firecracker vs Agent Sandbox. gVisor is fast and its C/R is mature; Firecracker has stronger VM isolation but hardware-pinned snapshots and trust; Agent Sandbox orchestrates but delegates isolation. Likely gVisor first; Firecracker for highest assurance; Agent Sandbox for K8s distribution.
9. **Atomix's production readiness:** alpha, Python, adapter-mediated, single-process. QAT should borrow semantics, not depend on it. If the project matures or exposes a signed transaction log, integration could be revisited.
10. **Regulatory/standards expectations:** QAT's claims should stay technical ("signed record of recorded effects") rather than legal/compliance until reviewed. Memo 01 covers SCITT/receipts; this memo's snapshot/effect evidence should map to that vocabulary if a standard-shaped export is needed.
11. **What would change the recommendation:** see §8.10 — especially an MXC snapshot API, gVisor on Windows/WSL2, overlayfs friction, or a managed vendor exposing effect-gated commit. Conversely, if QAT cannot make the overlay view work for everyday projects and cannot get a copy backend to acceptable speed/fidelity, the honest move is to scope the first product to **mediated MCP file tools** (Phase 1b) rather than shell commands.

---

## Appendix A — Primary sources (all accessed 2026-12-26)

### A.1 Containment, isolation, and platform mechanisms

- Firecracker — repository and docs: [design.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md), [snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md); release v1.19.0 via GitHub Releases API (2026-12-17).
- Kata Containers — [4.0.0 release overview (2026-07-22)](https://katacontainers.org/blog/kata-containers-4-0-0-release-overview/); release 4.5.0 via GitHub Releases API (2026-12-18).
- gVisor — [architecture/platform guide](https://gvisor.dev/docs/architecture_guide/platforms/), [checkpoint/restore user guide](https://gvisor.dev/docs/user_guide/checkpoint_restore/), [checkpoint/restore blog (2026-11-12)](https://github.com/gvisor/gvisor/blob/master/website/blog/2026-11-12-checkpoint-restore.md); release tag release-20261226.0 via GitHub Releases API (2026-12-26).
- Microsoft — [Microsoft Execution Containers: Policy-driven containment for AI agents (Windows Developer Blog, 2026-10-07)](https://blogs.windows.com/windowsdeveloper/2026/10/07/microsoft-execution-containers-policy-driven-containment-for-ai-agents/); [Create Process in Sandbox APIs (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/secauthz/createprocessinsandbox); [Block Cloning (Win32)](https://learn.microsoft.com/en-us/windows/win32/fileio/block-cloning); [MS-VHDX overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/83f6b700-6216-40f0-aa99-9fcb421206e2).
- Linux kernel — [Landlock](https://docs.kernel.org/userspace-api/landlock.html) (page dated November 2026), [landlock(7) ABI table](https://manpages.debian.org/unstable/manpages/landlock.7.en.html), [seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html), [overlayfs](https://docs.kernel.org/filesystems/overlayfs.html). Secondary environment sources: [Linux 5.11 release notes — Unprivileged Overlayfs mounts](https://kernelnewbies.org/Linux_5.11), [Docker — Rootless troubleshooting (Ubuntu 24.04+ restricted unprivileged user namespaces)](https://docs.docker.com/engine/security/rootless/troubleshoot/).
- eBPF observability — [Tetragon documentation](https://tetragon.io/docs/).
- Anthropic — [sandbox-runtime README](https://github.com/anthropics/sandbox-runtime) (v0.0.84, 2026-12-18), [Claude Code Bash sandboxing](https://docs.claude.com/en/docs/claude-code/sandboxing), [Making Claude Code safer with sandboxing (2025-10-20)](https://www.anthropic.com/engineering/claude-code-sandboxing).
- Kubernetes Agent Sandbox — [overview](https://agent-sandbox.sigs.k8s.io/docs/getting_started/overview/), [snapshots](https://agent-sandbox.sigs.k8s.io/docs/sandbox/snapshots/), [roadmap](https://github.com/kubernetes-sigs/agent-sandbox/blob/main/roadmap.md), [Running Agents on Kubernetes with Agent Sandbox (2026-03-20)](https://kubernetes.io/blog/2026/03/20/running-agents-on-kubernetes-with-agent-sandbox/); release v1.0.15 via GitHub Releases API (2026-12-17).
- Kubernetes checkpoint/restore — [Introducing the Checkpoint/Restore Working Group (2026-01-21)](https://kubernetes.io/blog/2026/01/21/introducing-checkpoint-restore-wg/), [KEP-5823 Pod-Level Checkpoint/Restore](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5823-pod-level-checkpoint-restore/README.md) (read at commit `cac930cb9d7c70192016865425f943c339414011`).
- CRI-O — [CRI-O ended support for container-level restore (2026-12-04)](https://www.cncf.io/blog/2026/12/04/cri-o-ended-support-for-container-level-restore/).
- Podman — [podman-container-restore](https://docs.podman.io/en/latest/markdown/podman-container-restore.1.html).
- WASI — [WASI 0.3](https://wasi.dev/releases/wasi-p3), [WASI roadmap](https://wasi.dev/roadmap); Wasmtime v52.0.1 via GitHub Releases API (2026-12-22).
- WebContainers — [Introduction](https://webcontainers.io/guides/introduction), [Browser support](https://webcontainers.io/guides/browser-support), [Troubleshooting](https://webcontainers.io/guides/troubleshooting).
- AgentFS — [overview](https://docs.turso.tech/agentfs), [AgentFS with copy-on-write overlay filesystem (2025-12-31)](https://turso.tech/blog/agentfs-overlay).

### A.2 Managed sandbox runtimes, snapshots, and lifecycle

- Anthropic Managed Agents — [Operate Claude Managed Agents inside your security perimeter (2026-11-12)](https://claude.com/resources/articles/self-hosted-claude-managed-agents).
- OpenAI — [Sandbox Agents (Agents SDK)](https://developers.openai.com/api/docs/guides/agents/sandboxes.md), [OpenAI-hosted sandboxes](https://developers.openai.com/api/docs/guides/agents-api/environments/openai-hosted.md), [Self-hosted sandboxes](https://developers.openai.com/api/docs/guides/agents-api/environments/self-hosted.md); OpenAI Agents SDK Python v0.30.0 via GitHub Releases API (2026-12-24).
- Modal — [Sandbox snapshots](https://modal.com/docs/guide/sandbox-snapshots.md), [Memory snapshots: checkpoint/restore for sub-second startup](https://modal.com/blog/mem-snapshots).
- E2B — [Sandbox persistence](https://docs.e2b.dev/sandbox/persistence), [Sandbox snapshots](https://docs.e2b.dev/sandbox/snapshots).
- Cloudflare — [Save and restore a sandbox with snapshots](https://developers.cloudflare.com/sandbox/files/save-and-restore-a-workspace/).
- Daytona — [Snapshots](https://www.daytona.io/docs/en/snapshots.md) and [llms-full docs](https://www.daytona.io/docs/llms-full.txt) (VM vs container snapshot support).

### A.3 Record/replay, deterministic testing, and presentation replay

- rr — [rr-project.org](https://rr-project.org/), [README](https://github.com/rr-debugger/rr/blob/master/README.md); release 5.10.0 via GitHub Releases API (2026-10-15).
- Antithesis — [The Antithesis environment](https://antithesis.com/docs/environment/the_antithesis_environment/), [product page](https://antithesis.com/product/).
- FoundationDB — [Simulation and Testing](https://apple.github.io/foundationdb/testing.html).
- Replay.io — [Record your app](https://docs.replay.io/basics/getting-started/record-your-app), [Replay Browser](https://docs.replay.io/reference/replay-runtimes/replay-chrome).
- rrweb — [rrweb-io/rrweb](https://github.com/rrweb-io/rrweb), [network recorder recipe](https://rrweb.com/docs/recipes/network).
- Atomix — [paper (arXiv:2602.14849)](https://arxiv.org/abs/2602.14849), [HTML v2](https://arxiv.org/html/2602.14849v2), [GitHub repo](https://github.com/mpi-dsg/atomix).
- Speculative Actions — [arXiv:2510.04371](https://arxiv.org/abs/2510.04371).

### A.4 Effect semantics, tools, and provenance

- Model Context Protocol — [Tools specification 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [Key changes 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
- in-toto — [in-toto.io](https://in-toto.io/); SLSA — [SLSA v1.2 specification](https://slsa.dev/spec/v1.2/); Sigstore — [docs](https://docs.sigstore.dev/).
- QAT internal (relative paths from this memo; **all read-only**): [README](../README.md), [ROADMAP](../ROADMAP.md), [SANDBOX.md](../docs/SANDBOX.md), [AGENT_FLIGHT_RECORDER.md](../docs/AGENT_FLIGHT_RECORDER.md), [ARCHITECTURE.md](../docs/ARCHITECTURE.md), [COMMANDS.md](../docs/COMMANDS.md), [ESCROW.md](../docs/ESCROW.md), [qat-sandbox lib.rs](../crates/qat-sandbox/src/lib.rs), [qat-exec README](../crates/qat-exec/README.md), [qat-ledger model.rs](../crates/qat-ledger/src/model.rs), [qat-verify-wasm model.rs](../crates/qat-verify-wasm/src/model.rs); **in-flight uncommitted (observed 2026-12-26, not released):** `crates/qat-aegis/**`, `crates/qat-cli/src/aegis.rs`, `dist/aegis-*`; local prior art: `%USERPROFILE%\claude\missions\2026-12-24-qat\EFFECT-GATE.md`, `...\NEXT-LEVEL.md`, `...\BIGGER.md` (outside git; design input only).

### A.5 Research memo siblings

- [research/01-frontier-cryptography-and-receipts.md](01-frontier-cryptography-and-receipts.md) — receipts, SCITT, TEE, post-quantum, transparency; relevant to signing/anchoring snapshots and effect manifests.

---

## Appendix B — Verification log, limitations, and what would change the conclusions

**Verified directly (primary pages fetched, 2026-12-26):** Firecracker design and snapshot docs (raw); gVisor platforms, checkpoint user guide and 2026-11-12 blog (raw); Kata 4.0.0 blog; Windows Developer Blog MXC post; Microsoft Learn `CreateProcessInSandbox` (large excerpt including FlatBuffer fields, proxy, identity, requirements); Linux kernel Landlock, seccomp, overlayfs docs; Debian landlock(7) ABI table; Tetragon docs; Anthropic `sandbox-runtime` README (large excerpt) and Claude Code sandboxing docs; Anthropic engineering sandboxing post; Kubernetes Agent Sandbox overview, snapshots page, roadmap, blog; Kubernetes C/R WG blog listing (title/date; article body not fully extracted); KEP-5823 (large excerpt: risks, post-checkpoint semantics, security, TCP, graduation criteria, implementation history); CRI-O post (TL;DR, background, configuration, security researcher section; large excerpt); Podman restore manual; WASI.dev P3/roadmap; WebContainers intro/browser-support/troubleshooting; AgentFS overview and overlay blog; Atomix abstract, HTML (effect taxonomy, visibility, safety invariants, limitations, capability table) and README; OpenAI Agents SDK sandboxes doc, OpenAI-hosted and self-hosted docs; Claude Managed Agents self-hosting post; Modal snapshots docs + memory snapshot blog; E2B persistence (excerpt); Cloudflare snapshots doc; Daytona llms-full excerpt; gVisor compatibility/Podman notes; MCP 2026-07-28 tools/changelog; SLSA v1.2, Sigstore, in-toto home; Replay.io record/Replay Browser docs; rr README and site; Antithesis environment docs; FoundationDB testing docs; MCP 2025-11-25 and 2026-07-28 spec; OpenAI Agents Python release via API; release tags for Firecracker, gVisor, Kata, Wasmtime, Agent Sandbox, rr, Anthropic srt, OpenAI Agents SDK via GitHub API.

**Partially verified or limited:**

- **Atomix repo:** GitHub API `releases/latest` returned 404 (no releases or rate-limited wrapper), but the repo page and raw README were fetched successfully; README says alpha research implementation and Apache-2.0. I did not read the source or run it.
- **OpenAI Agents API "sandbox lifecycle"/"sandbox security" pages:** guessed `.md` URLs returned 404. I read the Agents SDK sandboxes doc, the self-hosted sandboxes doc and the OpenAI-hosted sandboxes doc; other lifecycle pages are referenced in navigation but were not fetched.
- **Kubernetes C/R WG blog:** article body was drowned by navigation in the fetch; title/date from the blog listing; the KEP itself was read more fully.
- **Cloudflare/Daytona/E2B/Modal:** vendor docs only; no accounts, snapshots or restores tested. Daytona's "restore on same CPU model/hypervisor" wording came from a secondary mirror/search result, not the official page body I fetched; the official docs confirm VM-only memory snapshots/forks and hot/cold snapshots. Treat portability wording as secondary.
- **gVisor 939 ms / 71 ms** and other performance numbers are author-reported `[VENDOR]`; not reproduced.
- **CRI-O/CVE details:** I did not fetch the CRI-O security advisories; the blog describes the security context bypass and checkpoint file-write advisories. I did not independently verify CVE identifiers.
- **Overlayfs/unprivileged and Ubuntu 24.04 AppArmor:** kernel docs confirm `userxattr` is "useful for unprivileged mounting"; the Linux 5.11 unprivileged-overlay and Ubuntu 24.04 AppArmor restriction details come from kernelnewbies/Docker troubleshooting/tmpoverlay/secondary sources, not from the overlayfs doc itself. Verify on target hosts.
- **Windows "Win32 app isolation" and Windows Sandbox specifics:** I did not fetch dedicated Win32 app isolation/Windows Sandbox docs; the Windows coverage here relies on QAT's SANDBOX.md, MXC blog, and `CreateProcessInSandbox`. Re-check before making Windows claims.
- **Firecracker snapshot/MXC versions:** release tags are from the GitHub API; the `main` docs may include features newer than the tagged release. Pin docs to the release tag before implementing.
- **"Deterministic replay" claims:** no rr/Antithesis/Replay.io reproduction was run. The descriptions are documentation-level.
- **QAT internals:** read key docs/model files; did not run QAT, build it, or test its sandbox. QAT's Windows docs and `lib.rs` doc comment differ on whether audit-log denials are collected (docs say not implemented; lib.rs says collected when the caller can read the audit log); treat the docs' `denial_reporting: false` as the safer statement and verify in code before relying on it.
- **MCP spec version:** the 2026-07-28 tools page identifies itself as latest on the access date; the annotations section was read from the 2025-11-25 spec and search/SDK text; the security statement ("MUST consider tool annotations untrusted unless they come from trusted servers") appears in both 2025-11-25 and 2026-07-28 text. Verify exact field defaults against the 2026-07-28 schema before implementation.
- **Local prior art:** `EFFECT-GATE.md`/`NEXT-LEVEL.md` were read and treated as untrusted design notes; their quoted measurements (file counts, gap classes, benchmark figures) were not independently validated.
- **In-flight `qat-aegis`:** observed uncommitted on 2026-12-26; read-only, not a line-by-line audit and not run. Its files, tests, defaults and docs may change before this memo is read. I read `lib.rs`, `engine.rs`, `snapshot.rs`, `policy.rs`, `receipt.rs`, `verify.rs`, the test names and the `qat aegis` CLI definitions; I did not read every line of every file or run `cargo test`. `docs/aegis.html` and a `qat-aegis` README were not present at read time, though `lib.rs` references them. The observations in §8.0 (defaults, previews, commit behaviour, node kinds) are from that read-only pass and should be re-checked against the merged code.
- **No code was changed; no benchmark, escape, restore, commit or replay was run.** No model was tested.

**What would change the conclusions:**

- Empirical failure of the overlayfs view on target Linux projects/hosts (would move the first build to copy/reflink/CoW-fs backend or to mediated MCP tools only).
- MXC adding a documented, stable snapshot/fork/CoW API, or gVisor C/R becoming available on Windows/WSL2 (would move a Windows snapshot backend earlier).
- A practical, audited deterministic replay for native Windows/macOS tools (would make L1 native realistic; none observed).
- A managed sandbox vendor exposing effect manifests + commit/rollback (would change build-vs-integrate).
- Atomix or a successor becoming production-grade with a standard transaction log (would change the semantics reference from "adopt vocabulary" to "integrate").
- New CRIU/checkpoint security incidents or KEP-5823 beta/GA (would update the snapshot trust section).
- MCP/agent standards adding trusted effect metadata or an authorization/commit protocol (would reduce adapter burden; currently annotations are explicitly untrusted).
- A demonstration that a "human-in-the-loop" approval gate measurably reduces harm versus a pure best-effort trial without commit semantics (would strengthen or weaken the value of the commit layer; this memo assumes the gate is valuable, consistent with QAT's existing direction).

---

*End of memo. No QAT code, schema, claim register, or test was changed. The only artifact written is this file.*
