# QAT Provenance and Clean-Room Audit

**Snapshot:** 2026-12-20, ~17:15–17:55 Asia/Amman. **Audited tree:** the
`qat/` git repository (working tree at the time of writing; initial snapshot
HEAD around `2b5cefb`, final dependency refresh on HEAD around `c1ebfd5`;
Wave 2 engine work was landing concurrently). **Reference trees:**
`C:\Users\example\Desktop\QATT\raw` (23 upstream snapshots) and
`C:\Users\example\Desktop\QATT\packed` (XML exports); neither is inside the
`qat` git repository.

**Related files:** `LICENSE`, `NOTICE`, `CREDITS.md`,
`THIRD_PARTY_NOTICES.md`, `docs/LICENSE_COMPLIANCE.md`. Working state
under `.state/` is local to the build host and is not tracked in the public tree.

This document records QAT's clean-room provenance declaration, the audit
plan, a per-repository integration map and the commands used to verify that
no AGPL/GPL/Noncommercial source was vendored. It is an engineering audit
record, not legal advice, and it does not replace an independent legal
review.

## 1. Current clean-room declaration (2026-12-20)

1. **QAT's original source is written by QAT Project Contributors.**
   Rust under `crates/`, `rsi-tool-template/`, `app/rust/`; Dart/Flutter
   code under `app/`; and Python under `python/` were authored for QAT.
   They are licensed under Apache-2.0 (`LICENSE`), except the deliberate
   GPL-2.0-only eBPF carve-out below.
2. **No upstream source is vendored or linked.** No file from the 23
   reference repositories under `raw/` is copied into QAT's source tree.
   No `raw/`, `packed/` or `.zip` content is tracked by the `qat` git
   repository. No QAT build step reads a path under `raw/`.
3. **The 23 repositories are reference material.** They are used either for
   triage-level concept/interface study followed by independently written
   QAT code, or as triage-only reading. The per-repository mode is in
   `CREDITS.md`; the integration map is in section 4 below.
4. **AGPL-3.0, GPL-3.0 and PolyForm-Noncommercial repositories are
   reference only — no code copied or linked.** This covers
   `aixcc-afc-archive-main`, `aixcc-afc-atlantis-main` (GPL conflict),
   `ARTEX-CC-main`, `ARTEX-main`, `buttercup-main`, `Dark-Moon`,
   `DNSObelisk-security`, `Pentest-Swarm-AI-main`, `aegis-core-main` and
   the `open-reverselab` GPL-3.0-only MCP subtree. No AGPL/GPL/NC
   binaries or services are distributed by QAT.
5. **Only one third-party executable is bundled: `tools/zword.exe`.**
   It is zword v0.2.3, Apache-2.0, built from upstream commit
   `1d2f55fbc66bf86f6896452122d0f94e26955190`, with the licence at
   `tools/zword.LICENSE` and commit record at
   `tools/zword.BUILD_COMMIT.txt`. QAT invokes it as a separate process
   (`crates/qat-re/src/zword.rs`); it is not linked into QAT.
6. **Dependencies are permissive and lockfile-audited.** At the final
   2026-12-20 snapshot (after the 17:44 dependency-security bump) the Cargo
   graph had 395 packages: 15 QAT workspace crates and 380 crates.io
   packages, all with a declared licence expression (no AGPL/GPL/SSPL/NC;
   one crate offers LGPL as an unused alternative). The Dart/Flutter graph
   has 43 lock entries. `cargo audit --file Cargo.lock` exits 0 with only an
   allowed unmaintained warning for `chrono 0.4.46` (RUSTSEC-2026-0543).
   Details and counts are in `THIRD_PARTY_NOTICES.md`.
7. **Flutter scaffold attribution.** Nine Windows scaffold files under
   `app/windows/` are byte-identical to the stock Flutter 3.50.3 template
   and to the copies in `jarvis-main`. They are Flutter SDK template
   files, BSD-3-Clause, not jarvis code.
8. **One deliberate first-party exception: the eBPF program.** The BPF C
   source `crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c` and the eBPF C source
   emitted by `crates/qat-ring0-ebpf/src/codegen.rs` are **GPL-2.0-only**,
   because they declare the kernel-required `"GPL"` licence string for
   GPL-only BPF helpers. The Rust host/compiler in `qat-ring0-ebpf`
   remains Apache-2.0; the eBPF program is a separable, kernel-loaded QAT
   Labs preview and is not linked into the Apache-2.0 host or launch
   binaries. The GPL-2.0-only text is at
   `crates/qat-ring0-ebpf/bpf/LICENSE.GPL-2.0`; the rationale is at
   `crates/qat-ring0-ebpf/bpf/README.md`. This exception is accepted for
   the host release only if it stays clearly separated; it is flagged
   for the v1.0 launch scope.
9. **Attribution does not imply endorsement.** The credits list prior art
   and interfaces. No upstream maintainer or organisation has endorsed,
   sponsored or been affiliated with QAT.
10. **No upstream models, fonts, images or logos are bundled.** Optional
    ONNX models are user-supplied; optional tools (Frida, Rizin, Ghidra,
    WinDbg/cdb, x64dbg, compilers) are not redistributed.
11. **Brand artwork is not Apache-2.0.** The user-supplied brand artwork
    under `assets/brand/` (the QAT logo, banner, OG image, mark and concept
    image) is Copyright 2026 Yousof Almalkawi / QAT and is **not licensed
    under Apache-2.0**; it is excluded from the code licence. No third-party
    stock mark was identified at intake. Usage rules are in
    `assets/brand/BRAND_NOTES.md` and the exclusion is stated in `NOTICE`.

### What this declaration does and does not prove

"Clean-room" here is used in the engineering sense: QAT code was written
anew in Rust/Dart/Python from the behavioural and interface notes in the
internal triage notes (local working state, not tracked), not copied from upstream source. This is **not** a
formally documented two-team clean room: the same build sessions that read
the reference material also wrote the implementations. The checks in this
document can show the absence of byte-identical files, the absence of
copyleft source markers in first-party code and the presence of provenance
records. They cannot prove independent creation and cannot detect
paraphrased similarity. An independent reviewer or counsel should examine
high-risk modules (policy compiler, DNS sinkhole, debugger gate, HUD
contracts) before a commercial release.

## 2. Provenance controls and audit plan

### 2.1 Intake and isolation

- Upstream snapshots live in `raw/<repo>/` outside the `qat` git working
  tree. Each has a pinned commit: `git remote -v` + `HEAD` for the five
  checkouts with `.git`, or the ZIP archive comment SHA for the other 18.
  All 23 pins were confirmed on github.com; the full manifest is in
  `CREDITS.md`.
- Internal triage reports (local working state, not tracked) cite paths,
  line numbers and behaviour instead of copying source files. They are
  research notes, not build inputs, and are excluded from the public tree.
- `raw/` and `packed/` are outside `qat` and never committed. QAT source
  and manifests contain no path dependency, include path or symlink into
  `raw/`.

### 2.2 Implementation rule

- QAT code is written in QAT's own types and style from the triage notes;
  no file, function body, identifier block, data file, test vector or
  asset is copied from an upstream repository. Comments may say
  "from the triage notes" or name the concept source; they must not paste
  upstream source.
- Permissive upstreams are handled the same way. Their licence
  obligations only become active if source is ever actually adopted; none
  has been adopted at this snapshot (see `CREDITS.md`).
- Dependencies are added only through the lockfiles (`Cargo.lock`,
  `app/pubspec.lock`) from crates.io / pub.dev / the Flutter SDK, not from
  upstream vendored trees. The licence gate in
  `docs/LICENSE_COMPLIANCE.md` applies to every new dependency.
- External tools are invoked as processes, not linked. `zword` is the
  only bundled such executable and is recorded in `NOTICE` and
  `THIRD_PARTY_NOTICES.md`.

### 2.3 Copyleft and noncommercial handling

- The 7 AGPL-3.0, 1 conflicted GPL-3.0 and 1 PolyForm-NC repositories, plus
  the open-reverselab GPL-3.0-only subtree, are reference-only. No source
  file, generated file, binary or data is taken from them. Their concepts
  may be reimplemented only in independently written QAT code.
- No AGPL/GPL service or sidecar is deployed or shipped. If that ever
  changes, it requires a separate architecture and legal review before it
  can be part of a release.
- The one GPL-2.0-only exception is QAT's own eBPF program (section 1.8).
  It is isolated by file/directory, has its own licence text and README,
  and is not linked into the host. The gate allowlists only
  `crates/qat-ring0-ebpf/bpf/` and the generator's emitted output.

### 2.4 Evidence steps (run before any public release)

1. **Coverage** — every one of the 23 raw directories appears in
   `CREDITS.md` with a URL, pin, licence and mode.
2. **No vendored tree** — `git ls-files` shows no `raw/`, `packed/`,
   `.zip` or other upstream snapshot path; no first-party manifest has a
   path dependency into `raw/`.
3. **Exact-copy scan** — SHA-256 overlap between QAT files and all raw
   files; every hit must be explained (Flutter scaffold, bundled zword
   artifacts, canonical licence text, ignore/cache files).
4. **Licence-marker scan** — search first-party source for AGPL/GPL/NC
   identifiers and upstream copyright headers; the only expected hit is
   the documented GPL-2.0-only eBPF carve-out.
5. **Dependency licence audit** — `cargo metadata` from the lockfile and
   the pubspec lock; no denied licences, no missing licence fields, no git
   dependencies.
6. **Notice and attribution checks** — `LICENSE`, `NOTICE`, `CREDITS.md`,
   `THIRD_PARTY_NOTICES.md` exist; zword licence/commit/hash match;
   Flutter scaffold attribution recorded; ORT/DirectML notices resolved.
7. **Public-surface review** — the internal triage and orchestration
   research notes are local working state and are excluded from the public
   tree; no `.state/` files are tracked. Review local notes for quotation
   limits and secrets before sharing any artifact built from them.
8. **Record** — save command output (path, UTC timestamp, tool versions,
   commit/HEAD and hashes) into the release evidence; repeat the audit
   after engine integration is complete and on any new dependency, copied
   file, binary or licence change.

### 2.5 Re-audit triggers

Re-run sections 2.4 and 4–5 of this document when any of the following
happens: a new engine module referencing an upstream concept lands; a
dependency is added or upgraded; a binary or model is added; a licence or
SPDX header changes; the repo/artifact is prepared for a release or
visibility change; the eBPF program is included in (or removed from) a
release.

## 3. Snapshot evidence (2026-12-20)

These are the observed results for the audited snapshot. They are point-in-
time checks; re-run the commands in section 5 to refresh them.

| Check | Result at snapshot |
| --- | --- |
| `raw` repositories vs `CREDITS.md` rows | 23 raw directories, 23 rows; no missing names |
| Tracked `raw/`, `packed/`, `.zip` paths in `qat` | 0 |
| `.state/triage` / `.state/orchestrator` tracked files in the public tree | 0 (internal working notes are local-only) |
| `Cargo.lock` / `cargo metadata` (after the 17:44 security bump) | 395 packages = 15 workspace + 380 crates.io; no missing licence field; no git dependency |
| `cargo audit --file Cargo.lock` (17:44–17:45) | Exit 0. Earlier 23 RUSTSEC advisories cleared by the bump; one allowed warning remains: `chrono 0.4.46` unmaintained, RUSTSEC-2026-0543 (`.state/evidence/cargo-audit.log`) |
| `app/pubspec.lock` | 43 entries = 36 hosted + 6 Flutter SDK + 1 local path |
| zword binary | v0.2.3, commit `1d2f55fbc66b`, SHA-256 `B6B158…54E0`, 43,342,336 bytes; build artefact has the same hash |
| zword licence | SHA-256 `CFC774…D30`; body canonical Apache-2.0 after whitespace normalisation |
| Exact-copy scan (QAT source tree, excluding build/VCS/state/`dist`) | 1,265 QAT files hashed; 235,503 raw regular files walked; 20,638 size candidates hashed; 75 (QAT, raw) SHA-256 pairs over 14 distinct QAT paths; **0 QAT-authored source files matched** |
| Copyleft markers in first-party source | Only the GPL-2.0-only eBPF carve-out (`bpf/qat_lsm.bpf.c`, `src/codegen.rs` emitter/tests); no AGPL/NC markers, no upstream AGPL/GPL files |
| Re-parse equivalence with Flutter template | 9 of 9 scaffold files byte-identical to `C:\flutter\packages\flutter_tools\templates\app\windows.tmpl` (and also present in jarvis) |

### 3.1 Exact-copy scan detail

The scan compares a size index of QAT files (excluding `.git`, `target`,
`build`, `.dart_tool`, `ephemeral`, `.state` and generated release output
`dist/`) against all raw files. At the final re-run it hashed 1,265 regular
QAT files and walked 235,503 regular raw files (symlinks and unreadable
entries skipped); 20,638 raw files were same-size candidates. The 75 file
pairs resolved to:

| Source of match | QAT paths | Raw matches | Conclusion |
| --- | ---: | ---: | --- |
| Flutter Windows scaffold | 9 | 9 | Each byte-identical to the Flutter 3.50.3 template (`app/windows/flutter/CMakeLists.txt` + 8 `runner/` files). BSD-3-Clause Flutter scaffold, also present in `jarvis-main`. Not jarvis code. |
| `tools/zword.LICENSE` | 1 | 14 | Canonical Apache-2.0 text (expected); includes match with `raw/zword/LICENSE` |
| Trivial `.gitignore` files | 2 | 3 | Generic ignore-file text; no source content |
| Local caches under `python/` (untracked, ignored) | 2 | 49 | `python/.pytest_cache/.../lastfailed` (a 2-byte file) and a packaging licence text inside `python/.venv/`; neither is tracked or shipped |

Therefore: **no QAT-authored source file (`.rs`, `.dart`, `.py`, `.c`,
`.h`, build scripts) is byte-identical to any raw source file.** The only
tracked matches are the Flutter scaffold, `tools/zword.LICENSE` and two
trivial `.gitignore` files. In the first audit scan
`tools/zword.BUILD_COMMIT.txt` also matched `raw/zword/build-commit.txt`
(the unexpanded archive token); the commit file has since been replaced
with the full commit SHA, so it is verified by value instead and no
longer appears in the scan. The 1,265-file count includes these six
documents and the other source/docs present at the final re-run.

`qat/dist/` (git-ignored generated release output, populated at 17:39) is
excluded from the QAT-side scan. It contains packaged copies of `LICENSE`,
`NOTICE`, these docs, `tools/zword.exe`/`tools/zword.LICENSE` and the built
binaries; it is not a source input. Including it produced the same 75 pairs
plus 14 expected copies of the canonical `zword.LICENSE` (89 pairs over 15
paths), with no new source match. The release tree must be repackaged after
this notice/licence refresh.

Limits: SHA-256 equality detects only exact copies. It does not rule out
small copied fragments, renamed/translated code, or similar structure. The
triage notes, code review and the independent-review recommendation above
cover that residual risk.

### 3.2 Source pinning and zword verification

- All 23 commits in `CREDITS.md` were verified on github.com on 2026-12-20:
  12 via commit-page/API checks for the pinned full SHA, 9 more via
  commit-page checks, `jarvis-main` via `git ls-remote` HEAD (same SHA),
  and `open-skydive-main` via the `Anil-matcha/open-skydive` commit
  `ccca46659947…` (matching the ZIP comment and CODEOWNERS). The five
  `.git` checkouts' `origin` URLs are `ErenAri/Aegis-BPF`,
  `Sarks0/binary-mcp`, `ASCIT31/Dark-Moon`, `LING71671/open-reverselab`
  and `sai2fast/zword`.
- `tools/zword.exe --version` → `zword 0.2.3 (commit 1d2f55fbc66b,
  x86_64-pc-windows-msvc)`. The bundled binary has the same SHA-256 as
  `.state/build/zword-target/release/zword.exe`; the upstream checkout
  `raw/zword` is at the same full commit. `tools/zword.BUILD_COMMIT.txt`
  now contains that full commit (the original 12-byte `$Format:%H$`
  archive token has been replaced). See `THIRD_PARTY_NOTICES.md` §2 for
  the remaining zword third-party notice task.
- Only one symlink exists outside build/VCS directories:
  `app/windows/flutter/ephemeral/.plugin_symlinks/qat_ffi` points at QAT's
  own `app/rust_builder/`. No symlink points into `raw/`.
- The `.state/build/zword-target/` tree is a build cache for zword source
  and is git-ignored; it is not a distribution input.

### 3.3 Dependency and notice checks

- `cargo metadata --locked --format-version 1` (after a `cargo fetch
  --locked`) reports 395 packages; 380 third-party packages are all from
  crates.io, all with a licence expression. No GPL/AGPL/SSPL/NC is
  declared. `r-efi 7.2.0` offers LGPL-2.1-or-later as one of three
  alternatives; QAT elects MIT or Apache-2.0. Two `AND` compound licences
  and the Unicode-3.0 / CDLA-Permissive-2.0 families need their notice
  texts when the full bundle is generated. See `THIRD_PARTY_NOTICES.md`
  §4.
- **Dependency security refresh (17:44).** The earlier snapshot (17:22)
  reported 23 RUSTSEC advisories: 21 × `wasmtime 36.0.8`, one
  `curve25519-dalek 4.1.3` (RUSTSEC-2026-0620) and one `libsqlite3-sys
  0.35.0` (RUSTSEC-2026-0459), plus the `chrono 0.4.46` unmaintained
  warning. The final bump landed `wasmtime 36.0.25`, `curve25519-dalek
  5.1.0`, `ed25519-dalek 3.0.0`, `rusqlite 0.44.0` and `libsqlite3-sys
  0.41.0`. `cargo audit --file Cargo.lock` now exits 0 with only the
  allowed `chrono 0.4.46` warning (RUSTSEC-2026-0543); evidence:
  `.state/evidence/cargo-audit.log`. The refreshed 395-package licence
  histogram adds no denied licence families (`curve25519-dalek` and
  `ed25519-dalek` are BSD-3-Clause; `wasmtime` remains Apache-2.0 WITH
  LLVM-exception). Binaries staged before 17:44 must be rebuilt and
  re-audited; see `docs/RELEASE.md`.
- `app/pubspec.lock`: 43 entries; 36 hosted (29 BSD-3-Clause, 4
  Apache-2.0, 3 MIT), 6 Flutter SDK (BSD-3-Clause) and 1 local QAT
  package. Classification came from the local pub cache; see
  `THIRD_PARTY_NOTICES.md` §5.
- Notice gaps that need closing before shipping binary artifacts: the
  full Cargo/Dart licence-text bundle; zword's own
  `THIRD-PARTY-NOTICES.txt`; ONNX Runtime `ThirdPartyNotices.txt`; and
  DirectML's Microsoft licence terms when `DirectML.dll` is shipped.
  These are tracked in `docs/LICENSE_COMPLIANCE.md`.

## 4. Per-repository integration map

Engine ownership followed the internal source map (local working state, not tracked). "Mode" is the usage
mode from `CREDITS.md`. "Snapshot evidence" says whether a code anchor
naming or clearly implementing that source was found in the tree at this
snapshot (`anchored`), or whether the triage design is adopted but no
direct code anchor was found yet (`design-stage`). "Design-stage" is not a
licence claim: no code is copied either way. `qat-cybernetics` and several
engine crates were still being written when this snapshot was taken, so
this table must be refreshed before release.

| # | Repository | Engine | Mode | Integration point / snapshot evidence |
| ---: | --- | --- | --- | --- |
| 1 | Aegis-BPF | `qat-ring0` | Clean-room | **anchored.** BPF-LSM policy vocabulary, evaluator, C generator and Linux loader: `crates/qat-ring0-ebpf/src/{policy,evaluator,codegen,capability,linux}.rs`, `bpf/qat_lsm.bpf.c`; crate docs cite Aegis-BPF. |
| 2 | aegis-core-main | `qat-ring0` | Excluded | Triage only; scope/tier vocabulary deliberately not adopted (PolyForm-NC). No code. |
| 3 | afc-crs-all-you-need-is-a-fuzzing-brain-main | `qat-forge` | Clean-room | **anchored.** Fault identity/triage, harness generation, seeded campaign and patch checks: `crates/qat-forge/src/{triage,harness,campaign,patch,engine}.rs`; `lib.rs` calls it the clean-room forge triage corpus. |
| 4 | aixcc-afc-archive-main | `qat-forge` | Triage-only | AGPL reference only; fuzzy-patch/patch-gate designs noted in triage; no code anchor. |
| 5 | aixcc-afc-atlantis-main | `qat-forge` | Excluded | GPL/README conflict; no code; triage design notes only. |
| 6 | ARTEX-CC-main | `qat-strike` | Clean-room | **design-stage.** Tool catalogue/facets, MCP router, operator control, audit/evidence and validation plans: `crates/qat-strike/src/{catalog,mcp,control,validation}.rs`; no upstream source names in comments, provenance is the strike triage. AGPL reference only. |
| 7 | ARTEX-main | `qat-strike` | Clean-room | **design-stage.** Mission planning/agent memory, recon, scope-gated engine: `crates/qat-strike/src/{plan,recon,engine}.rs`; provenance is the strike triage. AGPL reference only. |
| 8 | autonomous-cyber-defense-kernel-main | `qat-ring0` | Triage-only | Containment/min-cut and budgeted decoy-allocation designs noted in triage; no code anchor at snapshot. |
| 9 | binary-mcp | `qat-hud` | Clean-room | **anchored.** Fail-closed debugger bridge / command allowlist: `crates/qat-hud/src/debug_bridge.rs`; `qat-hud/src/lib.rs` names binary-mcp. |
| 10 | buttercup-main | `qat-forge` | Triage-only | AGPL reference only; multi-agent patcher loop design; no code anchor. |
| 11 | Claude-BugHunter-main | `qat-forge` | Clean-room | **design-stage.** Validation/report-closure gates: `crates/qat-forge/src/{triage,engine}.rs` and triage notes. No skill content copied (content is CC-BY-4.0). |
| 12 | Dark-Moon | `qat-strike` | Triage-only | AGPL reference only; proof-class/attack-path/privacy designs noted; no code anchor. |
| 13 | Decepticon-main | `qat-ring0` | Clean-room | **design-stage.** Fail-closed RoE/policy/evidence-chain governance designs; `qat-ledger` already supplies QAT's own signed hash chain. No code anchor naming Decepticon. |
| 14 | DeskDive-main | `qat-hud` | Clean-room | **anchored.** Windows capture, target binding, keyboard kill switch, isolation and HUD state: `crates/qat-hud/src/{capture,target,kill_switch,isolation,state}.rs`; `qat-hud/src/lib.rs` names DeskDive. |
| 15 | DNSObelisk-security | `qat-ring0` | Clean-room | **anchored.** DNS wire codec, sinkhole policy and UDP server: `crates/qat-ring0/src/dns/{wire,policy,server,mod}.rs`; module docs explicitly say clean-room from AGPL DNSObelisk, no code copied. |
| 16 | hexstrike-ai-master | `qat-strike` | Triage-only | MIT reference for MCP catalogue/target-profiling designs; no code anchor; not shipped as a service. |
| 17 | jarvis-main | `qat-hud` | Clean-room | **anchored.** HUD `JarvisState` model and aggregation: `crates/qat-hud/src/state.rs`; `qat-hud/src/lib.rs` names jarvis. No fonts/model/name copied. |
| 18 | open-reverselab | `qat-re` | Clean-room | **design-stage.** Orchestration/evidence/extension-protocol designs noted for `qat-re`; no code anchor naming it. The GPL-3.0-only MCP subtree is excluded. |
| 19 | open-skydive-main | `qat-hud` | Clean-room | **anchored.** UI Automation snapshot, target binding/frame guard, isolation/background containment: `crates/qat-hud/src/{uia,target,isolation}.rs`; `qat-hud/src/lib.rs` names open-skydive. |
| 20 | pentagi-main | `qat-strike` | Clean-room | **design-stage.** Flow/task/subtask planning and memory designs for `qat-strike/src/plan.rs`; provenance is the strike triage. |
| 21 | Pentest-Swarm-AI-main | `qat-strike` | Clean-room | **design-stage.** Scope/RoE, blackboard/scheduling and proof-verification designs for `qat-strike`; AGPL reference only. |
| 22 | redamon-master | `qat-strike` | Clean-room | **design-stage.** RoE/guardrail, recon graph and operator-approval designs for `qat-strike/src/{recon,control,plan}.rs`; provenance is the strike triage. |
| 23 | zword | `qat-re` | External process | **anchored.** CLI wrapper `crates/qat-re/src/zword.rs` invokes bundled `tools/zword.exe` v0.2.3 as a subprocess; licence/commit/hash recorded above. |

**Reading the map:** "design-stage" entries mean the triage adopted the
source's concepts for a QAT engine, but this audit did not find a code
comment or other direct anchor tying the current code to it. They are
still clean-room in intent; at release each entry needs either (a) a code
anchor or (b) an explicit "not integrated; triage only" record. This is
the honest interpretation of "fuses 23 repositories": not all 23 are
equally integrated at this snapshot.

## 5. Verification commands

Run from `C:\Users\example\Desktop\QATT` (PowerShell 7) unless noted.
These are the checks behind section 3; a release run should save their
output with a timestamp and the repository HEAD.

### 5.1 Coverage and no vendored snapshot in the repository

```powershell
# 23 raw repos, 23 rows in CREDITS.md, zero missing:
$repos = Get-ChildItem raw -Directory | Select-Object -ExpandProperty Name
$repos.Count
$credits = Get-Content qat\CREDITS.md -Raw
$repos | Where-Object { $credits -notmatch [regex]::Escape($_) }

# No raw / packed / zip path is tracked by the QAT repository:
git -C qat ls-files | Where-Object { $_ -match '^(raw|packed)/|\.zip$' }
git -C qat ls-files | Where-Object { $_ -match '\.state/build/' }
```

Both queries should print nothing. Also inspect manifests for path
dependencies that leave the repo (none expected):

```powershell
git -C qat grep -n -E 'path\s*=\s*"[^"]*(raw|\.\./raw|\.\./\.\.)' -- '*.toml'
```

### 5.2 Licence-marker scan in first-party source

```powershell
# Copyleft / noncommercial SPDX identifiers in source files.
# Expected: ONLY the QAT eBPF carve-out (bpf/qat_lsm.bpf.c, codegen.rs) — no AGPL/PolyForm.
git -C qat grep -nI -E 'SPDX-License-Identifier:.*(AGPL|GPL|PolyForm)' `
  -- '*.rs' '*.c' '*.h' '*.py' '*.dart' '*.toml' ':!.state' ':!docs'

# Upstream copyleft copyright / licence phrases shall not appear in first-party source.
git -C qat grep -nI -E 'GNU AFFERO|GNU GENERAL PUBLIC LICENSE|PolyForm Noncommercial' `
  -- '*.rs' '*.c' '*.h' '*.py' '*.dart' '*.toml' ':!.state' ':!docs' ':!Cargo.lock'
```

The first command should show the BPF file and the generator/its tests;
the second should produce no hits. `docs/` and `CREDITS.md`
contain licence names in prose and are excluded by design; local internal
triage notes (not tracked) were excluded the same way.
If any new AGPL/GPL/NC identifier appears in first-party source, stop and
review it before proceeding.

### 5.3 Exact-copy scan (SHA-256, raw vs QAT)

The audit used a size-indexed SHA-256 comparison. This Python 3 script is
the equivalent; run it from the QATT root. It excludes VCS, build output,
generated release output (`dist/`), Flutter ephemeral files and `.state`
research notes from the QAT side, and walks every regular raw file.

```python
from pathlib import Path
import hashlib

root = Path(r"C:\Users\example\Desktop\QATT")
qat, raw = root / "qat", root / "raw"
skip_qat = {".git", "target", "build", ".dart_tool", "ephemeral", ".state", "dist"}

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def files(base, skip):
    for p in base.rglob("*"):
        if skip & set(p.parts):
            continue
        try:
            if p.is_symlink() or not p.is_file() or not p.stat().st_size:
                continue
        except OSError:
            continue
        yield p, p.stat().st_size

by_size = {}
for p, size in files(qat, skip_qat):
    by_size.setdefault(size, []).append(p)

lookup = {}
for paths in by_size.values():
    for p in paths:
        lookup.setdefault(digest(p), []).append(p)

hits = []
raw_total = candidates = 0
for p, size in files(raw, set()):
    raw_total += 1
    if size in by_size:
        candidates += 1
        for qp in lookup.get(digest(p), []):
            hits.append((qp, p))

for qp, rp in sorted(hits, key=lambda pair: str(pair[0])):
    print(qp.relative_to(root), "<-", rp.relative_to(root))
print("qat_files:", sum(len(v) for v in by_size.values()),
      "raw_total:", raw_total, "candidates:", candidates)
print("pairs:", len(hits), "distinct qat paths:", len({str(q) for q, _ in hits}))
```

At the final re-run this printed 1,265 QAT files, 235,503 raw files,
20,638 candidates and 75 pairs over 14 QAT paths, all explained in
section 3.1. Any new pair must be reviewed and explained: an unexplained
source hit is a release blocker. (This is an exact-byte check only; see
the limitation in section 3.1.)

### 5.4 Dependency licence checks

```powershell
# Resolve first (some target-specific crates may not yet be in the local cache),
# then audit from the locked graph.
cargo fetch --locked
$m = cargo metadata --locked --offline --format-version 1 | ConvertFrom-Json
$ws = $m.workspace_members
$ext = $m.packages | Where-Object { $ws -notcontains $_.id }
"packages=$($m.packages.Count) workspace=$($ws.Count) third_party=$($ext.Count)"
$ext | Where-Object { -not $_.license } | Format-Table name, version
$ext | Group-Object license | Sort-Object Count -Descending | Format-Table Count, Name
$ext | Where-Object { $_.license -match 'GPL|SSPL|PolyForm|Commons Clause' } | Format-Table name, version, license
$ext | Where-Object { $_.source -notmatch 'crates\.io' } | Format-Table name, version, source
```

Expected at the snapshot: 395 total, 15 workspace, 380 third-party; no
missing licence; no GPL/AGPL/SSPL/PolyForm; every source is crates.io.
`r-efi` is the one `LGPL-2.1-or-later` alternative inside an OR expression
(select MIT/Apache-2.0 — record that election). Then run the stronger
policy checks required for release (tooling to be added):

```powershell
cargo deny --locked check licenses bans sources
cargo about generate --fail --locked about.hbs > THIRD_PARTY_LICENSES.html
cargo cyclonedx --format json --spec-version 1.5 --all > qat.cdx.json
```

`deny.toml`, `about.toml` and `about.hbs` must be added and tuned to the
policy in `docs/LICENSE_COMPLIANCE.md`; until then the metadata checks above
are necessary but not sufficient.

### 5.5 zword pin, licence and bundle check

```powershell
& .\qat\tools\zword.exe --version
Get-FileHash .\qat\tools\zword.exe      -Algorithm SHA256
Get-FileHash .\qat\tools\zword.LICENSE  -Algorithm SHA256
Get-FileHash .\raw\zword\LICENSE        -Algorithm SHA256
Get-Content .\qat\tools\zword.BUILD_COMMIT.txt
git -C .\raw\zword rev-parse HEAD
```

Expected: `zword 0.2.3 (commit 1d2f55fbc66b, x86_64-pc-windows-msvc)`;
binary SHA-256 `B6B158…54E0`; licence SHA-256 `CFC774…D30` equal to the
upstream licence; commit file and `raw/zword` HEAD both
`1d2f55fbc66bf86f6896452122d0f94e26955190`. The body of the QAT `LICENSE`
can also be compared, after whitespace normalisation, with
<https://www.apache.org/licenses/LICENSE-2.0.txt>.

### 5.6 Flutter scaffold attribution check

```powershell
$tmpl = 'C:\flutter\packages\flutter_tools\templates\app\windows.tmpl'
$pairs = @(
  @('app\windows\flutter\CMakeLists.txt', 'flutter\CMakeLists.txt'),
  @('app\windows\runner\CMakeLists.txt', 'runner\CMakeLists.txt'),
  @('app\windows\runner\flutter_window.cpp', 'runner\flutter_window.cpp'),
  @('app\windows\runner\flutter_window.h', 'runner\flutter_window.h'),
  @('app\windows\runner\resource.h', 'runner\resource.h'),
  @('app\windows\runner\runner.exe.manifest', 'runner\runner.exe.manifest'),
  @('app\windows\runner\utils.cpp', 'runner\utils.cpp'),
  @('app\windows\runner\utils.h', 'runner\utils.h'),
  @('app\windows\runner\win32_window.h', 'runner\win32_window.h')
)
foreach ($p in $pairs) {
  $a = (Get-FileHash (Join-Path 'qat' $p[0]) -Algorithm SHA256).Hash
  $b = (Get-FileHash (Join-Path $tmpl $p[1]) -Algorithm SHA256).Hash
  "{0} matches_flutter_template={1}" -f $p[0], ($a -eq $b)
}
```

All nine should report `True`. Compare against a fresh Flutter template of
the pinned SDK version, not against `raw/jarvis-main`.

### 5.7 Build-cache and symlink hygiene

```powershell
# Reparse points outside VCS/build cache: expect only the local qat_ffi plugin symlink.
Get-ChildItem qat -Recurse -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint -and
                 $_.FullName -notmatch '\\(target|build|\.git|\.dart_tool)\\' } |
  Format-Table FullName, LinkType, Target
```

Check that no tracked file is larger than expected (snapshot: only
`tools/zword.exe` is over 2 MB) and re-run `git status`/secret scan before
publishing. The internal `.state/` triage and orchestration notes are local
working state and are excluded from the public tree (see
`docs/LICENSE_COMPLIANCE.md`).

## 6. Known limitations and open items

1. **eBPF GPL-2.0-only carve-out** — accepted separator: Rust host stays
   Apache-2.0, BPF C and generated eBPF are GPL-2.0-only with their own
   licence/README; QAT Labs preview, outside launch core. The v1.0 launch
   scope must keep it clearly separated. See `LICENSE_COMPLIANCE.md`.
2. **Engineering clean-room, not formal clean room** — section 1. The
   audit can show no byte-identical copy; independent review is recommended
   for high-risk areas.
3. **Design-stage integrations** — 8 rows in section 4 still have no direct
   code anchor (ARTEX-CC, ARTEX, Claude-BugHunter, Decepticon,
   open-reverselab, pentagi, Pentest-Swarm-AI, redamon). Add anchors or
   demote to triage-only before release; do not overstate "fused".
4. **Research notes are local-only** — the internal triage and orchestration
   notes under `.state/` quote short upstream code/behaviour excerpts and
   are excluded from the public tree; no `.state/` files are tracked. Review
   local notes for quotation limits and secrets before sharing artifacts.
5. **Notice bundle not generated** — `cargo-about`/`cargo-deny` are not
   configured yet; full licence texts, ONNX Runtime
   `ThirdPartyNotices.txt`, DirectML Microsoft terms, zword's own
   third-party notice and the Flutter/Dart notices still need to be
   produced and bundled.
6. **Exact-copy scan is hash-only** — no similarity/paraphrase analysis was
   performed. Add an independent code-similarity review for the modules
   marked "anchored".
7. **Counts drift while the build runs** — Cargo.lock changed 390 → 392 →
   395 during this audit and the 17:44 dependency-security bump; the
   figures were refreshed to 395 after the bump. Re-run section 5 at
   release and update all four documents together.
8. **Upstream conflicts remain unresolved** — atlantis licence conflict,
   open-reverselab GPL subtree, DNSObelisk per-file conflict. They are
   handled conservatively (reference-only/excluded); see
   `docs/LICENSE_COMPLIANCE.md` §5.

## 7. Audit record

| Date (Asia/Amman) | Tree | Checks | Result |
| --- | --- | --- | --- |
| 2026-12-20 ~17:15–17:55 | working tree; initial HEAD around `2b5cefb`, final dependency refresh on HEAD around `c1ebfd5`; Cargo.lock refreshed after the 17:44 security bump (395 packages); brand artwork and `dist/` output added | 23-repo coverage; git ls-files raw check; hash overlap re-run (1,265 QAT files; 75 pairs unchanged; `dist/` generated output excluded); SPDX marker grep; cargo metadata licence histogram; cargo audit (exit 0, chrono warning only); pubspec.lock classification; zword version/hash; Flutter template hash; symlink check | This document's snapshot evidence. No copied upstream source found; one declared GPL-2.0-only eBPF carve-out; brand artwork excluded from Apache-2.0; notice gaps and design-stage rows listed above. |

The next audit record must be added before any public release, after engine
integration and notice generation, with the final release commit and tool
versions.
