# QAT Credits — upstream repositories, licences and usage

**Snapshot:** 2026-12-20 (Asia/Amman). **Scope:** the 23 upstream source
repositories unpacked under `C:\Users\example\Desktop\QATT\raw`, which were
triaged into internal working notes (`.state/triage/`, local-only and not tracked) and mapped in a local source map.

QAT's original code is Apache-2.0 (`LICENSE`), except the deliberate
GPL-2.0-only eBPF carve-out described in `NOTICE` and
`docs/LICENSE_COMPLIANCE.md`. Nothing in this file changes an upstream
licence or grants rights to upstream code or marks. This is attribution and
an audit record, not legal advice.

This file is the per-repository credit and licence register. The companion
files are:

- `NOTICE` — the Apache-2.0 attribution notice for QAT and the bundled
  zword binary.
- `THIRD_PARTY_NOTICES.md` — dependencies actually bundled or linked (Rust
  crates, Flutter/Dart, ONNX Runtime/DirectML, zword).
- `docs/PROVENANCE.md` — clean-room declaration, integration map and
  verification commands.
- `docs/LICENSE_COMPLIANCE.md` — licence gate policy, exclusions and the
  public-release checklist.

## How to read the usage modes

| Mode | Meaning |
| --- | --- |
| **Clean-room concept/interface reimplementation** | QAT code was written anew from the behavioural notes, public interfaces and protocols recorded in the internal triage notes (local working state, not tracked). No upstream source file, generated asset or binary is copied, vendored or linked. |
| **External process call** | The upstream program is executed as a separate executable. Only `zword` is in this mode, and its binary is bundled. |
| **Triage-only reference** | Read during triage for design understanding only. At this snapshot no QAT implementation derives from it, and no code was copied. |
| **Excluded** | Not used for QAT code at all because the licence prohibits it or is in unresolved conflict. Reference reading only. |

**Copyleft / noncommercial boundary:** every AGPL-3.0, GPL-3.0 and
PolyForm-Noncommercial repository below is **reference only — no code copied
or linked**. Where the mode says "clean-room", the implementation is QAT's
own independently written code; the upstream licence never applies to it.
No AGPL/GPL/NC source, generated asset or binary is redistributed by QAT.

## The 23 repositories

`Licence observed` is the licence read from the pinned raw snapshot, not a
GitHub licence badge. `Pinned commit` is abbreviated to 12 hex characters;
the full 40-character SHAs are in the manifest below.

| # | Repository | Engine | Licence observed | Usage mode | Pinned commit |
| ---: | --- | --- | --- | --- | --- |
| 1 | [Aegis-BPF](https://github.com/ErenAri/Aegis-BPF) | `qat-ring0` | Apache-2.0 (+ `NOTICE`; third-party components listed there) | Clean-room concept reimplementation | `bfa936afaf35` |
| 2 | [aegis-core-main](https://github.com/sirkianmj/aegis-core) | `qat-ring0` | **PolyForm-Noncommercial-1.0.0** — not OSI; no commercial use; reference only, no code | Excluded | `d195cd1d3367` |
| 3 | [afc-crs-all-you-need-is-a-fuzzing-brain-main](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain) | `qat-forge` | Apache-2.0 (root); `FuzzingBrain-Agent/` is MIT | Clean-room concept reimplementation | `0f77ac431668` |
| 4 | [aixcc-afc-archive-main](https://github.com/theori-io/aixcc-afc-archive) | `qat-forge` | **AGPL-3.0** — reference only, no code | Triage-only reference | `3144be4f1e52` |
| 5 | [aixcc-afc-atlantis-main](https://github.com/Team-Atlanta/aixcc-afc-atlantis) | `qat-forge` | **GPL-3.0 per `LICENSE`, MIT per README — CONFLICT**; subparts MIT / GPL-2.0; reference only, no code | Excluded | `8a2b41329515` |
| 6 | [ARTEX-CC-main](https://github.com/SREsAreHumanToo/ARTEX-CC) | `qat-strike` | **AGPL-3.0** (+ `NOTICE`) — reference only, no code | Clean-room concept reimplementation | `26cffe0bbe5d` |
| 7 | [ARTEX-main](https://github.com/BaaRai/ARTEX) | `qat-strike` | **AGPL-3.0**; `web/` is MIT; README adds use restrictions/disclaimer — reference only, no code | Clean-room concept reimplementation | `95c5cea79bcf` |
| 8 | [autonomous-cyber-defense-kernel-main](https://github.com/AAH20/autonomous-cyber-defense-kernel) | `qat-ring0` | Apache-2.0 (no separate `NOTICE`) | Triage-only reference | `0abd71827ed3` |
| 9 | [binary-mcp](https://github.com/Sarks0/binary-mcp) | `qat-hud` | Apache-2.0 (no root `NOTICE`) | Clean-room concept reimplementation | `5cae35b0bb6c` |
| 10 | [buttercup-main](https://github.com/trailofbits/buttercup) | `qat-forge` | **AGPL-3.0-only** (all components) — reference only, no code | Triage-only reference | `298c01fbff3b` |
| 11 | [Claude-BugHunter-main](https://github.com/elementalsouls/Claude-BugHunter) | `qat-forge` | MIT (code) + CC-BY-4.0 (documentation/skill content; author Sachin Sharma); see `NOTICE` | Clean-room concept reimplementation | `aed842f32979` |
| 12 | [Dark-Moon](https://github.com/ASCIT31/Dark-Moon) | `qat-strike` | **AGPL-3.0-only** from v1.7.0; earlier releases GPL-3.0, never MIT — reference only, no code | Triage-only reference | `7ed4a87ede69` |
| 13 | [Decepticon-main](https://github.com/BitterSecurity/Decepticon) | `qat-ring0` | Apache-2.0 (+ `THIRD_PARTY_LICENSES.md`) | Clean-room concept reimplementation | `8d1a0b6b5b35` |
| 14 | [DeskDive-main](https://github.com/lymvista/DeskDive) | `qat-hud` | MIT OR Apache-2.0 (+ `NOTICE`, `THIRD_PARTY_LICENSES/`) | Clean-room concept reimplementation | `2eeee76a3450` |
| 15 | [DNSObelisk-security](https://github.com/Synarcs/DNSObelisk) | `qat-ring0` | **AGPL-3.0**; conflicting per-file MIT-style text — whole repo treated as AGPL-3.0, reference only, no code | Clean-room concept reimplementation | `d0cd961574e6` |
| 16 | [hexstrike-ai-master](https://github.com/0x4m4/hexstrike-ai) | `qat-strike` | MIT | Triage-only reference | `d689933ff579` |
| 17 | [jarvis-main](https://github.com/MultiX0/jarvis) | `qat-hud` | Apache-2.0 (+ `NOTICE`); bundled wake-word model CC-BY-NC-SA-4.0; fonts OFL-1.1; "JARVIS" trademark | Clean-room concept reimplementation | `759d4758bd36` |
| 18 | [open-reverselab](https://github.com/LING71671/open-reverselab) | `qat-re` | Apache-2.0 (root); **GPL-3.0-only subtree** `tools/skills/mcp/ReverseLabToolsMCP/` — excluded | Clean-room concept reimplementation | `9f3ad582a844` |
| 19 | [open-skydive-main](https://github.com/Anil-matcha/open-skydive) | `qat-hud` | MIT (Freefall contributors + Open Skydive contributors) | Clean-room concept reimplementation | `ccca46659947` |
| 20 | [pentagi-main](https://github.com/vxcontrol/pentagi) | `qat-strike` | MIT (+ `NOTICE`) | Clean-room concept reimplementation | `bfe9bf15a574` |
| 21 | [Pentest-Swarm-AI-main](https://github.com/Armur-Ai/Pentest-Swarm-AI) | `qat-strike` | **AGPL-3.0-only** (+ `NOTICE`; its third-party inventory is acknowledged incomplete) — reference only, no code | Clean-room concept reimplementation | `8d83bc95b36c` |
| 22 | [redamon-master](https://github.com/samugit83/redamon) | `qat-strike` | MIT (+ `THIRD-PARTY-LICENSES.md`) | Clean-room concept reimplementation | `c0dc5f833dc8` |
| 23 | [zword](https://github.com/sai2fast/zword) | `qat-re` | Apache-2.0; bundled binary at `tools/zword.exe` | External process call | `1d2f55fbc66b` |

**Tally:** 8 Apache-2.0 · 7 AGPL-3.0 · 1 GPL-3.0 (the atlantis conflict) ·
1 PolyForm-NC · 5 MIT · 1 MIT OR Apache-2.0. Nine of the 23 repositories
are AGPL/GPL/NC and are reference-only. A tenth copyleft boundary applies
at subtree level: the GPL-3.0-only MCP package inside the otherwise
Apache-2.0 `open-reverselab`; `aixcc-afc-atlantis-main` also contains
mixed MIT/GPL-2.0 parts. `zword` is both one of the 23 and the only bundled
third-party executable.

## Source evidence and pinning

No repository URL was assumed. The URL and commit for each row were
verified as follows (2026-12-20):

- **`git remote -v` + `git rev-parse HEAD`** (five checkouts with `.git`):
  Aegis-BPF, binary-mcp, Dark-Moon, open-reverselab, zword.
- **ZIP archive comment** (GitHub codeload commit SHA) for the other 18
  snapshots, with the commit page confirmed on github.com. For
  `jarvis-main`, `git ls-remote https://github.com/MultiX0/jarvis.git`
  returned `759d4758bd36…` as `HEAD`.
- **README links** supplied the URL for aegis-core, afc-crs, ARTEX-CC,
  ARTEX, binary-mcp, Decepticon, DeskDive, hexstrike, jarvis, pentagi,
  Pentest-Swarm-AI, redamon and zword.
- **`open-skydive-main`** has no owner URL in its README. Its
  `.github/CODEOWNERS` names `@Anil-matcha`, and the ZIP comment commit
  `ccca46659947…` resolves to `Anil-matcha/open-skydive`. The similarly
  named `Valen-Team/open-skydive` does not contain that commit and was not
  used.
- **`DNSObelisk-security`** has no owner URL in its README; its `go.mod`
  module path is `github.com/Synarcs/Data-Exfiltration-Security-Framework`
  and its README links `Synarcs/DNSObelisk_Report`. The archived commit
  resolves in `Synarcs/DNSObelisk`.
- **`aixcc-afc-archive-main`**, **`aixcc-afc-atlantis-main`** and
  **`autonomous-cyber-defense-kernel-main`** contain no canonical owner
  URL in the raw checkout; the URL was confirmed by resolving the archived
  commit on github.com (Theori, Team Atlanta and AAH20 respectively).

### Full commit manifest

```text
Aegis-BPF                                         bfa936afaf35e8b3a2a5d0fa0a9a640b4ef78c43
aegis-core-main                                   d195cd1d3367254f8617fb6fc6cbcd2fcd12ce03
afc-crs-all-you-need-is-a-fuzzing-brain-main      0f77ac431668bb715ca8766ccf30ccebe0d5d2f9
aixcc-afc-archive-main                            3144be4f1e524040a3451335c0463998a90f4bee
aixcc-afc-atlantis-main                           8a2b41329515dcdbd201a106cd4f25a7569c1969
ARTEX-CC-main                                     26cffe0bbe5da6a17cc2aa477147ce02e1c7af4b
ARTEX-main                                        95c5cea79bcfecdaf46328d8a84e78f73ba9bf49
autonomous-cyber-defense-kernel-main              0abd71827ed3fb21d60af3925a7537676adaf779
binary-mcp                                        5cae35b0bb6c45c6eafaca52b7133e2bd55c19c9
buttercup-main                                    298c01fbff3bf0bf166c87856acd7e42f94f7157
Claude-BugHunter-main                             aed842f32979bfad9d8e218a794228050834171f
Dark-Moon                                         7ed4a87ede69d70aa68fc22d6ea579dc7fa9e8e1
Decepticon-main                                   8d1a0b6b5b353a765105964dc95dbe2a47fc9678
DeskDive-main                                     2eeee76a34509ca97c34a87158bb8f0b4b9989c5
DNSObelisk-security                               d0cd961574e6a219a4fffd286a02b8c40bbb952e
hexstrike-ai-master                               d689933ff579d839c676c82b231f8e98326c5f04
jarvis-main                                       759d4758bd3655120b71a62d0160d9d46c100dfb
open-reverselab                                   9f3ad582a84438ae10cc8b1002afac08ead3cdee
open-skydive-main                                 ccca46659947037fbd21566807e83c683329b83c
pentagi-main                                      bfe9bf15a5748c71d265cad6c1ef8eab293ce98b
Pentest-Swarm-AI-main                             8d83bc95b36c165e9fac1985b9ffd74fa56482f0
redamon-master                                    c0dc5f833dc84e791175e0072c5b0001efd95eb7
zword                                             1d2f55fbc66bf86f6896452122d0f94e26955190
```

## Copyleft and noncommercial flags (reference only)

These repositories were read for design analysis only. **No code was copied
or linked from any of them.** Their licence texts are not reproduced here
because QAT does not redistribute their code.

| Repository | Licence finding in the pinned snapshot | Treatment |
| --- | --- | --- |
| aixcc-afc-archive-main | AGPL-3.0 (`LICENSE`); archived upstream repository. | Triage-only reference; no code. |
| aixcc-afc-atlantis-main | **Conflict:** `LICENSE` says GPL-3.0 "unless explicitly noted in individual source files or subdirectories"; README's Licence section links MIT. `crs-patch` is MIT, `crs-java` and `crs-p3` carry GPL-2.0, and the root lists more third-party components. | Excluded. Treat as GPL-3.0 (stricter) until the maintainers resolve the conflict in writing. No code. |
| ARTEX-CC-main | AGPL-3.0-only + `NOTICE`. README notes early releases carried an MIT file in error and remain AGPL. | Triage-only reference / clean-room concepts; no code. |
| ARTEX-main | AGPL-3.0-only; README adds maintainer usage restrictions and a disclaimer (authorised-use only). `web/` is MIT. | Triage-only reference / clean-room concepts; no code. |
| buttercup-main | AGPL-3.0-only across all components. | Triage-only reference; no code. |
| Dark-Moon | AGPL-3.0-only from v1.7.0; commits before the relicense to v1.6.0 were GPL-3.0, never MIT. | Triage-only reference; no code. |
| DNSObelisk-security | AGPL-3.0 at root (`LICENSE`) and AGPL SPDX tags, but several kernel files also contain a permissive MIT-style text block and `_license[]` strings such as `"Dual MIT/GPL"` / `"MIT / GPL"`. | Treated as AGPL-3.0 for the whole repository. Triage-only reference; clean-room DNS behaviour; no code. |
| Pentest-Swarm-AI-main | AGPL-3.0-only + `NOTICE`; `THIRD_PARTY_NOTICES.md` states its own inventory is incomplete. | Triage-only reference / clean-room concepts; no code. |
| aegis-core-main | PolyForm-Noncommercial-1.0.0; not OSI open source, commercial use prohibited; README also carries a Safety Notice. | Excluded. No code. |
| open-reverselab (subtree) | Root is Apache-2.0, but `tools/skills/mcp/ReverseLabToolsMCP/pyproject.toml` declares `GPL-3.0-only`. | That MCP subtree and its code are excluded; no code from it. Root-level ideas only. |

`aixcc-afc-atlantis-main` also embeds many third-party licences (including
GPL-2.0 and an OpenMDW model), which is a further reason no file-level reuse
is permitted without review.

## Permissive repositories — obligations if code is ever adopted

At this snapshot QAT copies no code from these repositories. They are
credited for concepts and interfaces. If any source is adopted later, the
following apply in addition to recording file, licence and commit in this
file:

- **Aegis-BPF** — Apache-2.0 + `NOTICE` (attribution to Eren Arı and
  AegisBPF contributors; TweetNaCl public domain, libbpf LGPL-2.1-only OR
  BSD-2-Clause, BPF programs dual BSD/GPL, htmx/Tailwind fetched at runtime).
- **afc-crs-all-you-need-is-a-fuzzing-brain-main** — Apache-2.0; the
  `FuzzingBrain-Agent/` subproject is MIT (Kilian A. Lieret, Carlos E.
  Jimenez); third-party assets have their own notices.
- **autonomous-cyber-defense-kernel-main** — Apache-2.0, no `NOTICE`.
- **binary-mcp** — Apache-2.0, no root `NOTICE`.
- **Claude-BugHunter-main** — code is MIT; documentation and skill content
  are CC-BY-4.0 (author Sachin Sharma). QAT copies no skill content; any
  content reuse would require CC-BY-4.0 attribution and a licence notice.
- **Decepticon-main** — Apache-2.0 + `THIRD_PARTY_LICENSES.md`.
- **DeskDive-main** — MIT OR Apache-2.0; `NOTICE` credits opendyv,
  open-skydive, freefall, OPENDIVE Apache-2.0 parts and Steelman-Labs/dexter;
  `THIRD_PARTY_LICENSES/` includes OFL fonts. If code were adopted, choose
  one branch and preserve `NOTICE` plus third-party texts.
- **hexstrike-ai-master** — MIT. Not safe to expose as shipped; QAT uses no
  code.
- **jarvis-main** — Apache-2.0 + `NOTICE`. Its bundled openWakeWord
  `hey_jarvis` model is CC-BY-NC-SA-4.0 (noncommercial) and the name
  "JARVIS" is a Marvel trademark; QAT copies neither the model, the fonts
  (OFL-1.1) nor the name/logo.
- **open-reverselab** — Apache-2.0 for the root project; the GPL-3.0-only
  MCP subtree is excluded as noted above.
- **open-skydive-main** — MIT; preserve both copyright lines (Freefall
  contributors, original work; Open Skydive contributors).
- **pentagi-main** — MIT + `NOTICE`; dependency and third-party notices
  apply.
- **redamon-master** — MIT + `THIRD-PARTY-LICENSES.md`.
- **zword** — Apache-2.0; bundled as an external v0.2.3 binary, with
  `tools/zword.LICENSE`, commit record, version and SHA-256. The notices
  for its own dependencies are in `tools/zword.THIRD-PARTY-NOTICES.txt`,
  generated from the pinned source; see `THIRD_PARTY_NOTICES.md` §2.

## What is not copied, and what is bundled

- **No upstream repository source tree is vendored.** `raw/` and `packed/`
  live outside the QAT git repository and are not tracked.
- **No upstream binaries are bundled** except `tools/zword.exe` (built from
  the Apache-2.0 zword checkout at the pinned commit).
- **Nine Flutter SDK Windows scaffold files** in `app/windows/` are
  byte-identical to the stock Flutter 3.50.3 template and also appear
  byte-identically in `jarvis-main`; their provenance is the Flutter SDK
  template (BSD-3-Clause), not jarvis code. See `THIRD_PARTY_NOTICES.md`.
- **No models, fonts, images or logos** from upstream repositories are
  included. QAT's Rust, Dart and Python dependencies are listed separately
  in `THIRD_PARTY_NOTICES.md`.
- **Brand artwork** under `assets/brand/` is user-supplied QAT artwork,
  Copyright 2026 Yousof Almalkawi / QAT; it is not from any upstream
  repository and is not licensed under Apache-2.0. See `NOTICE`.

Credit is for inspiration and prior art. It does not imply that any
upstream maintainer or organisation endorses, sponsors or is affiliated
with QAT.
