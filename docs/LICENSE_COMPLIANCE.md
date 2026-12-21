# QAT Licence Compliance Policy and Release Gate

**Snapshot:** 2026-12-20 (Asia/Amman). **Policy applies to:** the `qat`
repository, its release artifacts and any binary or package QAT publishes.
**Companion files:** `LICENSE`, `NOTICE`, `CREDITS.md`,
`THIRD_PARTY_NOTICES.md`, `docs/PROVENANCE.md`.

This is the project's engineering licence policy and release checklist. It
is not legal advice; unresolved items in section 6 need review by counsel
before a commercial or public launch. Policy text is deliberately
conservative: where the licence position is unclear, the code is excluded
and the item is flagged rather than assumed acceptable.

## 1. Licence model

1. **QAT original code is Apache-2.0** (`LICENSE`, Copyright 2026 QAT
   Project Contributors) with a patent grant, enterprise-friendly terms,
   and the attribution obligations in sections 4–5 of the Apache text.
2. **One first-party carve-out is GPL-2.0-only.** The BPF-LSM C program
   `crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c` and the eBPF C source emitted
   by `crates/qat-ring0-ebpf/src/codegen.rs` carry
   `SPDX-License-Identifier: GPL-2.0-only` and declare `char LICENSE[]
   SEC("license") = "GPL";` for GPL-only kernel BPF helpers. The Rust
   host/compiler (`crates/qat-ring0-ebpf/src/*.rs`) remains Apache-2.0.
   The eBPF program is a standalone, separately compiled, kernel-loaded
   program and is not linked into the Apache-2.0 host or user-space QAT
   binaries. Its licence text is at
   `crates/qat-ring0-ebpf/bpf/LICENSE.GPL-2.0`; the scope rationale is at
   `crates/qat-ring0-ebpf/bpf/README.md`. This is a QAT Labs preview and
   is outside the v1.0 launch core. Do not describe the whole crate as
   "Apache-2.0 only" when the BPF source is included.
3. **Third-party components keep their own licences.** The main ones are
   Rust crates (crates.io), Flutter/Dart packages, the bundled zword
   v0.2.3 executable (Apache-2.0), ONNX Runtime (MIT) and DirectML
   (Microsoft proprietary redistributable terms). They are summarised in
   `THIRD_PARTY_NOTICES.md`; QAT's Apache-2.0 licence does not relicense
   them.
4. **The 23 reference repositories are not bundled.** They are credited in
   `CREDITS.md`; except for the `zword` executable, no upstream source,
   binary, model or asset is included. AGPL/GPL/NC repositories are
   reference-only with no code copied or linked.
5. **Attribution does not imply endorsement.** No upstream maintainer or
   organisation has reviewed or approved QAT; do not state or imply
   otherwise.
6. **Brand artwork is not Apache-2.0.** The user-supplied brand artwork
   under `assets/brand/` is Copyright 2026 Yousof Al-Ali Al-Malkawi / QAT, is not
   licensed under Apache-2.0 and is excluded from the code licence. No
   third-party stock mark was identified in the supplied artwork; see
   `NOTICE`, `assets/brand/BRAND_NOTES.md` and §4.4.

## 2. Licence gate policy

### 2.1 What is allowed in the dependency graph

| Decision | Licence families / expressions | Required handling |
| --- | --- | --- |
| **Allow** | MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, BSL-1.0, CC0-1.0, Unlicense, MIT-0, Unicode-3.0, CDLA-Permissive-2.0; `OR` expressions that include at least one of these | Include copyright and licence text; satisfy attribution/notice clauses where the chosen branch has them. For `OR`, elect the permissive branch in the notice bundle. |
| **Review before use** | MPL-2.0, EPL-2.0, LGPL-2.1/3.0 (dynamic linking only), unknown/custom or unlisted licences | Legal review and a written decision; do not add until recorded. LGPL offered only as an unused alternative inside an `OR` expression is acceptable if we elect a permissive branch and record that choice (for example `r-efi`: elect MIT or Apache-2.0). |
| **Deny** | AGPL-3.0 (any version), GPL-2.0/3.0 (any version), SSPL, BUSL, PolyForm-Noncommercial, Commons Clause, any noncommercial / no-derivatives / field-of-use restriction | Do not add to any QAT crate, app, build script or shipped binary. No vendoring, no linking, no generated-code reuse. Reference-only reading of upstream repositories is permitted and is recorded in `CREDITS.md`. |
| **Conditional exception** | GPL-2.0-only eBPF program | Only at `crates/qat-ring0-ebpf/bpf/` and the eBPF source emitted by `render_ebpf_source`. Keep it a separate, not-linked, kernel-loaded artifact with its own GPL-2.0-only text and README. No other path may use GPL code. |

Rules that implement the table:

- **Lockfile is the source of truth.** Audit from `Cargo.lock` (`cargo
  metadata --locked --offline`) and `app/pubspec.lock`, not from a hand
  list. All 380 third-party Cargo packages at the snapshot are crates.io
  dependencies; no git dependencies are permitted without review.
- **No missing licence metadata.** A package with no licence, `UNKNOWN` or
  `NOASSERTION` fails the gate. If a crate's metadata is wrong, add a
  reviewed carve-out with its exact version and evidence; do not silently
  override it.
- **AND means all obligations.** `encoding_rs`, `ring`,
  `unicode-ident` carry compound expressions; all branches apply (see
  `THIRD_PARTY_NOTICES.md` §4).
- **Full texts before binaries.** A licence-name summary is not enough for
  a release. Generate the full licence bundle with `cargo-about` (and
  equivalent tooling for Dart) and ship it. Include the notices for
  Unicode-3.0, CDLA-Permissive-2.0, MIT-0/Unlicense and the chosen `OR`
  branches.
- **Test/dev dependencies still appear in the lockfile.** They are listed
  for completeness; dev-only Dart packages (for example `flutter_lints`)
  are not compiled into the shipping app. Treat any crate that ends up in
  a shipped binary or downloaded at build time as a release dependency.
- **Build-time downloads count.** `ort`'s `download-binaries` fetches
  ONNX Runtime 1.31.0 + DirectML.dll from `cdn.pyke.io` (SHA-256 pinned in
  `ort-sys`'s `dist.tsv`). Its licence and notice obligations are part of
  the release gate even though the archive is not in git.
- **Tooling to be added:** `deny.toml`, `about.toml`, `about.hbs` and a
  CI job running `cargo deny --locked check licenses bans sources`,
  `cargo about generate --fail --locked`, `cargo cyclonedx` (SBOM), the
  copyleft-marker grep and the SHA-256 overlap check from
  `docs/PROVENANCE.md`. At this snapshot those tools are not configured;
  the metadata and marker checks have been run manually and recorded in
  `docs/PROVENANCE.md` §3.

**Dependency security audit resolution (2026-12-20, after 17:44).** The
earlier 17:22 snapshot reported **23 RUSTSEC vulnerabilities**: 21 in
`wasmtime 36.0.8` (RUSTSEC-2026-0222 … RUSTSEC-2026-0693), one in
`curve25519-dalek 4.1.3` (RUSTSEC-2026-0620) and one in `libsqlite3-sys
0.35.0` (RUSTSEC-2026-0459), plus a `chrono 0.4.46` unmaintained warning.
The final dependency-security bump landed `wasmtime 36.0.25`,
`curve25519-dalek 5.1.0`, `ed25519-dalek 3.0.0`, `rusqlite 0.44.0` and
`libsqlite3-sys 0.41.0`. `cargo audit --file Cargo.lock` now **exits 0**
with one allowed warning: `chrono 0.4.46` unmaintained, RUSTSEC-2026-0543
(`.state/evidence/cargo-audit.log`). The refreshed 395-package / 380-crate
licence histogram is permitted under this section. Staged release
binaries predate the bump: rebuild the CLI/HUD and release packages,
re-run `cargo audit`, and make the CI audit step blocking before tagging;
see `docs/RELEASE.md`.

### 2.2 Source-corpus rule (the 23 repositories)

- **Reference-only for AGPL/GPL/NC.** No code, generated output or binary
  from `aixcc-afc-archive-main`, `aixcc-afc-atlantis-main`, `ARTEX-CC-main`,
  `ARTEX-main`, `buttercup-main`, `Dark-Moon`, `DNSObelisk-security`,
  `Pentest-Swarm-AI-main`, `aegis-core-main` or the
  `open-reverselab` GPL-3.0-only MCP subtree may be copied, linked,
  vendored or distributed. Concept-level reimplementation in QAT's own
  code is the only permitted use, recorded in `CREDITS.md`.
- **Permissive sources also require review before source adoption.** At
  this snapshot none is adopted (all are credited prior art); if any code
  is ever copied, add: file path, upstream commit, licence, whether
  modified, the full licence text, and any upstream `NOTICE`,
  `THIRD_PARTY_LICENSES` or font/OFL obligations. Apache-2.0 section 4
  (keep notices, mark modified files, include a copy of the licence) and
  the other permissive terms then apply. An `OR` choice must be recorded.
- **No raw snapshot enters the repository.** `raw/`, `packed/`, `*.zip`
  and `.state/build/` are outside the git tree or ignored. Only
  `tools/zword.exe`, `tools/zword.LICENSE` and
  `tools/zword.BUILD_COMMIT.txt` come from a raw checkout.
- **External tools are not bundled.** Frida, Rizin, Ghidra, WinDbg/cdb,
  x64dbg, objdump and compilers are user-installed; their licensing is the
  user's responsibility. Do not imply QAT redistributes them.
- **Copyleft services are not deployed.** No AGPL/GPL sidecar is part of
  the product. If that changes, it needs a separate architecture and legal
  review; an AGPL network service triggers source-offer obligations for
  users interacting over a network.

### 2.3 Code and content rules

- QAT comments cite inspiration ("from the triage notes") but never paste
  upstream source. Keep triage notes as research records, not build
  inputs.
- Do not copy upstream skill content, playbooks, test corpora, images,
  fonts, models or logos. `Claude-BugHunter` documentation/skill content is
  CC-BY-4.0, not MIT; jarvis's wake-word model is CC-BY-NC-SA-4.0 and its
  fonts are OFL-1.1 — none is copied.
- Do not use upstream names or marks as QAT branding. "JARVIS" is a Marvel
  trademark and is not QAT's name. Credit uses the project names only for
  identification.
- Any new asset (model, font, image, dataset, binary) goes through the
  same licence gate and must be recorded in `THIRD_PARTY_NOTICES.md` with
  origin, licence and hash.

## 3. AGPL, GPL and noncommercial exclusions

The 2026-12-20 triage re-scan found **7 AGPL-3.0 + 1 GPL-3.0 (conflicted)
+ 1 PolyForm-NC** repositories out of 23. All are **reference-only; no
code copied or linked**:

| Repository | Finding | Required treatment |
| --- | --- | --- |
| `aixcc-afc-archive-main` | AGPL-3.0 | Triage-only reference. No code. |
| `aixcc-afc-atlantis-main` | **Licence conflict:** `LICENSE` says GPL-3.0; README says MIT; subparts include MIT and GPL-2.0 and many third-party notices | Excluded until written clarification. Treat as GPL-3.0 (stricter). No code. |
| `ARTEX-CC-main` | AGPL-3.0-only (+ `NOTICE`); old tags carried an MIT file in error and remain AGPL | Triage-only / clean-room concepts; no code. |
| `ARTEX-main` | AGPL-3.0-only; README adds maintainer use restrictions; `web/` is MIT | Triage-only / clean-room concepts; no code. |
| `buttercup-main` | AGPL-3.0-only, all components | Triage-only reference; no code. |
| `Dark-Moon` | AGPL-3.0-only since v1.7.0; older code GPL-3.0, never MIT | Triage-only reference; no code. |
| `DNSObelisk-security` | AGPL-3.0 root/SPDX, but several kernel files carry MIT-style text and `_license[] = "Dual MIT/GPL"` / `"MIT / GPL"` | Treat whole repository as AGPL-3.0. Clean-room DNS behaviour only; no code. Seek clarification if ever desired. |
| `Pentest-Swarm-AI-main` | AGPL-3.0-only + `NOTICE`; third-party inventory is acknowledged incomplete | Triage-only / clean-room concepts; no code. |
| `aegis-core-main` | **PolyForm-Noncommercial-1.0.0** (not OSI; commercial use prohibited; README Safety Notice) | Excluded. No code. |
| `open-reverselab/tools/skills/mcp/ReverseLabToolsMCP/` | `pyproject.toml` declares **GPL-3.0-only** even though the repository root is Apache-2.0 | The whole subtree is excluded; no code from it. Only root-level Apache-2.0 concepts are referenced. |

No AGPL/GPL/NC source, object code or service is part of the current QAT
distribution. The only GPL-2.0 code is the first-party eBPF carve-out in
section 1.2. Its separation is a release condition: the BPF C source and
generated eBPF source remain GPL-2.0-only with their own licence text; the
Rust host stays Apache-2.0; nothing links the two.

## 4. Attribution rules

### 4.1 QAT's own work

- `LICENSE` carries the full Apache-2.0 text and the Copyright 2026 QAT
  Project Contributors notice, plus a pointer to the GPL-2.0-only eBPF
  carve-out.
- `NOTICE` carries the project name, scope statement, the eBPF carve-out,
  zword attribution and the 23-repository prior-art credits with an
  express no-endorsement statement.
- Preserve `LICENSE` and `NOTICE` in every distribution, including
  binaries/documentation bundles. Downstream modified files should be
  marked; do not imply QAT endorses a derivative.
- Do not remove the GPL-2.0-only text or scope notice from copies that
  include the BPF source or a compiled eBPF object.

### 4.2 The 23 reference repositories

- `CREDITS.md` lists all 23 with URL, pinned commit, observed licence,
  engine and usage mode; it flags AGPL/GPL/NC as reference-only.
- Attribution is for concepts and interfaces only; no upstream code is
  being distributed. This is not a claim of upstream endorsement.
- If permissive upstream code is ever adopted, meet its actual terms:
  - Apache-2.0 repos: keep `LICENSE`, include any upstream `NOTICE`
    (Aegis-BPF, jarvis-main, Decepticon-main, DeskDive-main, pentagi-main),
    mark modified files, and carry third-party notices (`NOTICE`,
    `THIRD_PARTY_LICENSES.md`, `THIRD_PARTY_LICENSES/`,
    `THIRD-PARTY-LICENSES.md` as present in the snapshot).
  - MIT repos: keep copyright + permission notice (open-skydive has two
    copyright lines; Claude-BugHunter code is MIT with content CC-BY-4.0
    and author Sachin Sharma; redamon's third-party licence file must be
    carried if its code is adopted).
  - Any adopted `zword` source (not currently linked) is Apache-2.0; keep
    its licence and upstream third-party notices.

### 4.3 Bundled and build-time third-party components

- **zword v0.2.3** (`tools/zword.exe`): Apache-2.0. Keep
  `tools/zword.LICENSE`, the commit record and the hash. Ship zword's own
  generated notice, `tools/zword.THIRD-PARTY-NOTICES.txt`, with the binary
  and regenerate it from the matching source whenever the binary changes
  (`THIRD_PARTY_NOTICES.md` §2). Do not describe zword as a QAT work or
  relicense it.
- **Rust crates:** produce and ship the full generated licence bundle from
  `cargo-about`; include it with binaries. Unicode-3.0, CDLA-Permissive-
  2.0, MIT-0, Unlicense and the `AND` expressions need their notice text
  and attribution. Record the elected branch for `OR` expressions.
- **ONNX Runtime 1.31.0:** MIT, Copyright (c) Microsoft Corporation; ship
  its `LICENSE` and the upstream `ThirdPartyNotices.txt` when distributing
  a binary that includes it.
- **DirectML:** Microsoft proprietary redistributable terms, **not
  MIT/Apache**. If `DirectML.dll` is shipped, include the matching
  Microsoft DirectML licence terms and third-party notices from the
  `Microsoft.AI.DirectML` NuGet package and list the component in
  `THIRD_PARTY_NOTICES.md`. If those terms are not bundled, build without
  the `directml` feature.
- **Flutter/Dart:** include the Flutter SDK `LICENSE` (BSD-3-Clause,
  Copyright 2014 The Flutter Authors) for the engine, framework, Material
  icons and the nine scaffold files; include the licences for all hosted
  Dart packages that ship (classification in `THIRD_PARTY_NOTICES.md` §5
  and Appendix C).
- **Models:** none bundled. User-supplied ONNX models are not QAT's to
  license; state that they are the user's responsibility.

### 4.4 Trademarks and no-endorsement

- Use upstream names only in factual attribution and compatibility
  statements.
- Do not use "JARVIS", upstream logos or artwork as QAT branding.
- No statement may say or imply that an upstream project, its maintainers
  or an organisation endorses, sponsors or partners with QAT without a
  written agreement.
- **Brand artwork:** the files under `assets/brand/` are user-supplied QAT
  artwork, Copyright 2026 Yousof Al-Ali Al-Malkawi / QAT. They are excluded from
  Apache-2.0 and no licence is granted for them by the code licence; state
  that exclusion wherever the banner/logo/OG image are redistributed (see
  `NOTICE`). Usage rules are in `assets/brand/BRAND_NOTES.md`. The "no
  third-party stock mark" statement rests on the user-supplied provenance
  recorded there; no independent stock-image or trademark clearance search
  was performed — confirm before a commercial launch.

## 5. Public-release checklist

Statuses are the snapshot's. Check every box (or record a signed exception)
before flipping the repository public or publishing a binary/package. The
gate owner records the evidence path, timestamp and HEAD; the checklist
should be re-run after engine integration is complete.

### 5.1 Licence and attribution files

- [x] `LICENSE` — Apache-2.0 full text, Copyright 2026 QAT Project
      Contributors, eBPF carve-out pointer.
- [x] `NOTICE` — scope, eBPF carve-out, zword attribution, brand-artwork
      exclusion, all 23 upstream names, no-endorsement statement.
- [x] `CREDITS.md` — 23/23 repositories, URL, full commit, observed
      licence, engine, mode, conflict flags.
- [x] `THIRD_PARTY_NOTICES.md` — Rust summary from `Cargo.lock`, Dart
      summary from `pubspec.lock`, zword, ONNX Runtime/DirectML, regeneration
      process; Appendices A–C.
- [x] `docs/PROVENANCE.md` — declaration, audit plan, integration map,
      verification commands, snapshot evidence, limits.
- [x] `docs/LICENSE_COMPLIANCE.md` — this policy, exclusions, attribution
      rules, checklist, unresolved items.
- [ ] Re-run the provenance commands against the final release commit and
      append the audit record.
- [ ] `cargo deny --locked check licenses bans sources` succeeds with a
      reviewed `deny.toml` (to be added).
- [ ] `cargo about generate --fail --locked about.hbs` produces the full
      Rust licence bundle; commit/attach it to the release.
- [x] CycloneDX 1.5 Rust-workspace SBOM generated locally (`sbom/qat-1.0.0.cdx.json`, 395 components, with `sbom/SHA256SUMS.txt`); full Dart/zword/ONNX coverage still pending.
- [ ] Full Dart/Flutter licence bundle generated and attached.
- [x] zword's own `THIRD-PARTY-NOTICES.txt` generated from the pinned source
      and checked in as `tools/zword.THIRD-PARTY-NOTICES.txt`; its hash is
      recorded in `THIRD_PARTY_NOTICES.md` §2. The Windows packager bundles
      it from the next build; archives up to v2.4.0 were built without it.
- [ ] ONNX Runtime `ThirdPartyNotices.txt` + licence included if ORT ships.
- [ ] DirectML terms and notices included if `DirectML.dll` ships; release
      build verified to contain the DLL (or build without `directml`).
- [x] Brand artwork under `assets/brand/` is declared Copyright 2026
      Yousof Al-Ali Al-Malkawi / QAT and excluded from Apache-2.0 in `NOTICE` and
      `LICENSE`; no third-party stock mark was identified at intake.
- [ ] Confirm brand-artwork ownership/clearance before a commercial launch
      (no independent stock-image or trademark search was performed).

### 5.2 Source and licence hygiene

- [x] No `raw/`, `packed/`, `.zip` or `.state/build/` path is tracked.
- [x] No first-party source is byte-identical to raw source, apart from
      explained Flutter scaffold, zword records and trivial `.gitignore`
      text (snapshot scan; see `docs/PROVENANCE.md` §3.1).
- [x] Licence-marker scan finds only the GPL-2.0-only eBPF carve-out.
- [x] All 15 workspace crates declare Apache-2.0; `app/rust` and
      `rsi-tool-template` declare Apache-2.0; `Cargo.toml` authors/repo
      URL match the project (`Yousofalali/qat`).
- [x] eBPF carve-out has `LICENSE.GPL-2.0`, `README.md` and GPL-2.0-only
      SPDX headers; verify at release that no other GPL/AGPL/NC hits exist.
- [x] Dependency security audit (17:44–17:45): `cargo audit --file
      Cargo.lock` exits 0; the earlier 23 RUSTSEC advisories are cleared
      and only the allowed `chrono 0.4.46` unmaintained warning
      (RUSTSEC-2026-0543) remains. Evidence:
      `.state/evidence/cargo-audit.log`.
- [ ] Rebuild staged CLI/HUD and release packages after the 17:44 bump,
      re-run `cargo audit`, and make the CI audit step blocking (see
      `docs/RELEASE.md`).
- [ ] Confirm the eBPF program stays outside the launch core, or is removed
      from launch artifacts; legal confirmation of the separate-program
      treatment recorded (section 6, LC-04).
- [ ] Review `.state/triage/` and the `.state/orchestrator/` research
      notes (27 and 59 tracked files at the final scan; still growing) for
      upstream excerpts and secrets; exclude them from the public
      tree/release or obtain review and attribution (LC-08).
- [ ] Scan `.state/` and the git history for secrets, tokens and large
      binaries; run a secret scanner before flipping visibility.
- [ ] `git grep` for `AGPL`, `GPL`, `PolyForm` outside the eBPF carve-out
      and docs/state comes back clean; re-run after all Wave 2 code lands.
- [ ] No ONNX model files, fonts or upstream images/logos tracked; confirm
      `app/pubspec.yaml` has no third-party assets and that `assets/`
      contains only the user-supplied brand art declared in `NOTICE`.
- [ ] `Cargo.lock` / `pubspec.lock` do not change after the final audit;
      if they do, regenerate the notices and re-run the gate.
- [ ] Confirm no `tools` binary other than `zword.exe` is tracked and
      re-verify zword's SHA-256, version and commit.
- [ ] Confirm the `.state/build/zword-target` tree and `target/` are not
      in the release archive.
- [ ] Independent review of high-risk clean-room modules and of this
      declaration (LC-09), plus counsel review of LC-01..LC-07.

### 5.3 Public claims and product surface

- [ ] README/docs say "inspired by / reimplements ideas from 23
      repositories" only where the integration map supports it; do not
      claim all 23 are code-integrated at this snapshot (8 rows are
      design-stage).
- [ ] No "#1", "fuses", "endorsed by", "audited by" or legal-compliance
      claim without dated, reproducible evidence and permission.
- [ ] No upstream names/logos used as QAT branding; "JARVIS" not used.
- [ ] Licence badges/links point at `LICENSE`, `NOTICE` and
      `THIRD_PARTY_NOTICES.md` and do not promise rights QAT cannot grant.
- [ ] Release artifacts include `LICENSE`, `NOTICE`,
      `THIRD_PARTY_NOTICES.md`, `CREDITS.md` and the full licence bundle;
      the source tag matches the binary's `Cargo.lock` and source commit.
- [ ] GitHub visibility/release publication performed only after this
      checklist is complete and the RC commit is tagged (do not rewrite
      history after publication).

## 6. Unresolved legal and provenance items

| ID | Item | Risk / state at snapshot | Required resolution before public/commercial release |
| --- | --- | --- | --- |
| LC-01 | **atlantis licence conflict** — `LICENSE` says GPL-3.0; README says MIT; embedded third-party terms (GPL-2.0, MIT, OpenMDW model and more) | High if any code used. Currently excluded and no code is used. | Keep excluded. Seek written clarification from Team Atlanta before any reuse. Treat as GPL-3.0 until then. |
| LC-02 | **open-reverselab GPL-3.0-only MCP subtree** — root is Apache-2.0, `tools/skills/mcp/ReverseLabToolsMCP/pyproject.toml` says GPL-3.0-only | High if that subtree is used. No code is used. | Keep subtree excluded; file-level review and clarification if it is ever desired. Record root-only clean-room use. |
| LC-03 | **DNSObelisk conflicting per-file text** — AGPL SPDX/root plus MIT-style text and `_license[] = "Dual MIT/GPL"` / `"MIT / GPL"` in kernel files | Unclear if code ever copied. Treated as AGPL-3.0; only clean-room behaviour is used. | Keep excluded from code; seek maintainer clarification or counsel opinion before any reuse. |
| LC-04 | **QAT eBPF GPL-2.0-only carve-out** — first-party BPF C and generated eBPF source; kernel requires `"GPL"` license string; crate metadata still says Apache-2.0 | Accepted as a separated, kernel-loaded program; QAT Labs preview outside launch core. Legal confirmation of the separate-program boundary and distribution obligations is pending. | File-level separation (`bpf/LICENSE.GPL-2.0`, README, SPDX) confirmed; document launch scope (exclude from launch core or rely on GPL compliance); legal sign-off; do not link the BPF object into host binaries. |
| LC-05 | **DirectML terms** — `DirectML.dll` in the `ort` prebuilt is proprietary Microsoft DirectML, not MIT; no licence text in the downloaded archive | Medium if Windows release ships DirectML; currently no release tree includes the DLL. | Obtain matching Microsoft.AI.DirectML terms/notices, include in bundle and record; or build without `directml`. |
| LC-06 | **ONNX Runtime third-party notices** — MIT runtime plus third-party components; upstream `ThirdPartyNotices.txt` required | Low–medium; notice not yet bundled. | Include v1.31.0 `ThirdPartyNotices.txt` and the MIT licence in the release bundle. |
| LC-07 | **zword own third-party notices** — bundled Apache-2.0 binary; its dependency notice is now generated from the pinned source with zword's own script and checked in as `tools/zword.THIRD-PARTY-NOTICES.txt` (hash and inputs in `THIRD_PARTY_NOTICES.md` §2) | Closed for new builds. Windows archives up to v2.4.0 were published without the notice. Build-commit token was fixed. | Decide whether to re-issue or supplement the already published Windows archives; regenerate the notice whenever the binary changes; optionally reproduce the build for independent verification. |
| LC-08 | **Public research notes** — `.state/triage/` and `.state/orchestrator/` are tracked and quote short excerpts from AGPL/GPL/NC repositories | Medium public-release risk; may also contain secrets or engagement details. | Review and either exclude from the public tree/release or retain only reviewed excerpts with attribution; scan for secrets. Do not block launch on retaining internal notes; blocking only if they ship unreviewed. |
| LC-09 | **"Clean-room" is an engineering declaration, not a formal documented clean room** | Residual risk of paraphrased similarity; hash scan cannot prove independence. | Independent code-similarity review of high-risk modules; consider a documented two-role clean-room process for future high-risk code; counsel review before commercial claims. |
| LC-10 | **Full notice bundle and automation not built** — `cargo-deny`/`cargo-about` configs absent; metadata review is manual. A CycloneDX 1.5 Rust-workspace SBOM now exists at `sbom/qat-1.0.0.cdx.json` (395 components), but it is not a complete system notice bundle (no Dart/zword/ONNX coverage) | Release-blocking for a compliant binary. | Add `cargo-deny`/`cargo-about` configs and CI; complete the licence text bundle and full-system SBOM; record the run. |
| LC-11 | **Metadata-based licence review** — all 380 Cargo licences are declared fields; no file-by-file audit; `r-efi` has an LGPL alternative; `AND`/Unicode/CDLA obligations | Medium; standard, usually manageable. | Elect permissive branches in the notice; include full texts; review any new/unusual dependency with counsel. |
| LC-12 | **Future adoption of permissive upstream code** — no code is copied today; upstream NOTICE/third-party files exist for several repositories | Low today; obligations activate on adoption. | Before adopting code: add file/commit/licence/notice record and include full texts; do not strip NOTICE or font/OFL notices. |
| LC-13 | **zword build provenance** — version/commit/hash agree, but the build was local and not independently reproduced; upstream binary source release comparison | Low–medium. | Keep the source-pin and hash record; optional reproducible build/attestation; refresh the commit record if source changes. |
| LC-14 | **Upstream noncommercial assets avoided** — jarvis wake-word model CC-BY-NC-SA-4.0, fonts OFL-1.1, "JARVIS" trademark; Claude-BugHunter content CC-BY-4.0 | None if avoided; risk if copied later. | Keep excluded; check assets before adding; include CC-BY attribution if content is ever reused; no JARVIS branding. |
| LC-15 | **"Fuses 23 repositories" claim** — integration map has 15 clean-room rows (7 anchored, 8 design-stage), 5 triage-only, 2 excluded, 1 external | Reputational/accuracy risk, not a licence violation. | At release: either add anchors for design-stage rows or mark them triage-only; align README/website claims with `docs/PROVENANCE.md` and `CREDITS.md`. |

## 7. Document control

- **Owner:** QAT lead / maintainer responsible for release sign-off.
- **Change triggers:** new dependency, new asset, new engine integration, a
  licence change, a release candidate, a visibility change, or a new
  upstream conflict finding. See `docs/PROVENANCE.md` §2.5.
- **Evidence:** save command output (paths, timestamps, HEAD, tool
  versions, hashes) with the release record. Update the audit table in
  `docs/PROVENANCE.md` §7 and the counts in `THIRD_PARTY_NOTICES.md`
  whenever a re-audit runs.
- **Not legal advice.** If any item above is not resolved, or if a
  dependency/licence is unclear, pause the release and obtain legal
  advice. The conservative default is: exclude the code, keep the credit,
  document the decision.
