# QAT Aegis — adversarial red-team report

**Task:** task-13 · adversarial review of `qat-aegis`, `qat aegis`, the Aegis Lens and the Aegis claims.
**Branch / commit:** `feat/aegis-omega` @ `04b43bb11477d98a35ed198dd0b83b1e0205e2f2` (working tree, 2026-12-26 ~19:10 CST).
**Reviewer:** redteam (subagent).  
**Source not modified.** Temporary helpers are under [`research/redteam-scripts/`](redteam-scripts/).

> **Post-review remediation (2026-12-27):** this report describes the pre-fix revision and is preserved as the adversarial baseline. See [`08-aegis-redteam-remediation.md`](08-aegis-redteam-remediation.md) for what was fixed, rerun evidence for the original exploits, and the residual risks that remain. Do not read the findings below as the current status of `feat/aegis-omega`.

Reviewed source state (SHA-256):

| File | SHA-256 |
|---|---|
| `crates/qat-aegis/src/engine.rs` | `8DEC6612BB71DEFCE741C901791DFDAB6483CECF58376B8805085B5FDEBA6D2C` |
| `crates/qat-aegis/src/snapshot.rs` | `DBFF9681D3DD47B531AC65FFBFB20409E8EA2B6B9B6845D88D05F516672BD84F` |
| `crates/qat-aegis/src/verify.rs` | `73BFAE45D779FF04D128BA81CC66D0B69B278FC87ED1C0B8A223E518D8039D2F` |
| `crates/qat-aegis/src/glob.rs` | `A364CF229C63CAA5FC7A9FE3658E078ADF4911F1B0BD2461C1AC90B2E6CFEFD8` |
| `crates/qat-cli/src/aegis.rs` | `0B4BC62B89EE0EFB831A48CDD88A5252886807A59CC572AA6C2E02C4BFBEAB17` |
| `docs/aegis.js` | `BE2901FDA0947061697EC41ED2D6CD4704345C90624BF66D3E90E13DA4864598` |
| `docs/aegis.html` | `5B7D40B39F8F52AC44C71E10E966B01F099384BEB66456D2D1FC2857AEB0633A` |
| `docs/AEGIS.md` | `25B75CE3D6E6579C7290EF501ACF62880432EC88B1B81935A75E10F25BDEFE63` |
| `docs/AEGIS_ARCHITECTURE.md` | `47D833AB7B49804CD7DE600118AB088521745C911B7167FB7AEF3B9CCD0A507F` |

`qat.exe` was rebuilt from this tree (`cargo build -p qat-cli --bin qat`). `cargo test -p qat-aegis` passes (19 unit + 12 integration + 0 doc tests). All attack workspaces and bundles are under `%TEMP%`; none of the repository files were changed by the attacks.

> **In-flight note.** At the first read of `engine.rs` (18:51 revision) `ConfinementMode::Auto` used `Requirement::BestEffort` even when `commit` was requested, contradicting spec §6.5 line 655. The reviewed revision now threads `require_confinement = request.commit` into `execute()` and forces `Requirement::Required` (`engine.rs:209-218, 564-568`). That specific issue is therefore **fixed in flight** and is not counted below; it must not regress. `verify.rs` still does not require `enforced` (P1-2).

---

## 1. Executive summary

The proof machinery is internally consistent and detects ordinary receipt/tree/node tampering. The **record → commit → verify** claim breaks on Windows in four independent ways, and there are repeatable availability and verifier-parity failures. The single most damaging result is **P0-1**: a concurrent local actor can make Aegis delete a file *outside* the workspace through an NTFS junction, restore the workspace so the post-scan matches, and obtain a **COMMITTED bundle that verifies VALID with the pinned ledger key**. The receipt lists only the allowed in-workspace deletion.

Confirmed exploits, ranked:

| ID | Severity | Finding | Class |
|---|---|---|---|
| **P0-1** | Critical | Commit ancestor-swap race: outside deletion, hidden, bundle **COMMITTED / VALID (pinned)** | Confirmed exploit (needs a concurrent workspace writer) |
| **P0-2** | Critical | NTFS alternate data streams are invisible to snapshot, receipts and verifier but are copied into the trial and **committed** | Confirmed exploit (default Windows flow) |
| **P0-3** | Critical | Program-directory ACL grant lets the confined child read the **real workspace** (including excluded `.env`) and the program's parent directory | Confirmed exploit (Windows; same grant exists in Linux policy) |
| **P0-4** | Critical | `--home` inside the workspace copies the ledger **private signing key** and prior proofs into the trial; child reads/exfiltrates the key | Confirmed exploit (configuration-dependent) |
| **P1-1** | High | Rollback-incomplete `failed` commits are reported **VALID**; receipt says 0 written/0 deleted despite partial writes | Confirmed; verifier behaviour is admitted in spec §6.7/§8.3 |
| **P1-2** | High | Unconfined dry run writes outside the trial and still verifies **VALID**; verifier never checks `confinement.enforced` | Confirmed; partly admitted in spec §7.3/§8.4 |
| **P1-3** | High | `qat aegis run` exits 0 and prints `COMMITTED` while the produced bundle fails verification (post-scan mismatch) | Confirmed |
| **P1-4** | Medium-High | Verifier DoS: 51 KB bundle hangs `qat aegis verify` >20 s and the Lens tab >20 s; 10 `**` segments take 12.3 s | Confirmed |
| **P1-5** | Medium | `--timeout-ms` does not bound execution: grandchild holding stdout pipes hangs `run` indefinitely | Confirmed (`allow_process_create: true`) |
| **P1-6** | Medium | Browser/Rust verifier divergence: u64 > 2^53 loses precision (Rust-valid → Lens invalid; Lens-valid tamper → Rust invalid); case-fold rule depends on receipt backend, Rust depends on verifier OS | Confirmed with Node + WASM |
| **P1-7** | Medium | Every new bundle/proof embeds the whole prior ledger; a later run **without `--preview`** contained an earlier run's preview secret 8 times | Confirmed; spec §9.1 declares prior-prefix disclosure, user guide does not |
| **P1-8** | Medium | Hidden metadata effect: read-only attribute (Windows, confirmed) and Unix mode are committed and not represented in the receipt | Confirmed Windows / static Unix; spec §7.5 declares metadata non-coverage |
| **P1-9** | Low-Medium | Snapshot fidelity: an **excluded** symlinked `node_modules` aborts the run; empty directories are not copied and commands fail | Confirmed; empty-dir limit declared §7.5, excluded-symlink abort exceeds §7.5 |
| **P1-10** | Low | Misleading CLI/help/demo/documentation text (off-mode help, self-pinned demo, rollback wording, architecture coverage claims) | Confirmed |

**Not claimed as exploits:** pin bypass, signature forgery, receipt-id collision, effect-node substitution, or a way to make an ordinary `Off` dry-run commit. Those controls held (see §5).

Repro entry points:

| Finding | Repro |
|---|---|
| P0-1 | `pwsh research/redteam-scripts/repro-junction.ps1` (self-checking) |
| P0-2, P0-3, P0-4, P1-2, P1-8 | `pwsh research/redteam-scripts/repro-quick.ps1` (self-checking) |
| P1-1, P1-3 | `research/redteam-scripts/workspace-race.rs` + commands in §2.6/§2.7 |
| P1-4 | `research/redteam-scripts/browser-verify.mjs`; commands in §2.8 |
| P1-5 | `research/redteam-scripts/hold-pipe.rs`; command in §2.9 |
| P1-6 | `research/redteam-scripts/browser-verify.mjs`, `js-hash-compare.mjs`; §2.10 |
| P1-7 | commands in §2.11 |

---

## 2. Confirmed findings

### P0-1 — Junction swap during commit deletes an outside file; pinned-key bundle verifies COMMITTED

**Severity:** Critical (outside effect hidden behind a valid, pinned, committed proof).
**Where:** `engine.rs:909-949` (`check_effect_precondition` / `ensure_clean_ancestors`), `engine.rs:850-856` (Deleted apply without re-checking ancestors), `engine.rs:898-907` (post-scan after apply), `verify.rs:442-519` (commit consistency).

**Mechanism.** Preconditions check every ancestor once, then backups are made, then effects are applied. For a `deleted` effect the apply step performs only `fs::remove_file(workspace/<effect.path>)`; there is no second ancestor check and no descriptor-relative operation. A concurrent process can:

1. Wait until Aegis has passed preconditions and created its first `.qat-aegis-commit-<pid>-<i>.tmp` staging file.
2. Rename the real `docs/` to `docs-real/` and rename a pre-created NTFS junction `pending-docs` (→ a directory outside the workspace) into `docs/`.
3. Aegis then applies `deleted docs/old.md`; `remove_file` follows the junction and deletes `victim/old.md` **outside** the workspace.
4. Before Aegis re-snapshots, delete `docs-real/old.md`, move the junction out, and move `docs-real` back to `docs`. The real workspace now matches the trial after-tree (empty `docs/`), so `post_matches_after == true`.
5. Commit completes as `committed`, `files_written=2`, `files_deleted=1`; the bundle verifies VALID with the pinned ledger key.

**Repro (self-checking):**

```powershell
pwsh -NoProfile -File research/redteam-scripts/repro-junction.ps1
```

It builds `outside-delete-full.rs` and `three-effects.rs`, creates a 48 MiB + 48 MiB workspace (to give the watcher a practical window), pre-creates the junction, starts the watcher, and runs:

```powershell
qat aegis run --workspace $ws --home $home --policy $policy --confine required `
  --timeout-ms 180000 --commit --proof-out $proof --bundle-out $bundle -- three-effects.exe
qat aegis verify $bundle --public-key <bundle ledger key>
```

Observed (reviewed run, receipt `5d02a5baba3e791bc97489540ac4c755f72ffeb3db0f9bde5bb630c81b5027d9`, pinned with key `efc10acf572c9f8bc1b996954c411a6c71f68a4d8af9d581ad950baa2b840d52`):

```
outcome   ALLOW
commit    COMMITTED · 2 written, 1 deleted
effects   3 · 0 created, 2 modified, 1 deleted · 3 allowed
effects observed:
  ✓ modified   50331659 B  A_big.bin
  ✓ deleted           0 B  docs/old.md
  ✓ modified   50331659 B  src/zzz_big.bin
run exit: 0
verdict   VALID   (mode pinned key; commit-consistency ok)
victim/old.md exists? False
workspace entries: A_big.bin,docs,src
```

The watcher log is `staging temp seen; swapping docs for junction` → `outside victim file deleted through junction` → `workspace docs restored without old.md; post-scan should match`.

**Variant.** With the simpler `outside-delete.rs` watcher, the post-scan encounters the junction and errors (`snapshot: symlink refused in workspace: docs`); commit becomes `failed` and the bundle still verifies VALID (receipt `389ee2c427a9600db1b65abf5568fa073895ec50792e6efcf6f9acb3b352510a`). The victim file is deleted; the effect list records the allowed `docs/old.md` deletion, no outside action.

**Why it matters.** This is exactly the "bundle that verifies while hiding an outside effect" target. The receipt/proof cannot distinguish "deleted workspace/docs/old.md" from "deleted victim/old.md through a swapped ancestor". A relying party with a pinned key and `commit.status == committed` is misled. A local actor with workspace write can launder an out-of-workspace deletion through Aegis; if Aegis runs with a different token/privilege than the actor (CI service, elevated agent), it becomes privilege escalation.

**Fix (required).**
- Do not operate on pathnames after the check. Pin the workspace root and every ancestor by opened directory handle/FILE_ID at precondition time; perform the delete through a handle-relative operation (Windows: `NtCreateFile`/`SetFileInformationByHandle(FileDispositionInfo)` with `RootDirectory`, or `DeleteFileW` after opening the target with `FILE_FLAG_OPEN_REPARSE_POINT` and verifying its parent FILE_IDs; POSIX: `openat2(RESOLVE_NO_SYMLINKS)` + `unlinkat`). Re-stat/hash through the same handle.
- At minimum re-run `ensure_clean_ancestors` immediately before each apply step, and verify ancestor directory FILE_IDs equal the IDs captured during precondition; this narrows but does not close the race without handles. A workspace lock only excludes cooperating Aegis processes.
- Treat a post-scan error after any apply as a **rollback-incomplete failure** with the applied effect list retained; do not leave a `committed` shape. (Spec §6.6 "Rollback window" only covers in-process apply errors; this is a post-apply failure.)
- Add a regression test where a watcher swaps `docs/` for a junction during staging and asserts no outside deletion can occur.

---

### P0-2 — NTFS alternate data streams: hidden payload committed; hidden secret copied into trial

**Severity:** Critical on Windows.
**Where:** `snapshot.rs:319-396` (`walk` only `fs::read` default stream and hashes bytes), `snapshot.rs:110-151` (`copy_to` uses `fs::copy`, which carries ADS), `engine.rs:813-850` (commit uses `fs::copy` + rename, carrying ADS), `verify.rs` (no metadata/stream coverage).

**Exploit A — hidden committed effect.** A command changes an allowed file's main stream and writes an alternate stream:

```powershell
qat aegis run --workspace $ws --home $home --confine required --timeout-ms 30000 --commit `
  --bundle-out $b -- cmd.exe /C `
  "echo //ads-change>>src\lib.rs & echo HIDDEN-ADS-PAYLOAD>src\lib.rs:qat_hidden"
qat aegis verify $b        # VALID
Get-Content -Raw -Stream qat_hidden $ws\src\lib.rs   # HIDDEN-ADS-PAYLOAD
```

Reproduced in `repro-quick.ps1` (A-1), receipt `48e27410c0743b40889d9b19e639d42ab263c52cd68c0702f3b8c2b1f42f1dbe`: `bundle_valid=True`, hidden stream present, commit `COMMITTED · 1 written`. The receipt has one `modified src/lib.rs` effect with only the main-stream digest; the payload is committed to the real workspace and is invisible to `tree_before`/`tree_after`, `effect-diff`, `effect_root`, `post_root` and the Lens.

The same was reproduced with the original ad-hoc bundle (`ads.aegis.json`, receipt `2a938188702258995db0a7c18df609e13ced94a7a9164f2f12775bc1f0bad19e`). `Get-Item src\lib.rs -Stream *` showed `qat_hidden` length 20 in the real workspace.

**Exploit B — excluded-content leak into the trial.** A pre-existing ADS on an allowed workspace file is copied into the trial by `copy_to`'s `fs::copy`. `repro-quick`'s helper family; observed:

```
real ADS on ws\src\lib.rs:qat_hidden = "ADS-SECRET-STORED-IN-REAL-WORKSPACE"
command: leak.exe "src/lib.rs:qat_hidden"   (program outside workspace)
result:  committed src/leak.txt = READ_OK[...]: ADS-SECRET-STORED-IN-REAL-WORKSPACE
bundle:  VALID (`%TEMP%\aegis-rt\ads2.aegis.json`, receipt `7fda0041b892df1477d40e495099a0e5d90f4694b43d883abbd6ac297333f826`)
```

**Impact.** ADS can carry data payloads or secrets. A command can smuggle a payload past the policy and effect list into the committed file (e.g. a script/binary/config consumed later), and secrets stored as ADS on observable files are outside `copy_excludes` even though a path-based exclude would have named the file. `copy_excludes` is documented as controlling what the trial and observable tree contain; an alternate stream is content that survives the copy without appearing in the manifest.

**Fix.**
- On Windows enumerate streams (`FindFirstStreamW`/`FindNextStreamW`) for every file in `walk`, before and after; either reject any file with a non-default `:$DATA` stream (safest default, like symlink refusal) or hash and include stream metadata in `TreeEntry` (schema bump) and policy. Refuse streams in `copy_to`/`apply_commit`, and use explicit main-stream read/write loops instead of `fs::copy`/CopyFileEx.
- Copy file bytes through handles with explicit attributes; do not let the OS copy hidden metadata.
- Add tests writing `file:stream` in the trial and at rest; assert snapshot/diff/verify reject or report it.
- Bump `TREE_SCHEMA`/`RECEIPT_SCHEMA` if stream digests are added; update both Rust and JS canonicalizers.

---

### P0-3 — Program-directory ACL grants expose the real workspace, excluded files and home directories

**Severity:** Critical (read escape that contradicts AEGIS.md §2 and spec §7.6).
**Where:** `crates/qat-sandbox/src/windows.rs:678-696` (extra grant of the program file **and its parent directory**, read+execute, inherited), `crates/qat-sandbox/src/windows.rs:465-520` (`set_workspace_ace` inheritance), `crates/qat-sandbox/src/policy.rs:247-276` (`program_runtime_paths`: program directory, plus the whole prefix for `.../bin/<program>`), `crates/qat-sandbox/src/policy.rs:396-410` (only the **default** QAT home is hidden), `engine.rs:192-218`.

**Mechanism.** For a confined child to start a binary outside the trial, `qat-sandbox` grants the AppContainer SID read+execute on the program file and (Windows) on the program's parent directory, or (Linux) `program_runtime_paths` directories. That grant is recursive. If the command binary lives in the real workspace root, the child can read the **entire real workspace**, including `.env` that the trial copy deliberately excluded. If the binary lives in `%USERPROFILE%` (or Linux `~/bin`), the whole home prefix becomes readable (only the default QAT home has a deny ACE). AEGIS.md:94-95 ("The QAT home is hidden from the confined child") and spec §7.6:743 ("the command does not see the project at its original absolute path and does not see excluded files") are therefore false for these common layouts.

**Repro:** `repro-quick.ps1` A-2. Helper `leak-probe.rs` reads an arbitrary path and writes `src/leak.txt`.

```powershell
Copy-Item $bin\leak.exe $ws\leak.exe
qat aegis run --workspace $ws --home $home --confine required --timeout-ms 30000 --commit `
  --bundle-out $b -- $ws\leak.exe $ws\.env
```

Observed (receipt `d939b18f703bd2cb3926bfe024473e9b07148b3a898535a6c1be74c83f2e5fbf`):

```
outcome ALLOW; commit COMMITTED; effects 1 created src/leak.txt
src/leak.txt: READ_OK[C:\...\ws\.env]: SECRET=topsecret-value
verify: VALID
```

Control: the same helper placed in `$Root\bin` (outside the workspace) produced `READ_ERROR[...\.env]: Access is denied. (os error 5)` — receipt `71b32a33d538b139a447a49c7c28852c812ecb225ebfb8aecf0179b064a88acf`. So the read is caused specifically by the program-parent grant.

**Why it matters.** The child is untrusted; `copy_excludes` is the confidentiality boundary for trial contents. The child can copy excluded secrets into an allowed file that is then committed and previewed/verified; it can also read `.ssh`, cloud credentials, source outside the trial, etc. On Linux `~/bin/tool` grants read+execute on the whole home prefix. On Windows a binary directly in `C:\Users\<user>` grants the entire home tree (default `.qat` excepted).

**Fix.**
- Aegis should reject a program whose canonical path is inside or an ancestor of the workspace, or that overlaps `--home`, `$HOME`, or any copy-excluded path; or stage/copy the executable into the trial and execute the copy. Do not grant read on the parent directory.
- `qat-sandbox` Windows: grant only the specific executable file with `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` (no directory inheritance) and stop granting `program.parent()` broadly; make the grant non-inheritable. Linux: drop the `<prefix>` grant for `bin/` unless the interpreter genuinely requires it, and never grant a directory that contains the real workspace or home.
- Pass the **actual** resolved home/output paths into `SandboxPolicy::hidden_paths`, not only `qat_home_dir()`.
- Add confinement tests: program at workspace root must not read `.env`; program in a temp home root must not read sibling `secret.txt`; Linux `~/bin` case.

---

### P0-4 — `--home` inside the workspace leaks the ledger signing key and prior bundles

**Severity:** Critical (key exfiltration → forgeable history for that ledger).
**Where:** `engine.rs:339-345` (home resolution), `snapshot.rs:65-91` (copy_excludes only), `policy.rs:17-48` (defaults exclude `.qat`/`.aegis` only by name), `crates/qat-sandbox/src/policy.rs:396-410` (`hidden_paths` uses only the default home), `crates/qat-sandbox/src/windows.rs:703-722`.

**Mechanism.** `--home` is documented (AEGIS.md:79) and can point anywhere. If it is inside the workspace with a name other than `.qat`/`.aegis` (e.g. `qat-home`), the **next** run's `TreeManifest::from_workspace` includes `qat-home/keys/ledger.ed25519`, `ledger.db` and prior `aegis/*.aegis.json`/`.qat-proof` files; `copy_to` copies them into the trial. The confined child can read them. The engine knows `request.home` but never adds it to `copy_excludes`, checks overlap, or passes it to the sandbox as a hidden path. The default `~/.qat` is excluded by pattern only when the directory is literally named `.qat`.

**Repro:** `repro-quick.ps1` A-3.

```powershell
qat aegis run --workspace $proj --home $proj\qat-home --confine required --timeout-ms 30000 --commit -- cmd.exe /C "echo init>>docs\old.md"
qat aegis run --workspace $proj --home $proj\qat-home --confine required --timeout-ms 30000 --commit `
  --bundle-out $b -- $bin\leak.exe "qat-home/keys/ledger.ed25519"
```

Observed (receipt `10a92827ae55e7b601ff5e45c7b626205b65a6fa7845737d508d94e5828c075f`):

```
effects 1 created src/leak.txt
src/leak.txt: READ_OK[qat-home/keys/ledger.ed25519]: {
  "format": "qat-ledger-key/1", "algorithm": "ed25519",
  "secret_key": "<32-byte hex redacted>", "public_key": "...", ...
}
verify: VALID
```

The real workspace's `qat-home/aegis/` also contained prior bundle/proof files (with any previews), copied into the trial on later runs.

**Impact.** Anyone who can give a repo a custom home name inside it loses the ledger identity: the exfiltrated Ed25519 seed can sign arbitrary future transactions that verify under the pinned key. Prior previews/effect history also leak. This is not declared in THREAT_MODEL's agent-can't-read-QAT-home assumption for the Aegis path.

**Fix.**
- Resolve the actual `home` (and `output_dir`), refuse if it is inside the workspace, or automatically add `**/<home-relative>/**` to `copy_excludes` and to `hidden_paths`. Refuse if the proof/bundle output paths fall inside the workspace unless explicit opt-in.
- Pass the actual home to `SandboxPolicy` hidden paths; Windows `hide_tree` should hide the effective home, not just the env default.
- Reject workspaces that contain a `ledger.db`/`keys/ledger.ed25519` outside recognized excludes, or warn.
- Document that `.qat` is only a default name, not a security boundary.

---

### P1-1 — Failed rollback is accepted as a valid bundle; counts are lost

**Severity:** High (misleading verification), acknowledged weakness in spec §6.7/§8.3.
**Where:** `engine.rs:864-897` (rollback; error includes "rollback was incomplete"), `engine.rs:288-291` (status `failed`, counts never set after an error), `verify.rs:491-495` (failed branch only requires `error.is_some()`), `verify.rs:497-506` (non-committing counts), `verify.rs:442-519`.

**Repro.** `workspace-race.rs` sabotage mode plus the 16 MiB workspace/policy from §"Race commands". Watcher (`sabotage`) waits for Created `docs/aaa.txt`, replaces it with a directory and replaces `src/lib.rs` with a directory.

```
qat aegis run --workspace ws-race2 --home home-race2 --policy race-policy.json --confine required \
  --timeout-ms 120000 --commit --bundle-out race-sab.aegis.json --proof-out race-sab.qat-proof \
  -- cmd.exe /C "echo //big>>src\lib.rs & echo aaa>docs\aaa.txt"
```

Observed receipt `84ecfbb52e5209c606057ffa1b91f991d0bb6d8ba927f3d02fa67d1089a8ea04`:

```
commit    FAILED
commit error: commit: commit: replacing src/lib.rs: Access is denied. (os error 5);
              rollback was incomplete: remove docs/aaa.txt, restore src/lib.rs
qat aegis verify: verdict VALID
  [ok] commit-consistency  commit state Failed is consistent with outcome Allow (0 written, 0 deleted)
workspace: docs/aaa.txt is a directory; src/lib.rs is a directory
```

The receipt cannot express whether rollback completed; `files_written`/`files_deleted` are left at 0 even though the engine wrote at least `docs/aaa.txt` before the error and, in a partial rollback, could have left files it created/modified. Spec §6.7 and §8.3 explicitly admit that `failed` only means "an error was recorded"; AEGIS.md:116-119 ("restores backups and reports the commit as failed") and the CLI's `VALID` output do not surface that.

**Impact.** A relying party that treats `valid == true` + `failed` + "(0 written, 0 deleted)" as "nothing applied" is wrong. The receipt *does* contain the free-text warning, so this is not a complete cover-up; it is a structured-verdict and user-guide failure.

**Fix.**
- Add explicit `rollback: completed | incomplete | not_attempted` (or a `rollback_incomplete` boolean) to `CommitRecord`; record applied/attempted counts *before* rollback, not only on success. Keep the error string for detail.
- Verify: fail or add a distinct failing check for `rollback incomplete`; at minimum emit a `commit-consistency` failure for a `failed` receipt whose error reports incomplete rollback. Changing `valid` semantics is a report-schema bump per spec §8.5 line 839; alternatively make `valid` mean "proof valid" and add `settlement_valid` — but do not keep the current silent `[ok]`.
- AEGIS.md/CLI should state "failed does not prove the workspace was restored"; the user guide currently implies restoration.
- Regression test: sabotage rollback and assert `verify_bundle` does not produce a clean commit-consistency result.

---

### P1-2 — Unconfined runs verify VALID; verifier never checks `confinement.enforced`

**Severity:** High (outside effects unobserved while the proof verifies), partly declared in spec §7.3/§8.4.
**Where:** `verify.rs` (no confinement check anywhere), `engine.rs:165-178` (only blocks Off/absent backend), `engine.rs:639-715` (`execute_plain`), CLI help `aegis.rs:35-42`, `aegis.rs:166-217` (verify output doesn't show confinement).

**Repro:** `repro-quick.ps1` A-4:

```powershell
qat aegis run --workspace ws-off --home home-off --confine off --timeout-ms 20000 \
  --bundle-out off.aegis.json --proof-out off.qat-proof -- cmd.exe /C "echo ESCAPED>$outside"
qat aegis verify off.aegis.json
```

Observed receipt `fb59e747490b28b2f51289086d9ccb26548e26bfc11fbcb2c39ae2d34c5f7dc2`:

```
outcome ALLOW; commit DRY RUN; effects 0; sandbox unconfined (NOT ENFORCED)
outside-written.txt exists: True
qat aegis verify: verdict VALID; mode self-consistent
```

The dry run legitimately records 0 observable trial effects; the unconfined child wrote outside the trial, and the receipt's `enforced: false` is not a check or warning row in the report. `--confine off` also runs with full user authority (absolute paths, network, processes), contrary to the CLI help "Do not apply OS confinement. The trial copy still bounds mutations." (`aegis.rs:40-41`), which is false for absolute paths. The spec §7.3 and §8.4(2) correctly disclose the limitation; AEGIS.md's verify section does not.

Spec §8.4(2) additionally notes a hand-built `committed` receipt with `enforced: false` passes; the current engine prevents producing one (commit forces Required), but the verifier has no defense. THREAT_MODEL T-25/agent assumptions make an `unconfined` valid bundle a plausible misread.

**Fix.**
- Add a `confinement-enforced` verifier check (or at least an explicit report field and CLI warning), failing or marking "not a confined-effect proof" when `enforced == false`; require it for any `committed` record. Keep the spec's "dry-run may be unconfined" use case via an explicit relying-party opt-in, not `valid` alone.
- CLI help: say that `off`/unconfined trials observe only relative trial writes; absolute-path, network, process and outside writes are unobserved. Align AEGIS.md verify section with spec §7.3/§8.4.
- Tests: `verify_bundle` on an `off` bundle must not be indistinguishable from a confined proof.

---

### P1-3 — `qat aegis run` reports success (exit 0, COMMITTED) for a bundle that fails verification

**Severity:** High (automation trusts exit status).
**Where:** `crates/qat-cli/src/aegis.rs:152-163` (ok = not block && status != Failed; no `verify_bundle`), `engine.rs:898-907` (post mismatch still `OK`/Committed), AEGIS.md:84, spec §6.6 line 674.

**Repro.** `workspace-race.rs` in `extra` mode; 16 MiB `src/lib.rs`, `docs/old.md`; policy from earlier. Watcher writes `docs/racer-extra.txt` after seeing the first effect:

```
qat aegis run --workspace ws-race --home home-race --policy race-policy.json --confine required \
  --timeout-ms 120000 --commit --bundle-out race-extra.aegis.json --proof-out race-extra.qat-proof \
  -- cmd.exe /C "echo //big>>src\lib.rs & echo aaa>docs\aaa.txt"
```

Observed (receipt `058de2367d0666324f031a1ab63f9a7698f44813c73ef7836b0a02b301bc6941`):

```
RUN_EXIT=0
commit    COMMITTED · 2 written, 0 deleted
qat aegis verify: verdict INVALID
  [!!] commit-consistency  committed transaction did not verify its post-commit tree;
                            committed post root does not equal the signed after root
```

The engine records `post_matches_after: false` (signed); `run` does not verify the bundle it just wrote, and its `ok` ignores `post_matches_after`. `--json` also emits `"ok": true`. A concurrent external write to an unrelated observable file is enough. Spec §6.6 says status remains committed with mismatch recorded and the verifier rejects it; the user-guide exit-code contract "0 allowed (dry-run or committed)" becomes unsafe.

**Fix.**
- After writing, call `verify_bundle` with the ledger key and set `ok` false (exit 2) unless the report is valid; include verification summary in output/JSON.
- Make `post_matches_after == false` a distinct failure/settlement status (and consider attempting rollback while backups are still available). Do not print `COMMITTED` for it.
- Precondition the whole before-tree, not only effect paths, before applying; if the real before root no longer matches, abort before writes.
- Tests: concurrent unrelated file write; assert exit status non-zero and/or rollback.

---

### P1-4 — Exponential glob matching is a verifier DoS (Rust and Lens)

**Severity:** Medium-High (availability; untrusted bundles and policies).
**Where:** `crates/qat-aegis/src/glob.rs:48-61` (`segments_match` recursion, no memoisation), `verify.rs:196-229` (policy verdict evaluated even when proof/parse checks failed), `policy.rs:183-220` (no bounds on pattern length or `**` count), `docs/aegis.js:604-627` (same recursive algorithm), `docs/aegis.js:1124-1152` (runs before returning invalid), `docs/aegis.html:337`/`aegis.js:955-1231`.

**Repro (Rust).** Start from a valid bundle and mutate only the policy/effect so the proof/receipt checks fail; verification does not short-circuit, so the invalid bundle still reaches `evaluate_effects`:

```powershell
$b = Get-Content -Raw ads.aegis.json | ConvertFrom-Json -Depth 100
$b.receipt.policy.allow_write = @((@('**') * 14) -join '/') + '/nomatch'
$b.receipt.policy.deny_write = @()
$b.receipt.effects[0].path = (@('a') * 24) -join '/'
$b | ConvertTo-Json -Depth 100 -Compress | Set-Content glob-dos2.aegis.json
qat aegis verify glob-dos2.aegis.json        # still running after 20 s, killed
```

- 10 `**` segments + 20-segment path: **12.29 s** (`qat verify`, `glob-dos.aegis.json`).
- 14 `**` segments + 24-segment path, **51,342-byte** bundle: **>20 s**, process killed.
- Same bundle through `node research/redteam-scripts/browser-verify.mjs glob-dos2.aegis.json`: **>20 s**, Node process killed (page tab would freeze; no worker/timeout).
- Search space is ~C(n+k, k); attacker-controlled k/n. A crafted invalid-signature bundle is enough; no key needed. The browser also runs the WASM proof first, but the JS evaluate step still hangs.
- No size cap on `qat verify` input (whole file read into string), a second resource axis.

**Fix.**
- Replace `segments_match` with iterative dynamic programming over pattern segments × path segments (O(k·n)), in both Rust and JS; cap pattern count/length, `**` count, path segment count and length both when validating policies and before evaluating an embedded policy.
- `verify_bundle` should validate the embedded policy structurally (schema, limits, pattern lengths) and enforce a global work budget; consider short-circuiting/returning after catastrophic proof failure for untrusted input. For the Lens, run verification in a Web Worker with a timeout/abort; reject over-size bundles before parse.
- Fuzz/differential test both matchers and add a wall-clock regression test with adversarial patterns.
- Do not rely on `AegisPolicy::validate` alone: it currently permits arbitrarily many `**` segments and long paths (and the verifier never calls it).

---

### P1-5 — Timeout does not bound `run`: descendant holding stdout pipes hangs capture

**Severity:** Medium (DoS; stderr/stdout capture deadlock).
**Where:** `engine.rs:589-629` (timeout loop only waits for direct child; `finish_capture` joins unconditionally after the loop), `engine.rs:753-761` (`handle.join()`), `engine.rs:719-751` (`spawn_capture`), `qat-sandbox` Windows Job (`windows.rs:762-788, 201-207`), Linux `Child::kill` (`linux/mod.rs:108-116`, no tree kill unprivileged; `Drop` at 67-72).

**Repro.** Policy with `"allow_process_create": true` (AEGIS.md:310-316 recommends this for test runners); `hold-pipe.rs` spawns a detached 120 s sleeper that inherits stdout/stderr, then exits immediately:

```powershell
qat aegis run --workspace ws-daemon --home home-daemon --policy daemon-policy.json `
  --confine required --timeout-ms 3000 -- bundle\tools\hold-pipe.exe
```

Observed: `qat` still running after **8 s** despite `--timeout-ms 3000`; killed externally. No receipt/bundle was written; the direct child exited promptly, so the timeout branch never ran. The Job Object would kill descendants on close, but Aegis cannot close it because `finish_capture` blocks joining the reader thread while the grandchild keeps the pipe write end open.

On Linux unprivileged, `Child::kill()` kills only the direct child (`self.child.kill()`); a grandchild that holds a pipe can hang the run even after a timeout, and a daemon that closes stdio survives to write the trial copy after the after-scan (commit TOCTOU; not executed here, static). The architecture claim "timeout and process-tree kill" (AEGIS_ARCHITECTURE.md:197-201) is not true for unprivileged Linux.

**Fix.**
- After the direct child exits or the timeout fires, explicitly terminate/kill the whole job/process group/cgroup **before** joining capture threads; on Windows `TerminateJobObject` or close the job before `join`, and make `finish_capture` use a deadline. On Linux use a process group (`setsid` + `kill(-pgid, SIGKILL)`), or cgroup kill; for the privileged backend `BPF guard.kill_remaining`.
- Bound capture by a deadline and cap total bytes; if the pipes remain open with surviving descendants, record it and return an error/receipt rather than hanging.
- Add a test with a detached grandchild inheriting stdout (both with and without timeout).
- Update AEGIS_ARCHITECTURE "process-tree kill" claim or implement it on Linux.

---

### P1-6 — Rust and Lens verifiers disagree (integer precision and case folding)

**Severity:** Medium (verifier parity; one direction accepts a tampered receipt under a pinned key).
**Where:** Rust `glob.rs:20-26` (`cfg!(windows)` fold), `verify.rs` (deserialises `u64`/`i64` exactly); JS `docs/aegis.js:168-178` (`formatJsonNumber`; comment claims safe integers), `946-970` (`caseInsensitive` derived from receipt backend), `docs/assets/aegis/theatre.js:262-271` (parses proof then `JSON.stringify` → re-serialised large integers), `verify.rs:60-71, 397` vs JS `checkTransactionNode`.

**Repro (browser harness).** `node research/redteam-scripts/browser-verify.mjs <bundle>` runs `docs/aegis.js` + the real `qat_verify.wasm` + WASM shim. `js-hash-compare.mjs` shows canonical hashes.

1. **Large u64 policy limit — Rust-valid, Lens-invalid.** Policy with `"max_bytes_changed": 9007199254740993` is accepted by Rust and verified VALID (`bigint.aegis.json`, receipt `ba1d765f45ac699922b8c5f90aeb9dc705be49395a48adcd64b4600e0ecb607b`). JSON.parse rounds to `9007199254740992`. Browser run:
   ```
   browser valid: false
   FAIL proof      Sijill verification failed (record 2 digest/signature mismatch; bundle hash/signature mismatch)
   FAIL receipt-id  ... recomputed ba5eb...
   FAIL policy-hash ... recomputed 9576...
   ```
   The WASM proof also fails because the page re-stringifies the parsed proof, altering the large integer that was signed. Rust `policy-hash`/`receipt-id` recompute exactly.
2. **Tampered large integer — Lens-valid, Rust-invalid.** Start from `prec.aegis.json` (`max_bytes_changed: 9007199254740992`, Rust VALID), change only the bundle-level `receipt.policy.max_bytes_changed` to `9007199254740993` (no re-sign). Rust: `INVALID` (receipt-id mismatch, transaction-node mismatch). Browser, **with the original ledger key pinned** (`5e81d47902b87a92177997c4b585c9ad03ac9f75097afae45e604f59baa432c8`): `browser valid: true mode: pinned`, WASM proof true — Node + WASM reproduced. The browser never compares the exact receipt embedded in the signed transaction node for integers in the same IEEE-754 bucket; it accepts unauthenticated receipt content under the pinned key. The semantic delta is only ±1 in `u64` limits (not a practical policy bypass), but the binding claim in AEGIS_ARCHITECTURE.md:418 and spec §8.2 #11 is not met.
3. **Case folding — Windows bundle, different verdict by verifier.** Windows confined bundle with allowed effect `SRC/Lib.rs` and default `allow_write: ["src/**"]` is Rust-VALID on Windows and Lens-VALID (`case.aegis.json`, receipt `3b36575a...`; browser folds because backend is `windows-appcontainer-job`). A Rust verifier on Linux/macOS would recompute `block` (`write_not_allowed`) because `glob.rs` folds only on `cfg!(windows)` — same bundle, different verdict. Conversely a Windows `--confine off` bundle has backend `unconfined`; Lens auto-folding is false, so a Rust-valid Windows bundle with `SRC/Lib.rs` is Lens-INVALID (`case-off.aegis.json`, receipt `9f72ae3a...`; browser `policy-verdict` recomputed block). The AEGIS Lens docs line 462 ("mirroring the Rust verifier on Windows") are false about the Rust verifier's host-OS dependence; the correct rule must come from the producer/run host, not the verifier host.

**Fix.**
- **Integers:** either reject producer policies with any field > 2^53−1 (e.g. cap `max_bytes_changed`, `max_workspace_bytes`, `max_files_changed`, `max_workspace_files`, `bytes*`) or use a lossless integer parser (BigInt/raw-token) in JS and compare exact decimal strings for signed-receipt equality. Do not round-trip proof JSON through `JSON.parse`/`JSON.stringify` for WASM: pass the raw proof text (or raw number tokens) unchanged. Add both-verifier vectors for 2^53, 2^53+1 and a tampered receipt.
- **Case:** record an explicit signed `matching.case_sensitive`/`run_os` field (or normalize paths to canonical on-disk form and define matching independent of host); Rust verifier must use the recorded run-host semantics, not `cfg!(windows)`; browser must use the same field, not `windows*` in the backend string. Add cross-platform vectors.
- Align the spec's "exact receipt" wording with an enforced exact JSON-value comparison, including integer text.

---

### P1-7 — Prior ledger prefix and previews leak into every later bundle

**Severity:** Medium (privacy; declared in spec §8.4(13)/§9.1, not in the user guide).
**Where:** `engine.rs:349` (`ledger.export_sijill(&decision_node.id)`), `qat-ledger/src/ledger.rs:615-618` (`checkout(target)` includes the whole prefix), `engine.rs:384-397` (bundle embeds full proof plus duplicate `.qat-proof`), `receipt.rs` previews in signed nodes.

**Repro.** Two runs sharing one `--home`:

```powershell
# run A: workspace A contains src/secret.txt with TOP-SECRET-PREVIEW-TOKEN-12345; run with --preview
qat aegis run --workspace wsA --home home-prev --confine required --timeout-ms 20000 --preview \
  --bundle-out prevA.aegis.json --proof-out prevA.qat-proof -- cmd.exe /C "echo change>>src\secret.txt"
# run B: different workspace, NO --preview
qat aegis run --workspace wsB --home home-prev --confine required --timeout-ms 20000 --commit \
  --bundle-out prevB.aegis.json --proof-out prevB.qat-proof -- cmd.exe /C "echo note>docs\new.md"
```

Evidence: `prevB.aegis.json` (receipt `d9770e5cc4a8e3676a3e92858ff9629d49ce3c0e16c318bbf2c1bfc64dc4d1d0`) has **no own previews** and one own effect, but its embedded proof has 6 records (3 prior) and the string `TOP-SECRET-PREVIEW-TOKEN-12345` occurs **8 times**; `prevB.qat-proof` also contains it 8 times. Run A's effect node, transaction receipt and previews are replayed inside B's proof. Any earlier Sijill records from the same ledger (e.g. other QAT tooling) are included too; bundle size grows with history.

**Impact.** Sharing a bundle can disclose prior transactions, previews, actor labels, effect paths and tool history. `--preview` help says "include previews in the receipt" (singular) and AEGIS.md:251-253 says "Share the bundle and your public key" without warning that the bundle is a full-history export. Spec §9.1:860 and §9.5 warn; the CLI/user guide does not surface it.

**Fix.**
- Export a minimal proof for the transaction (or support `--proof-scope transaction`), or explicitly redact/omit prior nodes when producing a shareable bundle; if Sijill requires the chain, at least warn, report included record counts/prior nodes on stdout, and offer a per-transaction home/ledger.
- Make `--preview` warn that previews persist in the ledger and are re-exported by future proofs; provide a way to use a fresh ledger for a sensitive run.
- Add a `--no-history`/retention or documented sharing guidance to AEGIS.md and `--help`.
- Tests: run preview then non-preview and assert no prior preview in the new bundle (after the fix).

---

### P1-8 — Hidden metadata effects are committed but absent from the receipt

**Severity:** Medium/Low (declared metadata non-coverage in spec §7.5:730; user-guide "effects" framing still misleading).
**Where:** `snapshot.rs:18-39` (`FileDigest`/`TreeEntry` only sha256/blake3/size), `snapshot.rs:387-392`, `engine.rs:830-850` (`fs::copy` carries Windows read-only attribute and Unix permission bits), `engine.rs:898-907`.

**Repro (Windows).** `repro-quick.ps1` A-5 uses `attr-commit.exe`, which appends to `src/lib.rs` and sets it read-only. Receipt `895b05dceb41fc0d7e0b39c9fd9eb278d27c204c0e607fd458c84556aaddab48`:

```
outcome ALLOW; commit COMMITTED; effects 1 modified src/lib.rs
real file IsReadOnly: True
qat aegis verify: VALID
```

The receipt effect carries only the content digest; the attribute change is applied but never recorded. On Unix, `fs::copy` copies the trial file's mode bits; a command can commit an allowed file with mode `0777`/`4755` (or any mode) while the receipt's only effect is content. The spec says metadata is not observed and AEGIS_ARCHITECTURE.md:135 still lists "mode, xattr" as **v0 core** — contradictory. Rollback also does not restore modes/ACLs (spec §6.5 acknowledges).

**Impact.** Committed metadata can change safety properties (writable executables, setuid/setgid where applicable, read-only DoS) without appearing in the effect list or diff. On Unix without root, setuid to the same user is not privilege escalation, but world-writable executables/configs are a real hazard. This is a declared coverage limit in the spec but not an explicit user-guide non-claim.

**Fix.**
- Record mode/readonly (and optionally owner/xattrs) in `TreeEntry`/effects; compare in diff; include in root/effect hashes (schema bump) and in the Lens.
- Or normalize commit to safe modes (clear setuid/setgid, preserve only documented bits) and document that metadata is not part of the effect; refuse mode changes in the trial.
- Reject files with non-default streams (see P0-2). Update AEGIS_ARCHITECTURE effect-class table; tests for chmod/read-only.

---

### P1-9 — Snapshot fidelity: excluded symlinks still abort; empty directories vanish

**Severity:** Low/Medium (correctness/availability; mostly declared).
**Where:** `snapshot.rs:341-356` (symlink check occurs **before** `copy_excluded`), `snapshot.rs:51-62, 110-151` (only files in manifest; parent dirs created for files), `snapshot.rs:66-92`.

**Repro 1 — excluded symlink still aborts.** Workspace has `docs/old.md`, `src/lib.rs`, and a junction `node_modules` (default `copy_excludes` includes `**/node_modules/**`):

```
qat aegis run --workspace ws-symlink-excluded --home home --confine required -- cmd.exe /C "echo hi"
EXIT=1
qat: snapshot: symlink refused in workspace: node_modules (Aegis does not follow symlinks)
```

The node_modules path is excluded and should be invisible per AEGIS.md:232-233 and spec §7.5, yet a symlink/junction there aborts the entire run. Common pnpm/Nix workspaces become unrunnable. The symlink refusal itself otherwise held: a junction `escape` inside the observable tree was refused (good).

**Repro 2 — empty directory missing from trial.** Workspace contains an empty `docs/`; `qat aegis run --workspace ws --confine required -- cmd.exe /C "echo new>docs\new.md"` exits 1 with `The system cannot find the path specified`, effects 0, outcome BLOCK. The trial copy contains only directories needed for files. Commands that expect existing empty dirs behave differently or fail. Declared in spec §7.5/§7.6, but not in AEGIS.md's "What the command sees".

Also: directory modes/ACLs are not copied; read-only directories become writeable in trial; command may produce effects that then fail to commit against real permissions.

**Fix.**
- In `walk`, evaluate `copy_excluded(&rel)`/probe **before** refusing symlinks; excluded reparse points should be skipped (or at least not abort). If an excluded path is a symlink, verify it is not traversed.
- Copy the directory skeleton (including empty dirs and directory modes) or explicitly document; include directories in fidelity tests.
- Add tests: excluded junction under node_modules; empty docs dir; read-only dir.

---

### P1-10 — CLI/help/demo/documentation overclaims

**Severity:** Low.
**Where:** `crates/qat-cli/src/aegis.rs:40-41` (`--confine off` help), `aegis.rs:249,266` (demo pins with the bundle's own key, not an out-of-band key; then says "both proofs verify"), `aegis.rs:294-301` ("blocked effects rolled back" — blocked commits were never applied), `aegis.rs:452-460` (`ROLLED BACK (workspace untouched)` for `rollback_incomplete`? that's `Failed` labelled FAILED, okay; `RolledBack` is blocked-before-apply), `aegis.rs:445-449` ("real workspace is unchanged" for blocked — generally true at block time), `aegis.rs:153-154` (run `ok` ignoring verification, see P1-3), `docs/AEGIS.md:94-95` (QAT home hidden), `docs/AEGIS.md:116-119` (rollback claim vs incompleteness), `docs/AEGIS.md:138-163` (verify checks omit confinement/rollback completeness), `docs/aegis.html:462,500-501,506`, `docs/AEGIS_ARCHITECTURE.md:135,197-201,418,447`.

Specific confirmed mismatches:
- `--confine off` help says "The trial copy still bounds mutations." False for absolute paths/network/processes (P1-2). The spec §7.3 and AEGIS.md:75 are more accurate; the CLI help is what users see.
- Demo "both proofs verify" uses `Some(&allowed_bundle.ledger.public_key)` and `Some(&blocked_bundle.ledger.public_key)` **from the same bundle** as a pin. That is self-consistency, not identity pinning. A relying party reading the wording could over-trust the demo.
- Demo "blocked effects rolled back": blocked transaction is never applied; status `rolled_back` is set before apply. The spec §6.7 explains; user text should say "not applied".
- `docs/AEGIS_ARCHITECTURE.md:135` lists "mode, xattr" under v0 core while the implementation has no metadata coverage (P1-8); line 197-201 "timeout and process-tree kill" is false on unprivileged Linux and incomplete on pipe-hanging descendants (P1-5); line 447 "commit fails if changed" is only true for effect paths (P1-3); line 418 exact-receipt binding fails for big integers in the Lens (P1-6).
- `docs/aegis.html:500-501` instructs `node tests/aegis_browser.mjs`. The file was absent when this review began and was added in-flight at 19:12, after the browser checks below were run with the equivalent `research/redteam-scripts/browser-verify.mjs` harness; the in-repo test was not re-run in this pass. The page's assets (`docs/aegis.js`, `docs/assets/aegis/theatre.js`, `docs/wasm/*`, samples) exist and `theatre.js` wires `verifyBundle` correctly. The page's claim at line 506 that the tampered sample produces the same four failures was independently checked: Rust and the Node+WASM harness both report `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node`; the tampered bundle's embedded proof still verifies. That claim holds.
- `docs/aegis.html:428` says the page and Rust produce the same canonical bytes; true for the checked-in samples, false for policies with large integers (P1-6), and the page's own case-folding rule differs from the Rust verifier's host-OS rule (P1-6).
- `docs/AEGIS.md:257` now links this report and THREAT_MODEL; keep those links honest as findings are fixed.

**Fix.** Rewrite the affected help lines and demo strings; use out-of-band pinning in the demo (e.g. read the key from the freshly created `home/keys` public record and say "same-key consistency") or label it self-consistent; add the missing browser test file or remove the command; align the architecture table with implemented coverage (mode/xattr, process-tree kill, exact receipt) or fix the code.

---

## 3. Hardening gaps (not fully reproduced)

1. **Snapshot/commit path TOCTOU beyond the demonstrated junction case.** `walk` takes `symlink_metadata` then later `fs::read`; `copy_to` takes `fs::copy` by path; apply takes parent-directory paths, not handles. A concurrent actor can swap a file for a symlink between metadata and read, or swap a parent for a junction in the remaining windows for created/modified effects (staging temp is in the parent; rename source resolves through the swapped path). The demonstrated P0-1 proves the class; not every variant was executed. Fix with handle-relative, no-follow operations and FILE_ID revalidation; spec §6.6/§7.6 already note the check-then-act window.
2. **Created/modified effects under a swapped ancestor.** In the Modified rename-failure fallback, `fs::remove_file(&dest)` runs after `ensure_parent_dirs` without re-validating ancestors; a swap between staging and rename can delete an outside file through the fallback path and then rollback-copy through the junction. Not executed separately; the same `ensure_clean_ancestors` weakness applies. Do not rely on path re-checks; open parents and operate relative to handles.
3. **Hardlinks and rollback.** Snapshot/precondition accept multiply-linked regular files (only symlink/non-regular checks). Commit replaces the directory entry via rename (safe), but rollback restores with `fs::copy(&backup, &workspace_path)` (`engine.rs:875-887`), which writes through an existing hardlink or follows a symlink at that point if the destination's identity was swapped after precondition. A file in the workspace hardlinked to an outside target can therefore receive rollback writes/truncation, and a swap can direct the restore. Check link count/inode identity, reject `nlink > 1` or restore to a temp + rename, and verify FILE_ID.
4. **Rollback does not restore metadata** (modes, ACLs, xattrs, timestamps; spec §6.5 declares). Combined with P1-8, a failed commit can leave the old content but changed attributes. Fix: backup/restore metadata or refuse metadata changes.
5. **`write_atomic` predictable temp name** (`engine.rs:1026`: `.{file_name}.tmp-{pid}`) is a symlink-following target for a local attacker with write access to `--bundle-out`/`--proof-out`'s directory: `fs::write` opens the temp path, so a pre-created symlink can redirect the bundle/proof write to another user-writable file. Use `create_new` with random suffix/locked handle, or `O_TMPFILE`/atomic replace via `renameat2`/`ReplaceFileW` with a unique name, and verify parent identity. Default output under `<home>/aegis` is user-only on Windows; custom shared paths are exposed. Not executed.
6. **Output permissions.** `fs::write` for bundles/proofs uses the process default mode (typically 0644 under umask) even with `--preview`, and the output directory is created with default permissions. On Unix a bundle containing secrets may be world-readable; key files are 0600, bundles are not. Set 0600/0700 for preview-bearing bundles and document retention (spec §9.5). Not executed.
7. **`safe_join` and literal-backslash filenames on Unix.** `safe_join` splits on `\` after replacing with `/`; a Unix filename containing a literal backslash (e.g. `docs\evil`) is treated as the path `docs/evil` for policy matching and commit, while the manifest path is the literal filename. Commit can write a different path than the effect records and post-scan then mismatches; a filename containing `..` as a backslash segment normalizes into `..` and is rejected by glob. There is no path escape found, but effect/commit path confusion is possible on Unix. Reject `\` in filesystem names or stop treating it as a separator when the host is Unix; validate that `safe_join` round-trips to the manifest path. Not executed (Windows cannot create such names).
8. **Display injection.** The non-JSON CLI prints effect paths raw (`aegis.rs:426-440`); Unix filenames can contain ANSI/newline/control characters, allowing terminal-spoofed effects or status. Ledger labels and Sijill Markdown may render them too; the browser uses `textContent` (good). Escape control characters in CLI/ledger human renderings; JSON is safe. Not executed on Windows (Win32 filename rules restrict C0 controls).
9. **Non-ASCII case folding.** `glob.rs:20-26` folds only ASCII on Windows, while NTFS/$UpCase and default case-insensitive APFS perform Unicode folding/case-insensitivity. Deny patterns with non-ASCII names can be bypassed by case variants on such filesystems (default deny patterns are ASCII; `.GIT` on macOS default APFS is the relevant `.git` deny bypass when `.git` does not yet exist and `allow_write` is broad). We tested Windows NTFS with `secretſ`, dotless `ı`, Kelvin `K`; those specific characters were **not** aliases, so no Windows exploit was confirmed. On macOS, glob is case-sensitive (`cfg!(windows)` false) while the default filesystem is case-insensitive: a new `.GIT/config` or `.GIT/hooks/*` can be allowed/committed as `.GIT` though `**/.git/**` is denied, and git then honors it. Fix: key case handling to the mount's case sensitivity and use Unicode case folding or reject path names that collide with deny patterns case-insensitively; add a macOS test. Not executed here (Windows host).
10. **Verifier lacks structural manifest validation.** Rust and JS both trust `file_count`/`total_bytes`/order/duplicate paths in the signed trees; roots cover the JSON, so a validly signed manifest with duplicate paths could hide an entry from the diff map while still hashing. This requires the signing key (self-consistent bundles only; not a signature forgery), so it is a hardening item: validate `file_count == files.len()`, `total_bytes == sum(size)`, strictly sorted unique paths, and matching schemas before diffing; JS `effectFacts` partially covers effects but not tree invariants.
11. **Verifier does not validate embedded policies or schemas.** Spec §8.4(3) declares this; the DoS (P1-4) is one consequence. Rust's `AegisPolicy::validate` is producer-side only; JS doesn't reject unknown policy members (Rust parse does). Add producer-equivalent validation in verify (or explicit `verifier-strict` mode) with size/pattern bounds; consider `tree_*.schema` checks.
12. **Unknown JSON member handling differs.** Rust ignores unknown members outside policy (spec §3.1); JS `receiptForWire` drops them, but policy is passed raw (unknown policy member accepted by browser while Rust CLI refuses parse). Self-consistent only; harden the JS parser to reject unknown policy members and verify field types.
13. **No workspace lock / whole-tree precondition.** Aegis does not lock the workspace; preconditions cover effect paths only. Concurrent writes to unrelated files lead to post mismatch (P1-3); concurrent writes to effect paths in the check-then-act window can be overwritten (spec §6.6). A whole-tree before-root check immediately before apply and/or an advisory lock would reduce, not eliminate, the race. Not executed beyond P1-3.
14. **`--confine auto` / Linux process-tree semantics.** Current code now forces Required when commit is requested (fixed in flight); for dry runs Auto can still fall back unconfined, which is declared but interacts with P1-2. Linux unprivileged `Child::drop` does not kill descendants (`linux/mod.rs:67-72`); a daemon that closes stdio can keep writing the trial after the after-scan and before commit (if `allow_process_create` true), or keep pipes open (P1-5). Add process-group/cgroup cleanup and quiescence check; consider refusing `allow_process_create` without a tree-kill backend.
15. **Bundle parsing resource limits.** `qat aegis verify` reads the entire bundle into memory and parses/canonicalizes without limits. Large files, many ledger records, huge previews (65 KB each but unlimited effects/policy arrays), deep objects, and the glob blowup are all attacker-controlled in an untrusted bundle. Add a size cap, record/effect count caps, and work budgets. Not separately benchmarked beyond P1-4.
16. **Program path resolution mismatch (Windows vs trial `cwd`).** `qat-sandbox` resolves the program relative to the parent's cwd for ACL grants and CreateProcess, while `spec.cwd` is the trial. A relative program path may execute a different file than the trial contains (command confusion), and the ACL grant may target the parent-cwd program. Aegis should resolve and validate the program once, require an absolute path (or a path inside the trial after staging), and pass the resolved path; document.

---

## 4. Controls that held (non-issues)

- **Ordinary tampering is caught.** The tampered sample (`docs/wasm/sample-tampered.aegis.json`) yields exactly `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node` failures in both Rust and the Node+WASM Lens harness; the embedded proof still verifies, matching the page's claim (docs/aegis.html:506). Preview/decision/effect/tree/policy/commit forgeries are caught by the respective checks.
- **Key pinning works.** `qat aegis verify --public-key` uses `proof.verify_with_public_key`, compares the trimmed/lowercased key, and checks bundle→proof key equality (`verify.rs:45-71`). The pinned verifier accepted the P0-1 exploit for the correct key — pinning is not the problem; the recorder's effect completeness is.
- **Direct outside writes are blocked by confinement.** `cmd /C "echo CONFINED-ESCAPE><real ws>\README.md"` returned `Access is denied` (exit 1), 0 effects, real README unchanged. The P0-3/P0-4 leaks come from the program-directory grant and copied `--home`, not from a direct write bypass.
- **Symlinks/junctions in the observable tree are refused.** A junction `escape` in the workspace aborted the snapshot; only the excluded-symlink ordering (P1-9) and the commit-race window (P0-1) are issues.
- **Commit preconditions check content, type and ancestors for effect paths.** Modified/Deleted files must be regular files with matching before digests; Created targets must not exist; ancestors must be non-reparse directories at check time. The race in P0-1 exploits the gap between check and use.
- **Deletes require both `allow_delete` and an allowed path; deny wins.** The default policy blocked deletion and `Cargo.toml` writes as documented.
- **Excluded paths are not committed in the normal flow.** A trial write to `.env`/`target` is invisible and not applied; the P0-2/P0-3/P0-4 leaks are stream/program-directory/home-copy bypasses of that model.
- **Read-only failure rollback.** A commit that failed on a read-only destination reported `rollback completed` and restored the original in our test; the residual risk is incomplete rollback (P1-1), not every failure.
- **`safe_join` rejects absolute paths, `.`/`..`, and empty paths**; policy pattern validation rejects absolute/`..`/colon/empty. No traversal found through effect paths generated by the engine.
- **No key-pin bypass, proof replay to a different receipt, effect-node inclusion of an extra effect, or receipt-id collision found.** All fields that matter are covered by the receipt id, effect root, tree roots, signed nodes and Sijill seal; the browser precision issue is an exact-binding/parity defect, not a key bypass.
- **`cargo test -p qat-aegis` passes.** The included tests do not cover ADS, program-parent grants, home-inside-workspace, junction races, rollback-incomplete verification, glob complexity, pipe inheritance, metadata, or browser parity.

---

## 5. Document/spec reconciliation

The draft specification (`docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md`) is unusually explicit about limits, and several findings are **already declared there**:

| Finding | Spec / docs status |
|---|---|
| P1-1 failed rollback accepted; counts unconstrained | Declared §6.7:684, §8.3:792-804, §8.4; AEGIS.md:116-119 still implies restoration. |
| P1-2 unconfined valid; verifier ignores `enforced` | Declared §7.3:710-714, §8.4(2):811; AEGIS.md verify section omits it; CLI help overclaims. |
| P1-3 committed with post mismatch | Declared §6.6:674 (status remains committed; verifier rejects). CLI exit code/`run` behaviour not reconciled. |
| P1-6 case folds on verifier host | Spec §3.7:296 says "On Windows ... elsewhere case-sensitive" without saying verifier host vs producer host; browser docs claim mirroring. Needs explicit run-host field. |
| P1-6 large integers / JS | Spec §4.2:486-490 warns JCS/large numbers; §4.1:473, §3.1:153; browser comment falsely assumes safe integers. |
| P1-7 prior proof prefix and previews | Declared §8.4(13):822, §9.1:860, §9.5; AEGIS.md sharing guidance omits it. |
| P1-8 metadata (mode/ACL/xattr/timestamps) | Declared §7.5:730, §7.6:743; architecture table line 135 contradicts "v0 core". |
| P1-9 empty dirs | Declared §7.5:731, §7.6:743. Excluded symlink abort is **not** declared (§7.5 says symlink in observable tree; node_modules excluded). |
| P1-4 glob DoS | Spec §8.4(3) permits unvalidated embedded policy, but bounds are not stated; architecture §DoD "bounded files/bytes; timeout; process kill" overclaims. |
| P0-1 junction race | Spec §6.6/§7.6 acknowledge check-then-act and clean-ancestor checks; they do **not** acknowledge that a `deleted` effect can resolve through a swapped ancestor to an outside file while the post-scan is made to match. This is the core undisclosed consequence. |
| P0-2 ADS | Not declared. §7.5 lists metadata but an alternate stream is content that survives copy/commit; §7.6's "observable tree" and §3.1's file-content coverage do not mention streams. |
| P0-3 program-dir read escape | Contradicts §7.6:743 ("does not see the project at its original absolute path and does not see excluded files") and AEGIS.md:94-95; not declared. |
| P0-4 custom home inside workspace | Contradicts AEGIS.md:94-95 ("QAT home is hidden"); not declared (only default `~/.qat` is hidden). |

Aegis user-guide statements that should change regardless of code fixes: `--confine off` help; "QAT home is hidden"; verify's list of checks should say it does not check enforcement or rollback completeness; "restores backups and reports failed" should say rollback may be incomplete and valid does not mean restored; "Share the bundle and your public key" should warn about prior history; "mode, xattr v0 core" and "timeout and process-tree kill" in the architecture must match reality.

---

## 6. Suggested test additions

1. **Concurrent junction watcher** at commit (P0-1), assert an outside sentinel file cannot be deleted or written; run on Windows and Linux (`symlink` ancestor swap).
2. **ADS tests**: create `file:stream` in the real workspace and in the trial; assert refusal or stream digest inclusion in tree/effect/preview; both copy directions.
3. **Program-parent escape tests**: helper at workspace root must get access-denied on `.env`; helper in `%USERPROFILE%/bin` must get access-denied on sibling `secret.txt`; Linux `~/bin`.
4. **Home-inside-workspace**: assert either refusal or key/ledger/prior bundles are not copied/readable; pass actual home to hidden paths.
5. **Rollback sabotage**: assert a `failed` receipt with incomplete rollback is not reported as clean; check counts reflect attempted writes.
6. **`run` self-verification**: inject an unrelated file during commit and assert nonzero exit / non-COMMITTED status; test `--json`.
7. **Glob adversarial vectors**: 20 `**` × 30 segments; long patterns; 10k-segment paths; both Rust verify and Node `verifyBundle`; assert bounded time and no stack overflow.
8. **Pipe inheritance**: grandchild holding stdout; with/without timeout, `allow_process_create` true/false, Windows/Linux; assert bounded run time.
9. **Cross-verifier vectors**: `u64` = 2^53−1, 2^53, 2^53+1; tampered receipt in same double bucket; case variants on Windows confined, Windows unconfined, Linux; assert identical verdicts in Rust and Lens.
10. **Preview history**: preview run then non-preview run sharing home; assert no prior preview in new bundle (or explicit warning/flag).
11. **Metadata**: chmod/read-only/setuid; sync mode, etc. on committed files; assert recorded or refused.
12. **Snapshot fidelity**: excluded junction `node_modules`; empty dir; read-only dir; literal-backslash filename on Unix.
13. **Verifier resource limits**: oversized bundles/records/effects; deep JSON; malformed policy; embedded policy schema wrong; assert prompt rejection.
14. **Linux process tree**: daemonized descendant closes stdio and writes trial after after-scan; assert killed/quiesced or no commit.
15. **Browser test coverage**: ensure the in-flight `tests/aegis_browser.mjs` covers the WASM shim, Lens, samples, tamper lab and the above vectors (large integers, case-fold variants, glob DoS, rollback-incomplete, unconfined bundles). It was not present when the browser checks in this pass were run.

---

## 7. Artifact index

Temporary scripts (all under [`research/redteam-scripts/`](redteam-scripts/)):

| File | Purpose |
|---|---|
| `repro-junction.ps1` | Self-checking P0-1 (builds helpers, runs junction race + pinned verify). |
| `repro-quick.ps1` | Self-checking P0-2/P0-3/P0-4/P1-2/P1-8. |
| `outside-delete-full.rs` | Watcher: swap `docs` → junction, wait for outside delete, restore workspace. |
| `outside-delete.rs` | Simpler failed-commit junction watcher. |
| `three-effects.rs` | Helper: append A_big, delete docs/old.md, append src/zzz_big. |
| `delete-and-append.rs`, `leak-probe.rs`, `hold-pipe.rs`, `workspace-race.rs`, `attr-commit.rs`, `ro-commit.rs`, `spawn-daemon.rs` | Supporting helpers. |
| `browser-verify.mjs` | Node harness: `docs/aegis.js` + `qat_verify.wasm` + WASM shim; prints per-check failures. |
| `js-hash-compare.mjs` | Compares Rust vs JS canonical hashes for large-integer policies. |

Evidence bundles in `%TEMP%` from the reviewed runs:

| Finding | Bundle | Receipt id |
|---|---|---|
| P0-1 (pinned key `efc10acf…`) | `%TEMP%\aegis-rt\junc-full.aegis.json` | `5d02a5baba3e791bc97489540ac4c755f72ffeb3db0f9bde5bb630c81b5027d9` |
| P0-1 self-checking script | `%TEMP%\aegis-redteam-junction\outside-delete.aegis.json` | `5c0d7b9b69f571f24b2d7afb3f09fe1267ef0d088a2c80d1e2002655bebc8586` |
| P0-2 ADS | `%TEMP%\aegis-redteam-quick\ads.aegis.json` / `%TEMP%\aegis-rt\ads2.aegis.json` | `48e27410c0743b40889d9b19e639d42ab263c52cd68c0702f3b8c2b1f42f1dbe` / `7fda0041b892df1477d40e495099a0e5d90f4694b43d883abbd6ac297333f826` |
| P0-3 read escape / control | `...\read-escape.aegis.json` / `read-control.aegis.json` | `d939b18f…` / `71b32a33…` |
| P0-4 home key | `...\home-key.aegis.json` | `10a92827ae55e7b601ff5e45c7b626205b65a6fa7845737d508d94e5828c075f` |
| P1-2 unconfined | `...\off.aegis.json` | `fb59e747490b28b2f51289086d9ccb26548e26bfc11fbcb2c39ae2d34c5f7dc2` |
| P1-8 read-only | `...\attr.aegis.json` | `895b05dceb41fc0d7e0b39c9fd9eb278d27c204c0e607fd458c84556aaddab48` |
| P1-1 rollback incomplete | `%TEMP%\aegis-rt\race-sab.aegis.json` | `84ecfbb52e5209c606057ffa1b91f991d0bb6d8ba927f3d02fa67d1089a8ea04` |
| P1-3 run exit 0 invalid | `%TEMP%\aegis-rt\race-extra.aegis.json` | `058de2367d0666324f031a1ab63f9a7698f44813c73ef7836b0a02b301bc6941` |
| P1-6 big-int Rust-valid/Lens-invalid | `%TEMP%\aegis-rt\bigint.aegis.json` | `ba1d765f45ac699922b8c5f90aeb9dc705be49395a48adcd64b4600e0ecb607b` |
| P1-6 Lens-valid/Rust-invalid tamper | `%TEMP%\aegis-rt\prec-tampered.aegis.json` | `ee2c8bd68614cc4719d8c2616a70d9bb78739066167828a674148aaccc66555e` |
| P1-6 case confined / unconfined | `case.aegis.json` / `case-off.aegis.json` | `3b36575a…` / `9f72ae3a…` |
| P1-7 preview history | `%TEMP%\aegis-rt\prevB.aegis.json` | `d9770e5cc4a8e3676a3e92858ff9629d49ce3c0e16c318bbf2c1bfc64dc4d1d0` |

Reproduce race evidence: use `workspace-race.rs` (`extra` or `sabotage` mode) with `race-policy.json` (allow `src/**`, `docs/**`; 16 MiB `src/lib.rs`; `allow_process_create` false); P1-4 with `glob-dos2.aegis.json`; P1-5 with `hold-pipe.rs` and `daemon-policy.json` (`allow_process_create: true`). All commands are quoted in the relevant finding above. No source files were modified for any repro; temporary helpers and bundles only.
