# QAT Aegis — red-team remediation status

**Date:** 2026-12-27 (Aqaba) / 2026-12-26 US Central  
**Baseline reviewed:** [`research/08-aegis-redteam.md`](08-aegis-redteam.md), `feat/aegis-omega` working tree at ~19:10 CST (pre-remediation). The findings in that report describe that revision; this file records what changed and what remains open.

**Method:** code changes in `crates/qat-aegis`, `crates/qat-cli/src/aegis.rs`, `crates/qat-sandbox/src/fguard.rs`, `docs/aegis.js` and `docs/assets/aegis/theatre.js`; new/updated tests; the red team's `repro-quick.ps1` and `repro-junction.ps1` rerun against a rebuilt `qat.exe`; targeted manual checks for timeout, history leakage and glob cost. No new external audit is claimed.

## Status summary

| ID | Original finding | Status | Evidence after fix |
|---|---|---|---|
| **P0-1** | Junction ancestor swap during commit deletes an outside file; pinned bundle verifies COMMITTED | **Fixed on Windows; residual on non-Windows** | `repro-junction.ps1` rerun: watcher failed with `os error 32` ("being used by another process"); victim file survived; run committed only the legitimate in-workspace effects. Aegis now holds directory handles without `FILE_SHARE_DELETE` from before preconditions through post-scan, and rechecks preconditions after acquiring them. |
| **P0-2** | NTFS alternate data streams hidden and committed; ADS secret copied into trial | **Fixed (fail closed)** | New `snapshot` stream enumeration through `qat-sandbox::fguard::first_alternate_stream`; any non-default `:$DATA` stream fails the snapshot. `repro-quick.ps1` A-1: snapshot refused `src/lib.rs:qat_hidden:$DATA`; no bundle, no committed stream. New Windows unit test `alternate_data_stream_is_refused`. |
| **P0-3** | Program-directory ACL grant lets confined child read the real workspace/.env and home | **Fixed for the reproduced paths; residual for a tool's own parent directory** | Target program inside the workspace or QAT home is refused (`program_inside_the_workspace_is_refused`); the real workspace and effective home are added to sandbox `hidden_paths`; path rules that are ancestors of those hidden roots are removed. `repro-quick.ps1` A-2: program in workspace refused; control helper outside workspace still denied `.env`. A tool placed next to unrelated secrets in its own parent directory can still be exposed by the OS program-parent grant; keep helper binaries in a dedicated non-secret directory. |
| **P0-4** | `--home` inside the workspace leaks ledger private key and prior bundles | **Fixed** | `--home` must not overlap the workspace (either direction); output directory, proof and bundle paths must be outside the workspace. Aegis now uses a fresh in-memory Sijill ledger per transaction, so no `home/keys/ledger.ed25519` or prior ledger prefix is written. `repro-quick.ps1` A-3: both runs refused; signing key not exfiltrated. New test `home_or_outputs_inside_the_workspace_are_refused`. |
| **P1-1** | Incomplete rollback accepted as VALID; counts lost | **Fixed at the verifier** | `commit-consistency` now rejects a `failed` commit whose error contains `rollback was incomplete`; JS Lens mirrors it. The engine still reports `failed` and the workspace can still be partially changed; the verdict no longer calls that a valid success/safe-failure. |
| **P1-2** | Unconfined runs verify VALID; verifier ignores `enforced` | **Fixed** | `commit-consistency` requires `confinement.enforced == true` in Rust and JS. `unconfined_dry_run_is_allowed_but_clearly_marked` became `unconfined_dry_run_is_recorded_but_does_not_verify` and asserts invalidity and the "not OS-confined" issue. |
| **P1-3** | `qat aegis run` exits 0 / prints COMMITTED while produced bundle verifies INVALID | **Fixed in the CLI path** | `run_transaction` now re-verifies the produced bundle with the bundle ledger key and includes `verification` in JSON; exit is 2 and `ok=false` if verification fails. No dedicated race-injection test was added for this CLI branch. |
| **P1-4** | Exponential glob matching is a verifier/Lens DoS | **Fixed by algorithm** | Rust `segments_match` and JS `segmentsMatch` are now dynamic programming O(pattern segments × path segments); new Rust test `repeated_double_star_is_bounded`. Policy groups remain unbounded in count/length; large inputs can still consume proportional CPU/memory. |
| **P1-5** | Timeout does not bound run when a descendant holds stdout pipes | **Fixed for output capture; Linux tree-kill residual** | Capture now uses a channel with a 2 s deadline after child exit/timeout; `repro` hold-pipe binary returned in 2.2 s with `child output pipes are still held open by a descendant...` instead of hanging. Unprivileged Linux still kills only the direct child; timeout is not a containment guarantee there. |
| **P1-6** | Browser/Rust verifier divergence: large u64 precision and case folding | **Fixed for the reviewed vectors; residual untested edge coverage** | Policy `u64`/`usize` limits above 2^53−1 are refused. Lens rejects raw integers outside ±2^53−1 before parse and also returns invalid from `verifyBundle` on unsafe parsed numbers. Rust engine and verifier now choose case folding from the producer's recorded backend, matching the Lens, instead of the verifier host. Cross-platform vectors were not run on Linux/macOS. |
| **P1-7** | Prior ledger prefix and previews leak into every later bundle | **Fixed in v0** | Aegis uses a fresh in-memory ledger per transaction. Manual two-run test with a secret preview in run A, no `--preview` in run B: `TOP-SECRET-PREVIEW-TOKEN-12345` occurred 0 times in run B's bundle; run B proof had 3 records (its own). Trade-off: no cross-transaction history; retention/anchoring is future work. |
| **P1-8** | Read-only attribute / Unix mode committed but absent from receipt | **Open** | Not fixed. Commit still uses `fs::copy`, which can carry read-only/mode bits; rollback does not restore them. Documented in AEGIS.md and architecture; a schema bump or commit normalization is required. |
| **P1-9** | Excluded symlinks abort; empty directories vanish | **Partially fixed** | Excluded symlink entries are now skipped before refusal (e.g. excluded symlinked `node_modules`). Empty directories are still not represented or copied; declared limitation. |
| **P1-10** | Misleading CLI/help/demo/documentation text | **Partially fixed** | Fixed `--confine off` help, home/output docs, in-memory ledger, demo self-consistency wording, blocked-before-apply label, verifier check list, and metadata/process-tree claims in AEGIS.md/architecture. The browser copy (`docs/aegis.html`) and the 190 KB draft spec still contain pre-remediation wording about ledger prefix and verifier enforcement; treat this remediation note as the authoritative delta until the spec is revised. |

## Test evidence after remediation

- `cargo test -p qat-aegis`: **35 passed, 0 failed** on Windows (21 unit + 14 integration; ADS test is Windows-only). Pre-fix baseline was 31 on the same host. Includes new tests for ADS refusal, home/output overlap, program inside workspace, unconfined invalidity, bounded repeated `**`, and existing commit/tamper/confine cases.
- `repro-quick.ps1` rerun: exit 1 ("one or more quick exploits did not reproduce"); A-1, A-2, A-3, A-4 and A-5 lines recorded. A-1/A-2/A-3 blocked; A-4 now `bundle_valid=False`; A-5 metadata still reproduces (open P1-8).
- `repro-junction.ps1` rerun: exit 1 ("exploit did not reproduce"); watcher failed to rename `docs`; victim intact; bundle VALID for legitimate effects. Note: the commit lock failed closed for the attacker's rename, not against Aegis.
- Manual hold-pipe test: 3 s timeout policy returned in 2.2 s with bounded error, no hang.
- Manual preview-history test: secret count in run B bundle = 0; run B proof records = 3; bundle verifies.
- Browser Lens test suite (`tests/aegis_browser.mjs`) and evidence-engine suite were rerun after the code changes where applicable; see `docs/RELEASE_EVIDENCE.md` and final test log. The red-team's `browser-verify.mjs` harness uses the JS library directly, not the theatre page; the new unsafe-integer guard is in both.

## Residual risks that must stay in the release notes

1. **Non-Windows ancestor-swap race.** The directory-lock defence is Windows-only. A local writer on Linux/macOS can still race commit ancestors. QAT should not commit into a workspace an adversary can mutate until handle-relative commit operations exist on those platforms.
2. **Metadata is not an effect.** Read-only/mode changes can be carried by commit but are not in the evidence, and rollback does not restore them.
3. **Tool parent directory.** A program outside workspace/home is granted read+execute on itself and its parent directory. Do not put helper binaries beside sensitive files. The real workspace and effective QAT home are hidden, but other siblings in the tool's parent directory are not.
4. **No persistent ledger / witnesses.** Fresh per-run ledger removes prior-history leakage but also removes cross-transaction continuity; no external timestamp, witness, transparency log or hardware attestation exists.
5. **Trusted recorder.** All `enforced: true` claims are reported by the sandbox; a compromised host can lie. The red-team's P1-6 fix improves verifier parity, not recorder trust.
6. **Spec/browser copy drift.** The long draft spec was authored before these changes; its statements about ledger prefix and verifier not enforcing confinement are now stale. A revised spec version and browser copy update are required before calling the wire documents final.
7. **Unverified platforms.** All runtime evidence above is from one Windows 11 host. Linux Landlock/seccomp and macOS behaviour were not executed here.

## What remains to be done for a "production" claim

- Integer and metadata-aware tree schema (v2), with Lens parity and migration vectors.
- Handle-relative / `openat2`-style commit operations on Unix; write-ahead intent journal and crash recovery; metadata backup/restore.
- Platform CI (Windows + Linux + macOS) with the red-team harness as regression tests.
- Persistent ledger with transactional scoping or privacy-preserving anchoring, plus witnesses/transparency logs.
- Independent external review and at least one independent implementation of the verifier.
- Updated specification and browser copy to match the remediated implementation.

Until then, `qat aegis` v0 is a **hardened research preview**, not a production security boundary.
