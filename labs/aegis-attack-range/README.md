# AEGIS Attack Range — 25 tamper cases rejected by the local verifier

**Recorded run:** 25/25 tamper cases rejected · 0 accepted · unmutated allowed control accepted (`valid=true`, exit 0) · all 14 verifier checks failed at least once · 5/5 supplementary signals passed · harness exit 0.

> **Scope statement — read this first.** This is an **evidence-layer** tamper range. It mutates JSON copies of signed Aegis bundles (receipt, policy, effects, trees, roots, commit state, confinement flag, ledger proof, key anchors, bundle/proof and composition inputs) and runs the real local verifier on them. **It does not test every OS sandbox escape**: it does not test AppContainer, Job Object or kernel confinement, process execution, network isolation, prompt injection, dependencies or supply-chain attacks. It is **self-measurement only** — the project that wrote the verifier wrote this range — not an external audit, not a certification, and not a claim that no bypass exists. The only headline claim is: *25/25 tamper cases were rejected by the local verifier in the recorded run, and the unmutated allowed control was accepted.*

This lab accompanies:

- **Public page:** [`docs/aegis-attack-range.html`](../../docs/aegis-attack-range.html) — thesis, embedded video/poster, the 25-case matrix, check coverage, composition findings, reproduction steps and the bounded **Red-team challenge**.
- **Split-screen video:** [`docs/assets/aegis/attack-range/aegis-attack-range-25.mp4`](../../docs/assets/aegis/attack-range/aegis-attack-range-25.mp4) — 25 case cards, title and final score (left = attack, right = real verifier rejection), plus [`poster.png`](../../docs/assets/aegis/attack-range/poster.png) and [`aegis-attack-range-25.gif`](../../docs/assets/aegis/attack-range/aegis-attack-range-25.gif).
- **Raw results:** [`results/attack-range-25.json`](results/attack-range-25.json) and [`results/attack-range-25.md`](results/attack-range-25.md).

## Files

| Path | Purpose |
|---|---|
| [`run_attack_range.py`](run_attack_range.py) | Stdlib-only harness: builds 25 mutated copies, runs the real `qat aegis verify --json` on each, asserts controls and expected failed-check sets, writes JSON + markdown results. |
| [`build_video.mjs`](build_video.mjs) | Reads the results JSON, renders title + 25 case cards + final score via HTML/Playwright, encodes H.264 MP4, poster (PNG) and GIF with ffmpeg, measures with ffprobe, writes the video manifest. Refuses to render unless results show 25/25 rejected, 0 accepted and a valid control. |
| [`build_page.py`](build_page.py) | Generates `docs/aegis-attack-range.html` from the results JSON and video manifest. Prose is authored; every count, matrix row, video fact and hash is generated. |
| [`validate_outputs.py`](validate_outputs.py) | Checks schemas, 25/25 counts, expected failed checks, case file hashes, video/poster/GIF facts (including independent ffprobe), page case rows, local links/anchors, dependency-free HTML and the claims-scanner note. |
| [`results/attack-range-25.json`](results/attack-range-25.json) | Machine-readable record: command, commit, timestamp, binary SHA-256, controls, per-case attack, bundle hash, command, verifier exit code, `valid`, failed/passed check ids, per-check details, defense outcome, supplementary signals. |
| [`results/attack-range-25.md`](results/attack-range-25.md) | Human-readable version of the same run: control table, 25-case matrix, per-case takeaway, failed-check coverage, supplementary defences, reproduction and non-claims. |
| [`results/cases/`](results/cases/) | The 25 generated mutated bundles (`NN-<case-id>.aegis.json`) and their SHA-256s in the JSON. |
| [`results/compose/`](results/compose/) | Output directory for the composition runs (compose stdout is captured in the JSON; the directory is a reserved artifact folder). |
| [`results/video-manifest.json`](results/video-manifest.json) | Measured video/poster/GIF metadata, scene plan (27 scenes), tool versions, spec checks and source-results hash. |

Generated deliverables outside this folder:

| Path | Notes |
|---|---|
| [`docs/aegis-attack-range.html`](../../docs/aegis-attack-range.html) | Branded standalone page. No external scripts, styles, fonts or CDN assets. |
| [`docs/assets/aegis/attack-range/aegis-attack-range-25.mp4`](../../docs/assets/aegis/attack-range/aegis-attack-range-25.mp4) | H.264, 1920×1080, 30 fps, 56.4 s, ≈2.35 MB, 1,692 frames. |
| [`docs/assets/aegis/attack-range/poster.png`](../../docs/assets/aegis/attack-range/poster.png) | 1920×1080 poster. |
| [`docs/assets/aegis/attack-range/aegis-attack-range-25.gif`](../../docs/assets/aegis/attack-range/aegis-attack-range-25.gif) | 960×540, 10 fps, 29 s, ≈0.85 MB (kept under the 8 MB budget). |

## Recorded run

| Field | Value |
|---|---|
| Command | `python labs/aegis-attack-range/run_attack_range.py` |
| Commit (HEAD at run time, read from `.git/HEAD`; no git command invoked) | `a301b9397e22a8d2e5ebeb4b3ce5ec52261d6236` · branch `feat/aegis-omega` |
| Run timestamp (UTC) | `2026-12-27T02:36:27Z` |
| Verifier | `target/debug/qat.exe` · SHA-256 `9f70972444b8775ef19265cff4888dd11b12b65f17e56d3060908936e4ecfceb` · unchanged during the run |
| Host / Python | Windows 11 x64 · Python 3.12.14 |
| Results JSON SHA-256 | `d314329d795f58bfeedc79ce37ce556ca0fb82e48e106fc510cf904e4b39dbe6` |
| Video manifest built (UTC) | `2026-12-27T02:40:01Z` |
| MP4 SHA-256 | `31951d9cf400f3053b548c37d07ab0a77df78b85b55fcfb9589602a6c4924d70` |
| GIF SHA-256 | `8c1d5218d587e8b2369002543e630ae7ad076af1a658562167be50c1fe8dd514` |

The commit is the repository `HEAD` at the moment the harness ran; the lab files themselves may have been uncommitted at that point. Results are tied to the **verifier binary SHA-256** recorded in the JSON. The harness also checks that the binary does not change while it is running, and `validate_outputs.py` warns if the current binary differs from the recorded one. Re-run the harness after changing the verifier.

## Quick start

From the repository root:

```powershell
# 1. Build the real verifier (the harness looks for target/debug/qat.exe, then target/release/qat.exe)
cargo build -p qat-cli --locked

# 2. Run the 25-case range (Python standard library + qat only)
python labs/aegis-attack-range/run_attack_range.py

# 3. Optional: rebuild the split-screen video, poster and GIF from the results
#    Requires Node, playwright-core + Chromium, ffmpeg and ffprobe.
node labs/aegis-attack-range/build_video.mjs

# 4. Rebuild the public page from the results and video manifest
python labs/aegis-attack-range/build_page.py

# 5. Validate everything (results, case files, video, page links/counts)
python labs/aegis-attack-range/validate_outputs.py
```

Machine-specific paths can be supplied explicitly:

```powershell
python labs/aegis-attack-range/run_attack_range.py --qat target/release/qat.exe
$env:PLAYWRIGHT_MODULE = 'C:\path\to\node_modules\playwright-core'
node labs/aegis-attack-range/build_video.mjs --ffmpeg C:\path\to\ffmpeg.exe --ffprobe C:\path\to\ffprobe.exe
```

On this machine the bundled Python can be invoked by its full path (`C:\Users\khaled\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`). The commands above use `python` for readability.

The harness exits **0** only when the control is accepted and all 25 cases are rejected with the documented failed-check sets. Each rejected case makes the real verifier exit **1** with `valid=false`; the verifier's exit code is recorded per case. The video builder exits non-zero if the results are not a passing 25/25 run or if the encoded video is not H.264, 1920×1080, yuv420p or within 60 seconds.

## What the harness does

1. **Controls first.** It verifies the unmutated `examples/aegis-demo/allowed.aegis.json` and requires `valid=true` and verifier exit 0. It also verifies the unmutated `blocked.aegis.json` as a baseline: that bundle is valid evidence that faithfully records a `block` verdict — the verifier checks evidence integrity, not whether the action was desirable. If either baseline fails, the range fails.
2. **Fresh copies only.** For each of the 25 cases, it loads `allowed.aegis.json` or `blocked.aegis.json`, applies a deterministic in-memory mutation, and writes the copy to `results/cases/NN-<case-id>.aegis.json`. The example bundles under `examples/aegis-demo/` and the published fixtures under `docs/wasm/` are never modified.
3. **Real verifier only.** It runs `target/debug/qat.exe aegis verify --json <bundle>` as a subprocess, parses stdout JSON, and records the exit code, `valid`, `verification_mode`, `receipt_id`, `proof_head`, failed checks, passed checks, issues and the full per-check detail array. No verifier logic is reimplemented or simulated. (The harness has standard-library implementations of the receipt/policy/effect/tree digests only so that "resealed" cases can recompute what an attacker could recompute.)
4. **Assertions, not just rejection.** Each case documents the exact failed-check set it should produce. The harness fails if a case is accepted, if the verifier result is unparseable or has an unexpected exit/valid combination, or if the actual failed-check set differs from the documented expectation ("range drift").
5. **Supplementary signals.** Separately from the 25-case denominator, it runs:
   - the published tampered sample `docs/wasm/sample-tampered.aegis.json` (preview tamper; rejected with `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node`);
   - the allowed bundle with a wrong `--public-key` pin (rejected by `proof` in pinned mode);
   - `qat aegis compose` on allowed + blocked (exit 0, allow, counted 1, ignored 1, 2 effects / 78 B; blocked effect not counted);
   - `qat aegis compose` on allowed + `shadow-policy-reseal` (exit 2, block, `input_bundle_invalid`, counted 1, ignored 1, forged input not counted);
   - `qat aegis compose` on allowed + `resealed-extra-effect` (exit 2, block, `input_bundle_invalid`, counted 1, ignored 1, forged `src/backdoor.rs` effect not counted).
   These five results are recorded under `supplementary` and are not included in the 25-case numerator/denominator.
6. **Exit contract.** On success it prints `PASS: control accepted; 25/25 tamper cases rejected by the real verifier; harness exit 0.` and exits 0. If any case is accepted it prints `ATTACK RANGE FAILURE` with the accepted case ids and exits 1; results are still written so the failure can be inspected.

Only the Python standard library is used by `run_attack_range.py`. It does not invoke git: the commit hash is read from `.git/HEAD` / the referenced ref / `packed-refs`.

## The 25 cases

Sources: 20 cases start from `allowed.aegis.json`; 5 start from `blocked.aegis.json`. All 25 use self-consistent verification (no `--public-key` pin) in the recorded run. Exact failed-check ids for each case are in [`results/attack-range-25.md`](results/attack-range-25.md) and the JSON.

| # | Case id | Source | Attack mutation |
|---|---|---|---|
| 01 | `forged-decision-outcome` | blocked.aegis.json | Rewrite the receipt's decision from block to allow without touching the receipt id or the signed ledger. |
| 02 | `forged-decision-resealed` | blocked.aegis.json | Forge BLOCK → ALLOW and recompute receipt.id so the receipt-id check passes, leaving the signed ledger untouched. |
| 03 | `policy-allowlist-widened` | blocked.aegis.json | Add Cargo.toml to allow_write so the blocked write looks permitted, while keeping the old policy hash and a block decision. |
| 04 | `policy-hash-substituted` | blocked.aegis.json | Replace receipt.policy_hash with a different digest while leaving the policy and block verdict unchanged. |
| 05 | `effect-path-rewrite` | allowed.aegis.json | Rename the created file in the signed effect list from docs/new.md to docs/renamed.md without changing the tree manifests. |
| 06 | `effect-digest-substitution` | allowed.aegis.json | Replace the recorded after-digest of the created file so the signed receipt points at different content than the after-tree. |
| 07 | `preview-injection` | allowed.aegis.json | Append an extra line to a file preview so a human reviewer reads text that was never part of the signed evidence. |
| 08 | `execution-exit-forged` | allowed.aegis.json | Change execution.exit_code from 0 to 1, hiding a failed command behind an allow decision. |
| 09 | `before-root-forged` | allowed.aegis.json | Replace receipt.before_root with a different digest so the signed pre-state no longer matches tree_before. |
| 10 | `after-root-forged` | allowed.aegis.json | Replace receipt.after_root with the before-root so the committed post-state no longer matches tree_after. |
| 11 | `tree-after-hidden-file` | allowed.aegis.json | Add src/backdoor.rs to tree_after (updating file_count and total_bytes) while leaving the signed effect list at two effects. |
| 12 | `commit-status-forged` | allowed.aegis.json | Rewrite commit.status from committed to rolled_back so a successful commit looks undone. |
| 13 | `commit-count-underreport` | allowed.aegis.json | Change commit.files_written from 2 to 1, hiding one written file in the commit accounting. |
| 14 | `confinement-unenforced` | allowed.aegis.json | Set confinement.enforced to false so the receipt no longer claims an OS-confined trial. |
| 15 | `ledger-record-signature-forged` | allowed.aegis.json | Flip one hex digit in the signed transaction node's Ed25519 signature, keeping the mirrored snapshot entry in sync. |
| 16 | `decision-node-attribute-forged` | allowed.aegis.json | Change the signed decision node's outcome from allow to block in both the replay record and the mirrored node map. |
| 17 | `ledger-key-anchor-swap` | allowed.aegis.json | Replace ledger.public_key with a different 64-hex key while the signed proof still names the original key. |
| 18 | `proof-key-substitution` | allowed.aegis.json | Replace both proof.ledger_public_key and ledger.public_key with an attacker-chosen key, while every record is still signed by the original key. |
| 19 | `ledger-effect-record-deleted` | allowed.aegis.json | Remove the signed effect node for src/lib.rs from both snapshot.records and snapshot.nodes, hiding a modified file's record. |
| 20 | `ledger-records-reordered` | allowed.aegis.json | Swap the two effect records in the replay log so every signature stays valid but the hash-chain order is wrong. |
| 21 | `ledger-effect-anchor-swap` | allowed.aegis.json | Reverse ledger.effect_node_ids so the created and modified effects are bound to each other's signed nodes. |
| 22 | `proof-splice-replay` | allowed.aegis.json | Replace the proof with the valid seven-record proof from blocked.aegis.json, so the proof verifies but belongs to another transaction. |
| 23 | `bundle-schema-forged` | allowed.aegis.json | Change the bundle schema marker to "qat-aegis.bundle/2" while keeping the receipt and ledger untouched. |
| 24 | `shadow-policy-reseal` | blocked.aegis.json | Turn the blocked Cargo.toml write into a committed ALLOW: widen allow_write, recompute policy_hash and effect_root, flip the verdict and commit state, and recompute receipt.id. |
| 25 | `resealed-extra-effect` | allowed.aegis.json | Add a third created file src/backdoor.rs to the after-tree and effect list, update after_root, effect_root, commit counts and receipt.id so every recomputable check passes. |

The cases are intentionally layered: decisions and policy, effects and execution, roots and trees, commit and confinement, signatures and key substitution, ledger structure and anchors, bundle/proof splicing, schema, and two full reseals that rebuild every recomputable commitment. Case 24 is also the composition-smuggle input; case 25 is the hidden-extra-effect input.

## What held

All 14 verifier checks failed in at least one case. Coverage below is the number of cases that failed each check (a case can fail several):

| Check | Cases failed | Check | Cases failed |
|---|---|---|---|
| `proof` | 5 | `effect-root` | 3 |
| `ledger-public-key` | 1 | `effect-nodes` | 8 |
| `schemas` | 1 | `transaction-node` | 16 |
| `receipt-id` | 12 | `decision-node` | 7 |
| `tree-roots` | 3 | `ledger-anchors` | 1 |
| `effect-diff` | 3 | `commit-consistency` | 6 |
| `policy-hash` | 2 | `policy-verdict` | 4 |

Six cases were caught by exactly one check: `ledger-record-signature-forged` (`proof`), `ledger-key-anchor-swap` (`ledger-public-key`), `proof-key-substitution` (`proof`), `ledger-records-reordered` (`proof`), `proof-splice-replay` (`ledger-anchors`) and `bundle-schema-forged` (`schemas`).

The two resealed cases are the strongest demonstrations in the set: cases 24 and 25 make every recomputable commitment agree — receipt id, policy hash, tree roots, tree diff, effect root, policy verdict and commit consistency all pass — and 11 of 14 checks pass. They are still rejected because the signed effect, transaction and decision nodes bind the original receipt. Case 02 makes the same point in miniature: `receipt-id` passes after the attacker recomputes it, but the signed transaction still embeds the original blocked receipt. The Ed25519 ledger records and bundle signature are the root of trust; recomputable hashes are how a reviewer follows the story.

## Supplementary defenses

These are **not** part of the 25-case count:

| Signal | Observed result |
|---|---|
| Published tampered sample (`docs/wasm/sample-tampered.aegis.json`) | exit 1 · `valid=false` · failed `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node` |
| Allowed bundle with a wrong pinned `--public-key` | exit 1 · `valid=false` · `verification_mode: pinned` · failed `proof` |
| `compose` allowed + blocked | exit 0 · `ALLOW` · counted 1 · ignored 1 · 2 effects / 78 B · blocked `Cargo.toml` not counted |
| `compose` allowed + `shadow-policy-reseal` | exit 2 · `BLOCK` · reasons `["input_bundle_invalid"]` · counted 1 · ignored 1 · 2 effects / 78 B · forged input not counted |
| `compose` allowed + `resealed-extra-effect` | exit 2 · `BLOCK` · reasons `["input_bundle_invalid"]` · counted 1 · ignored 1 · 2 effects / 78 B · hidden `src/backdoor.rs` not counted |

The composition report is a deterministic report today, not a signed proof ([`docs/COMPOSITION.md`](../../docs/COMPOSITION.md)); compose verifies each input in self-consistent mode and counts only verified, committed transactions. These three composition runs test input refusal and counting, not every composition-policy combination.

## Split-screen proof video

Built from the results JSON by `build_video.mjs` using HTML + Playwright screenshots and ffmpeg:

- **27 scenes:** 1 title card + exactly 25 case cards + 1 final score.
- **Left half of each card:** red-team label, layer, case title, attack description and the adversary's changes, all from the results JSON.
- **Right half of each card:** `REJECTED`, `valid=false`, the real verifier exit code, the failed-check count, failed check id chips, a 14-segment check strip and the receipt id / verification mode — all read from the verifier report in the results JSON.
- **Final card:** 25/25 rejected, 0 accepted, 14/14 checks exercised, 6 single-check catches, control accepted, plus the five supplementary signals; explicitly labelled self-measurement on the evidence layer.
- **Measured output (recorded build):** H.264, 1920×1080, yuv420p, 30 fps, 56.4 s, 1,692 frames, 2,466,194 bytes (≈2.35 MB); poster 1920×1080 PNG; GIF 960×540, 10 fps, 29 s, 893,298 bytes (≈0.85 MB, under the 8 MB budget). `ffprobe` results, SHA-256s, scene durations and tool versions are in [`results/video-manifest.json`](results/video-manifest.json).

The builder refuses to render unless the results show 25/25 rejected, 0 accepted and a valid control, and it fails if the encoded MP4 is not H.264, 1920×1080, yuv420p or within 60 seconds. No result on screen is hand-typed.

## Public page and claims scanner

[`docs/aegis-attack-range.html`](../../docs/aegis-attack-range.html) is generated by `build_page.py`. It embeds the MP4 (with poster), the poster image, the GIF link, the real 25-case matrix, check coverage, composition findings, reproduction steps, scope/non-claims and the **Red-team challenge** section.

The page's figures are **self-measurement from the linked results JSON and video manifest, not QAT Bench register claims**. Because the site claims scanner treats unbacked numeric tokens and superlatives in `docs/*.html` as claim violations, the page is wrapped in the exact markers:

```html
<!-- claims:ignore:start -->
...
<!-- claims:ignore:end -->
```

and carries both a comment note and a visible measurement note saying the figures are measured from the linked results and video, not QAT Bench register claims. The page deliberately contains no forbidden superlatives. Verify with:

```powershell
cd C:\Users\khaled\qat\python
python -m qat_bench claims check
```

The recorded check result is `claims check: OK (6 claim(s), max level L1)` with the page in the scanned list.

Because GitHub Pages serves `docs/` as its content root, every link on the page that leaves `docs/` is an absolute URL on canonical `main` (for example `https://github.com/Yousofalali/qat/blob/main/README.md`); links inside `docs/` and all video/poster/GIF assets stay relative. The recorded validation of the page counted 159 hrefs: 20 local docs links, 97 in-page anchors, 35 canonical-main repository links (all 35 mapped repository paths verified locally), 7 canonical GitHub submission links and 0 other external links, plus 3 local assets and 0 out-of-docs relative href/src values.

`validate_outputs.py` checks that the markers and note are present, that the page has exactly 25 case rows, that every case's title, case id, changes, exit code and failed check ids appear in its row, that every local link/asset resolves and stays inside `docs/`, that every canonical-main repository link maps to an existing repository path, that internal anchors exist, that there are no external scripts/styles/CDN references, and that the forbidden claim terms are absent.

## Red-team challenge (summary)

The public page carries the full challenge. In brief:

- **Reproduce first** from the recorded revision and the verifier binary SHA-256; run the harness and compare the results.
- **Valid finding:** a mutated/synthetic bundle the local verifier accepts (`valid=true`, exit 0) while violating a documented check invariant; a `compose` report that counts an invalid/uncommitted transaction or contradicts its inputs; a documented claim contradicted by a reproducible log. Include the bundle (or deterministic recipe from repo fixtures), exact command, commit/binary hash, environment, expected vs observed, and whether you want credit.
- **New rejected attack:** a new attack class that the verifier correctly rejects is a valid new range case (and can be proposed for the matrix / Hall of Proof); it is not a vulnerability.
- **Submit:** new public adversarial tests go through the [red-team bypass issue form](https://github.com/Yousofalali/qat/issues/new?template=red-team-bypass.yml) or a pull request. **Live verification bypasses go through [GitHub private vulnerability reporting](https://github.com/Yousofalali/qat/security/advisories/new)** per [`SECURITY.md`](../../SECURITY.md), not a public issue. **No email is needed.**
- **Safe harbour / authorized fixtures:** only test QAT code and synthetic bundles you created from this repository's fixtures, or systems you own or have explicit written permission to test. **Never test third-party systems, accounts, services or data.** Use synthetic fixtures, not secrets/keys/personal data/live malware. Do not modify the committed example bundles. No OS sandbox escape, kernel, network, supply-chain or social-engineering attacks. QAT's SECURITY.md safe-harbour statement is a statement of intent, not a contract or a waiver of third-party rights, and not legal advice.
- **No bounty:** this is an open research challenge, not a paid program. No payment, bounty, SLA or certification is promised. Public tests may be credited in the Hall of Proof after merge; live reports follow SECURITY.md.

## Scope and non-claims

- **This tests the evidence layer, not every OS sandbox escape.** It covers bundle tampering, receipt/policy/effect/tree/root/commit/confinement fields, ledger proof/signature/key/anchor mutations, bundle/proof splicing, schema, and composition input refusal. It does not test OS confinement, kernel or process isolation, network egress, prompt injection, dependencies, or live host exploitation.
- **Self-measurement only.** The project wrote the verifier, the mutations and the harness. One Windows 11 x64 host, one `qat.exe` build, one set of example bundles, one recorded run. No external auditor, certification or penetration test was involved.
- **Not a proof of safety.** The claim is "25/25 tamper cases were rejected by the local verifier". It is not a claim that no bypass exists, that the preview is ready for production, or that all attacks are covered. 25 cases are a sample, not an exhaustive search.
- **No live files executed.** The 25 bundles are JSON evidence fixtures verified offline. The harness does not execute workspace commands or write workspace files; no malware or real secret is involved. The example bundles and the published `docs/wasm/` fixtures were not modified.
- **Synthetic digests in case 25.** The extra `src/backdoor.rs` effect uses a real SHA-256 of synthetic content but a deterministic BLAKE3-shaped stand-in field, because Python's standard library has no BLAKE3. The offline verifier never hashes workspace bytes: it checks manifest, effect and root consistency. No real file exists.
- **Self-consistent mode.** The 25-case run does not pin a public key; `verify` reports `verification_mode: self-consistent`. Internal consistency does not establish signer identity. One supplementary check pins a wrong key and is rejected. Key distribution, hardware attestation and trusted time are out of scope.
- **Previews are signed display hints.** Case 07 shows preview tampering is detected, but previews cannot be re-derived from tree hashes; a validly signed but misleading preview is a signer-trust question.
- **Composition is a report, not a signed proof.** Per `docs/COMPOSITION.md`, compose verifies inputs in self-consistent mode; the three composition runs cover input refusal and counting, not the full composition policy or a signed composition proof.
- **No bounty, no competitor claims.** The red-team challenge promises no payment, SLA or certification. No third-party product or competitor is evaluated.

See [`docs/AEGIS_CLAIMS.md`](../../docs/AEGIS_CLAIMS.md), [`docs/AEGIS.md`](../../docs/AEGIS.md), [`docs/COMPOSITION.md`](../../docs/COMPOSITION.md) and [`SECURITY.md`](../../SECURITY.md) for the project-level claims, limits and disclosure policy.

## Residual notes and limitations

- The recorded commit is the HEAD at run time; it may not contain the lab files if they were uncommitted then. Results are tied to the verifier binary SHA-256, which is recorded and checked for stability during the run. Re-run after any verifier change.
- The video's typography depends on the local Windows system fonts (Georgia, Segoe UI, Consolas). Layout may differ on other hosts; the results, poster and video manifest are still valid.
- The video builder and page generator require tooling beyond the harness: Node + `playwright-core` + Chromium for screenshots, ffmpeg/ffprobe for encoding and measurement. Only the harness is stdlib-only.
- The `results/compose/` directory is reserved; composition stdout is captured in the results JSON and the suite does not write per-run compose files there.
- The range asserts exact failed-check sets for this verifier build. If the verifier's checks change, the harness fails loudly ("range drift") rather than silently relabelling a case; update the case or its documented expectation.
- The six single-check catches are only as strong as the checks themselves; this range does not prove that those checks are complete or correct beyond matching the documented behavior of this build.
- The page is wrapped in claims-ignore markers, so the claims scanner does not independently audit its figures. The figures are audited by `validate_outputs.py` against the results JSON, video manifest and ffprobe instead; the scanner pass is not evidence that the numbers are true.

## Related

- [`docs/aegis-attack-range.html`](../../docs/aegis-attack-range.html) — the public page and Red-team challenge.
- [`docs/aegis-overview.html`](../../docs/aegis-overview.html) · [`docs/whitepaper.html`](../../docs/whitepaper.html) · [`docs/aegis.html`](../../docs/aegis.html) — project overview, white paper, Proof Theatre.
- [`docs/COMPOSITION.md`](../../docs/COMPOSITION.md) — composition design and its stated limits.
- [`SECURITY.md`](../../SECURITY.md) · [`docs/HALL_OF_PROOF.md`](../../docs/HALL_OF_PROOF.md) — disclosure, safe harbour and credit.
- [`research/08-aegis-redteam.md`](../../research/08-aegis-redteam.md) · [`research/08-aegis-redteam-remediation.md`](../../research/08-aegis-redteam-remediation.md) — the project's earlier red-team record.
