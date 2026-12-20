# aixcc-afc-archive-main (Theori "Robo Duck") — Forge triage

- **Raw:** `raw/aixcc-afc-archive-main/aixcc-afc-archive-main` (589 files, ~80 MB)
- **Verdict:** strong *reference* for qat-forge patch synthesis/validation and coverage-driven discovery, but **AGPL-3.0** — use as design reference / separate service only, not copied into qat-forge sources.
- **Purpose:** Theori's AIxCC final-round CRS: ingest full/delta tasks, build targets, fuzz (libFuzzer/AFL/Java), triage crashes, produce PoVs, generate patches, submit SARIF. Explicitly archival ("will NOT be supported"; tuned for large LLM budgets per `README.md:12-17`).
- **Languages/build:** Python ≥3.12 + Rust PyO3 extension crate `aixcc` (maturin; `Cargo.toml`, `src/lib.rs:10`) with Smith-Waterman alignment (`src/patch.rs:236,276,319`), path-suffix index (`src/path_suffix.rs`); FastAPI task server; Docker Compose; pytest (`run-tests.sh`); flake8/mypy/ruff config in `pyproject.toml`. `build.sh` builds the Rust extension.

## Top 8 reusable assets

1. **Fuzzy patch engine (line-level Smith-Waterman alignment, whitespace/typo tolerance, hunk → VFS edit).**
   `crs/common/fuzzy_patch.py:17-19` (hunk regex + sentinels), `:89` (`SWMatcher`), `:155` (`MatchScorer` — digit/case-insensitive penalties), `:226` (`find_alignment`), `:269` (`check_fuzzy_match`), `:330` (`Hunk`), `:342` (`apply_hunk`), `:383` (`parse_hunks`), `:418` (`fuzzy_patch` → `(unified_diff, edits)`); Rust core `src/patch.rs:236` (`break_smith_waterman_ties`), `:276` (`sw_align`), `:319` (`compute_edit`). This is the best available answer to "the LLM produced a slightly-off diff" in patch synthesis. Reuse the algorithm (independent Rust impl) for qat-forge.

2. **Coverage reachability graph + frontier ranking (directed fuzzing targets with a closest seed).**
   `crs/modules/graph.py:59` (`Closest`), `:74` (`ReachabilityGraph`), `:117` (`_node_hit_score`: descendant functions size/50, stops at direct hits), `:135` (`get_frontier` sorted by score), `:160` (`add_new_hits`: BFS distance, marks `frontier` = distance 1 from a hit block, propagates `reachable_hits`/closest), `:194` (`add_new_hit`); `crs/modules/coverage.py:147` (`Frontier`), `:255` (`dedup_frontiers` against attempted `branchflips`), `:543` (`query_frontier`). Reuse: a directed-fuzzing "where to go next + which seed is closest" oracle backed by source/line coverage.

3. **Patch production + validation loop (build → PoV fixed → functionality tests) and failure taxonomy.**
   `crs/agents/produce_patch.py:20-23` (`PATCH_FUNC_FAILURE`, `PATCH_SEC_FAILURE`, `MAX_POV_HINTS`), `:43-118` (`PatcherAgent.test_patch`: build → `run_tests` → replay each known PoV → classify), `:202` (`CRSPatcher`); `crs/agents/pov_producer.py:149` (`CRSPovProducerBufGen`), `:206` (`CRSPovProducerAgent`), `:318` (`CRSPovProducer`); `crs/agents/triage.py:72` (`DedupClassifier`), `:90` (`dedupe_vulns` LLM duplicate check). Reuse the gate order and status strings for qat-forge's patch verdicts.

4. **LLM-generated harness input decoder, executed against the whole corpus in a sandbox.**
   `crs/agents/harness_input_decoder.py:21-38` (`DECODE_PYTHON` template: run `decode_input` on every `/corpus` file, pretty-print via `utils/rle.py`), `:41` (`PythonHarnessInputDecoder.decode_all`, timeout, `Unexpected` JSON parse), `:92` (`HarnessInputDecoderResult`), `:97` (`HarnessInputDecoderAgent`), `:212` (`CRSHarnessInputDecoder`); `utils/rle.py:26` (`RLEPrettyPrinter` — compact repeated-structure pretty printing). Reuse for "what is this target's input format" harness recovery, with a bounded sandbox and corpus-wide validation.

5. **Reversible editor stack over an overlay VFS (fuzzy apply, line remap, undo, virtual unified diff).**
   `crs/modules/source_editor.py:18` (`Editor`; patch stack), `:47` (`fixup_line`: remap line numbers through prior edits), `:75` (`apply` → fuzzy patch), `:85` (`rewind_to`), `:129` (`apply_patch`), `:170` (`rewrite_lines`), `:29` (`get_repo_diff`); `crs/common/vfs/diff.py:19` (`split_sections`), `:26` (`sanitize_diff`: drops binary diffs), `:32` (`DiffOverlayFS`: replay a unified diff with `git apply --reject`, memory overlay). Reuse for qat-forge's "apply candidate patch, validate, rollback, try again" loop.

6. **Durable SQLite WorkDB: job states, event log, retries with exponential backoff, leasing.**
   `crs/common/workdb.py:25-27` (`DEFAULT_MAX_ATTEMPTS=3`, `RETRY_DELAY_BASE=2`, `MAX_RETRY_DELAY=60`), `:55` (`JobStatus`), `:69` (`WorkDesc`), `:78` (`Job`), `:103` (`Event`), `:113` (`BulkTaskWorker`), `:182` (`WorkDB`), `:215` (`submit_job`), `:256` (`kickoff`), `:338` (`cancel_tasks`), `:405` (`process_events`), `:462` (`schedule_step`), `:510` (`loop`). Reuse the job/attempt/event schema and backoff for qat-forge long-running PoV/patch jobs.

7. **AIxCC CRS task protocol: typed task + SARIF/PoV/patch submission schemas and HTTP contract.**
   `crs/task_server/models.py:15` (`SARIFBroadcastDetail`), `:28` (`SourceType`), `:63` (`TaskType` full/delta), `:68` (`SARIFBroadcast`), `:75` (`SourceDetail` with gzipped-tarball sha256), `:87` (`TaskDetail`: deadline/focus/harnesses/project/source/task_id), `:132` (`Task`); routes `crs/task_server/app.py:50,59` (`/status/`), `:70` (`POST /v1/sarif/`), `:79,88,99` (`/v1/task/`); client submissions `crs/app/client.py:79-176` (broadcast-sarif, bundle, freeform, patch, pov, submitted-sarif); verified download of task tarballs in `crs/app/api_task.py` (gunzip + sha256 checks). Reuse the JSON shapes for qat-forge's finding/patch/PoV evidence bundles and any competition-style API.

8. **Typed SARIF 2.1 model (pydantic) generated from the schema.**
   `crs/common/sarif_model.py:22` (`Version`), `:26` (`Role`), `:52` (`Level`), `:59` (`PropertyBag`), `:170` (`Address`), `:213` (`LogicalLocation`), `:247-283` (`Message` variants), `:505` (`ArtifactContent`), `:526` (`ArtifactLocation`) — ~96 KB of schema-faithful models. Reuse for qat-forge SARIF emission and for validating LLM-produced SARIF before submission; pair with the task models above.

**Also useful:** hunk/function parsing for delta tasks — `crs/common/diff_utils.py:11` (`iter_sections`), `:23` (`filter_diff`), `:28-32` (`iter_prev_paths`/`iter_post_paths`); path normalization — `utils/path_suffix_tree.py:8` (`_build_path_suffix_tree`, reversed-component suffix tree used by coverage); task agent prompts — `crs/common/prompts.py`; agents — `crs/agents/{triage,vuln_analyzer,diff_analyzer,branch_flipper,pov_producer,produce_patch}.py`; verified gzip fetch — `crs/app/api_task.py:39-110`; scoring — `crs/eval/vuln_score.py:110` (`VulnScoreEvaler`).

## Integration plan — qat-forge

- **L0 — license containment first.** AGPL-3.0 (`LICENSE`) means copying any of this into `qat-forge` propagates AGPL to the combined work, including network-service use. Default: **clean-room reimplement** the algorithms above in Rust from the public description, or run the original as an isolated, unmodified AGPL CLI/service in its own container with its own source offer. Do not paste Python/Rust source into qat-forge without a deliberate license decision.
- **D1 — patch synthesis gate.** Implement `qat-forge::patch::{PatchCandidate, PatchAttempt, PatchStatus}` with the asset-3 order (`apply check → build → replay every PoV → functional tests`) and asset-1 fuzzy apply (`fuzzy_patch` semantics: SW line alignment, whitespace normalization, typed hunk edits, rejection on unmatched braces/parens). Persist each attempt's stdout/stderr hashes; only a fully green attempt is `Success`.
- **D2 — coverage→direction.** Port `ReachabilityGraph`/`Frontier` (asset 2) over qat-re's function index/coverage: maintain per-harness direct hits → frontier targets → closest seed; expose `qat-forge::frontier::{frontier, add_hits}` to the fuzzing scheduler and to `qat-strike`/qat-hsi. Dedup frontiers against attempted branch flips (`crs/modules/coverage.py:255`).
- **D3 — durable jobs.** Use the `WorkDB` schema ideas (job kind/queue, `WORKING`/`FAILED`/`DONE`, `attempts`, backoff, event log) as the qat-forge NATS JetStream consumer model; carry `idempotency_key` so a crash before ack doesn't duplicate a PoV/patch.
- **D4 — harness decoder.** When a target has no usable harness, run a bounded LLM→Python decoder loop (asset 4): per-corpus decode, deterministic output, timeout, reject on exception; store the decoder with its hash as an artifact.
- **D5 — evidence bundle.** Adopt the task models' field names (`source.sha256`, `task_id`, `focus`, `sarif_id`, `metadata`) for QAT's finding record; attach SARIF via the typed model. Cross-link to qat-re's zword `artifact_id`.
- **D6 — editing loop.** Model patch edits as an append-only patch stack with line-remap/undo (asset 5) so multiple LLM attempts can be tried and rolled back without losing the original snapshot.

## License / practical notes

- **AGPL-3.0** for the repository (`LICENSE`); no root NOTICE. Dependencies (libgit2/PyGIT, pydantic, etc.) have their own licenses. `CITATION.cff` available for attribution.
- README warns of historical bugs and large LLM spend; it is not a maintained product. Treat tests as evidence of intent, not current correctness.
- Since this repo is the most complete "fuzzy patch + validation" reference, capture the design in qat-forge's own Rust tests (hunk alignment fixtures, build/PoV/test gate transitions) rather than depending on its runtime.
