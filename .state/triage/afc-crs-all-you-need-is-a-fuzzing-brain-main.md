# afc-crs-all-you-need-is-a-fuzzing-brain-main (FuzzingBrain) — Forge triage

- **Raw:** `raw/afc-crs-all-you-need-is-a-fuzzing-brain-main/afc-crs-all-you-need-is-a-fuzzing-brain-main` (1,555 files, 13 MB)
- **Verdict:** best **verified-finding/evidence discipline** source for qat-forge. Apache-2.0 (usable), with a MIT subproject. Two systems: FBv3 (`v3-agentic-research/`, current) and FBv2 (`fuzzingbrain/`, paper).
- **Purpose:** autonomy for vulnerability *discovery + verification*: coverage-guided fuzzing plus LLM "Vulnerability Hypothesis" reasoning; agents build/review their own harnesses (FBv3), produce PoCs, independently reproduce crashes, gate reportability, and retain a reproducible evidence bundle.
- **Languages/build:** Python. FBv3 requires Python ≥3.11 (`v3-agentic-research/pyproject.toml`: `fastmcp`, `PyYAML`; entry `fbv3`), Docker + agent CLIs; FBv2 requires Python 3.13 + Docker + PostgreSQL/Redis (`Dockerfile`, `docker-compose.yml`). `FuzzingBrain-Agent/` is an MIT Python (`fb-agent`) agent subproject. Tests: pytest (`v3-agentic-research/tests`, `FuzzingBrain-Agent/tests`).

## Top 8 reusable assets

1. **Independent crash identity (`same_fault`) + duplicate reconciliation.**
   `v3-agentic-research/fbv3/fuzz/signature.py:341` (`compute_signature`), `v3-agentic-research/fbv3/triage.py:136` (`same_fault`: class + top frame + file/line; special handling for ASan stack-bounds identity at `:111`, JVM recursion cycles and stack-overflow cycles), `:287` (`same_defect`: one faulting instruction reached via another caller = one defect), `:315` (`reconcile_duplicates`), `:266` (`bundle_fingerprint`). A reproducer that crashes differently does **not** verify the submitted defect. Reuse as qat-forge's crash dedupe/verification predicate.

2. **Named verification gates + reportability decision + reproducible report package.**
   `v3-agentic-research/fbv3/triage.py:228` (`verification_checks` — named booleans over reproduction, analysis, upstream lookup, feedback, etc.), `:212` (`audit_passed`: P1–P4 principles with non-empty evidence+citations), `:223` (`evidence_packaged`), `:260` (`production_review_passed`); `v3-agentic-research/fbv3/report.py:110` (`reportability` → `{reportable, readiness, checks, blocked_by}`), `:105` (`is_reportable`), `:279` (`package`), `:308` (`write_result`), `:314` (`render`), `:454` (`markdown`); `v3-agentic-research/fbv3/policy.py:317` (`evaluate` against upstream policy/statements). Reuse the "no gate silently passes" pattern and the blocked-by explanation.

3. **Directed condition queue: SQLite-backed, leased, depth/child/attempt bounded, with verified resolutions.**
   `v3-agentic-research/fbv3/directed/conditions.py:72` (`ConditionQueue`), `:95` (`definition`), `:196` (`claim`: `BEGIN IMMEDIATE`, lease, `MAX_ATTEMPTS`, retire satisfied), `:212` (`finish`: validates resolution, inserts children transactionally), `:263` (`verify` ledger ancestry), `:334` (`reconcile`), `:386` (`task_prompt`), `:47` (`branch_reached`), `:58` (`validate_resolution`: analysis / mutation / no_mutator kinds + citations). Reuse for "one necessary condition per task, parent→child depth bounded" directed fuzzing.

4. **Coverage index as exploration state: per-function region/branch coverage + monotone deltas.**
   `v3-agentic-research/fbv3/fuzz/coverage.py:37` (`FunctionRow`: regions/branches total/covered, uncovered branch tuples, expanded macro coverage), `:68` (`export_script`: bounded LLVM coverage replay), `:558` (`exploration_order`: uncovered decisions first, then hot helpers), `:571` (`exploration_evidence`), `:591` (`exploration_state`: ignores execution counts), `:599` (`exploration_gained`), `:617` (`exploration_union`: max frontier when corpus minimization drops paths), `:553` (`write_index`). Reuse to rank where the next hypothesis/input should go.

5. **Deterministic harness gate + LLM review loop.**
   `v3-agentic-research/fbv3/harness/pipeline.py:85` (`gate`: static findings with severities + independent smoke: edges, exec/s, crash/dead/no_run verdict; `infra` neither passes nor fails; smoke crash is reviewable), `:154` (`HarnessStage`), `:118` (`_gate_text`), `:132`/`:143` feedback builders; `v3-agentic-research/fbv3/harness/principles.py:136` (`static_findings`), `v3-agentic-research/fbv3/harness/smoke.py:138` (`smoke`). Reuse: qat-forge should never hunt with an unvalidated harness.

6. **Vulnerability Hypothesis (VH) generator → verifier loop (FBv2, paper design).**
   `fuzzingbrain/agents/vh_generators.py:31` (`VHGeneratorBase`), `:206` (`FullVHGenerator`), `:484` (`LargeFullVHGenerator` sliding window), `:627` (`DeltaVHGenerator`); `fuzzingbrain/agents/vh_verifier.py:28` (`VHVerifier`: reachability/path probes, verdicts `REAL VULNERABILITY|FALSE POSITIVE|UNKNOWN`, score thresholds 0.8/0.5/0.4); `fuzzingbrain/db/store.py:47` (`VH_POC_THRESHOLD = 0.5`), `:121` (`Store`). Reuse: a hypothesis record with a score/verdict lifecycle, tied to a PoC threshold.

7. **Run continuation: rebuild a new run directory from a stopped one, preserving coverage and pending work.**
   `v3-agentic-research/fbv3/continuation.py:17` (`prepare` — filters targets/overrides, new output), `:162` (`import_pending` — carries over pending tasks), `:251` (`_preserve_coverage`), `:311` (`_preserve_lgs`); `v3-agentic-research/fbv3/store.py:98` (`Store`; SQLite run/session/VH/crash tables), `:385` (`add_crash` unique signature). Reuse the resume contract: a new run ID that imports evidence without rerunning settled work.

8. **Call-graph reachability + diff-to-reachable-change analysis (delta mode).**
   `fuzzingbrain/graph/store.py:54` (`CallGraph`; numpy/sparse-graph reachability, `:249` `_graph`, `:309` `reachability`, `:283` `callers`, `:288` `callees`), `fuzzingbrain/analysis/diff_parser.py:112` (`parse_diff`), `:239` (`get_reachable_changes`: parse hunks → changed functions → fuzzer reachability), `:94` (`DiffReachabilityResult`), `:78` (`FunctionChange`). Reuse for delta-mode prioritization and for linking qat-forge findings to changed code.

**Also useful:** exploration events/ledger `v3-agentic-research/fbv3/directed/loop.py:171` (`DirectedRun`), `:111` (`LogicGroup`); recall scorecard `v3-agentic-research/fbv3/quality.py:21,151`; `v3-agentic-research/fbv3/triage.py:470` (`run_reproducer`: rebuild image, replay, retain attempts); `v3-agentic-research/fbv3/jvm/` (Jazzer/JVM runner, call trace, coverage); `FuzzingBrain-Agent/` (MIT `fb-agent`); `fuzzingbrain/tools/{poc,coverage,code_viewer}.py`.

## Integration plan — qat-forge

- **D0 — adopt FBv3's verification spine.** Port `same_fault` (class + top frame + line; ASan stack-bounds identity; recursion cycles) and `verification_checks`/`reportability` into `qat-forge::triage`. Define `Finding` with `status`, `checks: BTreeMap<&str,bool>`, `blocked_by`, `readiness`. Every QAT finding must be `confirmed` only after an independent replay matches the same fault identity.
- **D1 — reportability as data.** Model `reportability(finding) -> Reportability { reportable, readiness, checks, blocked_by }`; make SARIF and Markdown both read it. Package the evidence (crash input, build/replay scripts, sanitizer log, source revision, image digest) and hash it (`bundle_fingerprint`).
- **D2 — directed discovery loop.** Implement `qat-forge::conditions::ConditionQueue` (SQLite or NATS JetStream KV) with lease/attempt/depth/child caps and `Pending|Running|Complete|Blocked|Satisfied`; tasks are `{function{name,file,line,end_line}, necessary_condition, seed_sha256, parent_id, depth}`. Port `branch_reached`/`retire_satisfied`. Feed it from coverage exploration (asset 4) and `frontier` (qat-forge/reachability).
- **D3 — coverage ranking.** Map qat-re's function/coverage index to `FunctionRow` (regions/branches, uncovered tuples), implement `exploration_order`, `exploration_gained`, `exploration_union`; only a real drop in uncovered branches/regions counts as progress (higher exec count does not).
- **D4 — harness gate before any hunt.** `qat-forge::harness::gate`: static principles + smoke (edges/exec_s/crash/no_run/infra); pass requires no error-level findings and `ok|slow`; crash is reviewable, not a pass. Feed failures back to the harness agent as text with the failing principle.
- **D5 — resume & dedupe.** Persist per-run state; implement `resume(run) -> new_run` that imports pending work and preserves coverage union. On crash ingestion, compute `compute_signature`, use `same_defect` to collapse "same instruction, different caller", and keep a per-finding `crash_ids` set.
- **D6 — delta mode.** Wire `parse_diff` + `get_reachable_changes` over qat-re's function index/call graph: prioritize changed reachable functions; attach `reachability_distance` to findings and route to the patch agent.
- **D7 — tests.** Unit fixtures for `same_fault` (ASan stack-bounds, JVM StackOverflowError, stack overflow cycle), `exploration_gained` (exec-count-only must be false), condition-queue lease expiry/attempt blocking, and reportability blocked-by lists.

## License / notes

- Root `LICENSE` is Apache-2.0; `FuzzingBrain-Agent/LICENSE.md` is MIT (© Kilian A. Lieret, Carlos E. Jimenez). FBv3 bundles third-party assets (Jazzer notices at `v3-agentic-research/pyproject.toml:33-34`; `MOBY-LICENSE` under `fbv3/sandbox/`); keep their notices.
- FBv2 depends on Docker, PostgreSQL and Redis and is tuned to the paper's setup; FBv3 is the maintained path. Prefer FBv3 for code; FBv2 only for VH generator/verifier design.
- The `artifact/` directory holds benchmark task definitions; not runtime code.
