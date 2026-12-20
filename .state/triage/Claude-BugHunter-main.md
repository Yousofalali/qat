# Claude-BugHunter-main — Forge triage

- **Raw:** `raw/Claude-BugHunter-main/Claude-BugHunter-main` (478 files, 5.4 MB)
- **Verdict:** strongest **validation/reporting discipline** corpus (7-Question Gate, adversarial verifier, scope allowlist, coverage closure). Mostly web/red-team domain; qat-forge should take the *gates and evidence rules*, not the offensive recipes. Dual-licensed (MIT code / CC-BY-4.0 content).
- **Purpose:** self-contained Claude Code skill bundle + `cbh` CLI + deterministic "engagement engine" for bug hunting: 87 skills, 17 commands, 681 disclosed-report patterns across 24 classes (`README.md:5`), scope allowlist, recon/surface mapping, adversarial validation, report generation, HackerOne MCP, eval harness, research pipeline.
- **Languages/build:** Python ≥3.9, zero runtime dependencies for `cbh` (`pyproject.toml`; optional `requests`); markdown/JSON skill content; tests under `tests/` + `engine/test_*.py` + `research/reports/test_*.py`; no bundler. `cbh` console entry (`cbh.cli:main`).

## Top 8 reusable assets

1. **The 7-Question Gate + 4 pre-submission gates (findings-only kill rule).**
   `skills/triage-validation/SKILL.md:17` (gate), `:23,38,52,63,72,84,104` (Q1–Q7), `:93` (two-account gate for access-control claims), `:159` ("4 PRE-SUBMISSION GATES"), `:193` (severity row), `:200` ("NEVER SUBMIT LIST"), `:254` (CVSS 3.1 table); explicit scope note `:11` — a failed finding is killed, not the engagement. This is a precise, auditable triage rubric. Reuse as qat-forge's `TriageGate` questions and severities.

2. **Deterministic, deny-wins scope allowlist (apex/wildcard/CIDR/regex).**
   `engine/scope.py:259` (`Scope`), `:273` (`__init__`), `:297` (`_norm`), `:315` (`load`), `:321` (`in_scope_host`), `:329` (`reject_reason`), `:133` (`_match`), `:160` (`_is_cidr`), `:168` (`_wildcard_to_regex`), `:198` (`_normalize_rule`), `:466` (`_scope_from_md`). Enforced at recon and again before hunting; out-of-scope PoC is flagged (`engine/engine.py:402-408`). Reuse for target authorization and any "is this target in scope?" gate in qat-forge/qat-strike.

3. **Adversarial verifier: idempotent-GET replay, redacted exchange, response-derived oracle, class-specific corroboration.**
   `engine/verifier.py:193` (`parse_get`), `:242` (`_oracle`: LFI/SQLi/reflection/location-host facts computed from the *full* response before redaction), `:262` (`capture_exchange`: scope check, replay once, redact, truncate, `replayed`), `:293` (`corroborate`: class → confirmed/failed/n/a), `:109` (`_has_dot_segments`) + `:340` (`_requests_get` preserves dot segments), `:73-85` (`_redact`); validator severity overrides the hunter's guess (`engine/engine.py:414-415`). Reuse the "fact-oracle before redaction" and "independent validator sets severity" principles.

4. **Coverage closure ledger: every discovered work item needs a verdict, gaps become caveats.**
   `engine/closure.py:29` (`COVERED` = clean/finding/not_applicable/out_of_scope; blocked is a gap), `:43` (`expected_coverage`), `:49` (`coverage_gaps`), `:75` (`coverage_complete`), `:79` (`evaluate`), `:92` (`render_caveats` — "not tested — do not read as passing"). Reuse for qat-forge: an absence of findings may not be reported as clean when coverage is incomplete.

5. **Citation-grounded disclosed-report pattern corpus + verification tooling.**
   `research/reports/classify_reports.py:26` (`RULES`), `:98` (`COMPILED`), `:105` (`classify_one`), `:133` (`signal`), `:138` (`main`); `research/reports/verify_citations.py:40` (`citations`), `:51` (`cached_title`), `:63` (`main`); `research/reports/report_coverage.py:30` (`already_cited_ids`), `:60` (`main`); data: 49 files in `docs/disclosed-reports/`, `cbh/data/skill_index.json`; claim of 633 individually cited patterns (`README.md:5`). Reuse the pattern→class→citation dataset as an evidence-grounded taxonomy for finding classification (with attribution).

6. **`cbh triage` false-positive filter: scope negation, strong/weak disavowal, signal words.**
   `cbh/cli.py:726` (`_signal_hit`), `:742` (`_strong_disavowal`), `:758` (`_weak_disavowal`), `:768` (`_q3_scope_negated`), `:779` (`cmd_triage`); tests `tests/test_triage.py`, `tests/test_triage_whole_words.py`. It rejects report text that disclaims impact or places the root cause out of scope. Reuse as a pre-report lint for LLM-drafted findings.

7. **Surface → class → skill dispatch ("arsenal map"), deterministic first.**
   `engine/skill_map.py:157` (`skills_for`), `:176` (`tech_skills`), `:207` (`probe_for`: ready-to-run curl starter), `:135` (`_present`), `:220` (`dispatch_wapt_skills`), `:235` (`main`); `cbh/cli.py:592` (`classify_url`), `:487` (`build_manifest`, ranked hosts), `:314` (`cmd_recon`), `:1177` (`cmd_surface`); `engine/engine.py:54` (`Engine`: deterministic map default; `--hunt` opt-in with read-only agents by default). Reuse: route a target surface to the right hypothesis playbook with a bounded starter probe.

8. **Report rendering + evidence hygiene (+ machine-checkable manifest).**
   `cbh/cli.py:827` (`_mask_report_fences`), `:850` (`parse_finding_metadata`), `:897` (`render_report`), `:1002` (`cmd_report`); `skills/report-writing/SKILL.md` (impact-first templates, CVSS, title/impact formulas); `skills/evidence-hygiene/SKILL.md` (cookie/PII/HAR redaction protocol); `docs/recon-manifest.schema.json` (manifest contract) and `docs/recon-manifest.md`. Reuse for qat-forge's finding report template and redaction checklist.

**Also useful:** leak-proof aggregate metrics — `engine/attack_metrics.py:63` (`_generic` allowlist), `:127` (`update`), `:181` (`rank`); canary/OOB callback ledger — `engine/memory.py:311` (`record_plant`), `:343` (`correlate_callbacks`), `:388` (`pending_plants`); recon diff — `engine/diff.py:84` (`diff_manifests`), `:145` (`has_signal`); HackerOne MCP — `mcp/hackerone/server.py`; eval harness — `eval/run_eval.py`; skill index generation — `scripts/gen_skill_index.py`, `scripts/lint_skills.py`.

## Integration plan — qat-forge

- **D1 — gate engine.** Implement `qat-forge::triage::gate` with Q1–Q7 as data: each answer `{question: u8, passed: bool, evidence: EvidenceRef, note}`; hard fail on Q1/Q2/Q3/Q7. Encode the two-account rule (access-control High/Critical requires victim-account read/write proof) and the "layer-ordering trap" (probe auth with the simplest well-formed body, not malformed input). Add the 4 pre-submission gates and CVSS table as config, not prose.
- **D2 — scope gate.** Port `Scope` semantics exactly: normalize host (`_to_alabel`, lowercase), strip rule notes, deny wins, wildcard→regex, CIDR, regex; `reject_reason` used before any network/replay. Persist the scope rule hash with each finding; default-deny when the scope file is absent.
- **D3 — verifier.** For qat-forge, generalize `_oracle`/`corroborate` from HTTP classes to sanitizer/crash classes: compute facts from the *unredacted* replay output (fault class, top frames, reproduced/harness phase), store only the redacted excerpt + facts booleans. An independent `validate` step must set severity/verdict, not the finder. Never replay a non-idempotent request automatically.
- **D4 — closure.** Add `CoverageLedger` to qat-forge reports: every discovered target×class (or function×hypothesis) needs a `clean|finding|not_applicable|out_of_scope|blocked` verdict; generate the "Not tested" caveat section from the ledger; `clean` is false if any gap exists.
- **D5 — pattern taxonomy.** Adopt the disclosed-report corpus as a citation-bearing taxonomy for web-class findings (optional module in qat-strike); keep `pattern_id → source URL → class` triples and require a citation before emitting a pattern. Attribution: content is CC-BY-4.0 — keep author/license.
- **D6 — report lint.** Add a `report_lint` pass: run `_signal_hit` / disavowal / scope-negation checks on drafted text and reject if the prose disclaims exploitability or points at an out-of-scope asset; require the report metadata block (`parse_finding_metadata`) and redaction checklist before packaging.
- **D7 — eval.** Use the `eval/` harness + fixture cases as a template for qat-forge validation unit tests (true/false-positive corpora, expected severities, scope-rule cases).

## License / notes

- **Dual license** (`NOTICE`): code under **MIT** (`LICENSE`), documentation/skill content under **CC BY 4.0** (`LICENSE-CONTENT`). Content reuse requires attribution (author: Sachin Sharma) and license notice; code reuse requires the MIT notice. Never strip `LICENSE-CONTENT` from skill text reused in QAT.
- Skill recipes reference external offensive tooling (Burp, subfinder, httpx, katana, gau…). The repo does not redistribute upstream community skills (`NOTICE`); they are installed separately. qat-forge should not import web-offence recipes; take the validation/evidence layer.
- README contains sponsor/affiliate material; ignore for engineering. Tests are the best source of behavior contracts.
