# Good first issues

**Fifteen scoped starter tasks for external contributors.**  
Maintainer: Yousof Al-Ali Al-Malkawi · STEADYWRK · [`https://qat.steadywrk.app`](https://qat.steadywrk.app)

These are ready for the maintainer to publish as GitHub issues. Each one names the files, the acceptance test, and the track. Comment on the issue before you start.

Already open and still good on-ramps: [#2 tampered signature vector](https://github.com/Yousofalali/qat/issues/2), [#3 Arabic PRIVACY translation](https://github.com/Yousofalali/qat/issues/3), [#4 MCP registry manifest](https://github.com/Yousofalali/qat/issues/4), [#7 ProofBench entry](https://github.com/Yousofalali/qat/issues/7).

Setup: [CONTRIBUTING.md](../CONTRIBUTING.md). Tracks: policy rule · framework adapter · red-team bypass.

Labels to apply when publishing: `good first issue`, plus `enhancement`, `vector`, `docs`, or `help wanted` as noted.

---

## 1. MCP server — add a read-only `qat_controls` tool

- **Track:** framework / MCP adapter
- **Why:** agents can already verify a proof; they cannot yet ask which quoted controls that proof bears on.
- **Files:** `mcp/qat_mcp_server.py`, `mcp/README.md`
- **Do:** expose `qat controls --proof FILE --json` as a read-only tool. Require a proof path. Do not add write tools.
- **Accept:** `tools/list` includes `qat_controls`; a call against `docs/wasm/sample.qat-proof` returns JSON; a missing path fails closed; README lists the tool.
- **Labels:** `good first issue`, `enhancement`

## 2. Claude Code — wrap fixture and regression test

- **Track:** framework / MCP adapter
- **Why:** `qat wrap` already rewrites Claude Code configs; a dedicated fixture makes regressions obvious.
- **Files:** `crates/qat-cli/src/wrap.rs` tests, `docs/WRAP.md`
- **Do:** add a temp-home fixture for `~/.claude.json` user `mcpServers` and a project `.mcp.json`. Assert wrap inserts `qat proxy` and `--undo` restores the original bytes.
- **Accept:** `cargo test -p qat-cli wrap --locked` covers both files; HTTP entries stay unchanged.
- **Labels:** `good first issue`, `enhancement`

## 3. Cursor — project `.cursor/mcp.json` wrap round-trip

- **Track:** framework / MCP adapter
- **Why:** Cursor is a primary agent runtime; wrap already knows the path, and the round-trip needs a locked test.
- **Files:** `crates/qat-cli/src/wrap.rs`, `docs/WRAP.md`
- **Do:** fixture with two stdio servers and one `url` server. Wrap only stdio. Undo restores comments-free JSON and the backup keeps original bytes.
- **Accept:** test fails if the `url` server is rewritten; `--client cursor` ignores other clients.
- **Labels:** `good first issue`, `enhancement`

## 4. Cline — teach `qat wrap` the Cline MCP config

- **Track:** framework / MCP adapter
- **Why:** Cline is widely used and is **not** in the wrap client list today.
- **Files:** `crates/qat-cli/src/wrap.rs`, `docs/WRAP.md`, `crates/qat-cli/src/lib.rs` help text
- **Do:** discover the vendor-documented Cline MCP config, rewrite stdio servers through `qat proxy`, record the backup, support `--client cline` and `--undo`.
- **Accept:** `--list` shows a Cline stdio server in a temp home; wrap + undo round-trip; remote entries skipped; WRAP.md names the path that was implemented.
- **Labels:** `good first issue`, `help wanted`

## 5. Windsurf — teach `qat wrap` `mcp_config.json`

- **Track:** framework / MCP adapter
- **Why:** `docs/WRAP.md` currently lists Windsurf / Devin `mcp_config.json` as left unchanged. `mcp/configure.py` already prints a Windsurf snippet.
- **Files:** `crates/qat-cli/src/wrap.rs`, `docs/WRAP.md`
- **Do:** wrap Windsurf stdio servers the same way Cursor is wrapped. Keep `--undo`.
- **Accept:** `--list` / wrap / undo tests with a temp config; WRAP.md moves Windsurf from "left unchanged" to the rewritten table.
- **Labels:** `good first issue`, `help wanted`

## 6. LangGraph — sealed proof example

- **Track:** framework / MCP adapter
- **Why:** the LangGraph handler can already `seal()` when `proof_out` is set; there is no tiny end-to-end example.
- **Files:** `packaging/integrations/langgraph_qat.py`, `packaging/integrations/README.md`, `packaging/integrations/test_integrations.py`
- **Do:** document and test `QatFlightCallbackHandler(proof_out=...)` plus `seal()` against a built `qat` binary. Skip the signed path when no binary is present, matching the existing signed-proof test.
- **Accept:** README shows the seal commands; test writes a proof and `qat proof verify` exits 0 when `QAT_BIN` is set.
- **Labels:** `good first issue`, `enhancement`

## 7. CrewAI — record tool start and end

- **Track:** framework / MCP adapter
- **Why:** `QatCrewCallback` records steps and tasks, not per-tool hashes.
- **Files:** `packaging/integrations/crewai_qat.py`, `packaging/integrations/test_integrations.py`, `packaging/integrations/README.md`
- **Do:** add optional `tool_start` / `tool_end` helpers that write the same hash/byte fields as the LangGraph adapter. Do not import CrewAI.
- **Accept:** stdlib tests show two JSONL events with `input_sha256` / `output_sha256`; existing step/task tests still pass.
- **Labels:** `good first issue`, `enhancement`

## 8. OpenAI Agents SDK — async tool guard

- **Track:** framework / MCP adapter
- **Why:** `with_qat_guard` is sync-only. Async `@function_tool` handlers are common and currently unguarded by this adapter.
- **Files:** `packaging/integrations/openai_agents_qat.py`, `packaging/integrations/test_integrations.py`, `packaging/integrations/README.md`
- **Do:** if the wrapped function is async, await it only after `allow`. `deny` / `review` / missing `qat` still fail closed.
- **Accept:** async allow runs; async deny raises `QatPolicyDenied` and does not run the body; README states the async contract.
- **Labels:** `good first issue`, `enhancement`

## 9. Rust — standalone offline receipt verifier example

- **Track:** independent verifier
- **Why:** `qat-evidence-verify` already detects formats; newcomers need a 20-line example that verifies a `.qat-proof` with no extra services.
- **Files:** `crates/qat-evidence-verify/`, `docs/QAT_PROOF_SPEC.md`
- **Do:** add `examples/verify_proof.rs` (or a documented `cargo run` path) that reads a proof path, prints the verdict, and exits non-zero on tamper. Use `docs/wasm/sample.qat-proof` and `docs/wasm/sample-tampered.qat-proof`.
- **Accept:** clean sample exits 0; tampered sample exits non-zero; example does not start a network listener.
- **Labels:** `good first issue`, `enhancement`

## 10. Go — offline `.qat-proof` verifier

- **Track:** independent verifier
- **Why:** a second language is the strongest check on the Sijill spec.
- **Files:** new `verifiers/go/` (or `contrib/go-verify/`), `docs/QAT_PROOF_SPEC.md`, `standards/conformance/`
- **Do:** verify format, hashes, Ed25519 signatures, and parent links from the spec. Do not import or shell out to the Rust verifier for the verdict.
- **Accept:** clean sample verifies; tampered sample fails; README lists spec sections implemented and gaps. Conformance vectors are the stretch goal.
- **Labels:** `good first issue`, `help wanted`

## 11. TypeScript — offline `.qat-proof` verifier

- **Track:** independent verifier
- **Why:** browser and Node users should check a receipt without installing Rust.
- **Files:** new `verifiers/ts/`, `docs/wasm/sample.qat-proof`, `docs/QAT_PROOF_SPEC.md`
- **Do:** Node 18+ verifier using WebCrypto or tweetnacl-equivalent **only if** the licence is recorded. Prefer Node `crypto` Ed25519. No network.
- **Accept:** `node verifiers/ts/verify.mjs docs/wasm/sample.qat-proof` exits 0; tampered sample exits non-zero; README states it is independent of `qat_verify.wasm`.
- **Labels:** `good first issue`, `help wanted`

## 12. Python — offline `.qat-proof` verifier

- **Track:** independent verifier
- **Why:** `standards/conformance/conformance.py` drives the WASM verifier. A pure-Python verifier is a separate implementation.
- **Files:** new `verifiers/python/verify_proof.py`, spec, sample proofs
- **Do:** stdlib plus a recorded Ed25519 dependency, or document why a dependency is required. Recompute record hashes and signatures from the spec.
- **Accept:** clean accept, tampered reject, no call to `qat` or `qat_verify.wasm` on the success path.
- **Labels:** `good first issue`, `help wanted`

## 13. Compliance pack — Jordan / Saudi / UAE PDPL rows

- **Track:** compliance pack
- **Why:** [docs/CONTROL_MAPPING.md](CONTROL_MAPPING.md) says those PDPL texts are named on the enterprise page and are **not** in `standards/controls/mapping.json` yet.
- **Files:** `standards/controls/mapping.json`, `docs/CONTROL_MAPPING.md`
- **Do:** quote official provisions, record source URL, retrieval date, and file hash. Ceiling stays `supports_in_part`. No certification claim.
- **Accept:** `qat controls --proof docs/wasm/sample.qat-proof --json` includes the new framework ids; mapping tests still pass; CONTROL_MAPPING.md lists the new rows and their limits.
- **Labels:** `good first issue`, `docs`

## 14. Compliance pack — ISO/IEC 42001 logging rows

- **Track:** compliance pack
- **Why:** operators ask for an AI management-system mapping; QAT can only show what a proof supports.
- **Files:** `standards/controls/mapping.json`, `docs/CONTROL_MAPPING.md`
- **Do:** add quoted ISO/IEC 42001 clauses that a tool-call proof can bear on (logging, traceability). Mark everything else `does_not_address`.
- **Accept:** new framework id in the mapping; disclaimer unchanged; no "certified" or "compliant" wording.
- **Labels:** `good first issue`, `docs`

## 15. Red-team — T0 `tool_poisoning` review flag plus fixture

- **Track:** runtime policy rule + red-team bypass
- **Why:** poisoned tool descriptions are a current agent attack class. T0 has no reserved flag for that declaration today.
- **Files:** `crates/qat-brain/src/lib.rs`, `crates/qat-brain/README.md`, optional fixture pair
- **Do:** add `tool_poisoning` to `ATTRIBUTE_REVIEW_FLAGS`, extend the reserved-flag unit test, document the flag. Follow the template in CONTRIBUTING.md.
- **Accept:** `cargo test -p qat-brain --locked` passes; a request that previously allowed now returns `review` with `attributes.tool_poisoning` in the reasons; Hall of Proof eligible after merge.
- **Labels:** `good first issue`, `vector`

---

## Publish checklist for the maintainer

Copy each section into a GitHub issue. Keep the acceptance test in the body. Link this file from the issue. Do not paste secrets or live exploit details.

Starter command for every issue: the setup block in [CONTRIBUTING.md](../CONTRIBUTING.md).
