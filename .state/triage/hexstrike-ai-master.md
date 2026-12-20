# hexstrike-ai-master — Strike triage

**Paths below:** relative to `raw/hexstrike-ai-master/hexstrike-ai-master/`; the two Python entrypoints are at that root.

**Verdict:** a useful MIT reference for MCP tool exposure, target profiling and tool/parameter selection, but **not safe to expose as shipped**: no authentication, raw shell command execution, and a Flask server that binds `0.0.0.0`. Treat it as an adapter/catalogue source behind a QAT-owned gate and sandbox.

- **Purpose:** AI-powered MCP cybersecurity automation server; two Python scripts present 150+ security tools and 12+ autonomous agents over FastMCP plus a Flask API (`README.md:5-20,47-90`). Measured in the snapshot: 151 `@mcp.tool()` decorators in `hexstrike_mcp.py`, 156 Flask routes (90 under `/api/tools/`) in `hexstrike_server.py`.
- **Languages/build:** Python 3.8+; Flask, FastMCP, requests, Selenium, mitmproxy, aiohttp, psutil (`requirements.txt:12-32`). Install with `pip install -r requirements.txt`, then run `hexstrike_server.py` and `hexstrike_mcp.py` with Python 3 (`README.md:194-200,682-685`). Two large single-file modules; no test suite or package layout.
- **License:** MIT (`LICENSE:1-3`); dependency licenses still need a normal third-party notice review.

## Top 8 reusable components / models / protocols

1. **FastMCP façade + REST client** — `hexstrike_mcp.py:147-256` defines `HexStrikeClient` with `safe_get`/`safe_post` and health probing/retry; `:267-324` constructs FastMCP and the first typed tool (`nmap_scan`), with 151 decorated wrappers total mapping JSON arguments to `/api/tools/*`. This is a ready-to-study `McpTool → ToolRequest → ToolResult` contract; port its parameter vocabulary, not its connection model.
2. **Flask tool server (156 routes) and generic command endpoint** — `hexstrike_server.py:9023-9137` exposes `/health` and `/api/command`; `:10328-10375` is the typical `/api/tools/nmap` pattern building a command string and calling recovery. QAT can use the route catalogue as a tool-name/argument reference, but `/api/command` and arbitrary `additional_args` must never be exposed to an agent.
3. **`TargetProfile` / `AttackStep` / `AttackChain` models** — `hexstrike_server.py:445-570` defines `TargetType`, `TechnologyStack`, a target profile (IPs, ports, services, tech, endpoints, score) and a sequential attack-chain model with per-step expected outcome, probability, time and dependencies. Useful seed for a `ReconSnapshot` and a planner's candidate `AttackPath`; probabilities are static heuristic products (`:538-549`), not validated evidence.
4. **`IntelligentDecisionEngine`** — `hexstrike_server.py:572-581` loads tool-effectiveness, technology-signature and attack-pattern tables; `:811`, `:971`, `:1003`, `:1462` implement target analysis, tool selection, parameter optimization and chain creation; HTTP wrappers at `:9540-9631`. Port the lookup tables and phase ordering into QAT's advisory `ToolSelector`; always re-authorize the selected tool and arguments.
5. **Execution runtime: `EnhancedCommandExecutor` + `AdvancedCache` + process tracking** — `hexstrike_server.py:6783-6940` runs a process with stdout/stderr threads, a timeout and a registered PID; `:8636-8662` wraps execution with cache and success tracking; `:5085-5138` implements TTL/LRU caching. Reuse the result-shape and cache-key ideas; replace `shell=True` / string command assembly with QAT's argv-based runner and per-call sandbox.
6. **Typed error classification and recovery policy** — `hexstrike_server.py:1558-1606` defines `ErrorType`, `RecoveryAction`, `ErrorContext`, `RecoveryStrategy`, `IntelligentErrorHandler`; `:8664-8878` implements bounded retry/parameter-adjust/tool-switch attempts. Useful `RetryPolicy`/`FailureClass` model for QAT, but every retry or tool switch must re-enter scope/RoE/approval; never let a recovery action broaden target or arguments.
7. **HTTP testing + browser harness** — `hexstrike_server.py:13281-13388` has an `HTTPTestingFramework` with request/response history, match/replace rules and an optional host scope; `:13623` starts a `BrowserAgent`. Good inventory of HTTP testing operations and history record fields; its scope check is optional/auxiliary, so QAT's gate, DNS pinning and recording proxy must wrap it.
8. **Vulnerability intelligence/correlation** — `hexstrike_server.py:5750`, `:5955`, `:6159`, `:6397` implement `CVEIntelligenceManager` (latest-CVE fetch, exploitability analysis, exploit search); `:8510-8635` implements `VulnerabilityCorrelator` for software→attack-chain suggestions. Reuse as an external-intel adapter behind allowlisted outbound access; label output as untrusted reference data and require QAT's verifier before finding promotion.

## Honest caveats / gaps

- **Auth/isolation:** no auth middleware was found in the Flask app; `app.run(host="0.0.0.0", port=API_PORT, ...)` at `hexstrike_server.py:17289` ignores the loopback default set at `:98-99`. Never publish this port.
- **Command injection by design:** the generic endpoint executes arbitrary commands, `EnhancedCommandExecutor` uses `subprocess.Popen(..., shell=True)` (`:6876-6883`), and endpoints interpolate target/args into command strings (e.g. `:10344-10352`). `additional_args` is unstructured. Treat every endpoint as an untrusted shell surface.
- Recovery can automatically switch tools, adjust parameters and retry (`:8664-8878`); QAT must record each attempt as a separate gated call, not hide it inside one "success".
- No central RoE/scope policy; target profiling and success probabilities are heuristics. Do not report a finding as verified on Hexstrike's word alone.

## Integration into qat-strike (scope-gated)

- Run, if needed, as an **unprivileged sidecar** in an isolated container with loopback-only networking, no host/Docker socket, no raw command endpoint exposure, and QAT's recording proxy/egress policy in front. Keep the MIT notice and pin the source revision.
- Expose only a curated read/recon subset through a QAT adapter (e.g. target analysis, specific scanning tools) and deny `/api/command`, `/api/files/*`, payload/exploit generators and arbitrary process-control routes. Replace string args with validated structured argv templates.
- Before each invocation require an `Admission`: signed engagement grant → scope (including resolved IP) → RoE/caps → approval if active → timeout/sandbox → evidence. Re-check on redirects/retries.
- Use `TargetProfile`, technology signatures and phase ordering as **advisory planner hints**; store the heuristic score separately from observed facts. Raw output goes into an immutable evidence blob with SHA-256; parsed values remain `inferred` until independently verified.
- Prefer clean-room Rust adapters for the small models; use the Python sidecar only where a tool wrapper truly adds value. Never expose the MCP server's 151-tool surface unfiltered to a QAT agent.
