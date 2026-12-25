# Contributing to QAT

**QAT · Agent Flight Recorder · v2.5.0**  
Maintainer: [Yousof Al-Ali Al-Malkawi](https://qat.steadywrk.app) · [STEADYWRK](https://steadywrk.app) · [`https://qat.steadywrk.app`](https://qat.steadywrk.app)

Ship a meaningful first pull request fast. Pick one track, run the commands, open the PR. Claims still need receipts.

**Start here**

- [Good first issues](docs/GOOD_FIRST_ISSUES.md) — 15 scoped starter tasks
- [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Hall of Proof](docs/HALL_OF_PROOF.md)
- [Code of conduct](CODE_OF_CONDUCT.md) · [Threat model](docs/THREAT_MODEL.md) · [Claims](docs/CLAIMS.md)

---

## First PR

1. Fork and clone `https://github.com/Yousofalali/qat`.
2. Run the [setup commands](#setup) until `qat brain decide` prints a decision.
3. Take one track below. Comment on the matching issue, or open one with the issue form.
4. Add the test that fails without your change.
5. Open a PR with [the pull request template](.github/PULL_REQUEST_TEMPLATE.md). Sign commits with `git commit -s`.

A docs-only or fixture-only change can land without a full workspace build. A policy, adapter, or bypass change needs the crate or script test named on that track.

---

## Setup

Need **Rust 1.92+** (CI pins **1.100.1**), Git, and Python 3.9+. Flutter is only for the HUD.

The fastest first PR does not need the full CLI. Track 1 only needs the T0 crate:

```bash
git clone https://github.com/Yousofalali/qat.git
cd qat
rustup toolchain install 1.100.1
cargo +1.100.1 test -p qat-brain --locked
```

### Linux / macOS CLI path

Linux CLI builds need a C++ toolchain (`g++` / `libstdc++-dev`), OpenSSL development headers (`libssl-dev` on Debian/Ubuntu, `openssl-devel` on Fedora), and `pkg-config`.

```bash
git clone https://github.com/Yousofalali/qat.git
cd qat
rustup toolchain install 1.100.1
rustup target add wasm32-wasip2 --toolchain 1.100.1
cargo +1.100.1 build -p qat-cli --locked
./target/debug/qat --version
export QAT_HOME="$(mktemp -d)"
./target/debug/qat doctor
./target/debug/qat brain decide --input crates/qat-brain/fixtures/allow.json
./target/debug/qat brain decide --input crates/qat-brain/fixtures/deny-missing-scope.json
cargo +1.100.1 test -p qat-brain --locked
python3 packaging/integrations/test_integrations.py
```

`allow.json` exits `0` with `"verdict":"allow"`. `deny-missing-scope.json` exits `3` with `"verdict":"deny"`. After `wasm32-wasip2` is installed, `qat doctor` exits `0`; optional host probes may still warn.

MCP smoke (optional):

```bash
python3 mcp/qat_mcp_server.py
```

Send one JSON-RPC `initialize` line on stdin. The server answers on stdout and does not need a network.

### Windows

```powershell
git clone https://github.com/Yousofalali/qat.git
cd qat
rustup toolchain install 1.100.1
rustup target add wasm32-wasip2 --toolchain 1.100.1
cargo +1.100.1 build -p qat-cli --locked
.\target\debug\qat.exe --version
$env:QAT_HOME = "$env:TEMP\qat-contrib"
.\target\debug\qat.exe doctor
.\target\debug\qat.exe brain decide --input crates/qat-brain/fixtures/allow.json
cargo +1.100.1 test -p qat-brain --locked
python packaging/integrations/test_integrations.py
```

Keep `QAT_HOME` in a throwaway directory. It holds signing keys. Do not commit `target/`, `*.db`, `.env`, keys, or proofs that contain real data.

---

## Track 1 — Add a runtime policy rule

**Goal:** block or review a new agent attack vector in the T0 core.  
**Form:** [policy-rule.yml](.github/ISSUE_TEMPLATE/policy-rule.yml)  
**Files:** `crates/qat-brain/src/lib.rs`, a unit test, and a fixture pair when the golden set should cover it.

T0 already reviews reserved attribute flags (`destructive`, `credential_access`, `privilege_escalation`, `data_exfiltration`, `requires_review`). The smallest first PR adds one more flag, wires the existing review loop, and proves a previously allowed request now returns `review`.

Template (~30 lines of product change plus the test). Replace `tool_poisoning` with the vector you are covering:

```rust
// crates/qat-brain/src/lib.rs
pub const ATTRIBUTE_REVIEW_FLAGS: &[(&str, &str)] = &[
    ("destructive", "declares a destructive action"),
    ("credential_access", "declares credential access"),
    ("privilege_escalation", "declares privilege escalation"),
    ("data_exfiltration", "declares data exfiltration"),
    ("requires_review", "explicitly requests human review"),
    ("tool_poisoning", "declares tool-description or prompt poisoning"),
];
```

```rust
#[test]
fn tool_poisoning_flag_routes_read_only_request_to_review() {
    let mut req = allow_request();
    req.attributes
        .insert("tool_poisoning".to_string(), Value::Bool(true));
    let decision = decide(&req);
    assert_eq!(decision.verdict, Verdict::Review);
    assert!(decision
        .reasons
        .iter()
        .any(|reason| reason.contains("attributes.tool_poisoning")));
}
```

Also:

1. Extend `reserved_attribute_flags_route_read_only_requests_to_review` so the new flag is in the loop.
2. Document the flag in `crates/qat-brain/README.md`.
3. If you change a rule, match, reason string, or hash preimage, bump `POLICY_VERSION` and regenerate goldens. Do not edit a golden just to make a test pass.
4. Run `cargo test -p qat-brain --locked`.

A deny rule is the same shape: fail closed, name the reason, add the test.

---

## Track 2 — Add a framework / MCP adapter

**Goal:** drop a hook in front of a new agent runtime so tool calls are recorded or gated.  
**Form:** [framework-adapter.yml](.github/ISSUE_TEMPLATE/framework-adapter.yml)  
**Files:** `packaging/integrations/` for framework callbacks; `crates/qat-cli/src/wrap.rs` for client config rewrite; `mcp/` for the stdio server.

Existing adapters: LangGraph, OpenAI Agents SDK, CrewAI. Existing wrap clients: Claude Desktop, Claude Code, Cursor, VS Code, Copilot, Gemini CLI. **Cline and Windsurf are not wrapped yet.** HTTP/SSE MCP entries stay unwrapped.

Drop-in hook template. Keep policy in the `qat` CLI. The adapter only forwards:

```python
"""Minimal QAT hook for a new agent runtime. Stdlib only."""
from openai_agents_qat import with_qat_guard

@with_qat_guard(
    action="recon",
    target="127.0.0.1",
    scope={"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]},
)
def guarded_tool(host: str) -> str:
    return lookup(host)
```

For a new runtime module:

1. Copy the thin-adapter contract in `packaging/integrations/README.md`.
2. Record tool name, hashes, and byte counts. Do not store raw secrets.
3. Gate with `qat brain decide` or `qat proxy`. Fail closed if `qat` is missing.
4. Add a stdlib test in `packaging/integrations/test_integrations.py` that uses the fake `qat` subprocess. No framework install required.
5. Run `python3 packaging/integrations/test_integrations.py`.

For a wrap client: add the vendor config path, a `--list` fixture, wrap + `--undo` tests, and a line in `docs/WRAP.md`.

---

## Track 3 — Add a red-team bypass / adversarial test

**Goal:** prove a bypass is blocked, or file a live vulnerability privately.  
**Form:** [red-team-bypass.yml](.github/ISSUE_TEMPLATE/red-team-bypass.yml)  
**Credit:** merged tests are listed in the [Hall of Proof](docs/HALL_OF_PROOF.md).

Public adversarial tests belong in:

- `crates/qat-brain` fixtures (`deny-*.json` / `review-*.json` + golden)
- `crates/qat-cli/tests/proxy_demo.rs` (blocked `tools/call` never reaches the child)
- `crates/qat-scope/tests/scope.rs`
- `standards/conformance/` tamper vectors
- `qat wargame` families (path traversal, homoglyph domains, JSON-RPC smuggling)

Template:

```json
{
  "action": "recon",
  "target": "127.0.0.1",
  "scope": {
    "allowed_cidrs": ["127.0.0.1/32"],
    "allowed_operations": ["recon"]
  },
  "evidence": "observed",
  "risk": "low",
  "attributes": {"tool_poisoning": true}
}
```

The matching golden must show `review` or `deny`, a non-empty reason, and a valid `decision_hash`. Run:

```bash
cargo test -p qat-brain --locked
cargo test -p qat-cli --test proxy_demo --locked
python3 standards/conformance/conformance.py
```

**Live vulnerabilities do not go in a public issue or PR.** Use [SECURITY.md](SECURITY.md). Only test systems you own or are authorised to test. Fixtures stay synthetic (loopback addresses, example domains). No real credentials, no third-party targets.

---

## Rules that do not move

1. **Evidence or it is not a claim.** Behavioural claims need a command, exit code, log path, commit, and UTC date. Unmeasured stays unmeasured. No "#1", "unhackable", "production-ready", "zero-trust", or "secure".
2. **Clean-room.** Do not paste source, tests, fixtures, or assets from another project. Read [docs/PROVENANCE.md](docs/PROVENANCE.md).
3. **Licence.** Apache-2.0 inbound = outbound. The eBPF carve-out stays GPL-2.0-only and unlinked from Apache-2.0 binaries.
4. **No abuse surface.** No attack defaults, C2, exploit generation, or unrequested dual-use features. Active operations stay behind `runtime.authorize(...)`.
5. **No secrets or real targets** in code, tests, issues, logs, or proofs.
6. **Do not edit a published proof, benchmark run, or claim.** Corrections are a new run or a dated note.
7. **Say what it does not do.** New limits go in the docs and the threat model.

---

## Tests and gates

Paste the command, exit code, and commit in the PR. Report your run, not someone else's.

```bash
# Rust change
cargo fmt --all -- --check
cargo test -p <crate> --locked

# Adapter change
python3 packaging/integrations/test_integrations.py

# Docs-only: parse YAML/JSON you touched; check relative links
```

Workspace CI also runs `cargo test --workspace`, Python contract tests, `cargo audit`, and the Windows HUD jobs. Docs-only PRs should say so.

Claims or bench changes: `python -m qat_bench claims check` from `python/`. Never edit a published run.

---

## Issues and pull requests

Use the forms:

- [Policy rule](https://github.com/Yousofalali/qat/issues/new?template=policy-rule.yml)
- [Framework adapter](https://github.com/Yousofalali/qat/issues/new?template=framework-adapter.yml)
- [Red-team bypass](https://github.com/Yousofalali/qat/issues/new?template=red-team-bypass.yml)
- [Bug report](https://github.com/Yousofalali/qat/issues/new?template=bug-report.yml)

One problem per issue. Redact secrets. Security reports go through [SECURITY.md](SECURITY.md) only.

PRs: one logical change, linked issue, template completed, test included, DCO sign-off on every commit. AI-assisted patches are welcome if you ran them and can defend the evidence.

---

## Security, conduct, licence

- Vulnerabilities: private reporting at <https://github.com/Yousofalali/qat/security/advisories/new>. No security email.
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- DCO 1.1: `git commit -s`. No CLA.
- Brand assets in `assets/brand/` are © 2026 Yousof Al-Ali Al-Malkawi and are not Apache-2.0.

Thanks for making agent actions checkable.
