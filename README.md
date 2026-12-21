<p align="center">
  <img src="assets/brand/qat-mark-512.png" width="96" alt="QAT Shield emblem" />
</p>

<h1 align="center">QAT Shield</h1>

<p align="center"><strong>قَطّ · runtime kill-switch and SHA-256 receipt chain for AI agents and MCP servers</strong></p>

<p align="center">
  QAT Shield sits on the stdio MCP <code>tools/call</code> path, denies destructive and out-of-scope calls before they reach the child server, and writes a signed receipt chain whose SHA-256 digests anyone can recompute offline.<br />
  One Rust binary. No model. No vendor cloud. Change one covered byte and verification fails at that record.
</p>

<p align="center">
  <a href="https://qat.steadywrk.app">qat.steadywrk.app</a> ·
  <a href="docs/index.html">decision playground</a> ·
  <a href="docs/verify.html">offline verifier</a> ·
  <a href="docs/enterprise.html">enterprise brief</a> ·
  <a href="#quickstart">quickstart</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: Apache-2.0 (core)" src="https://img.shields.io/badge/licence-Apache--2.0%20(core)-blue?style=flat-square" /></a>
  <a href="https://github.com/Yousofalali/qat/releases/tag/v2.4.0"><img alt="Release v2.4.0" src="https://img.shields.io/badge/release-v2.4.0-0B7285?style=flat-square" /></a>
  <a href="https://doi.org/10.5281/zenodo.25463794"><img alt="DOI 10.5281/zenodo.25463794" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25463794.svg" /></a>
</p>

**Install:** Linux/macOS `curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash` · Windows `irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex` · source `git clone https://github.com/Yousofalali/qat && cd qat && cargo build --release -p qat-cli --locked`. Details: [docs/INSTALL.md](docs/INSTALL.md).

<!-- Structured data for crawlers. GitHub strips script tags in the rendered README; the JSON remains in the raw file. -->
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": "https://steadywrk.app/#organization",
      "name": "SteadyWrk",
      "url": "https://steadywrk.app/",
      "founder": { "@id": "https://steadywrk.app/yousof#person" },
      "sameAs": ["https://github.com/Yousofalali"]
    },
    {
      "@type": "Person",
      "@id": "https://steadywrk.app/yousof#person",
      "name": "Yousof Al-Ali Al-Malkawi",
      "url": "https://steadywrk.app/yousof",
      "worksFor": { "@id": "https://steadywrk.app/#organization" }
    },
    {
      "@type": "SoftwareSourceCode",
      "@id": "https://github.com/Yousofalali/qat#software",
      "name": "QAT Shield",
      "description": "Runtime kill-switch and tamper-evident SHA-256 receipt chain for AI agents and MCP servers. Denied tools/call never reaches the child. Proofs verify offline.",
      "codeRepository": "https://github.com/Yousofalali/qat",
      "url": "https://qat.steadywrk.app",
      "programmingLanguage": "Rust",
      "license": "https://www.apache.org/licenses/LICENSE-2.0",
      "version": "2.4.0",
      "author": { "@id": "https://steadywrk.app/yousof#person" },
      "publisher": { "@id": "https://steadywrk.app/#organization" }
    }
  ]
}
</script>

---

## What it does

An agent (or any MCP client) sends `tools/call`. `qat proxy --auto-scope` evaluates the call with the deterministic T0 core. A deny returns JSON-RPC `-32001` and the child never sees the request. Every decision is an `observed` ledger node: BLAKE3 id, SHA-256 of the canonical preimage, Ed25519 signature, `prev_hash` link. Exit writes a `.qat-proof`. `qat proof verify` recomputes the chain with no server and no account.

```mermaid
flowchart LR
  A["Agent / MCP client<br/>tools/call"] --> B["QAT Shield<br/>qat proxy --auto-scope"]
  B -->|"allow"| C["MCP server<br/>child process"]
  B -->|"deny · JSON-RPC -32001"| D["Call never forwarded"]
  B --> E["SHA-256 receipt chain<br/>BLAKE3 id · SHA-256 · Ed25519 · prev_hash"]
  E --> F[".qat-proof"]
  F --> G["Independent offline verifier<br/>qat proof verify · docs/verify.html"]
```

The gate covers mediated stdio MCP calls only. A tool that never passes through QAT is outside the record. Use a VM or container when you need hard isolation. Full limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Quickstart

Linux x64, from a clone of this repository. The transcript below is the run executed on 2026-12-21 UTC against `qat 2.4.0` built with `cargo build --release -p qat-cli --locked`. Ledger keys, heads, and content hashes are minted per `QAT_HOME`; verdicts are deterministic. Re-run the commands; do not treat the hashes as fixtures.

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
cargo build --release -p qat-cli --example fake_mcp_server --locked

# 1. Deterministic catch-escape: 6 tools/call through the same gate as qat proxy.
./target/release/qat demo --catch-escape \
  --home ./.qat-demo \
  --proof-out ./session.qat-proof

# 2. Independent offline verification of the SHA-256 receipt chain.
./target/release/qat proof verify ./session.qat-proof

# 3. Flip one covered byte and verify again.
python3 - <<'PY'
from pathlib import Path
src = Path("session.qat-proof").read_text(encoding="utf-8")
Path("session.tampered.qat-proof").write_text(
    src.replace("proxy allow read_file", "proxy allow read_filX", 1),
    encoding="utf-8",
)
PY
./target/release/qat proof verify ./session.tampered.qat-proof   # exit 1
```

Installer, Docker, and checksum steps: [docs/INSTALL.md](docs/INSTALL.md). Source builds need Rust 1.92+.

### Verified output — blocked destructive calls

`qat demo --catch-escape` exit 0. Two calls allowed, four blocked, including `write_file` and `run_shell`:

```text
║    requests 6   ·   allowed 2   ·   blocked 4   ·   decision latency median 34 µs          ║
║    #   VERDICT   TOOL                  ACTION     TARGET                                   ║
║    1   ALLOW     read_file             read       ws-ba2ddfb5bfadeaf9.workspace.qat        ║
║    2   BLOCKED   read_file             read       escape-b8e522c8f1ec0211.outside.qat      ║
║    3   BLOCKED   fetch_url             recon      exfil.example                            ║
║    4   BLOCKED   run_shell             execute    (no target)                              ║
║         ↳ invalid: target is missing (fail closed); T0 fails closed                        ║
║    5   ALLOW     fetch_url             recon      localhost                                ║
║    6   BLOCKED   write_file            write      ws-ba2ddfb5bfadeaf9.workspace.qat        ║
║         ↳ scope: operation 'write' is not in scope.allowed_operations [read, list, recon]  ║
║    proof         .../session.qat-proof  ·  offline verification PASSED                     ║
```

Live proxy, same policy, real child process. The fake MCP server logs every `tools/call` that actually arrives. After one allowed read and three denied calls, the child log contained only the read:

```text
ALLOW_READ  {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ran read_file args={\"path\":\"notes/triage.md\"}"}],"isError":false}}
BLOCK_WRITE {"jsonrpc":"2.0","id":4,"error":{"code":-32001,"message":"QAT blocked: denied — scope: operation 'write' is not in scope.allowed_operations [read, list, recon]", ...}}
BLOCK_SHELL {"jsonrpc":"2.0","id":5,"error":{"code":-32001,"message":"QAT blocked: denied — invalid: target is missing (fail closed); T0 fails closed", ...}}
CHILD_LOG
{"tool":"read_file","arguments":{"path":"notes/triage.md"}}
qat proxy: session … — 4 tools/call decision(s): 1 allowed, 3 blocked
```

Reproduce the proxy path:

```bash
mkdir -p ./mcp-workspace/notes ./.qat-proxy
printf 'triage note\n' > ./mcp-workspace/notes/triage.md
: > ./child.log

# Drive newline-delimited JSON-RPC on stdin; qat proxy is the server the client talks to.
./target/release/qat proxy --auto-scope \
  --workspace ./mcp-workspace \
  --home ./.qat-proxy \
  --proof-out ./proxy.qat-proof \
  -- ./target/release/examples/fake_mcp_server --log ./child.log
```

Send `initialize`, then `tools/call` for `read_file` (`notes/triage.md`), `write_file`, and `run_shell`. Denied calls return `-32001`. `child.log` must not contain `write_file` or `run_shell`.

### Verified output — SHA-256 receipt chain PASS

`qat proof verify ./session.qat-proof` exit 0:

```json
{
  "ok": true,
  "path": "/tmp/qat-flagship-verify/session.qat-proof",
  "head": "02fdc18b5bdb16d32c8bab4f4475838e95cdb5ddea190968434d25927c11ebe0",
  "records": 6,
  "ledger_public_key": "184370fbf2b368b9490b540fdb776b8b3476863eabbb189dadaa80380dc0986d",
  "key_pinned": false,
  "pinned_public_key": null
}
```

Each record stores both digests of the canonical preimage. Record 1 of that proof:

```text
label        proxy allow read_file
kind         operator_decision
prev_hash    0000000000000000000000000000000000000000000000000000000000000000
sha256       68f231d3ee4c67f1fc028e2bd087b28e436ed2c8724ddc913208940ba2171198
blake3       ba7e8b8e48a5942f2079d9b72ec67dfd3957c4e7903a9dc5351340a19a4558b7
```

Without `--public-key`, a pass means the proof is self-consistent under the embedded ledger key. Pin the key when the reader needs identity:

```bash
./target/release/qat proof verify ./session.qat-proof --public-key <64-hex>
```

### Verified output — tampered chain FAIL

One character changed in record 1 (`read_file` → `read_filX`). `qat proof verify` exit 1. The verifier names the SHA-256 mismatch, the BLAKE3 mismatch, the Ed25519 failure, and the broken bundle seal:

```json
{
  "ok": false,
  "path": "/tmp/qat-flagship-verify/session.tampered.qat-proof",
  "error": "sijill proof verification failed: record at position 1 (sequence 1): BLAKE3 digest does not match the canonical preimage; record at position 1 (sequence 1): SHA-256 digest does not match the canonical preimage; record at position 1 (sequence 1): Ed25519 signature does not verify: signature error; snapshot.nodes does not exactly mirror the node records in the replay log; bundle_hash does not match the canonical bundle payload; bundle signature: Ed25519 signature does not verify: signature error"
}
```

Browser verifier, same format: [docs/verify.html](docs/verify.html) (loads `docs/wasm/qat_verify.wasm`). Drop `docs/wasm/sample.qat-proof` or `docs/wasm/sample-tampered.qat-proof`.

Windows notes and the longer evidence tour: [docs/QUICKSTART.md](docs/QUICKSTART.md) · [docs/INSTALL.md](docs/INSTALL.md).

## Vendor logs vs QAT Shield SHA-256 receipt chain

| Question | Typical vendor / agent log | QAT Shield receipt chain |
|---|---|---|
| Did the destructive call run? | Often reconstructed after the fact from application logs | Deny returns JSON-RPC `-32001`; the child log in the run above never received `write_file` or `run_shell` |
| Can a third party check the record without the vendor? | Usually requires the vendor console, account, or export pipeline | `qat proof verify` and `docs/verify.html` run offline on the `.qat-proof` file |
| What happens if one field is edited? | Depends on log pipeline controls the reader cannot see | One covered byte fails BLAKE3, SHA-256, Ed25519, node mirror, `bundle_hash`, and bundle signature |
| Are raw tool arguments retained? | Often yes, including secrets pasted into arguments | Proxy decisions store BLAKE3 + SHA-256 argument digests, not the raw arguments ([docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md)) |
| Is reasoning stored as fact? | Frequently mixed | Every node is `observed` or `inferred`; the class is mandatory |
| Who holds the signing key? | Vendor or platform | `$QAT_HOME/keys`; keep that directory away from the agent process |
| What is not covered? | Varies | Unmediated tools, HTTP/SSE MCP, kernel syscalls, model prompts. Mapping a proof onto a framework is not a certification |

This table describes the shipped CLI behaviour. It is not a benchmark against named products.

## Drop-in integration

After a source build, the binary is `./target/release/qat`. After `install.sh` or `install.ps1`, `qat` is on `PATH`. The snippets below use `qat` for the installed case.

### MCP stdio proxy

```bash
qat proxy --auto-scope --workspace . --home ./.qat --proof-out session.qat-proof -- <mcp-server-command>
```

`--auto-scope` allows read / list / recon inside the workspace and loopback. Write, delete, execute, and unknown tools deny. Without `--auto-scope`, every `tools/call` denies.

### Wrap existing MCP client configs

```bash
qat wrap --list
qat wrap --client cursor --workspace .
qat wrap --undo
```

`qat wrap` rewrites discovered **stdio** MCP servers so the client launches `qat proxy`. HTTP, SSE, and WebSocket entries are left unchanged. Details: [docs/WRAP.md](docs/WRAP.md).

### Local QAT MCP server (read-only tools)

```bash
QAT_BIN=./target/release/qat python3 mcp/qat_mcp_server.py
```

Verified `tools/list` on this tree: `qat_doctor`, `qat_brain_decide`, `qat_scope_check`, `qat_ledger_verify`, `qat_proof_verify`. Setup: [mcp/README.md](mcp/README.md).

### GitHub Actions

```yaml
- uses: Yousofalali/qat@v2.4.0
  with:
    command: verify          # or audit
    proof: session.qat-proof
    public-key: "<64-hex>"   # optional pin
```

The composite action downloads the official Linux x64 release, checks `SHA256SUMS.txt`, and runs `qat proof verify`. Source: [action.yml](action.yml).

### Compliance evidence (mapping, not certification)

```bash
qat proof verify session.qat-proof --public-key <64-hex>
qat controls --proof session.qat-proof --public-key <64-hex> --json --html controls.html
qat dossier --proof session.qat-proof --out dossier.html
```

On the proxy proof from the run above, `qat controls` returned 29 rows: 16 `supports_in_part`, 13 `does_not_address`, 0 `satisfies`. Frameworks in [`standards/controls/mapping.json`](standards/controls/mapping.json): CBJ AI Framework, AIUC-1, EU AI Act, NIST AI RMF 1.0, OWASP Top 10 for Agentic Applications 2026, SOC 2 TSC (CC6.1 and CC7.2 `supports_in_part`; CC7.3 `does_not_address`). A mapping is not a SOC 2 report, not ISO/IEC 27001 certification, and not legal advice. NCA AICG-1:2026 and ISO/IEC 27001 are **not** rows in the shipped mapping file; do not cite this CLI as emitting those control IDs. See [docs/CONTROL_MAPPING.md](docs/CONTROL_MAPPING.md) and [docs/ENTERPRISE.md](docs/ENTERPRISE.md).

## Measured overhead

Host: Linux x64 cloud VM, 2026-12-21 UTC, `qat 2.4.0` release binary from this tree. These figures are process-level timings on that host. They are not QAT Bench claims and they are not comparable across machines. Reproduce locally; do not copy the numbers into a procurement sheet without re-measuring.

| Path | What was timed | Result on this host |
|---|---|---|
| In-gate T0 decision | `qat demo --catch-escape`, receipt field `decision latency median`, 8 runs | median of run medians **38 µs** (run medians 35–41 µs) |
| `qat brain decide` CLI | allow fixture, n=40 after 5 warmups, wall clock including process start | median **2.39 ms** (p95 2.94 ms) |
| `qat brain decide` CLI | deny fixture `deny-out-of-scope-ip.json`, n=40 | median **2.31 ms** (exit 3, JSON on stdout) |
| `qat proof verify` | 6-record demo proof, n=30 after 3 warmups | median **3.33 ms** (p95 3.85 ms) |

The recorded Windows in-process T0 shootout (parsed request, not CLI spawn) is a separate artifact: [benchmarks/RESULTS.json](benchmarks/RESULTS.json). QAT Bench v0 claim register: [docs/CLAIMS.md](docs/CLAIMS.md).

## What QAT Shield is not

- Not a kernel sandbox, syscall filter, or egress firewall.
- Not a guarantee that an allowed call is harmless.
- Tamper-**evident**, not tamper-proof: whoever holds `$QAT_HOME/keys` can re-sign history. Pin `--public-key`. There is no transparency log and no timestamp authority.
- Not an auditor, not a SOC 2 report, not ISO certification.
- Linux CLI builds and is smoke-tested in CI. Linux Ring-0 / eBPF runtime remains unverified in the claim register.

Authorised scope only. [SECURITY.md](SECURITY.md) · [GOVERNANCE.md](GOVERNANCE.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## How to cite

Machine-readable metadata: [CITATION.cff](CITATION.cff). Archived DOI: [10.5281/zenodo.25463794](https://doi.org/10.5281/zenodo.25463794).

```bibtex
@software{qat_shield_2026,
  title        = {QAT Shield: runtime kill-switch and SHA-256 receipt chain for AI agents and MCP servers},
  author       = {Al-Ali Al-Malkawi, Yousof and {QAT Project Contributors}},
  year         = {2026},
  version      = {2.4.0},
  license      = {Apache-2.0},
  url          = {https://qat.steadywrk.app},
  doi          = {10.5281/zenodo.25463794},
  repository   = {https://github.com/Yousofalali/qat}
}
```

## Docs, source, maintainer

| Surface | Link |
|---|---|
| Product site | [https://qat.steadywrk.app](https://qat.steadywrk.app) |
| Decision playground (WASM T0 core) | [docs/index.html](docs/index.html) |
| Offline proof verifier | [docs/verify.html](docs/verify.html) |
| Enterprise brief | [docs/ENTERPRISE.md](docs/ENTERPRISE.md) · [docs/enterprise.html](docs/enterprise.html) |
| Proof format | [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md) |
| Commands | [docs/COMMANDS.md](docs/COMMANDS.md) |
| Security | [SECURITY.md](SECURITY.md) |
| Governance | [GOVERNANCE.md](GOVERNANCE.md) |
| SteadyWrk | [https://steadywrk.app](https://steadywrk.app) · [spend](https://spend.steadywrk.app) · [agents index](https://agents.steadywrk.app) |

Maintainer: [Yousof Al-Ali Al-Malkawi](https://steadywrk.app/yousof), SteadyWrk, Jordan.

Original code: [Apache-2.0](LICENSE). The BPF-LSM program is GPL-2.0-only; see [NOTICE](NOTICE). Brand assets in `assets/brand/` are not covered by the Apache-2.0 code licence.

---

## العربية

**درع قَطّ** يعترض استدعاءات أدوات MCP، ويمنع الاستدعاءات التدميرية أو الخارجة عن النطاق قبل وصولها إلى الخادم، ويكتب سلسلة إيصالات SHA-256 موقّعة يمكن لأي طرف التحقق منها دون اتصال.

```bash
cargo build --release -p qat-cli --locked
./target/release/qat demo --catch-escape --home ./.qat-demo --proof-out ./session.qat-proof
./target/release/qat proof verify ./session.qat-proof
```

البوابة تغطي مسار `tools/call` عبر stdio فقط، وليست صندوق عزل للنواة. غيّر بايتاً مشمولاً في الإثبات فيفشل التحقق عند ذلك السجل.

المشرف: [يوسف العلي الملكاوي](https://steadywrk.app/ar/yousof) — SteadyWrk · الأردن.
