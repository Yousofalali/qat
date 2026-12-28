# QAT Agent Trust Infrastructure (ATI) — prototypes

Working prototypes for the QAT ATI layer. All Node ≥ 26, zero dependencies outside `node:crypto`/`node:sqlite` and local tooling. No network is required to verify anything.

```
node test.mjs     # escrow state machine (8 vectors) + transparency log + intent floor — 27 assertions
node test2.mjs    # proof-carrying traces, quorum, self-healing loop, MCP scanner, TPM hardware root — 18 assertions
```

| Module | What it is | Entry |
|---|---|---|
| `src/escrow.mjs` | Cross-boundary agent-to-agent escrow state machine (`qat-escrow/profile/v0.1`): created→funded→held→released/refunded/disputed, signed hash-chained events, full replay verification | `src/escrow-demo.mjs` |
| `src/transparency.mjs` | RFC 9162-style Merkle transparency log: 0x00/0x01 hashing, inclusion proofs, Ed25519-signed STH, revocation entries | test.mjs |
| `src/intent-gate.mjs` | Semantic intent-level interception: local Ollama judgment over a deterministic rules floor (fails closed) | `node src/intent-cli.mjs --live` |
| `src/proofcarry.mjs` | Proof-carrying computation: a transition is a trace of named laws; the verifier re-executes only registered deterministic rules | test2.mjs |
| `src/quorum.mjs` | m-of-n quorum governance for STH/verdicts/releases | test2.mjs |
| `src/selfheal.mjs` | Self-healing capability synthesis: on violation, synthesize a compensating rule, prove it against controls, apply or quarantine | test2.mjs |
| `src/mcp-scanner.mjs` | Drop-in toxic MCP scanner: flags dangerous tools, injection sinks, missing allowlists; emits a QAT policy | test2.mjs |
| `src/hwroot.mjs` | Hardware-rooted identity: binds identity to live TPM 2.0 device info + PCR bank values, signed and offline-verifiable (Windows) | test2.mjs |
| `spec/wire-format-v3.md` | `qat-ati.receipt/2` wire format proposal with 8 mandatory test vectors | — |
| `src/gate.mjs` | QAT Gate: scanner → intent → confined Aegis execution → offline verify → transparency; every decision logged | test3.mjs |
| `src/channelguard.mjs` | Every output channel default-QUARANTINE; injection/exfil/stego scans; confused-deputy grants; constant-time equality; timing outliers | test5.mjs |
| `src/selftrap.mjs` | Recursive self-improvement trap: quorum, epoch, cooldown, monotonic version, verifier-hash pinning | test5.mjs |
| `src/underwrite.mjs` | Autonomous-AI insurance underwriting engine: deterministic scoring → tiers A–E + sealed evidence pack (no coverage determination) | test6.mjs |
| `src/seal.mjs` | Sijill Seal: the HTTPS lock icon for the agentic web (Ed25519 + optional ML-DSA-65, offline-verifiable, revocation-aware) | test7.mjs |
| `src/mcp-proxy.mjs` | HTTP/MCP middleware: seals on every tool result, verifies inbound `X-QAT-Sijill-Seal` | test7.mjs |
| `src/computepassport.mjs` | Sovereign AI Compute Passport: jurisdiction/residency/export posture + hardware root + build digests + framework claims + selective disclosure | test7.mjs |
| `spec/sijill-seal-http-mcp.md` | Sijill Seal over HTTP and MCP — draft standard v0.1 | — |

## One-command demos

```powershell
node run-all.mjs                # all 9 suites -> SHIP_REPORT.json
node src/gate-demo.mjs          # live QAT block: shell tool refused, out-of-policy write blocked with receipts
node src/underwrite-demo.mjs    # clean corpus tier A vs breachy corpus tier E
node src/escrow-demo.mjs        # 8 escrow vectors replayed
```

## Honest status

- Escrow, transparency, intent gate, proof-carrying traces, quorum, self-healing and the MCP scanner are **working code with passing tests**.
- TPM hardware-root binding is **working on this machine** (Intel TPM 2.0, 24 PCR entries, tamper rejected).
- TEE/ZK attestation is **specified in the wire format**; ingestion of real EAT/CWT evidence is the next integration (see `qat-arsenal/research/A_zk_tee_attestation.md` in the operator workspace).
- No cloud, no telemetry, no external service is required by any module.
