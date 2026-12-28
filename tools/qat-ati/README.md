# QAT Agent Trust Infrastructure (ATI)

Working QAT ATI prototypes plus the upgraded Rust evidence core. Node ≥ 26, Rust workspace, Python 3.12, zero network required at verification time.

```powershell
# one-command first-party ATI suite (auto-builds qat-passport if needed)
node tools/qat-ati/run-all.mjs      # 392 assertions + 192 adversarial attacks -> SHIP_REPORT.json

# Rust evidence core
cargo test -p qat-aegis --locked    # 27 unit + 15 integration + 4 EAT-binding + 11 compose
cargo test -p qat-attest --locked   # 17 appraisal + 1 CLI
cargo test -p qat-passport --locked # 19 tests (real Bulletproofs ZK + WASM parity)
```

## What is real now

| Surface | Implementation | Evidence / limits |
|---|---|---|
| **Measured kernel evidence in signed receipts** | `crates/qat-sandbox` report → `ConfinementSummary` fields (`report_schema`, `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid`) inside `EffectReceipt`; `schemas` validates backend consistency | Rust tests; Linux runtime evidence in `docs/LINUX_SANDBOX_EVIDENCE.md`; see `docs/KERNEL_EVIDENCE.md`. Signed recorder copy, not remote attestation |
| **Linux Landlock / seccomp / BPF-LSM** | `.github/workflows/linux-sandbox.yml` executes real tests on Ubuntu kernel 7.0 | 5/5 unprivileged Landlock+seccomp; 1/1 privileged cgroup-scoped BPF-LSM under sudo; logs in `docs/release-evidence/linux-sandbox-5a4f039/` |
| **EAT/CWT TEE attestation ingestion** | `crates/qat-attest` parses COSE_Sign1 EAT/CWT (ES256/EdDSA), pinned-key appraisal, RFC 9711 `dbgstat`, time/nonce/measurement/subject-digest checks, self-contained `qat-attestation-binding/1` | 18 tests; Aegis binds it into receipts and re-appraises offline; `qat aegis run --attestation-binding`, `verify --require-attestation`; see `docs/EAT_ATTESTATION.md` + `docs/ATTESTATION_BINDING.md`. No hardware quote/endorsement chain — pinned-key claim appraisal only |
| **Real ZK passport predicates** | `crates/qat-passport` — `qat-passport/2` signed Merkle commitments, corrected sibling-path disclosure verifier, real Bulletproofs 5.0 two-sided range proofs (PDFS, no setup), offline WASM verifier page | 19 Rust tests + 228 Node bridge assertions; 379,892-byte verifier WASM; `docs/passport-zk.html`; actual ZK applies to numeric range predicates; disclosures are explicitly plaintext |
| **OS + network virtualization** | `tools/qat-vm` — QEMU 11.2 WHPX/TCG boot of Alpine 3.20.9, guest `unshare -n` netns isolation, qcow2 overlay rollback, Ed25519-signed `qat-vm.receipt/1` | 25/25 self-test + 43 tests; real WHPX and TCG receipts in `tools/qat-vm/evidence/`; network isolation is inside guest, not host-wide; no hardware attestation |
| **Escrow, transparency, seals, gates, underwriting, MCP guard** | Node prototypes in `src/` (unchanged from PR #102) | 164 previous assertions still pass; first-party prototypes, not independent audit |
| **Cross-language reproduction kit (project-run)** | `repro/` Python cross-language verifier + `repro/RESULTS.json` | See `repro/README.md`; the separate-language Python implementation (same project) recomputes receipts, signatures, Merkle paths and COSE tokens without invoking the Rust verifier |

## Honest status

- These are tested research-preview components built by the project's own agents; **no independent external audit, peer review, customer, revenue or standards adoption exists**.
- EAT appraisal does **not** verify TDX/SEV-SNP/CCA/Nitro quotes, vendor certificates, endorsement chains or TCB status. `subject_digest` binds the Aegis pre-execution context; trust in the pinned key is supplied out of band.
- ZK is real for committed numeric range predicates via Bulletproofs; it is **not** a general circuit, zkVM, revocation system or anonymous credential scheme.
- VM evidence is real QEMU execution, but QEMU user-mode SLIRP and guest-only namespaces are not a hardened hypervisor boundary against a hostile guest/kernel, and no remote attestation is performed.
- The TPM `hwroot.mjs` binding signs live TPM/PCR readings with a device key; it does not verify a hardware TPM quote/endorsement chain.
- No cloud, telemetry or external service is required by any verification path.

## Module map

| Module | What it is | Entry |
|---|---|---|
| `crates/qat-aegis` | Rust proof-of-effect receipts, signed measured confinement evidence, optional EAT binding | `cargo test -p qat-aegis` |
| `crates/qat-attest` | Rust COSE_Sign1 EAT/CWT appraiser + binding | `qat-attest verify/bind/verify-binding` |
| `crates/qat-passport` | Rust `qat-passport/2`, Bulletproofs range proofs, WASM verifier | `qat-passport issue/prove-range/verify` |
| `tools/qat-vm` | QEMU guest + netns + overlay rollback + signed receipt | `python tools/qat-vm/qat_vm.py run --demo` |
| `src/escrow.mjs` | Agent escrow state machine, signed event replay | `src/escrow-demo.mjs` |
| `src/transparency.mjs` | RFC 9162-style Merkle transparency log + signed STH | `test.mjs` |
| `src/intent-gate.mjs` | Local LLM judgment over deterministic rules floor | `test.mjs` |
| `src/gate.mjs` | Scanner → intent → confined Aegis → verify → transparency | `test3.mjs` |
| `src/channelguard.mjs` | Default-quarantine output channel scans | `test5.mjs` |
| `src/mcp-proxy.mjs` | Sijill Seal middleware for HTTP/MCP | `test7.mjs` |
| `src/computepassport.mjs` | Legacy Merkle selective-disclosure passport (plaintext, not ZK) | `test7.mjs` → replaced for ZK by `qat-passport` + `src/passport-zk.mjs` |
| `spec/wire-format-v3.md` | Proposal for generalized receipt envelope | reference only |
