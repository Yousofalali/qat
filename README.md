# QAT — Agent Flight Recorder

QAT is an open-source, local-first **evidence layer for mediated AI-agent actions**. It gates MCP tool calls against default-deny scopes, can run actions in bounded confinement, and turns observed file effects into receipts that a verifier can recompute offline.

**Status:** research preview, tagged **v3.0.0** — not independently audited, not production-ready, not a standard. The experimental v3.1 prototypes under `tools/` are not part of the v3.0.0 release.

## What the code actually does

- **Decide:** signed default-deny scopes (`qat scope`), a stdio MCP firewall (`qat proxy`), client wrappers (`qat wrap`) and a deterministic T0 decision core (`qat-brain`).
- **Contain and observe:** Windows AppContainer + Job Object confinement; Linux Landlock + seccomp + cgroup-scoped BPF-LSM; QEMU guest/netns/overlay evidence layer.
- **Prove:** Aegis runs a command in a trial copy, diffs real regular-file effects, applies a declarative effect policy, optionally commits, and seals a signed `.qat-proof` bundle.
- **Verify offline:** a Rust CLI, a WASM verifier and a browser Lens recompute proofs without a network call.
- **Experimental tools (`tools/`):** TPM-resident signing, authority profiles (body-bound DPoP, WAG-shaped validation, delegation chains), policy-mutation reports, run coverage, memory provenance, a self-verifying incident-pack builder, typed value-policy witnesses and a scale/fuzz harness. Each has its own README and limits.

## Quickstart

```powershell
# Build from source (Rust 1.100.1)
cargo build --release -p qat-cli

# Or download a checksummed release from:
# https://github.com/Yousofalali/qat/releases/tag/v3.0.0

qat doctor
qat aegis demo
```

Verify the pinned Aegis fixture published with the repository:

```powershell
qat aegis verify .\examples\aegis-pinned\allowed.aegis.json `
  --public-key 947277a1e9189f149a2a80bb81d583847d07eb4506d7fea1327ceca3ccfdbd2d
```

`qat aegis verify` reports **UNPINNED** (self-consistent only) when no `--public-key` is supplied; `VALID` is reserved for a bundle verified against an expected key. See [docs/AEGIS_SIGNING_KEY.md](docs/AEGIS_SIGNING_KEY.md) for the key's scope and boundaries.

## Verification and limits

- Code, tests and limits: [docs/CLAIMS.md](docs/CLAIMS.md), [docs/accreditation.html](docs/accreditation.html), [docs/RELEASE_EVIDENCE.md](docs/RELEASE_EVIDENCE.md), [SECURITY.md](SECURITY.md).
- Self-published technical report: [QAT ATI 2027](docs/papers/qat-ati-2027.html). It is not peer-reviewed and not an audit.
- Aegis v0 covers regular-file content effects in a trial copy only. It does not type network, process, payment, message or computer-use effects; the recorder/host is trusted; no persistent Aegis ledger, witness or external anchor is claimed.
- Pinned-key verification proves possession of the signing key. Without an out-of-band key pin, a bundle is only self-consistent.
- An independent security audit and an outside reproduction have not happened yet. No certification or compliance attestation is claimed.

## Repository map

| Path | Contents |
|---|---|
| `crates/` | Rust workspace: core, CLI, Aegis, ledger, sandbox, verifier crates |
| `app/` | Windows HUD (Flutter) |
| `examples/` | Demo and pinned Aegis bundle fixtures |
| `tools/` | Experimental prototypes, each with README and tests |
| `python/`, `standards/`, `bench/` | Bench harness, conformance vectors, measured evidence |
| `docs/` | Technical documentation, claim ledger, release evidence |

## License

Apache-2.0 with the repository's GPL-2.0-only eBPF carve-out and third-party notices; see [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
