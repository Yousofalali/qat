# Hermetic verification and reproducible release checks

**Status:** in tree · 2026-12-27 · preview  
**Scope:** offline verification of a downloaded QAT Aegis release, the evidence that binds it, and what is *not* hermetic yet.

“Hermetic” here means a verifier can decide from a self-contained artifact without calling a server, a database or an LLM. It does **not** mean the build is bit-for-bit reproducible across machines; that needs work listed below.

## 1. Offline verification surfaces

| Check | Command | Network needed | What it establishes |
|---|---|---|---|
| Bundle verify (native) | `qat aegis verify bundle.aegis.json [--public-key HEX]` | No | Proof, roots, diff, policy, node bindings, commit/confinement consistency, effect facts |
| Standalone proof | `qat proof verify bundle.qat-proof [--public-key HEX]` | No | Sijill ledger signatures, hashes, chain and DAG |
| Browser verify | open `docs/aegis.html` with a bundle | No (page and WASM are local) | WASM ledger verification + independent WebCrypto recomputation |
| Composition policy | `qat aegis compose --json a.aegis.json b.aegis.json` | No | Aggregate of committed, verified transactions; cumulative/actor/duplicate policy (report, not signed proof yet) |
| Release package | `pwsh -File scripts/verify-release.ps1 -ZipPath <zip> -SumsPath <SHA256SUMS.txt>` | No (after download) | SHA-256 of zip; extracts; verifies tracked examples, compose and demo with the packaged binary |
| Proof-carrying evidence | `node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview` (at tag `v2.7.0` also `--check-source`) | No | Signed evidence receipts, raw output re-derivation, claim gate, source snapshot |

A pinned public key turns self-consistency into an identity check. Without a pin, the report says **self-consistent** and you must not present it as “who signed it”.

## 2. Verify a downloaded preview release

```powershell
# after downloading qat-aegis-preview-win64.zip and SHA256SUMS.txt from the release page
pwsh -File scripts/verify-release.ps1 `
  -ZipPath .\qat-aegis-preview-win64.zip `
  -SumsPath .\SHA256SUMS.txt
```

The script checks the zip hash, extracts to a temporary directory, verifies `examples/allowed.aegis.json` and `examples/blocked.aegis.json`, runs `aegis compose` and runs `aegis demo` in an isolated output directory. It deletes its temp directory on exit. It does not call the network.

Manual equivalent:

```powershell
Get-FileHash .\qat-aegis-preview-win64.zip -Algorithm SHA256
tar -xf .\qat-aegis-preview-win64.zip -C .\qat-preview
.\qat-preview\qat.exe aegis verify .\qat-preview\examples\allowed.aegis.json
.\qat-preview\qat.exe aegis compose .\qat-preview\examples\allowed.aegis.json .\qat-preview\examples\allowed.aegis.json
```

## 3. What is reproducible today

- **The source tree is identified by commit, branch and a 70-file LF-normalised digest** in the evidence bundle (`source-tree.json`); `verify --check-source` recomputes it.
- **The dependency graph is locked** (`Cargo.lock`, `--locked` in CI and release checks) and the npm-free evidence engine uses Node built-ins only.
- **The release assets have SHA-256 checksums** and the preview release page records the target commit.
- **The evidence bundle is self-contained:** 5 verification receipts, detached Ed25519 signatures, raw stdout/stderr, copied inputs, manifest, SHA256SUMS and rendered changelog.
- **The browser Lens is dependency-free:** no external scripts, fonts, CDNs or network calls at runtime; the sample and WASM live under `docs/wasm/`.

## 4. What is not hermetic yet

- **Rust dependency fetch:** `cargo build --locked` needs crates.io (or a vendor mirror) on a clean runner. A vendored offline build / Nix / Docker digest is roadmap.
- **No bit-for-bit reproducible binary:** different compilers, paths and linkers can produce different binaries. The release notes say this explicitly; do not call the binary reproducible without a signed rebuild comparison.
- **Trusted recorder:** local proof proves what the recorder observed and signed; `enforced` is reported by the sandbox, not attested by hardware. TEE/remote attestation is future work.
- **No external anchor:** timestamps are local; RFC 3161/SCITT/witness anchoring is F3 and not shipped.
- **Browser verifier integer range:** the Lens refuses integers outside ±2^53−1 and tells you to use the Rust verifier; it is a companion, not a separate audit.
- **Evidence bundle key:** the signing key and anchoring status are recorded in [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md). A bundle signed with an ephemeral demo key is self-consistent only and `verify --require-anchored` exits 2 for it; a bundle signed with `QAT_EVIDENCE_SIGNING_KEY` whose public key is pinned in `verify/keys/` is anchored and `--require-anchored` passes. Anchoring proves which pinned key signed the bytes, not an external identity or independent audit.
- **The release is Windows x64 only.** Linux/macOS runtime was not exercised on the build host; build from source and re-run the full suite before relying on those platforms.

## 5. What “hermetic” would mean at the next rung

1. Vendor all Rust crates and build from a pinned container digest; publish a build-provenance attestation.
2. Independent rebuild from the tagged commit by a second party, with binary hash comparison.
3. Offline verification room package: verifier binary + WASM + spec + vectors + example bundles in one archive, with its own SHA256SUMS.
4. Optional TEE/remote-attestation record for the recorder and for key custody.
5. External timestamp/transparency anchor for the evidence bundle, with a witness that can detect split views.

None of these is claimed today. They are concrete deliverables in [`WHY_QAT.md`](WHY_QAT.md) and [`WHITEPAPER.md`](WHITEPAPER.md) §9.
