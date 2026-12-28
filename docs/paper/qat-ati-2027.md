# QAT ATI: Binding Authority, Kernel Confinement, Attestation and Zero-Knowledge Predicates to Agent Effect Receipts

**Author:** Yousof Almalkawi · STEADYWORK, Aqaba, Jordan  
**Date:** 28 December 2026  
**Status:** Technical report / preprint v1.0 · research preview · **not peer reviewed, not externally audited, not a standard, no paper DOI or arXiv ID**  
**Artifact:** `github.com/Yousofalali/qat`, branch `feat/ati`, PR #103 · code and raw evidence are in the repository

---

## Abstract

Autonomous agents increasingly act through tools that change files, call services, spend money and operate computers. Existing traces usually record what an agent *said* it would do, or what a vendor platform *reported* afterwards. QAT's thesis is narrower: bind an authorization context and an isolated execution to a signed, offline-verifiable **effect receipt**, and make the verifier recompute what it can instead of trusting a log. This report describes the ATI upgrade to QAT's proof-of-effect system: measured OS-confinement fields signed into the Aegis receipt, Linux Landlock/seccomp and cgroup-scoped BPF-LSM runtime evidence, pinned-key appraisal of COSE_Sign1 EAT/CWT attestation tokens with a challenge binding to the pre-execution context, real Bulletproofs zero-knowledge range predicates for an issuer-signed passport, a QEMU microVM + guest network-namespace + overlay-rollback proof layer, and a cross-language reproduction kit (project-run). We report exact test counts, raw evidence hashes and falsifiers, and separate what is cryptographically verified from what remains a trusted-key or trusted-host claim. The result is a research-preview evidence stack, not an audit or a production security boundary.

---

## 1. The gap

QAT v2.7.0 shipped a working file-effect receipt (`qat-aegis.receipt/1`), Ed25519/BLAKE3/SHA-256 Sijill proofs, default-deny MCP scope checks, and prototypes for escrow, transparency, seals and underwriting. Four gaps limited what a receipt could support:

1. **Kernel evidence was measured but not signed.** `qat-sandbox` returned a `ConfinementReport` containing Landlock ABI, seccomp/BPF flags, cgroup and AppContainer SID, but the receipt carried only a five-field summary (`backend`, `enforced`, `policy_id`, `denial_reporting`, `notes`). The Linux backends were type-checked but not executed in the normal CI path.
2. **Attestation stopped at a hash.** The optional authorization binding committed to a SHA-256 digest of a WAG token or Agent Passport, but no EAT/CWT token was parsed or appraised. There was no link from an attester claim to an execution receipt.
3. **The passport prototype was not zero-knowledge.** `tools/qat-ati/src/computepassport.mjs` built a Merkle tree and revealed selected fields with sibling hashes; its verifier recomputed the root from the full passport. That is plaintext selective disclosure, not a zero-knowledge proof.
4. **Isolation stopped at files and SQLite copies, and verification was first-party.** There was no hypervisor/network-isolation layer, and the assertion suites were written and executed by the same project.

The ATI upgrade closes each gap with code, runtime evidence and stated limits. It does **not** turn QAT into a trustless system: the recorder, chosen trust keys, host kernel and hardware vendor remain trust roots.

---

## 2. System model and trust boundaries

```
┌──────────────┐    intent / call    ┌───────────────────────────────┐
│ Agent / user │ ──────────────────▶ │ Mediator: QAT scope/proxy/gate │
└──────────────┘                     └───────────────┬───────────────┘
                                                     │ bounded command
                        ┌────────────────────────────▼────────────────────────────┐
                        │ Aegis recorder (host)                                   │
                        │  snapshot → trial copy → confined child → diff → policy│
                        │  optional authorization digest + optional EAT binding  │
                        └────────────────────────────┬────────────────────────────┘
                                                     │ receipt + signed Sijill proof
                        ┌────────────────────────────▼────────────────────────────┐
                        │ Offline artifacts: .aegis.json, .qat-proof,             │
                        │ qat-attestation-binding/1, qat-passport/2, VM receipt  │
                        └────────────────────────────┬────────────────────────────┘
                                                     │ no network / no vendor
                        ┌────────────────────────────▼────────────────────────────┐
                        │ Separate-language verifiers: Rust, Python repro, WASM │
                        │ WASM, relying party with pinned keys/reference values   │
                        └─────────────────────────────────────────────────────────┘
```

**Roles.** The *principal* authorizes an action (here represented by an optional digest or external credential). The *attester* signs EAT/CWT claims with a key the verifier pins. The *recorder* runs the trial, produces the receipt and signs the ledger proof. The *kernel* enforces confinement. The *verifier* appraises offline. The *relying party* decides whether the pinned keys and policy match its trust model.

**Truth ladder used in this report.**

| Statement | What supports it | What it does not prove |
|---|---|---|
| `receipt.id` recomputes and ledger proof verifies | Ed25519 signature, BLAKE3/SHA-256 hashes, canonical JSON | Recorder honesty, effects outside observation |
| `confinement` fields match the backend report | Signed fields + backend consistency validator | Hardware remote attestation of the recorder |
| EAT/CWT `APPRAISED` | Pinned-key COSE_Sign1 signature, claims, time/nonce/measurement/subject-digest checks | Hardware quote/endorsement chain; trusted time |
| `zero_knowledge: true` range result | Real Bulletproofs verification over Ristretto + issuer-signed commitment inclusion | Arbitrary policy correctness, revocation, unlinkability beyond the proof |
| VM probe passed | Real QEMU guest serial transcript and signed receipt | Host-wide network isolation or hostile-guest hardened VMM |

---

## 3. Architecture

### 3.1 Signed measured confinement evidence

`EffectReceipt.confinement` keeps the original five fields and adds an optional measured profile copied from `qat_sandbox::ConfinementReport` for the actual child:

| Field | Type | Source | Validation rule when measured evidence is present |
|---|---|---|---|
| `report_schema` | string | `report.schema` | Must equal `qat.sandbox.report/1` |
| `landlock_abi` | integer? | `report.landlock_abi` | Linux backends require ABI ≥ 1; absent on Windows |
| `seccomp` | bool | `report.seccomp` | Enforced Linux backend requires true |
| `bpf_lsm` | bool | `report.bpf_lsm` | Required true only for `linux-landlock-seccomp-bpf-lsm` |
| `cgroup` | string? | session cgroup path | Required non-empty for the BPF-LSM backend; absent otherwise |
| `appcontainer_sid` | string? | AppContainer SID | Windows backend requires an `S-1-15-2-*` SID; Linux backends must omit it |

Rules (implemented in `ConfinementSummary::validate_measured_evidence`):

- `windows-appcontainer-job`: `enforced=true`, SID `S-1-15-2-*`, no Linux fields, `denial_reporting=false` (per-operation Windows denial recording is not implemented);
- `linux-landlock-seccomp`: Landlock ABI ≥ 1, `seccomp=true` when enforced, no bpf/cgroup/SID;
- `linux-landlock-seccomp-bpf-lsm`: Landlock ABI ≥ 1, `seccomp=true`, `bpf_lsm=true`, `enforced=true`, non-empty cgroup;
- `unconfined`: not enforced, no privileged or Windows fields, `denial_reporting=false`;
- unknown backend with measured fields is rejected.

The fields are part of the receipt canonical preimage (`EffectReceipt::compute_id`), embedded in the signed transaction node and covered by the Sijill proof. Changing a SID, ABI, flag or cgroup breaks `receipt-id` and the signed nodes. Legacy receipts omit the fields and serialize byte-identically, preserving their 14-check (or 15 with authorization binding) verification.

The schema check includes this validation, so the verifier check count remains 14 for an unbound bundle without attestation/authorization and grows only when optional binding checks are actually present. This is a signed copy of the **recorder's measurement** — not remote attestation.

### 3.2 Linux runtime evidence

`qat-sandbox` has two Linux backends: unprivileged Landlock + seccomp and, where the kernel exposes `bpf` in the active LSM list, BTF, and a writable cgroup2 root, cgroup-scoped BPF-LSM plus cgroup `connect4`/`connect6` filters. A dedicated workflow executed both on Ubuntu 24.04 (`Linux 7.0.0-1018-aws`, active LSMs `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`, cgroup2 rw):

- **Landlock + seccomp (unprivileged):** 5 passed, 0 failed — file write/read confinement, process creation denial and reporting, TCP denial without network scope, QAT home/proc/UDP hiding, required-confinement fail-closed on missing program.
- **Privileged BPF-LSM:** 1 passed, 0 failed — outside read and non-loopback connect denied and reported, loopback connect allowed and reported, unconfined host process unaffected, relative program start allowed.

The first workflow attempt failed because the root-requiring BPF test ran as `uid=1001`; the failure is retained in CI history. The corrected workflow runs the unprivileged suite with `QAT_SANDBOX_REQUIRE=1`, checks kernel/LSM/cgroup capabilities explicitly, and runs the BPF test under `sudo` only when the cgroup root is writable. Raw logs and SHA-256 hashes are committed under `docs/release-evidence/linux-sandbox-5a4f039/` and summarized in `docs/LINUX_SANDBOX_EVIDENCE.md`.

### 3.3 Pinned-key EAT/CWT appraisal and Aegis binding

The new `qat-attest` crate consumes an Entity Attestation Token carried as a CBOR Web Token inside a COSE_Sign1 message. It supports bare arrays, tag 18, tag 61, and 61(18); ES256 (P-256 ECDSA/SHA-256) and EdDSA (Ed25519). It extracts RFC 8392 CWT claims and RFC 9711 EAT claims: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `cti`, `eat_nonce`, `ueid`, `oemid`, `hwmodel`, `hwversion`, `dbgstat`, plus custom `measurement`, `subject_digest`/`report_data` claims.

**Appraisal is deliberately pinned-key, not verify-any.** The verifier supplies the trust key, algorithm, expected nonce, expected measurement, expected subject digest, time and `require_secure`. The appraisal returns typed flags: `signature_valid`, `nonce_matches`, `measurement_matches`, `subject_digest_matches`, `time_valid`, `debug_disabled`, plus the full claims and `APPRAISED`/`REJECTED` verdict. Time checks use half-open expiration (`now < exp + skew`) and not-before checks (`nbf <= now + skew`). `dbgstat` follows RFC 9711: 1 = disabled, 2 = disabled since boot, 3 = permanently disabled, 4 = fully and permanently disabled; 0 = enabled and rejected; `--require-secure` tightens the allowlist to {2,3,4}.

The exported `qat-attestation-binding/1` is **self-contained**: it embeds the raw token (base64), pinned public key and fingerprint, expected policy inputs, evaluation time, the full `qat-eat-appraisal/1`, and an appraisal digest. A verifier can therefore check the binding later without the original token file. It is also public JSON; the documentation warns not to embed secret claims.

**Binding to an Aegis execution.** A digest alone would be context-free, so we define a 32-byte subject digest over the pre-execution context:

```
subject_digest = SHA256(
  "qat-aegis/attestation-subject/v1\n" ||
  canonical_json({
    schema: "qat-aegis.attestation-subject/1",
    before_root: <SHA-256 root of workspace tree before run>,
    policy_hash: <Aegis policy hash>,
    operation: {program, argv_sha256, argv_count},
    workspace: {label, path_sha256}
  })
)
```

`qat aegis attestation-challenge` computes this digest from a read-only snapshot. The attester issues an EAT with `subject_digest` equal to that digest. `qat aegis run --attestation-binding` verifies the binding offline, then checks the signed `subject_digest` against the fresh before-snapshot **before the child runs**; mismatch fails closed with no side effects. On verification, an embedded binding adds one `attestation-binding` check: it re-appraises offline at the embedded evaluation time (or at `--attestation-fresh`/`--attestation-at <unix>`), requires all approval flags, and recomputes the context digest from receipt fields.

**Limits.** This is not TDX/SEV-SNP/CCA/Nitro quote verification. There is no certificate/endorsement-chain validation, TCB status, revocation lookup, trusted time or key hardware-binding proof. A software key can sign arbitrary claims. The fixtures in the crate and Aegis integration tests are explicitly **software test attesters**, not hardware TEE evidence.

### 3.4 Real zero-knowledge predicates with an issuer-signed passport

`qat-passport/2` separates two mechanisms that were previously conflated:

1. **Plaintext selective disclosure (not ZK):** An issuer signs a Merkle root committing metadata, public attributes and Pedersen commitments for `numeric_private` attributes. A disclosure reveals a value and its opening, plus a sibling path. The verifier reconstructs the issuer root from leaf and siblings and verifies the Ed25519 signature; it never requires the full passport.
2. **Zero-knowledge range predicates (real ZK):** A holder of a `numeric_private` opening `(v, r)` with commitment `C = v·B + r·B_blinding` proves `min ≤ v ≤ max` without revealing `v` or `r`. Bulletproofs 5.0 supports widths `n ∈ {8,16,32,64}`; a naive single shifted proof would leave upper-bound slack. We therefore prove both sides:

```
lower:  C_lo = C - min·B      witness v - min   ∈ [0, 2^bits)
upper:  C_hi = max·B - C      witness max - v   ∈ [0, 2^bits)
```

Each proof uses a domain-separated transcript label binding `issuer_root`, `path`, `min`, `max`, `bits`, commitment and side. Native verification calls `RangeProof::verify_single`; the verifier-only WASM build uses `verify_single_with_rng` with a fresh 32-byte verifier nonce supplied by the caller. The report distinguishes `issuer_signature_valid`, `merkle_inclusion_valid`, `zk_range_proof_valid`, `zero_knowledge`, `disclosures_are_plaintext`, `expired` and a typed verdict.

**What is proven.** Completeness follows from the dual range proofs; soundness follows from Bulletproofs binding and range proof soundness under the Fiat–Shamir transcript; witness privacy follows from Bulletproofs zero-knowledge and Pedersen hiding (with the usual caveat that low-entropy values may be guessable from a commitment if blinding is mishandled). The presentation reveals the issuer root, signature, metadata leaf preimage, predicate bounds, commitment and Merkle path — not the private value, blinding, subject label or unrelated attributes. The privacy test scans serialized range outputs for the 9-digit value, blinding, subject label and other claims.

**What is not proven.** There is no general circuit, zkVM, revocation mechanism, anonymous credential unlinkability, or per-attribute issuer-window enforcement inside the standalone verifier (the honest prover CLI enforces the issuer-allowed window; the verifier verifies the bounds bound into the proof transcript). Plaintext disclosures are clearly labelled `zero_knowledge: false` in mixed presentations. `docs/passport-zk.html` embeds a 379,892-byte verifier WASM module (SHA-256 `44419509a23fc3149a152741bf1f124032acd515cf112499c87401f972588aa4`), has zero external URLs and supports ZK-only, mixed and plaintext samples. A headless-browser run confirmed `VALID · zero_knowledge: true` and parity with the native verifier on seven cases.

### 3.5 QEMU OS/network virtualization proof layer

`tools/qat-vm` adds an actual hypervisor execution layer rather than another copy-on-write file helper:

- **Guest:** Alpine Linux 3.20.9 virt ISO pinned by size and SHA-256 (`0cc777ec…93508`), booted under QEMU 11.2 with WHPX (Hyper-V detected by guest `dmesg`) or TCG fallback.
- **Network namespace probe:** as root inside the guest, `unshare -n` creates a new namespace; only `lo` exists, loopback TCP works, external TCP to `1.1.1.1:443` and DNS to `example.com` fail; the guest's root namespace still reaches the internet via QEMU user-mode SLIRP (root `eth0` DHCP + external TCP/DNS OK), demonstrating the isolation is the namespace, not a missing NIC.
- **Overlay rollback:** a FAT16 base disk in qcow2 is left hash-unchanged. Boot 1 writes a mutation into an overlay; `qemu-img check` passes; the overlay is discarded. Boot 2 from the same base sees only the original baseline file and no mutation.
- **Signed receipt:** `qat-vm.receipt/1` contains QEMU version, accelerator, guest image hash, kernel, network facts, raw probe output, transcript/probe/serial hashes, rollback facts and an Ed25519 signature. Self-test: 25/25; unit/integration tests: 43 OK. A real WHPX run completed in 18.47 s, TCG fallback in 48.17 s.

**Limits.** QEMU user-mode SLIRP is not a host firewall; guest-side network namespaces do not constrain the host; QEMU is not claimed hardened against a hostile guest or kernel; the ISO is pinned by SHA-256 but its GPG signature chain is not verified; no remote attestation of the guest or host is performed.

---

## 4. Implementation and verification surface

| Component | Language | Path | Local verification |
|---|---|---|---|
| Aegis + kernel evidence + EAT binding | Rust | `crates/qat-aegis`, `crates/qat-sandbox`, `crates/qat-cli` | 27 unit + 15 integration + 4 EAT binding + 11 compose tests on Windows |
| EAT/CWT appraiser | Rust | `crates/qat-attest` | 17 appraisal + 1 CLI tests |
| ZK passport | Rust + WASM + JS | `crates/qat-passport`, `tools/qat-ati/src/passport-zk.mjs`, `docs/passport-zk.html` | 19 Rust tests + 228 Node bridge assertions; WASM/native parity 7 cases |
| QEMU VM layer | Python + JS + shell | `tools/qat-vm` | 25/25 self-test, 43 unit/integration tests, WHPX + TCG receipts verified |
| ATI prototypes | Node ESM | `tools/qat-ati` | 14 suites, 392 assertions, 192 adversarial attacks, 0 failures |
| Cross-language reproduction kit (project-run) | Python + Node | `repro/` | Clean v3.0.0 rerun: 170 checks: 166 passed, 0 failed, 4 ZK-only Python skips; 17/17 tamper rejections; 30 verifier self-tests |

The project-run Python kit does not call the Rust verifier for its separate-language checks: it re-implements canonical JSON, receipt hashing, policy/effect/tree roots, Ed25519 signature and hash-chain verification, COSE_Sign1 ES256/EdDSA verification with `cryptography` and `cbor2`, passport Merkle/issuer signature checks, and VM receipt hashing/signature checks. Bulletproofs are intentionally not reimplemented in Python; the browser/WASM verifier is the project's verifier for those proofs and the four skipped subchecks are reported as skipped, never as passed. The Python, Node, Rust and WASM implementations are same-project, not third-party validation.

### 4.1 Measured checks and tamper controls

The Python kit reports 14 Aegis tamper controls, all rejected with the expected check failing: receipt id, stale receipt content, effect root, kernel AppContainer SID, kernel denial-reporting claim, proof bundle signature, proof bundle hash, proof record content, tree root, policy hash, policy verdict, commit consistency, ledger public key and transaction-node binding. Three Sijill tamper controls (record content, bundle signature, bundle hash) are also rejected. Rust tests add four attestation-specific negatives: tampered embedded EAT base64, wrong context subject digest, unattested receipt under a required-attestation policy, and binding+authorization composition counts. Node tests cover 228 passport bridge assertions including boundary and replay negatives.

These are self-run tests and adversarial fixtures, not a claim of exhaustive coverage. The point is falsifiability: every positive check has an explicit negative control, and the command to reproduce each is in the repository.

---

## 5. Threat model and residual risks

| Threat | Mitigation in this work | Residual risk |
|---|---|---|
| Tamper with receipt effects or receipt id | Canonical SHA-256 id, Ed25519-signed Sijill transaction node, independent recompute | Host recorder can lie about observed effects |
| Hide or forge kernel confinement evidence | Fields signed into receipt; schema/backend consistency check; Linux runtime tests | Self-reported by host; no remote attestation; Linux kernel/LSM bugs |
| Replay EAT from another context | 32-byte challenge binds before-root, policy, command and workspace; pinned nonce/measurement/time/debug checks | Pinned key compromise or software attester can sign arbitrary claims; no revocation |
| Forge TEE/hardware evidence | None claimed; pinned-key appraisal only | Hardware quote/endorsement chain not implemented |
| Learn private passport values | Bulletproofs over Pedersen commitments; metadata stripping; privacy scan | Side channels, weak randomization, revocation/unlinkability not addressed |
| Swap passport proof between attributes/passports | Transcript binds issuer root, path, bounds, bits, commitment and side | Issuer compromise; no status freshness beyond expiry |
| Escape VM network isolation | Ephemeral guest, namespace-only probe, no host filesystem shares | QEMU/SLIRP not hostile-guest hardened; host-side namespace not covered |
| Mutate base VM disk | Base hash checked; overlay discarded; second boot sees baseline | Not a host snapshot; no hardware root for VM receipt |
| Vendor claims or "trust us" logs | Offline verifiers, raw evidence + hashes, 17 tamper rejections, explicit skipped checks | No external audit, peer review, customer or standards adoption |

**Key open blocker:** there is no independent human audit or external reproduction. The Python kit is a separate-language implementation *by the project*, not a third party. Hardware attestation requires a platform with a real TEE quote and vendor collateral, which this host does not exercise. Registry credentials (Zenodo/arXiv) are account-owner controlled and were not available on the host.

---

## 6. Related standards and prior work

- **RATS and EAT:** RFC 9334 (Attester/Verifier/Relying Party roles) and RFC 9711 (Entity Attestation Token, April 2025). Our appraisal is a local RATS Verifier result for a single pinned-key EAT; it is not a vendor attestation result.
- **CWT and COSE:** RFC 8392 (CWT, tag 61) and RFC 9052 (COSE structures, `COSE_Sign1`, ES256/EdDSA).
- **Bulletproofs:** Bünz, Bootle, Boneh, Poelstra, Wuille and Maxwell, *Bulletproofs: Short Proofs for Confidential Transactions and More*, IEEE S&P 2018; the Rust `bulletproofs` 5.0 crate implements range proofs over Ristretto.
- **Kernel isolation:** Linux Landlock (unprivileged stacked LSM; ABI 4+ adds TCP bind/connect restrictions), seccomp-bpf, cgroup v2, BPF-LSM; Windows AppContainer and Job Objects. Our tests demonstrate these mechanisms on specific kernels and do not claim universal kernel coverage.
- **Hypervisor:** QEMU 11.2 with WHPX/TCG, Alpine Linux 3.20.9. This is a local proof harness, not a hardened microVM product.
- **Prior QAT work:** `qat-sijill/1` format, Aegis file-effect transactions, optional authorization hash binding, ATI Node prototypes (escrow, transparency log, seals, gate, underwriting). Those remain research previews; see `docs/FRONTIER_STACK.md` for the prior gap register.

---

## 7. Reproduction

```bash
# Rust evidence core
cargo test -p qat-aegis --locked
cargo test -p qat-attest --locked
cargo test -p qat-passport --locked

# ATI prototype suite (auto-builds qat-passport when missing)
node tools/qat-ati/run-all.mjs

# Project-run Python cross-language reproduction (create a venv and install repro/requirements.txt)
python repro/verify.py --all
python repro/scorecard.py

# QEMU guest proof layer
python tools/qat-vm/qat_vm.py verify tools/qat-vm/evidence/receipt.json
python tools/qat-vm/qat_vm.py --self-test
python tools/qat-vm/test_qat_vm.py
```

Key artifacts: `repro/RESULTS.md` / `repro/RESULTS.json` / `repro/METRICS.json`; `docs/release-evidence/linux-sandbox-5a4f039/`; `tools/qat-vm/evidence/`; `docs/wasm/passport-zk.html` and `docs/wasm/passport-zk-screenshot.png`; `docs/EAT_ATTESTATION.md`, `docs/ATTESTATION_BINDING.md`, `docs/PASSPORT_ZK.md`, `docs/KERNEL_EVIDENCE.md`.

---

## 8. Limitations and next research

1. **Hardware-rooted attestation.** Integrate a real confidential-VM collector (Intel TDX, AMD SEV-SNP, NVIDIA confidential computing) plus vendor root/endorsement verification and report-data binding, with negative vectors for wrong measurement, stale TCB, revoked key and borrowed evidence. Until then, EAT appraisal is pinned-key claim verification only.
2. **External audit and third-party reproduction.** Commission an implementation and cryptographic review; publish raw results, corrections and scope.
3. **General policy proofs.** Extend from numeric range predicates to a formally specified policy predicate compiled to a circuit/zkVM, with public-input binding, revocation and unlinkability analysis.
4. **Host-wide network enforcement and hardened VMM.** Bridge the guest namespace probe to host egress policy and a hardened microVM design; test hostile-guest and side-channel scenarios.
5. **Crash-atomic commit and persistent witness.** Replace optimistic file commit with atomic transactions and add external timestamping/witnesses so the recorder is not the only trust root.
6. **Package and registry distribution.** Publish signed crates, npm/PyPI launchers, container images and a DOI after owner-account credentials are configured; add a proper citation record.

---

## References

1. RFC 9711, *The Entity Attestation Token (EAT)*, April 2025. <https://www.rfc-editor.org/rfc/rfc9711.html>
2. RFC 8392, *CBOR Web Token (CWT)*, May 2018. <https://www.rfc-editor.org/rfc/rfc8392.html>
3. RFC 9052, *CBOR Object Signing and Encryption (COSE): Structures and Process*. <https://www.rfc-editor.org/rfc/rfc9052.html>
4. RFC 9334, *Remote ATtestation procedureS (RATS) Architecture*, January 2023. <https://www.rfc-editor.org/rfc/rfc9334.html>
5. B. Bünz et al., *Bulletproofs: Short Proofs for Confidential Transactions and More*, IEEE S&P 2018. <https://eprint.iacr.org/2017/1066>
6. Linux kernel documentation, *Landlock: unprivileged access control*, 2026. <https://docs.kernel.org/userspace-api/landlock.html>
7. QEMU Project, *QEMU documentation*. <https://www.qemu.org/docs/master/>
8. QAT repository, `docs/FRONTIER_STACK.md`, `docs/AEGIS_ARCHITECTURE.md`, `docs/AEGIS_CLAIMS.md`, `docs/PASSPORT_ZK.md`, `docs/EAT_ATTESTATION.md`, `docs/ATTESTATION_BINDING.md`, `tools/qat-vm/README.md`, `repro/README.md`. <https://github.com/Yousofalali/qat>
