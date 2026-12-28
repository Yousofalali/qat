# QAT Cross-language reproduction kit (project-run) (`repro/`)

Cross-language reproduction kit (project-run) for QAT evidence artifacts, merged
on `feat/ati` (PR #102 + signed kernel evidence + EAT/CWT attestation
binding + real Bulletproofs ZK passport + QEMU VM proof layer). Everything here
is self-contained under `repro/` and makes no external network calls or external
side effects.

The kit deliberately separates three things that are easy to conflate:

1. **Separate-language Python implementation (project-run)** — re-implemented from the public
   formats/algorithms using `cryptography`, `blake3`, `cbor2`, and the standard
   library; never calls the Rust verifier for these decisions.
2. **Cross-checked against first-party code** — the Rust `qat aegis verify`
   command and the Node ATI suite. These are run for comparison but are
   **excluded** from project-run Python totals.
3. **Verifier self-tests** — 30 `unittest` tests, also reported separately.

Latest recorded run: clean `v3.0.0` tag worktree at `bc5663b4...` (`dirty=false`,
binary `qat 3.0.0`, sha256 `97d0fbc4...`): **PASS — 170 checks total, 166 passed,
0 failed, 4 skipped (Bulletproof ZK subchecks intentionally delegated to the
same-project WASM/browser verifier)** — see [`RESULTS.md`](RESULTS.md),
[`RESULTS.json`](RESULTS.json), and [`METRICS.json`](METRICS.json).

---

## One-command reproduction

### Windows (PowerShell)

```powershell
# One-time environment (any path outside git works)
py -3.12 -m venv .venv-repro
.venv-repro\Scripts\python.exe -m pip install -r repro\requirements.txt

# From the repository root (the runner invokes `cargo build -p qat-cli --bin qat` if the binary is missing)
.venv-repro\Scripts\python.exe repro\verify.py --all
.venv-repro\Scripts\python.exe repro\scorecard.py

# Or the wrapper (runs verify + scorecard):
pwsh -File repro\run.ps1
```

### Linux / macOS

```bash
python3.12 -m venv .venv-repro
. .venv-repro/bin/activate
python -m pip install -r repro/requirements.txt
cargo build -p qat-cli --bin qat
python repro/verify.py --all
python repro/scorecard.py
# Or: bash repro/run.sh
```

`python repro/verify.py --all` requires Python 3.12 with the pinned packages in
[`requirements.txt`](requirements.txt) (`cryptography==51.0.1`,
`cbor2==6.3.0`, `blake3==1.0.12`, plus `cffi`/`pycparser`), Rust/Cargo for the
first build, and Node.js for the first-party ATI suite. It writes the fresh
demo and isolated Node copy outside git:

- Windows: `<workdir>` (override with `--workdir`, or set `QAT_REPRO_WORK`)
- Linux/macOS: `$TMPDIR/qat-repro-work` (override with `--workdir`)

It generates a **fresh** Aegis demo with:

```text
<repo>/target/debug/qat.exe aegis demo --out <workdir>/aegis-fresh --json
```

(on Unix: `target/debug/qat`). "Fresh" is reproducible in command, options, and
location; the signed bytes differ per run because keys, timestamps, workspace
hash, and AppContainer SID are generated anew. The runner updates
`repro/RESULTS.json` and `repro/RESULTS.md`; `scorecard.py` updates
`repro/METRICS.json`.

Exit code is non-zero on any failed check (including first-party cross-check,
Node ATI suite, or self-tests). Optional EAT/Passport/VM fixtures are present
in this tree; any failure there fails the run.

---

## What the project-run Python kit verifies vs only cross-checks

| Area | Implementation | Classification | Checks |
|---|---|---|---|
| **Aegis `.aegis.json` bundle** | `independent_verify.py::verify_aegis_bundle` | **Python project implementation** | Canonical JSON (sorted keys, compact UTF-8, Rust-compatible string escapes), receipt content id (`qat-aegis/receipt/v1`), measured confinement evidence (`qat.sandbox.report/1` + Windows SID / Landlock / seccomp / BPF-LSM / cgroup / denial_reporting rules), tree roots (`qat-aegis/tree/v1`), tree diff, policy hash (`qat-aegis/policy/v1`), deterministic policy verdict (glob + case rules + global limits + exit/timeout), effect root (`qat-aegis/effects/v1`), effect nodes, transaction node, decision node, ledger anchors, commit consistency, optional authorization-binding structure, and the full embedded Sijill proof. 15 checks unbound (16 bound) — Rust has 14/15 because this kit splits measured confinement evidence into its own check. |
| **Standalone Sijill `.qat-proof`** | `verify_sijill_bundle` | **Python project implementation** | Format/hash/signature; every record's canonical preimage, BLAKE3 id, SHA-256, Ed25519 signature; contiguous sequence, `prev_hash` chain, non-decreasing timestamps, unique ids, parent/endpoint ordering, snapshot `nodes`/`edges` mirror, `head`, `as_of_us`; optional out-of-band key pin. |
| **Tamper controls** | `verify.py::run_aegis_tamper_suite`, `run_proof_tamper_suite` | **Python project implementation negative controls** | 14 Aegis mutations (receipt id, stale content, effect root, kernel SID, denial reporting, bundle signature, bundle hash, proof record, tree root, policy hash, policy verdict, commit record, ledger key, transaction binding) + 3 Sijill mutations (record content, bundle signature, bundle hash). Every case must be rejected with the expected check failing. |
| **EAT/CWT COSE_Sign1** | `verify_eat_token`, `verify_eat_binding` | **Python project implementation** — **24/24 checks** | COSE_Sign1 parsing (bare, tag 18, tag 61, nested 61(18)); ES256 P-256 and EdDSA Ed25519 signatures over `Sig_structure`; CWT/EAT claim profile; pinned key fingerprint; exact nonce/measurement/subject digest, time window, `dbgstat` and `require_secure`; `qat-attestation-binding/1` structure, evidence hash, re-appraisal, copies and appraisal digest. Fixture is a software-only test attester (`repro/fixtures/eat/software-es256.binding.json`). |
| **Passport** | `verify_passport_document` | **Python project implementation** — **39/43 passed, 4 ZK subchecks skipped by design** | Full passport root recomputation and Ed25519 issuer signature; metadata binding/hash/leaf inclusion; disclosure public leaf + Merkle path; range commitment leaf path; pins and freshness. **Bulletproofs are NOT verified in Python** — the same-project 379,892-byte browser/WASM verifier (`docs/passport-zk.html`, exercised by `tools/qat-ati/test13.mjs`) verifies the ZK proofs. Numeric-private Pedersen openings are not re-verified in Python; only Merkle inclusion of the stated commitment is checked. |
| **qat-vm receipt** | `verify_vm_receipt` | **Python project implementation** — **20/20 checks** | `qat-vm.receipt/1` canonical unsigned-payload SHA-256, Ed25519 signature, embedded/pinned key-id binding, transcript SHA-256, guest-probe raw-output SHA-256, companion serial summary SHA-256/bytes. Both WHPX and TCG receipts verified. Does not re-run QEMU or the guest probe/rollback state machine. |
| **Verifier self-tests** | `test_independent.py` | **Self-tests, separate** | 30 `unittest` cases: canonical JSON vectors, glob rules, all confinement backend branches, Aegis positive/negative tampering, Sijill pin/tamper, synthetic ES256/EdDSA EAT tokens + binding re-appraisal, synthetic passport passport/disclosure/range documents, synthetic VM receipt signing/tampering. |
| **Rust Aegis verifier** | `qat aegis verify --json` | **First-party cross-check, excluded from totals** | Runs on fresh allowed/blocked bundles; compares `valid`, receipt id, proof head, and all common check IDs with the Python results. |
| **Node ATI suite** | copied `tools/qat-ati`, then `node run-all.mjs` | **First-party cross-language execution, excluded from totals** | Runs in `<workdir>/ati-copy` so the tracked `tools/qat-ati/SHIP_REPORT.json` is never modified. Fresh run: **392 assertions passed, 192 adversarial attacks, 0 failing suites, 14 suites** (including the real ZK passport bridge test13). Checked-in SHIP_REPORT matches the live run exactly (delta 0). |

---

## Latest results

- Verdict: **PASS**
- `checks_total`: **170** = `passed` **166** + `failed` **0** + `skipped` **4**
  - `aegis_fresh_independent`: 34/34 (two fresh bundles × 15 independent
    checks + `fresh-measured-evidence` + `demo-semantics`)
  - `aegis_fixtures_independent`: 30/30 (two captured measured-evidence bundles)
  - `sijill_proofs_independent`: 2/2
  - `aegis_tamper_independent`: 14/14 rejected
  - `sijill_tamper_independent`: 3/3 rejected
  - `eat_cwt_fixtures_independent`: 24/24
  - `passport_fixtures_independent`: 39 passed, 4 skipped (Bulletproof ZK only)
  - `vm_receipts_independent`: 20/20 (WHPX + TCG receipts)
- `tamper_rejections`: **17 / 17**
- First-party (not counted): Rust cross-check 2/2 agreed; Node ATI 14 suites,
  392 assertions, 192 adversarial attacks, 0 failing suites; verifier
  self-tests 30 tests OK.
- Recorded cargo test evidence (parsed, not rerun by this kit): `qat-aegis`
  48 passed, `qat-sandbox` 17 passed, from
  `docs/release-evidence/aegis-preview/raw/*.tests.stdout.txt`.

Fresh measured evidence in this worktree's run is Windows
`windows-appcontainer-job` with `report_schema: qat.sandbox.report/1` and a
measured `S-1-15-2-*` AppContainer SID; both fresh bundles pass the additional
`fresh-measured-evidence` gate. Legacy five-field confinement summaries remain
accepted for compatibility (with `measured_evidence=false`), matching the Rust
verifier.

---

## EAT / Passport / VM fixture integration

Fixture layouts and example commands are documented in
[`fixtures/README.md`](fixtures/README.md). Summary:

- **EAT** (`repro/fixtures/eat/`): present —
  `qat-attestation-binding/1` `*.binding.json`, or a manifest/policy JSON plus
  `*.cbor` token with pinned `trust_key` and `algorithm` (`es256`/`eddsa`). The
  fixture was generated by `cargo run -p qat-attest --example software_demo_attester
  -- --out-dir repro/fixtures/eat` (software-only test attester, NOT hardware TEE).
- **Passport** (`repro/fixtures/passport/`): present —
  public passport/disclosure/presentation/range JSON plus optional
  `policy.json` containing `now_unix` and optional pins
  (`expected_issuer_public_key`, `expected_root`, `expected_nonce`). Do not
  commit seeds or `openings.json`. Python checks Ed25519 + Merkle; each
  Bulletproofs portion is emitted as a **SKIPPED** subcheck with the
  browser/WASM verifier named as the verifier (never faked).
- **VM** (`tools/qat-vm/evidence/`, auto-discovered): present —
  `receipt.json`, adjacent `qat-vm-public.pem`, and the referenced
  `serial_summary.txt` (WHPX and TCG fallback, 20/20 checks).

After adding fixtures:

```bash
python repro/verify.py --all
python repro/scorecard.py
```

All three optional sections are now **PASS**. Any regression makes the run exit
non-zero. The only skipped subchecks are the four Bulletproofs range proofs
Python deliberately does not reimplement; `node tools/qat-ati/test13.mjs` and
the browser page verify them through the real verifier-only WASM module.

---

## Exact limits (do not overclaim)

- **Project-run is not independent validation.** These Python checks are self-measurements
   written from the documented formats/algorithms; no external audit or
   certification exists.
- **Self-consistent vs pinned.** Aegis/Sijill proofs without an out-of-band
  pinned public key prove internal consistency under the embedded key. The
  fresh demo bundles use per-run generated keys; pass `--public-key` or the
  library `expected_public_key` to pin.
- **Aegis scope.** Regular-file content effects in a trial copy; recorder/host
  trusted; not an OS sandbox escape test, not a complete sandbox audit, not
  production-ready. Mode/metadata effects are out of scope. Signed previews
  are display hints and are not re-derived from tree hashes.
- **Canonical JSON.** Exact for the integer/string/bool/null values used by the
  signed Aegis/Sijill/Passport formats, including control-character escapes,
  Unicode literal output, and nested key sorting. Floats do not appear in
  these wire formats; Python rejects non-finite floats and uses Python JSON
  float formatting if one ever appears. Passport canonicalization rejects all
  floats as required by its spec.
- **EAT/CWT.** Software test attesters only; no hardware quote, TEE, vendor
  root, revocation, or trusted time is verified. Hardware attestation is out
  of scope.
- **Passport.** Bulletproofs range proofs are not verified in Python; the
  same-project browser/WASM verifier is the verifier for Bulletproofs. Numeric
  private disclosure openings (Pedersen commitments) are not recomputed in
  Python; only Merkle inclusion of the stated commitment is checked and the
  limitation is reported. No seed/opening files may be committed.
- **VM.** Signature/hash checks only; no QEMU re-run, no full probe-output
  semantic re-parse, no rollback state-machine re-execution.
- **Volatile fresh artifacts.** Fresh Aegis bundle hashes, receipt ids, and
  duration change every run; committed `RESULTS.json`/`RESULTS.md` are one
  observed run. Captured fixtures under `repro/fixtures/aegis/` are stable
  offline regression inputs and contain no private keys.
- **No benchmark/speedup claim.** `scorecard.py` records coverage/correctness
  counts and test-evidence counts only. It explicitly computes no latency,
  throughput, or `100x` speedup, and records the fresh-vs-checked-in ATI
  assertion discrepancy (−5) rather than converting it into a gain.
- **ATI is first-party.** The Node suite is executed cross-language in an
  isolated copy, not treated as third-party verification. 192 adversarial
  attacks with 0 escaped are the suite's own reported result, not a claim made
  by this Python verifier.
- **Local side effects only.** Fresh demo and Node copy live under the work
  directory; results and metrics are written under `repro/`. No commits,
  pushes, network calls, or edits outside `repro/` are performed by the kit
  (the initial one-time `cargo build` writes only ignored `target/`).

---

## Files

| File | Purpose |
|---|---|
| `independent_verify.py` | Pure Python verifier library + small CLI (`aegis`, `proof`, `eat-binding`, `passport`, `vm`). |
| `verify.py` | End-to-end runner → `RESULTS.json`, `RESULTS.md`; exit non-zero on failure. |
| `scorecard.py` | Objective before/after/next metrics → `METRICS.json`, including discrepancy reporting. |
| `test_independent.py` | 30 `unittest` self-tests (positive + required negative/tamper vectors). |
| `requirements.txt` | Pinned Python packages for the reproduction environment. |
| `run.ps1`, `run.sh` | Convenience wrappers (`verify.py --all` + `scorecard.py`). |
| `fixtures/aegis/*.aegis.json` | Small captured fresh Aegis bundles (measured Windows evidence, public keys only). |
| `fixtures/README.md` | Fixture layout and merge-time integration commands for EAT/Passport/VM. |
| `RESULTS.json`, `RESULTS.md`, `METRICS.json` | Latest observed run artifacts (committed with the kit as evidence of this run). |
