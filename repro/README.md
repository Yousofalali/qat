# QAT Independent Reproduction Kit (`repro/`)

Independent cross-language reproduction kit for QAT evidence artifacts on
branch `feat/ati-repro` (based on `feat/ati` / PR #102 + signed kernel
evidence). Everything here is new and self-contained under `repro/`. It does
not modify Cargo files, crates, `tools/qat-ati`, docs, or workflows, and makes
no external network calls or external side effects.

The kit deliberately separates three things that are easy to conflate:

1. **Independently verified in Python** — re-implemented from the public
   formats/algorithms using `cryptography`, `blake3`, `cbor2`, and the standard
   library; never calls the Rust verifier for these decisions.
2. **Cross-checked against first-party code** — the Rust `qat aegis verify`
   command and the Node ATI suite. These are run for comparison but are
   **excluded** from independent totals.
3. **Verifier self-tests** — 30 `unittest` tests, also reported separately.

Latest committed run: **PASS** — see [`RESULTS.md`](RESULTS.md),
[`RESULTS.json`](RESULTS.json), and [`METRICS.json`](METRICS.json).

---

## One-command reproduction

### Windows (PowerShell)

```powershell
# One-time environment (already created at <local path> on this workstation)
py -3.12 -m venv <local path>
<local path> -m pip install -r repro\requirements.txt

# From the repository root (the runner invokes `cargo build -p qat-cli --bin qat` if the binary is missing)
<local path> repro\verify.py --all
<local path> repro\scorecard.py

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

- Windows: `<local path>`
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
Node ATI suite, or self-tests). Missing optional EAT/Passport/VM fixtures are
**SKIPPED**, not failures; when fixtures exist, any failure there fails the run.

---

## What is independently verified vs only cross-checked

| Area | Implementation | Classification | Checks |
|---|---|---|---|
| **Aegis `.aegis.json` bundle** | `independent_verify.py::verify_aegis_bundle` | **Independent Python** | Canonical JSON (sorted keys, compact UTF-8, Rust-compatible string escapes), receipt content id (`qat-aegis/receipt/v1`), measured confinement evidence (`qat.sandbox.report/1` + Windows SID / Landlock / seccomp / BPF-LSM / cgroup / denial_reporting rules), tree roots (`qat-aegis/tree/v1`), tree diff, policy hash (`qat-aegis/policy/v1`), deterministic policy verdict (glob + case rules + global limits + exit/timeout), effect root (`qat-aegis/effects/v1`), effect nodes, transaction node, decision node, ledger anchors, commit consistency, optional authorization-binding structure, and the full embedded Sijill proof. 15 checks unbound (16 bound) — Rust has 14/15 because this kit splits measured confinement evidence into its own check. |
| **Standalone Sijill `.qat-proof`** | `verify_sijill_bundle` | **Independent Python** | Format/hash/signature; every record's canonical preimage, BLAKE3 id, SHA-256, Ed25519 signature; contiguous sequence, `prev_hash` chain, non-decreasing timestamps, unique ids, parent/endpoint ordering, snapshot `nodes`/`edges` mirror, `head`, `as_of_us`; optional out-of-band key pin. |
| **Tamper controls** | `verify.py::run_aegis_tamper_suite`, `run_proof_tamper_suite` | **Independent Python negative controls** | 14 Aegis mutations (receipt id, stale content, effect root, kernel SID, denial reporting, bundle signature, bundle hash, proof record, tree root, policy hash, policy verdict, commit record, ledger key, transaction binding) + 3 Sijill mutations (record content, bundle signature, bundle hash). Every case must be rejected with the expected check failing. |
| **EAT/CWT COSE_Sign1** | `verify_eat_token`, `verify_eat_binding` | **Independent Python** (currently **SKIPPED**) | COSE_Sign1 parsing (bare, tag 18, tag 61, nested 61(18)); ES256 P-256 and EdDSA Ed25519 signatures over `Sig_structure`; CWT/EAT claim profile; pinned key fingerprint; exact nonce/measurement/subject digest, time window, `dbgstat` and `require_secure`; `qat-attestation-binding/1` structure, evidence hash, re-appraisal, copies and appraisal digest. No fixtures are present in this tree yet. |
| **Passport** | `verify_passport_document` | **Independent Python** (currently **SKIPPED**) | Full passport root recomputation and Ed25519 issuer signature; metadata binding/hash/leaf inclusion; disclosure public leaf + Merkle path; range commitment leaf path; pins and freshness. **Bulletproofs are NOT verified in Python** — the browser/WASM verifier remains their independent verifier. Numeric-private Pedersen openings are not re-verified in Python; only Merkle inclusion of the stated commitment is checked. |
| **qat-vm receipt** | `verify_vm_receipt` | **Independent Python** (currently **SKIPPED**) | `qat-vm.receipt/1` canonical unsigned-payload SHA-256, Ed25519 signature, embedded/pinned key-id binding, transcript SHA-256, guest-probe raw-output SHA-256, companion serial summary SHA-256/bytes. Does not re-run QEMU or the guest probe/rollback state machine. |
| **Verifier self-tests** | `test_independent.py` | **Self-tests, separate** | 30 `unittest` cases: canonical JSON vectors, glob rules, all confinement backend branches, Aegis positive/negative tampering, Sijill pin/tamper, synthetic ES256/EdDSA EAT tokens + binding re-appraisal, synthetic passport passport/disclosure/range documents, synthetic VM receipt signing/tampering. |
| **Rust Aegis verifier** | `qat aegis verify --json` | **First-party cross-check, excluded from totals** | Runs on fresh allowed/blocked bundles; compares `valid`, receipt id, proof head, and all common check IDs with the Python results. |
| **Node ATI suite** | copied `tools/qat-ati`, then `node run-all.mjs` | **First-party cross-language execution, excluded from totals** | Runs in `<workdir>/ati-copy` so the tracked `tools/qat-ati/SHIP_REPORT.json` is never modified. Fresh run: 164 assertions passed, 192 adversarial attacks, 0 failing suites, 13 suites. |

### Important discrepancy found in first-party ATI reporting

The fresh isolated Node run reports **164** assertions, while the checked-in
`tools/qat-ati/SHIP_REPORT.json` claims **169**. Per-suite comparison shows
only `test2` differs: checked-in `29` vs fresh `24`; `tools/qat-ati/test2.mjs`
contains 24 `assert(` calls. The Node suite still exits 0 with zero failing
suites. This kit reports both values and does not hide the −5 discrepancy;
`METRICS.json` records it under `first_party_ati.discrepancies`. (The tracked
`tools/qat-ati/README.md` also mentions 18 assertions for `test2`, a third
stale number.) Reconciling those checked-in docs/reports is left to the owner
of `tools/qat-ati` because this kit must not modify that directory.

---

## Latest results (this worktree)

- Verdict: **PASS**
- `checks_total`: **86** = `passed` **83** + `failed` **0** + `skipped` **3**
  - `aegis_fresh_independent`: 34/34 (two fresh bundles × 15 independent
    checks + `fresh-measured-evidence` + `demo-semantics`)
  - `aegis_fixtures_independent`: 30/30 (two captured measured-evidence bundles)
  - `sijill_proofs_independent`: 2/2
  - `aegis_tamper_independent`: 14/14 rejected
  - `sijill_tamper_independent`: 3/3 rejected
  - `eat_cwt_fixtures_independent`, `passport_fixtures_independent`,
    `vm_receipts_independent`: 1 skipped each (no fixtures in this tree yet)
- `tamper_rejections`: **17 / 17**
- First-party (not counted): Rust cross-check 2/2 agreed; Node ATI 13 suites,
  164 assertions, 192 adversarial attacks, 0 failing suites; verifier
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

## Integrating EAT / Passport / VM fixtures after branch merges

Fixture layouts and example commands are documented in
[`fixtures/README.md`](fixtures/README.md). Summary:

- **EAT** (`repro/fixtures/eat/` or `crates/qat-attest/`): drop a
  `qat-attestation-binding/1` `*.binding.json`, or a manifest/policy JSON plus
  `*.cbor` token with pinned `trust_key` and `algorithm` (`es256`/`eddsa`).
  Optional policy keys: `expected_nonce`, `expected_measurement`,
  `expected_subject_digest`, `require_secure`, `now_unix_secs`,
  `clock_skew_secs`.
- **Passport** (`repro/fixtures/passport/` or `crates/qat-passport/`): drop
  public passport/disclosure/presentation/range JSON plus optional
  `policy.json` containing `now_unix` and optional pins
  (`expected_issuer_public_key`, `expected_root`, `expected_nonce`). Do not
  commit seeds or `openings.json`. Python will check Ed25519 + Merkle; any
  Bulletproofs portion will be emitted as a **SKIPPED** subcheck with the
  browser/WASM verifier named as the verifier (never faked).
- **VM** (`tools/qat-vm/evidence/` or `repro/fixtures/vm/`): drop
  `receipt.json`, adjacent `qat-vm-public.pem`, and the referenced
  `serial_summary.txt`. Only public files. The verifier was additionally
  smoke-tested read-only against the sibling worktree's
  `tools/qat-vm/evidence/{receipt.json,qat-vm-public.pem,serial_summary.txt}`:
  all 10 checks passed (pinned adjacent key, payload SHA-256, Ed25519
  signature, transcript/probe/serial hashes). It is not counted in this
  worktree's results until the VM branch or fixtures are merged here.

After adding fixtures:

```bash
python repro/verify.py --all
python repro/scorecard.py
```

The three previously skipped sections should transition from **SKIPPED** to
**PASS** (with a skipped Bulletproofs subcheck where applicable), and any
failure will make the run exit non-zero.

Discovery for all three optional sections was smoke-tested with temporary
public fixtures (then removed): a synthetic `qat-attestation-binding/1` gave
24/24 EAT checks, a synthetic public passport disclosure gave 8/8 checks, and
the sibling VM evidence gave 10/10 checks.

---

## Exact limits (do not overclaim)

- **Independent isn't audited.** These Python checks are self-measurements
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
  browser/WASM verifier is the independent Bulletproofs verifier. Numeric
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
  isolated copy, not treated as an independent verifier. 192 adversarial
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
