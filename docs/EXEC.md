# qat-exec — capability-safe WASM execution kernel

`qat-exec` is a new v2.0.0 crate (`crates/qat-exec`, lib `qat_exec` + binary
`qat-exec`) that runs one **untrusted core WebAssembly module** in a Wasmtime
sandbox with an empty WASI preview1 context, and exposes exactly two
non-WASI host capabilities (`qat:cap.constant`, `qat:cap.now`) that are
authorized by a pinned Ed25519 **decision certificate** before they return
anything.

This page states what actually runs, what is tested, and what is *not*
claimed. The scope is deliberately small: two harmless host capabilities, not
a general filesystem/network capability set.

## Quick start

```powershell
# 1. Build and test (the crate is a workspace member)
cargo test -p qat-exec

# 2. Operator side: create an issuer key (writes a 64-hex seed, prints the public key)
cargo run -p qat-exec -- keygen --out issuer.key
# {"seed_file":"issuer.key","public_key":"<64 hex>"}

# 3. Mint a decision certificate bound to one module + capability + argument
cargo run -p qat-exec -- mint-cert --key issuer.key `
  --wasm crates/qat-exec/tests/fixtures/cap_constant.wat `
  --action constant --ttl-secs 60 --out cert.json

# 4. Run the untrusted module with the pinned issuer key and certificate
cargo run -p qat-exec -- run `
  --wasm crates/qat-exec/tests/fixtures/cap_constant.wat `
  --cert cert.json --issuer-key <64-hex-public-key>
# {"module_sha256":"...","certificate":"valid","outcome":{"kind":"return","result":20820},...}
```

Omit `--cert` and the same guest still runs, but `qat:cap.constant` returns
`-1` (`missing_cert`) and the report records the denial. Omit `--issuer-key`
and every certificate is untrusted (`-3`). A certificate is never trusted
merely because it names its own `issuer_public_key`.

`--wasm` accepts binary `.wasm` or WAT text (Wasmtime's `wat` feature is
enabled). The test fixtures are `.wat`.

### CLI summary

| command | purpose |
| --- | --- |
| `qat-exec run --wasm FILE [--cert FILE] [--issuer-key HEX\|FILE] [--fuel N] [--timeout-ms N] [--max-memory-bytes N] [--max-table-elements N]` | Run one module, print a JSON [`ExecReport`](../crates/qat-exec/src/runtime.rs) to stdout, diagnostics to stderr. This standalone binary does **not** write the ledger. |
| `qat exec --wasm FILE [--cert FILE] [--issuer-key HEX\|FILE] [--home DIR]` | Same kernel run, then append a signed ledger node with the module SHA-256 and the report SHA-256. Use this path when the run is presented as evidence. A WASI `_start` guest that exits nonzero still records the ledger node, prints `"ok": false`, and returns that guest exit code. |
| `qat-exec keygen --out FILE` | Create a new Ed25519 issuer seed (64 hex chars). Never overwrites an existing file. Prints `{seed_file, public_key}`. |
| `qat-exec mint-cert --key FILE --wasm FILE --action NAME [--arg N] [--allow NAME]... [--ttl-secs N] [--cert-id ID] --out FILE` | Sign a decision certificate for the module SHA-256 + action + arg. `--allow` defaults to `--action`. |
| `qat-exec request-hash --wasm FILE --action NAME [--arg N]` | Print the 64-hex capability request hash that a certificate must carry. |

`run` exit codes:

* `0` — the guest completed: `run() -> i64` returned, or `_start` exited 0.
* `1..125` — a WASI `_start` guest called `proc_exit(code)` with that code.
* `1` — CLI/IO error, malformed module, invalid arguments/issuer key.
* `3` — guest trapped, or exceeded fuel / wall-clock / memory limits.

Clipped/unknown CLI usage exits through clap with its own exit code.

`run` prints one JSON object, for example:

```json
{
  "module_sha256": "00c5343aed14737c6be04bc264b92d3867b8a2f5a557daa758770fb0a2246db7",
  "certificate": "valid",
  "outcome": {"kind": "return", "result": 20820},
  "fuel_consumed": 3,
  "elapsed_us": 118,
  "capabilities": [
    {"action": "constant", "arg": 0, "allowed": true, "returned": 20820}
  ]
}
```

(Actual output from the recorded demo run on 2026-12-20; `elapsed_us` varies.)

## What runs

For each `run`, `qat-exec`:

1. SHA-256s the module bytes, parses the optional certificate JSON, and parses
   the optional pinned issuer public key.
2. Builds a fresh Wasmtime `Engine` with fuel metering and epoch interruption,
   compiles the module, and builds a `Linker` with:
   * the WASI preview1 imports from `wasmtime-wasi` (pinned `=36.0.25` in the
     workspace, same Wasmtime version as `qat-rsi`), and
   * two qat-exec imports, `qat:cap.constant` and `qat:cap.now`.
3. Builds the WASI context **empty** (see below), a fresh `Store` with store
   limits, fuel, and an epoch deadline. A watchdog thread bumps the engine
   epoch after `--timeout-ms`.
4. Instantiates the module. A module exporting `_start() -> ()` is run as a
   WASI command; `proc_exit(code)` becomes `outcome: {kind:"exit", code}`.
   Otherwise a module exporting `run() -> i64` is called and its value becomes
   `outcome: {kind:"return", result}`. Anything else is an error.
5. Each call to a gated capability runs the certificate checks, then either
   computes the value or returns a negative denial code, and appends a
   `CapabilityEvent` to the report.

### WASI context (empty by default)

* no preopened directories (no `--dir`, no `preopen_dir` call anywhere),
* no environment variables (never calls `inherit_env`),
* no arguments (never calls `inherit_args`),
* stdin closed; stdout/stderr are discard sinks (never calls `inherit_stdio`),
* `allow_tcp(false)`, `allow_udp(false)`, `allow_ip_name_lookup(false)`.

The test guest [`fs_probe.wat`](../crates/qat-exec/tests/fixtures/fs_probe.wat)
calls `path_open(fd=3, "/etc/passwd")` and exits with the WASI errno. It exits
**8 (EBADF)**, proving there is no fd 3 / no preopen — not merely that a path
was absent.

### Resource limits (defaults)

| limit | default | enforcement |
| --- | --- | --- |
| fuel | 50,000,000 | Wasmtime `Config::consume_fuel`; exhaustion → `ExecError::Limit` |
| wall timeout | 5,000 ms | epoch interruption + watchdog thread → `ExecError::Limit` |
| linear memory | 64 MiB | `StoreLimitsBuilder::memory_size` |
| tables | 100,000 elements | `StoreLimitsBuilder::table_elements` |
| instances/tables/memories | 16/16/4 | `StoreLimitsBuilder` |

Limits are validated (`fuel > 0`, timeout > 0, memory ≥ 1 MiB, tables > 0) so a
zero cannot silently disable a layer. The watchdog is signalled through a
channel and joined; it does not increment the epoch after a normal return.

## Guest ABI and host capabilities

The only non-WASI imports linked are:

| import | signature | allowed value | denied value |
| --- | --- | --- | --- |
| `qat:cap.constant` | `() -> i32` | `0x5154` (20820, "QT") | negative [`DenyCode`] |
| `qat:cap.now` | `() -> i64` | run-start Unix time in seconds (`now_us / 1_000_000`) | negative `DenyCode` |

`qat:cap.now` is authorization-checked like any other capability, but note the
honest limit below: WASI preview1 already exposes `clock_time_get` and
`random_get` directly, so `now` is illustrative, not a confidentiality
boundary. `constant` is the harmless capability used by the main tests.

Unknown imports (for example `qat:cap.read`) are not linked: instantiation
fails. There is **no** filesystem read/write, process, network, environment
or input capability in this crate.

### Denial codes

Denials are returned to the guest as negative integers (not traps), and are
recorded in `report.capabilities[i]`:

| code | label | meaning |
| --- | --- | --- |
| `-1` | `missing_cert` | no certificate supplied |
| `-2` | `invalid_cert` | certificate JSON/shape/version invalid |
| `-3` | `untrusted_issuer` | no pinned issuer key, or issuer mismatch |
| `-4` | `bad_signature` | Ed25519 signature failed strict verification |
| `-5` | `expired` | `now_us >= expires_at_us` |
| `-6` | `not_yet_valid` | `now_us < not_before_us` |
| `-7` | `action_not_allowed` | action not in `allowed_actions` |
| `-8` | `request_hash_mismatch` | request hash ≠ module SHA-256 + action + arg |

Checks run in the order: presence/shape → pinned issuer → signature → time
window → action scope → request hash. `report.certificate` reports the
gate-level state (`valid`, `missing_cert`, `invalid_cert`, `untrusted_issuer`,
`bad_signature`, `not_yet_valid`, `expired`), ignoring the action scope and
request hash.

## Decision certificates

JSON object, no extra fields (`deny_unknown_fields`):

```json
{
  "version": "qat-exec.decision.v1",
  "cert_id": "cert-1800000000000000",
  "request_hash": "<64 lowercase hex BLAKE3>",
  "allowed_actions": ["constant"],
  "not_before_us": 1799999995000000,
  "expires_at_us": 1800000060000000,
  "issuer_public_key": "<64 lowercase hex Ed25519>",
  "signature": "<128 lowercase hex Ed25519>"
}
```

Timestamps are Unix **microseconds**. Validity is half-open:
`not_before_us <= now_us < expires_at_us`. `not_before_us` is the lower bound
and `expires_at_us` the exclusive upper bound; both are checked.

### What the signature covers

The Ed25519 signature is over the concatenation

```text
b"qat-exec.decision.v1\0" ||
{"version":"qat-exec.decision.v1","cert_id":"…","request_hash":"…",
 "allowed_actions":["constant"],"not_before_us":1799999995000000,
 "expires_at_us":1800000060000000,"issuer_public_key":"…"}
```

The JSON is the compact serialization of the fields **except `signature`**, in
declaration order: `version`, `cert_id`, `request_hash`, `allowed_actions`,
`not_before_us`, `expires_at_us`, `issuer_public_key`.
`DecisionCertificate::signing_payload()` in
[`cert.rs`](../crates/qat-exec/src/cert.rs) is the reference implementation;
verification re-serializes parsed fields (so whitespace/key order in the file
does not matter). Signing uses `ed25519-dalek` 3.0 `verify_strict`.

### What `request_hash` covers

```text
request_hash = hex(BLAKE3(
    b"qat-exec.capability-request.v1\0" ||
    {"action":"constant","arg":0,"module_sha256":"<64 lowercase hex SHA-256 of module bytes>"}
))
```

The JSON object has exactly those three fields in that order, compact.
`module_sha256` is the SHA-256 of the module bytes (so a certificate minted
for one module cannot be replayed with a different module that calls the same
capability); `arg` is an `i64` (0 for the two no-argument capabilities).

`allowed_actions` is a separate exact-match scope list. There are **no
wildcards**: `"*"` is just a literal string and matches no real action. The
requested action must be in both `allowed_actions` and (as part of the request
hash) the approved request.

### Trust anchor

The verifier must be given the issuer public key out of band via
`--issuer-key` (64 hex chars, or a file containing them). The kernel requires
`certificate.issuer_public_key == hex(pinned_key)` and a valid signature under
that pinned key. Without `--issuer-key`, nothing is trusted and all gated
calls deny. `qat-exec keygen`/`mint-cert` are operator conveniences; the
certificate format is deliberately simple enough to mint from any signer.

### Ordering and clock

`now_us` is fixed at run start and used for every call in that run and by
`qat:cap.now`. Expiry is therefore checked against the run-start clock, not
re-read per host call. The wall-clock watchdog bounds how long a run can
continue (default 5 s), but a certificate that expires mid-run is still
accepted for the remainder of that run. There is no revocation, nonce,
one-time use, or replay cache: a certificate can be replayed by whoever holds
it (and the module bytes / pinned key) until it expires.

## What is tested

`cargo test -p qat-exec` runs two integration test files plus the library
doctest. Fixtures in `crates/qat-exec/tests/fixtures/` are `.wat` and are
compiled by Wasmtime's `wat` support; no prebuilt binaries are committed.

[`tests/exec_kernel.rs`](../crates/qat-exec/tests/exec_kernel.rs) (fixed clock
`NOW_US`, fixed test key):

* `wasi_filesystem_is_denied_without_preopens` — `path_open` guest exits with
  WASI `EBADF` (8) because there is no preopen (requirement a).
* `gated_capability_without_certificate_is_denied` — no cert → `-1`
  (`missing_cert`) (requirement b).
* `certificate_without_a_pinned_issuer_key_is_denied` — no key / wrong key →
  `-3` (`untrusted_issuer`).
* `valid_certificate_allows_gated_constant` — valid cert → `20820` (requirement c).
* `valid_certificate_allows_gated_clock` — valid cert → run-start seconds.
* `execute_uses_the_real_host_clock` — real-clock path works.
* `expired_certificate_is_denied` — `expires_at_us` in the past → `-5`
  (`expired`) (requirement d).
* `certificate_not_yet_valid_is_denied` — future `not_before_us` → `-6`.
* `tampered_signature_is_denied` — one hex digit flipped → `-4`.
* `action_outside_allowed_scope_is_denied` — scope lacks action → `-7`.
* `request_hash_mismatch_is_denied` — cert for another module, or for another
  action with matching scope, → `-8`.
* `malformed_certificate_is_denied` — invalid JSON → `-2` (the guest runs and
  observes the denial).
* `unknown_host_import_is_rejected` — `qat:cap.read` is not linked.
* `certificate_signature_verifies_and_rejects_tampering`,
  `request_hash_binds_module_action_and_argument` — primitives.
* `fuel_exhaustion_is_reported_as_a_limit_error` — infinite-loop guest with a
  100k fuel budget → `ExecError::Limit`.
* `wall_clock_timeout_is_reported_as_a_limit_error` — infinite-loop guest with
  100 ms timeout → `ExecError::Limit`.

[`tests/cli.rs`](../crates/qat-exec/tests/cli.rs) invokes the built binary:

* `cli_keygen_mint_and_run_allows_capability` — keygen → mint-cert → run with
  valid cert; stdout report has `outcome.result = 20820`, `certificate =
  "valid"`, allowed capability event; keygen never overwrites a seed file.
* `cli_denies_without_certificate_and_fs_probe_exits_with_errno` — no cert
  → `-1`; FS probe CLI exit code is 8 and report says exit 8.
* `cli_denies_certificate_with_untrusted_issuer` — wrong pinned key → `-3`.

Observed evidence is recorded in
`.state/evidence/qat-exec-tests.log` (test summary and `cargo test` output)
and `.state/evidence/qat-exec-demo.log` (keygen → mint → run walkthrough).

Observed on 2026-12-20 (Windows, `rustc 1.100.1`, `wasmtime`/`wasmtime-wasi`
36.0.25, `cargo test -p qat-exec` in a dedicated `target/qat-exec-build`):

```text
tests/cli.rs           3 passed; 0 failed
tests/exec_kernel.rs  17 passed; 0 failed
Doc-tests qat_exec     1 passed; 0 failed
```

The recorded CLI demo (`keygen` → `mint-cert` → `run`, 60 s TTL) produced:

```text
valid cert  : {"certificate":"valid","outcome":{"kind":"return","result":20820},...}  exit 0
no cert     : {"certificate":"missing_cert","outcome":{"kind":"return","result":-1},
               "capabilities":[{"action":"constant","arg":0,"allowed":false,
                                "deny_code":"missing_cert","returned":-1}]}            exit 0
fs_probe    : {"certificate":"missing_cert","outcome":{"kind":"exit","code":8},...}  exit 8
```

## Threat model

### Assets

* Host filesystem/network/environment/process authority (must not leak to the
  guest).
* Integrity of the authorization decision: a module must not be able to obtain
  a gated capability value without a valid, unexpired certificate from the
  pinned issuer for that exact module/action/argument.
* Host availability: a hostile module must not hang or exhaust host resources
  beyond the configured limits.

### Adversary

An attacker who controls the **module bytes** (and can choose WAT/Wasm
imports) but does **not** hold the Ed25519 issuer seed, and may supply or
tamper with the certificate file. The attacker can call any linked import,
loop forever, allocate up to the store limits, and choose the module hash.
They can also choose the `--wasm` file and `--cert` file passed to the CLI.

### Trusted computing base

* The host process, `qat-exec`'s Rust code (Wasmtime, `wasmtime-wasi`,
  `ed25519-dalek`, `blake3`, `sha2`), the OS, and the Wasmtime compiler.
* The Ed25519 issuer **private seed** and the out-of-band pinning of its public
  key (`--issuer-key`).
* The operator's CLI arguments and the module file on disk before it is read.
* `qat:cap.constant`/`qat:cap.now` host code and `CapabilityGate` are trusted:
  only their small code paths stand between the certificate and the value.

### Mitigations actually implemented

* No preopens, no env, no args, no inherited stdio, sockets off → no ambient
  filesystem/network/process capability via WASI preview1.
* Only two non-WASI imports; every call re-runs the full gate (issuer pin,
  strict Ed25519 verify, time window, action scope, request hash).
* Request hash binds module SHA-256 + action + arg; `allowed_actions` is a
  separate exact-match check.
* Default deny on every failure; fresh store/instance per run.
* Fuel, epoch timeout, and store limits as defense in depth; limits cannot be
  set to disabled values through validation.
* Denied calls are observable in the report (`allowed:false`, `deny_code`,
  `returned`).

### What an attacker can still do

* Run a module that never calls a gated capability, with no certificate at all.
  The certificate gates *authority*, not execution. The guest can still read
  WASI clocks/random and exit, and can consume up to the fuel/timeout/memory
  limits.
* A guest can ignore a denial code (e.g. loop calling the capability); the
  host does not perform the action, but the guest can keep asking until fuel
  runs out. Denials are recorded (up to the report cap).
* If they obtain a valid certificate (e.g. a copy), replay it for the same
  module/action/arg until `expires_at_us`; there is no revocation or nonce.
* If they control `--wasm` *and* a certificate was minted for a different
  module, the request hash stops reuse; a certificate is bound to the module
  SHA-256.

## Honest limits / not claimed

* **This is a Wasm sandbox, not an OS sandbox.** The guest runs in the
  `qat-exec` host process with the user's OS privileges. There is no seccomp,
  AppContainer, job object, VM, or container boundary. A Wasmtime/WASI
  vulnerability, a bug in the host code, or a compromised host defeats it.
  Do not treat a qat-exec run as containment against a malicious host or a
  Wasmtime 0-day.
* **Host capability code is trusted.** The gate and the two capabilities run
  in-process. A real `read(path)` capability would need its own host-side
  canonicalization, TOCTOU and sandboxing design; it is not implemented here.
  The only gated capabilities are `constant` and `now`.
* **WASI preview1, not the component model.** The kernel accepts core modules
  (`_start` or the qat-exec `run` ABI), not WIT components; no WASI 0.2/0.3
  component imports, no async host calls. `wasmtime-wasi` preview1 links the
  whole legacy p1 API; the empty context makes filesystem/network/env/args/
  stdio unavailable, but **clocks (`clock_time_get`), random (`random_get`),
  `sched_yield` and `proc_exit` are ambient WASI functions and are not
  certificate-gated**. That is why `qat:cap.now` is illustrative.
* **Certificate scope is narrow.** One request hash (module SHA-256 + action +
  `i64` arg) + exact `allowed_actions`; no wildcard actions, no string
  arguments, no delegation, no expiry mid-run re-check, no revocation/nonce.
  Validity is judged against the run-start timestamp for the whole run.
* **Trust anchor must be supplied and protected out of band.** A certificate
  file alone grants nothing; `--issuer-key` is the authority. Seed files from
  `keygen` are plain hex files (mode 0600 on Unix; on Windows, whatever file
  ACL the directory gives — not an HSM/TPM). Key rotation/revocation is not
  implemented.
* **Not integrated with the rest of QAT (yet).** This crate does not add a
  `qat` CLI subcommand, does not append to the ledger, does not emit a
  `.qat-proof`, and does not use `qat-scope` capability tokens. A decision
  certificate is a qat-exec-specific format; `request_hash`/certificate
  minting is local (`qat-exec mint-cert`) and there is no policy engine here.
  `qat-cli` was not edited by this change.
* **Reporting is evidence, not an audit log.** `report.capabilities` keeps at
  most 1024 events (`MAX_CAPABILITY_EVENTS`); further calls are still gated
  but not recorded. There is no durable audit trail, no signature on the
  report, and no guest stdout/stderr capture (host stdio is not inherited and
  guest output is discarded). The only guest output is its return value or
  WASI exit code.
* **Compilation is trusted host work and not metered.** Module size is not
  capped before compilation; WAT text is accepted; there is no precompiled
  cache or compilation-time limit. Fuel meters instantiation and guest
  execution (plus WASI host calls), not the compiler.
* **`now` is not confidentiality.** The certificate gates the `qat:cap.now`
  return value, but a guest can call WASI `clock_time_get` anyway. Treat
  `constant` as the real capability demonstration.

## Files

* `crates/qat-exec/src/cert.rs` — certificate struct, canonical signing
  payload, request hash, key parsing.
* `crates/qat-exec/src/gate.rs` — default-deny gate, `DenyCode`.
* `crates/qat-exec/src/runtime.rs` — Wasmtime engine/store/linker, empty WASI
  context, `qat:cap.{constant,now}`, limits, run entry points.
* `crates/qat-exec/src/main.rs` — CLI (`run`, `keygen`, `mint-cert`,
  `request-hash`).
* `crates/qat-exec/tests/exec_kernel.rs`, `tests/cli.rs`,
  `tests/fixtures/*.wat` — tests and WAT guests.
* `Cargo.toml` (root) — `crates/qat-exec` added to workspace members.
