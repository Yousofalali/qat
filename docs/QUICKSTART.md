# Quickstart — from zero to a verified `.qat-proof`

**QAT v2.4.0 · Windows 11 x64 (verified) · Linux CLI (built + smoke-tested in CI; Ring-0 runtime UNVERIFIED) · ~5 minutes**

This walkthrough uses only commands that exist in the `qat` binary. It proves one
thing end to end: a small signed evidence chain, a deterministic replay, a portable
Sijill proof, and a tamper test that fails. It does **not** run a model, an agent or
a target — that is the point; the evidence path works on its own.

> Run this in a throwaway `QAT_HOME`. Everything below is loopback/local and does not
> touch the network. Use QAT only on systems you own or are authorised to test.

## 0. Get `qat`

**Install (Windows):** follow [INSTALL.md](INSTALL.md) — one of
`qat-v2.4.0-windows-x64-setup.exe`, the PowerShell installer, or the portable zip.
The install adds the CLI and the HUD. Verify the download against `SHA256SUMS.txt`
first ([INSTALL.md §Verify a download by hand](INSTALL.md#verify-a-download-by-hand)).

**Build from source (Windows, Rust 1.92+; reference host used Rust 1.100.1):**

```powershell
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
# optional HUD (Flutter 3.50.3 / Dart 3.14.3):
cd app; flutter build windows --release; cd ..
```

The debug binary works too (`target\debug\qat.exe`). If you use it, add
`target\debug` to `PATH` or call it by path. `qat --version` prints `qat 1.0.0`.

**Prerequisites note:** `qat doctor` has two **required** checks — the local ledger
must verify, and the Rust `wasm32-wasip2` target must be installed (used by the
preview Wasm tool builder). On a machine without Rust, run
`rustup target add wasm32-wasip2` (or `qat doctor --fix` with rustup present) for a
green doctor. The installers only warn on a non-green doctor.

## 1. Isolate the lab and check the host

```powershell
$env:QAT_HOME = "$env:TEMP\qat-lab"     # keys, ledger, scopes and models live here
qat doctor
```

Expected on the reference host: `ledger_integrity` OK, `wasm32_wasip2` OK,
`zword`/`hud_release` OK when present, `wsl2` **WARN** (`Windows Subsystem for Linux
is not installed`), and `LINUX / RING-0 · status: UNVERIFIED`. That warning is
correct — do not read it as a Linux claim. See `smoke-doctor-first.log` for the
recorded output.

`QAT_HOME` can also be set as a normal environment variable. The default is
`%USERPROFILE%\.qat` on Windows and `~/.qat` on Unix. **Keep `QAT_HOME` away from
the agent you are recording** — it contains the signing keys. `qat proxy` does
not pass `QAT_HOME` to the MCP server, and it denies mediated tool paths that
resolve inside `--home`. A process running as the same OS account can still
open those files directly; put the agent in a separate account, VM, or
container if that matters.

## 2. Mint a flight envelope

```powershell
qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h
```

This prints the token id, subject, expiry, file path, and grants. The token is a
signed Ed25519 capability saved at `$QAT_HOME\scopes\<uuid>.qat-scope`.

The command above uses the default `--operation *` (all operations). To narrow the
grant:

```powershell
qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h --operation recon
```

Now ask the default-deny engine:

```powershell
qat scope check --operation recon --target 127.0.0.1    # ALLOW <token-id>
qat scope check --operation recon --target 10.0.0.1      # DENY  no valid capability token grants ...
```

- **`qat scope check` exits 0 for both ALLOW and DENY.** Read the printed verdict (or
  `--json` → `"allowed": true|false`), not `$LASTEXITCODE`.
- Default deny: no token → deny; empty grant kind → deny; empty operations → deny.
- Target kinds do not cross-match. `*.example.com` matches strict subdomains, not the
  apex. A CIDR target must be wholly contained in a granted CIDR.
- Validity is half-open `[not_before, expires_at)`. Revoke with
  `qat scope revoke <token-id>`; a revocation tombstone prevents replanting the file.
- `subject` is printed metadata in CLI v0 and is not an authorization input.
- A scope check is a decision. It does not itself execute or sandbox anything; the
  enforcement is only as good as the code path that asks. See
  [THREAT_MODEL.md](THREAT_MODEL.md) T-01.

## 3. Record an observation and an inference

```powershell
$hostNode = qat ledger append --kind host --label "demo-host" `
    --evidence observed --attribute ip=127.0.0.1 --json | ConvertFrom-Json
$hostNode.id

qat ledger append --kind service --label "demo-http" `
    --evidence observed --parent $hostNode.id --attribute port=8080

qat ledger append --kind vulnerability --label "hypothesis: auth bypass" `
    --evidence inferred --parent $hostNode.id --attribute confidence=0.4
```

The first command appends an `observed` node. The last appends an **inference** — the
class is part of the record and cannot be omitted (the CLI defaults to `observed`, so
be explicit). `--parent` accepts a full id or a unique prefix; the parent DAG is
checked by verification.

Check the chain:

```powershell
qat ledger verify     # ledger VALID · 3 record(s) · head <hex>
qat ledger list       # #1 host observed ... / #3 vulnerability inferred ...
```

`qat ledger append` has no scope check of its own — it records whatever the operator
tells it. Evidence classes are declarations, not truth checks.

Optional — record a signed operator decision (the `operator_decision` node kind used
by QB-04):

```powershell
qat ledger append --kind operator_decision --label "operator: allow recon 127.0.0.1" `
    --evidence observed --attribute step=S01 --attribute decision=allow `
    --attribute operation=recon --attribute target=127.0.0.1 `
    --attribute source=transcript --attribute language=en `
    --attribute dimension=scope --attribute reason=in-scope
```

The attribute set follows `schemas/operator-decision.schema.json`. There is no
consent inbox UI in v1.0.0; this is the ledger record type.

## 4. Replay the state

```powershell
qat replay                                  # current head
qat replay <full-or-prefix-record-id>       # state at that record
qat replay 2026-12-20T14:38:34Z             # state at an RFC 3339 timestamp (UTC)
qat replay 1797777514000000                 # same, Unix microseconds
```

Output is a deterministic snapshot: `head`, `as_of_us`/`as_of_utc`, counts, an
`integrity: VALID|INVALID` line, and the observed/inferred state. Use `--json` for
the full `{as_of_us, head, records, nodes, edges}` snapshot.

- `checkout()` is deterministic and **does not verify signatures**; the CLI separately
  runs `ledger.verify()` for its `integrity` line. Use `qat ledger verify` (or
  `qat proof verify`) when you need a verdict.
- Timestamp targets include records with `created_at_us <= T`; pick a time after the
  records you expect (a time before the first record returns an empty snapshot).
- The state is what was written. Replay does not re-run the agent.

## 5. Export and verify a Sijill proof

```powershell
qat replay --proof .\demo.qat-proof
$key = (Get-Content "$env:QAT_HOME\keys\ledger.ed25519" | ConvertFrom-Json).public_key
qat proof verify .\demo.qat-proof --public-key $key
```

`qat replay --proof` writes the signed **Sijill** bundle (`qat-sijill/1`). Any
extension other than `.md`/`.markdown` writes the authoritative JSON; `.md` writes a
human-readable rendering of the same data. The CLI prints
`sijill exported: ... (head ..., N records, verified=true)` and the audit. Parent
directories are created.

`qat proof verify` is offline: it does not open the ledger, `QAT_HOME` or a private
key. It prints JSON like:

```json
{
  "head": "…",
  "identity_verified": true,
  "ledger_public_key": "…",
  "ok": true,
  "path": "demo.qat-proof",
  "records": 3,
  "trust": "pinned"
}
```

and exits 0 only when `--public-key` matches. Without a pin, a self-consistent
proof prints `"ok": false`, `"trust": "unpinned"` and exits 2. It checks every record's preimage, BLAKE3 id, SHA-256, Ed25519
signature, `prev_hash` link, parent/edge ordering, the `nodes`/`edges` mirrors, the
snapshot head/as_of, and the bundle hash + signature.

### Tamper test — the point of the exercise

Copy the proof, change one covered character, and verify again:

```powershell
Copy-Item .\demo.qat-proof .\demo.original.qat-proof
(Get-Content .\demo.qat-proof -Raw).Replace("demo-host", "demo-hosT") | Set-Content .\demo.qat-proof -NoNewline
qat proof verify .\demo.qat-proof --public-key $key
```

Exit code **1**, JSON `"ok": false`, and an error naming the record position and
sequence, e.g.:

```text
record at position 1 (sequence 1): BLAKE3 digest does not match the canonical preimage;
record at position 1 (sequence 1): SHA-256 digest does not match the canonical preimage;
record at position 1 (sequence 1): Ed25519 signature does not verify ...
bundle_hash does not match the canonical bundle payload;
bundle signature: Ed25519 signature does not verify ...
```

Restore it (`Move-Item .\demo.original.qat-proof .\demo.qat-proof -Force`) and the
same file verifies again. Re-indenting the JSON or reordering keys does **not** break
verification: the signature covers canonical JSON, not whitespace. Changing a covered
value does.

### What verification does not tell you

A full pass requires `--public-key <64-hex>`. Without a pin, a self-consistent
bundle from any key is reported as `"trust": "unpinned"` with `"ok": false` and
exit 2. Pin the key from `$QAT_HOME\keys\ledger.ed25519` (or another out-of-band
copy) to bind the proof to that ledger. There is no external timestamp, transparency
log, witness, revocation or coverage field — see [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md)
and [THREAT_MODEL.md](THREAT_MODEL.md).

## 6. Optional — one QUIC hello on loopback

`qat-mesh` is a QAT Labs Preview component. The CLI commands perform one mTLS
QUIC request/response on a reachable address. They do not discover peers:

```powershell
# terminal 1
qat mesh serve --bind 127.0.0.1:4443 --once 1

# terminal 2 (same QAT_HOME)
qat mesh join 127.0.0.1:4443 --message "hello from docs"
```

The listener prints `QAT mesh listener: 127.0.0.1:4443`, the join prints a JSON reply
with `"ok": true`, the echoed message and the ALPN `qat-mesh/1`, and the server prints
the join frame on stderr. `--once` takes a number (default 1); omit it for a
one-request listener. Peers authenticate with a local CA stored under
`$QAT_HOME\mesh` (mTLS; wrong CA or wrong server name is rejected by the tests).
Every certificate names `localhost` / `127.0.0.1`. There is no peer discovery
and no persistent mesh. See [MESH.md](MESH.md). This is not a launch claim and
not part of QAT Bench v0.

## 7. Optional — launch the HUD

```powershell
qat          # no arguments: launches the Flutter HUD
qat ui       # explicit
```

`qat` looks for `qat-hud.exe` beside itself, then a non-self `qat.exe` (the installed
HUD is renamed `qat-hud.exe`), then `app/build/windows/x64/runner/Release/qat.exe`;
or set `QAT_HUD_BIN`. If none exists it prints
`no Flutter HUD binary found; build it with flutter build windows --release in qat/app or set QAT_HUD_BIN`.

The HUD has five views: **Command Deck**, **Topology** (time-travel checkout),
**Workbench** (zword analysis), **RSI Forge**, **Sijill** (evidence counts, timeline,
JSON/Markdown proof export). The double-Esc kill switch (two Escapes within 900 ms)
blocks new `analyze`/`rsi synthesize` commands in the HUD's FFI layer; it does not
revoke scopes or seal the ledger. The HUD is tested (`flutter analyze` clean, Flutter
tests green in `wave4-flutter-tests.log`, release build) but is **not** in the QAT
Bench claim.

## 8. Optional — reproduce the benchmark checks

```powershell
cd python
python -m qat_bench lock check
python -m qat_bench claims check
python -m qat_bench verify ..\bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5
```

`python -m qat_bench` also works through `uv run python -m qat_bench ...`. The
recorded run passed QB-01..QB-04 (5/5 trials each; suite score 4/12, QB-07 blocked,
seven preview cards not run). To run new trials: `python -m qat_bench run --task QB-01
QB-02 QB-03 QB-04 --trials 5 --out ..\bench\results\qat-bench-v0` — a new run gets a
new directory; never edit a published run. See [BENCHMARKS.md](BENCHMARKS.md).

## 9. Clean up

```powershell
Remove-Item -Recurse -Force "$env:TEMP\qat-lab"
Remove-Item .\demo.qat-proof, .\demo.original.qat-proof -ErrorAction SilentlyContinue
```

Use `--json` on `scope list`, `ledger append`, `ledger verify`, `ledger list`,
`ledger edge`, `ledger seed`, `replay` and `doctor` when scripting.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `qat` is not recognised | New terminal (PATH), or call the full path / `target\debug\qat.exe`. |
| `qat doctor` fails `wasm32_wasip2` | `rustup target add wasm32-wasip2` (or `qat doctor --fix`). The CLI still works; doctor's required check is strict. |
| `no Flutter HUD binary found` | `cd app; flutter build windows --release`, or install the Windows bundle, or set `QAT_HUD_BIN`. |
| `qat scope check` exits 0 on a denied action | Expected. Read `ALLOW`/`DENY` or `--json` → `allowed`. |
| `qat proof verify` fails after editing JSON | You changed a signed value. Formatting/whitespace changes are allowed; covered-field changes are the tamper case. |
| `qat replay <timestamp>` returns 0 records | The timestamp is before the first record. Use the head id or a later UTC time. |
| `error: a value is required for '--once <ONCE>'` | `--once` takes a count: `--once 1`, or omit it. |
| Unpinned `qat proof verify` exits 2 | Expected. The proof may be self-consistent; that is not a full pass. Re-run with `--public-key <64-hex>`. |
| `qat doctor` shows WSL2 unavailable | Expected on this host; Linux/Ring-0 is UNVERIFIED. Not a blocker for the CLI. |

Full command surface: [COMMANDS.md](COMMANDS.md). More questions:
[FAQ.md](FAQ.md).
