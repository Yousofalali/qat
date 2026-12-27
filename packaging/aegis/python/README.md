# qat-proof

**Status: source package only — not published to PyPI yet.** A read-only check
on 2026-12-26 returned HTTP 404 for `https://pypi.org/pypi/qat-proof/json`, so the
name appeared unclaimed at that moment. Publication is a credential-gated owner
action; see [`docs/PUBLISHING.md`](https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md).

A thin, zero-dependency Python client and CLI for **QAT Aegis** offline
verification. It wraps the signed `qat` binary to verify `.aegis.json`
proof-of-effect bundles, compose committed bundles, and verify `.qat-proof`
files. It is **not** a reimplementation of verification, policy, signing or
sandboxing: the Rust `qat` binary does the work.

## Requirements

- Python **>= 3.9** (standard library only; no runtime dependencies).
- A `qat` binary that includes the `aegis` subcommand (`qat aegis verify`), for
  example a build of the Aegis branch or a release that ships Aegis. The
  wrapper does **not** ship, download or auto-update a binary. The tracked
  v2.5.0 upstream release predates Aegis; the fork's
  `v2.5.1-aegis-preview.2` release carries the Windows preview binary.
- Windows x64, Linux x64 or macOS for the CLI; verification itself is offline
  and platform-independent.

## Install (once published)

```sh
pipx install qat-proof
# or: uvx --from qat-proof qat-proof verify bundle.aegis.json
# or: pip install qat-proof
```

Then point at a binary (or put `qat` on `PATH`):

```sh
export QAT_BIN=/path/to/qat            # PowerShell: $env:QAT_BIN = "C:\path\to\qat.exe"
qat-proof verify examples/aegis-demo/allowed.aegis.json
```

## CLI

All report output is JSON on stdout. Exit codes are fail-closed:

| Exit | Meaning |
| --- | --- |
| `0` | bundle/report valid, composition allowed, proof accepted, or command succeeded |
| `1` | bundle/report invalid, proof rejected, or an invocation/usage error |
| `2` | composition blocked (argparse also exits `2` on bad usage) |

```sh
qat-proof verify bundle.aegis.json                         # JSON report; exit 1 if invalid
qat-proof verify bundle.aegis.json --public-key <64-hex>   # pin the ledger key out of band
qat-proof verify bundle.aegis.json --report-out report.json
qat-proof compose a.aegis.json b.aegis.json [--policy policy.json] [--out composition.json]
qat-proof proof signed.qat-proof [--public-key <64-hex>]   # wraps `qat proof verify`
qat-proof demo --out ./my-demo                             # zero-setup allowed + blocked demo
qat-proof doctor                                           # locate qat, check --version and `aegis`
qat-proof --version
```

`compose` exits `0` only when `decision.outcome == "allow"` and `2` when it is
`"block"`. `verify --public-key` pins the expected Ed25519 ledger key; without a
pin a valid bundle is self-consistent, not an identity check. The `demo`
command runs real child processes and writes only inside `--out` (or a new
temporary directory); its blocked transaction depends on OS confinement being
available on the host.

## Library

```python
from qat_proof import AegisClient, verify_proof

client = AegisClient()                        # or AegisClient(qat_bin="...")
report = client.verify("bundle.aegis.json")
if not report["valid"]:
    print([check["id"] for check in report["checks"] if not check["ok"]])

composed = client.compose(["a.aegis.json", "b.aegis.json"], policy="policy.json")
print(composed["decision"])                   # {"outcome": "allow"|"block", "reasons": [...]}

proof = verify_proof("session.qat-proof", "64-hex-public-key")
print(proof["ok"])
```

`AegisClient` exposes `demo`, `verify`, `compose` and `run` (a real
transaction; only run actions you are authorized to run) with the same API as
the in-repo SDK. `run()` returns blocked/failed outcomes with `ok: false`; it
raises `QatAegisError` for process or configuration failures. `verify_proof`
returns the JSON report for accepted and rejected proofs and raises on
invocation failures.

## Finding the binary

1. `QAT_BIN` — an existing file; a missing path is an error (no silent fallback).
2. `target/debug/qat(.exe)`, then `target/release/qat(.exe)` in the nearest
   enclosing Cargo workspace (source-checkout use).
3. `qat` on `PATH`.

No download, no shell invocation, no telemetry. The wrapper passes arguments as
an argv array.

## Vendored SDK

`qat_proof/_sdk/qat_aegis.py` is a byte-identical snapshot of
[`sdks/python/qat_aegis.py`](https://github.com/Yousofalali/qat/blob/main/sdks/python/qat_aegis.py)
plus a generated header, with hashes in `_sdk/SYNC.json`. It is refreshed only
with `python packaging/aegis/scripts/sync-sdk.py --update`; CI runs `--check`
and fails if the SDK changes without a re-sync. `qat_proof` adds the
release-aware binary locator, the `proof`/`doctor` helpers and the CLI.

## What this is and is not

- **Is:** a convenience distribution for verifying Aegis bundles and proofs
  where the signed `qat` binary is installed, with parsed JSON and typed
  errors.
- **Is not:** an independent verifier, sandbox, signer, policy engine,
  attestation service or download manager. It does not claim that a bundle's
  recorder was honest. Without an out-of-band public key it checks
  self-consistency under the embedded ledger key.
- Read [`docs/AEGIS_CLAIMS.md`](https://github.com/Yousofalali/qat/blob/main/docs/AEGIS_CLAIMS.md)
  and [`docs/PUBLISHING.md`](https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md)
  before relying on it in a high-assurance pipeline.

## Development

From the repository root:

```sh
python packaging/aegis/scripts/sync-sdk.py --check
python -m compileall -q packaging/aegis/python/src
python -m build --outdir packaging/aegis/dist/python packaging/aegis/python
python -m twine check packaging/aegis/dist/python/*
python -m pip install --no-deps --target .tmp/qat-proof packaging/aegis/dist/python/*.whl
PYTHONPATH=.tmp/qat-proof QAT_BIN=target/release/qat.exe python -m unittest discover -s packaging/aegis/python/tests -v
```

`QAT_REQUIRE_INTEGRATION=1` turns a missing binary into a test failure instead
of a skip; `QAT_TEST_DEMO=1` runs the OS-confinement-dependent demo test.
`python -m build` requires the `build` package and fetches the pinned
`hatchling==1.33.0` backend in an isolated build environment.

## License

Apache-2.0. See [LICENSE](./LICENSE), [NOTICE](./NOTICE), and the repository's
`THIRD_PARTY_NOTICES.md`. The vendored SDK is QAT project code under the same
license.
