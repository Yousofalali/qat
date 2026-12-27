# QAT Aegis Python SDK (thin client)

A dependency-free Python wrapper around the `qat aegis` CLI. It parses the
JSON output of `demo`, `verify`, `compose` and `run`, and returns typed errors.

**Honest status:** this is a convenience client, not an independent verifier.
Verification runs inside the signed Rust `qat` binary (and the browser Lens).
If you need an independent implementation, build one against the spec and
vectors; see [`docs/AEGIS_CLAIMS.md`](../../docs/AEGIS_CLAIMS.md).

## Quick start

```bash
cargo build -p qat-cli --bin qat
python -c "from sdks.python.qat_aegis import AegisClient; c=AegisClient(); print(c.verify('examples/aegis-demo/allowed.aegis.json')['valid'])"
```

`AegisClient()` finds the binary in this order: `QAT_BIN` → `target/debug/qat(.exe)`
in this repo → `qat` on `PATH`.

```python
from sdks.python.qat_aegis import AegisClient

client = AegisClient()

report = client.verify("examples/aegis-demo/allowed.aegis.json")
if not report["valid"]:
    print([c["id"] for c in report["checks"] if not c["ok"]])

composed = client.compose(
    ["agent-a.aegis.json", "agent-b.aegis.json"],
    policy="compose-policy.json",
    out="composition.json",
)
print(composed["decision"])        # {"outcome": "allow"|"block", "reasons": [...]}

demo = client.demo(out="dist/my-demo")
print(demo["allowed"]["receipt"]["id"], demo["ok"])
```

`run()` invokes a real transaction and returns the JSON outcome; a blocked or
failed run (exit 2) is returned with `ok: false`, while a process/config error
raises `QatAegisError`. It is your responsibility to run only authorized
actions.

## Tests

```bash
python -m unittest sdks/python/test_qat_aegis.py -v
```

Requires a built debug `qat` binary. The tests use the tracked example bundles
and the tampered Lens sample.
