# Offline evidence room

`qat evidence-room export` writes a directory that another person can check on a machine with no network.

The kit contains:

- the `.qat-proof`
- the pinned ledger public key
- a copy of the `qat` binary that wrote the kit
- `wasm/qat_verify.wasm` and `wasm/verify_shim.js`
- `verify.html`, which loads only files inside the kit
- `SHA256SUMS`
- `README.txt`

```bash
qat evidence-room export \
  --proof session.qat-proof \
  --public-key <64-hex> \
  --out evidence-room
qat evidence-room verify --kit evidence-room
```

`--public-key` is required. The export refuses a proof that does not match that key.

If `--wasm-dir` is omitted, export uses `docs/wasm` when that directory is present, then `wasm/` or `docs/wasm/` beside the running binary. If neither is present, it writes the `qat_verify.wasm` and `verify_shim.js` embedded in this build. An installed CLI can export a kit without a separate copy of those files. `--wasm-dir` still selects a specific directory, and export fails if that directory does not contain both files.

`verify` recomputes every checksum, verifies the proof against the pinned key, and rejects a `verify.html` that contains an `http://` or `https://` URL.

Open `verify.html` through a local static server started inside the kit directory. The page fetches the proof, the pinned key, the shim and the wasm module from the kit. A passing page sets `data-qat-kit="pass"`.

A passing check shows that the exported proof is intact and signed by the pinned key. It does not show that the recorded actions happened. The reader still has to obtain the public key from a source they trust.
