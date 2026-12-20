# qat-exec

Capability-safe WebAssembly execution kernel for QAT v2.0.0.

An untrusted core Wasm module (WASI preview1) runs in a Wasmtime sandbox with
no preopened directories, no environment, no arguments, no host stdio and
no sockets. The only non-WASI imports are the QAT-gated capabilities
`qat:cap.constant` and `qat:cap.now`; each call verifies a pinned Ed25519
decision certificate (signature, time window, `allowed_actions`, and a
`request_hash` binding module SHA-256 + action + argument) before returning a
value. Denials come back to the guest as negative codes and are recorded in
the JSON report.

```powershell
cargo test -p qat-exec
cargo run -p qat-exec -- keygen --out issuer.key
cargo run -p qat-exec -- mint-cert --key issuer.key `
  --wasm crates/qat-exec/tests/fixtures/cap_constant.wat `
  --action constant --ttl-secs 60 --out cert.json
cargo run -p qat-exec -- run `
  --wasm crates/qat-exec/tests/fixtures/cap_constant.wat `
  --cert cert.json --issuer-key <64-hex-public-key>
```

Read [`docs/EXEC.md`](../../docs/EXEC.md) for the certificate format, guest
ABI, test evidence, threat model and **honest limits** (this is a Wasm sandbox
inside the host process, not an OS sandbox; host capability code and the
pinned issuer key are trusted; WASI preview1 clocks/random remain ambient;
the only gated capabilities are `constant` and `now`).
