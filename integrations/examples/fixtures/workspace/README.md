# QAT Aegis guard example workspace

This tiny, harmless workspace is copied to a temporary directory by the guard
tests and by `integrations/examples/quickstart.py`. Nothing here is a real
secret or a real project.

- `docs/**`, `src/**`, `tests/**` and `README.md` are writable under the
  default Aegis policy.
- `Cargo.toml` is copied into the trial but is **not** allowed to be written,
  so the default policy blocks changes to it.
- `.env` contains a fake value and is excluded from the trial copy by default.
  A write to it is therefore discarded, not reported. Use
  [`observable-env.json`](../../policies/observable-env.json) if you want the
  trial to copy and gate `.env` explicitly.

`scripts/write_doc.py` (Python) and `scripts/write_doc.mjs` (Node) are the
sample tool implementations. They run inside the qat trial, so their writes are
observed and judged by the real CLI. The Node script needs
`--preserve-symlinks-main` under the Windows AppContainer; the guards'
`ctx.node()` helpers add it.
