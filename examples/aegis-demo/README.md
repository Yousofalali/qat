# Aegis demo fixtures

These four files are the recorded output of `qat aegis demo` on Windows 11 x64 with
`--confine required` (backend `windows-appcontainer-job`, `enforced: true`).
They are checked in so the proof-carrying evidence checks can run from a clean
clone without generating `dist/`.

- `allowed.aegis.json` / `allowed.qat-proof`: allowed two-effect transaction, committed.
- `blocked.aegis.json` / `blocked.qat-proof`: blocked Cargo.toml modification (never applied).

These are fixed historical vectors, not a live ledger. The demo key is
self-consistent only; verify with an out-of-band `--public-key` for an identity
decision. The current verifier also enforces the post-red-team semantics; these
fixtures were checked with it. See `docs/AEGIS.md`, `docs/RELEASE_EVIDENCE.md`
and `research/08-aegis-redteam-remediation.md`.
