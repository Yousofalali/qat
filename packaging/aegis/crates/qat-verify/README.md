# qat-verify

**Status: release template only — NOT a workspace member, NOT published to
crates.io.** A read-only check on 2026-12-26 returned HTTP 404 for
`https://crates.io/api/v1/crates/qat-verify`, so the name appeared unclaimed at
that moment. This directory is a standalone Cargo package that has been
`cargo test`/`cargo package`/`cargo publish --dry-run` tested; publishing is a
credential-gated owner decision (crates.io publications are effectively
irreversible: versions can be yanked, not deleted). See
[`docs/PUBLISHING.md`](https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md).

`qat-verify` is a thin, dependency-free CLI wrapper around the official `qat`
binary:

```sh
qat-verify verify bundle.aegis.json
qat-verify compose a.aegis.json b.aegis.json --policy policy.json
qat-verify proof session.qat-proof --public-key <64-hex>
```

It runs `qat aegis verify --json`, `qat aegis compose --json` or
`qat proof verify` with inherited stdio and exits with qat's exit code. It
**does not re-implement verification**, and it does not ship, download or
update the `qat` binary. You need a `qat` build with the `aegis` subcommand
(the fork's `v2.5.1-aegis-preview.2` Windows preview or a release that ships
Aegis).

## Why this template exists

The in-tree verifier crates (`qat-aegis`, `qat-ledger`, `qat-verify-wasm`, …)
are workspace members with path/workspace dependencies and unpublished
transitive crates. Publishing the real verifier to crates.io requires a
coordinated multi-crate release (publish the dependency crates in order,
replace path-only workspace dependencies with registry versions, keep the
`qat_verify` binary naming distinct). That is not attempted here. Instead this
standalone template claims no existing crate name and gives the owner a
dry-run-tested package for the requested `qat-verify` crates.io coordinate. If
the owner prefers not to claim the name for a wrapper, delete or leave this
template unpublished.

**Name caveat:** the workspace crate `qat-verify-wasm` builds a binary named
`qat_verify` (underscore). This crates.io package is `qat-verify` (hyphen) and
builds `qat-verify`; it is not the WASM verifier and is not an independent
verification library. Do not rename existing workspace crates.

## Install (once published)

```sh
cargo install qat-verify --locked
```

The installed binary still needs `qat` (set `QAT_BIN` or put it on `PATH`).

## Behavior

- `verify` → `qat aegis verify --json [--public-key HEX] <bundle>`; exit 0 for
  valid, 1 for invalid; output is qat's JSON.
- `compose` → `qat aegis compose --json [--policy FILE] [--out FILE] <bundles…>`;
  exit 0 allow, 2 block.
- `proof` → `qat proof verify [--public-key HEX] <file>`; exit 0 accepted, 1
  rejected.
- `--json` is accepted for parity; output is always qat's JSON.
- Wrapper usage errors exit 2; wrapper errors (binary not found, spawn failure)
  exit 1.

Binary resolution: `--qat-bin`/`QAT_BIN` (must exist) → `target/{debug,release}/qat(.exe)`
in ancestors of the crate directory (source-checkout use) → `qat` on `PATH`.

## Development

From the repository root (the template is intentionally **not** a workspace
member; its own `[workspace]` table opts out):

```sh
cargo test --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml
cargo package --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty
cargo publish --dry-run --manifest-path packaging/aegis/crates/qat-verify/Cargo.toml --allow-dirty
```

Set `QAT_BIN` to a built `qat` binary for the integration tests;
`QAT_REQUIRE_INTEGRATION=1` turns a missing binary into a failure. In CI the
checkout is clean, so `--allow-dirty` is not needed for `cargo publish`
(keep it only for local runs with uncommitted files).

## License

Apache-2.0. See [LICENSE](./LICENSE), [NOTICE](./NOTICE), and the repository's
`THIRD_PARTY_NOTICES.md`.
