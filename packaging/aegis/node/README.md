# @steadywrk/qat

**Status: source package only — not published to npm yet.** A read-only check on
2026-12-26 returned HTTP 404 for both `@steadywrk/qat` and the fallback
`@yousofalali/qat` on `registry.npmjs.org`. Publishing a scoped package also
requires the scope owner (`@steadywrk` must be an npm org/user owned by the
publisher) and a publish-capable credential. See
[`docs/PUBLISHING.md`](https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md).

A thin, **zero-dependency** Node.js client and CLI for **QAT Aegis**. The
library is the tested QAT Aegis Node SDK (vendored unchanged from
[`sdks/node/qat-aegis.mjs`](https://github.com/Yousofalali/qat/blob/main/sdks/node/qat-aegis.mjs));
the package adds a `qat-aegis` bin plus proof/demo/doctor helpers. It is **not**
an independent verifier: verification, signing and sandboxing happen in the
signed `qat` binary. The guard helpers are process-level interception for
actions you route through them, not syscall interception.

## Requirements

- Node.js **>= 20** (ESM, standard library only, no runtime dependencies).
- A `qat` binary that includes `qat aegis` (the tracked upstream v2.5.0 release
  predates Aegis; the fork's `v2.5.1-aegis-preview.2` release carries the
  Windows preview binaries). The npm package never downloads or bundles a binary.

## Install (once published)

```sh
npm install -g @steadywrk/qat      # or: npx @steadywrk/qat --help
export QAT_BIN=/path/to/qat        # or put qat on PATH
qat-aegis verify bundle.aegis.json
```

## CLI

Every command prints JSON on stdout. Exit codes: `0` valid/allow/success, `1`
invalid or error, `2` compose blocked (also used for CLI usage errors).

```sh
qat-aegis verify bundle.aegis.json [--public-key <64-hex>] [--report-out FILE]
qat-aegis compose a.aegis.json b.aegis.json [--policy FILE] [--out FILE] [--report-out FILE]
qat-aegis proof session.qat-proof [--public-key <64-hex>] [--report-out FILE]
qat-aegis demo [--out DIR]
qat-aegis doctor
qat-aegis --version
```

`verify` exits 0 only when `valid === true`; `compose` exits 0/2 for
allow/block; `proof` exits 0 only when `ok === true`. `--json` is accepted (JSON
is the default and only output format). `demo` runs real child processes and
writes only inside `--out` (or a new directory chosen by qat); the blocked
demo case needs OS confinement on the host.

## Library

```js
import {
  AegisBlocked,
  composeBundles,
  guardTool,
  verifyBundle,
  verifyProof,
} from "@steadywrk/qat";

const report = verifyBundle("bundle.aegis.json");
if (!report.valid) console.log(report.checks.filter((c) => !c.ok).map((c) => c.id));

const composed = composeBundles(["a.aegis.json", "b.aegis.json"], {
  policy: "policy.json",
});
console.log(composed.decision); // { outcome: "allow"|"block", reasons: [...] }

const proof = verifyProof("session.qat-proof", { publicKey: "<64-hex>" });
console.log(proof.ok);

// Guard one action through `qat aegis run` (default: dry run, no commit):
const result = guardTool(
  "write_doc",
  (ctx) => ctx.node("scripts/write_doc.mjs", "docs/changelog.md", "Entry"),
  { workspace: "path/to/workspace" },
);
console.log(result.summary());
```

The package exports the full SDK surface: `findQat`, `guardTool`, `guardCommand`,
`verifyBundle`, `composeBundles`, `shellCommand`, `nodeCommand`,
`QatAegisError`, `QatNotFoundError`, `QatInvocationError`, `AegisBlocked` and
`GuardResult`, plus the packaging helpers `verifyProof`, `runDemo` and `doctor`.
`verifyProof` returns the report for accepted (exit 0) and rejected (exit 1)
proofs and throws only on invocation errors.

Under `qat aegis run` on Windows AppContainer, Node child scripts need
`--preserve-symlinks-main`; `ctx.node(script, ...args)` adds it (verified in
the SDK tests). The guard is synchronous (`spawnSync`) by design; from an async
framework run it in a worker thread.

## Binary resolution

`--qat-bin` / `QAT_BIN` (an existing file; a missing path is an error) →
`target/debug/qat(.exe)` then `target/release/qat(.exe)` relative to the SDK
module (meaningful in the source checkout; in the npm package it intentionally
resolves inside the installed package and finds nothing) → `qat` on `PATH`.

## Vendored SDK

`lib/qat-aegis.mjs` is a byte-identical snapshot of `sdks/node/qat-aegis.mjs`
plus a generated header, with hashes in `lib/SYNC.json`. Refresh it only with
`python packaging/aegis/scripts/sync-sdk.py --update`; CI runs `--check` and
fails on drift. Packaging-owned code lives in `lib/index.mjs`,
`lib/extras.mjs` and `bin/qat-aegis.js`.

## What this is and is not

- **Is:** a convenience distribution of the QAT Aegis Node SDK and a
  verification CLI where the signed `qat` binary is installed.
- **Is not:** an independent verifier, sandbox, signer or download manager. It
  does not claim the recorder was honest. Without a pinned key, verification
  is self-consistency under the bundle's embedded ledger key.
- Read [`docs/AEGIS_CLAIMS.md`](https://github.com/Yousofalali/qat/blob/main/docs/AEGIS_CLAIMS.md)
  and [`docs/PUBLISHING.md`](https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md).

## Development

From the repository root:

```sh
python packaging/aegis/scripts/sync-sdk.py --check
node --test packaging/aegis/node/test/
cd packaging/aegis/node && npm pack --pack-destination ../dist/npm
```

Set `QAT_BIN` to a built `qat` binary; `QAT_REQUIRE_INTEGRATION=1` turns a
missing binary into a failure instead of a skip; `QAT_TEST_DEMO=1` runs the
confinement-dependent demo test. Publishing to npm is a credential-gated owner
action (`npm publish --access public` with `NPM_TOKEN` or npm Trusted
Publishing; `repository.url` must match the publishing repository for trusted
publishing/provenance).

## License

Apache-2.0. See [LICENSE](./LICENSE), [NOTICE](./NOTICE), and the repository's
`THIRD_PARTY_NOTICES.md`. The vendored SDK is QAT project code under the same
license.
