# Offline verification — aegis-preview

Run from the repository root with Node >= 22 (built-in crypto only; no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json
```

`--check-source` additionally re-hashes the working tree using `source-tree.json` and fails if the checkout no longer matches the signed source snapshot.

To require a pinned signing key:

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --require-anchored
```

This bundle was signed with an ephemeral demo key, so `--require-anchored` is expected to **fail with exit code 2** until the key is pinned in `verify/keys/`. That failure is the trust limit, not a bug.

What `verify` checks:

1. `MANIFEST.json` schema and its Ed25519 signature over canonical JSON; the signing key is checked against `verify/keys/*.pub` (or `--trusted-keys`).
2. The exact file set: every manifest digest, every `SHA256SUMS` entry, no missing or unlisted files (symlinks refused).
3. `source-tree.json`: its digest, `fileCount`, and equality with every receipt’s `issuer.treeSha256`; `--check-source` re-hashes the checkout.
4. For every receipt: detached Ed25519 signature, in-toto Statement shape, issuer/git/policy bindings, freshness window, raw artifact + subject digests, and a fresh re-derivation from raw stdout/stderr using the reviewed expected exit code.
5. `producer.result`, `producer.assertions`, verdict, manifest summaries and receipt IDs recomputed from raw evidence — cached booleans are never trusted.
6. Claims: every named check passes, every assertion re-derives, numeric tokens are covered, superlatives obey policy, claim levels are supported, waivers are applied fail-closed, and the gate is recomputed from scratch.
7. `CHANGELOG.md`, `README.md`, `VERIFICATION.md`, `VERIFY.md` and `CHANGELOG.evidence.json` are re-rendered from the verified receipts and byte-compared with the files on disk.

Exit codes:

- `0` — integrity verified, anchor requirement satisfied (if requested), gate `pass`.
- `1` — integrity verified but the claim gate is `blocked` (unverified/waived claims or failed/missing required checks).
- `2` — signature, digest, re-derivation, render or trust-anchor failure (tampering, stale/inconsistent evidence).
- `3` — usage or configuration error.

What you must still trust: the Node runtime and its Ed25519 implementation, this verifier, the reviewed checks manifest/policy, and the host that produced the evidence. A demo key shows internal consistency only.

