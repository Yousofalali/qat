# Trusted signing keys

This directory is the anchor for evidence signatures.

- Files named `*.pub` here are treated as **pinned** Ed25519 public keys (PEM, SPKI) by
  `evidence.mjs build`, `verify`, `render` and `--trusted-keys`.
- **No private keys or seeds belong here.** Only public keys, committed through normal review.
- [`qat-release-2027.pub`](qat-release-2027.pub) (`ed25519-beb2eae4d5a531ce`) pins the v2.7.0
  release evidence key. Its seed is held outside the repository. A bundle is anchored only when its
  `MANIFEST.json` records `anchored: true` and its embedded public key matches a `*.pub` file here;
  `evidence.mjs verify docs/release-evidence/aegis-preview --require-anchored` then passes. A bundle
  signed with an ephemeral demo key is self-consistent only, and `--require-anchored` fails on it
  with exit code 2. That failure is the trust limit, not a bug.

## Pin a CI key

```powershell
# In the protected release/CI environment only; never commit the seed or PEM private key.
$env:QAT_EVIDENCE_SIGNING_KEY = "<base64 seed, 64 hex chars, or PKCS#8 PEM>"
node tools/evidence/bin/evidence.mjs pubkey --out verify/keys/ci-ed25519-2026.pub
```

`pubkey` reads the env key, prints its key id to stderr and writes the public PEM. Then:

```powershell
node tools/evidence/bin/evidence.mjs build `
  --manifest verify/checks/aegis-preview.json --policy verify/policy.json `
  --fragments changes/unreleased --waivers verify/waivers.json `
  --out docs/release-evidence/aegis-preview --force

node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --require-anchored
```

The build records `origin: "ci-env"` and `anchored: true` in `MANIFEST.json`; the verifier accepts the
anchored claim only if the manifest's embedded public key matches a `.pub` file here (or in
`--trusted-keys`). If a manifest says `anchored: true` but the verifier's trust store does not contain
that key, verification fails closed (exit 2).

## Rotation

1. Generate a new key; commit its `.pub` under a new name (e.g. `ci-ed25519-2027.pub`).
2. Rebuild evidence with the new key; verify with the old and new public keys present.
3. Remove the retired `.pub` in a reviewed policy change, after old releases are no longer expected
   to verify with `--require-anchored`.

## Notes

- Key ids are derived: `ed25519-` + first 16 hex characters of SHA-256 over the SPKI DER public key.
- `--trusted-keys <dir>` (without changing the committed directory) can point at another trust store;
  the committed demo bundle's key is deliberately not pinned anywhere.
- Pinning a key proves which key signed a bundle. It does not prove the key holder was honest, that
  the host was uncompromised, or that the checks are sufficient.
