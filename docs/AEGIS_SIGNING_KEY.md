# QAT Aegis permanent signing key

**Status:** active operator key for experimental/prototype Aegis proofs from the
maintainer workstation's default QAT home. This is an Ed25519 **ledger signing
key**, not an HSM-backed key, not a release-binary signing key and not a TLS key.

| Field | Value |
|---|---|
| Algorithm | Ed25519 |
| Key id | `947277a1e9189f14` |
| Public key (64 hex) | `947277a1e9189f149a2a80bb81d583847d07eb4506d7fea1327ceca3ccfdbd2d` |
| Public key SHA-256 (hex of UTF-8 hex string) | `c91a180bbc2458fb304f0b2826a4bbc77217597d124d1831be99e3dfa57ed26c` |
| Created | 2026-12-24T04:50:55.288933Z |
| Local key file | `~/.qat/keys/ledger.ed25519` (private seed stays local; never committed) |

Machine-readable copies (identical content):

- `keys/aegis_public_key.json`
- `docs/keys/aegis_public_key.json`
- `docs/.well-known/qat-aegis-key.json`

## Verify a bundle pinned to this key

```powershell
qat aegis verify .\examples\aegis-pinned\allowed.aegis.json `
  --public-key 947277a1e9189f149a2a80bb81d583847d07eb4506d7fea1327ceca3ccfdbd2d
```

Without `--public-key`, `qat aegis verify` reports **UNPINNED** (self-consistent
only), not VALID. A bundle verifies as pinned only when its `ledger.public_key`
and proof signature verify under the expected key supplied out of band.

## How `qat aegis run` uses it

`qat aegis run` now signs with the persistent key at `<QAT home>/keys` by
default (override with `--key-dir <DIR>`; opt out for throwaway runs with
`--ephemeral-key`). The Sijill ledger database remains in memory per
transaction — only the signing identity persists, so no earlier run's records
or previews are exported into a later proof. Library callers using
`RunRequest::new` keep the previous ephemeral-key default unless they set
`signing_key_dir`.

## Honest boundaries

- This is a single operator-controlled key on one workstation. It is not
  hardware-backed, not threshold/multi-party, and has no online revocation or
  rotation mechanism yet.
- Possession of the local key file allows signing arbitrary Aegis proofs as
  this identity. File permissions and host access controls are the protection.
- Publishing this public key does not retroactively pin older fixtures signed
  by other keys (`examples/aegis-demo/*.aegis.json` use their own generated
  demo key). Only bundles whose `ledger.public_key` equals this key verify
  pinned against it.
