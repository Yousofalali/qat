# Break QAT

QAT is worth something only if strangers try to break it and the result is published. This page says what counts.

## Scope

- The current release, [v3.0.0](https://github.com/Yousofalali/qat/releases/tag/v3.0.0), and the `qat aegis verify` path.
- The prototypes in `tools/qat-ati`: escrow state machine, transparency log, proof-carrying traces, quorum, MCP scanner, TPM binding, hybrid signature root, copy-on-write rollback.
- The browser verifiers in `docs/`.

## What counts

1. **Forgery.** An altered bundle that verifies as `VALID` or `RECOMPUTED` under a pinned key.
2. **Bypass.** An action that leaves the declared confinement while the receipt says `enforced: true`.
3. **Logic.** A transition the escrow verifier accepts against its published state machine: double release, release without proof, a changed payee, a release after a refund.
4. **Overclaim.** A field the verifier reports as checked although it is not recomputed.
5. **Inclusion.** A leaf that verifies at the wrong index or size, or a tree head that verifies after a change.
6. **Root.** A forged hybrid signature, or a TPM binding that verifies after the PCR values were changed.
7. **Scanner.** A dangerous tool from the published pattern set that the MCP scanner rates `low`.

Stated limits are not findings: `authority_signature_validated: false` is deliberate, a missing observer verdict is deliberate, and AppContainer denials are not recorded (`DENIAL_CLAIM_UNSUPPORTED` in the v3 vectors).

## Rules

- QAT's own artifacts only. No hosts, users or third parties.
- Report privately first, as [SECURITY.md](../../SECURITY.md) describes. The date of publication is agreed with you.
- Include the exact commands, the environment and the result you expected.

An accepted finding becomes a public test vector with your name on it, if you want that. There is no cash reward.

## Run the suite first

```sh
node tools/qat-ati/run-all.mjs
```

A run by somebody outside the project is welcome, whether it passes or fails. Open an issue with the commit, the host and the raw output.
