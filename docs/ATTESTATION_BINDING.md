# EAT/CWT attestation binding in Aegis receipts

**Status:** implemented in `qat-attest`, `qat-aegis` and `qat aegis`. Software-tested; no hardware TEE quote or vendor endorsement chain is verified. See [`EAT_ATTESTATION.md`](EAT_ATTESTATION.md) for the crate and appraisal rules.

## Flow

```bash
# 1. Compute the 32-byte subject digest that commits to this exact pre-execution
#    context: canonical workspace before-root, policy hash, command/argv digest,
#    workspace label and path hash. This only snapshots; it runs nothing.
qat aegis attestation-challenge --workspace ./ws -- <command...>
# 97b2... (64 hex)

# 2. Ask the attester/recorder for a COSE_Sign1 EAT/CWT whose subject_digest
#    claim is those 32 bytes and whose nonce/measurement/debug/time claims meet
#    the policy. qat-attest pins the trust key (no verify-any mode).
qat-attest bind --token attest.cbor --trust-key <public-key-hex> --algorithm es256 \
  --expect-nonce <nonce-hex> --expect-measurement <measurement-hex> \
  --expect-subject-digest 97b2... --require-secure > binding.json

# 3. Run Aegis with the binding. The binding is re-appraised and its
#    subject_digest compared with the fresh before-snapshot before the child runs.
qat aegis run --workspace ./ws --home ./home --attestation-binding binding.json \
  -- <command...>

# 4. Offline verification. The embedded token and appraisal are rechecked without
#    the original token file; the subject digest is recomputed from receipt fields.
qat aegis verify bundle.aegis.json --require-attestation
# Optional fresh-time policy check:
qat aegis verify bundle.aegis.json --require-attestation --attestation-fresh
qat aegis verify bundle.aegis.json --require-attestation --attestation-at <unix>
```

## What is signed and checked

`EffectReceipt.attestation` is an optional `qat-attestation-binding/1`. It embeds the raw EAT token (`evidence_base64`), the pinned key and fingerprint, expected nonce/measurement/subject digest, full `qat-eat-appraisal/1`, and its digest. It enters `EffectReceipt::compute_id`, the signed transaction node and the Sijill proof. Editing any byte breaks `receipt-id`, `transaction-node` and/or `attestation-binding`.

On `qat aegis run`:

1. parse `--attestation-binding` as `qat-attestation-binding/1`;
2. verify/re-appraise it offline (`qat_attest::verify_binding`) at its embedded evaluation time;
3. snapshot the workspace and recompute the subject digest over `before_root`, `policy_hash`, `operation` (program + argv SHA-256 + count) and `workspace` (label + path SHA-256);
4. require the signed `subject_digest` claim to equal that digest. Mismatch refuses before the child runs.

On `qat aegis verify`:

- an embedded binding adds one `attestation-binding` check (14 → 15 checks without an authorization binding; 16 with both);
- the verifier re-appraises the embedded binding offline, requires all approval flags, requires the `subject_digest` to match the recomputed receipt context, and optionally re-appraises at a fresh Unix time;
- `--require-attestation` fails a receipt that carries no binding. Legacy receipts keep their original check counts and bytes.

## What it proves — and does not

A valid binding proves the pinned key signed the exact EAT token, its nonce/measurement/subject-digest/time/debug claims met the stated policy at appraisal time, and the subject digest commits to the Aegis pre-execution context. It does **not** prove that the key is hardware-bound, that a TEE quote or vendor endorsement was verified, that the measurement actually ran, or that the recorder is honest. A software attester can sign any claim. No TDX/SEV-SNP/NVIDIA quote parser, certificate chain, revocation lookup or trusted time service is implemented. The embedded token is public JSON; do not embed secret claims.

Fixtures in `crates/qat-attest/tests` and `crates/qat-aegis/tests/attestation_binding.rs` are explicitly **software test attesters**, not hardware evidence.
