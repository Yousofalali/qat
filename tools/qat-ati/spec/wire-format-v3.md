# QAT ATI Wire Format v3 — `qat-ati.receipt/2`

**Status:** proposal (28 Dec 2026) · additive to `qat-aegis.receipt/1` (QAT 2.7.0)

The v1 Aegis receipt is file-effect only. v3 generalizes to the Agent Trust Infrastructure without breaking v1 verification: verifiers that understand `/1` keep verifying `/1` bundles untouched; `/2` verifiers accept both. Unknown members in a signed receipt MUST fail or be named as unchecked (never silently covered), per the pattern ActaSeal `-04` already requires.

## 1. Envelope

```json
{
  "schema": "qat-ati.receipt/2",
  "receipt_id": "<sha256 of canonical receipt with id omitted>",
  "prev_receipt_hash": "<chain link; zeroes for genesis>",
  "created_at_us": 1767288600000000,
  "producer": { "name": "QAT ATI", "version": "0.2.0" }
}
```

## 2. Actor and authority (identity consumed, not re-issued)

```json
{
  "actor": {
    "agent_passport_ref": "https://…/agent-passport#digest",
    "build_digest": "<model+config+toolset digest; draft-le-agent-passport build binding>",
    "delegation_chain_digests": ["<d1>", "<d2>"]
  },
  "authority": {
    "kind": "wag-token | agent-passport | enterprise-policy | human-approval",
    "artifact_digest": "<sha256 of authorization artifact>",
    "mandate_hash": "<canonical mandate>",
    "authorization_result_ref": "<receipt/ledger ref of the allow decision>",
    "signature_validated": false
  }
}
```

`signature_validated` is a claim the verifier recomputes; v0.1 prototypes only hash-commit the artifact and MUST report `false`.

## 3. Intent gate (semantic layer record)

```json
{
  "intent": {
    "action_hash": "<canonical attempted action>",
    "verdict": "ALLOW | BLOCK | ALLOW_RULES_FALLBACK",
    "source": "rules | ollama:<model> | tee | zk",
    "confidence": 0.98,
    "reasons": ["…"],
    "receipt_ref": "<qat-intent.gate/v0.1 receipt hash>"
  }
}
```

Rule: a semantic `ALLOW` never overrides a hard rule violation. The floor is deterministic and fails closed.

## 4. Effect (the part that is not a receipt)

```json
{
  "effect": {
    "effect_kind": "file | http | db | cloud | payment | agent_call",
    "resource": { "type": "order-ledger", "identifier": "ORD-1001" },
    "before_root": "<state root before>",
    "after_root": "<state root after>",
    "effect_diff": [ { "op": "set", "path": "status", "from": "paid", "to": "refunded" } ],
    "transition": "refund_full_v1 | <registered transition id>",
    "recomputed": true,
    "observer_attestations": [
      { "observer_id": "order-ledger-sandbox", "kind": "order_state",
        "observed_fields": ["status", "refunded_minor", "version"],
        "coverage_gaps": [], "signature": { "…" } }
    ]
  }
}
```

`recomputed` means: a verifier can deterministically derive `after_root` from `before_root` + `effect_diff` + registered `transition`. This is the field that separates QAT from signature-only receipts.

## 5. Confinement evidence (cross-kernel, signed)

```json
{
  "confinement": {
    "platform": "linux | windows | darwin",
    "backend": "landlock-seccomp | landlock-seccomp-bpf-lsm | appcontainer-job | none",
    "enforced": true,
    "prefer_bpf": false,
    "evidence": {
      "landlock_abi": 12,
      "seccomp_ref": "<profile digest>",
      "seccomp_notifier": true,
      "bpf_lsm_ref": "<program tag>",
      "cgroup_id": "…",
      "appcontainer_sids": ["S-1-15-2-…"],
      "ptrace_denied": true
    },
    "denials": ["write to C:\\Windows (not recorded per-op on Windows yet)"]
  }
}
```

Corrections required in QAT 2.7.0 before `/2` ships (from code inspection, 28 Dec 2026):

- `ConfinementReport` already measures `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid`, but `ConfinementSummary` (the signed part) drops them. `/2` signs the measured fields.
- `reports_denials()` returns `true` on Windows although per-operation denial recording is not implemented there. Fix or stop claiming it.
- Landlock does not propagate across overlayfs layers; snapshot/commit on overlay workspaces must be re-tested per backend.
- seccomp is not a sandbox; it must be paired with Landlock/BPF-LSM and ptrace denial (kernel doc).

## 6. Escrow (optional block, `qat-escrow/profile/v0.1`)

```json
{
  "escrow": {
    "profile_ref": "qat-escrow/profile/v0.1",
    "escrow_id": "ESC-2026-12-0001",
    "transition": "fund | hold | deliver | release | timeout_refund | dispute | resolve",
    "prev_event_hash": "<hash-chained event>",
    "outcome": "released | refunded | disputed"
  }
}
```

The escrow state machine is replayed by the verifier; no escrow event is trusted by claim.

## 7. Attestation slot (TEE/ZK for closed-source models)

```json
{
  "attestation": {
    "type": "none | tee | zk",
    "evidence_ref": "<EAT/CWT/SCITT ref or zk proof ref>",
    "verifier_id": "<which offline verifier checks it>",
    "model_commitment": "<hash of model/weights>",
    "input_commitment": "<hash of inputs>",
    "policy_predicate_hash": "<formal policy predicate>",
    "disclosure_mode": "full | selective | zk"
  }
}
```

The slot is designed so a closed-source provider can prove which model ran, on which inputs, under which policy — without revealing weights. Details and the first integration target are in `D:\SteadyWrk\logs\live\qat-arsenal\research\A_zk_tee_attestation.md`.

## 8. Transparency and revocation (Sigstore-for-agents)

```json
{
  "transparency": {
    "log_ref": "https://log.qat.example (demo: local Merkle log)",
    "entry_hash": "<leaf hash>",
    "sth_ref": "<signed tree head ref>",
    "witness_sigs": []
  },
  "revocation": {
    "status_list_ref": "<signed periodic list>",
    "checked_at": "2026-12-28T05:00:00Z",
    "realtime_channel": "wss://… | none"
  }
}
```

Architecture (QAT-Fulcio / QAT-Rekor / QAT-revocation): `D:\SteadyWrk\logs\live\qat-arsenal\research\B_sigstore_transparency_revocation.md`.

## 9. Compatibility with existing formats (embed, don't compete)

| Field in ActaSeal-04 / ATDRP / AER-1 | QAT ATI reference |
|---|---|
| `action_hash` | `intent.action_hash` |
| `mandate_hash` | `authority.mandate_hash` |
| `scope_conformance` | recomputed from `effect.transition` + `intent.verdict` |
| `settlement_anchor` (settling-party-signed) | `escrow.transition` + observer attestation for `settlement` kind |
| `ledger_entry_hash` | `transparency.entry_hash` + `prev_receipt_hash` |
| `receipt` envelope (JCS + Ed25519) | same envelope, additive members |

QAT does not define another general receipt standard. It supplies the effect, intent, confinement and escrow evidence that existing packets can reference.

## 10. Test vectors required for `/2`

1. v1 bundle verifies under v1 and v2 verifiers unchanged.
2. `/2` receipt with `effect_kind: file` equals a v1 receipt plus additive members.
3. `recomputed: true` with wrong `after_root` → `EFFECT_MISMATCH`.
4. `signature_validated: true` without verifiable authority evidence → `AUTHORITY_OVERCLAIM`.
5. Windows `reports_denials=true` without per-op recording → `DENIAL_CLAIM_UNSUPPORTED`.
6. Escrow `release` without `deliver` → `BAD_TRANSITION`.
7. TEE slot without verifiable `evidence_ref` → `ATTESTATION_UNVERIFIED`.
8. Transparency entry absent from log → `NOT_IN_LOG`.
