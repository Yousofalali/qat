# QAT approval-gated dispatch (experimental)

`approval_dispatch.py` is an experimental local gateway wrapper. It refuses to execute the wrapped command unless `qat approve registry-verify` succeeds, then dispatches through `qat aegis run` and embeds the SHA-256 digest of the exact approval-evidence record as an `approval-evidence` authorization binding in the signed Aegis receipt. Finally it verifies the bundle offline requiring that exact kind and digest.

`remote_effect_binding.py` is a second experimental bridge. It loads a **settled**
remote-effect adapter snapshot (`done` / `satisfied` / `effect_attributed` /
`provider_echo`, `needs_reconcile=false`), rejects `unknown`, unattributed,
stale, or malformed evidence, builds an allow-listed canonical evidence document
with `source_label="remote-effect-evidence"`, and binds its SHA-256 digest into
a signed Aegis receipt using `--auth-kind remote-effect-evidence`. Aegis hashes
the adapter evidence only; it did not observe network or remote effects. The
bridge verifies the resulting bundle offline with the exact kind and digest.

```powershell
python tools\qat-gateway\approval_dispatch.py `
  --qat-bin .\target\debug\qat.exe `
  --registry registry.json --envelope envelope.json --assertion assertion.json `
  --audience gate.example --rp-id gate.example --origin https://gate.example `
  --require-role payments-approver --state-dir state\approvals `
  --workspace .\workspace --out-dir .\out --update-registry -- <command...>
```

Properties:
- Approval rejection exits before `qat aegis run` or the command is invoked (tested with fake runner).
- The evidence digest is computed over the exact bytes written by `registry-verify`, including consumed `single_use_id` and approver identity.
- The Aegis receipt is signed with `authorization.kind="approval-evidence"` and that digest; offline verification requires exact kind+digest.
- **Hash binding only:** Aegis does not validate WebAuthn signatures or registry roles itself. The gateway validated them before dispatch; a receipt without the gateway's evidence record is not proof of approval.
- No browser registration ceremony, live target-state observation, network/remote-effect adapter, rollback for remote effects, or production hardening. Experimental; not independently audited.
- The remote-effect bridge accepts only adapter-local settled evidence; its observer independence is still simulated in-process by the loopback mock, storage is local, and the Aegis receipt covers a local no-op binding transaction, not the remote effect itself.

Tests: `python -m unittest discover -s tools\qat-gateway\tests -v`
(4 approval-dispatch tests + 6 remote-effect binding tests: settled canonical
evidence/labels, rejection of unknown/unattributed/stale evidence before any
QAT call, Aegis/verify failure handling, argument and digest binding).
