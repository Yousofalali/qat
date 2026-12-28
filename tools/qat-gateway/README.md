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

`post_seal_timestamp.py` is an optional post-seal timestamp bridge. It builds a
checkpoint from a sealed `.qat-proof` (or takes an existing checkpoint), builds
an RFC 3161 request, optionally POSTs it to a caller-supplied TSA URL, stores
the raw response, and verifies it offline with caller-pinned roots. The signed
proof/bundle is never modified. Without `--tsa-url`, or on network/verification
failure, it writes `anchored: false` with an explicit reason; `anchored: true`
only after real offline token verification. A live DigiCert token captured this
way is committed as a fixture in `crates/qat-cli/tests/fixtures/tsa-live-digicert-20261228/`.

`tests/test_mcp_proxy_integration.py` proves a real stdio MCP path end to end:
it runs `qat proxy --auto-scope` in front of `mcp_fixture_server.py` (a tiny
local MCP server), sends `initialize`, `tools/list`, an allowed `read_file`
call, a blocked `delete_file` call, and a path-escape `read_file` attempt.
The allowed call returns the fixture file content through the real child
server; both blocked calls receive JSON-RPC `-32001` before reaching the child;
`qat proof verify` validates the signed session proof. This proves the MCP
stdio policy-gate path and signed ledger, not approval-evidence dispatch inside
the proxy (the approval bridge remains a separate Aegis path).

`mcp_manifest_pin.py` is an experimental MCP stdio middleware for tool-manifest
pinning / rug-pull detection. It hashes the server's `tools/list` array in a
canonical form, optionally pins it on first use (TOFU), and verifies every
later list against that pin. A changed manifest is blocked before reaching the
client with JSON-RPC `-32010` and expected/observed SHA-256 + tool names;
`tools/call` is refused until a manifest has been verified in that session.
Pin file and JSONL log are local files; this does not defend against a local
process that can modify the pin file, and it is not a general MCP gateway.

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
- Post-seal timestamping is optional and separate; unanchored receipts remain valid-but-unanchored, and the narrow verifier still lacks revocation, general RFC 5280 validation and independent clock/transparency-witness semantics.
- Manifest pinning is TOFU by default and local-file pinned; it detects manifest drift between runs, not compromised local storage or malicious in-process code.

Tests: `python -m unittest discover -s tools\qat-gateway\tests -v`
(19 tests: 4 approval dispatch + 6 remote-effect binding + 5 post-seal
timestamp + 1 real stdio MCP proxy integration + 3 manifest-pin/rug-pull
tests; the compiled `qat` binary is required for the proxy test and is
auto-skipped when absent).
