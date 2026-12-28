# QAT v3.1-dev — 10-minute falsification kit

This is the targeted reproducer for the experimental v3.1-dev approval, WebAuthn,
anchor, remote-binding and MCP-gateway wave. It is **project-run** evidence, not
an external audit.

From a clean checkout of the commit under review:

```powershell
python repro\v31_verify.py --out-dir repro\v31-out
```

Optional faster pass without Rust/QEMU:

```powershell
python repro\v31_verify.py --skip-rust --skip-qat-vm --out-dir repro\v31-out-fast
```

What it runs:

- Rust: `qat-approval` (56 unit + 37 integration), `qat-aegis` lib (27),
  `qat-cli --test anchor` (3, including the real pinned-root DigiCert RFC3161
  fixture), filtered `qat-cli` approval and anchor unit tests;
- Python: WebAuthn RP, remote-effect adapter, gateway bridges + real stdio MCP
  proxy test, SCITT/OTel/in-toto shaped bridges, and QAT-VM tests;
- raw stdout/stderr logs, per-log SHA-256 and `summary.json` in the chosen output
  directory. Exit code is non-zero on any failure.

## Named falsification invitations (not endorsements; no acceptance implied)

1. **u/Resident-Log-4754** — falsify the claim boundary around the approval view:
   find a case where the exact-call binding plus the renderer from the same
   envelope still hides a “signed-but-wrong” change. Evidence requested: exact
   envelope fields, rendered view, observed signature/verification result, command.
2. **u/nuyioff** — attack approval consumption and retries through the
   remote-effect adapter: try to get a second effect, replay an approval, or
   convert `unknown` into `done` without fresh independent read-back.
3. **u/Internal-Spread3467** — attack the pre-execution hash chain and signer
   separation: try to move recorder-controlled bytes outside the signed commitment
   or produce a valid receipt with a mismatched authority/approval digest.
4. **u/FeelingFlame9387** — attack canonicalization and parsing: duplicate JSON
   keys, floats/scientific notation, Unicode normalization, unknown fields, or
   wire-byte mismatches between the CLI/Python/Rust boundaries.
5. **agent-custody, Tamra, Mintive** (contacted previously) — bounded interop
   review: run the kit and report either a verified result or one disagreement
   with environment, commit, command and raw output.

Credit offered: named acknowledgement in `CONTRIBUTORS.md` / release notes for
the first external reproduction or confirmed falsifier; no compensation or
endorsement is implied. Post results in
[issue #104](https://github.com/Yousofalali/qat/issues/104) with commit, OS,
command, raw output and whether keys were pinned out of band. A clean
disagreement is as useful as a pass.

## Scope and non-claims

- no external security audit, certification, standards conformance, or hardware
  passkey attestation is claimed;
- WebAuthn RP tests are synthetic/ES256 + local RP; the recorded CDP browser
  ceremony used a virtual CTAP2 authenticator, not a physical security key;
- remote-effect evidence is still a loopback mock with simulated observer
  independence; Aegis hash-binds the adapter evidence, it did not observe remote effects;
- the live DigiCert timestamp proves interoperability with one TSA and pinned
  root; no revocation/OCSP/CRL/general RFC 5280 validation or transparency
  witness is claimed; default receipts remain unanchored unless opted in;
- the MCP proxy test proves policy gating and signed ledger for one stdio
  fixture server, not arbitrary production MCP servers or approval dispatch
  inside the proxy.
