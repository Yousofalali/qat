# QAT Aegis — claim ledger

**What this page is:** a deliberately short register of claims the preview can support today, the exact evidence behind each, and claims it does **not** make. It is a source for launch copy, press, reviews and design-partner conversations. If a statement is not on this page or in `docs/CLAIMS.md` / `changes/unreleased/aegis.json`, do not put it in a headline.

**As of:** 2026-12-27 · `main` at `d78ad1c` + follow-up branch `feat/aegis-auth-binding` · [PR #83](https://github.com/Yousofalali/qat/pull/83) merged · live Lens on canonical Pages · preview release assets on fork

## Claims that are supported

| Claim | Level / status | Evidence | Boundaries |
|---|---|---|---|
| **QAT Aegis turns a bounded trial into a recomputable effect receipt.** The action runs in a copy, the real file effects are diffed, policy rules on those effects, allowed effects can commit, and a signed bundle is produced. | Implemented, tested | `crates/qat-aegis`; `cargo test -p qat-aegis`; `qat aegis demo`; two fresh release smoke bundles produced and verified | File-content effects only; metadata, alternate streams, network/process/payments/computer-use are not covered as typed effects |
| **A third party can recompute the evidence offline.** Native verifier checks proof, roots, diff, policy, bindings, commit/confinement consistency. | Implemented, tested | 14 Rust checks for an unbound receipt (15 when the optional authorization binding is present); `qat aegis verify`; `qat proof verify` | Recorder is trusted; `enforced` is reported by the sandbox, not attested; proof is self-consistent unless key is pinned out of band |
| **An Aegis receipt can optionally carry a hash-only authorization binding (preview).** `authorization` uses schema `qat-aegis.authorization-binding/1`: `kind` (`wag-token` or `agent-passport`), `algorithm` (`sha-256`), 64-hex SHA-256 `digest` of the artifact, optional `action_id`/`issuer` (1–256 chars, unverified metadata). It is covered by receipt-id, the transaction node and Sijill ledger signatures; changing it after sealing breaks receipt-id/transaction-node. | Implemented, optional preview; 48 Aegis tests (22 unit + 15 integration + 11 composition) + CLI smoke | `crates/qat-aegis/src/receipt.rs`, `verify.rs`; `qat aegis run --auth-kind <kind> --auth-digest <64-hex> [--auth-action-id TEXT] [--auth-issuer TEXT]`; `qat aegis verify [--require-auth-binding] [--expect-auth-kind KIND] [--expect-auth-digest HEX]`; [`AUTH_BINDING.md`](AUTH_BINDING.md) | **Hash commitment, not authorization proof or token validation.** No token/passport signature, issuer, audience, expiry, revocation or DPoP validation; no nonce/expiry/action-id equality enforcement or issuer pinning; metadata is unverified. Optional unless a verifier passes strict flags; unbound bundles still verify at 14 checks, bound at 15; raw tokens are never accepted. Not the full `qat-authorization-binding/1` profile or receipt v2; only the digest is stored, so low-entropy secrets may be guessable |
| **The browser Lens independently recomputes the receipt in WebCrypto and verifies the Sijill ledger in WASM.** | Live, tested | `docs/aegis.html`; 40 Lens tests (28 Node/WASM/Rust-differential + 12 headless Chromium); live page 200; headless screenshot shows Sijill VERIFIED + 15 independent checks PASSED on the sample | Lens refuses integers outside ±2^53−1 and says so; Lens is a companion verifier, not a separate audit |
| **The demo shows an allowed commit and a blocked attempt, and both bundles verify under their generated keys.** | Reproduced | `qat aegis demo`; fresh smoke on release binary; examples in `examples/aegis-demo/` | Generated-key verification is self-consistency, not identity; not an independent audit |
| **An internal adversarial review found four critical Windows issues in the first build; the original exploit scripts now fail.** | Fixed on Windows; reproduced reruns | `research/08-aegis-redteam.md`; `research/08-aegis-redteam-remediation.md`; `repro-quick.ps1` and `repro-junction.ps1` rerun after fixes | Linux/macOS commit race remains; file metadata remains uncovered; tool parent directory and trusted recorder remain; no external audit |
| **Aegis v0 refuses alternate streams, overlapping home/output paths, target programs inside workspace/home, and unconfined validity.** | Implemented, tested | New tests in `qat-aegis`; 48 tests pass on Windows (22 unit + 15 integration + 11 composition) | Windows ADS only; empty directories still not copied; file modes not effects |
| **Aegis v0 uses a fresh in-memory ledger per transaction, so a new bundle does not include prior previews.** | Implemented, tested | Two-run preview test; `qat aegis` implementation; evidence bundle | No persistent Aegis ledger or cross-transaction witness yet |
| **`qat aegis compose` aggregates committed transactions across bundles and applies cumulative policy.** | Implemented, 11 tests | `crates/qat-aegis/src/compose.rs`; `docs/COMPOSITION.md`; CLI smoke | Deterministic report, not a signed proof; post-hoc only, not live enforcement; no semantic composition or signed lineage yet |
| **AEGIS-Bench v0 is a local self-measurement harness for the preview.** | Implemented; 11/11 local scenarios passed on Windows at `4e57506` | `bench/aegis-bench-v0/run.py`; raw results in `bench/aegis-bench-v0/results/`; harness covers test suites, verifier, tamper sample, composition and two red-team regression scripts | Not a competitive benchmark; no independent reproduction; optional phases may be skipped; not the full benchmark in the white paper |
| **The 25-case evidence-tamper attack range rejected every case while the valid control verified.** | Implemented, self-measurement; harness exit 0; 25 rejected, 0 accepted; all 14 verifier checks exercised; supplementary signals passed; verifier/run evidence in results | `labs/aegis-attack-range/run_attack_range.py`; `labs/aegis-attack-range/results/`; `docs/aegis-attack-range.html`; split-screen MP4/poster/GIF | Evidence-layer mutations on copied bundles, not OS sandbox escape tests; self-consistent mode with no external key pin; one Windows host; no external audit or competitor comparison |
| **`qat aegis-hud` is a live terminal readiness self-check for the evidence room.** | Implemented; 9 HUD unit tests; CLI library suite 137 passing on Windows; `--json` run passed all 4 required checks and 1 informational host probe | `crates/qat-cli/src/aegis_hud.rs`; `docs/AEGIS_HUD.md`; `qat aegis-hud --once` / `--json` | Local self-check, not a signed report or external audit; verification is self-consistent unless a key is pinned; host confinement row is a capability probe, not a confined child run |
| **A thin Python client wraps the CLI for `verify`, `compose`, `demo` and `run`.** | Implemented; 7 tests passed against the built CLI | `sdks/python/qat_aegis.py`; `sdks/python/test_qat_aegis.py` | Convenience client, not an independent verifier; delegates verification to the Rust binary |
| **Drop-in Python and Node guards route selected tool calls through a real Aegis trial/commit pipeline.** | Implemented; Python guard 12 tests and adapter/dispatcher 4 tests; Node client 8 tests; runnable quickstart covered 5 transactions on Windows | `integrations/python/`; `sdks/node/`; `integrations/examples/quickstart.py`; `docs/INTEGRATIONS.md` | Process-level guard for actions routed through it, not syscall interception; framework wiring is sample-only and was not run against installed frameworks; not published to PyPI/npm |
| **A composite GitHub Action and offline release verifier are in tree.** | In tree; release verifier passed on the preview `.2` zip; Action not exercised in hosted CI | `.github/actions/qat-aegis-verify/action.yml`; `docs/GITHUB_ACTION.md`; `scripts/verify-release.ps1`; `docs/HERMETIC.md` | Action not on the Marketplace; builds from source; no supply-chain attestation or bit-for-bit reproducible binary claim |
| **QAT Probe finds a real canary leak in a vulnerable fixture and zero in a hardened fixture, with signed PoF.** | Implemented, tested | `cargo test -p qat-probe` 36 passed; `docs/PROBE.md`; sample finding | Local authorized fixtures; 18-case corpus; not a CVE/CNA, not a full scanner, no LLM judge, no proof of absence |
| **QAT Oracle provides signed human escalation over MCP.** | Implemented, tested; local single-operator | `cargo test -p qat-oracle` 47 checks; `human.escalate_signed`; separate keys; expiry; offline verify | No quorum, stake, SLA, trusted time, hardware attestation or competence proof; private keys share OS user by default |
| **Proof-carrying changelog gate passes on a clean-tree preview bundle.** | Verified, self-consistent | `docs/release-evidence/aegis-preview/`: 6/6 checks, 5/5 claims, gate PASS at `6d08704`; `verify --check-source` exit 0; manifest SHA-256 `9a2922f19ffa…` | Ephemeral demo key, not anchored; no L2/L3/L4; `aegis.tests` is the crate's own suite |
| **The preview is publicly inspectable.** | Live | PR #83 merged into `main` at `d78ad1c`; profile PR #3 merged; live Lens on canonical Pages; fork pre-release with Windows assets and SHA256SUMS; research reports and launch drafts | The canonical repo is `Yousofalali/qat`. Upstream preview release, registry publication, social preview and settings changes are still pending. |
| **The research on Pliny/BT6/Fable 5 is primary-source-graded.** | Published | `research/11-pliny-liberation.md`; AWS/CSA/SecurityWeek/Reuters/CRS citations; contested claims marked | Fable 5 screenshots/leaks are contested; no primary X post capture; no endorsement by Pliny/BT6/Anthropic |
| **No evidence of deliberate Claude sabotage was found in the QAT audit.** | Finding | `research/07-sandbagging-audit.md` | The audit cannot prove a negative; it distinguishes over-caution and two real public overclaims from deliberate deception |

## What is not claimed

- Not independently audited, not production-ready, not a certified security boundary.
- Not an IETF standard or SCITT-conformant; the Aegis spec is a personal draft with post-red-team errata. No IANA action requested.
- Not a CVE/CNA/severity authority; Probe PoF is not a vulnerability disclosure.
- Not zero-knowledge, not hardware-attested, not TEE-backed, not quantum-resistant.
- Not insured, not legal finality, no revenue/customers/SLA/design partners yet.
- No endorsement, partnership or affiliation with Pliny, BT6, Anthropic, CSA, IETF or any lab.
- No "unbreakable", "best", "#1", "world-class", "production-ready" or "enterprise-ready" claim.
- No claim that all agent effects are covered, that composition is a signed proof, that a logged action cannot escape an unconfined or compromised host, or that metadata/xattrs are recorded.
- No claim of mandatory-by-default authorization binding, token/passport signature/issuer/audience/expiry/revocation/DPoP validation, nonce/expiry/action-id equality enforcement or issuer pinning. The optional preview binding is a hash commitment only; the full `qat-authorization-binding/1` schema, receipt v2, per-call receipts, cross-call Merkle chains, token issuance and TEE/PQC remain unimplemented.
- Emails were read only for QAT feedback on 2026-12-27 in the `usufmalkawi@gmail.com` mailbox (Lekan Dennis and Jon Geater threads); no replies were sent. Findings: [`EMAIL_FEEDBACK.md`](EMAIL_FEEDBACK.md).
- No claim that an automation account changed upstream `Yousofalali/qat` settings or releases. Merge and canonical Pages were changed through the owner's authenticated session (PR #83 at `d78ad1c`; profile PR #3). Upstream preview release, registry publication, standards status and external audit remain not done.

## Where to verify

```powershell
cargo test -p qat-aegis --locked             # 48 tests on Windows (22 unit + 15 integration + 11 composition)
cargo test -p qat-aegis --test compose       # 11 composition tests
cargo test -p qat-oracle                     # 47 checks
cargo test -p qat-probe                      # 36 tests
node tests/aegis_browser.mjs                 # 40 Lens tests (Playwright optional for browser phase)
cd tools/evidence; node --test test/         # 56 evidence tests
cargo test -p qat-cli --lib                  # CLI library tests
target/debug/qat.exe aegis-hud --json       # live evidence-room self-check (one frame)
python labs/aegis-attack-range/run_attack_range.py   # 25-case evidence-tamper range (requires built qat)
python -m unittest sdks/python/test_qat_aegis.py   # 7 thin-client tests
python bench/aegis-bench-v0/run.py --include-redteam --label local
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
target/debug/qat.exe aegis compose examples/aegis-demo/allowed.aegis.json examples/aegis-demo/allowed.aegis.json
```

Live: <https://yousofalali.github.io/qat/aegis.html> · PR: <https://github.com/Yousofalali/qat/pull/83> · preview assets: <https://github.com/gptdiamondsridge-gif/qat/releases>
