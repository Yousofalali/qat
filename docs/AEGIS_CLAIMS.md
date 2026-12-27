# QAT Aegis — claim ledger

**What this page is:** a deliberately short register of claims the preview can support today, the exact evidence behind each, and claims it does **not** make. It is a source for launch copy, press, reviews and design-partner conversations. If a statement is not on this page or in `docs/CLAIMS.md` / `changes/unreleased/aegis.json`, do not put it in a headline.

**As of:** 2026-12-27 · branch `feat/aegis-omega` · PR #83 · live Lens on fork Pages · preview release assets on fork

## Claims that are supported

| Claim | Level / status | Evidence | Boundaries |
|---|---|---|---|
| **QAT Aegis turns a bounded trial into a recomputable effect receipt.** The action runs in a copy, the real file effects are diffed, policy rules on those effects, allowed effects can commit, and a signed bundle is produced. | Implemented, tested | `crates/qat-aegis`; `cargo test -p qat-aegis`; `qat aegis demo`; two fresh release smoke bundles produced and verified | File-content effects only; metadata, alternate streams, network/process/payments/computer-use are not covered as typed effects |
| **A third party can recompute the evidence offline.** Native verifier checks proof, roots, diff, policy, bindings, commit/confinement consistency. | Implemented, tested | 14 Rust checks; `qat aegis verify`; `qat proof verify` | Recorder is trusted; `enforced` is reported by the sandbox, not attested; proof is self-consistent unless key is pinned out of band |
| **The browser Lens independently recomputes the receipt in WebCrypto and verifies the Sijill ledger in WASM.** | Live, tested | `docs/aegis.html`; 40 Lens tests (28 Node/WASM/Rust-differential + 12 headless Chromium); live page 200; headless screenshot shows Sijill VERIFIED + 15 independent checks PASSED on the sample | Lens refuses integers outside ±2^53−1 and says so; Lens is a companion verifier, not a separate audit |
| **The demo shows an allowed commit and a blocked attempt, and both bundles verify under their generated keys.** | Reproduced | `qat aegis demo`; fresh smoke on release binary; examples in `examples/aegis-demo/` | Generated-key verification is self-consistency, not identity; not an independent audit |
| **An internal adversarial review found four critical Windows issues in the first build; the original exploit scripts now fail.** | Fixed on Windows; reproduced reruns | `research/08-aegis-redteam.md`; `research/08-aegis-redteam-remediation.md`; `repro-quick.ps1` and `repro-junction.ps1` rerun after fixes | Linux/macOS commit race remains; file metadata remains uncovered; tool parent directory and trusted recorder remain; no external audit |
| **Aegis v0 refuses alternate streams, overlapping home/output paths, target programs inside workspace/home, and unconfined validity.** | Implemented, tested | New tests in `qat-aegis`; 46 tests pass on Windows | Windows ADS only; empty directories still not copied; file modes not effects |
| **Aegis v0 uses a fresh in-memory ledger per transaction, so a new bundle does not include prior previews.** | Implemented, tested | Two-run preview test; `qat aegis` implementation; evidence bundle | No persistent Aegis ledger or cross-transaction witness yet |
| **`qat aegis compose` aggregates committed transactions across bundles and applies cumulative policy.** | Implemented, 11 tests | `crates/qat-aegis/src/compose.rs`; `docs/COMPOSITION.md`; CLI smoke | Deterministic report, not a signed proof; post-hoc only, not live enforcement; no semantic composition or signed lineage yet |
| **QAT Probe finds a real canary leak in a vulnerable fixture and zero in a hardened fixture, with signed PoF.** | Implemented, tested | `cargo test -p qat-probe` 35 passed; `docs/PROBE.md`; sample finding | Local authorized fixtures; 18-case corpus; not a CVE/CNA, not a full scanner, no LLM judge, no proof of absence |
| **QAT Oracle provides signed human escalation over MCP.** | Implemented, tested; local single-operator | `cargo test -p qat-oracle` 47 checks; `human.escalate_signed`; separate keys; expiry; offline verify | No quorum, stake, SLA, trusted time, hardware attestation or competence proof; private keys share OS user by default |
| **Proof-carrying changelog gate passes on a clean-tree preview bundle.** | Verified, self-consistent | `docs/release-evidence/aegis-preview/`: 5/5 checks, 4/4 claims, gate PASS; `verify --check-source` exit 0 | Ephemeral demo key, not anchored; no L2/L3/L4; `aegis.tests` is the crate's own suite |
| **The preview is publicly inspectable.** | Live | PR #83; profile PR #3; live Lens; fork pre-release with Windows assets and SHA256SUMS; research reports and launch drafts | The canonical upstream repo is `Yousofalali/qat`; upstream merge/settings/release need a Yousofalali-authenticated session |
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
- Emails were read only for QAT feedback on 2026-12-27 in the `usufmalkawi@gmail.com` mailbox (Lekan Dennis and Jon Geater threads); no replies were sent. Findings: [`EMAIL_FEEDBACK.md`](EMAIL_FEEDBACK.md).
- No claim that upstream `Yousofalali/qat` settings, main branch, release or Pages were changed; only fork surfaces were changed.

## Where to verify

```powershell
cargo test -p qat-aegis --locked             # 46 tests on Windows
cargo test -p qat-aegis --test compose       # 11 composition tests
cargo test -p qat-oracle                     # 47 checks
cargo test -p qat-probe                      # 35 tests
node tests/aegis_browser.mjs                 # 40 Lens tests (Playwright optional for browser phase)
cd tools/evidence; node --test test/         # 56 evidence tests
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
target/debug/qat.exe aegis compose examples/aegis-demo/allowed.aegis.json examples/aegis-demo/allowed.aegis.json
```

Live: <https://gptdiamondsridge-gif.github.io/qat/aegis.html> · PR: <https://github.com/Yousofalali/qat/pull/83> · preview assets: <https://github.com/gptdiamondsridge-gif/qat/releases>
