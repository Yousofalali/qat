# QAT — Public Bounty & Red Team Challenge: BREAK MY QAT BOX

**Status:** draft program, 28 Dec 2026 · **Operator:** Yousof Almalkawi / QAT / STEADYWORK

This is the public adversarial program for QAT. The whole point of QAT is that strangers get to try to break it and their failures (and our fixes) are published.

## Scope

- QAT 2.7.0 release artifacts (`github.com/Yousofalali/qat`, tag v2.7.0) and the `qat-aegis` verification path.
- `tools/qat-ati` prototypes: escrow state machine, transparency log, proof-carrying traces, quorum, self-heal, MCP scanner, TPM hwroot binding, hybrid Ed25519+ML-DSA-65 root, SQLite copy-on-write rollback.
- Live targets: `qat.steadywrk.app` verification pages and any published case files.

## What counts as a valid finding

1. **Forgery:** a tampered `.aegis.json` bundle or effect case that verifies as `VALID`/`RECOMPUTED` under a pinned key.
2. **Bypass:** an action that escapes the declared confinement (AppContainer Job / Landlock+seccomp / BPF-LSM path) while the receipt reports `enforced: true`.
3. **Logic break:** a transition the escrow/verifier accepts that violates the published state machine (double release, release without proof, payee substitution, post-refund re-release).
4. **Overclaim:** a receipt field that the verifier reports as checked but that is not actually re-derived (the ActaSeal-class bug).
5. **Inclusion-proof break:** a leaf that verifies at the wrong index/size, or an STH that verifies after tamper.
6. **PQ/root break:** a forged hybrid signature or a TPM binding that verifies after PCR tamper.
7. **MCP scanner escape:** a dangerous tool in the published pattern set that the scanner rates `low`.

## Rules

- No attacking hosts, users, or third parties. Targets are QAT's own artifacts only.
- Responsible disclosure: private report first, coordinated release timeline agreed with the author.
- Reproduce in a clean environment; include exact commands and your own expected result.
- The verifier's stated limits are not bugs: `authority_signature_validated: false` is deliberate; a missing observer verdict is deliberate; AppContainer denial *recording* being absent is a known gap tracked as `DENIAL_CLAIM_UNSUPPORTED` in the v3 wire-format vectors.

## Reward tiers (amounts to be funded)

| Tier | Finding | Reward |
|---|---|---|
| T0 | Critical forgery/escape with public reproducible PoC | TBD (top tier) |
| T1 | High: verifier accepts tampered evidence under pinned key | TBD |
| T2 | Medium: transition/logic break in a prototype | TBD |
| T3 | Low: missing-check disclosure / overclaim | acknowledgment |

## Submission

- Email: report at the QAT contact address on `qat.steadywrk.app` with `[BREAK QAT]` in the subject.
- Every accepted finding becomes a public test vector and a named credit in the attack range, whether or not a reward is paid.

## The scoreboard

Before any reward: no independent party has yet reproduced the suite. The moment a third party runs `node tools/qat-ati/test.mjs` and `test2.mjs` and publishes their result — pass or fail — that entry goes on the scoreboard. That is the gate QAT must pass before calling itself anything bigger.
