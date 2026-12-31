## What and why

<!-- One or two sentences. Link the issue: Closes #N (or "Refs #N"). -->

Closes #

## Track

- [ ] Runtime policy rule
- [ ] Framework / MCP adapter
- [ ] Red-team bypass / adversarial test
- [ ] Bug fix
- [ ] Independent verifier
- [ ] Compliance pack
- [ ] Docs, translation, or claim correction
- [ ] Maintenance, CI, or dependency update

## Receipt

A behavioural claim needs a command, exit code, commit, and UTC date.

- Commands run + exit codes:
- Commit + UTC date:
- What was **not** tested:

If this PR adds or changes a `.qat-proof`:

- [ ] `qat proof verify <file>` result pasted below
- [ ] Proof is synthetic; no secrets, keys, or real targets
- [ ] Tamper or negative case included when the change is a verifier or gate

```text
# paste verify / test output
```

## Before you post

- [ ] No secrets, tokens, private keys, or `QAT_HOME` material
- [ ] No personal data, customer data, or real third-party targets
- [ ] No live vulnerability details (those go through SECURITY.md private reporting)
- [ ] No machine identity, personal filesystem paths, or unpublished environment details
- [ ] Logs and proofs are redacted

## Gates

- [ ] Test that fails without this change (or docs-only: say so)
- [ ] `cargo test` for the affected crate, or the adapter/conformance command named in CONTRIBUTING.md
- [ ] Relative links checked; YAML/JSON touched by this PR parses
- [ ] Published proofs, benchmark runs, and claims are untouched

## Safety, licence, conduct

- [ ] Defaults stay default-deny; no offensive defaults
- [ ] Apache-2.0 inbound = outbound; no copied upstream code
- [ ] I agree to the Code of Conduct
- [ ] Every commit has a DCO sign-off (`git commit -s`)

## Reviewer notes

<!-- Trade-offs, follow-ups, Hall of Proof credit handle if this is an adversarial test. -->
