# The “WAG + Passport = Half a System” Challenge

**Technical note and open challenge** · 27 December 2026, edited 30 December 2026 · Yousof Almalkawi, STEADYWRK, Aqaba, Jordan

Two Internet-Drafts describe how an AI agent gets permission to act. Neither describes what the agent then changed. This note names that second half, lists what a complete answer has to contain, scores QAT against the same list, and asks anyone who has built the complete thing to show it.

QAT does not pass the first line of its own list in full. That is stated below, next to the score.

---

## 1. The first half: permission

| Text | What it covers | What it leaves open |
|---|---|---|
| **WAG**, Workload Authorization Grant: [`draft-carleton-workload-authz-grant-02`](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/), adopted by the IETF WIMSE working group on 22 December 2026 | An OAuth grant for workloads: a signed grant is exchanged at an authorization server for an access token with a limited scope | It decides at the moment of the call. It has no field for what the call did |
| **Agent Passport**: [`draft-le-agent-passport-03`](https://datatracker.ietf.org/doc/draft-le-agent-passport/), 5 December 2026, an individual draft | Binds a holder key to a controller and a build digest, with delegation receipts and signed HTTP messages | It does not show that the named build is the one running, and it does not record an effect |

Related work already speaks of receipts, and this note does not claim to come first:

- [SCITT, RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) and [COSE Receipts, RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html): receipts from a transparency service.
- [`draft-noa-scitt-ai-agent-receipt-01`](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/): a signed, chained record of each action as its issuer recorded it. It says itself that it does not claim a physical effect.
- [`draft-nelson-agent-delegation-receipts-15`](https://datatracker.ietf.org/doc/draft-nelson-agent-delegation-receipts/): who delegated what to whom, before the action.

“Half a system” is about these two texts and the object they do not define. It is not a statement about anybody's product. Vendors ship runtime controls, gateways and hosted audit logs, and those are useful. They are a different object from a receipt that a stranger can recompute.

## 2. The second half: what happened

A token expires. A log stays with whoever runs the service. Months later, the person who asks what the agent changed, and under which permission, has to believe one of them.

The object that would answer the question has five parts in one signed bundle:

1. **The permission.** A digest of the exact WAG token or Agent Passport that was used, so that the receipt still names it after it has expired.
2. **The effect.** The state before, the state after, and the difference, with a commitment to the content. The arguments of the call are not an effect.
3. **The ruling.** Which policy applied, what it decided, and whether the change was committed, rolled back or refused.
4. **The seal.** A signature over all of it, so that changing one byte fails at a named check.
5. **The check.** A verifier that a third party runs offline, without an account and without the vendor.

## 3. The question

> Can you produce a receipt that binds the hash of a WAG token, or the digest of an Agent Passport, to the effects that were observed, so that a third party can verify offline, after the token has expired, what the agent changed, under which permission, under which policy, and with what outcome?

If yes: send it, and we will run it. If the answer is “parts of it”, that is useful too. It is our own answer.

## 4. Twelve criteria, and QAT's own score

| Criterion | What has to be shown | QAT today, by our own assessment |
|---|---|---|
| **C1. Permission bound to the receipt** | The receipt binds the token hash or passport digest and states how it was hashed | **Partial.** Aegis can carry a SHA-256 digest of the token or passport (`qat-aegis.authorization-binding/1`), and a verifier can demand it. It is optional. The token itself is not validated: no issuer, audience, expiry or proof-of-possession check. See [AUTH_BINDING.md](AUTH_BINDING.md) |
| **C2. Observed effect** | State before and after, a list of effects, commitments to content | Regular file contents only. File modes, network, processes, messages and payments are not covered |
| **C3. Policy and outcome** | Policy identity, verdict, and commit or rollback state inside the evidence | Yes, in the Aegis receipt. The report over several receipts (`compose`) is not signed |
| **C4. Offline, after expiry** | The verifier runs with no network, no server and no account | Yes: on the command line and in the browser |
| **C5. Tamper evidence** | Changed fields fail at named checks, and the failing cases are published | 25 of 25 altered bundles rejected, the untouched control accepted. Our own run, on one host |
| **C6. Recomputed or only signed** | A list that says which fields are recomputed and which are taken from the signer | Documented in [AEGIS.md](AEGIS.md). Previews, output, timings and the actor's name are signed statements |
| **C7. Who signed** | How a verifier learns whose key it is | `--public-key` pins the key. Without a pin the result reads UNPINNED |
| **C8. Redaction** | Hiding a field without breaking verification, or a clear statement of what is lost | `qat.redacted-proof/1`: salted commitments. The projection is unsigned, and it is not encryption |
| **C9. Coverage, stated** | What is observed and what is not | Stated in [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) and [THREAT_MODEL.md](THREAT_MODEL.md) |
| **C10. Text, vectors, second verifier** | A written format, test vectors, and an implementation by somebody else | Format and vectors: yes. A second verifier in Python exists, written by this project. None from outside yet |
| **C11. Reproducible** | Commands, commit, raw output, host | Commands and raw results are published. The binaries are not reproducible bit for bit |
| **C12. Trust, stated** | Where the recorder is trusted; what is missing in hardware, time and witnesses | The recorder and its host are trusted. No external timestamp, witness or transparency log |

**A pass** is C1, C2, C3, C4, C5, C7 and C12, with the other five reported honestly. By that rule QAT does not pass today.

## 5. How to answer

Open an issue or a pull request at [Yousofalali/qat](https://github.com/Yousofalali/qat/issues) with a link to public files:

- one paragraph on what the receipt proves and what it does not;
- the bundle, the raw output and the commands that produced it;
- a verifier, or a format description with test vectors and expected results;
- one altered bundle that the verifier rejects, and the check that failed;
- the exact field that binds the token or passport, and how it was hashed;
- which effects are covered and which are not;
- the version, the operating system, and any connection you have to this project.

Use local fixtures. Leave out customer data, personal data, secrets and anything aimed at a live system. A vulnerability in QAT goes through [SECURITY.md](../SECURITY.md).

## 6. What we do with an answer

We run the verifier offline on a clean machine and publish the commands, the output and every disagreement, with your consent on names. If your object beats ours on a criterion, we say so and correct our own table. There is no prize. If we have a fact about one of the drafts wrong, open an issue with the source and we correct this page.

## 7. Sources

Read on 27 December 2026. The state of the four drafts was checked again on the IETF Datatracker on 30 December 2026.

- [`draft-carleton-workload-authz-grant-02`](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/) and its [history](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/history/)
- [`draft-le-agent-passport-03`](https://www.ietf.org/archive/id/draft-le-agent-passport-03.html)
- [`draft-noa-scitt-ai-agent-receipt-01`](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/)
- [`draft-nelson-agent-delegation-receipts-15`](https://datatracker.ietf.org/doc/draft-nelson-agent-delegation-receipts/)
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html), [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html), and [RFC 9449, DPoP](https://www.rfc-editor.org/rfc/rfc9449.html) for tokens bound to their sender
- QAT: [AEGIS.md](AEGIS.md), [AUTH_BINDING.md](AUTH_BINDING.md), [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md), [VERIFY_RECEIPT.md](VERIFY_RECEIPT.md), [PRIVACY.md](PRIVACY.md), [attack-range results](../labs/aegis-attack-range/results/attack-range-25.md)
