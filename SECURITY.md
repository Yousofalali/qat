# Security policy

**QAT v2.4.0** · Maintainer: Yousof Al-Ali Al-Malkawi · STEADYWRK · [`https://qat.steadywrk.app`](https://qat.steadywrk.app)

QAT is an evidence and constraint layer for autonomous agents. Report problems in QAT itself privately. Test only systems you own or are authorised to test.

- Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Proof verification: [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md)
- Public adversarial tests (already fixed, or tests that a bypass is blocked): [docs/HALL_OF_PROOF.md](docs/HALL_OF_PROOF.md)

## Report a vulnerability privately

**Use GitHub private vulnerability reporting:**

1. Open <https://github.com/Yousofalali/qat/security/advisories/new>
2. Describe the issue there. GitHub keeps the report private.

**There is no security email address.** Do not open a public issue, discussion, or pull request for a live exploit. If private reporting is unavailable, open a minimal public issue asking for a private channel and include **no details**.

### What to include

- Component and version/commit (`qat --version`, `git rev-parse HEAD`)
- Impact and the threat-model assumption it breaks
- Reproduction or proof-of-concept, with secrets and personal data redacted
- Small logs, proof files, or commands
- Environment (OS, Rust, build profile)
- Whether you want credit

### What to expect

No SLA and no bug bounty.

- Aim to acknowledge a private report within 3 working days
- Default coordinated disclosure: 90 days after acknowledgement, or sooner by agreement once a fix exists
- Credit in the advisory unless you prefer otherwise
- If we cannot reproduce or cannot fix in time, we will say so
- Fixes ship with a dated advisory and a regression test when we can write one

If a report is being actively exploited, say so in the private report.

## Safe harbour

We will not pursue legal action against a researcher for good-faith work that:

- targets **only** QAT code and systems you own or have permission to test
- stays in the scope below
- does not access, modify, or exfiltrate other people's data or systems
- does not attack third-party services or the supply chain
- gives us a chance to fix the issue before public disclosure
- follows applicable law

This is a statement of intent, not a contract or a waiver of third-party rights.

## Scope

**In scope**

- Trust spine: `qat-ledger`, `qat-scope`, `qat-core`, `qat-cli`, `qat-brain`, `qat-ffi`, HUD
- Sijill proof format, canonicalisation, verification, key handling, `qat proof verify`, `qat replay`
- Scope minting, matching, revocation, TTL
- `qat proxy`, `qat wrap`, the stdio MCP server, framework adapters
- Capability kernel: escrow, exec, flow, quorum, immunity, `qat-zk`
- Benchmark harness, graders, claim checker
- Preview engines (`qat-re`, `qat-forge`, `qat-strike`, `qat-ring0`, `qat-rsi`, `qat-cybernetics`, `qat-mesh`, `qat-router`) — report them, and note they sit outside the original benchmark claim
- Release, install, and packaging scripts

**Out of scope**

- Third-party crates, Flutter packages, zword, ONNX Runtime, the OS — report those upstream
- Findings that require a compromised host, a stolen key, or the ability to read or write `$QAT_HOME`, unless QAT claimed to prevent that
- Documented limits: not a sandbox, Linux eBPF unverified, no local LLM, no formal audit, embedded-key verify is self-consistency unless pinned
- Social engineering, physical attacks, spam, denial of service against third parties
- Hypothetical issues without a reproduction or a clearly broken invariant

**Especially interesting**

- A proof edit that still verifies, or a clean proof that fails
- An out-of-scope target or operation that scope matching allows
- An `inferred` record treated as `observed` where QAT claims to prevent that
- Scope-token parser, revocation, or TTL escape
- Canonicalisation ambiguity in `qat-sijill/1`
- Proxy bypass: a denied `tools/call` that still reaches the child
- Wrap rewrite that drops env, breaks undo, or wraps a remote URL as if it were stdio
- Wasm sandbox escape or host-resource exhaustion in preview engines
- A public claim the cited log does not support

## Public tests versus live findings

| Kind | Where it goes |
|---|---|
| New test that a **known class** of bypass is blocked | Public PR · Hall of Proof after merge |
| Conformance tamper vector | Public PR · conformance suite |
| **Live** vulnerability in current QAT | Private advisory only |
| Claim the docs overreach | Public claim-correction issue, no exploit payload |

Do not paste exploit details, keys, or third-party data into Hall of Proof entries.

## Findings produced by agents run under QAT

QAT is the recorder, not your disclosure authority.

- A scope token is not permission. Authorisation comes from the system owner.
- Report privately to the affected vendor first. 90 days is a common window.
- Do not publish a live exploit or a proof that contains another party's secrets.
- A `.qat-proof` is a receipt. It is not automatically safe to publish.
- QAT will not act as a disclosure coordinator.

This is not legal advice.

## Our own practice

- Fixes and advisories are dated. Published claims and proofs are not silently edited.
- QAT is not a hosted service. Do not send private ledgers or customer data.
- Security here is a self-assessment. Read the threat model before relying on QAT.

## Other issues

- Ordinary bugs and docs: public issue or pull request
- Evidence errors: include the command and log path; see [CONTRIBUTING.md](CONTRIBUTING.md)
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
