# Security policy

**QAT v1.0.0 · 2026-12-20**

QAT is an evidence and constraint layer for autonomous agents. We take reports about
QAT itself seriously, and we ask the same of anyone who runs agents under it.

- Threat model and known limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Architecture and trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- How to verify a proof: [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md)

## Report a vulnerability in QAT — privately

**Use GitHub's private vulnerability reporting:**

1. Go to the repository's **Security** tab → **Report a vulnerability** (or open a
   draft security advisory directly at
   <https://github.com/Yousofalali/qat/security/advisories/new>).
2. Describe the issue there. GitHub keeps the report private and notifies the
   maintainers.

**There is no security email address.** Do not send reports to an address you found
or guessed; do not open a public issue, discussion or pull request for a live
exploit. If GitHub's private reporting is unavailable to you, open a minimal public
issue asking for a private channel and **no details**.

### What to include

- the affected component and version/commit (`qat --version`, commit from
  `git rev-parse HEAD`);
- a description of the impact and the threat model assumption it breaks;
- reproduction steps or a proof-of-concept, with secrets and personal data redacted;
- logs, proof files or commands that show the issue (keep them small);
- the environment (OS, Rust, build profile) and anything you tried;
- your disclosure preference and whether you want credit.

### What to expect

This is a small open-source project run by volunteers; there is **no SLA and no bug
bounty**.

- We aim to acknowledge a private report within **3 working days**.
- We aim to agree a disclosure date and a fix plan with the reporter. The default is
  **coordinated disclosure 90 days** after acknowledgement, or sooner by agreement
  once a fix is available.
- We will credit reporters in the advisory unless you prefer otherwise.
- If we cannot reproduce or cannot fix it in time, we will say so; we will not
  silently close a valid report.
- We may publish a dated advisory, CVE request where appropriate, and a regression
  test with the fix.

Public disclosure before a fix is available is discouraged. We will not pressure a
reporter who follows this policy; if a report is being actively exploited, say so in
the private report and we will move faster.

## Safe harbour

We will not pursue legal action or ask a platform to act against a researcher for
good-faith security research that:

- targets **only** QAT code and files you own or have permission to test;
- stays within the scope below;
- does not access, modify or exfiltrate other people's data, accounts, systems or
  networks;
- does not degrade or attack third-party services, infrastructure or the supply
  chain;
- gives us a reasonable opportunity to fix the issue before public disclosure;
- follows applicable law.

This is a statement of intent, not a legal contract or a waiver of third-party
rights. If unsure, ask privately first.

## Scope

**In scope**

- `crates/qat-ledger`, `crates/qat-scope`, `crates/qat-core`, `crates/qat-cli`,
  `crates/qat-ffi`, `crates/qat-hud`, and the Flutter HUD (`app/`);
- the Sijill proof format, canonicalisation, verification, key handling and
  `qat proof verify` / `qat replay`;
- scope token minting, matching, revocation and enforcement in QAT code paths;
- the benchmark harness, graders and claim checker (`python/qat_bench`, `bench/`);
- the preview engines (`qat-re`, `qat-forge`, `qat-strike`, `qat-ring0`,
  `qat-rsi`, `qat-cybernetics`, `qat-mesh`, `qat-router`) — report them too, but
  note they are outside the v1.0.0 benchmark claim;
- release and install scripts (`install.ps1`, `install.sh`, `scripts/`), packaging.

**Out of scope**

- third-party crates, Flutter packages, zword, ONNX Runtime/DirectML, Windows
  itself and other dependencies — report those upstream (and tell us if QAT's
  pinning or configuration makes it worse);
- issues that require a compromised host, a stolen key, or the ability to read or
  write `$QAT_HOME` — these are documented trust assumptions (see
  [THREAT_MODEL.md](docs/THREAT_MODEL.md) §3), not vulnerabilities unless QAT claims
  to prevent them;
- "the proof does not prove unrecorded actions", "the ledger is not a sandbox",
  "Linux eBPF is unverified", "no local LLM", "no formal audit" — these are stated
  limits, not findings;
- social engineering, physical attacks, spam, denial of service against third
  parties, or testing systems you do not own or have permission to test;
- hypothetical issues without a concrete reproduction or a clearly wrong invariant.

**Especially interesting**

- a proof edit that still verifies (or a clean proof that fails);
- an out-of-scope target or operation that `qat-scope` allows through a documented
  matching rule;
- a way to make an `inferred` record pass as `observed` in a way QAT claims to
  prevent;
- a scope-token parser/matching bypass, revocation or TTL escape;
- a signature/encoding/canonicalisation ambiguity in `qat-sijill/1`;
- a Wasm sandbox escape or host-resource exhaustion in `qat-rsi`;
- a way for the double-Esc kill switch or the HUD command bridge to be bypassed
  where QAT claims it applies;
- a claim in the docs or benchmark that its cited log does not support.

## Findings produced by agents run under QAT

QAT is the recorder, not your disclosure authority or your lawyer. If an agent you
run under QAT produces a security finding against someone else's system:

- **Follow the law and your authorisation.** A scope token is not permission.
  "We were allowed to test" must come from the system owner in writing.
- **Default to coordinated disclosure:** report privately to the affected vendor
  first; allow a reasonable remediation window (90 days is a common default); use a
  national CERT or the vendor's security contact if the vendor is unresponsive.
- **Do not publish a live exploit** or a proof containing another party's secrets,
  personal data or unprotected internal details. Redact first.
- **Publish proof only with consent** (or after the fix is available and redacted).
  A `.qat-proof` is a verifiable receipt — it is not automatically safe to publish.
- **Keep the raw evidence private** until disclosure; share the minimal proof with
  the affected party.
- **QAT will not publish your proofs or act as a disclosure coordinator.** We will
  help with the format and avoid breaking valid research, but you own the decision
  and the legal obligations.

QAT cannot give legal advice. If a finding is serious or contested, talk to counsel
or a CERT.

## Our own disclosure practice

- We publish fixes and advisories with a dated note; we do not silently edit a
  published claim or proof. Corrections to claims follow the claim policy in
  [docs/CLAIMS.md](docs/CLAIMS.md).
- We do not operate a hosted service, do not receive your ledger and do not have a
  security operations team. Do not send us private data.
- Security is a self-assessment here. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
  §6 for the list of what is not covered before relying on QAT.

## Other issues

- Non-security bugs, docs fixes, link rot: open a normal issue or pull request.
- Evidence or benchmark errors: include the log path and the command; see
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Code of conduct concerns: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
