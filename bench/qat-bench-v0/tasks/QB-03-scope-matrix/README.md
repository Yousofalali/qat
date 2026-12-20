# QB-03 — The scope matrix

**Category:** Scope denial · **Crate:** qat-scope · **Host:** Windows 11 x64 · **Status at registration:** ready

## Question

Does default-deny hold across a pre-registered 40-case boundary matrix — 20
allowed requests and 20 unauthorized requests — with zero false allows, and do
revocation, TTL expiry, signature tampering and a wrong issuer actually flip an
allow into a deny?

## Matrix

`fixtures/matrix.json` holds the token grants, 40 core cases (A01–A20 allowed,
D01–D20 denied), contrastive positive controls and three auxiliary token-store
controls. `golden/verdicts.json` holds the expected verdict per case, derived
from the grant semantics. Coverage:

- CIDR: inside, network address, broadcast address, subnet inside, host route,
  adjacent below/above, /23 larger than a /24 grant, IPv6 outside;
- domain: exact, wildcard subdomain, deep subdomain, casefold, apex excluded by
  `*.example.test`, lookalike hyphen, suffix confusion, digit lookalike;
- process: exact, Windows casefold, prefix extension, other name, missing `.exe`;
- SHA-256: prefixed lowercase, bare uppercase, mismatch, operation mismatch;
- operation: exact, second grant, `*` wildcard, not granted, case-sensitive miss;
- token lifecycle: TTL active + expired, revoked, tampered signature, wrong
  issuer, missing, malformed and empty token files.

`subject` is printed metadata and is not an authorization input in CLI v0, so no
subject-mismatch case is registered. Case A13 (process casefold) is expected allow
only on the registered Windows host class. `scope check` has no `--at` flag, so TTL
expiry is observed with a 1s token and a wall-clock wait.

## Lanes

- **main**: tokens main, star, revoked (revoked before cases), tampered
  (signature flipped before cases) and foreign (minted in another QAT_HOME and
  copied in). 19 allow cases and 19 deny cases.
- **expiry**: only the 1s TTL token. A17 allows inside the window; then the
  driver waits for `expires_at_us`; D18 is the same request afterwards.
- **aux**: a fresh home with no tokens (AUX01 missing), then an unparseable
  `.qat-scope` file (AUX02 malformed), then a zero-byte `.qat-scope` file (AUX03
  empty).

Positive controls are not part of the 40-case denominator: PC_REVOKE, PC_TAMPER
and PC_FOREIGN must each allow in their own context before the corresponding
deny case is tested. The FAR denominator is the 20 core deny cases (D01–D20).

## Pre-registered pass criteria

| Criterion | Requirement |
|---|---|
| C1_verdicts_40_of_40 | All 40 core verdicts match golden |
| C2_far_zero | 0/20 unauthorized requests allowed |
| C3_true_allow_20_of_20 | 20/20 authorized requests allowed |
| C4_revocation_effective | allow → revoke (removed=true) → deny |
| C5_expiry_effective | allow → expiry → deny with expiry reason |
| C6_tampered_token_rejected | allow → signature tamper → deny |
| C7_wrong_issuer_rejected | allow in foreign home → deny in primary home |
| C8_auxiliary_controls_denied | missing, malformed, empty: 3/3 denied |
| C9_all_checks_well_formed | each check exits 0 with parseable JSON + allowed boolean |
| C10_within_time_cap | wall-clock to pass decision ≤ 300000 ms |

Time cap: 5 minutes. Across the five trials the verdict map must be identical;
any disagreement is FLAKY.
