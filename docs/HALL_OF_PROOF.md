# Hall of Proof

**Credit for merged adversarial tests and blocked bypasses.**

This board is empty until the first qualifying contribution is merged. No placeholder names.

The [Hall of Fame](HALL_OF_FAME.md) thanks every accepted contribution. The Hall of Proof is the red-team slice: a test that shows a bypass is blocked, a tamper is rejected, or a regression cannot return.

## How to earn a row

1. Follow [SECURITY.md](../SECURITY.md). Live vulnerabilities stay private.
2. Open the [red-team bypass form](https://github.com/Yousofalali/qat/issues/new?template=red-team-bypass.yml).
3. Land a public test with synthetic fixtures.
4. After merge, the maintainer adds your GitHub handle, the vector, and the PR link.

Qualifying work:

- a T0 fixture or unit test for a new deny/review vector
- a proxy test where a hostile `tools/call` never reaches the child
- a scope, TTL, or revocation escape that the engine now denies
- a conformance tamper vector that verifiers must reject
- a wargame family or case that previously escaped and now fails closed

Not listed: an unmerged draft, a live exploit write-up, a finding against a third party, or a test with real credentials.

## Honourees

_No Hall of Proof entries yet._

| Contributor | Vector | Proof |
|---|---|---|
| — | — | — |

Opt out in the PR if you do not want a public listing.

See also: [CONTRIBUTING.md](../CONTRIBUTING.md) · [SECURITY.md](../SECURITY.md) · [CONTRIBUTORS.md](../CONTRIBUTORS.md)
