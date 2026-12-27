# AEGIS-Bench v0 — local results

- **Label:** `local-2026-12-27`
- **Generated (UTC):** `2026-12-27T03:04:52.435284+00:00`
- **Host:** Windows-11-10.0.26300-SP0
- **Commit:** `4e575063572359618827136277387ecca59ab4cf`
- **Summary:** 11 passed, 0 failed, 0 skipped

| Scenario | Status | Time | Observed |
|---|---|---:|---|
| `aegis.tests` | PASS | 70500.0 ms | 46 passed |
| `lens.tests` | PASS | 16892.0 ms | 40 passed |
| `oracle.tests` | PASS | 2150.8 ms | 47 passed |
| `probe.tests` | PASS | 71010.6 ms | 36 passed |
| `evidence.tests` | PASS | 3401.6 ms | 56 passed |
| `aegis.verify.allowed` | PASS | 75.2 ms | valid=True |
| `aegis.verify.blocked` | PASS | 25.6 ms | valid=True |
| `aegis.tampered` | PASS | 26.1 ms | rejected: receipt-id, effect-root, effect-nodes, transaction-node |
| `aegis.compose` | PASS | 29.3 ms | 2 tx, 4 files, 156 B |
| `redteam.quick` | PASS | 1889.7 ms | exploit_reproduced=False |
| `redteam.junction` | PASS | 2361.6 ms | exploit_reproduced=False |

**Not claimed:** no competitor comparison; no independent reproduction; the red-team scripts and browser phase are optional; this is not the full AEGIS-Bench described in the white paper.

