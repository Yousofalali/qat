# AEGIS-Bench v0 — local results

- **Label:** `local-2026-12-27`
- **Generated (UTC):** `2026-12-27T02:21:22.260770+00:00`
- **Host:** Windows-11-10.0.26300-SP0
- **Commit:** `d68782d712bcaf7ec9067cb8c61b673bcdcea0cc`
- **Summary:** 11 passed, 0 failed, 0 skipped

| Scenario | Status | Time | Observed |
|---|---|---:|---|
| `aegis.tests` | PASS | 56304.0 ms | 46 passed |
| `lens.tests` | PASS | 16115.8 ms | 40 passed |
| `oracle.tests` | PASS | 2302.8 ms | 47 passed |
| `probe.tests` | PASS | 61428.6 ms | 35 passed |
| `evidence.tests` | PASS | 3366.7 ms | 56 passed |
| `aegis.verify.allowed` | PASS | 42.8 ms | valid=True |
| `aegis.verify.blocked` | PASS | 27.9 ms | valid=True |
| `aegis.tampered` | PASS | 25.3 ms | rejected: receipt-id, effect-root, effect-nodes, transaction-node |
| `aegis.compose` | PASS | 27.0 ms | 2 tx, 4 files, 156 B |
| `redteam.quick` | PASS | 1961.2 ms | exploit_reproduced=False |
| `redteam.junction` | PASS | 2688.1 ms | exploit_reproduced=False |

**Not claimed:** no competitor comparison; no independent reproduction; the red-team scripts and browser phase are optional; this is not the full AEGIS-Bench described in the white paper.

