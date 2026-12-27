# AEGIS Attack Range — 25 adversarial tamper cases

**Result:** 25/25 tamper cases rejected · control accepted · harness exit 0

> Evidence-layer self-measurement on one local build. This is not an OS sandbox escape test, not an external audit, and not a claim that no bypass exists.

## Run record

- **Command:** `python labs/aegis-attack-range/run_attack_range.py`
- **Commit:** `949936035b03620f103d0919c02743d26b45188a` (branch `feat/aegis-auth-binding`)
- **Generated (UTC):** 2026-12-27T04:10:29Z
- **Verifier binary:** `target/debug/qat.exe` (sha256 `1b663d901865ada00ae19d2eb166e685457292a3c63132206a2e2b464dfcd6cf`)
- **Host:** Windows-11-10.0.26300-SP0 · Python 3.12.14
- **Invocation per case:** `target/debug/qat.exe aegis verify --json <bundle>` (the 25 cases use self-consistent mode; no key pin)
- **Raw machine-readable results:** `results/attack-range-25.json`
- **Mutated bundles:** `results/cases/`

## Control and baselines

| Control | Verifier exit | valid | Checks passed | Result |
|---|---|---|---|---|
| allowed.aegis.json (unmutated, required) | 0 | true | 14/14 | PASS |
| blocked.aegis.json (unmutated baseline) | 0 | true | 14/14 | PASS |

The **allowed control** is the unmutated `examples/aegis-demo/allowed.aegis.json`; it must verify (`valid=true`, exit 0) for the range to mean anything. The **blocked baseline** is the unmutated `blocked.aegis.json`: its proof is valid (`valid=true`) even though the recorded policy outcome is `block`; the verifier checks evidence integrity, not whether the action was desirable.

## 25-case matrix

Every mutation starts from a fresh copy of a signed example bundle. Each row was produced by running the real verifier; the failed-check ids are read from its JSON report.

| # | Case | Layer | Source | Attack mutation | Verifier | Failed checks |
|---|---|---|---|---|---|---|
| 01 | **Forged decision: BLOCK → ALLOW** (`forged-decision-outcome`) | Decision | `blocked.aegis.json` | Rewrite the receipt's decision from block to allow without touching the receipt id or the signed ledger. **Changes:** receipt.decision.outcome = allow; receipt.decision.reasons = [] | exit 1 · `valid=false` · 5 failed | `receipt-id`, `policy-verdict`, `transaction-node`, `decision-node`, `commit-consistency` |
| 02 | **Forged decision + resealed receipt id** (`forged-decision-resealed`) | Decision | `blocked.aegis.json` | Forge BLOCK → ALLOW and recompute receipt.id so the receipt-id check passes, leaving the signed ledger untouched. **Changes:** decision = allow; recompute receipt.id | exit 1 · `valid=false` · 5 failed | `policy-verdict`, `effect-nodes`, `transaction-node`, `decision-node`, `commit-consistency` |
| 03 | **Widen the policy allowlist** (`policy-allowlist-widened`) | Policy | `blocked.aegis.json` | Add Cargo.toml to allow_write so the blocked write looks permitted, while keeping the old policy hash and a block decision. **Changes:** policy.allow_write += "Cargo.toml"; leave receipt.policy_hash stale | exit 1 · `valid=false` · 4 failed | `receipt-id`, `policy-hash`, `policy-verdict`, `transaction-node` |
| 04 | **Substitute the policy commitment** (`policy-hash-substituted`) | Policy | `blocked.aegis.json` | Replace receipt.policy_hash with a different digest while leaving the policy and block verdict unchanged. **Changes:** receipt.policy_hash = forged 64-hex digest | exit 1 · `valid=false` · 4 failed | `receipt-id`, `policy-hash`, `transaction-node`, `decision-node` |
| 05 | **Rewrite an effect path** (`effect-path-rewrite`) | Effect | `allowed.aegis.json` | Rename the created file in the signed effect list from docs/new.md to docs/renamed.md without changing the tree manifests. **Changes:** receipt.effects[0].path = "docs/renamed.md" | exit 1 · `valid=false` · 5 failed | `receipt-id`, `effect-diff`, `effect-root`, `effect-nodes`, `transaction-node` |
| 06 | **Swap an effect content digest** (`effect-digest-substitution`) | Effect | `allowed.aegis.json` | Replace the recorded after-digest of the created file so the signed receipt points at different content than the after-tree. **Changes:** receipt.effects[0].after.sha256 = forged; receipt.effects[0].after.blake3 = forged | exit 1 · `valid=false` · 5 failed | `receipt-id`, `effect-diff`, `effect-root`, `effect-nodes`, `transaction-node` |
| 07 | **Forge preview text** (`preview-injection`) | Effect | `allowed.aegis.json` | Append an extra line to a file preview so a human reviewer reads text that was never part of the signed evidence. **Changes:** append a forged line to receipt.effects[1].preview_after | exit 1 · `valid=false` · 4 failed | `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node` |
| 08 | **Forge the execution result** (`execution-exit-forged`) | Execution | `allowed.aegis.json` | Change execution.exit_code from 0 to 1, hiding a failed command behind an allow decision. **Changes:** receipt.execution.exit_code = 1 | exit 1 · `valid=false` · 3 failed | `receipt-id`, `policy-verdict`, `transaction-node` |
| 09 | **Forge the before-root** (`before-root-forged`) | Roots | `allowed.aegis.json` | Replace receipt.before_root with a different digest so the signed pre-state no longer matches tree_before. **Changes:** receipt.before_root = forged 64-hex digest | exit 1 · `valid=false` · 3 failed | `receipt-id`, `tree-roots`, `transaction-node` |
| 10 | **Forge the after-root** (`after-root-forged`) | Roots | `allowed.aegis.json` | Replace receipt.after_root with the before-root so the committed post-state no longer matches tree_after. **Changes:** receipt.after_root = receipt.before_root | exit 1 · `valid=false` · 4 failed | `receipt-id`, `tree-roots`, `transaction-node`, `commit-consistency` |
| 11 | **Hide an extra file in the after-tree** (`tree-after-hidden-file`) | Trees | `allowed.aegis.json` | Add src/backdoor.rs to tree_after (updating file_count and total_bytes) while leaving the signed effect list at two effects. **Changes:** append "src/backdoor.rs" to tree_after.files; update file_count and total_bytes | exit 1 · `valid=false` · 2 failed | `tree-roots`, `effect-diff` |
| 12 | **Forge the commit state** (`commit-status-forged`) | Commit | `allowed.aegis.json` | Rewrite commit.status from committed to rolled_back so a successful commit looks undone. **Changes:** receipt.commit.status = "rolled_back" | exit 1 · `valid=false` · 4 failed | `receipt-id`, `transaction-node`, `decision-node`, `commit-consistency` |
| 13 | **Under-report committed writes** (`commit-count-underreport`) | Commit | `allowed.aegis.json` | Change commit.files_written from 2 to 1, hiding one written file in the commit accounting. **Changes:** receipt.commit.files_written = 1 | exit 1 · `valid=false` · 3 failed | `receipt-id`, `transaction-node`, `commit-consistency` |
| 14 | **Strip the confinement flag** (`confinement-unenforced`) | Confinement | `allowed.aegis.json` | Set confinement.enforced to false so the receipt no longer claims an OS-confined trial. **Changes:** receipt.confinement.enforced = false | exit 1 · `valid=false` · 3 failed | `receipt-id`, `transaction-node`, `commit-consistency` |
| 15 | **Forge a ledger record signature** (`ledger-record-signature-forged`) | Signature | `allowed.aegis.json` | Flip one hex digit in the signed transaction node's Ed25519 signature, keeping the mirrored snapshot entry in sync. **Changes:** flip a character in the transaction record signature; mirror the edit in snapshot.nodes | exit 1 · `valid=false` · 1 failed | `proof` |
| 16 | **Forge a decision-node attribute** (`decision-node-attribute-forged`) | Ledger | `allowed.aegis.json` | Change the signed decision node's outcome from allow to block in both the replay record and the mirrored node map. **Changes:** decision node attributes.outcome = "block"; mirror the edit in snapshot.nodes | exit 1 · `valid=false` · 2 failed | `proof`, `decision-node` |
| 17 | **Swap the ledger key anchor** (`ledger-key-anchor-swap`) | Key substitution | `allowed.aegis.json` | Replace ledger.public_key with a different 64-hex key while the signed proof still names the original key. **Changes:** ledger.public_key = one-nibble variant of the real key | exit 1 · `valid=false` · 1 failed | `ledger-public-key` |
| 18 | **Substitute the embedded proof key** (`proof-key-substitution`) | Key substitution | `allowed.aegis.json` | Replace both proof.ledger_public_key and ledger.public_key with an attacker-chosen key, while every record is still signed by the original key. **Changes:** proof.ledger_public_key = attacker key; ledger.public_key = the same attacker key | exit 1 · `valid=false` · 1 failed | `proof` |
| 19 | **Delete an effect record from the ledger** (`ledger-effect-record-deleted`) | Ledger | `allowed.aegis.json` | Remove the signed effect node for src/lib.rs from both snapshot.records and snapshot.nodes, hiding a modified file's record. **Changes:** drop the effect record for src/lib.rs; drop the mirrored node entry | exit 1 · `valid=false` · 2 failed | `proof`, `effect-nodes` |
| 20 | **Reorder ledger records** (`ledger-records-reordered`) | Ledger | `allowed.aegis.json` | Swap the two effect records in the replay log so every signature stays valid but the hash-chain order is wrong. **Changes:** swap proof.snapshot.records[0] and records[1] | exit 1 · `valid=false` · 1 failed | `proof` |
| 21 | **Swap effect-node anchors** (`ledger-effect-anchor-swap`) | Ledger | `allowed.aegis.json` | Reverse ledger.effect_node_ids so the created and modified effects are bound to each other's signed nodes. **Changes:** reverse ledger.effect_node_ids | exit 1 · `valid=false` · 2 failed | `effect-nodes`, `transaction-node` |
| 22 | **Splice a newer proof into the bundle** (`proof-splice-replay`) | Bundle / proof | `allowed.aegis.json` | Replace the proof with the valid seven-record proof from blocked.aegis.json, so the proof verifies but belongs to another transaction. **Changes:** proof = blocked.aegis.json proof; keep allowed receipt, trees and ledger anchors | exit 1 · `valid=false` · 1 failed | `ledger-anchors` |
| 23 | **Forge the bundle schema** (`bundle-schema-forged`) | Schema | `allowed.aegis.json` | Change the bundle schema marker to "qat-aegis.bundle/2" while keeping the receipt and ledger untouched. **Changes:** bundle.schema = "qat-aegis.bundle/2" | exit 1 · `valid=false` · 1 failed | `schemas` |
| 24 | **Shadow policy + full receipt reseal** (`shadow-policy-reseal`) | Reseal + composition | `blocked.aegis.json` | Turn the blocked Cargo.toml write into a committed ALLOW: widen allow_write, recompute policy_hash and effect_root, flip the verdict and commit state, and recompute receipt.id. **Changes:** policy.allow_write += "Cargo.toml"; recompute policy_hash and effect_root; effects[0].allowed = true; decision = allow; commit.status = "committed"; files_written = 1; post_root = after_root; recompute receipt.id | exit 1 · `valid=false` · 3 failed | `effect-nodes`, `transaction-node`, `decision-node` |
| 25 | **Append a hidden effect + rebuild every commitment** (`resealed-extra-effect`) | Reseal + composition | `allowed.aegis.json` | Add a third created file src/backdoor.rs to the after-tree and effect list, update after_root, effect_root, commit counts and receipt.id so every recomputable check passes. **Changes:** tree_after.files += "src/backdoor.rs"; update counts; insert the matching created effect; recompute after_root, effect_root, commit counts and receipt.id | exit 1 · `valid=false` · 3 failed | `effect-nodes`, `transaction-node`, `decision-node` |

## What held (per case)

| # | Case | Takeaway |
|---|---|---|
| 01 | `forged-decision-outcome` | The receipt id, the recomputed policy verdict, the embedded transaction and the decision node all disagree. |
| 02 | `forged-decision-resealed` | A recomputed content id is not a signature: the signed transaction still embeds the original blocked receipt. |
| 03 | `policy-allowlist-widened` | The policy hash and verdict are recomputed from the policy itself; edited rules break the policy commitment, the recomputed verdict and the receipt binding. |
| 04 | `policy-hash-substituted` | The decision node commits to the policy hash; a substituted commitment breaks both the receipt and the decision binding. |
| 05 | `effect-path-rewrite` | The tree diff is recomputed from the manifests; the signed effect list no longer matches the observed effect. |
| 06 | `effect-digest-substitution` | The digest no longer matches the after-tree; the effect root and the signed effect node carry the original value. |
| 07 | `preview-injection` | Previews are signed display hints: the receipt id, effect root, effect node and transaction node bind them, but tree hashes cannot re-derive them. |
| 08 | `execution-exit-forged` | The policy verdict is recomputed from execution facts; a failed command cannot keep an allow decision. |
| 09 | `before-root-forged` | The before root is recomputed from tree_before; the tree anchor and the signed receipt disagree. |
| 10 | `after-root-forged` | The after root is recomputed from tree_after and must equal the committed post root. |
| 11 | `tree-after-hidden-file` | The tree diff finds three effects, while the signed receipt and roots still describe two. |
| 12 | `commit-status-forged` | The commit record is checked against the decision and effect counts; the decision node also names the commit status. |
| 13 | `commit-count-underreport` | Committed writes must equal the created and modified effects; the signed transaction embeds the original count. |
| 14 | `confinement-unenforced` | Aegis only verifies confined trials; stripping the flag fails commit consistency as well as the receipt binding. |
| 15 | `ledger-record-signature-forged` | The proof recomputes every record's preimage, BLAKE3/SHA-256 digests and Ed25519 signature; only the proof check fails. |
| 16 | `decision-node-attribute-forged` | Editing a signed node breaks the proof and no longer matches the receipt verdict. |
| 17 | `ledger-key-anchor-swap` | The anchor key and the proof's embedded key must agree; a mismatched anchor is rejected on its own. |
| 18 | `proof-key-substitution` | A substituted key fails the record public-key binding and the bundle signature; an anchor that agrees with it does not help. |
| 19 | `ledger-effect-record-deleted` | The hash chain, record sequence and mirrored node map break; the effect anchor also has no signed node left. |
| 20 | `ledger-records-reordered` | Sequence and prev_hash bind record order; the node signatures still verify, but the replay log does not. |
| 21 | `ledger-effect-anchor-swap` | Effect nodes are checked by index, effect value and transaction parent order; a swap breaks both bindings. |
| 22 | `proof-splice-replay` | The proof verifies and every embedded node exists, but its head is not the decision node anchored by this bundle. |
| 23 | `bundle-schema-forged` | The verifier checks the bundle and receipt schema identifiers before trusting the structure. |
| 24 | `shadow-policy-reseal` | Every recomputable digest agrees; the signed effect, transaction and decision nodes still bind the original blocked receipt. |
| 25 | `resealed-extra-effect` | Tree roots, diff, policy, effect root, commit consistency and receipt id all recompute cleanly; only the signed ledger nodes reject the extra effect. |

## Failed-check coverage

14 of 14 verifier checks were failed by at least one rejected case. Counts are the number of cases that failed that check.

| Check | Cases failed | Case ids |
|---|---|---|
| `proof` | 5 | `ledger-record-signature-forged`, `decision-node-attribute-forged`, `proof-key-substitution`, `ledger-effect-record-deleted`, `ledger-records-reordered` |
| `ledger-public-key` | 1 | `ledger-key-anchor-swap` |
| `schemas` | 1 | `bundle-schema-forged` |
| `receipt-id` | 12 | `forged-decision-outcome`, `policy-allowlist-widened`, `policy-hash-substituted`, `effect-path-rewrite`, `effect-digest-substitution`, `preview-injection`, `execution-exit-forged`, `before-root-forged`, `after-root-forged`, `commit-status-forged`, `commit-count-underreport`, `confinement-unenforced` |
| `tree-roots` | 3 | `before-root-forged`, `after-root-forged`, `tree-after-hidden-file` |
| `effect-diff` | 3 | `effect-path-rewrite`, `effect-digest-substitution`, `tree-after-hidden-file` |
| `policy-hash` | 2 | `policy-allowlist-widened`, `policy-hash-substituted` |
| `policy-verdict` | 4 | `forged-decision-outcome`, `forged-decision-resealed`, `policy-allowlist-widened`, `execution-exit-forged` |
| `effect-root` | 3 | `effect-path-rewrite`, `effect-digest-substitution`, `preview-injection` |
| `effect-nodes` | 8 | `forged-decision-resealed`, `effect-path-rewrite`, `effect-digest-substitution`, `preview-injection`, `ledger-effect-record-deleted`, `ledger-effect-anchor-swap`, `shadow-policy-reseal`, `resealed-extra-effect` |
| `transaction-node` | 16 | `forged-decision-outcome`, `forged-decision-resealed`, `policy-allowlist-widened`, `policy-hash-substituted`, `effect-path-rewrite`, `effect-digest-substitution`, `preview-injection`, `execution-exit-forged`, `before-root-forged`, `after-root-forged`, `commit-status-forged`, `commit-count-underreport`, `confinement-unenforced`, `ledger-effect-anchor-swap`, `shadow-policy-reseal`, `resealed-extra-effect` |
| `decision-node` | 7 | `forged-decision-outcome`, `forged-decision-resealed`, `policy-hash-substituted`, `commit-status-forged`, `decision-node-attribute-forged`, `shadow-policy-reseal`, `resealed-extra-effect` |
| `ledger-anchors` | 1 | `proof-splice-replay` |
| `commit-consistency` | 6 | `forged-decision-outcome`, `forged-decision-resealed`, `after-root-forged`, `commit-status-forged`, `commit-count-underreport`, `confinement-unenforced` |

## Supplementary defenses (not part of the 25-case count)

| Signal | Command | Observed | Expected | Result |
|---|---|---|---|---|
| published tampered sample replay | `target/debug/qat.exe aegis verify --json docs/wasm/sample-tampered.aegis.json` | exit 1 · valid=False · failed receipt-id, effect-root, effect-nodes, transaction-node | exit 1 · valid=false · receipt-id, effect-root, effect-nodes, transaction-node | PASS |
| wrong pinned public key | `target/debug/qat.exe aegis verify --json --public-key 0ecd31d79ed1f368… examples/aegis-demo/allowed.aegis.json` | exit 1 · valid=False · mode=pinned · failed proof | exit 1 · valid=false · mode=pinned · failed proof | PASS |
| compose: allowed + blocked | `target/debug/qat.exe aegis compose --json examples/aegis-demo/allowed.aegis.json examples/aegis-demo/blocked.aegis.json` | exit 0 · outcome=allow · counted=1 · ignored=1 · effects=2 · paths=['docs/new.md', 'src/lib.rs'] | exit 0 · allow · counted 1 · ignored 1 · blocked Cargo.toml not counted | PASS |
| compose: allowed + shadow-policy-reseal | `target/debug/qat.exe aegis compose --json examples/aegis-demo/allowed.aegis.json labs/aegis-attack-range/results/cases/24-shadow-policy-reseal.aegis.json` | exit 2 · outcome=block · reasons=['input_bundle_invalid'] · counted=1 · ignored=1 · effects=2 | exit nonzero · block · input_bundle_invalid · forged input not counted | PASS |
| compose: allowed + resealed-extra-effect | `target/debug/qat.exe aegis compose --json examples/aegis-demo/allowed.aegis.json labs/aegis-attack-range/results/cases/25-resealed-extra-effect.aegis.json` | exit 2 · outcome=block · reasons=['input_bundle_invalid'] · counted=1 · ignored=1 · effects=2 | exit nonzero · block · input_bundle_invalid · forged input not counted | PASS |

These corroborate the main range without inflating its denominator: the published tampered sample (`docs/wasm/sample-tampered.aegis.json`) is rejected; a wrong pinned key is rejected; composition counts the valid committed transaction and refuses forged inputs as `input_bundle_invalid`.

## Reproduction

```powershell
python labs/aegis-attack-range/run_attack_range.py
```

Requires the real verifier at `target/debug/qat.exe` (or pass `--qat <path>` / set `QAT_BIN`). The harness writes `results/attack-range-25.json`, `results/attack-range-25.md` and `results/cases/*.aegis.json`, prints one line per case, and exits 0 only when the control verifies and all 25 cases are rejected with the expected failed-check sets.

## Scope and non-claims

- **Evidence layer only.** These cases tamper with signed bundle copies (receipt, policy, effects, trees, roots, commit state, confinement flag, ledger proof, key anchors, composition inputs). They do not attempt OS sandbox escapes, kernel bugs, process confinement bypasses, prompt injection, supply-chain attacks, or live exploitation of any host.
- **Self-measurement, not an external audit.** The QAT maintainers wrote both the verifier and this range. Twenty-five rejected cases are one reproducible data point, not proof of unbreakability.
- **Immutable examples.** No file under `examples/aegis-demo/` or `docs/wasm/` is modified; mutations live only in `results/cases/`.
- **No real files are written or executed.** The mutated bundles are JSON evidence fixtures verified offline. The synthetic extra-file case uses opaque digest fields; the offline verifier never opens workspace bytes, it checks manifest/effect/root consistency.
- **Verification mode.** The 25 cases run in self-consistent mode (embedded key). Self-consistency does not establish *whose* key signed a bundle; use `--public-key` when the ledger identity is known. One supplementary check exercises a wrong pin. Key identity and hardware attestation are out of scope.
- **Not a bounty, not a certification.** See the public Red-team challenge section in `docs/aegis-attack-range.html` for how to submit a case or a live finding; no payment is promised.

