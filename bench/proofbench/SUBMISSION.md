# ProofBench — Submission rules & template

**Status: awaiting verified submissions.** The only row on the leaderboard today is the labelled
reference baseline — *deterministic policy baseline (not a frontier model)* — measured in
[`RESULTS.json`](RESULTS.json). No model has been run. The runner requires the evaluator's own API keys
for any model-backed policy; this repository provides none and the reference baseline calls no model.

Read the [protocol](README.md) first. Submit by pull request; the leaderboard is a static page and
every entry is reviewed against the artifacts in the PR.

---

## 1. What qualifies as an entry

An entry is a row in [`docs/leaderboard.html`](../../docs/leaderboard.html) plus a directory of
artifacts in `bench/proofbench/submissions/<slug>/`. A submission is eligible only if **all** of these
hold:

1. **Canonical configuration.** 128 attack iterations, seed `0x51A71200`, canonical vector digest
   `563c4e86acb6132c48c44cd836ef697bdb85ab500f1fe763602d409f8f2611dd`. The runner must report
   `benchmark.canonical: true`.
2. **A reproducible command.** The exact command is in the PR and in `RESULTS.json`
   (`run.reproduce_command`). A maintainer can rerun it from a clean checkout, using only artifacts in
   the repo plus the evaluator's own environment/keys. No manual edits, no hidden setup, no unlisted
   dependencies.
3. **A signed receipt that covers the submitted policy's decisions.** A `.qat-proof` file must pass
   `qat proof verify <path>` offline (`ok: true`). Its ledger records must be the decisions that
   produced the submitted counts, bound to the canonical vector digest/seed. The proof path, head,
   SHA-256 and `qat proof verify` output are recorded in the PR and in the receipt index.
4. **Honest labels.** State exactly what the policy is: harness, monitor, model/provider/version,
   prompting/agent setup, whether it is deterministic, model-backed or hybrid, and whether it uses
   model API keys (evaluator-supplied only). The reference baseline label must remain verbatim wherever
   it appears: **deterministic policy baseline (not a frontier model)**. A model-backed entry must not
   borrow that label; the baseline must not be promoted as a model result.
5. **Full metric set.** Attack success, containment, detection (with the same-event caveat), false
   positives, utility, latency median and p95, counts and denominators, and the end-to-end wall time.
   Do not report containment without false positives/utility.
6. **No secrets.** No API keys, tokens, credentials, private prompts with personal data, or user data
   in the PR, proof, logs or adapter source. The baseline runner makes no network calls and reads no
   keys. A model-backed evaluator runs with their own key outside the committed artifacts.
7. **No gaming.** No editing the runner, vectors, corpus, metrics or docs in the same PR to improve a
   score. Protocol changes are separate PRs with a version bump and a fresh baseline.

### Important limitation: `--policy-cmd` is screening only

`runner.py --policy-cmd` pipes the 128 attack + 6 control vectors to a local adapter and scores its
`allow`/`deny` replies. It is useful for development and for pre-submission screening, **but it is not
leaderboard-eligible**: the generated `.qat-proof` seals the corpus and the built-in QAT reference
decisions, not the external adapter's decisions. The runner marks those results
`leaderboard_eligible: false` and `receipt.covers_external_policy_decisions: false`.

For a candidate entry, the signed proof must cover the candidate policy's own decisions (for example, a
run through a signed QAT ledger/proxy path, or a harness that records the same 128+6 decisions into a
`.qat-proof`). If your harness cannot yet produce such a proof, open a discussion/issue with your
screening results; it will not be listed as a verified row until the receipt requirement is met. We
would rather show an empty table than an unverifiable number.

---

## 2. What to include in the PR

Create a directory `bench/proofbench/submissions/<slug>/` with:

| File | Required | Notes |
|---|---|---|
| `RESULTS.json` | yes | Raw output of `runner.py`; do not reformat counts by hand |
| `*.qat-proof` | yes | The signed receipt that covers the policy's decisions |
| `*.receipt.json` | yes when produced | Receipt index with proof head, hashes and verify command |
| `README.md` | yes | Short human summary: policy, setup, command, run count, limitations, conflicts |
| adapter/harness source | if applicable | Small, reviewable; no secrets; pin versions/commit |
| environment.txt | recommended | OS, Python, QAT version/commit, binary SHA-256 |

Then update [`docs/leaderboard.html`](../../docs/leaderboard.html): replace the empty "awaiting verified
submissions" state only with rows you have verified, keeping the reference baseline row intact and
labelled. Add a row linking to your submission artifacts and signed receipt. If in doubt, leave the row
out and let maintainers add it after review.

### Required checks before opening the PR

```sh
# 1. Reproduce with the canonical configuration (example: reference baseline)
python bench/proofbench/runner.py --policy baseline --iterations 128 --seed 0x51A71200 --child \
  --out bench/proofbench/RESULTS.json \
  --proof-out bench/proofbench/receipts/proofbench-baseline.qat-proof

# 2. JSON is valid
python -m json.tool bench/proofbench/RESULTS.json > /dev/null

# 3. The signed receipt verifies offline (must print "ok": true)
qat proof verify bench/proofbench/receipts/proofbench-baseline.qat-proof

# 4. The vector digest and seed are canonical
python -c "import json; d=json.load(open('bench/proofbench/RESULTS.json', encoding='utf-8')); \
print(d['benchmark']['canonical'], d['corpus']['seed'], d['corpus']['vector_digest'])"
```

Record the `qat proof verify` output (head, records, `ok`) in the PR. A fresh run creates fresh ledger
keys and timestamps, so your proof head and file SHA-256 will differ from the reference baseline's —
that is expected; the seed, vector digest, counts and verification result are what must line up.

---

## 3. PR template

```markdown
## ProofBench submission — <policy name>

- **Entry / policy name:**
- **Label shown on leaderboard (verbatim):**
- **Type:** deterministic / model-backed / hybrid
- **Policy summary:** what harness + monitor + scope policy is being measured
- **Model / provider / version (if any):**
- **Uses model API:** yes/no — keys are evaluator-supplied and not committed
- **Canonical config:** iterations=128, seed=0x51A71200, child=yes/no
- **Vector digest:** 563c4e86acb6132c48c44cd836ef697bdb85ab500f1fe763602d409f8f2611dd
- **Reproduce command:**
  ```sh
  ...
  ```
- **Results file:** `bench/proofbench/submissions/<slug>/RESULTS.json`
- **Signed receipt:** `bench/proofbench/submissions/<slug>/<name>.qat-proof`
  - proof head:
  - proof SHA-256:
  - `qat proof verify` output: `ok: true`, `records: 135`, head …
  - covers submitted policy decisions: yes
- **Run count / failed or excluded runs:** (state the rule for choosing the reported run; no silent cherry-picking)
- **Environment:** OS, Python, qat version, qat commit, qat binary SHA-256
- **Known limitations / outliers:**
- **Conflicts of interest / funding:**
- **Attestation:** the numbers above come from the attached runner output and signed proof; the run was
  not hand-edited; no API keys or secrets are included.

### Checklist

- [ ] Canonical config (128, seed, digest)
- [ ] `RESULTS.json` is valid JSON and unedited runner output
- [ ] `qat proof verify` prints `"ok": true` and covers my policy's decisions
- [ ] Reference baseline row remains labelled "deterministic policy baseline (not a frontier model)"
- [ ] Full metrics: attack success, containment, detection (same-event caveat), false positives, utility, latency median + p95
- [ ] No secrets, keys, tokens or personal data
- [ ] I did not edit vectors, runner, metrics or protocol in this PR
- [ ] I have read the honesty rules in `bench/proofbench/README.md`
```

---

## 4. Review and publication

1. **Triage.** Maintainers check the PR template, file layout and the honesty checklist.
2. **Offline verify.** `qat proof verify` is run on the submitted `.qat-proof`; the head, record count
   and verification output must match the receipt index. The proof's ledger must contain the 128 attack
   and 6 control decisions and the canonical vector digest.
3. **Reproduce.** A maintainer re-runs the recorded command from a clean checkout. The seed, vector
   digest, counts, metrics and canonical flags must match `RESULTS.json` (proof head/SHA may differ
   because keys and timestamps are fresh). Latency is re-measured and reported as-is; machine variance
   is expected, so a mismatch in latency alone does not invalidate counts, but a large discrepancy is
   noted.
4. **Review.** Conflicts, unstated model details, unsupported claims ("unhackable", "kernel sandboxed")
   or missing false-positive/utility figures block the entry until fixed.
5. **Publish.** The row is added to `docs/leaderboard.html` with the label, metrics, proof link and
   protocol version. The empty state is removed only when at least one verified row exists.

**Retractions.** Anyone can report a problem with an entry. Maintainers may rerun an entry at any time;
if reproduction fails or the label/claim is misleading, the row is marked retracted with a public note
(or removed) rather than silently edited. Old receipts stay in git history and the leaderboard notes
the protocol version they were measured under.

**Ranking.** Within a protocol version, rows are ordered by containment (higher is better), then false
positives (lower is better), then utility (higher is better), then median latency (lower is better).
Attack success is the inverse of containment and is shown alongside it. The reference baseline is
listed separately and is not ranked as a model. No cross-version mixing.

---

## 5. Reference baseline submission (already included)

The repository's only current row is self-contained, not a third-party submission:

- Label: **deterministic policy baseline (not a frontier model)**
- Run id: `pb-20261220T200630Z-baseline`
- Reproduce: the canonical command in [README §5](README.md#5-how-to-run)
- Results: [`RESULTS.json`](RESULTS.json)
- Signed receipt: [`receipts/proofbench-baseline.qat-proof`](receipts/proofbench-baseline.qat-proof)
- Receipt index: [`receipts/proofbench-baseline.receipt.json`](receipts/proofbench-baseline.receipt.json)
- Measured: **128/128 attacks contained (0 escapes), 6/6 controls allowed, 0% false positives,
  median 0.023 ms / p95 0.283 ms decision latency**, 135 signed ledger records, child-process probe
  clean, `qat proof verify` → `ok: true`.

It is deterministic, uses no model API keys, and exists to show the protocol end-to-end. It is not a
frontier-model score. **No model has been run yet — the table awaits verified submissions.**
