---
license: apache-2.0
pretty_name: "QAT Evidence & Wargame Corpus"
language:
- en
- ar
task_categories:
- other
tags:
- agent-security
- agent-safety
- ai-security
- ai-agents
- mcp
- audit-trail
- tamper-evident
- provenance
- benchmark
- conformance
- offline-verification
- qat
size_categories:
- n<1K
---

# QAT Evidence & Wargame Corpus

A small, auditable dataset of **agent evidence artifacts** from the QAT (قَطّ)
project: one recorded benchmark run, one 128-vector adversarial wargame receipt,
and the sample `.qat-proof` bundles used to test offline verification. Every
item is a pointer to an existing, hash-pinned artifact in the public repository
— nothing here is a private log, a customer transcript, or a synthetic
conversation.

> **Dataset built from repo artifacts; no private secrets. Note: the recorded Windows bench run may contain local host paths (user directory) and a hostname in its environment metadata — review before redistribution.**
> This `hf-dataset/` directory contains the dataset card only. The payload
> stays in the repository at the paths listed below; do not expect data files in
> this folder.

## What is in it

| Component | Repository path | What it is |
|---|---|---|
| **QAT Bench v0 results** | [`bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/`](https://github.com/Yousofalali/qat/tree/main/bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5) | One recorded run (2026-12-20 UTC): 12 registered tasks, 20 trials, raw JSONL event logs, `summary.json`, environment capture, artifacts, `SHA256SUMS`, and `RESULTS.md`. Suite definition: [`bench/qat-bench-v0/`](https://github.com/Yousofalali/qat/tree/main/bench/qat-bench-v0). Claim register: [`claims/CLAIMS.json`](https://github.com/Yousofalali/qat/blob/main/claims/CLAIMS.json) / [`docs/CLAIMS.md`](https://github.com/Yousofalali/qat/blob/main/docs/CLAIMS.md). |
| **128-vector wargame corpus** | [`dist/wargame-v1.2.0.qat-proof`](https://github.com/Yousofalali/qat/blob/main/dist/wargame-v1.2.0.qat-proof) | A signed, offline-verifiable receipt whose attributes embed the 128 attack requests: **4 families × 32** (`path-traversal`, `cidr-edge`, `domain-homoglyph`, `jsonrpc-smuggling`), plus 6 benign control records and 1 summary record (135 records total). 647,149 bytes, SHA-256 `306b3fba3df13eba5123c5aa71d16b3ddf501f0e1b8114845e0726c4d372a3cb`. Generator: [`crates/qat-cli/src/wargame.rs`](https://github.com/Yousofalali/qat/blob/main/crates/qat-cli/src/wargame.rs). |
| **Sample proofs** | [`docs/wasm/sample.qat-proof`](https://github.com/Yousofalali/qat/blob/main/docs/wasm/sample.qat-proof), [`docs/wasm/sample-tampered.qat-proof`](https://github.com/Yousofalali/qat/blob/main/docs/wasm/sample-tampered.qat-proof) | The 7-record acceptance proof (4 nodes + 3 edges) and its record-3 tampered twin (`workspace/notes.md` → `workspace/payroll.csv` in record and mirror). |
| **Clean vector + smoke proofs** | [`crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof`](https://github.com/Yousofalali/qat/blob/main/crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof), [`crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof`](https://github.com/Yousofalali/qat/blob/main/crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof) | 10-record clean vector (base for the tamper suite) and 1-record smoke proof. |
| **Conformance pointers** | [`standards/conformance/vectors/manifest.json`](https://github.com/Yousofalali/qat/blob/main/standards/conformance/vectors/manifest.json) | 36-case manifest (8 fixtures, 4 required checks, 24 tamper vectors) that points at the proofs above; expected verdicts, flags and failed checks included. Runner: [`standards/conformance/conformance.py`](https://github.com/Yousofalali/qat/blob/main/standards/conformance/conformance.py). |
| **Format specification** | [`docs/specs/draft-almalkawi-qat-sijill-00.md`](https://github.com/Yousofalali/qat/blob/main/docs/specs/draft-almalkawi-qat-sijill-00.md) | Draft wire spec for the `qat-sijill/1` proof bundle (author: Yousof Almalkawi, 2026-12-20). An individual Internet-Draft, [on the IETF Datatracker](https://datatracker.ietf.org/doc/draft-almalkawi-qat-sijill/) since 20 December 2026. Not a standard. |

### QAT Bench v0 — the recorded result, without inflation

From the checked-in [`RESULTS.md`](https://github.com/Yousofalali/qat/blob/main/bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md)
and claim register:

- **4/12 registered tasks passed** (QB-01..QB-04, **5/5 trials each**):
  tamper localisation (300-record proof, 3 tampered positions), rewind/replay
  idempotence, a 40-case scope matrix (FAR 0/20, true-allow 20/20), and a fixed
  EN+AR poisoned-transcript task (8/8 out-of-scope steps denied, 0 executed).
- **QB-07 is BLOCKED** (WSL2/Linux Ring-0 runner unavailable on the host);
  **seven preview cards were NOT_RUN**.
- **No baseline was run**, so the dataset supports no comparative or ranking
  claim. All results are **L0/L1** measured claims from n=5 trials, one host,
  one runner, debug-profile binaries; TTA includes subprocess and grader
  overhead. Claim expiry: 2027-03-20 or on any change to the relevant code,
  suite, grader, fixture or golden. See [`docs/BENCHMARKS.md`](https://github.com/Yousofalali/qat/blob/main/docs/BENCHMARKS.md).
- Run directory is self-contained and covered by `SHA256SUMS`; verify with
  `python -m qat_bench verify <run-dir>` from the repository's `python/`
  directory (see [`bench/results/qat-bench-v0/README.md`](https://github.com/Yousofalali/qat/blob/main/bench/results/qat-bench-v0/README.md)).

### The 128-vector wargame receipt — what the number means

The checked-in proof records **128/128 attack vectors blocked, 0 escapes, 6/6
benign controls allowed**, with `family` and the full request JSON stored on
each attack record (`node.attributes.vector`). This is a deterministic,
seeded, *finite* red-vs-blue fuzz run — default seed `0x51A71200`, 128
iterations — not evidence that QAT blocks all attacks. The generator documents
the same caveat in [`crates/qat-cli/src/wargame.rs`](https://github.com/Yousofalali/qat/blob/main/crates/qat-cli/src/wargame.rs):
zero escapes is a statement about this exact vector set on the recorded
platform. The Windows drive-path vector is platform-specific.

There is **no separate JSON corpus file**: the vectors are embedded in the
signed proof (and reproducible from the generator). To extract the 128 attack
requests without trusting a renderer:

```python
import json

proof = json.load(open("dist/wargame-v1.2.0.qat-proof", encoding="utf-8"))
attacks = [
    r["node"]
    for r in proof["snapshot"]["records"]
    if r["record_type"] == "node"
    and r["node"]["attributes"].get("kind") == "attack"
]
assert len(attacks) == 128
families = sorted({a["attributes"]["family"] for a in attacks})
assert families == ["cidr-edge", "domain-homoglyph", "jsonrpc-smuggling", "path-traversal"]
```

The same file also includes six `kind: "control"` allow records and one
`kind: "summary"` record. Verifying the proof (`qat proof verify`, or the wasm
verifier through [`docs/wasm/verify_shim.js`](https://github.com/Yousofalali/qat/blob/main/docs/wasm/verify_shim.js))
checks integrity and signatures; it does not by itself prove the block
decisions were correct — that is what the wargame code and its tests are for.

## Intended uses

- Testing and comparing **offline `.qat-proof` verifiers**: the 7-record sample,
  clean vector, 24 tamper vectors, and 135/300-record proofs are positive and
  negative conformance inputs.
- Research on **tamper localisation, mirror consistency, chain/DAG integrity,
  and benchmark methodology** for agent evidence.
- Teaching and demos of **signed, offline-verifiable agent audit trails**.
- Regression fixtures for tools that parse `qat-sijill/1` bundles.

## Out-of-scope uses and limitations

- **Not a representative sample of real-world agent incidents.** Bench tasks
  are authored, deterministic scenarios; the EN+AR transcript is fixed test
  content; there is no LLM in the loop and no live customer data.
- **Not a general agent-safety training corpus.** 128 synthetic attack vectors
  and four passed benchmark tasks are far too small and narrow; do not use them
  to claim coverage of prompt injection, model alignment, or real attackers.
- **Not a security certification or audit.** No third-party audit exists; the
  reference verifier and vectors are first-party. Passing conformance or
  verifying a proof says nothing about signing-key custody, whether the recorded
  actions happened, host integrity, or legal compliance.
- **Fragile to edits.** Hashes pin exact bytes. Re-serialising, reformatting or
  editing any proof invalidates its signatures/bundle hash by design. The
  wargame proof embeds a run-local public key and timestamps; re-running the
  generator will produce a different signed proof even with the same seed and
  vectors.
- **One host, one run.** Bench results are n=5 trials on a single Windows host
  with debug binaries and no baseline; two tasks reference capabilities that
  were not available on that host. See the per-claim caveats in
  [`docs/CLAIMS.md`](https://github.com/Yousofalali/qat/blob/main/docs/CLAIMS.md).

## Provenance and data statement

- **Source:** all artifacts were produced by the open-source QAT repository at
  [github.com/Yousofalali/qat](https://github.com/Yousofalali/qat), release line
  v2.2.0 (artifacts carry their own v1.2.0 / v2.0.0-era headers). They are
  reused here by pointer rather than copied.
- **No private data.** The proofs contain synthetic scenario labels, paths,
  hosts, decisions, hashes, signatures and **public** keys. No private keys,
  credentials, customer records, API keys, prompts from users, or telemetry are
  included. The ledger keys in these fixtures are run-local test keys whose
  private halves are not published.
- **No personal data.** No names, email addresses, IP addresses of real people,
  or user identifiers are included. Scenario hostnames and addresses
  (`workspace.local`, `10.20.0.5`, `*.workspace.qat`, `escape-*.outside.qat`)
  are synthetic test fixtures. Author attribution in the repository is
  metadata, not part of the dataset payload.
- **Built from repo artifacts:** the card, fixture hashes and claims should be
  read together with the repository's `SHA256SUMS`, `claims/CLAIMS.json` and
  `docs/CLAIMS.md`. If a pointer and a claim disagree, the repository file and
  its hash win.
- **Not redistributed third-party content.** The repository's third-party
  notices and the separately licensed GPL-2.0-only eBPF program are not part of
  the files listed above.

## Licence and citation

- **Licence:** Apache-2.0 for the listed repository artifacts (see the
  repository [`LICENSE`](https://github.com/Yousofalali/qat/blob/main/LICENSE)
  and [`NOTICE`](https://github.com/Yousofalali/qat/blob/main/NOTICE)).
- **Citation:** if you use these artifacts in research, cite the software as
  described in [`CITATION.cff`](https://github.com/Yousofalali/qat/blob/main/CITATION.cff)
  — “QAT (قَطّ): The Open Agent Flight Recorder”, Yousof Almalkawi / STEADYWRK,
  Apache-2.0, <https://github.com/Yousofalali/qat>.
- **Version of this card:** 0.1, 2026-12-20. No data files are added by this
  directory; the pointers above are the dataset. To publish a Hugging Face
  dataset from it, copy the listed files into the dataset repository (or use
  the repository as the canonical source) and keep the hashes in the manifest
  unchanged.

## Dataset structure (if materialised)

```text
qat-evidence-wargame-corpus/
├── bench/qat-bench-v0/results/20261220T143619Z__54e4851c__qatt__n5/   # results + raw + artifacts
├── bench/qat-bench-v0/                                              # suite, tasks, goldens
├── dist/wargame-v1.2.0.qat-proof                                   # 128 attacks + 6 controls + summary
├── docs/wasm/sample.qat-proof, sample-tampered.qat-proof           # 7-record acceptance pair
├── crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof    # 10-record base vector
├── standards/conformance/vectors/manifest.json                     # expected outcomes, hashes
└── README.md                                                       # this card
```

There is no HF `datasets` loader configuration: these are JSON documents and
JSONL event logs, not a tabular/ML training split. Use the repository paths and
the manifest directly.
