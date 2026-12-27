# QAT Aegis — Proof-of-Effect Receipts and Transaction Bundles

**Status:** Personal draft — not an IETF submission · **Intended status:** Informational (never submitted) · **Author:** Yousof Almalkawi, STEADYWORK · **Date:** 2026-12-26 · **Version:** draft-00
**Formats:** `qat-aegis.bundle/1`, `qat-aegis.receipt/1`, `qat-aegis.tree/1`, `qat-aegis.policy/1` · **Proof:** embeds `qat-sijill/1` · **Describes:** the uncommitted `qat-aegis` crate on branch `feat/aegis-omega` (workspace QAT v2.5.0, not in git history at the time of writing)
**Conformance vectors:** [allowed bundle](../../examples/aegis-demo/allowed.aegis.json), [blocked bundle](../../examples/aegis-demo/blocked.aegis.json), [allowed proof](../../examples/aegis-demo/allowed.qat-proof), [blocked proof](../../examples/aegis-demo/blocked.qat-proof), [integration tests](../../crates/qat-aegis/tests/aegis_run.rs)
**Companion specification:** [Sijill Proof Wire Format — `qat-sijill/1`](draft-almalkawi-qat-sijill-00.md) (also a personal draft, not an IETF submission)

> **Status and honesty notice.** This is a personal, public-review draft. It is **not an IETF submission**, not an Internet-Draft registered with the IETF Datatracker, not a product of the IETF or its SCITT Working Group, and not endorsed, adopted, or registered by any standards body. No IETF endorsement, IANA registration, SCITT conformance, NoA conformance, or security certification is claimed. The `qat-aegis` implementation was uncommitted and still changing while this draft was written; the source tree is authoritative if prose and code disagree. Read §12 before relying on any claim in this document.

> **Post-review errata (2026-12-27).** This draft-00 describes the initial implementation. After an internal adversarial review, the implementation changed and **the source tree and [`research/08-aegis-redteam-remediation.md`](../../research/08-aegis-redteam-remediation.md) supersede the following statements in this document**:
> - The verifier now requires `confinement.enforced == true` for any valid proof; an unconfined dry run is recorded but does not verify. It also rejects a `failed` commit whose error says `rollback was incomplete`.
> - Aegis v0 now uses a fresh in-memory Sijill ledger per transaction. New bundles do not embed prior ledger prefixes or previews; the historical 7-record blocked fixture in `examples/aegis-demo/` predates this change.
> - NTFS alternate data streams are refused on Windows; `--home`, output paths and target programs that would overlap/expose the real workspace or effective home are refused; the real workspace and effective home are hidden from the confined child.
> - Windows commit holds ancestor directory handles without `FILE_SHARE_DELETE` from before preconditions through post-scan. Linux/macOS commit still has a residual ancestor-swap race.
> - Glob matching is bounded dynamic programming; capture is deadline-bounded after timeout; policy limits are capped at 2^53−1; case folding is selected from the producer's recorded backend. File modes/read-only attributes remain outside the effect list and are not restored by rollback.
> - The test suite grew from 31 to 35 tests on Windows at the time of this errata; §11/§13 counts and the "verifier does not enforce confinement" statements below are historical.

**Abstract.** A command run by an autonomous agent can change files in ways its operator did not intend. QAT Aegis runs the command in a disposable copy of a workspace, observes the resulting file mutations, rules on those *effects* with a deterministic policy, optionally commits the allowed effects to the real workspace, and seals a signed **proof-of-effect receipt** into a QAT Sijill ledger. The receipt, the before/after tree manifests and the ledger proof are exported as a self-contained `.aegis.json` bundle that a third party can verify offline. This document specifies the transaction model, every wire field and its semantics, the canonical JSON and domain-separated SHA-256 constructions (byte-for-byte as implemented), the Sijill-based signature and ledger binding, the commit/rollback protocol and its limits, the verification algorithm and report, and conformance vectors. It also states plainly what the format does **not** prove: it is a post-hoc record of what one recorder observed and signed, not remote attestation, not a transparency log, not a pre-execution authorization, and not a proof that no other effect occurred.

## 1. Introduction and Scope

### 1.1 The problem

Agent and automation logs usually record what a system *said* or *intended* to do: prompts, tool arguments, command lines, plans. They do not, by themselves, establish what changed in the workspace. A command that writes a file outside its grant, partially applies a multi-file edit and then fails, removes a file, or follows an unexpected code path may leave a log that looks correct while the filesystem does not.

Aegis takes a different position: **rule on observed effects, not on command text.** The command is executed speculatively in a trial copy of the workspace. The file mutations that actually occur there are diffed, hashed, ruled on by a declarative policy, and—only if the policy allows and the caller asked—applied to the real workspace with optimistic preconditions. A signed receipt and ledger proof then bind the observed before/after trees, the exact effects, the policy and its verdict, execution facts, and the commit outcome.

The phrase **proof-of-effect** in this draft means: *a signed, offline-checkable record of the file effects observed in a trial workspace and the policy verdict computed over them, with an optional record of a later apply attempt.* It does **not** mean a mathematical proof, a proof of the command's intent, a proof that the trial fully captured every consequence of running the command, or a proof that the recorded filesystem was the real one.

### 1.2 What Aegis does

One Aegis transaction performs these steps, in order:

1. **Snapshot.** Canonicalize the workspace, build a deterministic manifest of every policy-observable file, and compute its root hash.
2. **Trial copy.** Copy those files into a fresh temporary directory, excluding policy-excluded paths and verifying each copied file against the manifest.
3. **Confined (or explicitly unconfined) execution.** Spawn the command in the trial directory through `qat-sandbox` when confinement is enabled, capturing full stdout/stderr hashes, bounded previews, exit status, timeout, and the confinement report.
4. **Observed effects.** Re-manifest the trial directory and diff it against the before tree: creations, modifications and deletions, sorted by path, with SHA-256 and BLAKE3 digests and byte counts.
5. **Policy verdict.** Evaluate a deterministic effect policy over each effect and the execution facts, producing per-effect `allowed`/`reasons` values and an overall `allow`/`block` decision.
6. **Optional commit.** If the caller requested commit and the decision is `allow`, check optimistic preconditions against the real workspace, back up old contents, apply the effects, and roll back on a detected in-process failure. Otherwise leave the real workspace untouched and record the corresponding status.
7. **Seal and export.** Compute the receipt id, append three kinds of nodes to the QAT ledger (effect nodes, a transaction node embedding the receipt, and a decision node), export a `qat-sijill/1` proof ending at the decision node, and write a standalone `.qat-proof` plus a self-contained `.aegis.json` bundle.

The trial runs **before** the verdict. The policy is therefore a gate on *committing* observed effects, not a pre-execution authorization of the command. Confinement, where enforced, bounds the trial child's execution; the effect policy bounds what may be persisted afterwards. This distinction is central to the honest claims in this document.

### 1.3 Scope

In scope:

- one local command transaction against one workspace directory;
- create/modify/delete effects on regular files in the policy-observable tree, as determined by before/after manifests;
- a declarative effect policy, deterministic verdict, and stable reason codes;
- optional optimistic commit with per-path preconditions and in-process rollback on detected error;
- a signed receipt embedded in a `qat-sijill/1` ledger proof;
- a self-contained JSON bundle and offline verification;
- bounded text previews, explicitly labelled as signed display hints;
- conformance vectors from the checked-in implementation and test suite.

Out of scope:

- network, process, memory, database, API, e-mail, payment or other non-file effects;
- writes outside the trial workspace, or effects that occur after the after-tree is scanned;
- remote attestation of the host, measured boot, TEE quotes, or proof that confinement was genuinely enforced;
- a transparency log, Merkle inclusion/consistency proofs, witnesses, or an external timestamp;
- agent identity, delegation, pre-execution approval, or proof of model intent;
- crash-atomic or power-loss-atomic multi-file commit;
- redaction, encryption or selective disclosure of receipts;
- conformance to SCITT, NoA, in-toto, C2PA, AP2, x402 or any other external format (see §10).

### 1.4 Non-claims

The following statements are **not** supported by this format, and a conforming implementation MUST NOT make them:

| Not claimed | Why |
|---|---|
| "No other effects occurred." | Only regular files in the copied, policy-observable tree are diffed. Network, subprocess, memory, host files outside the trial, excluded paths and post-scan writes are not observed. |
| "The command was authorized before it ran." | The policy verdict is computed after execution. No pre-execution intent or approval is signed into the receipt. |
| "The host and sandbox really enforced confinement." | `enforced` is what the recorder reported. There is no remote attestation. |
| "The recorder is a trusted recorder whose observation is accurate." | The format has a trusted-recorder assumption: signatures authenticate the recorder's key and bytes, not its observation or honesty. A compromised recorder can lie. |
| "The receipt is externally anchored." | No external anchor (TSA, transparency log, witness or independent custodian) is present. The proof is a local single-key hash chain; it cannot prove freshness, completeness or non-equivocation. |
| "The operator/agent identity is authenticated." | `actor` is a free-text label; `argv_sha256` has no identity or preimage in the receipt. |
| "The transaction committed atomically / survives crashes." | Commit checks preconditions and attempts rollback on detected errors; it is not a journaled, fsync-ordered, crash-atomic transaction. |
| "The record is complete." | Only a recorded transaction appears in a receipt. Unrecorded runs, omitted transactions and truncated ledger prefixes leave no gap in the receipt itself. |
| "This is SCITT / NoA / JCS conformant." | It is none of those. §10 describes mappings and gaps. |
| "The previews are independently verifiable content." | Previews are covered by signatures but cannot be recomputed from tree hashes; they are display hints. |

### 1.5 Relationship to Sijill and to the rest of QAT

Aegis uses the existing QAT ledger and its portable proof format, `qat-sijill/1`, specified in [SIJILL]. The ledger is a single-signer, hash-chained append-only local log with Ed25519 per-record and per-bundle signatures and BLAKE3 content ids. Aegis adds an application payload: the effect receipt is embedded in a `skill_artifact` ledger node, the effects appear both in individual `patch` nodes and inside the transaction node, and a `skill_artifact` decision node summarises the verdict. The proof exported at the decision node is exactly a `qat-sijill/1` bundle. Verifying the proof is a necessary step of verifying an Aegis bundle, not a substitute for the effect checks in §8.

Both this draft and [SIJILL] are personal drafts. Neither has IETF status. The Sijill draft is authoritative for the proof format; this draft is authoritative for Aegis-specific structures and for how they are bound into a proof. Where this draft and the code disagree, the code in `crates/qat-aegis/` and `crates/qat-ledger/` is authoritative. The crate is uncommitted at the time of writing; reviewers must check the revision they are reviewing.

### 1.6 Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, and OPTIONAL are to be interpreted as described in [RFC2119] and [RFC8174] when, and only when, they appear in all capitals. JSON means [RFC8259]. "Hex" means lowercase hexadecimal ASCII; a digest value in a receipt or report is 64 lowercase hex characters unless stated otherwise. Times are signed 64-bit integers of microseconds since the Unix epoch (`i64`), from the producing host's wall clock unless stated otherwise. "Bytes" means octets. JSON member order and whitespace on disk are not significant except where canonical JSON is explicitly being computed; arrays are ordered. `null` is the JSON literal, never the string `"null"`.

A conforming **producer** implements §3–§6; a conforming **verifier** implements §8. A **relying party** consumes a verifier's report and applies trust policy (§8.5). "Reference implementation" means the Rust code in `crates/qat-aegis/` and, for the proof layer, `crates/qat-ledger/`. This document sets no maximum bundle size, record count, or JSON depth; implementations SHOULD bound parsing and verification resources for untrusted input. The reference verifier is a library over already-parsed typed values; JSON parsing limits are a host responsibility (§8.1).

## 2. Model and Trust Boundaries

### 2.1 Roles

| Role | Description | Trust assumption in the default local mode |
|---|---|---|
| **Caller / operator** | Supplies workspace, policy, command and arguments, actor label, timeout, commit flag, confinement mode. In the default mode this is the same party that runs the recorder. | Trusted to choose the policy and command; not independently represented in the receipt beyond the policy and command hash. |
| **Recorder** | The Aegis engine: snapshots, copies, spawns, observes, evaluates, commits, signs, appends ledger nodes and writes output files. | Trusted for observation and reporting. A compromised recorder can lie; signatures do not prevent this. |
| **Trial child** | The command executed in the trial copy. | Untrusted. Its writes inside the trial are observed; its writes elsewhere are prevented only if the reported confinement truly holds. |
| **Ledger signer** | The Ed25519 key in QAT home that signs every ledger record and the exported proof. | Its custody is the security root. A holder can rewrite and re-sign history. No HSM, key rotation, revocation or independent custodian is specified here. |
| **Verifier** | Offline consumer of the bundle; runs §8; optionally receives an expected ledger public key. | Trusted to run the algorithm correctly and to apply its own relying-party policy. |
| **Relying party** | Decides whether to accept the report for a purpose: pinning, policy comparison, confinement requirements, freshness, anchor requirements. | Must not infer more than §8.4 supports. |
| **Transparency service / witness / remote attestor / human approver** | Absent from this version. | Not available. |

### 2.2 Transaction lifecycle and what is signed

The lifecycle is: **caller request → snapshot and trial copy → trial execution under (reported) confinement → observed effect diff → deterministic policy verdict → optional commit or block → receipt and ledger proof → bundle.** The receipt is sealed only *after* execution and after any commit attempt. The operation summary in the receipt is derived from the command that ran; it is not a pre-execution commitment. No external party signs an intent, an approval, or a confinement report.

The receipt is bound to the ledger in two directions: the receipt id is computed over the receipt, the transaction node embeds the full receipt (including that id), and the decision node commits to the receipt id, policy hash, verdict and commit status as node attributes. The ledger proof signs the nodes. The bundle's `ledger` section names the node ids and the proof head, and the verifier cross-checks them against the signed proof rather than trusting `ledger` as an independent authority.

### 2.3 "Intent" is a workflow input, not a signed object

There is no `intent` field in the wire format. The caller's request is represented in the receipt only by:

- `operation.program`: the file-name component of the program path as invoked (for example `cmd.exe`);
- `operation.argv_sha256`: a domain-separated hash of the complete argument vector, including the program element, after lossy UTF-8 conversion;
- `operation.argv_count`: the number of elements in that vector;
- `actor`: a free-text label, not an authenticated identity;
- `workspace.label` and `workspace.path_sha256`: a label and an unsalted hash of the canonical workspace path;
- `policy` and `policy_hash`: the complete effect policy that produced the verdict.

Consequently, a verifier can confirm that a *particular* command line is the one recorded only if it is given that command line out of band and recomputes `argv_sha256`. It cannot recover the command line from the receipt (the hash has no preimage), and it cannot establish that the caller's stated intent matched the command. The policy is not a pre-execution authorization: it is evaluated after the trial has already run.

### 2.4 Trust assumptions

A bundle can be **valid** under §8 while the underlying events were not as claimed. The model has an explicit **trusted recorder** assumption: the receipt proves what one recorder observed and signed, not that the observation was honest or complete, and there is no remote attestation of the recorder. The relying party is trusting:

1. the **recorder** observed the trial and real workspace honestly and followed the protocol;
2. the **ledger signing key** was not compromised and is held only by the intended recorder;
3. the **host clock** at the recorder was approximately correct (all Aegis timestamps are host-clock claims);
4. the **OS confinement backend**, when `enforced` is true, actually provided the confinement it claims—this is outside Aegis and not attested;
5. any **out-of-band trust inputs** the relying party chooses: the pinned ledger key, an expected policy hash, an expected actor identity, an expected confinement requirement, an external anchor, or a freshness policy.

The signature layer proves possession of the private key and integrity of the signed bytes. It cannot prove 1–4.

### 2.5 Observable tree and coverage

The **observable tree** is the set of regular files under the canonical workspace root that are not matched by `policy.copy_excludes`, subject to `max_workspace_files` and `max_workspace_bytes`. Only those files are snapshotted, copied into the trial, re-manifested after execution, diffed and—when committing—compared against the post-commit tree. Symlinks and non-regular, non-directory entries cause the snapshot to fail; directory entries, metadata, permissions, owners, xattrs, ACLs and empty directories are not represented. An effect on an excluded path (for example a new `.env`) is not observed and does not appear in the receipt.

The receipt has no separate signed coverage declaration. The policy (and thus its `copy_excludes`) is in the signed receipt, and `confinement` records the backend report, but the format does not enumerate what was *not* observed. Readers MUST NOT infer "no network effect", "no child process", "no write outside the workspace" or "no write to an excluded path" from a valid receipt. See §7.5 and §12.7.

## 3. Wire Format

### 3.1 JSON encoding and parsing

A bundle is one UTF-8 JSON object conforming to [RFC8259]. The reference writer emits pretty-printed JSON with two-space indentation and a trailing newline for `.aegis.json`, and the same style for `.qat-proof`. On-disk whitespace and member order are not significant: all hashes are computed over the canonical form of the parsed typed values (§4), not over the file bytes.

The reference parser parses into typed Rust structures (`serde_json` with derived `Serialize`/`Deserialize`). Its relevant behaviour is:

- Invalid UTF-8, a leading UTF-8 BOM, trailing data after the JSON value, missing required struct fields, wrong JSON types, unknown enum variants and duplicate fields of a struct are rejected at parse time. A parse failure is not a `qat-aegis-verify-report/1`; the verifier receives typed data and a caller (such as the CLI) reports the parse error separately.
- **Unknown object members are ignored** at all Aegis levels, except inside `receipt.policy`, where `AegisPolicy` is declared `deny_unknown_fields` and an unknown member is a parse error. Because unknown members outside the policy are discarded before parsing completes, they are not covered by any hash or signature and MUST NOT be relied on by security logic. They also cannot be used to smuggle extension fields into a signed receipt.
- **Embedded node attributes are not parsed as Aegis objects.** The copies of the receipt and effects stored inside Sijill node attributes are raw JSON values; the binding checks compare them against the typed serialization. Extra members in the transaction node's `receipt` attribute or an effect node's `effect` attribute therefore cause `transaction-node`/`effect-nodes` mismatches, even though unknown members in the bundle's own receipt, trees or `ledger` object are ignored. The decision node's attributes are checked individually; extra attributes there are signed by Sijill but not rejected by the Aegis checks.
- Optional fields are typed as `Option<T>`. A missing member and an explicit `null` both deserialize to `None`. Fields annotated `skip_serializing_if = "Option::is_none"` are omitted when the receipt is re-serialized for hashing and for the embedded transaction-node receipt. `Effect.before` and `Effect.after` are optional digests but are *not* skipped: they serialize as `null` when absent.
- `Execution.sandbox_denials` defaults to an empty array when missing and is always serialized.
- Aegis policy members other than `schema` have documented defaults (§3.7); `schema` is required.
- The embedded `proof` is parsed by the Sijill implementation; [SIJILL] governs its parsing and verification rules. In particular, Sijill verification checks the proof's own schema, chain, mirrors, DAG, signatures and bundle hash.

These rules mean that re-indenting, reordering members or adding an ignored unknown member to a bundle does not change the computed receipt id or any root. Adding an unknown member *inside the policy* is a parse error. A producer MUST NOT put semantically significant data in unknown members. All JSON numbers in Aegis structures are integers; non-integer numbers are not produced and are not part of the format.

### 3.2 Bundle

The top-level object (`EffectBundle`) has exactly these members:

| Member | Type | Semantics |
|---|---|---|
| `schema` | string | MUST be `"qat-aegis.bundle/1"`. Checked by the verifier's `schemas` check. |
| `receipt` | object | The signed-effect receipt (§3.3). Its `id` MUST equal the recomputed receipt id. |
| `tree_before` | object | Before manifest (§3.10), covering the original workspace's observable tree. |
| `tree_after` | object | After manifest (§3.10), covering the trial directory's observable tree after the command ended. |
| `proof` | object | A `qat-sijill/1` proof (§5, [SIJILL]) whose snapshot ends at `ledger.decision_node_id`. |
| `ledger` | object | `LedgerRef` (§3.11): node ids, public key and proof head, used for cross-checks. It is not itself signed; its members are checked against the signed proof and receipt. |

The bundle is self-contained for effect verification: both manifests are present. The standalone `.qat-proof` file is the same `proof` object only. It is sufficient to verify the Sijill chain and signatures, and it embeds the receipt and effects inside signed node attributes, but it does **not** contain `tree_before`, `tree_after` or `ledger`. Full Aegis verification (§8) therefore requires the `.aegis.json` bundle; verifying the standalone proof does not recompute the tree roots, the diff or the commit consistency checks.

### 3.3 Receipt

`EffectReceipt` has these members. `id` is the only optional member at the receipt top level and is omitted while the id is being computed; every other member is always present.

| Member | Type | Semantics |
|---|---|---|
| `id` | string (omitted while hashing) | Content id: `H("qat-aegis/receipt/v1", receipt without id)` (§4.5). When present it is 64 lowercase hex. The verifier requires it and recomputes it. |
| `schema` | string | MUST be `"qat-aegis.receipt/1"`. Checked by `schemas`. |
| `created_at_us` | integer (`i64`) | Recorder wall-clock time, in Unix microseconds, captured after the trial copy was made and before the trial child was spawned. Self-asserted; not independently checked against the proof or current time. |
| `actor` | string | Free-text actor label. The default is `QAT_ACTOR`, else `USERNAME`, else `USER`, else `"local"`. It is not authenticated or bound to a key. |
| `operation` | object | `Operation` (§3.4): program basename, argv hash, argv count. No raw arguments are stored. |
| `workspace` | object | `WorkspaceRef` (§3.4): label and unsalted hash of the canonical workspace path. |
| `policy` | object | The complete validated `AegisPolicy` used for the verdict (§3.7). |
| `policy_hash` | string | `H("qat-aegis/policy/v1", policy)` (§4.6). Recomputed by the verifier. |
| `confinement` | object | `ConfinementSummary` (§3.4): what the sandbox backend reported for this child. |
| `before_root` | string | `H("qat-aegis/tree/v1", tree_before)` (§4.6). Recomputed by the verifier from the bundle. |
| `after_root` | string | `H("qat-aegis/tree/v1", tree_after)`. Recomputed by the verifier from the bundle. |
| `effects` | array of `Effect` | Observed file effects, sorted by path ascending, each carrying its policy verdict and optional previews (§3.5). |
| `effect_root` | string | `H("qat-aegis/effects/v1", effects)` over the complete effect objects including `allowed`, `reasons` and previews (§4.5). Recomputed by the verifier. |
| `execution` | object | `Execution` (§3.6): exit code, timeout, duration, output digests and counts, optional previews, sandbox denial strings. |
| `decision` | object | `Decision` (§3.8): overall `outcome` and deduplicated `reasons`. Recomputed by the verifier from policy, effects and execution. |
| `commit` | object | `CommitRecord` (§3.9): whether commit was requested and what happened. Checked for consistency with the decision. |

A receipt is **sealed** by computing `id` with `id` absent and then setting `id`. The `id` is therefore not part of its own preimage but is covered by the ledger signature through the transaction node's `receipt` attribute and `receipt_id` attribute. The verifier's `receipt-id` check fails when `id` is absent; the node checks compare `receipt_id`/`tx_id` attributes against the empty string in that case, so they can individually pass for a hand-built id-less receipt, but the bundle as a whole can never be valid without a recomputing id.

### 3.4 Operation, WorkspaceRef and ConfinementSummary

**Operation**

| Member | Type | Semantics |
|---|---|---|
| `program` | string | File-name component of `command[0]` (Rust `Path::file_name`), falling back to the full first argument if there is no file name. For the Windows demo this is `"cmd.exe"`. |
| `argv_sha256` | string | `H("qat-aegis/argv/v1", argv)` where `argv` is the JSON array of every command element (program first) after lossy UTF-8 conversion of the OS strings (§4.6). |
| `argv_count` | integer (`usize`) | Number of elements in `argv`, including the program. MUST be at least 1 for a receipt produced by the engine. |

The complete argument vector is **not** stored. A verifier can check the hash only against a candidate argument vector supplied out of band. Because the conversion to UTF-8 is lossy, non-UTF-8 arguments on Unix are hashed in their replacement-character form; such a hash does not uniquely identify the original OS bytes. A receipt with `argv_count` different from the length of a candidate vector cannot correspond to that vector.

**WorkspaceRef**

| Member | Type | Semantics |
|---|---|---|
| `label` | string | File-name component of the canonicalized workspace path, or `"workspace"` if the path has no file name. Informational. |
| `path_sha256` | string | Plain SHA-256 (`sha256_hex`, no domain and no newline) of the lossy UTF-8 bytes of the canonicalized workspace path. It is an unsalted hash: low-entropy paths can be guessed. Not verified against anything. |

**ConfinementSummary**

| Member | Type | Semantics |
|---|---|---|
| `backend` | string | Backend identifier reported by `qat-sandbox` for this child, or `"unconfined"` for an explicitly disabled run. Opaque to the Aegis verifier. |
| `enforced` | boolean | Whether the backend reported that OS confinement was actually applied to **this child**. Absent attestation; a writer-declared fact. |
| `policy_id` | string | Opaque backend policy identifier. In the samples it differs between runs because the derived policy includes the trial path/command; it is not a durable identifier of a reusable policy and is not checked by the verifier. |
| `denial_reporting` | boolean | Whether the backend reports per-operation denials as events for this run. The Windows sample reports `false` while still enforcing; enforcement and reporting are distinct. |
| `notes` | array of strings | Free-form backend notes. They may contain host paths or operational detail (the sample includes a QAT home path) and are covered by the receipt signature. They are informative, not verified. |

For an explicitly unconfined run (`ConfineMode::Off`), the summary is exactly: `backend: "unconfined"`, `enforced: false`, `policy_id: ""`, `denial_reporting: false`, and one note: `"confinement explicitly disabled; only the trial copy is bounded, and effects outside it are not observable"`. For an `auto` dry run that falls back because no backend exists, the receipt records whatever `qat-sandbox` reports (potentially `unconfined`/`enforced: false`); the exact notes are backend-defined. The Aegis verifier checks neither the values nor their consistency with `commit.status`; see §8.4.

### 3.5 Effects

One `Effect` object represents one created, modified or deleted file and carries the policy verdict for that effect. The array is ordered by `path` ascending using Rust string ordering (byte/code-point order over UTF-8). The verifier recomputes the diff and compares elements pairwise, so this order is normative.

| Member | Type | Semantics |
|---|---|---|
| `kind` | string enum | `"created"`, `"modified"` or `"deleted"` (`snake_case`). |
| `path` | string | Workspace-relative path with `/` separators. Paths come from manifest entries; no leading `/`, empty segment, `.` or `..` is produced. |
| `before` | object or null | `FileDigest` before the transaction; `null` for a created file. Serialized as `null` when absent. |
| `after` | object or null | `FileDigest` after the transaction; `null` for a deleted file. |
| `bytes_changed` | integer (`u64`) | For created and modified files: the **full size of the after file** (`after.bytes`), not a delta. For deleted files: `0`. |
| `preview_before` | string, optional | Bounded before text preview, if preview capture was enabled and the file qualified (§3.5.1). Omitted when absent. |
| `preview_after` | string, optional | Bounded after text preview, if captured. Omitted when absent. |
| `allowed` | boolean | Whether this effect passed the policy (§3.8). |
| `reasons` | array of strings | Per-effect refusal reason codes, in the order produced by §3.8. Empty when `allowed` is true. |

`FileDigest` is `{ "sha256": <64 lower hex>, "blake3": <64 lower hex>, "bytes": <u64> }`, computed from the raw file bytes with no domain string. `sha256` and `blake3` are plain hashes of the complete file content.

**Diff rules** (`snapshot::diff`): paths are the union of both manifests' paths; for each path, if it exists in both and the two manifest entries have equal `sha256`, there is no effect. Otherwise: present only after → `created`, `before: null`, `after: <after digest>`, `bytes_changed = after.bytes`; present in both with different SHA-256 → `modified`, both digests, `bytes_changed = after.bytes`; present only before → `deleted`, `before: <before digest>`, `after: null`, `bytes_changed = 0`. The diff compares **SHA-256 only** (not BLAKE3 or size), so a hypothetical SHA-256 collision that changed content while preserving SHA-256 would be treated as unchanged; this is the usual collision assumption. A rename is a deletion plus a creation. A file whose content is unchanged is not an effect even if its metadata changed, because metadata is not represented.

**Previews (signed display hints).** When `policy.capture_previews` is true, the engine reads at most `policy.preview_bytes` bytes (default 1024, maximum 65536) of each affected file. For `preview_before` it reads the file in the original workspace after the trial has run but before any commit; for `preview_after` it reads the trial file. `preview_bytes` processing (a) trims trailing bytes until the prefix is valid UTF-8, (b) rejects an empty result or any result containing U+0000, and (c) appends U+2026 (`…`) when the file was longer than the bytes read. Thus a preview is `null`/absent for binary, empty or NUL-containing content, and is truncated by a single ellipsis otherwise. A preview is covered by `effect_root`, the receipt id and the ledger signatures (it is inside `Effect`), but it cannot be recomputed from the tree manifests. The preview-before read is not atomic with the before snapshot: if the real file changes concurrently during the trial, `preview_before` can describe bytes other than those hashed in `before`. Previews are therefore **display hints**, not independently verifiable facts. They are opt-in (default `capture_previews: false`); the CLI exposes `--preview`, and the demo enables them. They can contain sensitive content; see §9.

**Reason codes at effect level:** `denied_path`, `write_not_allowed`, `delete_not_allowed`. Their computation and order are specified in §3.8.

### 3.6 Execution

`Execution` records the trial child's observed execution facts.

| Member | Type | Semantics |
|---|---|---|
| `exit_code` | integer or null | Process exit code when the child terminated normally. `null` when the child was terminated by a signal, was killed on timeout, or no code was available. |
| `timed_out` | boolean | True when the engine's own wall-clock timeout fired and the direct child was killed. |
| `duration_ms` | integer (`u64`) | Wall-clock milliseconds from just after spawn to observed exit/kill. Excludes snapshot/copy and receipt construction. |
| `stdout_sha256` | string | Plain SHA-256 of the complete raw stdout byte stream (empty stream → SHA-256 of the empty string). |
| `stderr_sha256` | string | Same for stderr. |
| `stdout_bytes` | integer (`u64`) | Total stdout bytes read. |
| `stderr_bytes` | integer (`u64`) | Total stderr bytes read. |
| `stdout_preview` | string, optional | Bounded stdout preview if preview capture enabled and the bytes qualified; omitted otherwise. |
| `stderr_preview` | string, optional | Same for stderr. |
| `sandbox_denials` | array of strings | Backend-reported operation events, formatted as `<Debug(operation)>:<denied|observed>:<target>` (the operation is the backend's debug rendering, not a stable protocol field). Empty when the backend reports no events or reporting is disabled. The engine does not parse these strings and the verifier does not validate their syntax or meaning. |

`Execution::succeeded()` is `!timed_out && exit_code == Some(0)`. The engine considers the command successful only under that exact condition.

**Output capture.** Separate reader threads hash the complete stdout and stderr streams and keep at most `preview_bytes` leading bytes for previews (only when `capture_previews` is true; otherwise the preview limit is zero). A stream preview uses the same UTF-8 trimming, NUL rejection, empty rejection and U+2026 suffix rule as file previews, with the "truncated" flag set when the total stream was longer than the kept bytes. Output hashes cover the full stream even when no preview is kept. The stdout/stderr hashes are not otherwise bound to a file or verifier input; a party possessing the output can check them.

**Timeout and process handling.** The engine polls `try_wait` roughly every 20 ms and, on timeout, calls kill and wait on the direct child. It does not perform a graceful shutdown, does not terminate a process tree in the `ConfineMode::Off` path, and does not verify that no descendant survived before taking the after snapshot. In confined mode, process creation is denied by the sandbox scope unless `policy.allow_process_create` is true, and the backend's job/process controls may kill descendants; the receipt does not prove quiescence. See §7.5 and §12.4.

### 3.7 Policy

`AegisPolicy` is a closed object: unknown members are rejected at parse time. The producer validates it before running; the verifier does **not** re-run `validate()` (see §8.4). Its members and defaults:

| Member | Type | Default | Semantics |
|---|---|---|---|
| `schema` | string | required | MUST be `"qat-aegis.policy/1"` for producer validation. |
| `id` | string | `"qat-aegis/default"` | Human label / stable policy identifier. Absent on input uses the default, which is then serialized; must be non-empty after trimming for producer validation. |
| `allow_write` | array of glob | `["src/**","docs/**","tests/**","README.md"]` | Paths that may be created or modified. An empty list permits no writes. |
| `deny_write` | array of glob | `["**/.env","**/.env.*","**/.git/**","**/.ssh/**","**/id_rsa*","**/id_ed25519*","**/*.pem","**/*.key","**/.qat/**","**/.aegis/**","**/secrets/**","**/credentials*"]` | Paths that may never be written, even if `allow_write` matches. Checked before `allow_write`. |
| `allow_delete` | boolean | `false` | Whether deletion is permitted. A delete must also match `allow_write` and not `deny_write`. |
| `max_files_changed` | integer (`usize`) | `64` | Maximum number of effects in one transaction. Must be greater than 0 for producer validation. |
| `max_bytes_changed` | integer (`u64`) | `2097152` (2 MiB) | Maximum sum of `bytes_changed` over all effects. |
| `allow_process_create` | boolean | `false` | Adds the `execute` operation to the sandbox grant so the confined child may create processes. It has no effect on `Off` runs and does not in itself permit anything outside the confinement backend's scope. |
| `capture_previews` | boolean | `false` | Include bounded before/after file previews and stdout/stderr previews in the receipt. |
| `preview_bytes` | integer (`usize`) | `1024` | Maximum bytes per preview. Producer validation refuses values above `65536`. Zero disables preview capture even when `capture_previews` is true (the engine's preview limit becomes 0). |
| `copy_excludes` | array of glob | `["**/.git/**","**/target/**","**/node_modules/**","**/.qat/**","**/.aegis/**","**/.env","**/.env.*","**/.ssh/**","**/id_rsa*","**/id_ed25519*","**/*.pem","**/*.key","**/secrets/**","**/credentials*"]` | Paths excluded from the trial copy **and** from both observable trees. |
| `max_workspace_files` | integer (`usize`) | `2000` | Maximum files in the observable tree. Must be greater than 0. |
| `max_workspace_bytes` | integer (`u64`) | `67108864` (64 MiB) | Maximum total bytes in the observable tree. Must be greater than 0. |
| `commit_only_on_success` | boolean | `true` | When true, a non-zero exit or timeout adds a blocking global reason. |

**Producer validation** (`AegisPolicy::validate`) additionally requires: `schema == "qat-aegis.policy/1"`; non-empty `id` after trim; `max_files_changed > 0`; `max_workspace_files > 0` and `max_workspace_bytes > 0`; `preview_bytes <= 65536`; and every pattern in `allow_write`, `deny_write` and `copy_excludes`, after normalization, to be non-empty, not start with `/` or contain `:`, and to have no `..` segment. Unknown fields were already rejected by serde. These invariants are producer-side; `verify_bundle` does not call `validate()`, so a hand-crafted bundle can carry a policy that the producer would have refused while still passing the reference verifier if its hashes and verdict are consistent. Relying parties that care MUST enforce producer-policy validity out of band (or through a future verifier).

**Glob syntax** (`crates/qat-aegis/src/glob.rs`): patterns and paths have `\` normalized to `/`, a leading `./` stripped, and trailing `/` stripped. Matching splits on `/` and ignores empty segments. `*` matches any run of bytes within one segment; `?` matches one byte within one segment (the implementation is byte-oriented, so patterns with `?` against non-ASCII path bytes are not character-oriented and SHOULD be avoided); `**` as a complete segment matches zero or more whole segments. Empty patterns match only an empty path. A path that begins with `/`, or contains a `.` or `..` segment, never matches. On Windows, matching is ASCII case-insensitive (the filesystem is case-insensitive); elsewhere it is case-sensitive. Patterns are validated as relative. The three glob lists are independent; `copy_excludes` governs visibility, `deny_write` overrides `allow_write`, and deletion requires both a write grant and `allow_delete`.

**Policy hash.** `policy_hash = H("qat-aegis/policy/v1", policy)` over the canonical JSON of the complete parsed policy, including schema and every defaulted member. A different defaulted field value changes the hash. The sample policy differs from the built-in default only in `capture_previews: true`; the two hashes differ accordingly (§11).

### 3.8 Decision, effect evaluation and reason codes

`Decision` is `{ "outcome": "allow" | "block", "reasons": [<string>, ...] }`. It is computed by `evaluate_effects(policy, effects, execution)`, which is pure and deterministic.

For each effect, in array order:

1. If `policy.write_denied(effect.path)` is true, set `reasons = ["denied_path"]` and do not run the other per-effect checks.
2. Otherwise set `allowed_by_path = policy.write_allowed(effect.path)` and:
   - if not `allowed_by_path`, append `"write_not_allowed"`;
   - if `effect.kind == "deleted"` and `!policy.allow_delete`, append `"delete_not_allowed"`.
3. Set `effect.allowed = reasons.is_empty()` and `effect.reasons = reasons`.

Then compute global reasons, in this order:

- `"max_files_changed_exceeded"` if the number of effects is greater than `policy.max_files_changed`;
- `"max_bytes_changed_exceeded"` if the sum of `effect.bytes_changed` over all effects is greater than `policy.max_bytes_changed`;
- if `execution.timed_out` is true: `"execution_timed_out"` (and no execution-failure reason is added in this branch);
- else if `policy.commit_only_on_success` is true and `!execution.succeeded()`: `"command_exited_nonzero"` if `exit_code` is present, otherwise `"command_not_successful"`.

The counts and byte limits are computed over **all observed effects**, including those already denied. The decision's `reasons` array is formed by iterating effects in order, appending each effect's reasons, then appending the global reasons, pushing each distinct string only on first occurrence. The outcome is `allow` iff every effect has `allowed == true` and there are no global reasons; otherwise `block`. Consequently:

- an empty effect list can still be blocked by an execution reason (for example a non-zero exit under `commit_only_on_success`), and otherwise yields `allow` with no reasons;
- deletion of a path matching `allow_write` under the default policy yields `["delete_not_allowed"]`; deletion of a path matching neither list yields both `"write_not_allowed"` and `"delete_not_allowed"` unless a deny pattern matches first;
- a deny pattern produces only `"denied_path"`, even if the path would also fail `allow_write`;
- `execution.timed_out` always blocks regardless of `commit_only_on_success`; a non-zero exit blocks only when `commit_only_on_success` is true.

The stable reason code set is: `denied_path`, `write_not_allowed`, `delete_not_allowed`, `max_files_changed_exceeded`, `max_bytes_changed_exceeded`, `execution_timed_out`, `command_exited_nonzero`, `command_not_successful`. Implementations MUST use these spellings for these conditions. This draft defines no other reason codes; a future version that adds one changes the format. The reference tests in `receipt.rs` pin the orderings above (for example, a transaction with two effects, a 1-file limit, a 5-byte limit and exit code 1 produces `["max_files_changed_exceeded","max_bytes_changed_exceeded","command_exited_nonzero"]`).

**The verdict is not the commit decision alone.** `decision.outcome` reflects the policy over observed effects and execution facts. Whether the real workspace was modified is recorded separately in `commit.status`. A `block` decision with commit requested yields `rolled_back` and no real writes; a `block` with commit not requested yields `blocked`; an `allow` with commit not requested yields `dry_run`; an `allow` with commit requested yields `committed` or `failed`.

### 3.9 CommitRecord

`CommitRecord` records what the commit stage did.

| Member | Type | Semantics |
|---|---|---|
| `requested` | boolean | Whether the caller requested commit. |
| `status` | string enum | One of `"dry_run"`, `"committed"`, `"rolled_back"`, `"blocked"`, `"failed"` (`snake_case`). |
| `files_written` | integer (`usize`) | Number of created plus modified effects applied. Zero for any non-committing status. |
| `files_deleted` | integer (`usize`) | Number of deletions applied. Zero for any non-committing status. |
| `post_root` | string, optional | Root hash of the post-commit manifest of the real workspace, when a commit succeeded. Omitted otherwise. |
| `post_matches_after` | boolean, optional | For a committed transaction: whether `post_root == receipt.after_root`. Omitted otherwise. |
| `error` | string, optional | Error text from a failed commit attempt. Present for `failed`, omitted otherwise. |

Status semantics produced by the engine:

| Caller request | Decision | Engine behaviour | Status recorded |
|---|---|---|---|
| `false` | `allow` | No real-workspace writes. | `dry_run` |
| `false` | `block` | No real-workspace writes. | `blocked` |
| `true` | `block` | No commit attempted. The feature is blocked before any apply; the original workspace was never modified. | `rolled_back` |
| `true` | `allow` | Apply attempted; succeeded and post tree scanned. | `committed` |
| `true` | `allow` | Apply attempted; a precondition or apply/rollback error was detected. | `failed` (with `error`) |

`rolled_back` in the engine therefore means **blocked before apply**, not "applied and then rolled back"; on an apply error the status is `failed`, and the error string says whether the in-process rollback completed or was incomplete. A `failed` record can therefore describe a partially applied workspace if rollback itself failed. The verifier's consistency rules (§8.2, check 14) encode the matrix above plus the field constraints in that section; they do not and cannot inspect the real workspace.

On a successful commit the engine recomputes the post-commit manifest from the real workspace using the same policy and sets `post_root`. `post_matches_after` is true only if that post tree equals `after_root`. The engine sets status `committed` even if `post_matches_after` is false (for example because a concurrent writer changed another observable file between apply and the post scan); the reference verifier then rejects the bundle's `commit-consistency` check because it requires `post_matches_after == true` for `committed`. A producer should treat a successful apply with a non-matching post tree as an anomalous outcome and should not expect such a receipt to verify. See §6.6 and §12.4.

### 3.10 Tree manifests and file digests

A `TreeManifest` is `{ "schema": "qat-aegis.tree/1", "file_count": <usize>, "total_bytes": <u64>, "files": [TreeEntry, ...] }`. `files` is sorted by `path` ascending. Each `TreeEntry` is `{ "path": <string>, "size": <u64>, "sha256": <64 lower hex>, "blake3": <64 lower hex> }`. `sha256` and `blake3` are plain digests of the file bytes; `total_bytes` is the sum of `size` over the listed files. The manifest schema string is covered by the tree root hash but is **not** separately checked by the Aegis verifier (only the bundle and receipt schema strings are checked in the `schemas` check).

**Snapshot rules** (`TreeManifest::from_workspace`): the root is canonicalized and must be a directory. The walk:

- refuses any symlink (with an error naming the path), and refuses any non-regular, non-directory entry (FIFO, socket, device, etc.);
- skips a directory when `copy_excludes` matches the directory path or a probe path `<dir>/__qat_aegis_probe__` under it; this removes the whole subtree;
- skips a file when `copy_excludes` matches its path;
- enforces `max_workspace_files` and `max_workspace_bytes` during the walk and errors if exceeded;
- reads each file's bytes, checks that the length matches the metadata size observed before reading, and records SHA-256, BLAKE3 and size;
- collects, sorts by path and then checks the file-count limit again.

Empty directories are not recorded. File modes, timestamps, ownership, xattrs, ACLs, hard-link identity and directory entries are not recorded. A path is the `/`-joined relative path from the root, with names converted from OS strings using lossy UTF-8.

**Trial copy** (`copy_to`): for each manifest entry, the source file is copied to the same relative path under the trial root (parent directories created as needed), the copy is re-hashed, and the copied digest and size must equal the manifest entry. Any mismatch is a snapshot error. Excluded files are never copied. The trial copy is a materialized copy at a **different absolute path**: commands that depend on git metadata, absolute project paths, caches, symlinks, hard links, permissions or filesystem-specific metadata may behave differently in the trial. `.git`, build caches and `node_modules` are excluded by default.

**Root hash:** `root = H("qat-aegis/tree/v1", manifest)` over the canonical manifest including `schema`, `file_count`, `total_bytes`, and each entry. `before_root` and `after_root` in the receipt are these roots.

**Effect derivation** is exactly the diff in §3.5 over `tree_before` and `tree_after`, producing the sorted effect array. Before any preview or verdict is attached, the diff entries have `allowed: false` and empty `reasons`; previews are then optionally filled and the policy verdict mutates `allowed`/`reasons`. The verifier recomputes the diff from the two manifests and compares only `kind`, `path`, `before`, `after` and `bytes_changed` against the receipt's effects; it does not require previews to be derivable from the trees.

**BLAKE3 for manifest and diff comparison:** The manifests carry both SHA-256 and BLAKE3. The diff uses SHA-256 equality to decide whether a file changed; BLAKE3 is still covered by the tree root and by `FileDigest` comparisons in the verifier's effect-diff check. Both must therefore match the manifest for a bundle to verify.

### 3.11 Ledger binding

`LedgerRef` has these members:

| Member | Type | Semantics |
|---|---|---|
| `public_key` | string | 64 lowercase hex Ed25519 public key of the ledger. Must equal `proof.ledger_public_key`. |
| `transaction_node_id` | string | 64 lowercase hex BLAKE3 content id of the transaction node. |
| `decision_node_id` | string | Content id of the decision node; the proof snapshot head ends at this node. |
| `effect_node_ids` | array of string | Effect node content ids, in the same order as `receipt.effects`. |
| `proof_head` | string | Must equal `proof.snapshot.head` and `decision_node_id`. |

The ledger appends nodes in this order: one node per effect (in effect order), the transaction node, then the decision node. All are `EvidenceClass::Observed`; the ledger assigns their sequence numbers and `created_at_us` values. Node kinds and attributes:

**Effect node** — `kind: "patch"`, `label: "aegis effect <create|modify|delete> <path>"`, `evidence: "observed"`, `parents: []`, attributes:

- `schema`: `"qat-aegis.effect/1"`;
- `tx_id`: the receipt id;
- `index`: the zero-based index of the effect in `receipt.effects` (integer);
- `effect`: the complete serialized `Effect` object for that index, including `allowed`, `reasons` and any previews.

**Transaction node** — `kind: "skill_artifact"`, `label: "aegis transaction <first 12 hex of receipt id> · <n> effect(s) · <ALLOW|BLOCK>"`, `evidence: "observed"`, `parents`: the effect node ids in effect order, attributes:

- `schema`: `"qat-aegis.transaction/1"`;
- `receipt_id`: the receipt id;
- `receipt`: the complete serialized `EffectReceipt`, including `id`;
- `effect_node_ids`: the same effect node id array as `parents`.

**Decision node** — `kind: "skill_artifact"`, `label: "aegis decision <ALLOW|BLOCK> · <dry-run|committed|rolled-back|blocked|failed>"`, `evidence: "observed"`, `parents: [transaction_node_id]`, attributes:

- `schema`: `"qat-aegis.decision/1"`;
- `receipt_id`: the receipt id;
- `outcome`: `"allow"` or `"block"`;
- `reasons`: the decision reasons array;
- `policy_hash`: the receipt policy hash;
- `commit_status`: the commit status string.

Node labels and attribute schemas are signed as part of the Sijill preimage, but the Aegis verifier checks only the attribute conditions in §8.2; it does not validate label formatting. The first 12 characters used in the transaction label are a display convenience only. Node ordering, parent DAG, signatures, mirrors and bundle signature are governed by [SIJILL].

**Proof snapshot.** The proof is exported at the decision node, so its snapshot (`as_of_us`, `head`, `records`, `nodes`, `edges`) contains the ledger records up to and including the decision node. It may include earlier transactions and other records from the same ledger. In the checked-in blocked sample, the proof has seven records: the four records of the preceding allowed transaction plus the blocked effect, transaction and decision nodes. The Aegis verifier requires the snapshot head to equal the decision node id and the referenced nodes to be present and correct; it does not require the snapshot to contain only the current transaction, and it does not check for records after the decision node (the proof ends at its head).

**Standalone proof.** A `.qat-proof` export contains the same `proof` object, including the transaction node's full `receipt` attribute and effect nodes, but not the tree manifests. It can be verified as a Sijill proof and checked for the anchor chain, but the tree roots, diff and commit post-root can only be verified from the `.aegis.json` bundle.

### 3.12 Verification report

`verify_bundle(bundle, expected_public_key)` returns `AegisVerifyReport`:

| Member | Type | Semantics |
|---|---|---|
| `schema` | string | `"qat-aegis-verify-report/1"`. |
| `valid` | boolean | True iff every check in `checks` has `ok: true`. |
| `receipt_id` | string or null | The receipt's `id` as supplied in the bundle (even if it did not recompute or the bundle is invalid). |
| `proof_head` | string or null | `bundle.proof.snapshot.head` (always set in practice). |
| `key_pinned` | boolean | True iff `expected_public_key` was supplied (`Some`), even if the value was empty or wrong. |
| `verification_mode` | string | `"pinned"` when `key_pinned`, else `"self-consistent"`. |
| `checks` | array of `{id, ok, detail}` | All checks in the fixed order of §8.2. `detail` is diagnostic text, not normative. |
| `issues` | array of strings | For each failed check, one string `"<id>: <detail>"`, in check order. Empty when valid. |

The verifier does not short-circuit: every check is evaluated and reported. The CLI prints a human summary or the JSON report; `qat aegis verify` exits 0 for a valid report and 1 for an invalid report. `qat aegis run` exits 2 when the decision is `block` or the commit status is `failed` (the receipt may still be a valid bundle). A valid report does not mean the transaction was approved; the blocked sample verifies as valid while its decision is `block`. See §8 and §11.

### 3.13 Schema and format identifiers

| Identifier | Value | Where used |
|---|---|---|
| Bundle schema | `qat-aegis.bundle/1` | `bundle.schema`; checked by `schemas`. |
| Receipt schema | `qat-aegis.receipt/1` | `receipt.schema`; checked by `schemas`. |
| Tree manifest schema | `qat-aegis.tree/1` | `tree_*.schema`; covered by tree root; not independently checked by the Aegis verifier. |
| Policy schema | `qat-aegis.policy/1` | `receipt.policy.schema`; producer validation requires it; covered by policy hash; not independently checked by the verifier. |
| Effect node schema | `qat-aegis.effect/1` | `node.attributes.schema` on effect nodes; checked by `effect-nodes`. |
| Transaction node schema | `qat-aegis.transaction/1` | `node.attributes.schema` on the transaction node; checked by `transaction-node`. |
| Decision node schema | `qat-aegis.decision/1` | `node.attributes.schema` on the decision node; checked by `decision-node`. |
| Verify report schema | `qat-aegis-verify-report/1` | Report `schema`. |
| Proof format | `qat-sijill/1` | Embedded proof; governed by [SIJILL]. |
| Receipt id domain | `qat-aegis/receipt/v1` | §4.5. |
| Effects root domain | `qat-aegis/effects/v1` | §4.5. |
| Tree root domain | `qat-aegis/tree/v1` | §4.6. |
| Policy hash domain | `qat-aegis/policy/v1` | §4.6. |
| Argv hash domain | `qat-aegis/argv/v1` | §4.6. |
| File names (default) | `<receipt-id>.aegis.json`, `<receipt-id>.qat-proof` | Output naming only; not part of the format. |
| CLI | `qat aegis run`, `qat aegis verify`, `qat aegis demo` | Informative; see `crates/qat-cli/src/aegis.rs`. |

A change to any field, canonicalization rule, digest domain, preimage, signature rule or check requires a new version identifier for the affected object; implementations MUST NOT silently change these under `/1`. The fix for an editorial error that does not change bytes may keep the version, but the source of truth is the code.

## 4. Canonicalization and Hash Domains

### 4.1 Canonical JSON

Canonical JSON is used **only** to build hash preimages. It is never required as the on-disk representation of a bundle or proof; the reference writer pretty-prints, and readers parse typed values first. `crypto::canonical_json` converts the typed value to a `serde_json::Value` and calls the same `qat_ledger::canonical_json` used by Sijill. An implementation MUST apply these rules:

1. Encode as UTF-8 with no BOM and no trailing newline. Emit compact JSON: no whitespace; `,` between array elements and object members; `:` between name and value.
2. Sort object members ascending at **every** nesting level by Rust `String::cmp` (Unicode code-point order; for valid UTF-8 this is UTF-8 byte order). This applies to the top-level object, nested objects, schema objects and the `effect`/`receipt` attribute values when the Sijill layer canonicalizes them.
3. Preserve array order; canonicalize each element recursively. Effect order and `parents` order are significant.
4. Emit `null`, `true`, `false` literally. Emit numbers with `serde_json::Number::to_string()` (for example `1`, `2097152`, `1.5`); non-integer formatting follows `serde_json` shortest-round-trip rendering and MUST be reproduced exactly. The Aegis schemas produce integers only, but the canonicalizer is generic.
5. Escape strings as follows: `"` → `\"`, `\` → `\\`, U+0008 → `\b`, U+0009 → `\t`, U+000A → `\n`, U+000C → `\f`, U+000D → `\r`; every other code point in U+0000–U+001F is `\u00xx` with lowercase hex. Emit every other Unicode scalar value literally as UTF-8. Do not escape `/`. Do not use `\u` escapes for non-ASCII text.
6. Apply no Unicode normalization (no NFC/NFD) and no other transformation. The code-point sequence is part of the signed data. Rust strings cannot contain lone surrogates, so the invalid-Unicode cases in [RFC8785] do not arise from the reference serializer.

Example (the Sijill canonicalization vector, same function): input `{"z":1,"a":{"y":[3,{"b":2,"a":1}],"x":"line\nbreak"}}` canonicalizes to `{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}`.

The preimage is the canonical form of the **parsed typed value**, which means: unknown JSON members are gone (or, inside a policy, rejected at parse), absent optional members are omitted (except `before`/`after`, which serialize as `null`), and all defaulted policy members are present. Two bundles with different on-disk whitespace, key order or ignored unknown members have the same canonical preimages. This is why the verifier may parse a pretty-printed or reordered bundle and still recompute the same ids.

### 4.2 QAT canonical JSON is not RFC 8785 JCS

QAT's canonicalizer is **not** the JSON Canonicalization Scheme of [RFC8785], and no JCS conformance is claimed. The material differences are:

- **Member sort.** RFC 8785 sorts object member names by UTF-16 code units. QAT sorts by Unicode code points (Rust `str` ordering). The orders diverge for non-ASCII keys: for example, U+E000 sorts after U+1F600 in UTF-16 (the astral character is a surrogate pair starting at 0xD83D, before 0xE000) but before it in code-point/UTF-8 order.
- **Number serialization.** RFC 8785 requires ECMAScript number serialization (including its exponent and rounding rules); QAT uses `serde_json`'s rendering. Integers, including all values in the checked-in sample, render identically in both, but large or floating-point values need not.
- **I-JSON restrictions.** RFC 8785 operates on I-JSON: it rejects lone surrogates and requires numbers within the IEEE-754 safe range. QAT's serializer has no equivalent import-time gate; values are whatever the typed Rust structures can hold.
- **Schema closure.** QAT ignores unknown members outside the policy and accepts arbitrary typed values; JCS is only a serialization and says nothing about schema. NoA/SCITT profiles add their own closure, integer-only, NFC and base64 rules that QAT does not implement.

For the current Aegis schemas, all object member names are fixed ASCII identifiers and the checked-in values are integers within ±(2^53−1); for those specific inputs, a conforming JCS serializer that also omits absent optional members produces the same bytes as QAT's canonicalizer. The values in §11 were independently reproduced with a Python serializer (UTF-8, code-point sort, compact separators, no ASCII escaping) and matched every SHA-256 field. **That observation is not a general JCS conformance claim.** It has not been tested against an independent JCS implementation, does not cover non-ASCII keys or numbers outside the safe range, and MUST NOT be used as an argument for reusing QAT's canonicalizer on a `noa.receipt/0.1` payload or any other JCS-defined object. An interop adapter must re-serialize with a real RFC 8785 library and re-sign; the QAT canonical bytes and hashes do not transfer to the adapter's payload.

### 4.3 Domain-separated SHA-256

For a domain string `d` and a JSON-serializable value `x`, define:

```
H(d, x) = hex(SHA-256(UTF-8(d) || 0x0A || UTF-8(canonical_json(x))))
```

That is: the domain's UTF-8 bytes, one line-feed byte, then the canonical JSON bytes. There is no length prefix, no NUL, no hashing of hex text, and no second hashing pass. The output is lowercase hex. `crypto::sha256_prefixed` implements exactly this; it is used for receipt ids, effect roots, tree roots, policy hashes and argv hashes.

| Domain string | Value `x` | Field(s) |
|---|---|---|
| `qat-aegis/receipt/v1` | The complete receipt object with `id` omitted | `receipt.id` |
| `qat-aegis/effects/v1` | The complete `effects` array, including each effect's `allowed`, `reasons` and previews | `receipt.effect_root` |
| `qat-aegis/tree/v1` | A complete `TreeManifest` (`schema`, `file_count`, `total_bytes`, `files`) | `receipt.before_root`, `receipt.after_root` |
| `qat-aegis/policy/v1` | The complete `AegisPolicy` object, including defaults and `schema` | `receipt.policy_hash` |
| `qat-aegis/argv/v1` | The JSON array of every command element after lossy UTF-8 conversion, program first | `receipt.operation.argv_sha256` |

Domains are distinct strings; a collision between two Aegis hashes would require a SHA-256 collision or a canonical-JSON ambiguity, not merely a shared structure. The domain does not make the hash a signature and does not bind the ledger key. Domain separation is also not applied uniformly across QAT: the Sijill proof layer uses un-prefixed BLAKE3/SHA-256 over its own preimages ([SIJILL] §4), and Aegis's other hashes below are un-prefixed. Implementations MUST NOT assume that every QAT digest carries a domain.

### 4.4 Un-domained hashes

| Value | Construction | Field(s) |
|---|---|---|
| File content (`sha256`) | Plain SHA-256 of the complete raw bytes | `FileDigest.sha256` in effects; `TreeEntry.sha256`; used for diff equality |
| File content (`blake3`) | Plain BLAKE3-256 of the complete raw bytes | `FileDigest.blake3`; `TreeEntry.blake3`; carried in the tree root and checked in effect-diff |
| Workspace path | Plain SHA-256 of the lossy UTF-8 bytes of the canonicalized absolute path; no separator, no domain | `receipt.workspace.path_sha256` |
| stdout | Plain SHA-256 of the complete raw stdout stream | `receipt.execution.stdout_sha256` |
| stderr | Plain SHA-256 of the complete raw stderr stream | `receipt.execution.stderr_sha256` |
| Proof record content id | BLAKE3-256 of the canonical Sijill record preimage | `node.id` / `node.blake3`, [SIJILL] §4.1 |
| Proof record SHA-256 | SHA-256 of the same Sijill preimage | `node.sha256`, [SIJILL] §4.1 |
| Proof bundle hash | BLAKE3-256 of the canonical Sijill bundle payload | `proof.bundle_hash`, [SIJILL] §4.3 |

Reference digest vectors from the Sijill layer apply: SHA-256(`"abc"`) = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`; BLAKE3(`"abc"`) = `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85`. SHA-256 of the empty string is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; it appears as both stdout and stderr hashes in the allowed sample and as the stream hashes wherever output was empty.

### 4.5 Receipt id and effect root

```
receipt_id  = H("qat-aegis/receipt/v1", receipt_without_id)
effect_root = H("qat-aegis/effects/v1", effects)
```

`receipt_without_id` is the full receipt with the `id` member removed before canonicalization; all other members are present in their parsed/normalized form (defaulted policy fields present; `before`/`after` as `null` when absent; `preview_*`, optional commit fields and optional output previews omitted when `None`; `sandbox_denials` always present). The id is recomputed by the verifier and compared to the recorded id; the allowed sample's canonical receipt without `id` is 3,731 UTF-8 bytes and hashes to `588d0083…d2bf` (§11).

`effect_root` covers the **final** `Effect` objects, including each effect's `allowed` and `reasons` and any preview strings. Changing a verdict flag, reason code or preview changes the effect root and hence the receipt id (previews are inside the receipt, not merely adjacent to it). The tree roots and policy hash are inside the receipt, so they are covered by the receipt id as well.

### 4.6 Policy hash, tree roots and argv hash

```
policy_hash = H("qat-aegis/policy/v1", policy)
before_root = H("qat-aegis/tree/v1", tree_before)
after_root  = H("qat-aegis/tree/v1", tree_after)
argv_sha256 = H("qat-aegis/argv/v1", argv_array)
```

- The policy hash covers the complete parsed policy: schema, id, all three glob lists in order, every limit and flag, including defaults. Reordering a glob list changes the hash; changing `capture_previews` from false to true changes the hash even though it does not change the effect diff. The checked-in sample's policy (default policy with `capture_previews: true`) hashes to `81c848d6…abbf`; the built-in default policy (with `capture_previews: false`) hashes to `a418da9e…eeeb`.
- Each tree root covers the manifest's schema, counts, total size and every entry with both digests. `file_count` and `total_bytes` are redundant with the files array but are committed; a manifest with inconsistent counts or totals does not hash to the receipt root and fails `tree-roots`.
- The argv hash covers the exact JSON array including the program element and every argument, using the lossy UTF-8 strings and the canonicalization rules above. In the allowed sample the canonical argv is `["cmd.exe","/C","echo // aegis-effect: allowed>>src\\lib.rs & echo # New evidence note>docs\\new.md"]`, which hashes to `e332600a…9545`. A verifier that is not given the command line cannot check this field.

The file, path, stream and proof hashes in §4.4 are not domain-separated; they are bound only by being embedded in structures that are themselves hashed or signed. None of the SHA-256 hashes in this section is an Ed25519 signature; the signature layer is the Sijill proof (§5), which signs BLAKE3 digests of canonical Sijill records containing these values.

### 4.7 Sijill proof layer

The embedded proof is `qat-sijill/1`; [SIJILL] is normative. For the reader's convenience:

- Each ledger record preimage is the canonical JSON of the node/edge fields plus `prev_hash`, `record_type` and `version: 1` ([SIJILL] §4.1). A node's `id` and `blake3` are the lowercase BLAKE3-256 hex of the UTF-8 preimage; `sha256` is SHA-256 of the same preimage; `signature` is Ed25519 over the **32 raw bytes** of the BLAKE3 digest, not over hex or over the preimage.
- The bundle payload is the canonical JSON of `{format, issued_at_us, ledger_public_key, snapshot}`; `bundle_hash` is BLAKE3 of those bytes and `signature` is Ed25519 over the 32-byte BLAKE3 digest. Both signature levels use the same embedded ledger key.
- The proof is a single-key hash chain. Verification checks format, key encoding, every record's sequence, id, `blake3`, `prev_hash`, `public_key`, timestamp monotonicity, recomputed BLAKE3/SHA-256 and signature, the parent DAG, the `snapshot.nodes`/`snapshot.edges` mirrors, `head`, `as_of_us`, `bundle_hash` and the bundle signature. Any failure is an error from `SijillBundle::verify`.

Aegis does not sign its receipt with a separate Aegis key, and Aegis's SHA-256 domain hashes are not Ed25519-signed directly. They become signed indirectly: the receipt (with roots and id) and each effect are embedded as attribute values in Sijill nodes, and those nodes are signed. `bundle.tree_before`/`tree_after` are **not** in the proof, but their roots are in the signed receipt; changing a manifest without changing the signed root fails `tree-roots`, and changing both requires changing the receipt, which requires the ledger key.

### 4.8 What is covered by signatures and what is not

| Data | Integrity mechanism |
|---|---|
| Receipt fields, receipt id, effect array, effect root, policy and policy hash, decision, commit record, execution facts, previews | Covered by the receipt id (canonical receipt) and indirectly signed because the transaction node embeds the receipt; effect nodes also embed each effect. |
| Tree manifests | Not directly signed. Their roots are in the signed receipt and recomputed by `tree-roots`; the manifests themselves are only as trustworthy as the recorder and the bundle's integrity check. |
| Ledger node graph and proof | Sijill signatures and hash chain; [SIJILL] §6. |
| `bundle.ledger` | Not signed. Its values are cross-checked against the signed proof and receipt; a changed value normally fails a check but is not itself covered by a signature. |
| `proof` standalone | Signed per Sijill; does not carry the manifests. |
| Unknown JSON members outside `receipt.policy` | Ignored at parse; not covered by any hash or signature. |
| On-disk whitespace and member order | Not covered; hashes are over canonical typed values. |
| Verification report and CLI output | Not signed; an unsigned forensic aid. |
| Key-pinning input | Supplied by the verifier/relying party; not in the bundle. |
| Real workspace and real file contents | Not in the bundle beyond digests and previews; the verifier never reads them. |

## 5. Signatures and Ledger Proof

### 5.1 Ed25519 and key encoding

Signatures are Ed25519 as specified in [RFC8032], applied by the Sijill layer. The signed message is always a **32-byte BLAKE3 digest**, never its hex encoding and never the preimage bytes; verification uses strict Ed25519 verification ([SIJILL] §5; `ed25519_dalek`'s `verify_strict` in the ledger path, which rejects malleable/small-order signatures). A public key is the raw 32-byte Ed25519 verifying key encoded as 64 lowercase hex characters; there is no PEM, DER, multicodec or X.509 framing. A signature is 128 lowercase hex characters (64 bytes). The proof contains no private key or seed.

Every record and the proof bundle are signed by the **same ledger key**. Aegis does not introduce a second signing key, a key identifier, a certificate chain, a key-rotation field or a revocation field. The ledger key is stored in QAT home by `qat-ledger`; any party that can read it can sign a completely new, self-consistent history. Key custody, hardware backing and operator separation are deployment concerns outside this draft.

### 5.2 Proof verification and key pinning

Aegis's `proof` check does one of:

- **Unpinned:** `bundle.proof.verify()` (via Sijill). This verifies the entire proof using the public key embedded in the proof. If it passes, the report's mode is `self-consistent`: the bundle is internally consistent and was signed by the embedded key, but nothing establishes who owns that key or that the ledger is the one the relying party expects.
- **Pinned:** `bundle.proof.verify_with_public_key(expected)` with the key supplied by the caller (the CLI's `--public-key`). This first performs the same Sijill verification and then requires the embedded `ledger_public_key` to equal the expected key after trimming surrounding whitespace and ASCII-lowercasing the expected value. A mismatch fails the `proof` check; there is no fallback to the embedded key. The mode is `pinned`. Pinning authenticates the signing key's identity relative to the caller's out-of-band knowledge; it does not authenticate the key's owner, the recorder's honesty or the host.

Independently of the `proof` result, the verifier compares `bundle.ledger.public_key` with `bundle.proof.ledger_public_key` (exact string equality) in the `ledger-public-key` check. With a pin, the expected key is not compared directly with `bundle.ledger.public_key`; both checks must pass for validity. If the expected key is an empty string, it is still treated as pinned and verification fails.

The Sijill proof's own `signature` covers only the proof payload (`format`, `issued_at_us`, `ledger_public_key`, `snapshot`). The proof is a **snapshot prefix**: `snapshot.head` is the last included record, and the export is taken at the decision node, so a valid proof does not assert that no later records exist in the ledger. An old proof remains valid forever; there is no freshness, expiry, nonce or revocation mechanism in either layer.

### 5.3 Ledger node graph and the proof head

For one Aegis transaction, the newly appended nodes and edges are:

```
effect node 0 (patch, parents [])
effect node 1 (patch, parents [])
...
transaction node (skill_artifact, parents = all effect node ids, in effect order)
decision node (skill_artifact, parents = [transaction node id])
```

Each node also has the preceding ledger record as its hash-chain predecessor (`prev_hash`), so the Aegis nodes are embedded in the longer ledger chain. The proof's `head` is the decision node's content id. `bundle.ledger` names the effect ids, the transaction id, the decision id, the ledger public key and `proof_head`; the verifier requires `proof_head == proof.snapshot.head == decision_node_id`, and checks the node attributes and parents listed in §3.11 and §8.2.

The verifier does **not** require:

- that the proof contains only the current transaction or no unrelated records (it may contain any earlier ledger history);
- that the proof is the latest ledger state (it is a prefix ending at its head);
- that effect/transaction/decision labels have the exact reference wording (labels are signed but not validated);
- that the ledger node `created_at_us` values relate to `receipt.created_at_us`, `proof.as_of_us` or `proof.issued_at_us` beyond Sijill's internal monotonicity and `as_of_us >=` the newest record rule;
- that the ledger public key is pinned (unless the caller pins it).

An attacker who does not hold the ledger key cannot alter the transaction node's receipt, an effect node's effect, the decision attributes, the parent links or the proof head without failing Sijill verification or the binding checks. An attacker who holds the key can construct any consistent history; see §12.1.

### 5.4 What the ledger proof adds, and what it does not

The proof adds: per-record integrity, a totally ordered hash chain, signatures under the ledger key, mirrors consistency, and the decision/transaction/effect mapping. It does not add: a trusted timestamp, an external witness, an append-only public log with inclusion and consistency proofs, split-view detection, non-equivocation, key transparency, revocation, or independent custody. A single-key hash chain is not a transparency log; see §10.1 and §14.

## 6. Transaction Semantics: Trial, Verdict, Commit and Rollback

### 6.1 Snapshot and trial copy

The engine canonicalizes the workspace path, validates it is a directory, builds `tree_before` under the policy's exclusions and limits, and copies every listed file to a fresh temporary directory (`tempfile` with prefix `qat-aegis-`), preserving relative paths. Each copy is re-hashed and compared with the manifest entry; a change during copy aborts the transaction. The trial is a **copy**, not a mount overlay or a snapshot of the project at its original path. Default exclusions include `.git`, `target`, `node_modules`, `.qat`, `.aegis`, `.env*`, SSH keys, `*.pem`, `*.key`, `secrets`, `credentials*`; profile defaults cap the observable tree at 2,000 files and 64 MiB. Commands that depend on excluded paths, absolute paths, git metadata, caches, symlinks, hard links, permissions or special files may fail or behave differently in the trial; such differences can themselves change the observed effect set. The receipt records the policy, which makes the exclusions verifiable, but does not record the trial path or copy diagnostics.

Only writes to regular files under the trial root that are visible to the post-run manifest become effects. Changes to file metadata, empty-directory creation/removal, timestamps, permissions, ACLs and xattrs are not represented. A rename is two effects (deleted + created); deletion is blocked by default. Symlinks are never followed during snapshotting, and a workspace containing a symlink fails snapshotting rather than being silently ignored.

### 6.2 Execution

The engine runs the command with the trial root as the working directory. With confinement enabled, the child is spawned through `qat-sandbox` with a grant scope of `read`, `list`, `write`, plus `execute` only if `policy.allow_process_create` is true, with no allowed domains or CIDRs; stdin is null. In the explicitly unconfined (`Off`) path, the engine starts the process directly with `current_dir(trial)`, null stdin, piped stdout/stderr, and removes `QAT_HOME` from the child environment. Aegis itself does not otherwise promise a sanitized environment; environment handling in the confined path is the sandbox's responsibility. The trial is not a confidentiality boundary for files the child can read.

The engine captures stdout/stderr completely for hashing, keeps at most a bounded prefix for previews, and polls for exit with a wall-clock timeout. On timeout it kills and waits for the direct child. It records the exit code (or `null`), timeout flag, duration, output hashes and counts, optional previews, sandbox denial strings and the confinement report. `sandbox_denials` is only as complete as the backend's reporting (`confinement.denial_reporting`); the Windows sample reports enforcement with denial reporting disabled.

After execution ends (normally, by signal, or by kill), the engine manifests the trial and diffs it against `tree_before`. There is no wait for descendants in the unconfined path and no proof that a child process tree is quiescent; a descendant that writes to the trial after the after-manifest is taken is invisible. In the confined path with `allow_process_create: false`, the backend is expected to prevent process creation; with it enabled, process-tree cleanup is a backend property, not an Aegis guarantee. See §7.5.

### 6.3 Deterministic effect evaluation

Effects are derived as in §3.5/§3.10 and sorted by path. If `policy.capture_previews` is true, previews are read as in §3.5. Then `evaluate_effects` runs in the exact order of §3.8, mutating each effect's `allowed`/`reasons` and returning the overall `decision`. Only then are `effect_root`, tree roots and the receipt constructed. The verdict therefore commits to the *observed* effects (including denied ones) and to the precise policy object; it does not commit to an intended action set. A transaction with zero effects can be `allow` or `block` depending on execution facts and limits; a transaction whose only effect is denied is `block`, even if the command exited successfully.

### 6.4 The verdict gates commit, not trial execution

The trial command is not restricted by `allow_write`/`deny_write`; it may write anywhere the trial and confinement permit, and all observable results become effects and then reasons. `allow_write` and `allow_delete` are evaluated after the trial. A block prevents commit and leaves the real workspace untouched by the commit engine, but it does not undo effects inside the trial (the trial is discarded) and it cannot undo effects outside the trial that an unconfined or escaping child performed. This is the key difference between "effect-gated commit" and "pre-execution enforcement".

### 6.5 Commit protocol

Before the trial starts, the engine applies these runtime gates when `commit` is requested:

- `confine == Off` is refused (error) before any snapshot, because an unconfined trial is not allowed to commit.
- If `confinement_available()` is false (the sandbox probe's best backend is `unconfined`), the request is refused before any snapshot. `confinement_available()` is only a capability probe; it does not mean a particular child was confined.
- With `confine == Auto` and commit requested, the spawn requirement is forced to `Required`; with `Required` it is already `Required`. The receipt's per-child `confinement.enforced` is what actually happened.

If the decision is `allow` and commit was requested, `apply_commit` runs:

1. **Validate effects.** Every effect must have `allowed == true`; otherwise the commit is refused (defensive check; the decision should already be `block`).
2. **Check preconditions for every effect before changing anything.** For `created`: the target path must not exist, and every existing ancestor under the workspace must be a real directory (not a symlink or file). For `modified`/`deleted`: the target must exist as a regular file (not a symlink), every existing ancestor must be a real directory, and the current file digest must equal the effect's `before` digest (all of `sha256`, `blake3`, `bytes`). A target that appeared, disappeared, changed, or became a non-regular file fails the transaction.
3. **Back up.** For each `modified`/`deleted` effect, copy the current real file into a temporary rollback directory at the same relative path.
4. **Apply in effect order** (path order):
   - `created`/`modified`: create missing parent directories (recording them for rollback); copy the trial file to a temporary name `.qat-aegis-commit-<pid>-<index>.tmp` in the destination's parent directory; rename it onto the destination. If rename fails for a `modified` effect, the engine removes the destination and retries the rename once; for `created`, the failure is returned. A successful write increments `files_written`.
   - `deleted`: remove the destination file; increment `files_deleted`.
5. **On a detected error during the apply loop**, attempt rollback: remove files created in this commit (in reverse effect order; a failure is recorded only if the path still exists), restore each backed-up old file by copying it back to its workspace path (reverse order), and remove directories created during apply (reverse order, ignoring errors). Return an error whose text ends `rollback completed` or `rollback was incomplete: <paths>`. The engine records status `failed` and the error string. Precondition failures and backup failures occur before the apply loop begins and return without a rollback attempt because no apply step has run.
6. **On success**, rebuild the observable tree of the real workspace under the same policy, compute `post_root`, and set `post_matches_after = (post_root == after_root)`. The engine records status `committed`, the written/deleted counts and both post fields.

The commit uses copy-then-rename per file, not a whole-tree swap. It does not acquire a workspace lock, does not use a write-ahead intent journal, does not `fsync` files or directories, and does not implement startup recovery. Readers can observe intermediate states. Backups use ordinary file copies; file modes, ownership, ACLs, xattrs and timestamps are not restored by the rollback. A rollback only removes paths listed as `created` in this transaction and restores paths it backed up; it cannot undo a concurrent external change, a descendant process's later write, or effects in excluded files. For a `modified` effect on a platform where rename-over-existing fails, the fallback removes the destination before renaming; a crash or error between those steps can lose the destination. These are the limits behind the phrase "not a crash-atomic filesystem transaction."

### 6.6 TOCTOU, concurrency and failure windows

The commit is optimistic and best-effort:

- **Check-then-act window.** Preconditions are checked for all effects, then backups are made, then effects are applied. A concurrent writer can change a file after the precondition check and before the rename; the commit does not lock the workspace, so that writer's change can be overwritten. The post-commit manifest detects an observable mismatch and sets `post_matches_after: false`; the reference verifier rejects such a receipt's `commit-consistency` check, and the status remains `committed` with the mismatch recorded. A concurrent change to an unrelated observable file or an excluded file can cause a post-root mismatch (or go undetected) without being an effect of this transaction.
- **Unconfined child window.** In `Off` mode the child is not confined; it can write to the real workspace or outside it via absolute paths, links, network or subprocesses. Such effects are not in the before/after diff unless they also appear in the trial; they can invalidate preconditions (causing `failed`) or affect unrelated/excluded paths without appearing in the receipt. This is why commit is refused for `Off` and for hosts with no backend, and why dry runs are explicitly labelled.
- **Crash window.** A crash or power loss during apply can leave a partially applied workspace with no rollback and no receipt, or with ledger nodes appended and no bundle file. The engine writes the proof and bundle only after the ledger export; if a write fails, the workspace and ledger may already have changed. There is no transactional coupling among filesystem apply, ledger append and output file writes.
- **Rollback window.** Rollback runs only on a detected in-process error during the apply loop; precondition and backup failures occur before changes and skip rollback. Rollback's own errors are reported in the `failed` error string (`rollback was incomplete: ...`); a `failed` receipt therefore does not prove the original workspace was restored. The verifier's `commit-consistency` check accepts any `failed` record with an `error` and does not inspect residue, counts or post fields.
- **Post-scan window.** Anything that changes the workspace after the post-commit manifest is not part of the receipt. There is no post-commit undo operation; a later repair is a new transaction.

A relying party MUST treat `commit.status == "committed"` as "the recorder signed that its apply attempt completed and reported these values", not as an atomicity or crash-safety claim. §12.4 restates these risks with recommendations.

### 6.7 What "rolled back" means in the receipt

The status values are easy to misread. `rolled_back` is produced when commit was **requested and blocked**; the real workspace was never touched, and no rollback work was needed. When an allowed commit is attempted and fails, the status is `failed`—even if the internal rollback succeeded and the workspace is indeed unchanged. The `error` string distinguishes "rollback completed" from "rollback was incomplete". The verifier enforces the former matrix (`rolled_back` requires `block`, zero counts, no post fields or error) and treats a `failed` record only as "an error was recorded". Consumers that need to know whether the workspace was restored from a `failed` receipt cannot determine it from the status alone; they must parse the free-text `error` or inspect the workspace.

### 6.8 Post-commit state and verification

The verifier never reads the workspace. `post_root` is a self-asserted hash; for a `committed` record the verifier checks that it equals the receipt's `after_root` and that `post_matches_after` is `true`, plus the counts and absence of `error`. It cannot recompute `post_root` because no post-commit manifest is included. The after manifest in the bundle is the **trial** tree, not the live post-commit tree; the equality check is only meaningful if the apply reproduced the trial tree and no concurrent change intervened. A relying party that needs evidence of the live workspace must inspect it separately.

## 7. Confinement, Trial Fidelity and Coverage

### 7.1 Confinement modes and defaults

`ConfineMode` has three values:

- **`required`** — refuse to execute unless OS confinement is applied to this child. This is the default of `RunRequest::new` and of the CLI's `--confine` option. If the sandbox cannot satisfy the requirement, the run fails with an error and no receipt is produced.
- **`auto`** — apply confinement when the host supports it; otherwise run unconfined and record what happened. For a **dry run**, the sandbox requirement is best-effort: if no backend is available, the child may run unconfined and the receipt records the actual report (potentially `backend: "unconfined"`, `enforced: false`). For a **commit** request, `auto` forces the sandbox requirement to `required`; the engine also refuses a commit when the capability probe says no backend exists. Under the sandbox contract, a spawn that cannot satisfy `required` fails and no receipt is produced; the receipt's per-child `enforced` value remains the authoritative report, and it is not checked by the Aegis verifier.
- **`off`** — explicitly do not apply OS confinement. Only the trial copy bounds relative writes under the trial working directory; effects outside it are neither prevented nor observed. Off is allowed only for dry runs: a commit request with `off` is refused before the snapshot. An `off` receipt records `unconfined`/`enforced: false` and the explicit note quoted in §3.4.

The engine's commit gate additionally refuses to run when `confinement_available()` is false. That function calls the sandbox probe and returns true iff the best backend is not `"unconfined"`; it is a capability probe, not proof that a particular child was confined. The per-child truth is the `confinement.enforced` value recorded from the sandbox report.

### 7.2 What the confinement report means

`ConfinementSummary` (and `Execution.sandbox_denials`) is a **recorder-written report of what the sandbox backend said**, not a proof. In the checked-in Windows demo the report is `backend: "windows-appcontainer-job"`, `enforced: true`, `denial_reporting: false`, with notes describing an AppContainer without capabilities (no network, no loopback, no user files outside the workspace), a Job Object with kill-on-close and `ACTIVE_PROCESS=1`, and the absence of per-operation denial reporting. `enforced: true` in that sample means the backend reported AppContainer/Job confinement for that child; the Windows audit-log denial path was not implemented. Other platforms and backends produce different notes and semantics.

The verifier treats the entire object as opaque signed data. It does not and cannot check that the backend existed, that the child was the process described, that the reported operations were granted, or that `enforced` was true. A compromised recorder can write `enforced: true` while running unconfined. Conversely, an honest recorder on a host without a backend writes `enforced: false` and (for a dry run) the receipt remains valid. For commit receipts, the reference engine refuses to produce a receipt without a backend and forces `required`, but the reference **verifier** does not reject a hand-crafted `committed` receipt whose `confinement.enforced` is false or whose backend is `unconfined`; see §8.4 and §11.4.

The sandbox grant requested by Aegis for a confined child is: `read`, `list`, `write`; plus `execute` only when `policy.allow_process_create` is true; no allowed network domains or CIDRs. The grant scope is not stored as a separate field in the receipt; the policy's `allow_process_create` is in the signed policy and the backend's `policy_id` and `notes` are in `confinement`. `SandboxPolicy::derive` receives the trial path, program and arguments; the opaque `policy_id` differs between the sample runs and must not be treated as a durable policy identifier. A relying party wanting stronger claims about the sandbox policy must inspect the `qat-sandbox` implementation and pin expectations on `backend`, `enforced`, `denial_reporting` and the effective policy; the Aegis verifier does not do this.

### 7.3 Unconfined runs

With `ConfineMode::Off` (or an `auto` dry run that falls back), the trial copy still bounds the *relative* working directory: a command that writes to `src/lib.rs` writes the trial copy, and the diff observes it. But the child runs with the invoking user's OS authority: it can write by absolute path to the real workspace or anywhere else the user can write, open network connections, create processes, follow or create links, and leave daemons or delayed writes. None of those effects is prevented or observed by Aegis, and a write outside the trial is not in the before/after diff. Even relative writes to excluded paths are not observed because excluded paths are not in the observable tree.

An `unconfined` receipt therefore supports only the narrow claim "the trial directory's observable files changed as recorded and the policy verdict is as recorded"; it does not support "the real workspace is unchanged except for the recorded effects." Commit is refused in this mode, which limits the harm of a mistaken claim, but a dry-run receipt can still be misread. The reference test `unconfined_dry_run_is_allowed_but_clearly_marked` asserts the receipt marks `enforced: false` and `backend: "unconfined"`; it does not (and cannot) prove the absence of outside writes.

### 7.4 No remote attestation

There is no TEE, measured-boot quote, hardware-rooted key, RATS/EAT evidence, signed binary measurement, or remote verifier in this format. The receipt is a self-reported statement by the recorder. Adding a TEE or attested-recorder mode would change the trust story: a quote could bind a measured recorder/verifier binary and a key to a hardware root, and a relying party could then trust less in the host OS—but still more in the vendor's silicon, firmware, attestation service, TCB freshness, and physical security than "trustless" language suggests. TEE compromises, microarchitectural attacks, operator access and unmeasured code paths remain; hardware attestation is a different trust root, not a proof of the absence of bugs. [RESEARCH01] §5 surveys the limits. None of that exists here.

### 7.5 Coverage: what is observed and what is not

Coverage is **file effects in the observable tree** during the period between the before-manifest and the after-manifest, observed by the recorder's own scan. Specifically:

| Surface | Observed? | Notes |
|---|---|---|
| Create/modify/delete of a regular, non-excluded file under the trial workspace | Yes | Via before/after manifests and diff. |
| Content of created/modified files | Only as digests, size and optional bounded previews | The bundle does not carry the files. |
| Reads of files | No | The policy does not record read access; `sandbox_denials` may contain granted/denied events only if the backend reports them. |
| Excluded paths (`.env`, `.git`, caches, credentials, etc.) | No | They are not copied or scanned; a write to them in the trial is invisible, and an unconfined write to them in the real workspace is outside Aegis. |
| File metadata: mode, owner, ACL, xattr, mtime, setuid bits, hard-link identity | No | Not in manifests; a metadata-only change is not an effect. |
| Empty directories, directory creation/removal | No | Only files are listed. A directory created solely to hold a new file is not itself an effect. |
| Renames | Only as delete + create | Deletion is blocked by default, so a rename under the default policy is blocked. |
| Symlinks, FIFOs, sockets, devices | Snapshot refuses; no coverage | A symlink anywhere in the observable tree causes snapshot failure; it is not silently followed. |
| Network, DNS, sockets | No | Confinement may block some of it (per backend), but Aegis records no network observer and no egress proof. A confined run cannot claim "no network attempt" from the receipt alone. |
| Child/descendant processes | No complete process-tree observer | `sandbox_denials` is event-specific; no process list, no survivor check, no post-exit quiescence proof. |
| Memory, database, API, e-mail, payments, external systems | No | Out of scope. |
| Writes after the after-manifest | No | Late descendant writes, delayed jobs, or a racing external writer are invisible. |

The receipt does not contain an explicit coverage object. The policy's copy_excludes defines the observable tree and the `confinement` report describes the backend, but there is no signed field saying "files only; no network observer; no process-tree observer; no external adapters." A reader MUST derive the coverage from this specification and the policy, and MUST NOT treat a zero-effect receipt as evidence that the command did nothing. An absence of recorded effects is an absence of *observable file effects*, not an absence of effects.

### 7.6 Trial fidelity

Because the trial is a copy, the command does not see the project at its original absolute path and does not see excluded files. The copy does not preserve symlinks (refused), hard links (materialized as separate files), file modes, ownership, timestamps, ACLs, xattrs, sparse layout or empty directories. Commands that rely on those—or on `.git`, package caches, node_modules, absolute paths, running services, environment variables other than what the host/sandbox provides, or a writable home/temp—may fail or produce different effects than they would in the real workspace. Such failures appear as exit codes, effects, or output in the receipt; they are still observations of the trial, not of the real workspace. Limits (`max_workspace_files`, `max_workspace_bytes`, copy verification) are policy-visible, and the defaults exclude common caches and secrets.

The trial is also not a confidentiality boundary: a child can read every observable file copied into it (and, in an unconfined run, anything its OS credentials permit). Excluding `.env` from the copy removes it from the trial, but allowed source files can still contain secrets. The preview mechanism makes that concrete; see §9.

## 8. Verification Algorithm and Report

### 8.1 Inputs and scope

A verifier consumes a parsed `EffectBundle` and an optional expected ledger public key. The reference `verify_bundle(bundle, expected_public_key)` performs no I/O: it does not read the workspace, the ledger, the filesystem, the clock or the network. It is deterministic: the same bundle and pin produce the same report. Parsing the JSON is the caller's step (the CLI reads the file as UTF-8 text and parses it into `EffectBundle`; parse errors are reported by the CLI, not as a `qat-aegis-verify-report/1`).

The verification is layered and does **not** short-circuit: the Sijill proof, the receipt id, the tree roots, the diff, the policy hash, the policy verdict, the effect root, the three ledger-node bindings, the anchors and the commit-consistency checks are all computed and reported. A bundle is valid iff every check has `ok == true`. A failed check does not stop later checks; `issues` collects one diagnostic per failed check in the fixed order.

### 8.2 Checks

Let `nodes = bundle.proof.snapshot.nodes` (the id-keyed mirror from the parsed proof). The reference checks, in order:

| # | Check id | Pass condition (exact as coded) |
|---|---|---|
| 1 | `proof` | If a pin is supplied, `proof.verify_with_public_key(expected.trim())` succeeds (Sijill verification plus trimmed/lowercased key equality); otherwise `proof.verify()` succeeds. Failure includes an unpinned/self-consistent proof check only if Sijill verification fails; a wrong pin fails here. |
| 2 | `ledger-public-key` | `bundle.ledger.public_key == bundle.proof.ledger_public_key` (exact string equality). |
| 3 | `schemas` | `bundle.schema == "qat-aegis.bundle/1"` **and** `bundle.receipt.schema == "qat-aegis.receipt/1"`. No other schema is checked. |
| 4 | `receipt-id` | `bundle.receipt.id` is present and equals `H("qat-aegis/receipt/v1", receipt with id omitted)`. A missing id, a mismatch, or an id-computation error fails. |
| 5 | `tree-roots` | Both manifests' root hashes compute and `tree_before.root_hash() == receipt.before_root` and `tree_after.root_hash() == receipt.after_root`. |
| 6 | `effect-diff` | `diff(tree_before, tree_after)` has the same length as `receipt.effects`, and for every zipped pair `(observed, signed)` the `kind`, `path`, `before`, `after` and `bytes_changed` values are equal. `allowed`, `reasons` and previews are not part of this comparison. |
| 7 | `policy-hash` | `H("qat-aegis/policy/v1", receipt.policy) == receipt.policy_hash`. |
| 8 | `policy-verdict` | Clone `receipt.effects`, set each `allowed = false` and clear `reasons`, call `evaluate_effects(receipt.policy, &mut clone, receipt.execution)`, and require the recomputed `Decision` to equal `receipt.decision` **and** each cloned effect's `allowed`/`reasons` to equal the signed effect's `allowed`/`reasons`. This is a full policy recomputation from the signed policy, effects and execution facts. |
| 9 | `effect-root` | `H("qat-aegis/effects/v1", receipt.effects) == receipt.effect_root`. The complete effects array, including previews and verdicts, is hashed. |
| 10 | `effect-nodes` | `ledger.effect_node_ids.len() == receipt.effects.len()`; for each zero-based index and zipped effect: the node exists in `nodes`; `node.kind == patch`; `node.parents` is empty; `attributes.schema == "qat-aegis.effect/1"`; `attributes.tx_id == receipt.id` (or `""` if id absent); `attributes.index` is the JSON integer equal to index; and `attributes.effect` equals `serde_json::to_value(effect)` exactly. |
| 11 | `transaction-node` | The node at `ledger.transaction_node_id` exists in `nodes`; `kind == skill_artifact`; `attributes.schema == "qat-aegis.transaction/1"`; `attributes.receipt_id == receipt.id` (or `""`); `attributes.receipt` equals the typed `receipt` as re-serialized (including `id`); `attributes.effect_node_ids` is an array of strings equal to `ledger.effect_node_ids` in order; and `node.parents` equals `ledger.effect_node_ids` in order. |
| 12 | `decision-node` | The node at `ledger.decision_node_id` exists in `nodes`; `kind == skill_artifact`; `attributes.schema == "qat-aegis.decision/1"`; `attributes.receipt_id == receipt.id` (or `""`); `attributes.outcome` equals the serialized decision outcome (`"allow"`/`"block"`); `attributes.reasons` equals the JSON array of decision reasons; `attributes.policy_hash == receipt.policy_hash`; `attributes.commit_status` equals the serialized commit status; and `node.parents` is exactly `[ledger.transaction_node_id]`. |
| 13 | `ledger-anchors` | `ledger.proof_head == proof.snapshot.head`, `ledger.proof_head == ledger.decision_node_id`, `nodes` contains `ledger.decision_node_id`, and `nodes` contains `ledger.transaction_node_id`. |
| 14 | `commit-consistency` | The status is allowed for `(commit.requested, decision.outcome, commit.status)` per §8.3, and the status-specific field constraints there hold. |

Checks 10–12 use the `snapshot.nodes` mirror. If the proof is structurally invalid, Sijill's `proof` check fails, but these checks may still independently pass or fail; `valid` requires all checks. The verifier never modifies the bundle. The report's `checks` always contains all 14 entries in this order (the reference implementation has 14 checks, not a subset).

### 8.3 Commit-consistency rules

The allowed `(commit.requested, decision.outcome, commit.status)` combinations are exactly:

| `requested` | `outcome` | Allowed `status` values |
|---|---|---|
| `false` | `allow` | `dry_run` |
| `false` | `block` | `blocked` |
| `true` | `block` | `rolled_back` |
| `true` | `allow` | `committed`, `failed` |

Status-specific constraints:

- **`committed`**: `post_matches_after == Some(true)`; `post_root == Some(receipt.after_root)`; `files_written` equals the count of `created` + `modified` effects; `files_deleted` equals the count of `deleted` effects; `error` is `None`.
- **`failed`**: `error` is `Some(_)`. The reference verifier imposes no constraint on `files_written`, `files_deleted`, `post_root`, `post_matches_after` or whether the error text says rollback completed.
- **`dry_run`, `blocked`, `rolled_back`**: `files_written == 0`, `files_deleted == 0`, `post_root` is `None`, and `error` is `None`. The reference verifier does **not** check `post_matches_after` in these three branches; a value there is ignored.

The `commit.requested`/`decision.outcome`/`status` matrix and the committed/failed/non-committing constraints above are the whole commit-consistency check. In particular, it does not check:

- that `confinement.enforced` is true or the backend is not `unconfined` for a `committed` record;
- that `post_root` matches any manifest or the live workspace (the bundle has no post-commit manifest);
- that a `failed` record's workspace was restored;
- that `rollback` was attempted (the status `rolled_back` is generated only before apply, not after an apply error);
- that `post_matches_after` is absent in non-committed records;
- the `commit.requested` flag against any external request log.

A relying party MUST add its own constraints if it needs those properties; see §8.5.

### 8.4 What the reference verifier does not establish

Even a valid bundle with a pinned key does not establish the following. Each item is a deliberate boundary, not a bug list:

1. **The recorder was honest.** A compromised recorder/key can sign a fabricated receipt, trees and nodes. Pinning authenticates the key, not the operator's conduct.
2. **Confinement was enforced.** `confinement.enforced` is reported, not verified; `commit-consistency` does not require it. A bundle that claims `committed` with `enforced: false` can pass if all other checks pass (e.g., a hand-built receipt signed with the ledger key).
3. **The policy was authorized or valid.** The verifier does not call `AegisPolicy::validate`, does not check `receipt.policy.schema`, and does not check `tree_*.schema`. A hand-crafted policy with a bad schema, zero `max_files_changed`, or `preview_bytes` above 65536 can pass if its hash, verdict and nodes are consistent. The verifier also does not know whether the caller was permitted to choose this policy; `policy_hash` must be compared to a trusted expected value out of band.
4. **The actor or operation is who/what it claims.** `actor` is a free label; `operation.argv_sha256` is checked only if the verifier is supplied the candidate argv; `argv_count` alone is weak. There is no identity signature or pre-execution authorization.
5. **The manifests reflect real files.** The verifier recomputes hashes from the provided manifests and diff; it cannot open the workspace or files. The tree roots prove internal consistency of the bundle, not that the recorder scanned the real files.
6. **The real workspace was committed as claimed.** `post_root` is self-asserted and only compared with `after_root`; no post-commit manifest is included. A relying party must inspect the workspace or an independent post-state attestation.
7. **The proof is fresh, complete or non-equivocating.** No timestamp is checked against current time or an external source; a proof may be old; a valid prefix may omit later ledger records; the same ledger key can produce two different chains (split view) with no witness to detect it.
8. **The target of the proof is the expected ledger.** Without a pin (or an external anchor), any Ed25519 key can sign a self-consistent bundle. The mode `self-consistent` says exactly that.
9. **Tenant/context binding.** There is no tenant, deployment, ledger id, or request nonce in the receipt; the same bundle can be replayed in another conversation or presented out of context. Freshness or context must be supplied out of band.
10. **Previews are content-verifiable.** They are covered by signatures but not derivable from digests; a publisher can choose arbitrary preview strings. Treat them as claims.
11. **Completeness of effects.** The observable tree and its exclusions define what was scanned; there is no coverage object, no network/process observer and no signed claim of exhaustive observation.
12. **Policy outcome equals caller intent.** The policy blocks or allows based on the effect set; a caller may consider an `allow` undesirable, and a `block` does not mean an irreversible external action did not happen outside the trial (especially unconfined).
13. **Proof content beyond the current transaction.** The proof may include earlier ledger states; a verifier should not assume it describes only one transaction or only records the relying party expects to see.

### 8.5 Relying-party policy (recommended additions)

The reference verifier is a fixed consistency checker. A relying party SHOULD layer explicit policy on top of its report, and MUST NOT silently downgrade. Recommended checks, in approximate priority order:

1. **Pin the ledger key.** Supply `expected_public_key` from an out-of-band trust root and require `key_pinned == true`, `verification_mode == "pinned"`, and `proof` ok. Reject `self-consistent` unless the use case is explicitly forensic/internal. Pin the key per ledger/tenant; do not trust a key embedded in the bundle.
2. **Require the desired outcome and commit state.** For an "applied change" claim, require `receipt.decision.outcome == "allow"`, `receipt.commit.requested == true`, `receipt.commit.status == "committed"`, and `post_matches_after == true` (the reference verifier already requires the last for committed). A `valid` blocked or dry-run bundle is not evidence of an applied change. For a dry run, require `dry_run`/`blocked` and do not infer the workspace changed.
3. **Require confinement for commit claims.** Require `receipt.confinement.enforced == true` and a `backend` from an allowlist you trust. Treat `enforced: false` as suitable only for explicitly unconfined dry runs. Because the field is self-reported, this is only as strong as the pin and the recorder's honesty; pair it with an attested-recorder mode if the threat model requires it.
4. **Bind the policy.** Compare `policy_hash` (and/or the full policy) with an expected policy obtained out of band; require producer-side validity (`AegisPolicy::validate`) and a non-empty `allow_write`/expected limits. Check `deny_write`, `allow_delete`, `copy_excludes`, `preview_bytes` and `allow_process_create` are what you expect. The hash binds content; it does not make the policy authoritative.
5. **Bind the action.** Recompute `argv_sha256` from the expected command line (including program and all arguments); compare `argv_count`, `program`, `actor` and `workspace.path_sha256`/`label` to expected values. Do not rely on `argv_count` alone. Treat the receipt as evidence about that command, not about the agent's intent.
6. **Inspect the effect set and previews.** For high-risk operations, review the effects and reasons, not just the decision. Remember that `allow` may include modifications to files you care about; `bytes_changed` is the full after size for modifications. Treat previews as untrusted display hints; fetch and hash content from the workspace or another source if content matters.
7. **Verify the proof and freshness requirements.** Consider requiring an external anchor (SCITT/RFC 9942 receipt, RFC 3161 timestamp, Rekor, witness cosignature) and checking inclusion/consistency against a trusted root; use a maximum age or nonce policy against replay. A local Sijill chain alone does not prove freshness or non-equivocation.
8. **Require a post-state check if needed.** The bundle does not prove the live workspace. Independently verify the workspace against the after manifest or an agreed post-state digest, especially for high-assurance commits.
9. **Do not treat a `failed` receipt as proof of rollback.** Inspect the error text and workspace; require a later successful transaction or independent state attestation to establish restoration.
10. **Treat zero effects as "none observed", not "nothing happened".** Combine with confinement/egress/process coverage and a threat model that accounts for unobserved surfaces.

A verifier implementation MAY go beyond the reference checks (for example enforce policy validation, confinement for committed receipts, schema closure, or limits) as local policy, provided it reports the reference checks distinctly rather than silently changing their meaning. Any new always-on check that changes `valid` semantics would be a new version of the verification report, not an erratum to this draft.

## 9. Privacy and Redaction

### 9.1 What a bundle discloses

A bundle is plaintext JSON with no encryption or field-level redaction. Depending on policy and operator choices it can disclose:

| Data | Where | Sensitivity |
|---|---|---|
| File paths and tree structure | `effects[].path`, tree manifests, ledger labels | Reveals project layout, file names, possibly customer or personal data. |
| File content digests and sizes | `before`/`after` `FileDigest`, tree entries, effects | Confirms or allows guessing known content; links identical files across receipts; reveals sizes. |
| Bounded file previews | `effects[].preview_before`/`preview_after` when `capture_previews` | Up to `preview_bytes` (default 1024, max 65536) of raw text per affected file; can contain secrets, PII, credentials or customer data even in allowed paths. |
| Actor label | `receipt.actor` | Defaults to the OS user name; may be personal data or an internal identifier. |
| Workspace label and path hash | `receipt.workspace` | Label is the directory name; the unsalted SHA-256 of the canonical absolute path is dictionary-guessable for common paths and reveals path equality across bundles. |
| Program, argv hash/count | `receipt.operation` | Program basename is clear; arguments are not stored, but the unsalted hash of a low-entropy argument vector (passwords, tokens, account numbers, file names) can be guessed or confirmed. `argv_count` leaks shape. |
| Execution facts | `receipt.execution` | Exit code, timeout, duration, stdout/stderr byte counts and hashes; optional previews of up to `preview_bytes` per stream; `sandbox_denials` targets. |
| Output previews | `execution.stdout_preview`/`stderr_preview` | Raw leading output bytes; may contain secrets. |
| Policy globs and limits | `receipt.policy` | Reveals internal path conventions and security policy. |
| Sandbox details | `receipt.confinement` | Backend, policy id, notes; notes can contain host paths (the sample includes a QAT home path); denial strings can contain target paths. |
| Timestamps | receipt, proof, ledger nodes | Activity times, time zone inferred from wall clock. |
| Public key, proof and node history | `proof` | The proof includes the ledger's prior record prefix, which can include other transactions, labels, attributes and their previews; a bundle may reveal more than the one transaction. |
| Tree manifests | `tree_before`/`tree_after` | Full observable file inventory with digests and sizes, even for files not changed. |

The tree manifests are particularly easy to overlook: even an `allow`/dry-run receipt with zero effects discloses the entire observable file list and content digests of the workspace (unless every file is excluded or the trial copy is empty).

### 9.2 Previews are opt-in signed hints

`capture_previews` defaults to `false`; the CLI exposes `--preview`; the demo turns it on. When enabled:

- file previews are read from the real workspace (`preview_before`) and the trial (`preview_after`), up to `preview_bytes` bytes; stream previews are the leading bytes of stdout/stderr; all are stored as strings in the receipt;
- previews are covered by `effect_root`/receipt id/ledger signatures, so a party without the ledger key cannot alter them undetected;
- previews are **not** independently recomputable from the manifests or output digests; they are claims of the recorder, may not match the digest (especially `preview_before` under concurrent change), and truncated content is only a prefix plus U+2026;
- binary, NUL-containing or empty content yields no preview; the complete file content is not stored;
- the defaults cap previews at 1 KiB per file/stream and refuse `preview_bytes > 65536`, but 1 KiB is more than enough for a token, key header, personal record or customer identifier.

Previews are not a substitute for access control or encryption. A policy's name-based `copy_excludes` does not inspect content: `src/config.rs` or `docs/fixture.md` can contain credentials. If previews are needed for review, keep them to a trusted audience and a bounded lifetime; if the bundle leaves that audience, prefer `capture_previews: false` or a policy that excludes the sensitive files. Because the receipt is signed as one object, turning previews off must happen before sealing; a preview cannot be removed from a sealed receipt without changing its hash and signature.

### 9.3 Hash disclosure and linkage

File, argv, workspace-path and stdout/stderr hashes are unsalted SHA-256/BLAKE3 values. SHA-256 is not a hiding commitment: hashes of known or low-entropy inputs are confirmable by anyone with a candidate list. This is especially relevant for:

- **argv:** command lines often contain a password, token, account id or a short path; the hash is a confirmation oracle. Aegis deliberately does not store argv, but storing its hash is not the same as secrecy. Do not pass secrets as command-line arguments; prefer stdin, a secret manager or an excluded file.
- **paths:** workspace and file paths may be personal or confidential; the workspace hash is dictionary-guessable and the file paths are in clear.
- **stdout/stderr and file content:** a known document or fixed output can be confirmed from its digest; previews may disclose it directly.
- **linkage:** identical file content or argv across bundles produces identical digests; the ledger public key and proof history link transactions from the same ledger. The receipt has no tenant or random nonce.

The format has no salt, no keyed MAC, no per-receipt nonce and no selective-disclosure mechanism. A deployment needing these must treat the Aegis blob as sensitive evidence and add encryption at the storage/transport layer, or publish only an external-anchor digest (§14). Adding a salt to a digest would change the receipt id and every downstream binding; it would be a new format version, not a local configuration.

### 9.4 No redaction or selective disclosure

There is no way to produce a **valid** Aegis bundle with some fields removed, masked or replaced. The receipt id covers every receipt field; `effect_root` covers every effect including previews; the tree roots cover the full manifests; the proof's transaction node embeds the complete receipt and effect nodes embed complete effects; Sijill signatures cover the nodes. Removing or changing a signed member breaks `receipt-id`, `effect-root`, a root, a node binding or the proof. Re-signing a reduced receipt with the ledger key would create a new statement that is not the original and would not prove the omitted content; if that is acceptable, treat it as a new transaction with a new ledger append, not redaction.

Unknown JSON members are ignored and unsigned outside the policy, but they are not a redaction channel: removing a *known* field is a parse/hash failure, and adding an unsigned field conveys no evidentiary value. The standalone `.qat-proof` is not a privacy-preserving alternative: it embeds the receipt and effects inside signed node attributes, including any previews, and it includes the prior ledger prefix. A separate QAT proof-redaction projection for Sijill, where available, is outside `qat-aegis`; a redacted Sijill proof does not preserve the Aegis tree/diff/policy verification described here. Verify any such projection under its own specification and do not represent it as a valid Aegis bundle.

### 9.5 Retention, minimization and sharing guidance

- Treat `.aegis.json` and `.qat-proof` as confidential evidence unless the policy and content are known non-sensitive; store and transmit them encrypted; restrict access.
- Disable previews (`capture_previews: false`, no `--preview`) for bundles that may leave the immediate operator. Review `copy_excludes` and the observable tree; a receipt with no previews still discloses paths and digests.
- Avoid secrets in `actor`, workspace directory names, command arguments, file names and output. Do not rely on hashes to hide low-entropy secrets.
- Share the minimum necessary: a standalone proof still contains receipt and effect attributes; a bundle adds full trees. If only the fact of a signed transaction needs to be shown, an external anchor receipt over a digest may be less disclosing, but it is not a replacement for effect verification (and no anchor is implemented here).
- Define retention and deletion for the ledger, output bundles and proofs. The ledger retains nodes; deleting a bundle does not delete the ledger, and the key holder can re-export a proof. There is no cryptographic erasure or expiry in the format.
- Keep the ledger key separate from the agent and from bundle recipients; a recipient who obtains the key can forge receipts and read nothing additional, but can rewrite the history.
- Privacy laws and sector rules differ; this draft makes no legal-compliance claim. Minimization and access control are deployment responsibilities.

## 10. Interoperability and Comparison

### 10.1 SCITT (RFC 9942 and RFC 9943)

**Status.** [RFC9943] (SCITT architecture, Standards Track, June 2026) defines an architecture and message structures for making signed statements transparent through a Transparency Service (TS) operating a Verifiable Data Structure (VDS). [RFC9942] (COSE Receipts, Standards Track, June 2026) defines COSE header parameters and receipt formats for inclusion/consistency proofs. A SCITT **Signed Statement** is a COSE_Sign1 envelope over a statement payload; registration with a TS yields a **Transparency Receipt** (a COSE Receipt), and the Signed Statement with receipts embedded is a **Transparent Statement**. The TS applies a Registration Policy and appends to its VDS; relying parties verify receipts offline (with the TS key/trust root and policy) and can check inclusion/consistency proofs. Non-equivocation requires consistency proofs and monitoring/witnesses; a receipt alone does not give it. At the time of writing the SCITT WG also has profile/API work around COSE Receipts (for example a CCF ledger profile in Last Call, an MMR profile, and the SCRAPI API); none of that is implemented or required by Aegis. [RESEARCH01] §6.2–§6.4 has a detailed summary and status at access time.

**Aegis is not a SCITT profile and makes no SCITT conformance claim.** It has no COSE/CBOR envelope, no CWT claims, no TS registration, no RFC 9942 receipt, no VDS inclusion/consistency proof, no witnesses, no RFC 3161 timestamp and no media-type registration. Its proof is a single-signer BLAKE3/SHA-256 hash chain (`qat-sijill/1`), not a Merkle transparency log.

**Mapping sketch (not implemented).** If an adapter is built, the natural model is:

1. Serialize a versioned Aegis checkpoint (the bundle, a digest of the bundle, or a compact summary of `ledger_public_key`, receipt/effect roots, proof head and record count) as the statement payload; define a media type or content type and register it only if it becomes a public format.
2. Wrap it in a COSE_Sign1 Signed Statement, with `iss`/`sub` CWT claims and a content type, signed by the ledger key or a separate issuer key per the deployment. Ed25519 maps to COSE EdDSA; a JSON-only adapter would need COSE/CBOR tooling. A DSSE/in-toto envelope or a Rekor submission is a possible stepping stone for transparency tooling, but it is not a SCITT profile either.
3. Register with a TS (for example via SCRAPI) and obtain an RFC 9942 inclusion receipt; verify the receipt against a pinned TS key, VDS and registration policy. Optionally add a TSA timestamp and consistency proofs against a previously trusted root, and attach witness cosignatures where the TS/log supports them.
4. State exactly what the result proves: the Aegis statement was registered under the TS's Registration Policy and included in a VDS root; the TS did not verify the Aegis policy verdict, the recorder's honesty or the effect set. It does not prove the action was true, authorized, safe or complete, and a single inclusion receipt does not prove non-equivocation.

None of steps 1–4 exists in the current tree. Until it does, do not describe an Aegis bundle as a SCITT Signed Statement, a Transparent Statement or a SCITT-registered receipt. A SCITT receipt on a statement is not evidence that the statement is true ([RESEARCH01] §6.4).

### 10.2 AI-agent action receipt drafts

As of 2026-12-26, RFC 9942 and RFC 9943 are published Standards Track documents, but there is **no IETF WG-adopted AI-agent action-receipt profile** and no single standard for agent receipts. Several individual Internet-Drafts exist; they are not standards, not endorsed here, and their names and fields are moving. [RESEARCH01] §7.1 verifies the inventory. The main relevant drafts are:

| Draft (individual) | Unit and focus | Wire / signature / chain | What it claims, and does not | Relation to Aegis |
|---|---|---|---|---|
| [SCITT-NOA] `draft-noa-scitt-ai-agent-receipt-01` (T. Toraman, 2026-08) | One governed agent action: action, principal class, verdict, policy identity; optional COSE_Sign1 envelope for SCITT registration | JCS (RFC 8785) JSON, closed object, integers only, NFC; SHA-256 chain over the receipt payload; Ed25519; `noa.receipt/0.1` | Issuer-authenticated record that the action/principal/verdict/policy were recorded; explicitly not correctness, pre-execution authorization, downstream success, or physical effect; registration does not by itself give offline non-equivocation; policy replay out of scope | Closest in spirit. Aegis adds actual file effects, before/after manifests, deterministic policy replay and commit status, but lacks noa's identity/principal/risk/approval semantics and its JCS/closed-object discipline; not conformant |
| [SCITT-AEE] `draft-thaha-scitt-agent-execution-evidence-03` (S. Thaha, S. Shamsudeen, 2026-12) | Execution evidence for agent runs: registration, model/provider, credentials, policy packs, per-call evidence at model/tool/admission doors, assurance | Canonical CBOR (RFC 8949) or JCS; COSE_Sign1 Signed Statements; CWT claims; hash-chained Execution Receipts, epochs, bundles; AIAL assurance | Ambitious identity/config/assurance/evidence profile; registries and authorities out of scope; individual draft; no accreditation | Far broader than Aegis; Aegis might be one tool-door evidence item inside such a system, but shares none of its identity/config/assurance machinery |
| [SCITT-AIR] `draft-emirdag-scitt-ai-agent-execution-01` (P. Emirdag, D. Feichtinger, 2026-10) | Material actions (payment, trade, contract, regulated data) with an independent Evidence Custodian | P-256 COSE_Sign1 AIR payload; SHA-256 hash chain; HSM keys; redaction receipts; Evidence Receipt (not yet an RFC 9942 COSE Receipt) | Post-execution evidence held by an independent custodian; if issuer and custodian are the same entity, tamper-evidence guarantees are void; does not establish accuracy; collusion breaks; no non-equivocation proof yet | Aegis has no independent custodian, no P-256/HSM suite and no material-action taxonomy; its single local ledger key is exactly the independence problem this draft names |
| [SCITT-ACR] `draft-romo-scitt-agentic-commerce-receipts-01` (J. E. Romo Sanchez, 2026-12) | Agentic commerce receipts linking authority, action, model, payment and outcome, with stream sequencing | Deterministic CBOR claim set; COSE_Sign1 envelopes; multi-foundation signatures (ML-DSA-65 + SLH-DSA + Ed25519 in the default suite, all must verify); SCITT Signed Statement primary envelope; AP2/x402 bindings | Prioritises post-quantum signature diversity, commerce bindings and typed verification outcomes; individual draft; no model-behaviour proof | Shows the likely post-quantum/SCITT direction; Aegis has none of its multi-foundation signatures, commerce bindings or COSE layer |

Other drafts in the same space (for example `draft-sharif-agent-audit-trail`, `draft-mih-scitt-agent-action-capsule`, `draft-sahu-agent-action-receipts`, `draft-zambo-aer1`, and the x402 receipt drafts) occupy adjacent slots; see [RESEARCH01] §7.1 and [SCITT-ACR] for a current list. This draft does not endorse or claim conformance to any of them. The practical conclusion is that "agent receipt" is a crowded pre-standard area: implementers should contribute comparisons and adapters rather than present a private format as the standard, and should expect names and fields to change.

**What Aegis contributes to that discussion.** Aegis's distinctive material is not a new receipt envelope: it is the *effect* layer—materialized trial copy, before/after manifests, deterministic diff, re-computable policy verdict, and a commit record with explicit statuses. Its weak points relative to the drafts are equally clear: no authenticated identity, no principal/risk/approval class, no pre-execution authorization, no JCS/closed-schema discipline, no COSE/SCITT envelope, no independent custodian or transparency anchor, no post-quantum signatures and no coverage declaration. A future profile could export an Aegis effect record into one of these envelopes after re-canonicalizing and re-signing; that adapter is not in this tree.

### 10.3 NoA mapping sketch (`noa.receipt/0.1`)

"NoA" in this draft means the individual SCITT profile [SCITT-NOA], not any IETF working-group position. The following is a **design sketch, not a conformance claim**. No adapter, no `qat-noa/0.1` output and no conformance vectors exist here. A real adapter would have to re-serialize with a JCS library, recompute a SHA-256 chain over the noa payload, and re-sign; Aegis's canonical bytes and Sijill signatures do not transfer.

| Aegis concept | `noa.receipt/0.1` member | Gap / adapter note |
|---|---|---|
| — | `spec: "noa.receipt/0.1"` | New constant; an export profile, not an Aegis field. |
| `receipt.id` (64-hex) | `id` (≤128 code points) | Fits, but the namespaces differ; a new id may be needed. |
| `receipt.created_at_us` | `ts` (RFC 3339) | Convert microseconds to RFC 3339; host clock in both. |
| ledger identity (not explicit), workspace/actor | `scope.chain`, `scope.tenant` | Aegis has no tenant; a per-stream export id would be new. |
| `receipt.actor` | `agent.id` | Aegis `actor` is a free label, not an authenticated agent identity; noa also requires `agent.principal` and a principal class. Major gap. |
| `receipt.policy.id` / `policy_hash` | `governance.ruleId`, `governance.compliance.policyHash` | Aegis policy hash is SHA-256 over QAT canonical JSON; noa expects `sha256:<hex>` and defines its own compliance hashes. Adapter-defined; not automatically conformant. |
| `receipt.operation` (program/argv hash/count) | `action.id`, `action.canonical`, `action.paramsHash` | Aegis's argv hash covers the full command array with a domain; noa's `paramsHash` is a per-producer commitment and not comparable across producers. No direct mapping. |
| `receipt.decision.outcome` + `receipt.commit.status` | `governance.verdict` (`ALLOWED`/`BLOCKED`/`DEFERRED`/`EXECUTED`/`FAILED`/`ROLLED_BACK`/`SIMULATED`) | Not 1:1. Aegis `rolled_back` means commit was blocked before apply, not applied-and-reversed; Aegis `failed` may have residue. Mapping must be conservative and documented; noa's pre-execution authorization and operation outcome claims are absent in Aegis. |
| `receipt.commit.requested` / status | `action.reversible`, `action.rollbackRef`, `governance.sandboxed` | Aegis has no rollback reference and does not prove reversibility; `sandboxed` should be set only from a careful reading of `confinement.enforced`, and noa's simulation markers have no Aegis equivalent. |
| `receipt.confinement` | `governance.sandboxed` / `governance.mode` | Aegis reports a sandbox backend; noa's governance mode is a different lifecycle concept. Not a field mapping. |
| previews, tree paths, digests | noa prohibits raw prompts/tool arguments/secrets; hashes are "sha256:" commitments | An export MUST omit previews and content; a receipt carrying previews cannot simply be stripped without breaking its hashes. Use a separate minimal export, not the Aegis receipt. |
| Sijill record chain | `chain.prevHash`/`chain.hash` over the JCS payload | Must be recomputed with SHA-256 over the noa payload; Aegis's BLAKE3 chain is not the noa chain. |
| Sijill Ed25519 signature over BLAKE3 digest (hex) | `sig.alg: "ed25519"`, `sig.kid`, `sig.value` (base64 over the noa hash input) | Must be re-signed; canonical base64, not hex; key id may be derived from the key or supplied. |
| JSON/Sijill envelope | optional COSE_Sign1 with `iss`/`sub` | Aegis has no COSE/CBOR; an envelope adapter is needed for SCITT registration. |

A safe near-term artifact would be a clearly named projection (for example a future `qat-noa/0.1` export) with tests against the revision it targets, or a QAT-native profile that mirrors the fields but owns its schema. It MUST NOT call itself `noa.receipt/0.1` or claim conformance until every MUST/MUST-NOT and test vector passes, and MUST pin the draft revision it tracks.

### 10.4 AP2, x402, ACP and payment evidence

[AP2] (Agent Payments Protocol, v0.2, now under the FIDO Alliance), [X402] (HTTP 402 stablecoin payments) and ACP (Agentic Commerce Protocol, a checkout/Shared Payment Token specification) address authorization and settlement of payments, not general file-effect evidence. They can produce mandates, payment receipts, transaction ids, settlement responses or PSP confirmations. None of those proves that an agent's overall action was correct or complete, and none is a general agent action-receipt standard. Aegis has no payment field, no evidence-attachment envelope and no link to a mandate or settlement; an `argv_sha256` for a command that happens to call a paid API is not payment evidence. A future design could carry payment evidence as a separate typed attachment whose digest is bound into a receipt (and verified by the payment protocol's own trust root), but that is not this format. Do not present an Aegis bundle as proof of payment, authorization or settlement. x402 itself is an HTTP payment scheme; separate x402 "receipt" drafts are individual drafts and not part of its core standard. [RESEARCH01] §7.6 has details and examples.

### 10.5 Other adjacent formats

- **in-toto / SLSA / Sigstore:** build provenance for artifacts, not runtime action evidence. Aegis could be wrapped in a DSSE/in-toto Statement with a custom predicate as an evidence pack, or anchored via Rekor; that is future work and not a claim of SLSA level or runtime honesty.
- **C2PA:** media provenance and content bindings; not an agent action receipt. Aegis could reference a C2PA manifest digest as an attachment in a future evidence pack; it does not validate media.
- **RATS / EAT / TEEs:** remote attestation evidence could strengthen the recorder's claim in a future mode; §7.4 and §14. None is present.
- **VC / SD-JWT / BBS:** credential and selective-disclosure formats; not used here. Aegis has no selective disclosure and is not a VC.
- **RFC 8785 JCS:** see §4.2; Aegis is not JCS-conformant as a general canonicalizer and no JCS library should be assumed to reproduce arbitrary Aegis bytes.

## 11. Conformance Vectors

### 11.1 Implementation under test and environment

These vectors describe the **reference implementation** in the `feat/aegis-omega` tree of QAT v2.5.0 on 2026-12-26: the uncommitted `crates/qat-aegis` crate (source listed in §15) and the existing `qat-ledger`/Sijill layer. The checked-in demo bundles in `dist/aegis-demo-run3/` were produced by the `qat aegis demo` command with the demo policy (the built-in default policy with `capture_previews: true`) and actor `qat-demo` on a Windows host whose sandbox reported `backend: "windows-appcontainer-job"`, `enforced: true`. The receipts therefore contain Windows-specific confinement notes and a Windows command line; **offline verification of these files is platform-independent**. Their fixed timestamps, signatures and hashes make them vectors, not a live ledger.

Test run on the drafting host (2026-12-26):

```
cargo test -p qat-aegis --tests
  unittests src/lib.rs:            19 passed; 0 failed
  unittests src/bin/aegis-fixture:  0 passed; 0 failed
  tests/aegis_run.rs:              12 passed; 0 failed
```

The integration suite took about 47 seconds on that host. The checks below were also reproduced with the reference CLI `qat aegis verify` and (for the standalone proof) `qat proof verify`. A separate small Python implementation of §4, independent of the Rust code and of any JCS library, recomputed the receipt id, policy hash, effect root, both tree roots and the argv hash, and matched the recorded values for all of those fields in §11.2–§11.5. That script is not part of the repository; it is evidence that the SHA-256 fields are reproducible from this prose, not an independent verifier of the signature, policy and ledger logic.

The demo files are checked in under `dist/aegis-demo-run3/`; the browser-verifier copy at `docs/wasm/sample.aegis.json` is the same allowed bundle (informative; the browser verifier is not used for the vectors here). The receipt data is also visible inside the standalone `.qat-proof` files.

### 11.2 Vector A1 — allowed, committed transaction (`allowed.aegis.json`)

Files: [allowed.aegis.json](../../dist/aegis-demo-run3/allowed.aegis.json) (34,336 bytes), [allowed.qat-proof](../../dist/aegis-demo-run3/allowed.qat-proof) (25,301 bytes).

Bundle and receipt:

| Item | Value |
|---|---|
| `schema` (bundle) | `qat-aegis.bundle/1` |
| `receipt.schema` | `qat-aegis.receipt/1` |
| `receipt.id` | `588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf` |
| `receipt.actor` | `qat-demo` |
| `receipt.created_at_us` | `1798332605004899` |
| `receipt.policy.id` / `schema` | `qat-aegis/default` / `qat-aegis.policy/1` |
| `receipt.policy.capture_previews` | `true` |
| `receipt.policy_hash` | `81c848d6cfc800c918180204bec2e396f32a39a99f1996d1a84954ba9c13abbf` |
| `receipt.operation.program` / `argv_count` | `cmd.exe` / `3` |
| `receipt.operation.argv_sha256` | `e332600a83fe3a2e3e57845fbe9ea038f73ef381a5d74e8f734f5aec5a0a9545` |
| `receipt.workspace.label` | `workspace` |
| `receipt.workspace.path_sha256` | `3b89cb8fedde89d07e027b307530b89e3ab287887f749f752ee22d78b2ad9fe7` |
| `receipt.before_root` | `aba270072bc11cd35d4bdbec2393b48663cd42e396be19167290d4ecd2788690` |
| `receipt.after_root` | `92401596ffab660f08b8990953b3a580e8ec3ea53beb7c491da4bbbf5a6e807b` |
| `receipt.effect_root` | `7c5c096e7dca77b6c03cc5d122a3cb9d0dae7c528807f5203567bc314348d55b` |
| `receipt.decision` | `{"outcome":"allow","reasons":[]}` |
| `receipt.commit` | `{"requested":true,"status":"committed","files_written":2,"files_deleted":0,"post_root":"92401596ffab660f08b8990953b3a580e8ec3ea53beb7c491da4bbbf5a6e807b","post_matches_after":true}` |
| `receipt.confinement` | backend `windows-appcontainer-job`; `enforced: true`; `denial_reporting: false`; `policy_id: f5b1079085ffd1017d687bda296223c00348e6daa129c38c27095bb7fa96ab06`; six notes (see the file) |
| `receipt.execution` | exit `0`; `timed_out: false`; `duration_ms: 40`; stdout/stderr SHA-256 `e3b0c442…b855`; both byte counts `0`; no previews; `sandbox_denials: []` |
| `tree_before` | 4 files, 110 bytes |
| `tree_after` | 5 files, 158 bytes |
| Effects | 2 (table below) |

Effects, in array order:

| # | Kind | Path | Before digest | After digest | `bytes_changed` | `allowed` | `reasons` |
|---|---|---|---|---|---|---|---|
| 0 | `created` | `docs/new.md` | `null` | SHA-256 `d43de0df3d0f847fe71a64ecf97195353652007f204462c5303bbab243279c0b`; BLAKE3 `52e3d19f903a1f355a7762cb5d1b3984a716fac61dc3d8657ebc041b25816a76`; 21 bytes | 21 | `true` | `[]` |
| 1 | `modified` | `src/lib.rs` | SHA-256 `039fbcec96985c10017e474fb7369cd56387158fdb896cb3f597f311b9cb3bd7`; BLAKE3 `68e95d2faa1239316a100f01db61a37940f78aa62ac5c615c6b8f481b76c05d5`; 30 bytes | SHA-256 `8e5533f25c1c8350fcb10295f749b85c6a5e8e7808fd45a2ad64d710a4449621`; BLAKE3 `17d5bbef771d7a4ed71e26c9fabf020020a3154a51b8b12020dd663f0a6ac262`; 57 bytes | 57 | `true` | `[]` |

Previews (signed display hints; `capture_previews: true`): effect 0 has `preview_after` `"# New evidence note\r\n"`; effect 1 has `preview_before` starting `"pub fn answer() -> u32 { 41 }\n"` and `preview_after` with the same prefix plus `// aegis-effect: allowed \r\n`. The before/after bytes shown in the sample's previews are not recoverable from the tree hashes; they are included in `effect_root` and the receipt id.

Ledger and proof:

| Item | Value |
|---|---|
| Ledger public key | `cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373` |
| `ledger.effect_node_ids[0]` | `533117f079c85acc95e98c7c63930a1d98211f9c257df95d20147e0553200a3a` |
| `ledger.effect_node_ids[1]` | `23b8bd4b252bfa920aae99b296755448ec8f3ac030c1482b022b6d302ab4038f` |
| `ledger.transaction_node_id` | `a48acdb24d89ca489c2a37beb0ac5e3e4cd51465a2309e7da2a0443ad7731537` |
| `ledger.decision_node_id` / `proof.snapshot.head` | `706991ecdb53b51395ac1372cd085da151bb6278097839df4b6db25ce8862c89` |
| `ledger.proof_head` | same as the decision node id |
| Proof format | `qat-sijill/1` |
| Proof `issued_at_us` / `snapshot.as_of_us` | `1798332605156114` / `1798332605154661` |
| Proof records | 4 nodes (2 × effect `patch`, 1 × transaction `skill_artifact`, 1 × decision `skill_artifact`), 0 edges |
| Proof `bundle_hash` | `1e3cb5f2abda96f0337e5d4cb9b478f9a21f65f30d3fa6751a4b33c25e9a6a54` |
| Proof `signature` | `f925055bcf24da9709bb86ecef3043332c4c0ad8f1a4fabf14b55a4913060c4380cfab81774b095f8297d1bd900a19c239d7ccdbaee4c55e3ed7900354440d06` |

Expected verification: `valid: true`; all 14 checks ok; `issues: []`; with no pin, `verification_mode: "self-consistent"`, `key_pinned: false`; with `--public-key cecd31d7…d373`, `verification_mode: "pinned"`, `key_pinned: true`; with any different expected key, `valid: false` with only `proof` failing; CLI exit 0 for the first two, exit 1 for the wrong pin. `qat proof verify allowed.qat-proof` reports `ok: true`, 4 records, the same key/head, `key_pinned: false`. The proof's last record is the decision node, so the proof head equals the decision id.

### 11.3 Vector A2 — blocked, rolled-back transaction (`blocked.aegis.json`)

Files: [blocked.aegis.json](../../dist/aegis-demo-run3/blocked.aegis.json) (55,303 bytes), [blocked.qat-proof](../../dist/aegis-demo-run3/blocked.qat-proof) (45,695 bytes). This is the second transaction in the same demo ledger; its proof has **7** records because it includes the four records of the allowed transaction followed by the blocked effect node, transaction node and decision node.

| Item | Value |
|---|---|
| `receipt.id` | `c5f31c5e2b8cbf43be203f78da022a4805a782fdb024081eaa8e34469d9280d8` |
| `receipt.created_at_us` | `1798332605182142` |
| `policy_hash` | `81c848d6cfc800c918180204bec2e396f32a39a99f1996d1a84954ba9c13abbf` (same policy as A1) |
| `before_root` | `92401596ffab660f08b8990953b3a580e8ec3ea53beb7c491da4bbbf5a6e807b` (the after root of A1) |
| `after_root` | `c9d2b7220ccb71aa65a5c087f500a26c42713aa624cb7d011418f814b4613186` |
| `effect_root` | `45fbefd2ddc18716c3a3a099e608f4c09434d343000e5fe1ef2fcdb20b320af1` |
| Effects | 1: `modified` `Cargo.toml`, before SHA-256 `5dab980f02dcefd21b3b2e807020bd376be40c6f9c13bfe4127bbb7553908a27` (BLAKE3 `ef32005d09bc6e81bb2a9eddf9cc132e3fafab16d2425da4e0009e1fa973aba0`, 48 bytes), after SHA-256 `2ddeb0f2ed9eb97c3276f4d016e1c270588879e7fb2e430550fee720227efa19` (BLAKE3 `037bd0c037592d319a2381452a9ea5014bc31f94cd73a0b126eec14df8903776`, 58 bytes), `bytes_changed: 58`, `allowed: false`, `reasons: ["write_not_allowed"]` |
| `decision` | `{"outcome":"block","reasons":["write_not_allowed"]}` |
| `commit` | `{"requested":true,"status":"rolled_back","files_written":0,"files_deleted":0}` |
| `confinement` | backend `windows-appcontainer-job`; `enforced: true`; `denial_reporting: false`; `policy_id: f14a1fb899b36650ea448a15c0361dd62ea41ccb6710c74211d48b65cce363e3` |
| `execution` | exit `0`; `timed_out: false`; `duration_ms: 40`; both streams empty; `sandbox_denials: []` |
| Trees | before 5 files / 158 bytes; after 5 files / 168 bytes |
| `ledger.effect_node_ids[0]` | `b2abfad0bd12900b7a9294b1bf1f875c43b6188d3ed03f602491767cff8188d2` |
| `ledger.transaction_node_id` | `247b02768ef61bf00380dec00f8ab003ba639ee887571865722ca10ebdd8e2e9` |
| `ledger.decision_node_id` / proof head | `f7b5a262c8fd0ec6f908ffb995216c12ba130bc335d13073bad03e87a75ebbbd` |
| Key | `cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373` (same ledger as A1) |
| Proof `issued_at_us` / `as_of_us` | `1798332605289192` / `1798332605287691` |
| Proof `bundle_hash` | `7a38bd27dce0d56acc63c54fc4b5ab44da9ad23f692387cd692b7e1471d22b75` |
| Proof `signature` | `a29a94b3e7a5f1bcc03e28d4a4e27f4ce1d3edea60c2942eac519e42cea458c483adb2f19a0f8292ab96505e582d7f4b7dfbe2b33bd8f84763094835d1ed5d0b` |

Expected verification: `valid: true`; all 14 checks ok; `issues: []`; `verification_mode: "self-consistent"` without a pin; CLI exit 0. The transaction was **blocked**, so the real workspace was not modified: `rolled_back` here means commit was requested and refused before apply, and the counts/post fields are absent/zero. A valid report for A2 is not an approval. The effect node label is `aegis effect modify Cargo.toml`; transaction label `aegis transaction c5f31c5e2b8c · 1 effect(s) · BLOCK`; decision label `aegis decision BLOCK · rolled-back`. The proof head is the blocked decision node; the allowed transaction's decision node is an earlier record, not the head.

### 11.4 Verification results and negative vectors

All commands below were run with the reference CLI on the drafting host; `qat` is `target/debug/qat.exe` on Windows. The reports are `qat-aegis-verify-report/1` with 14 checks.

| Case | Mutation / input | `valid` | Failed check ids | CLI exit |
|---|---|---|---|---|
| A1 unpinned | none | `true` | — (14/14 ok) | 0 |
| A1 pinned | `--public-key cecd31d7…d373` | `true` | — | 0 |
| A1 wrong pin | any other key (tested `00` × 32) | `false` | `proof` | 1 |
| A2 unpinned | none | `true` | — | 0 |
| A1 commit count | `receipt.commit.files_written += 1` | `false` | `receipt-id`, `transaction-node`, `commit-consistency` | 1 |
| A1 effect verdict | `receipt.effects[0].allowed = false` | `false` | `receipt-id`, `policy-verdict`, `effect-root`, `effect-nodes`, `transaction-node` | 1 |
| A1 policy grant | append `"**"` to `receipt.policy.allow_write` | `false` | `receipt-id`, `policy-hash`, `transaction-node` | 1 |
| A1 after-tree digest | set the last `tree_after.files[].sha256` to `00` × 32 | `false` | `tree-roots`, `effect-diff` | 1 |
| A1 proof label | change the transaction node's `label` in `proof.snapshot.nodes` | `false` | `proof` | 1 |

The ad hoc mutations above were made to copies of A1 and verified with the reference verifier on 2026-12-26; the checked-in test `tampering_with_receipt_or_proof_is_detected` covers the receipt-commit, effect-verdict, policy and after-tree classes (asserting `!valid`) and a proof-node label change. The exact failed-check sets are stable for the reference check order in §8.2, but implementations should treat `valid` and the report schema as the conformance surface, not the free-text `detail` strings. Note that changing only `preview_before`/`preview_after` also changes `receipt-id`, `effect-root`, `effect-nodes` and `transaction-node`; no preview tamper test is in the checked-in suite.

Parsing semantics were checked on the same date with further mutations of A1: removing the `before` member of the created effect, setting an optional preview member to `null`, adding an unknown top-level member, or adding an unknown member inside the receipt each still produced a valid report with 14/14 checks (the typed serialization and hashes were unchanged). Adding an unknown member inside `receipt.policy` was rejected by the CLI as a parse error (`unknown field`, expected members listed) with no report. Adding an extra member to the transaction node's embedded `receipt` attribute in the proof mirror failed `proof` and `transaction-node` (the proof failed because the mirror was edited without re-signing). These are ad hoc checks, not checked-in tests; they support the parsing statements in §3.1.

The standalone proof is a necessary but not sufficient object: `qat proof verify allowed.qat-proof` reports `ok: true`, 4 records, key/head as in §11.2 and a trust warning that no public key was pinned; `qat proof verify` on `blocked.qat-proof` similarly passes with 7 records. Neither command recomputes tree roots, the diff or commit consistency because the proof does not carry the tree manifests.

### 11.5 Hash and canonicalization vectors

| Vector | Input | Expected |
|---|---|---|
| SHA-256 | `"abc"` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| BLAKE3 | `"abc"` | `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85` |
| SHA-256 | empty byte string | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Canonical JSON | `{"z":1,"a":{"y":[3,{"b":2,"a":1}],"x":"line\nbreak"}}` | `{"a":{"x":"line\nbreak","y":[3,{"a":1,"b":2}]},"z":1}` |
| Argv canonical JSON (A1) | `["cmd.exe","/C","echo // aegis-effect: allowed>>src\\lib.rs & echo # New evidence note>docs\\new.md"]` | Same UTF-8 bytes; `H("qat-aegis/argv/v1", argv)` = `e332600a83fe3a2e3e57845fbe9ea038f73ef381a5d74e8f734f5aec5a0a9545` |
| Default policy hash | The `AegisPolicy::default()` object (capture_previews false) | `a418da9eb3b4815d42794d814c0aef3ba143b38f435fef01f0d742621d9eeeeb` |
| Sample policy hash | Default with `capture_previews: true` | `81c848d6cfc800c918180204bec2e396f32a39a99f1996d1a84954ba9c13abbf` |
| Receipt id (A1) | Canonical receipt without `id` (3,731 UTF-8 bytes for A1; the exact 3,731-byte preimage is deterministic from the checked-in receipt) | `588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf` |
| Tree root (A1) | `tree_before` / `tree_after` | `aba27007…d2788690` / `92401596…5a6e807b` (full values in §11.2) |

The domain-separated values are computed exactly as §4.3: `SHA-256(domain || 0x0A || canonical_json)`. The receipt id is over the receipt **without** `id`; the effect root is over the final effects **with** previews and verdicts. The default and sample policy hashes differ because `capture_previews` is part of the signed policy. A JCS implementation may reproduce these specific values because the member names are ASCII and the values are safe-range integers, but that is an observation (§4.2), not a JCS conformance test; no JCS library was used for the vectors.

### 11.6 Checked-in test suite

`crates/qat-aegis/tests/aegis_run.rs` — 12 integration tests (all passed on the drafting host):

| Test | What it demonstrates |
|---|---|
| `allowed_transaction_commits_and_verifies_offline` | Allowed run with commit; workspace changes; secret `.env` not copied/committed; receipts/effects/previews; valid pinned and self-consistent reports; standalone Sijill proof verifies; wrong pin rejected. |
| `blocked_effect_rolls_back_everything` | Default policy blocks a write to `Cargo.toml`; dry-run `blocked`; no real writes; valid bundle. |
| `blocked_transaction_with_commit_request_is_rolled_back` | Commit requested + `block` gives `rolled_back`; no real writes; valid bundle. |
| `dry_run_leaves_workspace_untouched` | Allowed, commit not requested gives `dry_run`; workspace unchanged. |
| `deletion_is_blocked_by_default_and_allowed_only_when_granted` | Delete blocked by default (`delete_not_allowed`); allowed only with `allow_delete: true`; commit then deletes; valid bundles. |
| `command_failure_blocks_commit_and_keeps_original` | Exit 3 + commit requested: `command_exited_nonzero`, `rolled_back`, original preserved. |
| `timeout_blocks_commit_and_is_recorded` | Timeout: `timed_out`, `execution_timed_out`, `rolled_back`, valid. |
| `tampering_with_receipt_or_proof_is_detected` | Commit-count, effect-verdict, policy, after-tree and proof-label mutations all rejected. |
| `confined_run_enforces_effects_inside_trial_when_backend_is_available` | A confined child tries to write an outside temp file; if the backend reports `enforced`, the file must not exist; if not enforced, the receipt must say `unconfined` (skips when no backend). |
| `confined_allowed_run_commits_and_records_backend` | `ConfineMode::Required` allowed run commits; `enforced` true; valid. |
| `commit_is_refused_when_confinement_is_explicitly_disabled` | `commit: true` + `confine: Off` errors with "commit requires OS confinement"; workspace unchanged, no receipt produced. |
| `unconfined_dry_run_is_allowed_but_clearly_marked` | `Off` dry run allowed; receipt records `unconfined`/`enforced: false`; valid. |

Unit tests (19) in `crates/qat-aegis/src/`: `receipt.rs` (6: allowed effect; outside allowlist reason; deny-overrides-wide-grant; deletion requires grant; global limits + nonzero exit reason ordering; receipt id changes with decision), `snapshot.rs` (4: exclusions/stable roots; sorted create/modify/delete diff; copy excludes/exact bytes; symlink refusal), `policy.rs` (4: defaults/allowlist; unknown fields refused; hash stability/sensitivity; absolute/parent patterns refused), `glob.rs` (5: single-segment `*`/`?`; `**`; extension/dotfile; Windows separators; empty segments). The scoped defaults are tested; e.g. `snapshot_skips_secrets_and_git_and_roots_are_stable` asserts `.env` and `.git/config` are excluded while `src/lib.rs` and `README.md` are present.

Not covered by the checked-in tests (and therefore not claimed as verified): crash/kill injection at each commit step, disk-full or locked-file commit failures, rollback-failure residue, concurrent writers and TOCTOU races, preview secret canaries, excluded-path/outside-trial hidden effects in unconfined mode, process-tree survivors, network attempts and denials, symlink/junction/hard-link races inside the trial, non-ASCII/case-collision/long-path cases, large workspaces at the limits, malformed-JSON and resource-exhaustion inputs to the CLI, cross-platform canonicalization, an independent verifier (the Python recomputation above covered SHA-256 fields only), and any JCS implementation. The red-team exercise and the browser verifier are separate work items in this tree; their results are not part of these vectors unless checked in and referenced by revision.

### 11.7 Reproducing an independent verifier

A conforming independent verifier can be built from §4 and §8 without the Rust crate:

1. Parse the bundle as JSON into typed values; reject BOM/invalid UTF-8/trailing data/missing required fields/duplicate struct fields/unknown enum variants. (In a schema-aware implementation, reject unknown policy members; for the reference report, other unknown members are ignored.)
2. Canonicalize per §4.1 and recompute `receipt.id` (omit `id`), `effect_root`, both tree roots, `policy_hash`, and `argv_sha256`; compare exact lowercase hex.
3. Verify the `qat-sijill/1` proof per [SIJILL], with or without a pinned key; compare `ledger.public_key`.
4. Recompute `diff(tree_before, tree_after)` and compare kind/path/before/after/bytes_changed to `receipt.effects`.
5. Recompute the policy verdict from `receipt.policy`, `receipt.effects` and `receipt.execution`; compare the decision and per-effect `allowed`/`reasons`.
6. Check the effect/transaction/decision node attributes and parents against `receipt` and `ledger`; check the anchors; check commit consistency per §8.3.
7. Emit a report with the same check ids and semantics; do not let `detail` text or report ordering differences change conformance. The reference check order is §8.2; `valid` is all checks true.

An independent implementation SHOULD publish its own vectors and differential results. The values in §11.2–§11.5 are sufficient to catch most canonicalization, domain, ordering and binding mistakes; the negative vectors test that failures localize rather than silently pass. Using QAT's canonicalizer for a JCS-defined payload is explicitly wrong (§4.2).

## 12. Security Considerations

### 12.1 The security root is one local signing key

Aegis inherits the Sijill trust model: one Ed25519 key signs every ledger record and the exported proof. The key lives in QAT home by default, on the same host and often under the same user as the agent and the workspace. There is no HSM requirement, key identifier, key rotation, revocation, threshold, independent custodian or key transparency. Anyone who can read the key can construct a complete, self-consistent history for arbitrary trees, effects, policies, verdicts and commit statuses and can sign a bundle that passes every reference check, including a pinned-key check if the pinned key is that compromised key. Verification cannot distinguish this from a genuine transaction.

Mitigations are deployment measures: keep the signing key outside the agent's reach (separate OS user, hardware key/HSM or external signer), pin the public key out of band, rotate keys on a defined schedule with a published key history, monitor ledger heads and externally anchor them, and treat a key compromise as a full historical rewrite until an independent record proves otherwise. Do not claim non-repudiation for a ledger whose key is readable by the party being recorded. A signed receipt proves possession of the key and integrity of the signed bytes—not honesty.

### 12.2 Self-consistent versus pinned is the most important verifier decision

Without a pin, `verify_bundle` accepts any self-consistent bundle signed by its embedded key. An attacker can generate a new Ed25519 key, build a matching `qat-sijill/1` chain, embed the key and sign an entirely fictional allowed/committed transaction. The `ledger-public-key` check only ensures internal agreement. A relying party that treats `valid: true` without a pin as authentication is trusting whoever supplied the bundle. Use `--public-key`/`expected_public_key` with a key obtained through a separate trusted channel, and distinguish `pinned` from `self-consistent` in the report. Pinning still does not establish the operator's honesty or the key's ownership; it authenticates the key fingerprint relative to the caller's trust root.

### 12.3 Confinement is reported, not attested—and not enforced by the verifier

The reference engine refuses to commit without a `qat-sandbox` backend, refuses `Off` for commit, forces `required` when commit is requested, and records the backend's `enforced` value. That is a producer-side control. The reference **verifier** does not require `confinement.enforced == true` (or a non-`unconfined` backend) for a `committed` receipt. A hand-built receipt with a valid ledger signature, `committed` status, matching after root and `enforced: false` can pass all 14 checks. An honest producer will not normally emit that combination, but verifiers and relying parties must not treat the reference report as enforcing the producer's runtime gate. Require `enforced` and an allowlisted backend as local policy for commit claims (§8.5).

Even when `enforced` is true, it is a claim in the signed receipt. A compromised recorder can lie; a backend bug or misconfiguration can enforce less than its notes suggest; `denial_reporting: false` means per-operation denials are absent. There is no remote attestation, no measured binary, no TEE quote. The trial can also be unconfined in `auto` dry runs by design; an unconfined child has the invoking user's authority and can write outside the trial, create processes, use the network and leave background work. Only the trial copy limits relative writes. Commit is refused for that mode, but dry-run receipts must not be read as "no outside effects".

### 12.4 Coverage and completeness are not proven

The receipt observes regular files in the copied, policy-observable tree between two scans. It does not observe network, processes, memory, databases, APIs, e-mail, payments, metadata, excluded paths, symlinks, writes after the after-scan, or writes outside the trial. The proof may contain any earlier ledger prefix and says nothing about records after its head or about unrecorded transactions. There is no signed coverage declaration and no witness. Therefore:

- a zero-effect receipt does not mean the command did nothing;
- an `allow` decision does not mean the policy captured all consequences;
- a blocked transaction does not prove that an unconfined or externally acting process made no real-world change;
- a chain with no gaps proves consistency of the records present, not completeness of the ledger or of the agent's actions;
- a single key's chain cannot detect split views; an operator can show different histories to different parties.

Treat Aegis as a seatbelt/evidence layer for the mediated command run, not as a sandbox for arbitrary code and not as a complete audit trail. Add observers, coverage declarations, egress/process controls and a transparency anchor if those claims are needed.

### 12.5 Commit and rollback are not atomic, and TOCTOU is real

The detailed limits are in §6.5–§6.8. Security-relevant consequences:

- **Concurrent writers.** Preconditions are checked, then backups are made, then files are replaced. There is no lock. A writer that changes a target after the precondition check can be overwritten; a change to another observable file can make `post_matches_after` false, in which case the engine still records `committed` and the reference verifier rejects `commit-consistency`. A change after the post-scan is not detected at all. A relying party cannot infer the live workspace from the bundle.
- **Crash/power loss.** There is no intent journal, fsync, rename ordering, directory fsync or startup recovery. A crash can leave some effects applied, backups temporary, ledger nodes appended without a bundle, or a bundle without a successful commit. The receipt may be absent or may say `failed`; rollback only runs for detected in-process errors.
- **Rollback residue.** A `failed` record may mean the rollback completed or that it was incomplete (the error text says which); the verifier only requires that an error exists. File modes, ownership, ACLs, xattrs and timestamps are not restored; descendant or external writes are not undone. Backups are plain copies and may fail. Do not treat `failed` as proof of clean state.
- **Per-file, not per-transaction.** Individual renames may be atomic on a supported filesystem with no open handles; the multi-file set is not atomically swapped and readers can see partial states. The fallback for replacement on platforms where rename-over-existing fails removes the destination before retrying. Windows open handles can cause failures; no lock-breaking is attempted.
- **`rolled_back` is not "reversed".** It means commit was requested and blocked before apply. If commit was attempted and failed, status is `failed`. The decision node label and `CommitRecord` make this distinction, but a casual reader may misread the word.
- **The post state is self-asserted.** `post_root` is not recomputable from the bundle (there is no post-commit manifest); the verifier only compares it to `after_root`. A malicious recorder with the key can assert any post root/status. An honest recorder can have `post_root != after_root` and produce a bundle that fails verification.
- **Output-file atomicity is separate.** `write_atomic` writes a temp file in the same directory and renames it, without fsync; a crash can leave a temp file or an old bundle. The `.qat-proof` and `.aegis.json` are written in sequence; there is no atomic pair. Ledger append, workspace apply and output writes are not one transaction.

Use a real transactional workspace mechanism (write-ahead log, fsync barriers, recovery, lock/CAS, or a database with the target files) if atomic commit or crash recovery is required. Until then, label commit as best-effort and require post-state verification.

### 12.6 Policy and configuration are caller-controlled

The policy is selected by the caller and embedded in the receipt. The reference verifier recomputes the hash and verdict, so a change after signing is detectable, but it cannot decide whether the policy was the *right* policy or was authorized. It does not call `AegisPolicy::validate` and does not check `policy.schema`; a hand-crafted bundle can contain a producer-invalid policy and still verify if the hash/verdict match. The producer-side validation is the only enforcement of schema, non-empty `id`, `max_files_changed > 0`, workspace limits, `preview_bytes <= 65536` and pattern syntax. A relying party SHOULD compare `policy_hash` against an expected policy and enforce those invariants.

Policy semantics worth reviewing before trusting an `allow`:

- `deny_write` overrides `allow_write`, but there is no content inspection: any allowed path can hold a credential or personal data. `copy_excludes` controls what is visible, not what is sensitive.
- Deletion needs both `allow_write` and `allow_delete`; the default blocks deletes. A rename appears as delete+create and is blocked by default.
- `max_bytes_changed` uses the full after size of created/modified files, not the delta; a small edit to a large file counts the whole file size.
- Global limits count all observed effects, including denied ones; an attacker who creates many files to exceed a limit may cause a block rather than a commit.
- Glob matching is byte-oriented for `?`, ASCII-case-insensitive on Windows only, and accepts `**` only as a whole segment. Case-insensitive filesystems and unusual names can make policy matching surprising; test the actual policy on the target platform.
- `allow_process_create: true` expands the sandbox scope; `copy_excludes` can hide entire directories; an empty `allow_write` permits no writes (and deletion is blocked unless granted).
- `commit_only_on_success: false` allows an `allow` verdict on a failed command; that is a policy choice, not evidence that the command succeeded.
- The policy verdict is computed after the trial; it is not a pre-execution authorization and does not constrain what the trial child attempts (only confinement does). A human approval, if needed, must be a separate signed artifact bound to the receipt/action; none exists here.
- `actor`, `workspace.label`, `program` and `argv_count` are attacker-influenced strings/labels; a malicious caller can set `actor` to anything and use a benign-looking program basename. Bind identity and command out of band (§8.5).

### 12.7 Canonicalization, signing and algorithm limits

- **Not JCS; custom serialization.** §4.2. For the current ASCII-key, safe-integer schemas the outputs coincide with JCS in the tested vectors; this is not a general property. Any interop export must use the other format's canonicalization and re-sign. Do not feed QAT canonical bytes to a verifier that canonicalizes per JCS and assume agreement.
- **Unknown members are unsigned.** Outside `receipt.policy`, unknown JSON members are ignored and not covered. A consumer must not read security-relevant data from unknown fields; a producer must not put it there. Adding a field changes neither the receipt id nor the signature. `receipt.policy` is closed, and duplicate struct fields/malformed input fail parsing; map/depth/size limits are host responsibilities.
- **Domain separation is local.** Aegis's five SHA-256 domain strings separate Aegis preimages; Sijill uses un-prefixed BLAKE3/SHA-256 over its own preimages, and the same ledger key signs record and bundle digests. Do not reuse the ledger key for other protocols or sign arbitrary digests with it. The ledger's `verify_strict` Ed25519 check rejects malleable/small-order signatures; Aegis does not add a separate signature over its SHA-256 roots—they are signed only through the Sijill nodes.
- **Hash and signature assumptions.** Security relies on SHA-256 and BLAKE3 collision/second-preimage resistance and Ed25519 unforgeability. BLAKE3 is not a NIST/FIPS hash; deployments with FIPS or long-retention requirements need a crypto-suite policy that this format lacks. Ed25519 is classical: a future cryptographically relevant quantum computer could forge signatures, and archived evidence may be "harvest now, forge later". There is no ML-DSA/SLH-DSA, no hybrid suite, no key rotation and no archive-renewal mechanism. Do not call this post-quantum or quantum-safe.
- **Tree manifests are only indirectly signed.** Their roots are in the signed receipt, and the verifier recomputes the roots; the manifests themselves are not in the proof. A bundle is only as trustworthy as the recorder's construction of them.
- **The receipt id is not a signature.** It is an unkeyed SHA-256 content id. It binds fields within a bundle and is covered by the ledger signature, not a substitute for one.
- **Preview and stream hashes.** Previews are signed but arbitrary; output hashes cover raw bytes the bundle does not contain. A party with the output can verify it; a party without it cannot. Preview-before may race with the real file.

### 12.8 Replay, freshness and context

Every valid bundle remains valid forever. There is no nonce, challenge, expiry, status check or revocation list; no tenant, ledger id, conversation id or request id is in the receipt. A proof is a prefix ending at its head, so truncation of later records is not detectable from the bundle; an old allowed/committed receipt can be replayed as if it were current. `created_at_us`, `issued_at_us`, `as_of_us` and node timestamps are host-clock claims; the verifier does not compare them with the current time, and Sijill's monotonicity checks are internal. For freshness, bind the bundle hash/key/head to a trusted external record (for example an RFC 3161 timestamp or a SCITT/RFC 9942 inclusion receipt), define a maximum age, and check consistency against a previously trusted roll or checkpoint. For context, bind `policy_hash`, the expected command/workspace/actor and a caller-chosen nonce externally. Neither freshness nor non-equivocation is provided by the local chain alone.

### 12.9 Privacy and metadata

See §9. In summary: plaintext paths, digests, sizes, optional file/output previews, actor, workspace/path hash, argv hash, policy, confinement notes, denial targets and proof history. Hashes are unsalted and linkable; low-entropy arguments and paths are guessable; previews are raw text. There is no redaction, encryption or selective disclosure; the full ledger prefix is present in the proof. Preview capture is opt-in; keep it off for data that leaves the immediate operator, and treat every bundle as sensitive evidence. The ledger retains what was appended; deleting an output file does not delete ledger records, and the key holder can re-export.

### 12.10 Resource exhaustion and denial of service

An untrusted bundle can be large: tree manifests enumerate files, the proof can carry a long ledger prefix, effects and nodes scale with changes, and previews can add up to 64 KiB per file/stream if the producer chose so. The typed `verify_bundle` performs work linear in the supplied structures and has no built-in size, count or time limit; JSON parsing depth/size limits are the host's responsibility. Consumers SHOULD bound bundle size, proof record count, manifest file count, effect count, preview length and JSON depth before or during parsing; run untrusted verification in a process with memory/CPU limits; and avoid rendering unbounded previews. The producer side caps workspace files/bytes, preview size and command timeout, but those limits are policy-controlled and a malicious producer can set large values. `max_files_changed`/`max_bytes_changed` only affect the verdict, not the work done to manifest the trial. Large captures can also consume memory in the output reader threads up to the preview bound and the full stream for hashing.

### 12.11 Threat summary

| Attacker capability | What Aegis detects / prevents | Residual |
|---|---|---|
| Modify a bundle after issuance | Receipt id, effect/tree roots, policy hash/verdict, node bindings or Sijill signature fail | Changes to unsigned unknown fields are ignored; report/CLI output is unsigned |
| Create a fake bundle with a new key | Fails a pinned `proof` check | Passes unpinned/self-consistent verification |
| Steal the ledger key | Nothing; can rewrite history and re-sign | Key custody, HSM, rotation, external anchor/monitoring needed |
| Hide an observable file effect | Changing effects/trees/receipt/nodes without the key fails | Recorder with the key can omit; excluded/outside/after-scan effects are unobserved |
| Claim a commit that did not happen | Verifier checks only internal consistency; post state is not in the bundle | Recorder with key can lie; relying party must inspect or attest post state |
| Replay an old valid bundle | No time/context binding | External freshness/context/anchor needed |
| Truncate or split the ledger view | Single chain; no consistency protocol | Need transparency log, consistency proofs, witnesses/monitoring |
| Exploit commit race/crash | Post-scan mismatch can invalidate; status may be `failed` | No lock/journal/atomicity; residue possible |
| Read secrets from evidence | Previews/hashes are visible; opt-in previews | No encryption/redaction; metadata and hashes leak |
| Overwhelm verifier | — | No built-in bounds; host must limit input resources |

## 13. IANA Considerations

This document requests **no IANA actions** and creates no registry. It does not register a media type, URI scheme, COSE header parameter or algorithm identifier, and it does not request a SCITT VDS or proof-type value. `qat-aegis.bundle/1`, `qat-aegis.receipt/1`, `qat-aegis.tree/1`, `qat-aegis.policy/1`, the six node/report schema strings, the five SHA-256 domain strings and `qat-sijill/1` are local identifiers of this draft and its companion; no external registration or IETF status is implied. The `.aegis.json` and `.qat-proof` file extensions and the `qat aegis` CLI are local conventions, not IANA assignments. If a future version seeks IETF adoption, media-type, COSE/VDS and registry considerations would need to be addressed at that time (§14); this draft does none of that.

## 14. What Would Be Needed for Real IETF Adoption

This is a personal draft, not an IETF submission, and it is **not ready to be submitted as-is** in its current scope. The following is a concrete adoption bar; it is not a promise or a timeline. The natural venue is the IETF SCITT working group or a related security-area effort, because the problem is transparency and evidence for signed statements; a new working group is not obviously needed, and this document is not a WG document.

### 14.1 Venue, process and independent implementations

- Submit as an individual Internet-Draft only after the technical gaps below are addressed; the current file is an Internet-Draft-**style** personal draft. Real adoption requires an IETF Datatracker submission, working-group interest and adoption, working-group last call, IESG review and RFC publication—none of which has happened.
- Provide at least **two independent, interoperable implementations** (for example Rust, Python/Go/TypeScript) of the verifier and producer, with published test vectors, differential tests, negative vectors, malformed-input/fuzz tests and reproducible builds. The current Rust crate and its 31 tests are one implementation; a browser verifier is being developed in the same tree, but independent verification of the receipt/policy/ledger path (not just SHA-256 fields) and external review are still needed.
- Publish a test-vector corpus as standalone files (bundles, proofs, mutated bundles, expected reports) with stable hashes; do not rely only on a demo generated by one implementation. Make vectors cross-platform and independent of the host confinement backend.
- Run an external security review/red team and a formal analysis of the policy/diff/serialization invariants, and address crash-atomicity and TOCTOU with actual mechanisms or a strictly narrower normative claim.

### 14.2 Canonicalization and wire discipline

- Replace the custom canonicalizer with RFC 8785 JCS, or standardize a precisely specified profile and prove its differences from JCS are harmless for the closed schema. In either case: closed objects, reject unknown/duplicate members, forbid lone surrogates and non-integer/unsafe numbers, define Unicode normalization/NFC and integer ranges, define string escaping and number formatting, and provide cross-language canonicalization vectors. Current Aegis ignores unknown members outside the policy and accepts producer-invalid policies in the verifier; a standards-track format cannot leave these to each implementation.
- Align the receipt schema with the SCITT/agent-receipt ecosystem rather than creating another island: consider a COSE_Sign1 Signed Statement carrying a JSON or CBOR payload, CWT `iss`/`sub`, a registered content type/media type, and a SCITT profile. Provide an explicit, version-pinned mapping to `noa.receipt/0.1` and/or another WG-adopted profile if one emerges; re-canonicalize and re-sign, never reuse Aegis hashes as the other format's hashes.
- Define version negotiation, downgrade rules, suite identifiers, closed extension points and a media type. Aegis currently has no extension field: unknown members are ignored/unsigned outside the policy, so real extensions need a new schema version and a closed-object rule.

### 14.3 External anchoring and non-equivocation

- Register a signed statement/checkpoint with a SCITT Transparency Service (or Rekor/DSSE as a stepping stone), obtain and verify RFC 9942 inclusion (and, where available, consistency) receipts; support timestamping (RFC 3161 or TS policy with explicit time semantics) and witness cosignatures. Pin the TS/log trust root and define what the anchor proves—and what it does not (registration ≠ truth, inclusion ≠ non-equivocation without monitoring/witnesses).
- Add key transparency/rotation/revocation, a stable key identifier, and a durable ledger/head history. The local single-key chain has none of this; a proof can be truncated, replayed or equivocated.
- Define freshness, replay and tenant/context binding (nonce, expected head, maximum age, expected policy/actor/command), and how a relying party discovers all of that.

### 14.4 Post-quantum agility, key management and archive survival

- Define a crypto-suite field and algorithm identifiers, with at least a hybrid Ed25519 + ML-DSA (FIPS 204) path and a hash-based/independent foundation consideration (SLH-DSA, FIPS 205); all-required hybrid verification and explicit downgrade rejection. Aegis is Ed25519-only today; a future version must not silently accept classical-only receipts under a PQ-required policy.
- Define key rotation, revocation, archival renewal/re-signing and retention for long-lived evidence. Consider the signature foundation separately from the claim set so it can be upgraded without changing semantics (as [SCITT-ACR] explores).
- Assess hash agility as well: SHA-256/BLAKE3 are the current suite; long-retention or FIPS-constrained deployments need a policy for both. Do not describe the current format as quantum-safe.

### 14.5 Attested recorders, identity and pre-execution authorization

- If the trust model requires less reliance on the host, define an optional **attested recorder** mode: measured binary/configuration, TEE/key sealing, RATS/EAT evidence, pinned reference measurements, and explicit residual trust in vendor, TCB, operator and physical security. Do not call TEEs trustless; attestation changes the trust root, not the need to trust one.
- Bind the actor to an authenticated identity and authorization: a key-bound operator/agent identity, delegation chain, principal class, approval for the exact action, and pre-execution authorization where claimed. Aegis's `actor` is a label and its verdict is post-hoc; it cannot support "the agent was authorized" claims. An agent-budget/capability token, an action digest shared with other records, and a NoA-style alignment are plausible; all are absent.
- Consider how the Aegis effect record fits a full SCITT/AEE-style evidence pack (identity, config integrity, admission, assurance) as one component, not the whole standard.

### 14.6 Coverage, commit correctness and privacy

- Add a **signed coverage declaration** (files only; no network/process/memory/external observers; excluded/known-uncovered surfaces; mediated channels) and, where needed, egress/process-tree/external-adapter observers with their own evidence. Do not claim completeness from a file diff.
- Replace optimistic best-effort commit with a real transaction protocol if atomic/persistent claims are needed: workspace lock/CAS at the tree level, intent journal, fsync ordering, crash recovery, residue reporting, and a post-commit state attestation or verifiable post tree. Otherwise keep the narrow "optimistic, not crash-atomic" claim and make the CLI stop implying more.
- Add privacy mechanisms if the format is to be widely shared: opt-in previews with content-aware redaction, salted commitments/selective disclosure, encryption, retention/erasure semantics, and clear metadata minimization. This draft has none; the plaintext ledger prefix and unsalted hashes are a real adoption obstacle for enterprise/regulated use.
- Define error/status semantics robustly: `rolled_back` vs `failed` vs partial residue; distinguish "policy blocked" from "commit attempted and rolled back"; verify confinement for commit claims; re-run producer validation.

### 14.7 Review, IANA and stewardship

- Obtain IETF security review, registries for any media type/COSE headers/VDS identifiers, and an IANA section that matches registrations; the present draft requests none because it registers nothing.
- Address IPR, change control, errata, versioning and backward compatibility. Publish a compatibility and migration plan for `qat-sijill`/Aegis versions and for any mapping to SCITT/noa.
- A realistic near-term path is: publish this as an individual draft to SCITT for discussion, narrow its claims, build independent verifiers and a cross-language vector corpus, align canonicalization with JCS (or a real profile), add anchoring and PQ agility, and only then seek working-group adoption. The effect model, the deterministic diff/verdict recomputation and the explicit non-claims are the most reusable contributions; the current custom envelope and single-key chain are not yet an IETF-ready wire standard.

## 15. References

### 15.1 Normative References

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017.
- **[RFC8259]** Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, DOI 10.17487/RFC8259, December 2017.
- **[RFC8032]** Josefsson, S. and Liusvaara, I., "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, DOI 10.17487/RFC8032, January 2017.
- **[FIPS180-4]** National Institute of Standards and Technology, "Secure Hash Standard (SHS)", FIPS PUB 180-4, August 2015. <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>.
- **[BLAKE3]** O'Connor, J., Aumasson, J.-P., Neves, S., and Wilcox-O'Hearn, Z., "BLAKE3: one function, fast everywhere", specification. <https://github.com/BLAKE3-team/BLAKE3-specs>.
- **[SIJILL]** Almalkawi, Y., "Sijill Proof Wire Format — `qat-sijill/1`", personal draft draft-00, 2026-12-20 (not an IETF submission). [docs/specs/draft-almalkawi-qat-sijill-00.md](draft-almalkawi-qat-sijill-00.md). This document is normative for the embedded proof's fields, canonical preimages, BLAKE3/SHA-256/Ed25519 constructions and verification.

### 15.2 Informative References

- **[RFC8785]** Rundgren, A., Jordan, B., and Erdtman, S., "JSON Canonicalization Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June 2020. <https://www.rfc-editor.org/rfc/rfc8785.html>.
- **[RFC9942]** Steele, O., Birkholz, H., Delignat-Lavaud, A., and Fournet, C., "CBOR Object Signing and Encryption (COSE) Receipts", RFC 9942, Standards Track, June 2026. <https://www.rfc-editor.org/rfc/rfc9942.html>.
- **[RFC9943]** Birkholz, H., Delignat-Lavaud, A., Fournet, C., Deshpande, Y., and Lasker, S., "An Architecture for Trustworthy and Transparent Digital Supply Chains", RFC 9943, Standards Track, June 2026. <https://www.rfc-editor.org/rfc/rfc9943.html>.
- **[SCITT-NOA]** Toraman, T., "A SCITT Profile for AI-Agent Action Receipts", Internet-Draft draft-noa-scitt-ai-agent-receipt-01, individual, 2026-08 (expires 2027-02-16). <https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/01/>. Not an IETF standard and not endorsed here.
- **[SCITT-AEE]** Thaha, S. and Shamsudeen, S., "Agent Execution Evidence: A SCITT Profile for Verifiable Records of AI Agent Runs", draft-thaha-scitt-agent-execution-evidence-03, individual, 2026-12. <https://datatracker.ietf.org/doc/draft-thaha-scitt-agent-execution-evidence/03/>.
- **[SCITT-AIR]** Emirdag, P. and Feichtinger, D., "AI Agent Execution Profile of SCITT", draft-emirdag-scitt-ai-agent-execution-01, individual, 2026-10. <https://datatracker.ietf.org/doc/draft-emirdag-scitt-ai-agent-execution/01/>.
- **[SCITT-ACR]** Romo Sanchez, J. E., "Post-Quantum Verifiable Receipts for Agentic Commerce: A SCITT Profile", draft-romo-scitt-agentic-commerce-receipts-01, individual, 2026-12. <https://datatracker.ietf.org/doc/draft-romo-scitt-agentic-commerce-receipts/01/>.
- **[RFC9052]** Schaad, J., "CBOR Object Signing and Encryption (COSE): Structures and Process", STD 96, RFC 9052, DOI 10.17487/RFC9052, August 2022.
- **[RFC9162]** Laurie, B., Messeri, E., and Stradling, R., "Certificate Transparency Version 2.0", RFC 9162, DOI 10.17487/RFC9162, December 2021.
- **[RFC3161]** Adams, C., Cain, P., Pinkas, D., and Zuccherato, R., "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)", RFC 3161, DOI 10.17487/RFC3161, August 2001.
- **[RFC9334]** Birkholz, H., Thaler, D., Richardson, M., Smith, N., and Pan, W., "Remote ATtestation procedureS (RATS) Architecture", RFC 9334, DOI 10.17487/RFC9334, January 2023.
- **[FIPS204]** National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard", FIPS PUB 204, August 2024. <https://csrc.nist.gov/pubs/fips/204/final>.
- **[FIPS205]** National Institute of Standards and Technology, "Stateless Hash-Based Digital Signature Standard", FIPS PUB 205, August 2024. <https://csrc.nist.gov/pubs/fips/205/final>.
- **[AP2]** Google / FIDO Alliance, "Agent Payments Protocol (AP2)", v0.2, 2026. <https://ap2-protocol.org/specification/>.
- **[X402]** x402 Foundation / Linux Foundation, "x402", documentation. <https://x402.org/> and <https://docs.x402.org/>.
- **[ACP]** OpenAI and Stripe, "Agentic Commerce Protocol", 2026. <https://www.agenticcommerce.dev/>.
- **[C2SP-WITNESS]** C2SP, "tlog-witness", v1.1.0, 2026-10-07. <https://c2sp.org/tlog-witness>.
- **[RESEARCH01]** QAT, "01 — Frontier Cryptography and Agent Receipts", research memo, 2026-12-26. [research/01-frontier-cryptography-and-receipts.md](../../research/01-frontier-cryptography-and-receipts.md). Especially §4 (PQ), §5 (TEE limits), §6.2–§6.4 (SCITT/RFC 9942/9943), §7.1 (AI-agent drafts), §7.6 (AP2/x402/ACP), §8–§9 (trust model and non-claims).
- **[RESEARCH02]** QAT, "02 — Sandbox, Blackbox, and Time-Travel Replay", research memo, 2026-12-26. [research/02-sandbox-replay-blackbox.md](../../research/02-sandbox-replay-blackbox.md). Especially §7.5 (observer coverage), §7.6–§7.8 (seal/replay/commit), §8.0 (Aegis hardening P0 list) and §9 (failure modes).

### 15.3 Source and Repository References

- Aegis crate: [lib.rs](../../crates/qat-aegis/src/lib.rs) (crate boundary and honesty notes); [crypto.rs](../../crates/qat-aegis/src/crypto.rs) (canonical JSON wrapper, domain hash, SHA-256/BLAKE3 helpers); [snapshot.rs](../../crates/qat-aegis/src/snapshot.rs) (tree manifests, diff, previews, safe paths); [policy.rs](../../crates/qat-aegis/src/policy.rs) (policy schema, defaults, validation, glob lists); [glob.rs](../../crates/qat-aegis/src/glob.rs) (glob semantics); [receipt.rs](../../crates/qat-aegis/src/receipt.rs) (receipt, effect, decision and commit types; receipt id; policy evaluation); [verify.rs](../../crates/qat-aegis/src/verify.rs) (the 14 checks, report, commit consistency); [engine.rs](../../crates/qat-aegis/src/engine.rs) (trial, execution, confinement gates, ledger nodes, commit/rollback, atomic output writes).
- CLI: [crates/qat-cli/src/aegis.rs](../../crates/qat-cli/src/aegis.rs) (`run`, `verify`, `demo`; `--confine` default `required`; `--preview`; `--public-key`).
- Tests and fixture: [tests/aegis_run.rs](../../crates/qat-aegis/tests/aegis_run.rs), [src/bin/aegis-fixture.rs](../../crates/qat-aegis/src/bin/aegis-fixture.rs).
- Vectors: [dist/aegis-demo-run3/](../../dist/aegis-demo-run3/) — `allowed.aegis.json`, `allowed.qat-proof`, `blocked.aegis.json`, `blocked.qat-proof`.
- Sijill specification and verification: [docs/specs/draft-almalkawi-qat-sijill-00.md](draft-almalkawi-qat-sijill-00.md); `crates/qat-ledger/src/{canonical.rs,sijill.rs,ledger.rs}` and `crates/qat-verify-wasm/`.
- Research context: [research/01-frontier-cryptography-and-receipts.md](../../research/01-frontier-cryptography-and-receipts.md), [research/02-sandbox-replay-blackbox.md](../../research/02-sandbox-replay-blackbox.md).
- Source-of-truth note: the `qat-aegis` files were uncommitted and still changing while this draft was written; line numbers are intentionally omitted from citations. Review the revision you are testing. The repository is <https://github.com/Yousofalali/qat>.

## Acknowledgments

The author thanks the QAT research and engineering contributors whose 2026-12-26 memos on frontier cryptography, agent receipts and sandbox replay informed the trust-boundary analysis, and the reviewers who will find the remaining gaps. Any errors or overclaims are the author's.

## Author's Address

Yousof Almalkawi
STEADYWORK
Repository: <https://github.com/Yousofalali/qat>

**End of draft-00. This is a personal draft — not an IETF submission.**
