# QAT Aegis — proof-of-effect transactions

> **Intent is a claim. Effect is evidence.**

`qat aegis` runs an action in a trial copy of a workspace under OS confinement,
observes the real filesystem effects, rules on those effects with a declarative
policy, optionally commits them with optimistic preconditions, and seals a
signed proof that another person can verify offline.

This page is the user guide. The bigger architecture is in
[AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md); the wire format is in
[the draft specification](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md).

**Browser Lens:** [Proof Theatre](https://yousofalali.github.io/qat/aegis.html), published from `main` with the docs site. The page loads its sample and WASM locally; nothing is uploaded.

## 1. See it in one command

```bash
qat aegis demo
```

The demo:

1. creates a small workspace and a fresh QAT home under `--out` (default:
   `dist/aegis-demo-<unix-time>`);
2. runs a command that modifies `src/lib.rs` and creates `docs/new.md`;
   the policy allows both, so they are committed and a proof is written;
3. runs a command that tries to modify `Cargo.toml`; the policy blocks it,
   the real workspace is untouched, and a second proof is written;
4. verifies both bundles offline. The demo pins each bundle's freshly generated key, so this is same-key self-consistency, not an out-of-band identity proof.

On Windows the trial children run in an AppContainer with no network and a Job
Object; on Linux they use Landlock + seccomp. The output prints whether
confinement was **ENFORCED** or **NOT ENFORCED**.

Open the browser Lens over any bundle:

```bash
# from the repository root
python -m http.server 8080 --directory docs
# open http://127.0.0.1:8080/aegis.html and drop the generated .aegis.json
```

The page can also load its sample bundle from `docs/wasm/sample.aegis.json`.

## 2. Run an action

Dry run first. The real workspace is never touched:

```bash
qat aegis run --workspace . -- <command> [args...]
```

Example:

```bash
qat aegis run --workspace . --python "scripts/fix_imports.py"
```

Read the effect list and verdict. If the outcome is `ALLOW` and effects are
what you intended, commit:

```bash
qat aegis run --workspace . --commit --python "scripts/fix_imports.py"
```

Everything after `--` is passed to the trial child. The command's **effects**
are judged; its text is not.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--workspace DIR` | required | Workspace to snapshot, trial-copy and optionally commit into. |
| `--policy FILE` | built-in default | Effect policy JSON (see §4). |
| `--commit` | off | Apply allowed effects. Requires enforced OS confinement. |
| `--confine auto\|required\|off` | `required` | `required` refuses to run without an OS sandbox; `auto` records an unconfined fallback honestly; `off` is dry-run only, runs with your full OS authority outside the trial cwd, and records `unconfined`. Unconfined runs are recorded but **do not verify as valid Aegis transactions**. |
| `--timeout-ms N` | `30000` | Wall-clock timeout for the trial child. |
| `--proof-out FILE` | `<home>/aegis/<id>.qat-proof` | Standalone signed Sijill proof. |
| `--bundle-out FILE` | `<home>/aegis/<id>.aegis.json` | Complete bundle: receipt, before/after tree manifests, proof, ledger anchors. |
| `--home DIR` | `QAT_HOME` / `~/.qat` | QAT home for default outputs. Must be outside the workspace. Aegis v0 uses a fresh in-memory Sijill ledger per transaction, so no prior ledger prefix or preview is re-exported. |
| `--actor NAME` | `QAT_ACTOR` / OS user | Actor label recorded in the receipt. |
| `--preview` | off | Include bounded before/after file previews and stdout/stderr previews. **They can contain secrets.** |
| `--json` | off | Print machine-readable JSON. |
| `--auth-kind KIND` | unset | Optional preview binding: `wag-token` or `agent-passport`. Names what was hashed, not a validation result. If any `--auth-*` flag is used, both `--auth-kind` and `--auth-digest` are required. |
| `--auth-digest HEX` | unset | Optional preview binding: 64 lowercase hex SHA-256 of the token/passport artifact bytes. Aegis records and receives only the digest; raw tokens are never accepted. |
| `--auth-action-id TEXT` | unset | Optional operator metadata (1–256 chars) stored with the binding; not verified against the artifact. |
| `--auth-issuer TEXT` | unset | Optional operator metadata (1–256 chars) stored with the binding; not verified against the artifact. |

Exit codes: `0` allowed **and the produced bundle verifies**, `2` blocked, commit failed, or produced bundle invalid.

The `--auth-*` flags are all optional and record a hash-only authorization binding inside the existing receipt v1; see [AUTH_BINDING.md](AUTH_BINDING.md) for hashing, strict verification and limits.

### What the command sees

- It runs with a private copy of the observable workspace as its working
  directory. The original workspace is not touched until commit.
- `.git`, `target`, `node_modules`, `.qat`, `.aegis`, `.env`, keys, `.ssh`,
  credential files and similar patterns are not copied by default. A command
  that depends on git history or a build cache may fail; widen
  `copy_excludes` explicitly if that is acceptable.
- The child does not receive `QAT_HOME`; the effective QAT home and the real
  workspace path are hidden from the confined child. `--home`, `--proof-out`,
  `--bundle-out` and the default output directory must be outside the
  workspace.
- The target program must live outside the workspace and the QAT home. A
  program inside either is refused: the program-parent ACL grant would
  otherwise re-expose the real tree. Put helper binaries in a tool directory
  outside the workspace.
- If `allow_process_create` is false (the default), the OS sandbox refuses
  child process creation. Set it to true in the policy for commands that need
  subprocesses.
- Symlinks are refused, except an excluded tree entry (for example an excluded
  symlinked `node_modules`), which is skipped. Non-file entries are refused.
  NTFS alternate data streams are refused on Windows: they are copied by the OS
  but are not observable in the tree schema, so a file carrying one fails the
  snapshot. The snapshot is capped at 2,000 files / 64 MiB by default; raise
  the limits in the policy if needed.
- A command that changes an excluded path (for example `.env` or `target/`)
  changes only the discarded trial copy; such paths are not observable effects
  and are never committed.

### Commit preconditions

Before touching the real workspace, Aegis verifies for every observed effect:

- the current original file still has the before-digest (or the target does
  not exist for a create);
- no ancestor is a symlink or non-directory;
- the policy allowed the effect and the verdict is `ALLOW`;
- if `--commit` was requested, OS confinement was actually applied to this
  child.

If any check fails, no effects are applied. After applying, Aegis re-snapshots
the workspace and records `post_root` and `post_matches_after` in the receipt.
On a detected apply failure it restores backups and reports the commit as
`failed`. A `failed` receipt whose error says `rollback was incomplete` is
rejected by the verifier: the workspace may be partially changed.

On Windows, Aegis holds handles to the workspace and every checked ancestor
directory (without `FILE_SHARE_DELETE`) from before the preconditions through
the post-commit scan. This blocks the checked junction/ancestor-swap attack; a
directory that cannot be locked causes the commit to fail closed. Other
platforms do not yet have an equivalent kernel-enforced lock, so their
ancestor-swap race is a documented residual limitation.

**Not claimed:** crash-atomic multi-file commit. A hard kill between file
writes can leave a partial commit; a production deployment needs a
write-ahead intent journal and recovery. File modes, read-only attributes,
owners, ACLs and xattrs are not part of the effect list or restored by
rollback. See
[AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md).

## 3. Verify

```bash
qat aegis verify <bundle.aegis.json>
qat aegis verify <bundle.aegis.json> --public-key <64-hex-ledger-key>
```

Without `--public-key`, the report says **self-consistent**: the proof and all
derived fields agree, and the embedded ledger key signed them, but the signer's
identity is not pinned. For a real trust decision, obtain the ledger public key
out of band and pass it with `--public-key`.

The verifier checks:

1. **proof** — Ed25519 record signatures, BLAKE3/SHA-256 record hashes, hash
   chain, parent DAG, mirrors, head, bundle hash and bundle signature (the same
   Sijill verifier as `qat proof verify`);
2. **ledger-public-key** — bundle key equals the signed proof's key;
3. **schemas** — bundle/receipt schema identifiers;
4. **receipt-id** — SHA-256 of canonical JSON of the receipt without `id`;
5. **tree-roots** — SHA-256 of canonical before/after tree manifests equals the
   signed roots;
6. **effect-diff** — recomputes the tree diff and compares kind, path,
   before/after digests and bytes with the signed receipt;
7. **policy-hash** — recomputes from the signed policy;
8. **policy-verdict** — re-evaluates the policy on the effects and execution
   facts and compares per-effect `allowed`/`reasons` and the decision;
9. **effect-root** — SHA-256 of canonical effect list;
10. **effect-nodes** — each per-effect ledger node matches the receipt;
11. **transaction-node** — the signed transaction node embeds the exact
    receipt and names the effect nodes as parents;
12. **decision-node** — signed decision node matches outcome, reasons,
    policy hash and commit status;
13. **ledger-anchors** — proof head is the decision node and contains the
    transaction;
14. **commit-consistency** — commit status is valid for the verdict, file
    counts match, a committed tree's post-root equals the signed after-root,
    non-committing transactions carry no commit output, `confinement.enforced`
    is true, and an incomplete rollback is rejected.

An unbound receipt verifies with those **14 checks**. If the optional
authorization binding is present, a 15th `authorization-binding` check runs and
the report shows **15 checks**; the binding's structure is validated by the
`schemas` check, and the binding is covered by `receipt-id` and
`transaction-node`. Existing unbound bundles are unchanged.

Optional strict flags make the binding a verifier requirement:
`--require-auth-binding`, `--expect-auth-kind KIND` and
`--expect-auth-digest HEX` (the two `--expect-*` flags imply require). Strict
mode fails on an unbound receipt and on a kind or digest mismatch. These flags
are a hash commitment check only: Aegis does not validate the token or passport
itself. See [AUTH_BINDING.md](AUTH_BINDING.md).

Confinement is enforced by the verifier for every valid transaction: a bundle
with `enforced: false` (including an explicit `--confine off` dry run) is
recorded honestly but is **not** a valid Aegis proof. Case folding for glob
matching is chosen from the producer's recorded confinement backend, so a
Windows bundle should verify the same way on another host. Limits are capped at
2^53−1 so the browser Lens can represent every integer exactly; the Lens
refuses any bundle carrying a larger integer and tells you to use the Rust
verifier.

The standalone proof can also be checked with:

```bash
qat proof verify <id>.qat-proof --public-key <64-hex-ledger-key>
```

### What is recomputed vs. only signed

- **Recomputed:** receipt id, policy hash, tree roots, diff, effect facts,
  effect root, policy verdict, commit state, all ledger signatures.
- **Signed display hints:** before/after previews, stdout/stderr previews,
  execution timings, the actor label, and the command digest. They are covered
  by the receipt id and the ledger signature, but cannot be re-derived from
  tree hashes alone. They are not proof that the preview text is complete or
  truthful.

### Compose several transactions (pack-hunt policy)

A per-transaction proof cannot see an outcome split across several agents or
sessions. `qat aegis compose` verifies a set of bundles, aggregates the effects
of **committed** transactions, and applies one effect policy to the union:
cumulative file/byte budgets, path rules, delete rules, actor allowlist,
transaction count and duplicate-path detection.

```bash
qat aegis compose --policy compose-policy.json --out composed.json \
  agent-a.aegis.json agent-b.aegis.json
```

The output (`qat-aegis.composition/1`) is a deterministic, self-contained
report that embeds each input bundle and its verification report. It is **not
a signed ledger proof yet**, and it is post-hoc analysis, not a pre-action
enforcement gate. See [COMPOSITION.md](COMPOSITION.md) for the policy schema,
exact semantics, reasons, tests and next steps.

## 4. Policy

The default policy is deliberately conservative:

- allowed writes: `src/**`, `docs/**`, `tests/**`, `README.md`;
- denied writes: `.env*`, `.git`, `.ssh`, `id_rsa*`, `id_ed25519*`, `*.pem`,
  `*.key`, `secrets/**`, `credentials*`, `.qat`, `.aegis`;
- no deletes;
- at most 64 files and 2 MiB written per transaction;
- no child process creation;
- commit only when the command exits 0 and did not time out;
- no previews.

Example policy:

```json
{
  "schema": "qat-aegis.policy/1",
  "id": "docs-and-src-demo",
  "allow_write": ["src/**", "docs/**", "tests/**", "README.md"],
  "deny_write": [
    "**/.env", "**/.env.*", "**/.git/**", "**/.ssh/**",
    "**/id_rsa*", "**/id_ed25519*", "**/*.pem", "**/*.key",
    "**/secrets/**", "**/credentials*"
  ],
  "allow_delete": false,
  "max_files_changed": 64,
  "max_bytes_changed": 2097152,
  "allow_process_create": false,
  "capture_previews": false,
  "preview_bytes": 1024,
  "copy_excludes": [
    "**/.git/**", "**/target/**", "**/node_modules/**", "**/.qat/**",
    "**/.aegis/**", "**/.env", "**/.env.*", "**/.ssh/**",
    "**/id_rsa*", "**/id_ed25519*", "**/*.pem", "**/*.key",
    "**/secrets/**", "**/credentials*"
  ],
  "max_workspace_files": 2000,
  "max_workspace_bytes": 67108864,
  "commit_only_on_success": true
}
```

Rules:

- `deny_write` wins over `allow_write`.
- A delete requires both `allow_delete: true` and the path passing
  `allow_write`.
- Unknown fields, absolute paths, `..` segments and empty patterns are refused.
- Glob syntax: `*` and `?` inside one path segment; `**` for zero or more
  segments. Matching is case-insensitive on Windows.
- `copy_excludes` controls what the trial copy and observable tree contain.
  Excluded paths are invisible to policy and never committed.
- `preview_bytes` is capped at 65,536; previews are opt-in.

Audit an existing receipt before changing a policy: the receipt includes the
complete policy and its hash.

## 5. Evidence bundle

`<id>.aegis.json` is a JSON object:

| Field | Meaning |
|---|---|
| `schema` | `qat-aegis.bundle/1` |
| `receipt` | `qat-aegis.receipt/1`: content id, actor, command digest, policy + hash, confinement, before/after roots, effects, effect root, execution, decision, commit |
| `tree_before`, `tree_after` | `qat-aegis.tree/1` manifests (path, size, SHA-256, BLAKE3) for every observable file |
| `proof` | the signed `qat-sijill/1` proof including the effect nodes, transaction node and decision node |
| `ledger` | public key, transaction/decision/effect node ids, proof head |

QAT writes both the standalone `.qat-proof` and the bundle to the QAT home
(or the explicit paths). The bundle is self-contained. Each Aegis v0
transaction uses a fresh in-memory Sijill ledger, so a new bundle does not
embed earlier transactions or their previews; cross-transaction retention and
external anchoring are future work. Pin the ledger key out of band for a real
identity decision: the key printed in a bundle only shows self-consistency.
Share the bundle and your independently obtained public key; do not share the
QAT home or any private key.

## 6. Honest limits

See also [THREAT_MODEL.md](THREAT_MODEL.md), the Aegis red-team report
([`research/08-aegis-redteam.md`](../research/08-aegis-redteam.md)) and the
[remediation status](../research/08-aegis-redteam-remediation.md).

- **Trusted recorder.** F2 evidence assumes the host and the Aegis process are
  not compromised. A compromised host can fabricate a consistent proof. TEE
  attestation and independent witnesses are future rungs.
- **Coverage.** v0 observes files inside the trial copy (minus excludes). It
  does not observe network calls, process effects, message sends, payments or
  screen actions; those can happen outside the observed surface unless the OS
  sandbox denies them.
- **OS sandbox limits.** Windows AppContainer blocks loopback and does not
  report per-operation denials. Linux unprivileged Landlock cannot filter TCP
  by destination address and does not filter UDP; the privileged BPF backend
  is host-dependent. macOS and other Unix systems have no qat-sandbox backend;
  `--confine required` will refuse, while `auto`/`off` will run unconfined and
  say so.
- **Commit atomicity.** Optimistic and best-effort across files; not a
  filesystem transaction. A crash between writes can leave a partial commit.
- **Ancestor-swap race.** The Windows commit lock blocks the reproduced
  junction swap; Linux/macOS commit has no equivalent lock. Do not run a
  commit against a workspace a hostile local actor can mutate.
- **Metadata effects.** Read-only attributes and Unix mode bits can be carried
  by commit but are not listed in the receipt or restored by rollback.
- **Alternate streams.** Refused on Windows; not observable in the v1 tree
  schema. Empty directories are also not copied by the snapshot.
- **Target program.** Must be outside the workspace and QAT home. The parent
  directory ACL grant for a tool outside both is narrowed when it would cover
  the workspace or effective home, and the real workspace and home are hidden
  from the child.
- **Timeout descendants.** Output capture is bounded after a timeout; a
  descendant that keeps pipes open now produces a bounded error instead of a
  hang. Unprivileged Linux still lacks a general process-tree kill; do not rely
  on timeout as a containment guarantee.
- **History.** No persistent Aegis ledger across transactions yet; each bundle
  contains only its own records. External witnesses/anchors are future work.
- **Previews and integer bound.** Previews are signed claims. The browser Lens
  rejects integers outside ±2^53−1; Rust verifies full `u64`.
- **Excluded paths.** A command can write `.env` or `target/` inside the trial
  and it will be discarded and not reported. If you need visibility there,
  change `copy_excludes` deliberately (at the cost of copying secrets/build
  artifacts).
- **Windows hidden-path ACLs.** AppContainer runs add a deny ACE for a
  temporary SID to hidden paths, including `%USERPROFILE%\.qat` when it exists.
  Normal exit revokes it; interrupted runs can leave entries. Long-lived
  profiles can accumulate hundreds of entries; a sandbox launch may then fail
  with `GetNamedSecurityInfoW failed: 122`. Use an isolated `QAT_HOME` for test
  harnesses, and clean accumulated AppContainer ACEs from the QAT home if that
  occurs.
- **Previews.** Opt-in; can leak content; signed but not independently
  recomputable.
- **The policy is not a safety proof.** A proof of a bad policy's verdict is a
  valid proof of that verdict, not a guarantee that the policy was wise.
- **The human layer.** A signed Oracle decision proves a key signed a response
  bound to a request; it does not prove the operator was competent, unbiased,
  authorized in law, or backed by insurance.
- **Authorization binding is an optional preview, not token validation.** A
  receipt may carry a hash-only `authorization` object (kind, SHA-256 digest,
  optional unverified `action_id`/`issuer`); it does not validate a WAG token
  or Agent Passport. No signature, issuer, audience, expiry, revocation, DPoP,
  nonce, action-id-equality or issuer-pinning check is implemented. It is
  optional unless a verifier uses the strict flags. The full
  `qat-authorization-binding/1` / receipt-v2 profile, per-call receipts,
  cross-call chains, token issuance and TEE/PQC remain unimplemented.

## 7. Relationship to the rest of QAT

- `qat proxy` / `qat wrap` gate MCP tool calls **before** they reach a server.
  Aegis governs the effects of a command **after** a bounded trial. They can
  share a QAT home/ledger and evidence.
- `qat proof verify`, `qat dossier`, `qat evidence-room`, `qat controls` and
  `qat proof redact` work on Sijill proofs; Aegis proofs are Sijill-compatible.
  Note that redacted projections are unsigned and are not a substitute for the
  original bundle.
- `qat-oracle` provides signed human finality; `qat-probe` provides
  proof-of-finding for MCP targets.
- `qat exec` runs a Wasm module in a capability-safe kernel; Aegis can wrap an
  action that invokes it, but does not replace it.

## 8. Quick recipes

**Run a formatter and inspect before committing**

```bash
qat aegis run --workspace . --preview -- <formatter> .
qat aegis run --workspace . --commit -- <formatter> .
```

**Allow a command to spawn processes** (e.g. a test runner), edit the policy:

```json
{ "schema": "qat-aegis.policy/1", "allow_process_create": true }
```

Pass it with `--policy policy.json`. The rest of the defaults still apply.

**Allow deletion of generated files only**

```json
{
  "schema": "qat-aegis.policy/1",
  "allow_write": ["build/**", "dist/**"],
  "allow_delete": true,
  "max_files_changed": 100,
  "commit_only_on_success": true
}
```

**Verify a bundle someone sent you**

```bash
qat aegis verify received.aegis.json --public-key <their-pinned-key>
```

If the command fails, do not commit. Adjust the command or the policy; never
weaken the policy just to get a pass.

## 9. Development

```bash
cargo test -p qat-aegis          # unit + integration tests
cargo test -p qat-aegis --lib
```

On Windows the suite currently runs 48 tests (22 unit, 15 integration, 11 composition); the
ADS unit test is Windows-only. The first post-review remediation is recorded
in [`research/08-aegis-redteam-remediation.md`](../research/08-aegis-redteam-remediation.md).

The crate lives in [`crates/qat-aegis`](../crates/qat-aegis). The CLI wiring is
in [`crates/qat-cli/src/aegis.rs`](../crates/qat-cli/src/aegis.rs). The browser
Lens is [`docs/aegis.html`](aegis.html) + [`docs/aegis.js`](aegis.js). The
proof-of-effect specification is
[`docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md`](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md).
