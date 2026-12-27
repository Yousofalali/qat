# Claude Code evidence plugin

The root `qat` Claude Code plugin (v2.7.0) ships hash-only, signed evidence
hooks in [`hooks/hooks.json`](../hooks/hooks.json), backed by
[`scripts/qat_evidence.py`](../scripts/qat_evidence.py) and the QAT CLI. This
page covers what is recorded, how to verify it, the optional deny policy, and
the limits. The plugin is **extended in place**: there is one plugin directory
at the repository root, with the existing `qat` MCP server and `qat` skill kept
intact.

**Status:** preview, tested on Windows x64 against the debug `qat.exe` with
Python 3.12 and Claude Code 2.1.358 (`claude plugin validate`). It is not an
audit, not a sandbox and not a complete record of an agent's effects.

## Install and requirements

```text
# From a marketplace (owner-published; see §8 of docs/INTEGRATIONS.md)
/plugin install qat --marketplace Yousofalali/qat

# Or run a local checkout directly (from the qat repository root)
claude --plugin-dir .
```

Requirements:

- **Python 3** on `PATH` (the hooks use exec-form `python` + script args).
- **QAT CLI**: put `qat` on `PATH` or set `QAT_BIN` to the binary. The hooks
  call `qat ledger append`, `qat replay --proof`, `qat proof verify` and
  `qat ledger verify`.
- Optional: `QAT_HOME` (default `~/.qat`) chooses where the ledger, keys,
  state and proofs live; `QAT_CLAUDE_POLICY` selects a deny policy (below);
  `QAT_CLAUDE_TIMEOUT` overrides the per-call CLI timeout (default 10 s).

Validate the plugin manifest locally (from the qat repository root):

```powershell
claude plugin validate . --json
```

## What the hooks record

All five events use the exec form
`{"type":"command","command":"python","args":["${CLAUDE_PLUGIN_ROOT}/scripts/qat_evidence.py"],"timeout":...}`
with an empty matcher (matches every tool/source). `SessionEnd` has a 30 s
timeout because the default 1.5 s budget is too small for proof export; the
script budgets 25 s across the end-node append, export and two verifications.

| Event | Node label | Key recorded fields |
| --- | --- | --- |
| `SessionStart` | `claude-code:session-start` | `source`, `model`, `agent_type` when supplied, `resumed_existing_state` |
| `PreToolUse` | `claude-code:pre-tool-use:<Tool>` or `claude-code:policy-deny:<Tool>` | `decision`, `tool_name`, `tool_use_id`, `tool_input_sha256`, `tool_input_len`, policy decision fields |
| `PostToolUse` | `claude-code:post-tool-use:<Tool>` | `tool_response_sha256`, `tool_response_len`, `is_error: false`, `tool_input_sha256` |
| `PostToolUseFailure` | `claude-code:post-tool-use-failure:<Tool>` | `error_sha256`, `error_len`, `is_interrupt`, `is_error: true` |
| `SessionEnd` | `claude-code:session-end` | `reason`, counts and pending count; then proof export + verification |

Every node also carries `protocol` (`qat-claude-evidence/1`), `plugin_version`,
`phase`, `hook_event_name`, `session_id`, `cwd` and `permission_mode` when
provided; tool nodes add `tool_name` and `tool_use_id`. Nodes are appended with
`qat ledger append --kind syscall-event --evidence observed --label ... --json`
and chained to the previous node of the same session with `--parent`.

**File hashing.** For `Write`, `Edit`, `MultiEdit` and `NotebookEdit` only,
the hook hashes the target file (`file_path`, or `notebook_path` for
`NotebookEdit`) before the tool runs and again after it reports success or
failure. Nodes record `file_path`, `file_path_abs`, `before_exists`,
`before_sha256`, `after_exists`, `after_sha256`, `before_known` and
`pre_node_id`. A file that does not exist yet is `before_exists: false` with a
`null` hash; an unreadable target records `before_error`/`after_error` instead
of a hash. `file_path_abs` is lexically normalized (`abspath`), not
symlink-resolved.

**Everything else** (including `Bash`, `Read`, `WebFetch`, MCP tools) records
only `tool_name`, `tool_use_id`, the canonical `tool_input` hash and length, the
canonical `tool_response` hash and length (or `error` hash on failure),
`is_error`, `cwd` and `session_id`. No target path is recorded for non-file
tools, and no raw command, file content, prompt or tool response is ever
written to state, ledger, proof or diagnostics.

**Canonical hashing.** `tool_input` and `tool_response` are serialized as UTF-8
`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
and SHA-256 hashed. They are hashed as parsed JSON, not as raw stdin bytes. An
absent `tool_response` hashes JSON `null`; on failure the `error` payload is
hashed into `error_sha256`.

### Session end: proof export and verification

At `SessionEnd` the script, in one locked state transaction:

1. appends the end node with `reason`, `counts_start`, `counts_pre`,
   `counts_post`, `counts_failure`, `counts_denied`, `counts_end`,
   `counts_errors`, `pending_count` and `pending_tools`;
2. runs `qat replay --proof <QAT_HOME>/claude-evidence/<session-id>.qat-proof`;
3. runs `qat proof verify <proof>` and `qat ledger verify --json` and records
   both verdicts in the state file and in
   `<session-id>.proof-status.json`;
4. prints a short success/failure line on stderr and exits 0. A proof failure
   never aborts or blocks session shutdown.

The proof snapshots the **whole shared ledger**, not just this session; filter
`snapshot.nodes` by `session_id`. A proof can be verified offline later:

```powershell
qat proof verify "$env:QAT_HOME\claude-evidence\<session-id>.qat-proof"
qat proof verify "$env:QAT_HOME\claude-evidence\<session-id>.qat-proof" --public-key <64-hex>
qat ledger verify --json
qat replay --proof <path>
```

Without `--public-key`, `proof verify` reports `ok: true` when the bundle is
unchanged under the key embedded in it (`key_pinned: false`); that is
**self-consistent only**, not an identity check. Passing the ledger key out of
band with `--public-key` gives a real pin: a wrong key fails. A tampered proof
fails verification. `qat ledger verify` checks the chain, hashes, signatures,
parents and metadata anchor of the ledger it is pointed at; it does not
authenticate anything beyond that ledger.

The evidence and verification flow is also packaged as the
[`qat-evidence` skill](../skills/qat-evidence/SKILL.md), which tells an agent
how to read and verify the proof.

## Optional deterministic deny policy

The policy is read at `PreToolUse` only. Resolution order:

1. `QAT_CLAUDE_POLICY` if set (relative paths resolve from the hook `cwd`);
2. otherwise `<hook cwd>/.qat/claude-evidence-policy.json`, if it exists;
3. otherwise no policy applies.

The file must be a JSON object with **only** these optional keys, each a list
of strings:

```json
{
  "deny_tools": ["WebFetch"],
  "deny_bash_patterns": ["curl\\s+", "rm\\s+-rf\\s+/"],
  "deny_paths": ["*.env", "secrets/*"]
}
```

- `deny_tools` — exact tool names (case-sensitive).
- `deny_paths` — `fnmatch` patterns matched against the raw path, the
  normalized absolute path, the cwd-relative path and the basename of the four
  file tools. `*` matches across path separators. Matching is lexical; symlinks
  are not resolved and `Bash` paths are not checked (use
  `deny_bash_patterns`).
- `deny_bash_patterns` — Python regexes applied with `re.search` to the
  `command` field of the `Bash` tool only. An empty pattern matches every Bash
  call. Regexes are not applied to other tools' inputs.

Rules are evaluated in the order `deny_tools`, `deny_paths`,
`deny_bash_patterns`; the first match wins. A match returns exactly:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"qat-evidence: denied by policy (deny_tools): tool \"Bash\" is denied by deny_tools[0]"}}
```

and records a `claude-code:policy-deny:<Tool>` node with `decision: "deny"`,
`deny_kind`, `deny_rule`, `deny_rule_index`, `decision_reason`,
`policy_source`, `policy_checked: true` and the input hash. `deny_rule` and
`decision_reason` contain the configured pattern/tool/path, never the raw
`Bash` command or file content. Because the hook returns the documented
`PreToolUse` deny shape, the decision applies even in `bypassPermissions` mode;
it is an extra deterministic control, not a sandbox.

### Failure behaviour (stated plainly)

| Situation | Behaviour |
| --- | --- |
| No policy file, `QAT_CLAUDE_POLICY` unset | No policy; calls are recorded as allowed (`policy_checked: false`). |
| Policy exists but is malformed: missing explicit file, unreadable, invalid JSON, non-object, unknown key, non-list/non-string value, invalid regex | `PreToolUse` **fails closed**: the call is denied with a reason saying the deny policy is invalid/unreadable, and a deny node with `deny_kind: "invalid_policy"` is recorded. Other events ignore the policy. This is deliberate: a configured policy that cannot be evaluated must not silently allow tools. |
| A deny rule matched, but `qat` is missing or the ledger append fails | The deny JSON is still emitted; the evidence error is recorded on stderr and in state. Deny never depends on evidence success. |
| Evidence error (`qat` missing, ledger failure) on an allowed call or other event | **Fails open**: exit 0, no stdout, stderr diagnostic, error recorded in state, session continues. A broken QAT install does not brick the session. |
| Invalid/missing hook stdin, non-object JSON, unknown event | Ignored: exit 0, no stdout, stderr diagnostic, no state written. |
| Corrupt state file | Moved aside to `<name>.corrupt-<timestamp>`, error recorded, new state started; the session continues. |
| State lock not acquired within 10 s | That event's evidence is skipped (stderr diagnostic); deny decisions are unaffected. |
| Proof export or verification fails | Recorded in state and the proof-status sidecar; hook exits 0. Re-export with `qat replay --proof <path>` if the ledger still exists. |

## Trust limits

Read these before using the evidence for a decision:

- **Hooks run outside Claude Code's sandbox.** They are ordinary Python
  processes launched by Claude Code; the recorded hashes reflect what the hook
  process could read at hook time. A hook cannot confine the tool and is not an
  OS sandbox.
- **File hashes cover only `Write`, `Edit`, `MultiEdit` and `NotebookEdit`
  targets.** Other files, `Bash` effects, processes, network, environment and
  permissions are not recorded. `Bash` effects are observed only if the command
  is routed through QAT's proxy/Aegis, not by these hooks.
- **No raw content.** Only hashes, lengths and metadata are recorded. You cannot
  reconstruct file contents, commands, tool responses or prompts from the
  evidence, and hashes are not reversible. A matching hash shows equality of
  bytes with a candidate, not what those bytes were.
- **Self-consistent local key unless pinned.** The ledger key lives next to the
  ledger (`QAT_HOME/keys/ledger.ed25519`). `qat proof verify` without
  `--public-key` only checks the bundle against the key embedded in it. Pin the
  ledger public key out of band when signer identity matters.
- **Tamper-evident, not tamper-proof.** A process running as the same user can
  alter the ledger, proofs, state or key. Hash chaining and signatures expose
  edits made through the normal verifier, not a determined local attacker.
- **The deny hook is an extra deterministic control, not a replacement for OS
  sandboxing, Claude Code permissions or review.** It is lexical and covers
  only the configured tools/paths/Bash regexes; an allowed call is not a
  safety verdict.
- **Users can disable hooks.** Unless managed settings enforce plugin hooks,
  the recorded session may be partial or absent because hooks were disabled,
  not because nothing happened. `SessionStart`/`SessionEnd` may also be missing
  on crash or timeout.
- **Retried hook deliveries are deduplicated only per tool call.** Claude Code
  may retry a hook (2.1.354+). `PreToolUse`, `PostToolUse` and
  `PostToolUseFailure` deliveries with the same event and `tool_use_id` are
  recorded once; later deliveries only increment `counts.duplicates` (reported
  as `counts_duplicates` on the end node) and add no node. A retried
  `PreToolUse` still re-evaluates the deny policy, so deduplication never
  weakens a denial. Events without `tool_use_id`, and `SessionStart` /
  `SessionEnd`, are not deduplicated. Deduplication is best-effort: a crash
  between the ledger append and the state save can still leave a duplicate
  node.
- **Not audited.** This is a preview integration. It should not be described as
  a complete record of an agent's behaviour, as an independent attestation, or
  as a sandbox.

## Tests and reproduction

```powershell
# Real-binary hook tests: throwaway QAT_HOME, real qat CLI.
$env:QAT_BIN = "<path-to-qat-binary>"   # optional; defaults to target/debug/qat(.exe) in this repo, then qat on PATH
python -m unittest discover -s integrations/claude-code/tests -v

# Manifest/skill/docs checks run even when qat is absent; real-binary tests skip.
claude plugin validate . --json
```

The suite exercises `SessionStart`/`PreToolUse`/`PostToolUse`/
`PostToolUseFailure`/`SessionEnd` through the same stdin JSON the hooks
receive, retried hook deliveries with the same `tool_use_id` being recorded
once without inventing a missing before-state, checks before/after hashes for all four file tools, the deny rules and
malformed-policy fail-closed behaviour, missing-QAT fail-open and deny
independence, state-lock serialization, unsafe session ids, and offline proof
verification. It scans every file under the temporary `QAT_HOME` (including the
SQLite ledger) for the test secret strings to assert no raw content leaks. It
never touches the real `~/.qat`. Test counts are reported in the test run, not
asserted here.

The tests did not run against a live Claude Code session in this environment;
the hook contract was validated with `claude plugin validate` and by piping
hook JSON into the script, while the full ledger/proof path was exercised with
the real `qat` binary.
