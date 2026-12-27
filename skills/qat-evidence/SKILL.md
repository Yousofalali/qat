---
name: qat-evidence
description: Verify and interpret the signed QAT evidence that the qat plugin's hooks record for a Claude Code session. Use when asked what happened in a session, whether the evidence proves a file change, how to verify a session .qat-proof offline, what was denied by policy, or how to configure the optional deny policy.
---

# QAT evidence for Claude Code sessions

The root `qat` plugin installs hooks that append hash-only, signed nodes to the
local QAT ledger for a Claude Code session and export a signed `.qat-proof` at
`SessionEnd`. This skill explains how to verify that evidence and how far it can
be trusted.

## Where the evidence lives

`QAT_HOME` defaults to `~/.qat` (`%USERPROFILE%\.qat` on Windows).

| Path | What it is |
| --- | --- |
| `QAT_HOME/claude-evidence/<session-id>.qat-proof` | Signed Sijill proof bundle exported at `SessionEnd`. Self-contained; offline-verifiable. |
| `QAT_HOME/claude-evidence/<session-id>.proof-status.json` | Export/verify status recorded by the hook: proof SHA-256, `proof_verify`, `ledger_verify`. |
| `QAT_HOME/claude-evidence/<session-id>.json` | Hook state: node ids/parents, pending before-hashes, counts, errors, proof status. |
| `QAT_HOME/ledger.db` | The local signed ledger all sessions append to. |
| `QAT_HOME/keys/ledger.ed25519` | Local ledger signing key. |

Unsafe session ids are sanitized (`s-<base>-<hash>`), so a session id containing
path separators cannot write outside `claude-evidence/`.

## Verify the proof

These commands need only the `qat` binary and the proof file. `proof verify`
does not read the ledger or the network.

```bash
# Self-consistent check under the key embedded in the proof.
qat proof verify "$QAT_HOME/claude-evidence/<session-id>.qat-proof"

# Identity check: pin the ledger public key you obtained out of band (64 hex).
qat proof verify "$QAT_HOME/claude-evidence/<session-id>.qat-proof" \
  --public-key <ledger-public-key>

# Check the originating ledger's chain, hashes, signatures and parents.
qat ledger verify --json

# Re-export a proof from the ledger at any time (same QAT_HOME).
qat replay --proof "$QAT_HOME/claude-evidence/<session-id>.qat-proof"
```

`ok: true` **without** `--public-key` means "unchanged since it was signed under
the key embedded in the bundle" — it is self-consistent, not proof of who signed
it. With `--public-key`, verification fails unless the bundle was signed by that
exact key. Pin keys out of band when identity matters.

`qat proof verify` also works on a copy of the proof in a different directory or
on a machine with an empty `QAT_HOME`, because the bundle carries its own
records, signatures and public key. A tampered proof fails verification.

## Reading the proof

The proof JSON has `snapshot.records` (ordered) and `snapshot.nodes` (keyed by
node id), plus `ledger_public_key`, `bundle_hash` and `signature`. Each node has
`label`, `attributes`, `parents`, `sequence`, `signature` and `public_key`.

A proof snapshots the **whole shared ledger** at `SessionEnd`, not only one
session. Filter nodes by their `session_id` attribute, and pair a call's pre and
post nodes by `tool_use_id`.

Node labels and their meaning:

| Label | Meaning |
| --- | --- |
| `claude-code:session-start` | Session started (`source`, `model`, `agent_type` when provided). |
| `claude-code:pre-tool-use:<Tool>` | Allowed tool call observed before execution. |
| `claude-code:policy-deny:<Tool>` | Tool call denied by the deterministic deny policy (or invalid policy, fail-closed). |
| `claude-code:post-tool-use:<Tool>` | Tool call completed, with response hash and after-hash for file tools. |
| `claude-code:post-tool-use-failure:<Tool>` | Tool call failed, with error hash and after-hash for file tools. |
| `claude-code:session-end` | Session ended (`reason`, counts, pending tool count); followed by proof export. |

Fields to check (all values are hashes, counts or non-content metadata):

- `tool_input_sha256`, `tool_input_len`, `tool_input_present` — canonical JSON
  hash of `tool_input`.
- `tool_response_sha256`, `tool_response_len`, `tool_response_present`,
  `is_error` — for `PostToolUse`.
- `error_sha256`, `error_len`, `is_interrupt`, `is_error: true` — for
  `PostToolUseFailure` (the error text is hashed, never stored).
- `file_path`, `file_path_abs`, `before_exists`, `before_sha256`,
  `after_exists`, `after_sha256`, `before_known`, `pre_state`, `pre_node_id` —
  for `Write`, `Edit`, `MultiEdit` and `NotebookEdit` only.
- `decision` (`allow`/`deny`/`observed`), `deny_kind` (`deny_tools`,
  `deny_paths`, `deny_bash_patterns`, `invalid_policy`), `deny_rule`,
  `deny_rule_index`, `decision_reason`, `policy_source`, `policy_checked`.
- `counts_start`, `counts_pre`, `counts_post`, `counts_failure`,
  `counts_denied`, `counts_end`, `counts_errors`, `pending_count`,
  `pending_tools` on the end node.

Canonical JSON is UTF-8 `json.dumps(value, sort_keys=True,
separators=(",", ":"), ensure_ascii=False)`. `tool_input` and `tool_response` are
hashed as parsed JSON, not as raw stdin bytes. A missing file has
`before_exists: false` and `before_sha256: null`; a missing `tool_response` is
hashed as JSON `null`.

To check a candidate file against recorded evidence, hash it yourself:
`sha256sum <file>` (PowerShell: `Get-FileHash -Algorithm SHA256 <file>`) and
compare with `after_sha256`. Equality shows the bytes now match the bytes the
hook saw at `PostToolUse`; it does not prove nothing changed in between or later.

## What the evidence proves — and what it does not

**Proves (given a verified proof and a pinned key):**

- The signed nodes existed at export time in the recorded order and parent
  chain, unchanged since signing under the pinned key.
- A hook observed the listed lifecycle events for this session id: a tool call
  was about to run (pre), completed (post), or failed (failure), with the
  recorded input/response/error hash.
- For the four file tools, the target file's SHA-256 at pre time and at post
  time, and whether it existed, as observed by the hook.
- A deny decision matched a specific rule index in the configured policy, or
  the policy was invalid and the hook failed closed.

**Does not prove:**

- **Raw content.** `tool_input`, `tool_response`, prompts, command text and file
  contents are never stored — only their SHA-256 digests. You cannot reconstruct
  what was written, run, or answered from the evidence alone.
- **Bash or other side effects.** The hooks do not observe processes, network,
  environment, or files touched by `Bash`. Only the four file tools' target
  files are hashed. Bash effects are observed only if the command is routed
  through QAT's proxy/Aegis; the evidence hooks are not a sandbox.
- **Complete coverage.** File changes through other tools/paths, renames,
  permissions, metadata, hard links, symlinks, deletions outside those tools,
  or changes after the post hook are invisible. `deny_paths` is lexical
  `fnmatch` matching and does not resolve symlinks.
- **Tamper-proof storage.** Hooks run as ordinary processes outside Claude
  Code's sandbox; anyone with the same user account can modify files, the
  ledger or the signing key. The ledger is tamper-evident through hash chaining
  and signatures, not tamper-proof. The local Ed25519 key is self-consistent
  unless the public key is pinned out of band.
- **That hooks ran.** A session with no nodes may mean hooks were disabled or
  not installed, not that nothing happened. Users can disable plugin hooks
  unless managed settings enforce them. Sessions can also miss events on crash,
  timeout or `QAT_BIN`/Python failure.
- **Safety.** A successful pre hook or an allow decision only means no deny rule
  matched; it is not a judgement that the action is safe. The deny policy is a
  small deterministic extra control, not a replacement for OS sandboxing,
  permissions or review.

## Deny policy (deterministic, optional)

Policy JSON is read from `QAT_CLAUDE_POLICY` (relative paths resolve from the
hook `cwd`) or, if unset, from `<hook cwd>/.qat/claude-evidence-policy.json`.
Only these keys are allowed, each a list of strings:

```json
{
  "deny_tools": ["WebFetch"],
  "deny_bash_patterns": ["curl\\s+", "rm\\s+-rf\\s+/"],
  "deny_paths": ["*.env", "secrets/*"]
}
```

- `deny_tools`: exact tool names.
- `deny_bash_patterns`: Python regexes run with `re.search` against the
  `command` of the `Bash` tool only. An empty pattern matches every Bash call.
- `deny_paths`: `fnmatch` patterns matched against the raw path, normalized
  absolute path, cwd-relative path and basename of the four file tools. `*`
  matches path separators. This is lexical, not a security boundary.

Rule order: `deny_tools`, then `deny_paths`, then `deny_bash_patterns`; the
first match wins. A deny returns
`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}`
and is recorded as a `claude-code:policy-deny:<Tool>` node.

If a policy is configured (`QAT_CLAUDE_POLICY` is set or the default file
exists) but is missing, unreadable, not valid JSON, not an object, has an
unknown key, has a non-list/non-string value, or has an invalid regex,
`PreToolUse` **fails closed** and denies the tool call with the policy error as
the reason. Other events never fail because of a malformed policy. Evidence
failures (missing `qat`, ledger errors) fail open for allowed calls; a deny
decision is emitted even when evidence recording fails. Malformed hook stdin
and unknown events are ignored (exit 0, no stdout).

## If the proof is missing

1. Check `<QAT_HOME>/claude-evidence/<sanitized-session-id>.proof-status.json`
   and `<session-id>.json` under the same directory for `errors`/`proof.error`.
2. Confirm `QAT_BIN` (or `qat` on PATH) and `QAT_HOME` are what you expect; the
   hooks write to the `QAT_HOME` they inherit.
3. `SessionEnd` has a 30 s hook timeout and the script budgets 25 s for export
   plus verification. If the CLI was missing at session end but the ledger
   exists, re-export manually with the same `QAT_HOME`:
   `qat replay --proof <QAT_HOME>/claude-evidence/<sanitized-session-id>.qat-proof`.
4. If `ledger.db` was never written (for example `qat` was missing for the whole
   session), those events were not recorded and cannot be reconstructed from the
   hooks.

Run the plugin's tests with
`python -m unittest discover -s integrations/claude-code/tests -v`.
