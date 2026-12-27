#!/usr/bin/env python3
"""QAT signed evidence hooks for Claude Code.

Invoked by the root plugin's ``hooks/hooks.json`` once per Claude Code hook
event. Reads the hook JSON from stdin and records hash-only, signed QAT ledger
nodes. Signs nothing itself: the QAT CLI (``qat ledger append`` / ``qat replay``
/ ``qat proof verify`` / ``qat ledger verify``) does all hashing, signing and
verification.

What is recorded
----------------
* SessionStart, PreToolUse, PostToolUse, PostToolUseFailure and SessionEnd
  lifecycle nodes in the local signed ledger (``QAT_HOME``, default ``~/.qat``).
* Per-tool: ``tool_name``, ``tool_use_id``, SHA-256 of the canonical JSON of
  ``tool_input`` and (when present) ``tool_response``, ``is_error``, ``cwd``,
  ``session_id`` and the hook event name.
* For ``Write``, ``Edit``, ``MultiEdit`` and ``NotebookEdit``: the target file
  path plus SHA-256 before (PreToolUse) and after (PostToolUse /
  PostToolUseFailure) the tool ran. ``NotebookEdit`` uses ``notebook_path``.
* At SessionEnd: an end node, then a signed ``.qat-proof`` exported with
  ``qat replay --proof`` and checked with ``qat proof verify`` and
  ``qat ledger verify``. Results are written to state and to a
  ``.proof-status.json`` sidecar.

Raw ``tool_input``, ``tool_response``, command text, file contents and prompt
text are NEVER written to the ledger, state, proof or diagnostics. Only their
SHA-256 digests (and byte lengths) are recorded. A file path is recorded only
for the four file tools and for path-policy denials.

Canonical JSON is UTF-8 ``json.dumps(value, sort_keys=True, separators=(",", ":"),
ensure_ascii=False)``. ``tool_input`` / ``tool_response`` are hashed as parsed
JSON, not as raw stdin bytes.

Deny policy (optional, deterministic)
-------------------------------------
Looked up at ``QAT_CLAUDE_POLICY`` (explicit) or
``<hook cwd>/.qat/claude-evidence-policy.json``. JSON object with only these
optional keys, each a list of strings:

* ``deny_tools`` - exact tool names to deny (e.g. ``["WebFetch"]``).
* ``deny_bash_patterns`` - Python regexes, ``re.search`` against the ``command``
  of the ``Bash`` tool. Empty strings are allowed and match every Bash call.
* ``deny_paths`` - ``fnmatch`` patterns matched against the raw path, normalized
  absolute path, cwd-relative path and basename of the four file tools.

If a policy file exists but is missing (when explicitly configured), unreadable,
not valid JSON, not an object, has an unknown key, has a non-list/non-string
value, or has an invalid regex, PreToolUse fails CLOSED and denies that tool
call with a reason explaining the policy error. If no policy file exists and
``QAT_CLAUDE_POLICY`` is not set, no policy applies. Only PreToolUse consults
the policy; other events never fail because of a malformed policy.

A deny decision does not depend on evidence recording: if the QAT CLI is
missing or the ledger append fails, the deny JSON is still emitted. Evidence
errors are reported on stderr and fail OPEN (exit 0, no stdout) for allowed
tool calls and for all other events, so a broken QAT install never bricks a
session unless a deny rule matched.

State
-----
``QAT_HOME/claude-evidence/<session-id>.json`` (hash-only metadata, pending
file hashes for before/after pairing, node chain ids, error list, proof status),
``<session-id>.qat-proof`` and ``<session-id>.proof-status.json``. Session ids
that are not filesystem-safe are sanitized with a short hash suffix so state
cannot escape the directory. State writes are atomic and serialized with a
per-session lock file.

Environment
-----------
``QAT_BIN`` (default: ``qat`` on PATH), ``QAT_HOME`` (default: ``~/.qat``),
``QAT_CLAUDE_POLICY`` (optional policy path), ``QAT_CLAUDE_TIMEOUT`` (seconds
per QAT CLI call, default 10).

Exit code is 0 on all handled paths; anything else is a bug and still caught to
fail open. A PreToolUse deny prints exactly one JSON object to stdout:

    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
     "permissionDecision": "deny", "permissionDecisionReason": "..."}}

Trust limits: hooks run as ordinary processes outside Claude Code's sandbox;
file hashes cover only the four file tools' target files; Bash effects are not
observed unless routed through QAT's proxy/aegis; the local signing key is
self-consistent unless pinned out of band; the deny hook is an extra
deterministic control, not a replacement for OS sandboxing/permissions; users
can disable hooks unless managed settings enforce them.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator, Optional

PROTOCOL = "qat-claude-evidence/1"
PLUGIN_VERSION = "2.7.0"
STATE_DIR_NAME = "claude-evidence"
FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
POLICY_KEYS = ("deny_tools", "deny_bash_patterns", "deny_paths")
DEFAULT_POLICY_REL = os.path.join(".qat", "claude-evidence-policy.json")
DEFAULT_QAT_TIMEOUT = 10.0
SESSION_END_BUDGET_SECONDS = 25.0
LOCK_TIMEOUT_SECONDS = 10.0
ERROR_LIMIT = 25
MAX_FIELD_CHARS = 500

_WINDOWS_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.IGNORECASE)
_SAFE_SESSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_SAFE_LABEL_PART = re.compile(r"[^A-Za-z0-9_.:-]+")


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def now_us() -> int:
    return int(time.time() * 1_000_000)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[bool, Optional[str], Optional[str]]:
    """Return ``(exists, hex_digest, error)`` for a regular file.

    A missing file is ``(False, None, None)``. An existing but unreadable or
    non-regular target is ``(True, None, error)`` so the evidence never claims
    a hash it could not compute.
    """
    try:
        info = path.stat()
    except FileNotFoundError:
        return False, None, None
    except OSError as exc:
        return False, None, _os_error(exc)
    try:
        import stat as _stat

        if not _stat.S_ISREG(info.st_mode):
            return True, None, "target is not a regular file"
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return True, digest.hexdigest(), None
    except OSError as exc:
        return True, None, _os_error(exc)


def _os_error(exc: OSError) -> str:
    detail = exc.strerror or str(exc)
    return f"{type(exc).__name__}: {detail}"


def clip(text: Any, limit: int = MAX_FIELD_CHARS) -> str:
    value = str(text)
    return value if len(value) <= limit else value[: limit - 3] + "..."


def resolve_path(raw_path: str, cwd: str) -> Path:
    path = Path(os.path.expanduser(raw_path))
    if not path.is_absolute():
        path = Path(cwd or os.getcwd()) / path
    return Path(os.path.abspath(str(path)))


def state_dir_for(qat_home: Path) -> Path:
    return qat_home / STATE_DIR_NAME


def safe_session_key(session_id: str) -> str:
    """Return a filename-safe key; ordinary ids (UUIDs etc.) pass through."""
    if (
        _SAFE_SESSION.fullmatch(session_id)
        and ".." not in session_id
        and not _WINDOWS_RESERVED.fullmatch(session_id)
    ):
        return session_id
    base = _SAFE_LABEL_PART.sub("_", session_id).strip("._-")[:64] or "session"
    suffix = hashlib.sha256(session_id.encode("utf-8", "replace")).hexdigest()[:12]
    return f"s-{base}-{suffix}"


def safe_label_part(tool_name: str) -> str:
    part = _SAFE_LABEL_PART.sub("_", tool_name).strip("_")[:64]
    return part or "unknown"


def default_qat_home() -> Path:
    explicit = os.environ.get("QAT_HOME", "").strip()
    if explicit:
        return Path(os.path.abspath(os.path.expanduser(explicit)))
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    return Path(os.path.abspath(os.path.join(home, ".qat")))


def resolve_qat_bin() -> str:
    explicit = os.environ.get("QAT_BIN", "").strip()
    if explicit:
        return explicit
    return shutil.which("qat") or "qat"


def base_timeout() -> float:
    raw = os.environ.get("QAT_CLAUDE_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_QAT_TIMEOUT
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_QAT_TIMEOUT
    if value != value or value <= 0:  # NaN or non-positive
        return DEFAULT_QAT_TIMEOUT
    return min(value, 120.0)


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------


class PolicyError(Exception):
    def __init__(self, message: str, path: Optional[Path] = None):
        super().__init__(message)
        self.path = path


@dataclasses.dataclass
class Denial:
    kind: str
    detail: str
    index: Optional[int] = None
    rule: Optional[str] = None


@dataclasses.dataclass
class Policy:
    path: str
    deny_tools: list[str]
    deny_paths: list[str]
    deny_bash_patterns: list[tuple[int, str, "re.Pattern[str]"]]


def policy_path_for(cwd: str) -> tuple[Path, bool]:
    """Return ``(path, explicitly_configured)``."""
    explicit = os.environ.get("QAT_CLAUDE_POLICY", "").strip()
    if explicit:
        path = Path(os.path.expanduser(explicit))
        if not path.is_absolute():
            path = Path(cwd or os.getcwd()) / path
        return Path(os.path.abspath(str(path))), True
    base = Path(os.path.abspath(cwd or os.getcwd()))
    return base / DEFAULT_POLICY_REL, False


def _string_list(raw: dict, key: str, path: Path) -> list[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise PolicyError(f"{key} must be a list of strings", path)
    return list(value)


def load_policy(cwd: str) -> tuple[Optional[Policy], Optional[Path]]:
    """Load the deny policy. Returns ``(None, None)`` when none is configured."""
    path, explicit = policy_path_for(cwd)
    try:
        exists = path.exists()
    except OSError as exc:
        raise PolicyError(f"cannot access policy file: {_os_error(exc)}", path)
    if not exists:
        if explicit:
            raise PolicyError(f"QAT_CLAUDE_POLICY is set but the file does not exist: {path}", path)
        return None, None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy file: {clip(exc, 300)}", path)
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})", path)
    if not isinstance(raw, dict):
        raise PolicyError("top-level JSON value must be an object", path)
    unknown = sorted(set(raw) - set(POLICY_KEYS))
    if unknown:
        raise PolicyError(
            f"unknown key(s): {', '.join(unknown)}; allowed keys: {', '.join(POLICY_KEYS)}", path
        )
    deny_tools = _string_list(raw, "deny_tools", path)
    deny_paths = _string_list(raw, "deny_paths", path)
    deny_bash = _string_list(raw, "deny_bash_patterns", path)
    compiled: list[tuple[int, str, "re.Pattern[str]"]] = []
    for index, pattern in enumerate(deny_bash):
        try:
            compiled.append((index, pattern, re.compile(pattern)))
        except re.error as exc:
            raise PolicyError(f"deny_bash_patterns[{index}] is not a valid regex: {clip(exc, 200)}", path)
    return Policy(str(path), deny_tools, deny_paths, compiled), path


def path_candidates(raw_path: str, cwd: str) -> list[str]:
    """Lexical forms of a target path for fnmatch; symlinks are not resolved."""
    candidates: list[str] = []

    def add(value: Optional[str]) -> None:
        if value and value not in candidates:
            candidates.append(value)

    resolved = resolve_path(raw_path, cwd)
    base = os.path.abspath(cwd or os.getcwd())
    add(raw_path)
    add(raw_path.replace("\\", "/"))
    add(str(resolved))
    add(str(resolved).replace("\\", "/"))
    try:
        rel = os.path.relpath(str(resolved), base)
    except ValueError:  # different drive on Windows
        rel = ""
    if rel and not rel.startswith(".."):
        add(rel)
        add(rel.replace("\\", "/"))
    add(resolved.name)
    return candidates


def evaluate_policy(policy: Policy, tool_name: str, tool_input: Any, cwd: str) -> Optional[Denial]:
    for index, name in enumerate(policy.deny_tools):
        if tool_name == name:
            return Denial(
                kind="deny_tools",
                index=index,
                rule=name,
                detail=f'tool "{tool_name}" is denied by deny_tools[{index}]',
            )
    if tool_name in FILE_TOOLS and isinstance(tool_input, dict):
        raw_path = target_file_path(tool_name, tool_input)
        if raw_path:
            candidates = path_candidates(raw_path, cwd)
            for index, pattern in enumerate(policy.deny_paths):
                if any(fnmatch.fnmatch(candidate, pattern) for candidate in candidates):
                    return Denial(
                        kind="deny_paths",
                        index=index,
                        rule=pattern,
                        detail=f'file path "{raw_path}" matches deny_paths[{index}] ("{pattern}")',
                    )
    if tool_name == "Bash" and isinstance(tool_input, dict):
        command = tool_input.get("command")
        if isinstance(command, str):
            for index, pattern, regex in policy.deny_bash_patterns:
                if regex.search(command):
                    return Denial(
                        kind="deny_bash_patterns",
                        index=index,
                        rule=pattern,
                        detail=f'Bash command matches deny_bash_patterns[{index}] ("{pattern}")',
                    )
    return None


def deny_reason(denial: Denial) -> str:
    if denial.kind == "invalid_policy":
        return f"qat-evidence: deny policy is invalid or unreadable (failing closed): {denial.detail}"
    return f"qat-evidence: denied by policy ({denial.kind}): {denial.detail}"


def deny_output(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


# ---------------------------------------------------------------------------
# QAT CLI
# ---------------------------------------------------------------------------


class EvidenceError(Exception):
    pass


class LockTimeout(EvidenceError):
    pass


def encode_attribute(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if value is None:
        return "null"
    return json.dumps(str(value), ensure_ascii=False)


def run_qat(args: list[str], ctx: "Context", timeout: Optional[float] = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["QAT_HOME"] = str(ctx.qat_home)
    command = [ctx.qat_bin] + args
    limit = ctx.base_timeout if timeout is None else max(1.0, min(timeout, ctx.base_timeout))
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=limit,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        raise EvidenceError(
            f"QAT CLI not found: {ctx.qat_bin!r} (set QAT_BIN or put qat on PATH)"
        )
    except subprocess.TimeoutExpired:
        raise EvidenceError(f"QAT CLI timed out after {limit:g}s: qat {args[0] if args else ''}")
    except OSError as exc:
        raise EvidenceError(f"could not run QAT CLI {ctx.qat_bin!r}: {_os_error(exc)}")


def append_node(ctx: "Context", label: str, attributes: dict, parent: Optional[str]) -> dict:
    args = ["ledger", "append", "--kind", "syscall-event", "--evidence", "observed", "--label", label]
    if parent:
        args += ["--parent", parent]
    for key in sorted(attributes):
        args += ["--attribute", f"{key}={encode_attribute(attributes[key])}"]
    args.append("--json")
    proc = run_qat(args, ctx)
    if proc.returncode != 0:
        detail = clip((proc.stderr or proc.stdout or "").strip(), 400)
        raise EvidenceError(f"qat ledger append exited {proc.returncode}: {detail or 'no output'}")
    try:
        node = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"qat ledger append did not print JSON: {exc}")
    if not isinstance(node, dict) or not isinstance(node.get("id"), str) or not node["id"]:
        raise EvidenceError("qat ledger append JSON has no node id")
    return node


# ---------------------------------------------------------------------------
# state
# ---------------------------------------------------------------------------


def new_state(ctx: "Context") -> dict:
    stamp = now_us()
    return {
        "protocol": PROTOCOL,
        "plugin_version": PLUGIN_VERSION,
        "session_id": ctx.session_id,
        "created_at_us": stamp,
        "updated_at_us": stamp,
        "cwd": ctx.cwd,
        "qat_bin": ctx.qat_bin,
        "qat_home": str(ctx.qat_home),
        "last_node_id": None,
        "nodes": [],
        "pending": {},
        "handled_tool_events": {},
        "counts": {"start": 0, "pre": 0, "post": 0, "failure": 0, "denied": 0, "end": 0, "errors": 0},
        "errors": [],
        "proof": None,
    }


def note_error(state: dict, event: str, message: str) -> None:
    errors = state.setdefault("errors", [])
    errors.append({"at_us": now_us(), "event": event, "message": clip(message, MAX_FIELD_CHARS)})
    if len(errors) > ERROR_LIMIT:
        del errors[: len(errors) - ERROR_LIMIT]
    counts = state.setdefault("counts", {})
    counts["errors"] = int(counts.get("errors", 0)) + 1


def load_state(ctx: "Context") -> dict:
    path = ctx.state_path
    if not path.exists():
        return new_state(ctx)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("counts"), dict):
            raise ValueError("state JSON is not a QAT claude-evidence object")
        state = new_state(ctx)
        state.update(raw)
        counts = state["counts"]
        for key in ("start", "pre", "post", "failure", "denied", "end", "errors"):
            counts.setdefault(key, 0)
        if not isinstance(state.get("nodes"), list):
            state["nodes"] = []
        if not isinstance(state.get("pending"), dict):
            state["pending"] = {}
        if not isinstance(state.get("handled_tool_events"), dict):
            state["handled_tool_events"] = {}
        if not isinstance(state.get("errors"), list):
            state["errors"] = []
        state["session_id"] = ctx.session_id
        state["cwd"] = ctx.cwd
        state["qat_bin"] = ctx.qat_bin
        state["qat_home"] = str(ctx.qat_home)
        return state
    except Exception as exc:  # corrupt state must not brick the hook
        backup = path.with_name(f"{path.name}.corrupt-{now_us()}")
        try:
            os.replace(path, backup)
        except OSError:
            pass
        state = new_state(ctx)
        note_error(state, "state", f"unreadable state file moved to {backup.name}: {clip(exc, 300)}")
        return state


def save_state(ctx: "Context", state: dict) -> None:
    state["protocol"] = PROTOCOL
    state["plugin_version"] = PLUGIN_VERSION
    state["updated_at_us"] = now_us()
    tmp = ctx.state_path.with_name(
        f"{ctx.state_path.name}.tmp-{os.getpid()}-{os.urandom(4).hex()}"
    )
    data = json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(data)
        os.replace(tmp, ctx.state_path)
    finally:
        with contextlib.suppress(OSError):
            if tmp.exists():
                tmp.unlink()


@contextlib.contextmanager
def state_lock(state_path: Path) -> Iterator[None]:
    """Serialize read-modify-write of one session's state across hook processes."""
    lock_path = state_path.with_name(state_path.name + ".lock")
    with open(lock_path, "a+b") as handle:
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(f"timed out waiting for state lock {lock_path.name}")
                    time.sleep(0.05)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(f"timed out waiting for state lock {lock_path.name}")
                    time.sleep(0.05)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def record_node(ctx: "Context", state: dict, label: str, attributes: dict, role: str) -> Optional[dict]:
    """Append one ledger node, updating last_node_id; record failures in state."""
    node: Optional[dict] = None
    try:
        node = append_node(ctx, label, attributes, state.get("last_node_id"))
    except EvidenceError as exc:
        note_error(state, role, str(exc))
    if node is not None:
        state["last_node_id"] = node["id"]
        state["nodes"].append(
            {
                "id": node["id"],
                "label": label,
                "sequence": node.get("sequence"),
                "parents": node.get("parents", []),
                "at_us": now_us(),
            }
        )
    return node


# ---------------------------------------------------------------------------
# hook context and shared attribute building
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Context:
    event: str
    cwd: str
    session_id: str
    safe_id: str
    qat_bin: str
    qat_home: Path
    state_dir: Path
    state_path: Path
    base_timeout: float


def build_context(payload: dict, event: str) -> Context:
    raw_cwd = payload.get("cwd")
    cwd = os.path.abspath(str(raw_cwd)) if isinstance(raw_cwd, str) and raw_cwd else os.getcwd()
    raw_session = payload.get("session_id")
    session_id = clip(str(raw_session), 256) if raw_session not in (None, "") else "unknown"
    safe_id = safe_session_key(session_id)
    qat_home = default_qat_home()
    state_dir = state_dir_for(qat_home)
    return Context(
        event=event,
        cwd=cwd,
        session_id=session_id,
        safe_id=safe_id,
        qat_bin=resolve_qat_bin(),
        qat_home=qat_home,
        state_dir=state_dir,
        state_path=state_dir / f"{safe_id}.json",
        base_timeout=base_timeout(),
    )


def common_attrs(ctx: Context, payload: dict, phase: str) -> dict:
    attrs: dict[str, Any] = {
        "protocol": PROTOCOL,
        "plugin_version": PLUGIN_VERSION,
        "phase": phase,
        "hook_event_name": ctx.event,
        "session_id": ctx.session_id,
        "cwd": ctx.cwd,
    }
    permission_mode = payload.get("permission_mode")
    if isinstance(permission_mode, str) and permission_mode:
        attrs["permission_mode"] = clip(permission_mode, 80)
    tool_name = payload.get("tool_name")
    if isinstance(tool_name, str) and tool_name:
        attrs["tool_name"] = clip(tool_name, 200)
    tool_use_id = payload.get("tool_use_id")
    if isinstance(tool_use_id, str) and tool_use_id:
        attrs["tool_use_id"] = clip(tool_use_id, 200)
    return attrs


def target_file_path(tool_name: str, tool_input: Any) -> Optional[str]:
    if not isinstance(tool_input, dict):
        return None
    keys = ("notebook_path", "file_path") if tool_name == "NotebookEdit" else ("file_path",)
    for key in keys:
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def file_attrs_for_target(ctx: Context, raw_path: Optional[str], prefix: str) -> tuple[dict, Optional[Path]]:
    """Compute ``<prefix>_exists`` / ``<prefix>_sha256`` attrs for a target file."""
    attrs: dict[str, Any] = {"file_path_known": raw_path is not None}
    if raw_path is None:
        attrs["file_path"] = None
        attrs["file_path_abs"] = None
        attrs[f"{prefix}_exists"] = None
        attrs[f"{prefix}_sha256"] = None
        return attrs, None
    abs_path = resolve_path(raw_path, ctx.cwd)
    exists, digest, error = sha256_file(abs_path)
    attrs["file_path"] = raw_path
    attrs["file_path_abs"] = str(abs_path)
    attrs[f"{prefix}_exists"] = exists
    attrs[f"{prefix}_sha256"] = digest
    if error:
        attrs[f"{prefix}_error"] = clip(error, 300)
    return attrs, abs_path


# ---------------------------------------------------------------------------
# event handlers
# ---------------------------------------------------------------------------


def handle_session_start(payload: dict, ctx: Context) -> None:
    try:
        ctx.state_dir.mkdir(parents=True, exist_ok=True)
        with state_lock(ctx.state_path):
            state = load_state(ctx)
            attrs = common_attrs(ctx, payload, "session-start")
            for key in ("source", "model", "agent_type"):
                value = payload.get(key)
                if isinstance(value, str) and value:
                    attrs[key] = clip(value, 120)
            attrs["resumed_existing_state"] = bool(state["nodes"])
            state["counts"]["start"] = int(state["counts"].get("start", 0)) + 1
            record_node(ctx, state, "claude-code:session-start", attrs, "session-start")
            save_state(ctx, state)
    except Exception as exc:  # evidence must not brick SessionStart
        print(f"qat-evidence: session-start evidence error (ignored): {clip(exc, 300)}", file=sys.stderr)


def _pre_decision(ctx: Context, payload: dict) -> tuple[Optional[Denial], Optional[str]]:
    """Return ``(denial, policy_source)``. Policy errors become denials."""
    tool_name = payload.get("tool_name")
    tool_name = tool_name if isinstance(tool_name, str) else ""
    try:
        policy, path = load_policy(ctx.cwd)
    except PolicyError as exc:
        return Denial(kind="invalid_policy", detail=str(exc)), str(exc.path) if exc.path else None
    if policy is None:
        return None, None
    try:
        return evaluate_policy(policy, tool_name, payload.get("tool_input"), ctx.cwd), policy.path
    except Exception as exc:  # defensive: a policy-evaluation bug fails closed
        return Denial(kind="invalid_policy", detail=f"policy evaluation failed: {clip(exc, 200)}"), policy.path


def handle_pre_tool_use(payload: dict, ctx: Context) -> Optional[dict]:
    denial, policy_source = _pre_decision(ctx, payload)
    tool_name = payload.get("tool_name")
    tool_name = tool_name if isinstance(tool_name, str) else ""
    tool_input = payload.get("tool_input")
    tool_use_id = payload.get("tool_use_id")
    tool_use_id = tool_use_id if isinstance(tool_use_id, str) and tool_use_id else ""

    # Recording is best-effort: the deny decision never depends on it.
    try:
        ctx.state_dir.mkdir(parents=True, exist_ok=True)
        with state_lock(ctx.state_path):
            state = load_state(ctx)
            # Claude Code may retry a hook for the same tool call (2.1.354+).
            # The first delivery owns the ledger node and the pending before-state.
            # A retried PreToolUse still re-evaluates the policy above, so a deny
            # decision is never weakened by deduplication.
            handled = state.setdefault("handled_tool_events", {})
            pre_key = f"pre:{tool_use_id}" if tool_use_id else ""
            if pre_key and isinstance(handled.get(pre_key), dict):
                state["counts"]["duplicates"] = int(state["counts"].get("duplicates", 0)) + 1
                save_state(ctx, state)
                if denial is not None:
                    return deny_output(deny_reason(denial))
                return None
            attrs = common_attrs(ctx, payload, "pre-tool-use")
            attrs["decision"] = "deny" if denial is not None else "allow"
            attrs["tool_input_sha256"] = sha256_json(tool_input)
            attrs["tool_input_len"] = len(canonical_json(tool_input))
            attrs["tool_input_present"] = "tool_input" in payload
            attrs["policy_source"] = policy_source
            attrs["policy_checked"] = policy_source is not None

            is_file_tool = tool_name in FILE_TOOLS
            raw_path: Optional[str] = None
            abs_path: Optional[Path] = None
            if is_file_tool:
                raw_path = target_file_path(tool_name, tool_input)
                file_attrs, abs_path = file_attrs_for_target(ctx, raw_path, "before")
                attrs.update(file_attrs)

            if denial is not None:
                attrs["deny_kind"] = denial.kind
                attrs["deny_rule"] = denial.rule
                attrs["deny_rule_index"] = denial.index
                attrs["decision_reason"] = clip(deny_reason(denial), MAX_FIELD_CHARS)
                label = f"claude-code:policy-deny:{safe_label_part(tool_name)}"
                state["counts"]["denied"] = int(state["counts"].get("denied", 0)) + 1
                node = record_node(ctx, state, label, attrs, "pre-tool-use-deny")
                if pre_key:
                    handled[pre_key] = {
                        "at_us": now_us(),
                        "node_id": node["id"] if node else None,
                        "decision": "deny",
                    }
                save_state(ctx, state)
            else:
                label = f"claude-code:pre-tool-use:{safe_label_part(tool_name)}"
                state["counts"]["pre"] = int(state["counts"].get("pre", 0)) + 1
                node = record_node(ctx, state, label, attrs, "pre-tool-use")
                if pre_key:
                    handled[pre_key] = {
                        "at_us": now_us(),
                        "node_id": node["id"] if node else None,
                        "decision": "allow",
                    }
                if is_file_tool and tool_use_id:
                    b_exists = attrs.get("before_exists")
                    state["pending"][tool_use_id] = {
                        "tool_name": tool_name,
                        "file_path": raw_path,
                        "file_path_abs": str(abs_path) if abs_path is not None else None,
                        "before_exists": b_exists,
                        "before_sha256": attrs.get("before_sha256"),
                        "pre_node_id": node["id"] if node else None,
                        "created_at_us": now_us(),
                    }
                save_state(ctx, state)
    except Exception as exc:
        print(
            f"qat-evidence: pre-tool-use evidence error (ignored; decision unchanged): {clip(exc, 300)}",
            file=sys.stderr,
        )

    if denial is not None:
        return deny_output(deny_reason(denial))
    return None


def _pop_pending(state: dict, tool_use_id: str) -> Optional[dict]:
    if not tool_use_id:
        return None
    entry = state["pending"].pop(tool_use_id, None)
    return entry if isinstance(entry, dict) else None


def _observe_tool(payload: dict, ctx: Context, event: str, failure: bool) -> None:
    tool_name = payload.get("tool_name")
    tool_name = tool_name if isinstance(tool_name, str) else ""
    tool_input = payload.get("tool_input")
    tool_use_id = payload.get("tool_use_id")
    tool_use_id = tool_use_id if isinstance(tool_use_id, str) else ""

    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    with state_lock(ctx.state_path):
        state = load_state(ctx)
        phase = "post-tool-use-failure" if failure else "post-tool-use"
        event_key = f"{'failure' if failure else 'post'}:{tool_use_id}" if tool_use_id else ""
        handled = state.setdefault("handled_tool_events", {})
        if event_key and isinstance(handled.get(event_key), dict):
            # A retried terminal observation for the same tool call must not append
            # a second node or re-read the file after the pending before-state was
            # consumed (which would falsely report before_known=false).
            state["counts"]["duplicates"] = int(state["counts"].get("duplicates", 0)) + 1
            save_state(ctx, state)
            return
        attrs = common_attrs(ctx, payload, phase)
        attrs["decision"] = "observed"
        attrs["tool_input_sha256"] = sha256_json(tool_input)
        attrs["tool_input_len"] = len(canonical_json(tool_input))
        attrs["is_error"] = bool(failure)

        is_file_tool = tool_name in FILE_TOOLS
        pending = _pop_pending(state, tool_use_id)
        if is_file_tool:
            attrs["pre_state"] = "present" if pending is not None else "missing"

        if failure:
            error = payload.get("error")
            attrs["error_sha256"] = sha256_json(error)
            attrs["error_len"] = len(canonical_json(error))
            attrs["is_interrupt"] = bool(payload.get("is_interrupt", False))
            label = f"claude-code:post-tool-use-failure:{safe_label_part(tool_name)}"
        else:
            response_present = "tool_response" in payload
            attrs["tool_response_present"] = response_present
            attrs["tool_response_sha256"] = sha256_json(payload.get("tool_response"))
            attrs["tool_response_len"] = len(canonical_json(payload.get("tool_response")))
            label = f"claude-code:post-tool-use:{safe_label_part(tool_name)}"

        if is_file_tool:
            raw_path = target_file_path(tool_name, tool_input)
            if raw_path is None and pending is not None:
                raw_path = pending.get("file_path")
            if pending is not None:
                attrs["pre_node_id"] = pending.get("pre_node_id")
                attrs["before_known"] = True
                attrs["before_exists"] = pending.get("before_exists")
                attrs["before_sha256"] = pending.get("before_sha256")
            else:
                attrs["before_known"] = False
                attrs["before_exists"] = None
                attrs["before_sha256"] = None
            file_attrs, _ = file_attrs_for_target(ctx, raw_path, "after")
            attrs.update(file_attrs)

        if failure:
            state["counts"]["failure"] = int(state["counts"].get("failure", 0)) + 1
        else:
            state["counts"]["post"] = int(state["counts"].get("post", 0)) + 1
        node = record_node(ctx, state, label, attrs, phase)
        if event_key:
            handled[event_key] = {
                "at_us": now_us(),
                "node_id": node["id"] if node else None,
                "decision": "observed",
            }
        save_state(ctx, state)


def handle_post_tool_use(payload: dict, ctx: Context) -> None:
    _observe_tool(payload, ctx, "PostToolUse", failure=False)


def handle_post_tool_use_failure(payload: dict, ctx: Context) -> None:
    _observe_tool(payload, ctx, "PostToolUseFailure", failure=True)


def _parse_json_stdout(proc: subprocess.CompletedProcess) -> tuple[Optional[dict], Optional[str]]:
    text = (proc.stdout or "").strip()
    if not text:
        return None, "empty stdout"
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"stdout is not JSON ({exc}): {clip(text, 200)}"
    if not isinstance(value, dict):
        return None, "stdout JSON is not an object"
    return value, None


def handle_session_end(payload: dict, ctx: Context) -> None:
    deadline = time.monotonic() + SESSION_END_BUDGET_SECONDS

    def remaining() -> float:
        return max(1.0, deadline - time.monotonic())

    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    with state_lock(ctx.state_path):
        state = load_state(ctx)
        reason = payload.get("reason")
        reason = clip(reason, 120) if isinstance(reason, str) and reason else "unknown"
        counts = state["counts"]
        pending = state["pending"]
        pending_tools = sorted(
            {str(entry.get("tool_name", "")) for entry in pending.values() if isinstance(entry, dict)}
        )
        attrs = common_attrs(ctx, payload, "session-end")
        attrs["reason"] = reason
        attrs["counts_start"] = int(counts.get("start", 0))
        attrs["counts_pre"] = int(counts.get("pre", 0))
        attrs["counts_post"] = int(counts.get("post", 0))
        attrs["counts_failure"] = int(counts.get("failure", 0))
        attrs["counts_denied"] = int(counts.get("denied", 0))
        attrs["counts_end"] = 1
        attrs["counts_errors"] = int(counts.get("errors", 0))
        attrs["counts_duplicates"] = int(counts.get("duplicates", 0))
        attrs["pending_count"] = len(pending)
        attrs["pending_tools"] = ",".join(pending_tools)

        state["counts"]["end"] = int(counts.get("end", 0)) + 1
        record_node(ctx, state, "claude-code:session-end", attrs, "session-end")
        save_state(ctx, state)

        proof_path = ctx.state_dir / f"{ctx.safe_id}.qat-proof"
        status_path = ctx.state_dir / f"{ctx.safe_id}.proof-status.json"
        proof: dict[str, Any] = {
            "path": str(proof_path),
            "exported_at_us": now_us(),
            "ok": False,
            "proof_verify": None,
            "ledger_verify": None,
        }
        try:
            export = run_qat(["replay", "--proof", str(proof_path)], ctx, timeout=remaining())
            if export.returncode != 0:
                raise EvidenceError(
                    f"qat replay exited {export.returncode}: "
                    f"{clip((export.stderr or export.stdout or '').strip(), 300) or 'no output'}"
                )
            if not proof_path.is_file():
                raise EvidenceError(f"qat replay exited 0 but did not write {proof_path}")
            data = proof_path.read_bytes()
            proof["path"] = str(proof_path)
            proof["sha256"] = sha256_bytes(data)
            proof["size"] = len(data)
            proof["export_exit_code"] = export.returncode

            try:
                verify = run_qat(["proof", "verify", str(proof_path)], ctx, timeout=remaining())
                parsed, parse_error = _parse_json_stdout(verify)
                if parsed is None:
                    raise EvidenceError(
                        f"qat proof verify exited {verify.returncode} without a JSON verdict: {parse_error}"
                    )
                proof["proof_verify"] = parsed
                proof["proof_verify_ok"] = bool(parsed.get("ok") is True and verify.returncode == 0)
            except EvidenceError as exc:
                proof["proof_verify"] = {"ok": False, "error": clip(exc, 300)}
                proof["proof_verify_ok"] = False
                note_error(state, "session-end", f"proof verify: {exc}")

            try:
                ledger = run_qat(["ledger", "verify", "--json"], ctx, timeout=remaining())
                parsed_ledger, parse_error = _parse_json_stdout(ledger)
                if parsed_ledger is None:
                    raise EvidenceError(
                        f"qat ledger verify exited {ledger.returncode} without a JSON verdict: {parse_error}"
                    )
                proof["ledger_verify"] = parsed_ledger
                proof["ledger_verify_ok"] = bool(
                    parsed_ledger.get("valid") is True and ledger.returncode == 0
                )
            except EvidenceError as exc:
                proof["ledger_verify"] = {"valid": False, "error": clip(exc, 300)}
                proof["ledger_verify_ok"] = False
                note_error(state, "session-end", f"ledger verify: {exc}")

            proof["ok"] = bool(proof.get("proof_verify_ok") and proof.get("ledger_verify_ok"))
        except Exception as exc:
            proof["ok"] = False
            proof["error"] = clip(exc, 400)
            note_error(state, "session-end", f"proof export: {exc}")

        state["proof"] = proof
        save_state(ctx, state)

        sidecar = {
            "protocol": PROTOCOL,
            "plugin_version": PLUGIN_VERSION,
            "session_id": ctx.session_id,
            "generated_at_us": now_us(),
            "proof_path": proof.get("path"),
            "proof_sha256": proof.get("sha256"),
            "proof_size": proof.get("size"),
            "proof_ok": proof.get("ok"),
            "proof_verify_ok": proof.get("proof_verify_ok"),
            "ledger_verify_ok": proof.get("ledger_verify_ok"),
            "proof_verify": proof.get("proof_verify"),
            "ledger_verify": proof.get("ledger_verify"),
            "error": proof.get("error"),
        }
        try:
            tmp = status_path.with_name(status_path.name + f".tmp-{os.getpid()}")
            tmp.write_text(json.dumps(sidecar, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
            os.replace(tmp, status_path)
        except OSError as exc:
            note_error(state, "session-end", f"could not write proof status sidecar: {_os_error(exc)}")
            with contextlib.suppress(OSError):
                save_state(ctx, state)

        if proof.get("ok"):
            print(
                f"qat-evidence: signed proof {proof['path']} exported; "
                f"proof_verify ok, ledger_verify valid, sha256={proof.get('sha256')}",
                file=sys.stderr,
            )
        else:
            print(
                f"qat-evidence: proof export/verification failed for session {ctx.session_id}: "
                f"{proof.get('error') or 'see proof_verify / ledger_verify'}",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def dispatch(payload: dict) -> Optional[dict]:
    event = payload.get("hook_event_name")
    if not isinstance(event, str) or not event:
        event = payload.get("event") if isinstance(payload.get("event"), str) else ""
    if event not in (
        "SessionStart",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "SessionEnd",
    ):
        print(f"qat-evidence: ignoring unsupported hook event {event!r}", file=sys.stderr)
        return None
    ctx = build_context(payload, event)
    if event == "SessionStart":
        handle_session_start(payload, ctx)
        return None
    if event == "PreToolUse":
        return handle_pre_tool_use(payload, ctx)
    if event == "PostToolUse":
        handle_post_tool_use(payload, ctx)
        return None
    if event == "PostToolUseFailure":
        handle_post_tool_use_failure(payload, ctx)
        return None
    handle_session_end(payload, ctx)
    return None


def main() -> int:
    try:
        raw = sys.stdin.read()
    except Exception as exc:
        print(f"qat-evidence: could not read stdin (fail-open): {clip(exc, 200)}", file=sys.stderr)
        return 0
    if not raw.strip():
        print("qat-evidence: empty hook stdin (fail-open)", file=sys.stderr)
        return 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"qat-evidence: invalid hook JSON on stdin (fail-open): {exc}", file=sys.stderr)
        return 0
    if not isinstance(payload, dict):
        print("qat-evidence: hook JSON on stdin is not an object (fail-open)", file=sys.stderr)
        return 0
    try:
        output = dispatch(payload)
    except Exception as exc:  # last-resort fail-open; policy denials are returned before this
        print(
            f"qat-evidence: unexpected error (fail-open): {type(exc).__name__}: {clip(exc, 300)}",
            file=sys.stderr,
        )
        return 0
    if output is not None:
        try:
            sys.stdout.write(json.dumps(output, separators=(",", ":"), ensure_ascii=False) + "\n")
            sys.stdout.flush()
        except OSError:
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
