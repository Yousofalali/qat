"""Route a tool action through ``qat aegis run`` and verify the produced bundle.

``qat_aegis_guard`` is a dependency-free convenience layer for agent builders.
It does **not** reimplement policy, sandboxing, signing or proof verification:
it builds argv for the signed ``qat`` binary, invokes the real CLI, and returns
the parsed JSON outcome plus normalised bundle/proof paths.

Honest boundary
---------------

This is **process-level interception for actions you route through the guard**.
It is not syscall interception and it does not instrument arbitrary Python
functions. The callable you pass to :func:`guard_tool` is a *trial action
builder*: it runs in your process and must only return the command to execute
(as a :class:`ToolAction`, an argv sequence, or a shell string). The command
itself runs inside the disposable qat trial copy. Any file write the action
performs happens in that trial; the real workspace is untouched unless you
pass ``commit=True`` and qat's policy verdict is ALLOW.

``--home``, bundle/proof outputs and the qat binary are resolved by the real
CLI. By default the guard does not pass ``--home``, so artifacts land under
the normal QAT home (``QAT_HOME`` or ``~/.qat``). Pass ``home=`` or explicit
``bundle_out=`` / ``proof_out=`` paths to keep them elsewhere. Outputs must be
outside the workspace; qat enforces that.

Tested on Windows x64 against a real debug ``qat.exe`` (AppContainer backend).
POSIX paths are implemented but were not executed on the build host.
"""
from __future__ import annotations

import inspect
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

__all__ = [
    "AegisBlocked",
    "GuardContext",
    "GuardError",
    "GuardInvocationError",
    "GuardResult",
    "QatNotFoundError",
    "ToolAction",
    "find_qat",
    "guard_command",
    "guard_tool",
    "python_command",
    "shell_command",
    "verify_bundle",
]

POLICY_SCHEMA = "qat-aegis.policy/1"
_CONFINE_CHOICES = ("required", "auto", "off")


class GuardError(RuntimeError):
    """Base class for guard failures that are not a policy block."""


class QatNotFoundError(GuardError):
    """The ``qat`` binary could not be located."""


class GuardInvocationError(GuardError):
    """``qat`` exited with an unexpected status or returned unparseable output."""

    def __init__(
        self,
        message: str,
        *,
        argv: Sequence[str] = (),
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.argv = list(argv)
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class AegisBlocked(RuntimeError):
    """Raised by ``raise_on_block=True`` (or ``GuardResult.raise_for_block()``)."""

    def __init__(self, result: "GuardResult") -> None:
        reasons = ", ".join(result.reasons) or "blocked"
        super().__init__(f"QAT Aegis blocked {result.name}: {reasons}")
        self.result = result


# ---------------------------------------------------------------------------
# qat discovery and small path helpers
# ---------------------------------------------------------------------------


def find_qat(qat_bin: str | os.PathLike[str] | None = None) -> str:
    """Locate the qat binary.

    Order: explicit ``qat_bin`` -> ``QAT_BIN`` -> ``target/debug/qat`` in this
    repo -> ``target/release/qat`` -> ``qat`` on ``PATH``.
    """

    def _checked(candidate: str | os.PathLike[str], source: str) -> str:
        path = Path(candidate).expanduser()
        if path.is_file():
            return str(path.resolve())
        raise QatNotFoundError(f"{source} points to a missing qat binary: {candidate}")

    if qat_bin is not None:
        return _checked(qat_bin, "qat_bin")
    env = os.environ.get("QAT_BIN")
    if env:
        return _checked(env, "QAT_BIN")
    suffix = ".exe" if os.name == "nt" else ""
    repo = Path(__file__).resolve().parents[2]
    for profile in ("debug", "release"):
        candidate = repo / "target" / profile / f"qat{suffix}"
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("qat")
    if found:
        return str(Path(found).resolve())
    raise QatNotFoundError(
        "qat binary not found; build it with `cargo build -p qat-cli --bin qat`, "
        "put `qat` on PATH, or set QAT_BIN / pass qat_bin="
    )


def _normalize_path(value: str | os.PathLike[str]) -> Path:
    """Convert qat's ``\\\\?\\`` extended-length output paths to normal paths."""
    text = os.fspath(value)
    if text.startswith("\\\\?\\UNC\\"):
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\"):
        text = text[4:]
    return Path(text)


def _abs_path(value: str | os.PathLike[str]) -> Path:
    return Path(os.fspath(value)).expanduser().resolve(strict=False)


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _short(text: str, limit: int = 4000) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


# ---------------------------------------------------------------------------
# Action construction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolAction:
    """The command to execute inside the qat trial."""

    argv: tuple[str, ...]
    label: str | None = None


def shell_command(command: str) -> tuple[str, ...]:
    """Return argv that runs ``command`` through the platform shell."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("shell command must be a non-empty string")
    if os.name == "nt":
        return ("cmd.exe", "/C", command)
    return ("/bin/sh", "-c", command)


def python_command(*args: str | os.PathLike[str], python_bin: str | None = None) -> tuple[str, ...]:
    """Return argv that runs Python (``-c CODE`` or a workspace-relative script)."""
    if not args:
        raise ValueError("python_command requires at least one argument")
    py = python_bin or sys.executable
    return (os.fspath(py), *(os.fspath(arg) for arg in args))


@dataclass(frozen=True)
class GuardContext:
    """Information passed to a trial action builder.

    ``fn(ctx)`` runs in the caller's process and returns what to execute in the
    trial. Use :meth:`shell` for a Windows ``cmd.exe`` / POSIX ``/bin/sh``
    command, or :meth:`python` to run a Python script from the workspace copy.
    """

    name: str
    workspace: Path
    commit: bool
    python_bin: str

    def shell(self, script: str, *, label: str | None = None) -> ToolAction:
        """Build a shell action executed in the trial working directory."""
        return ToolAction(shell_command(script), label=label)

    def python(self, script: str, *args: Any) -> ToolAction:
        """Build an action that runs ``script`` from the trial workspace.

        ``script`` must be a workspace-relative path (for example
        ``"scripts/write_doc.py"``). qat copies it into the trial, so the
        sandboxed child can read it; the real workspace copy is never modified
        by the script. An absolute path is refused.
        """
        if not isinstance(script, str) or not script:
            raise ValueError("script must be a non-empty workspace-relative path")
        if Path(script).is_absolute() or Path(script).drive:
            raise ValueError(
                "script must be workspace-relative so the trial copy contains it; "
                f"got {script!r}"
            )
        py = Path(self.python_bin).expanduser().resolve(strict=False)
        if _is_within(py, self.workspace):
            raise GuardError(
                f"Python interpreter {py} is inside the workspace {self.workspace}; "
                "qat refuses a target program inside the workspace. Pass a "
                "python_bin= located outside the workspace (and outside the QAT home)."
            )
        return ToolAction(
            python_command(script, *(str(arg) for arg in args), python_bin=self.python_bin),
            label="python",
        )

    def argv(self, *args: str | os.PathLike[str]) -> ToolAction:
        """Build a raw argv action."""
        return ToolAction(tuple(os.fspath(arg) for arg in args))


def _validate_argv(argv: Sequence[Any]) -> ToolAction:
    if not argv:
        raise ValueError("action command must not be empty")
    items: list[str] = []
    for item in argv:
        if isinstance(item, (bytes, bytearray)):
            raise TypeError("action argv entries must be str or os.PathLike, not bytes")
        if not isinstance(item, (str, os.PathLike)):
            raise TypeError(f"action argv entries must be str or os.PathLike, got {type(item).__name__}")
        text = os.fspath(item)
        if not text:
            raise ValueError("action argv entries must not be empty")
        items.append(text)
    return ToolAction(tuple(items))


def _invoke_builder(fn: Callable[..., Any], ctx: GuardContext) -> Any:
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(ctx)
    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if not positional:
        return fn()
    return fn(ctx)


def _resolve_action(fn: Any, ctx: GuardContext, *, _depth: int = 0) -> ToolAction:
    if _depth > 4:
        raise TypeError("action builder returned nested callables too deeply")
    if isinstance(fn, ToolAction):
        return _validate_argv(fn.argv)
    if isinstance(fn, str):
        return ToolAction(shell_command(fn))
    if isinstance(fn, (bytes, bytearray)):
        raise TypeError("action must be a command, not bytes")
    if isinstance(fn, Sequence):
        return _validate_argv(fn)
    if callable(fn):
        produced = _invoke_builder(fn, ctx)
        if inspect.isawaitable(produced):
            if inspect.iscoroutine(produced):
                produced.close()
            raise TypeError(
                "action builder returned an awaitable; the guard is synchronous. "
                "Run blocking guard calls in a worker thread from async frameworks."
            )
        return _resolve_action(produced, ctx, _depth=_depth + 1)
    raise TypeError(
        "fn must be a callable action builder, a command argv sequence, or a shell string; "
        f"got {type(fn).__name__}"
    )


# ---------------------------------------------------------------------------
# Policy and result plumbing
# ---------------------------------------------------------------------------


@contextmanager
def _policy_file(policy: Any) -> Iterator[Path | None]:
    if policy is None:
        yield None
        return
    if isinstance(policy, Mapping):
        if policy.get("schema") != POLICY_SCHEMA:
            raise ValueError(
                f"policy dict must contain 'schema': {POLICY_SCHEMA!r} "
                "(or pass an existing policy file path)"
            )
        with tempfile.TemporaryDirectory(prefix="qat-aegis-policy-") as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(dict(policy), indent=2) + "\n", encoding="utf-8")
            yield path
        return
    if isinstance(policy, (str, os.PathLike)):
        path = _abs_path(policy)
        if not path.is_file():
            raise GuardError(f"policy file not found: {path}")
        yield path
        return
    raise TypeError(f"policy must be None, a mapping, or a file path; got {type(policy).__name__}")


def _parse_json(stdout: str, *, argv: Sequence[str], exit_code: int | None, stderr: str) -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        start = stdout.find("{")
        if start >= 0:
            try:
                payload = json.loads(stdout[start:])
            except json.JSONDecodeError:
                payload = None
        else:
            payload = None
    if not isinstance(payload, dict):
        raise GuardInvocationError(
            f"qat exited {exit_code} without JSON on stdout",
            argv=argv,
            exit_code=exit_code,
            stdout=_short(stdout),
            stderr=_short(stderr),
        )
    return payload


def _run_qat(argv: Sequence[str], *, timeout_s: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise GuardInvocationError(
            f"qat did not finish within {timeout_s:.0f}s (the qat child timeout is enforced "
            "separately; this usually means qat itself hung)",
            argv=argv,
            exit_code=None,
            stdout=_short((error.stdout or "") if isinstance(error.stdout, str) else ""),
            stderr=_short((error.stderr or "") if isinstance(error.stderr, str) else ""),
        ) from error
    except OSError as error:
        raise QatNotFoundError(f"could not start qat at {argv[0]!r}: {error}") from error


@dataclass
class GuardResult:
    """Normalised outcome of one guarded qat Aegis transaction."""

    name: str
    ok: bool
    allowed: bool
    blocked: bool
    committed: bool
    dry_run: bool
    commit_requested: bool
    commit_status: str
    decision: dict[str, Any]
    reasons: list[str]
    effects: list[dict[str, Any]]
    proof: Path
    bundle: Path
    receipt_id: str | None
    public_key: str | None
    verified: bool
    key_pinned: bool
    verification: dict[str, Any]
    confinement: dict[str, Any]
    execution: dict[str, Any]
    workspace: Path
    command: list[str]
    raw: dict[str, Any]
    block_response: Any = field(default=None, repr=False)

    @property
    def failed_checks(self) -> list[str]:
        """Names of failed verification checks (empty when verified)."""
        checks = self.verification.get("checks") or []
        return [str(check.get("id")) for check in checks if not check.get("ok")]

    @property
    def changed_paths(self) -> list[str]:
        """Every observed effect path, allowed or not."""
        return [str(effect.get("path")) for effect in self.effects]

    @property
    def denied_effects(self) -> list[dict[str, Any]]:
        """Effects the policy refused."""
        return [effect for effect in self.effects if not effect.get("allowed")]

    @property
    def exit_code(self) -> int | None:
        """Exit code of the trial command (not of qat)."""
        return self.execution.get("exit_code")

    @property
    def stdout_preview(self) -> str | None:
        """Captured stdout preview (only populated when ``preview=True``)."""
        return self.execution.get("stdout_preview")

    @property
    def stderr_preview(self) -> str | None:
        """Captured stderr preview (only populated when ``preview=True``)."""
        return self.execution.get("stderr_preview")

    def raise_for_block(self) -> "GuardResult":
        """Raise :class:`AegisBlocked` when the policy verdict is BLOCK."""
        if self.blocked:
            raise AegisBlocked(self)
        return self

    def to_dict(self, *, include_raw: bool = False) -> dict[str, Any]:
        """JSON-serialisable view; excludes the huge raw bundle by default."""
        data: dict[str, Any] = {
            "name": self.name,
            "ok": self.ok,
            "allowed": self.allowed,
            "blocked": self.blocked,
            "committed": self.committed,
            "dry_run": self.dry_run,
            "commit_requested": self.commit_requested,
            "commit_status": self.commit_status,
            "decision": self.decision,
            "reasons": self.reasons,
            "effects": self.effects,
            "proof": str(self.proof),
            "bundle": str(self.bundle),
            "receipt_id": self.receipt_id,
            "public_key": self.public_key,
            "verified": self.verified,
            "key_pinned": self.key_pinned,
            "failed_checks": self.failed_checks,
            "confinement": {
                "backend": self.confinement.get("backend"),
                "enforced": self.confinement.get("enforced"),
                "denial_reporting": self.confinement.get("denial_reporting"),
            },
            "execution": {
                key: self.execution.get(key)
                for key in (
                    "exit_code",
                    "timed_out",
                    "duration_ms",
                    "stdout_bytes",
                    "stderr_bytes",
                    "stdout_preview",
                    "stderr_preview",
                )
                if key in self.execution
            },
            "workspace": str(self.workspace),
            "command": list(self.command),
            "block_response": self.block_response,
        }
        if include_raw:
            data["raw"] = self.raw
        return data

    def summary(self) -> str:
        """Short human-readable description suitable for logs or tool output."""
        status = "COMMITTED" if self.committed else self.commit_status.replace("_", " ").upper()
        effects = ", ".join(
            f"{effect.get('kind')} {effect.get('path')}"
            + ("" if effect.get("allowed") else f" [denied: {','.join(effect.get('reasons') or [])}]")
            for effect in self.effects
        ) or "none"
        lines = [
            f"QAT Aegis - {self.name}: {self.decision.get('outcome', '?').upper()} ({status})",
            f"  effects: {effects}",
            f"  proof:   {self.proof}",
            f"  bundle:  {self.bundle}",
            f"  verified under the bundle ledger key: {'yes' if self.verified else 'NO'}",
        ]
        if self.reasons:
            lines.insert(1, f"  reasons: {', '.join(self.reasons)}")
        return "\n".join(lines)


def _result_from_payload(payload: dict[str, Any], *, name: str, workspace: Path, command: list[str]) -> GuardResult:
    try:
        receipt = payload["receipt"]
        decision = receipt["decision"]
        commit = receipt["commit"]
        verification = payload.get("verification") or {}
        proof = _normalize_path(payload["proof"])
        bundle = _normalize_path(payload["bundle"])
    except (KeyError, TypeError) as error:
        raise GuardError(
            f"qat returned JSON without the expected Aegis fields ({error}); "
            f"top-level keys: {sorted(payload)[:12]}"
        ) from error
    if not isinstance(decision, dict) or not isinstance(commit, dict):
        raise GuardError("qat returned malformed decision/commit records")
    for label, path in (("proof", proof), ("bundle", bundle)):
        if not path.is_file():
            raise GuardError(f"qat reported a {label} path that does not exist: {path}")
    outcome = str(decision.get("outcome", ""))
    status = str(commit.get("status", ""))
    effects = list(receipt.get("effects") or [])
    reasons = [str(reason) for reason in (decision.get("reasons") or [])]
    return GuardResult(
        name=name,
        ok=bool(payload.get("ok")),
        allowed=outcome == "allow",
        blocked=outcome == "block",
        committed=status == "committed",
        dry_run=status == "dry_run",
        commit_requested=bool(commit.get("requested")),
        commit_status=status,
        decision=dict(decision),
        reasons=reasons,
        effects=effects,
        proof=proof,
        bundle=bundle,
        receipt_id=receipt.get("id"),
        public_key=payload.get("public_key") or receipt.get("public_key"),
        verified=bool(verification.get("valid")),
        key_pinned=bool(verification.get("key_pinned")),
        verification=dict(verification),
        confinement=dict(receipt.get("confinement") or {}),
        execution=dict(receipt.get("execution") or {}),
        workspace=workspace,
        command=command,
        raw=payload,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def guard_tool(
    name: str,
    fn: Any,
    *,
    workspace: str | os.PathLike[str],
    commit: bool = False,
    policy: str | os.PathLike[str] | Mapping[str, Any] | None = None,
    on_block: Callable[[GuardResult], Any] | None = None,
    raise_on_block: bool = False,
    home: str | os.PathLike[str] | None = None,
    proof_out: str | os.PathLike[str] | None = None,
    bundle_out: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
    confine: str = "required",
    actor: str | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    process_timeout_s: float | None = None,
) -> GuardResult:
    """Run one action through ``qat aegis run`` and return its verified outcome.

    Parameters
    ----------
    name:
        Label used in logs and in ``GuardResult.name``. qat itself receives the
        command; the tool name is not signed into the receipt (the receipt
        records the command digest / argv hash).
    fn:
        Trial action builder. Either a callable ``fn(ctx) -> action`` (or a
        zero-argument callable), a :class:`ToolAction`, an argv sequence, or a
        shell string (run through ``cmd.exe /C`` on Windows or ``/bin/sh -c``
        elsewhere). The callable runs in *your* process and must not perform
        the side effect itself; qat executes only the command it returns.
    workspace:
        Real workspace qat snapshots and (only with ``commit=True``) writes to.
    commit:
        ``False`` (default) is a trial: the real workspace is not modified.
        ``True`` asks qat to apply allowed effects after its preconditions and
        policy verdict pass. A blocked action is never applied.
    policy:
        ``None`` for qat's default policy, a path to a policy JSON file, or a
        mapping with ``"schema": "qat-aegis.policy/1"``. Mappings are written to
        a temporary file for the duration of the run; qat fills omitted fields
        from its defaults.
    on_block:
        Called with the :class:`GuardResult` when the verdict is BLOCK. Its
        return value is stored in ``result.block_response``. Use it to raise a
        framework-specific denial or to return a refusal message. Not called for
        a commit failure where the policy verdict was ALLOW.
    raise_on_block:
        When true, raise :class:`AegisBlocked` after ``on_block`` (if any).
    home, proof_out, bundle_out:
        Passed to qat. Leave them out to use the normal QAT home. Paths must be
        outside the workspace; qat refuses otherwise.
    timeout_ms:
        Wall-clock timeout for the qat trial child.
    confine:
        ``"required"`` (default), ``"auto"``, or ``"off"``. ``"off"`` runs the
        action with the caller's full OS authority outside the trial cwd and is
        for dry-run diagnostics only; qat records it as unconfined and it does
        not verify as a valid Aegis transaction.
    actor:
        Optional actor label recorded in the receipt.
    preview:
        Ask qat for bounded before/after and stdout/stderr previews. Previews
        can contain secrets; they are signed display hints, not proof.
    qat_bin, python_bin:
        Override binary discovery / the interpreter used by ``ctx.python``.
    process_timeout_s:
        Timeout for the qat parent process. Defaults to the child timeout plus
        a 60 s grace period (minimum 60 s).

    Raises
    ------
    QatNotFoundError, GuardInvocationError, GuardError, AegisBlocked, ValueError
        Operational errors only. A policy BLOCK or a failed commit is returned
        as a :class:`GuardResult` with ``ok == False``.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")
    if not isinstance(commit, bool):
        raise TypeError("commit must be a bool")
    if confine not in _CONFINE_CHOICES:
        raise ValueError(f"confine must be one of {_CONFINE_CHOICES}, got {confine!r}")
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms <= 0:
        raise ValueError("timeout_ms must be a positive integer")
    if process_timeout_s is None:
        process_timeout_s = max(60.0, timeout_ms / 1000.0 + 60.0)
    if process_timeout_s <= 0:
        raise ValueError("process_timeout_s must be positive")
    workspace_path = _abs_path(workspace)
    if not workspace_path.is_dir():
        raise GuardError(f"workspace is not a directory: {workspace_path}")
    qat = find_qat(qat_bin)
    context = GuardContext(
        name=name,
        workspace=workspace_path,
        commit=commit,
        python_bin=os.fspath(python_bin) if python_bin is not None else sys.executable,
    )
    action = _resolve_action(fn, context)
    command = list(action.argv)
    with _policy_file(policy) as policy_path:
        argv: list[str] = [
            qat,
            "aegis",
            "run",
            "--workspace",
            str(workspace_path),
            "--confine",
            confine,
            "--timeout-ms",
            str(timeout_ms),
            "--json",
        ]
        if policy_path is not None:
            argv += ["--policy", str(policy_path)]
        if commit:
            argv.append("--commit")
        if home is not None:
            argv += ["--home", str(_abs_path(home))]
        if proof_out is not None:
            argv += ["--proof-out", str(_abs_path(proof_out))]
        if bundle_out is not None:
            argv += ["--bundle-out", str(_abs_path(bundle_out))]
        if actor is not None:
            argv += ["--actor", actor]
        if preview:
            argv.append("--preview")
        argv += ["--", *command]
        proc = _run_qat(argv, timeout_s=process_timeout_s)
    if proc.returncode not in (0, 2):
        raise GuardInvocationError(
            f"qat aegis run failed with exit {proc.returncode}: {_short(proc.stderr, 800) or _short(proc.stdout, 800)}",
            argv=argv,
            exit_code=proc.returncode,
            stdout=_short(proc.stdout),
            stderr=_short(proc.stderr),
        )
    payload = _parse_json(proc.stdout, argv=argv, exit_code=proc.returncode, stderr=proc.stderr)
    result = _result_from_payload(payload, name=name, workspace=workspace_path, command=command)
    if result.blocked and on_block is not None:
        result.block_response = on_block(result)
    if result.blocked and raise_on_block:
        raise AegisBlocked(result)
    return result


def guard_command(
    name: str,
    command: Any,
    **kwargs: Any,
) -> GuardResult:
    """Convenience wrapper for :func:`guard_tool` when the action is a command."""
    return guard_tool(name, command, **kwargs)


def verify_bundle(
    bundle: str | os.PathLike[str],
    *,
    public_key: str | None = None,
    qat_bin: str | os.PathLike[str] | None = None,
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    """Verify an ``.aegis.json`` bundle offline with ``qat aegis verify --json``.

    Returns the report for both valid (exit 0) and invalid (exit 1) bundles, so
    callers can inspect named failing checks. Raises only on invocation errors.
    Without ``public_key`` the report is self-consistent, not identity-pinned.
    """
    qat = find_qat(qat_bin)
    path = _abs_path(bundle)
    if not path.is_file():
        raise GuardError(f"bundle not found: {path}")
    argv = [qat, "aegis", "verify", "--json"]
    if public_key:
        argv += ["--public-key", public_key]
    argv.append(str(path))
    proc = _run_qat(argv, timeout_s=timeout_s)
    if proc.returncode not in (0, 1):
        raise GuardInvocationError(
            f"qat aegis verify failed with exit {proc.returncode}: {_short(proc.stderr, 800)}",
            argv=argv,
            exit_code=proc.returncode,
            stdout=_short(proc.stdout),
            stderr=_short(proc.stderr),
        )
    return _parse_json(proc.stdout, argv=argv, exit_code=proc.returncode, stderr=proc.stderr)
