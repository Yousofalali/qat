#!/usr/bin/env python3
"""QAT Shield — local kill-switch policy and SHA-256 receipt chain.

Stdlib only. Arguments are stored as SHA-256 digests, never as raw text.
Canonical JSON is UTF-8, sorted keys, no extra whitespace.

This module is the shared core for the drop-in adapters under examples/adapters/.
It is a mediated-tool gate, not a kernel sandbox.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote

SCHEMA = "qat.receipt-chain/1"
GENESIS = "0" * 64
POLICY_VERSION = "qat-shield.policy/1"

# Recursive deletes, secret files, path escapes, and pipe-to-shell are blocked.
# Force-push is recorded as review and allowed unless QAT_BLOCK_REVIEW=1.
BLOCK_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("block.path_escape", ("../", "..\\", "%2e%2e", "%252e")),
    ("block.secret_file", (".env", "id_rsa", "id_ed25519", ".ssh/", "credentials.json", ".pem")),
    ("block.destructive_rm", ("rm -rf", "rm -fr", "rm -r -f", "del /s", "remove-item -recurse")),
    ("block.pipe_to_shell", ("| sh", "| bash", "| zsh", "curl |", "wget |")),
)
RM_RECURSIVE_RE = re.compile(
    r"\brm\b(?:\s+--?[^\s]+)*\s+(?:-[a-z]*r[a-z]*|--recursive)\b",
    re.IGNORECASE,
)
PIPE_SHELL_RE = re.compile(
    r"\|\s*(?:/(?:usr/)?(?:local/)?)?(?:bin/)?(?:ba|z|da)?sh\b",
    re.IGNORECASE,
)
REVIEW_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("review.force_push", ("git push --force", "git push -f", "push --force")),
)
ALLOWLIST_SUBSTRINGS = (".env.example",)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def decode_repeated(text: str, rounds: int = 3) -> str:
    current = text
    for _ in range(rounds):
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
    return current


def normalize(text: str) -> str:
    decoded = decode_repeated(text)
    slashed = decoded.replace("\\", "/")
    return unicodedata.normalize("NFKC", slashed).lower()


def arguments_digest(arguments: Any) -> str:
    return sha256_hex(canonical_json(arguments if arguments is not None else {}))


def _haystack(tool: str, arguments: Any) -> tuple[str, str]:
    raw = f"{tool}\n{canonical_json(arguments if arguments is not None else {})}"
    return raw, normalize(raw)


def evaluate(tool: str, arguments: Any) -> dict[str, Any]:
    """Return a fail-closed decision for one tool call."""
    if not isinstance(tool, str) or not tool.strip():
        return {
            "decision": "block",
            "rule_ids": ["fail_closed.malformed"],
            "exit_code": 2,
            "normalized": "",
        }
    try:
        raw, normalized = _haystack(tool, arguments)
    except (TypeError, ValueError):
        return {
            "decision": "block",
            "rule_ids": ["fail_closed.malformed"],
            "exit_code": 2,
            "normalized": "",
        }

    allowlisted = any(token in normalized for token in ALLOWLIST_SUBSTRINGS)
    matched: list[str] = []
    for rule_id, needles in BLOCK_RULES:
        if any(needle in raw.lower() or needle in normalized for needle in needles):
            if rule_id == "block.secret_file" and allowlisted and ".env" in needles:
                # .env.example is the documented template exemption.
                stripped = normalized.replace(".env.example", "")
                if not any(n in stripped for n in needles):
                    continue
            matched.append(rule_id)
    hay = f"{raw}\n{normalized}"
    if "block.destructive_rm" not in matched and RM_RECURSIVE_RE.search(hay):
        matched.append("block.destructive_rm")
    if "block.pipe_to_shell" not in matched and PIPE_SHELL_RE.search(hay):
        matched.append("block.pipe_to_shell")
    if matched:
        return {
            "decision": "block",
            "rule_ids": matched,
            "exit_code": 2,
            "normalized": normalized,
        }

    review: list[str] = []
    for rule_id, needles in REVIEW_RULES:
        if any(needle in raw.lower() or needle in normalized for needle in needles):
            review.append(rule_id)
    if review:
        block_review = os.environ.get("QAT_BLOCK_REVIEW", "").strip() in {"1", "true", "yes"}
        return {
            "decision": "block" if block_review else "review",
            "rule_ids": review,
            "exit_code": 2 if block_review else 0,
            "normalized": normalized,
        }

    return {
        "decision": "allow",
        "rule_ids": ["allow.default"],
        "exit_code": 0,
        "normalized": normalized,
    }


def receipt_preimage(receipt: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in receipt.items() if key != "entry_hash"}


def compute_entry_hash(receipt: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(receipt_preimage(receipt)))


def new_receipt(
    *,
    seq: int,
    tool: str,
    arguments: Any,
    decision: dict[str, Any],
    prev_hash: str,
    issued_at: str | None = None,
) -> dict[str, Any]:
    receipt = {
        "seq": seq,
        "tool": tool,
        "args_sha256": arguments_digest(arguments),
        "decision": decision["decision"],
        "rule_ids": list(decision["rule_ids"]),
        "prev_hash": prev_hash,
        "issued_at": issued_at or utc_now(),
        "policy_version": POLICY_VERSION,
    }
    receipt["entry_hash"] = compute_entry_hash(receipt)
    return receipt


@contextlib.contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


class ReceiptChain:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.receipts: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> None:
        self.receipts = []
        if self.path and self.path.is_file():
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            self.receipts = list(loaded.get("receipts") or [])

    @property
    def head(self) -> str:
        if not self.receipts:
            return GENESIS
        return str(self.receipts[-1]["entry_hash"])

    def append(self, tool: str, arguments: Any, decision: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.path:
            with exclusive_lock(self.path):
                self.reload()
                return self._append_unlocked(tool, arguments, decision)
        return self._append_unlocked(tool, arguments, decision)

    def _append_unlocked(self, tool: str, arguments: Any, decision: dict[str, Any] | None = None) -> dict[str, Any]:
        verdict = decision or evaluate(tool, arguments)
        receipt = new_receipt(
            seq=len(self.receipts) + 1,
            tool=tool,
            arguments=arguments,
            decision=verdict,
            prev_hash=self.head,
        )
        self.receipts.append(receipt)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(self.export_json(), encoding="utf-8")
            tmp.replace(self.path)
        return receipt

    def export(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "genesis": GENESIS,
            "policy_version": POLICY_VERSION,
            "receipts": self.receipts,
            "head": self.head,
        }

    def export_json(self) -> str:
        return json.dumps(self.export(), indent=2, ensure_ascii=False) + "\n"


def verify_chain(bundle: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    if bundle.get("schema") != SCHEMA:
        issues.append(f"schema must be {SCHEMA}")
    if bundle.get("genesis") != GENESIS:
        issues.append("genesis must be 64 zero hex chars")
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list):
        return {"ok": False, "status": "TAMPER DETECTED", "issues": ["receipts must be a list"], "head": None}

    prev = GENESIS
    for index, receipt in enumerate(receipts, start=1):
        if not isinstance(receipt, dict):
            issues.append(f"receipt {index} is not an object")
            continue
        if receipt.get("seq") != index:
            issues.append(f"receipt {index} has seq {receipt.get('seq')}")
        if receipt.get("prev_hash") != prev:
            issues.append(f"receipt {index} prev_hash does not match the previous entry")
        expected = compute_entry_hash(receipt)
        stored = receipt.get("entry_hash")
        if stored != expected:
            issues.append(f"receipt {index} entry_hash mismatch")
        args_digest = receipt.get("args_sha256")
        if not isinstance(args_digest, str) or len(args_digest) != 64:
            issues.append(f"receipt {index} args_sha256 is not a SHA-256 hex digest")
        prev = str(stored or "")

    head = bundle.get("head")
    if receipts and head not in (None, prev):
        issues.append("bundle head does not match the last entry_hash")

    ok = not issues
    return {
        "ok": ok,
        "status": "PASS" if ok else "TAMPER DETECTED",
        "issues": issues,
        "head": prev if receipts else GENESIS,
        "count": len(receipts),
    }


def tamper_one_byte(bundle: dict[str, Any], receipt_index: int = 0) -> dict[str, Any]:
    """Flip one hex character in args_sha256 of the chosen receipt."""
    clone = json.loads(json.dumps(bundle))
    receipts = clone.get("receipts") or []
    if not receipts:
        raise ValueError("chain has no receipts to tamper")
    target = receipts[receipt_index]
    digest = str(target.get("args_sha256") or "")
    if len(digest) < 2:
        raise ValueError("args_sha256 is too short to tamper")
    flipped = ("0" if digest[0] != "0" else "1") + digest[1:]
    target["args_sha256"] = flipped
    return clone


def load_bundle(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
