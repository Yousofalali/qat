"""Suite loading, fixture-lock verification and shared hashing helpers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SUITE_REL = "bench/qat-bench-v0"


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def suite_dir(root: Path | None = None) -> Path:
    return (Path(root) if root else repo_root()) / SUITE_REL


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_suite(root: Path | None = None) -> dict[str, Any]:
    base = suite_dir(root)
    return json.loads((base / "suite.json").read_text(encoding="utf-8"))


def load_lock(root: Path | None = None) -> dict[str, Any]:
    base = suite_dir(root)
    return json.loads((base / "fixtures.lock.json").read_text(encoding="utf-8"))


def bundle_digest(paths: list[str], root: Path) -> str:
    """A single digest over an ordered list of repo-relative files."""
    payload = "".join(f"{path}\0{sha256_file(Path(root) / path)}\n" for path in paths)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_lock(root: Path | None = None) -> dict[str, Any]:
    root = (Path(root) if root else repo_root()).resolve()
    base = suite_dir(root)
    lock = load_lock(root)
    mismatches: list[dict[str, Any]] = []
    missing: list[str] = []
    checked = 0
    locked_paths: set[str] = set()
    for entry in lock.get("files", []):
        rel = str(entry["path"])
        locked_paths.add(rel)
        path = root / rel
        checked += 1
        if not path.is_file():
            missing.append(rel)
            continue
        actual = sha256_file(path)
        if actual != entry.get("sha256"):
            mismatches.append(
                {"path": rel, "expected": entry.get("sha256"), "actual": actual}
            )

    # Every suite file must be locked; harness/grader files are covered by the
    # explicit lock list (run results deliberately live outside the lock).
    unlisted: list[str] = []
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        if path.name == "fixtures.lock.json" or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        if rel not in locked_paths:
            unlisted.append(rel)

    ok = not mismatches and not missing and not unlisted
    return {
        "ok": ok,
        "suite": lock.get("suite"),
        "suite_version": lock.get("suite_version"),
        "generated_utc": lock.get("generated_utc"),
        "checked": checked,
        "mismatches": mismatches,
        "missing": missing,
        "unlisted": unlisted,
    }
