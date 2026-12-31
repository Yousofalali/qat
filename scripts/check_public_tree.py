#!/usr/bin/env python3
"""Public-tree integrity guard for the QAT repository.

The public repository is produced from a private working repository. Twice the
sync between the two lost content that existed only on the public side: the
v2.2.0 sync commit deleted the CHANGELOG entries for 2.1.0 and 2.2.0 (restored
by the next commit, "lost in sync"), and the internal session note RESUME.md,
which the export step is meant to strip, entered the public tree with v1.2.0.

This guard fails when, compared with a base commit (normally the previous
``main``):

* CHANGELOG.md loses a release section (``## [x.y.z]``) or any entry (a ``- ``
  bullet) that the base had. An entry is identified by its first line, so
  re-wrapping or editing the continuation lines of an entry is fine, and so is
  adding sections and entries. Rewording the first line of an existing entry
  counts as removing it; say so in the pull request if that is intended.
* RESUME.md is tracked; or a file under ``.state/orchestrator/`` or a
  checkpoint-loop file is tracked; or any other file under ``.state/`` is
  tracked that the base did not track. Files under ``.state/`` that the base
  already tracks are reported as a warning only: the public launch kept its
  receipts there and several documents cite them, so removing them is a
  separate decision. Once a file under ``.state/`` leaves the tree it cannot
  come back. New receipts belong under ``bench/``, ``standards/`` or ``docs/``.
* a removed private working document (the mailbox reading notes or the
  visibility audit) is tracked again; or a tracked public-surface text file
  under ``docs/``, ``research/``, ``scripts/``, ``.github/``, ``claims/`` or
  ``llms.txt`` contains a private mailbox/account marker that was removed
  from the public tree on 2026-12-27.

Standard library only. Run from the repository root::

    python scripts/check_public_tree.py --base origin/main
    python scripts/check_public_tree.py --base <sha> --head <sha>

Exit codes: 0 = pass (warnings allowed); 1 = violation; 2 = usage or git error.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys

CHANGELOG = "CHANGELOG.md"
FORBIDDEN_FILES = ("RESUME.md", "docs/EMAIL_FEEDBACK.md", "docs/VISIBILITY_AUDIT.md")
STATE_PREFIX = ".state/"
# Internal working material the export step strips; never allowed, even if a
# base commit somehow carried it.
FORBIDDEN_STATE_PREFIXES = (".state/orchestrator/",)
FORBIDDEN_STATE_FILES = (".state/checkpoint-loop.ps1", ".state/checkpoint-loop.log")

# SHA-256 digests of private mailbox/account markers removed from the public
# tree. The markers themselves are deliberately not stored here.
FORBIDDEN_MARKER_HASHES = {
    "ef0018a9ebaf8a4468454373c411bc6e966e45ab28bf1f7e2c8ff8dbb833acb9",
    "1ed43a7b80c53c95822f8e6abdaf70664ffabcb4a94e04a2ef74ed4dad344985",
    "8b94da0f39a438a4fc9cd763634468db174a6b5f769669508daacaee19c2659b",
}
EMAIL_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._%+@-]{5,}")
TEXT_SCAN_PREFIXES = ("docs/", "research/", "scripts/", ".github/", "claims/")
TEXT_SCAN_FILES = ("AGENTS.md", "README.md", "llms.txt")
TEXT_SCAN_SKIP_SUFFIXES = (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".zip", ".wasm", ".mp4", ".ico")

# Release sections only: `## [Unreleased]` is retired by design at the first release.
SECTION_RE = re.compile(r"^## \[(\d+\.\d+\.\d+[^\]\s]*)\]")
BULLET_RE = re.compile(r"^\s*[-*] ")
LINK_DEF_RE = re.compile(r"^\[[^\]]+\]: ")


class GitError(RuntimeError):
    pass


def git(*args: str) -> str:
    proc = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def resolve(rev: str) -> str:
    return git("rev-parse", "--verify", f"{rev}^{{commit}}").strip()


def show(rev: str, path: str) -> str | None:
    proc = subprocess.run(
        ["git", "show", f"{rev}:{path}"], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def tracked_files(rev: str) -> set[str]:
    out = git("ls-tree", "-r", "--name-only", "-z", rev)
    return {p for p in out.split("\0") if p}


def changelog_entries(text: str) -> tuple[list[str], dict[str, list[str]]]:
    """Return (section ids in order, {section id: [normalised entry lines]}).

    An entry is identified by its bullet line (whitespace collapsed); the
    indented continuation lines of a wrapped entry are not compared. Lines
    before the first release section belong to the pseudo-section
    ``(preamble)``.
    """
    sections: list[str] = []
    entries: dict[str, list[str]] = {"(preamble)": []}
    current = "(preamble)"
    for raw in text.replace("\r\n", "\n").split("\n"):
        match = SECTION_RE.match(raw)
        if match:
            current = match.group(1)
            if current not in entries:
                sections.append(current)
                entries[current] = []
            continue
        if raw.startswith("## "):
            # A non-release heading (e.g. [Unreleased]) ends the previous section.
            current = "(preamble)"
            continue
        if BULLET_RE.match(raw):
            entries[current].append(" ".join(raw.split()))
    return sections, entries


def compare_changelog(base_text: str | None, head_text: str | None) -> list[str]:
    problems: list[str] = []
    if base_text is None:
        return problems  # nothing to lose
    if head_text is None:
        return [f"{CHANGELOG} existed at the base commit and is missing now"]
    base_sections, base_entries = changelog_entries(base_text)
    head_sections, head_entries = changelog_entries(head_text)
    head_set = set(head_sections)
    for section in base_sections:
        if section not in head_set:
            problems.append(f"{CHANGELOG}: release section [{section}] was removed")
    for section, lines in base_entries.items():
        if section != "(preamble)" and section not in head_set:
            continue  # already reported as a removed section
        present = set(head_entries.get(section, []))
        # An entry moved to another section still counts as present.
        anywhere = {line for lines_ in head_entries.values() for line in lines_}
        for line in lines:
            if line in present or line in anywhere:
                continue
            label = f"[{section}]" if section != "(preamble)" else "preamble"
            snippet = line if len(line) <= 110 else line[:107] + "..."
            problems.append(
                f"{CHANGELOG}: entry removed from {label}: {snippet} "
                "(an entry is matched by its first line; if you reworded it, say so in the pull request)"
            )
    return problems


def compare_tree(base_files: set[str], head_files: set[str]) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    warnings: list[str] = []
    for name in FORBIDDEN_FILES:
        if name in head_files:
            problems.append(f"{name} is tracked; it is internal working material and must not be in the public tree")
    base_state = {p for p in base_files if p.startswith(STATE_PREFIX)}
    head_state = {p for p in head_files if p.startswith(STATE_PREFIX)}
    grandfathered = head_state & base_state
    for path in sorted(head_state):
        internal = path in FORBIDDEN_STATE_FILES or path.startswith(FORBIDDEN_STATE_PREFIXES)
        if internal:
            problems.append(f"{path} is tracked; it is internal orchestration material and must not be in the public tree")
        elif path not in base_state:
            problems.append(
                f"{path} is newly tracked; files under {STATE_PREFIX} are working state and must not enter the public tree"
            )
    if grandfathered:
        warnings.append(
            f"{len(grandfathered)} file(s) under {STATE_PREFIX} are tracked (already tracked at the base); "
            "they may stay, but once removed they cannot be re-added"
        )
    return problems, warnings


def scan_private_text(head: str) -> list[str]:
    """Fail if a tracked public-surface text file reintroduces a private marker."""
    problems: list[str] = []
    for path in sorted(tracked_files(head)):
        if path not in TEXT_SCAN_FILES and not path.startswith(TEXT_SCAN_PREFIXES):
            continue
        if path.lower().endswith(TEXT_SCAN_SKIP_SUFFIXES):
            continue
        text = show(head, path)
        if text is None:
            continue
        lowered = text.lower()
        for token in set(EMAIL_TOKEN_RE.findall(lowered)):
            if hashlib.sha256(token.encode("utf-8")).hexdigest() in FORBIDDEN_MARKER_HASHES:
                problems.append(f"{path} contains a removed private account/mailbox marker")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True, help="base commit/ref (previous main, or the pull request base)")
    parser.add_argument("--head", default="HEAD", help="commit/ref to check (default HEAD)")
    args = parser.parse_args(argv)

    try:
        base = resolve(args.base)
        head = resolve(args.head)
        # Compare against the merge base so that commits landing on main after the
        # branch point are not mistaken for removals by this branch.
        merge_base = git("merge-base", base, head).strip()
    except GitError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("hint: the checkout needs history (actions/checkout with fetch-depth: 0)", file=sys.stderr)
        return 2

    problems = compare_changelog(show(merge_base, CHANGELOG), show(head, CHANGELOG))
    tree_problems, warnings = compare_tree(tracked_files(merge_base), tracked_files(head))
    problems.extend(tree_problems)
    problems.extend(scan_private_text(head))

    print(f"public-tree guard: base {merge_base[:12]} -> head {head[:12]}")
    for warning in warnings:
        print(f"  warning: {warning}")
    if problems:
        print("public-tree guard: FAIL", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(
        "public-tree guard: OK (no CHANGELOG entry removed, no internal file introduced, "
        "no private account/mailbox marker in public text)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
