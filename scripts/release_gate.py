#!/usr/bin/env python3
"""QAT release readiness gate — read-only.

Checks that a release is ready to tag from the current ``main`` commit:

  * workspace version and the release notes / CHANGELOG entry agree;
  * package metadata and Aegis package coordinates agree on that version;
  * the checked-in verifier wasm matches the pin in the conformance manifest;
  * the working tree is clean and ``main`` is at the commit being checked;
  * tag ``v<version>`` and release ``v<version>`` do not exist yet;
  * the required workflow runs on that commit (CI, Evidence, Evidence verifier,
    Benchmark evidence, Public tree guard) completed successfully.

It never tags, publishes, pushes or edits anything. Run it after the release
commit is pushed and before the tag is created:

    python scripts/release_gate.py
    python scripts/release_gate.py --gh D:\\tools\\gh\\bin\\gh.exe --wait 20

Exit code 0 only when every required check is green.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

REPO = "Yousofalali/qat"
ROOT = Path(__file__).resolve().parents[1]
REQUIRED_RUNS = ("CI", "Evidence", "Evidence verifier", "Benchmark evidence", "Public tree guard")


def run(cmd: list[str], cwd: Path = ROOT, timeout: int = 60, env: dict | None = None):
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s: {' '.join(cmd)}"


def load_json(url_args: list[str], gh: str, gh_env: dict | None):
    code, out, _ = run([gh, *url_args], env=gh_env)
    if code != 0:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def workspace_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'(?ms)^\[workspace\.package\].*?^version = "([^"]+)"', text)
    if not match:
        raise SystemExit("Cargo.toml has no [workspace.package] version")
    return match.group(1)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Gate:
    def __init__(self, gh: str, gh_env: dict | None):
        self.gh = gh
        self.gh_env = gh_env
        self.checks: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append((name, ok, detail))

    def local(self, version: str) -> None:
        notes = ROOT / "docs" / "releases" / f"v{version}.md"
        self.check("release notes exist", notes.is_file(), f"docs/releases/v{version}.md")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.check("CHANGELOG entry exists", f"## [{version}]" in changelog, f"## [{version}]")

        code, out, err = run([sys.executable, "packaging/check_metadata.py"])
        self.check("package metadata agrees", code == 0, (out or err).strip().splitlines()[-1] if (out or err).strip() else "")
        code, out, err = run(
            [sys.executable, "packaging/aegis/scripts/check-versions.py", "--expected-version", version]
        )
        tail = (out or err).strip().splitlines()
        self.check("Aegis package coordinates agree", code == 0, tail[-1] if tail else "")

        manifest = json.loads(
            (ROOT / "standards" / "conformance" / "vectors" / "manifest.json").read_text(encoding="utf-8")
        )
        pinned = manifest["reference_verifier"]["wasm_sha256"]
        wasm = ROOT / "docs" / "wasm" / "qat_verify.wasm"
        actual = sha256_file(wasm) if wasm.is_file() else "missing"
        self.check("verifier wasm matches conformance pin", actual == pinned, actual[:16] + "…")
        conformance = (ROOT / "standards" / "conformance" / "CONFORMANCE.md").read_text(encoding="utf-8")
        self.check("CONFORMANCE.md names the pinned wasm", pinned in conformance, pinned[:16] + "…")

        code, out, _ = run(["git", "status", "--porcelain"])
        self.check("working tree is clean", code == 0 and not out.strip(), "git status --porcelain")
        code, out, _ = run(["git", "rev-parse", "--abbrev-ref", "HEAD"])
        self.check("on main", code == 0 and out.strip() == "main", out.strip())

    def remote(self, version: str, commit: str) -> None:
        tag = f"v{version}"
        code, out, _ = run([self.gh, "api", f"repos/{REPO}/git/ref/tags/{tag}"], env=self.gh_env)
        self.check("tag does not exist yet", code != 0, tag)
        code, _, _ = run([self.gh, "release", "view", tag, "--repo", REPO, "--json", "tagName"], env=self.gh_env)
        self.check("release does not exist yet", code != 0, tag)

        ref = load_json(["api", f"repos/{REPO}/git/ref/heads/main"], self.gh, self.gh_env)
        remote_main = ((ref or {}).get("object") or {}).get("sha", "")
        self.check("remote main is the checked commit", remote_main == commit, f"{remote_main[:12]} vs {commit[:12]}")

        runs = load_json(
            ["run", "list", "--repo", REPO, "--commit", commit, "--limit", "40",
             "--json", "databaseId,name,status,conclusion,headSha,event"],
            self.gh,
            self.gh_env,
        )
        if runs is None:
            self.check("workflow runs readable", False, "gh run list failed")
            return
        by_name: dict[str, dict] = {}
        for item in runs:
            if item.get("headSha") == commit and item.get("name") not in by_name:
                by_name[item["name"]] = item
        for name in REQUIRED_RUNS:
            item = by_name.get(name)
            if not item:
                self.check(f"run: {name}", False, "not found for this commit")
            else:
                ok = item.get("status") == "completed" and item.get("conclusion") == "success"
                self.check(f"run: {name}", ok, f"id={item.get('databaseId')} {item.get('status')}/{item.get('conclusion')}")

    def report(self, version: str, commit: str) -> bool:
        print(f"QAT {version} release gate — read-only")
        print(f"commit: {commit}")
        print("")
        failing = 0
        for name, ok, detail in self.checks:
            mark = "OK  " if ok else "FAIL"
            if not ok:
                failing += 1
            print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""))
        print("")
        print("GATE: READY" if failing == 0 else f"GATE: NOT READY ({failing} check(s) failed)")
        return failing == 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only QAT release readiness gate")
    parser.add_argument("--version", help="expected version (default: workspace version)")
    parser.add_argument("--commit", help="commit to check (default: HEAD)")
    parser.add_argument("--gh", default="gh", help="path to the gh CLI")
    parser.add_argument("--local-only", action="store_true", help="skip the remote GitHub checks")
    parser.add_argument("--wait", type=int, default=0, help="poll the remote checks up to N times")
    parser.add_argument("--interval", type=int, default=20, help="seconds between polls")
    args = parser.parse_args()

    version = args.version or workspace_version()
    code, out, err = run(["git", "rev-parse", "HEAD"])
    if code != 0:
        raise SystemExit(f"git rev-parse HEAD failed: {err.strip()}")
    commit = args.commit or out.strip()

    gate = Gate(args.gh, None)
    gate.local(version)
    if not args.local_only:
        attempts = 0
        while True:
            gate = Gate(args.gh, None)
            gate.local(version)
            gate.remote(version, commit)
            if gate.report(version, commit) or attempts >= args.wait:
                return 0 if all(ok for _, ok, _ in gate.checks) else 1
            attempts += 1
            time.sleep(args.interval)
    return 0 if gate.report(version, commit) else 1


if __name__ == "__main__":
    raise SystemExit(main())
