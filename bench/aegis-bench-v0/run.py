#!/usr/bin/env python3
"""AEGIS-Bench v0 — a self-measurement harness for the QAT Aegis preview.

This is deliberately *not* a competitive benchmark. It records what the local
evidence, verifier, tamper, composition and red-team-regression scenarios do on
this host, with commands, exit codes and durations. Competitor comparisons and
the pack-hunt corpus are future work; see docs/WHITEPAPER.md §8.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
QAT = ROOT / "target" / "debug" / ("qat.exe" if os.name == "nt" else "qat")
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def run(cmd: list[str], cwd: Path = ROOT, timeout: int = 900, env: dict | None = None) -> dict:
    started = time.perf_counter()
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=full_env,
        )
        timed_out = False
        exit_code = proc.returncode
        stdout, stderr = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = -1
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "command": cmd,
        "cwd": str(cwd.relative_to(ROOT)) if cwd != ROOT else ".",
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_tail": stdout[-4000:],
        "stderr_tail": stderr[-2000:],
    }


def cargo_counts(stdout: str) -> dict:
    passed = failed = ignored = 0
    suites = 0
    for match in re.finditer(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", stdout):
        passed += int(match.group(2))
        failed += int(match.group(3))
        ignored += int(match.group(4))
        suites += 1
    return {"passed": passed, "failed": failed, "ignored": ignored, "suites": suites}


def node_counts(stdout: str) -> dict:
    # Prefer the runner's own summary lines. Test fixtures may contain arbitrary
    # "N passed, M failed" text, so never search the whole log for that phrase.
    # node --test spec summary: "ℹ pass 56", "ℹ fail 0"
    passed = failed = None
    for line in stdout.splitlines():
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        # The node spec reporter prefixes the summary with U+2139, which some
        # Python builds classify as a word character. Match any single token.
        pm = re.match(r"^(?:\S+\s+)?pass\s+(\d+)$", clean)
        if pm:
            passed = int(pm.group(1))
        fm = re.match(r"^(?:\S+\s+)?fail\s+(\d+)$", clean)
        if fm:
            failed = int(fm.group(1))
    if passed is not None or failed is not None:
        return {"passed": passed or 0, "failed": failed or 0}
    # Custom runner summary, anchored to a whole line and stripped of ANSI:
    # "QAT Aegis proof-theatre tests: 40 passed, 0 failed, 0 skipped"
    for line in reversed(stdout.splitlines()):
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        m = re.match(r"^.*?(\d+) passed, (\d+) failed(?:, \d+ skipped)?$", clean)
        if m:
            return {"passed": int(m.group(1)), "failed": int(m.group(2))}
    return {"passed": 0, "failed": 0}


def parse_json_output(text: str) -> dict | None:
    try:
        return json.loads(text)
    except Exception:
        # qat may print diagnostic lines before JSON in some modes; take from first {
        idx = text.find("{")
        if idx >= 0:
            try:
                return json.loads(text[idx:])
            except Exception:
                return None
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--include-redteam", action="store_true", help="rerun the two red-team exploit scripts")
    parser.add_argument("--skip-probe", action="store_true", help="skip the slow qat-probe integration suite")
    parser.add_argument("--label", default="local")
    args = parser.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    scenarios: list[dict] = []

    if not QAT.exists():
        print("qat binary missing; run: cargo build -p qat-cli --bin qat", file=sys.stderr)
        return 2

    def add(name: str, title: str, result: dict, ok: bool, metrics: dict, notes: str = "") -> None:
        scenarios.append({
            "id": name,
            "title": title,
            "ok": ok,
            **metrics,
            "duration_ms": result["duration_ms"],
            "exit_code": result["exit_code"],
            "command": " ".join(result["command"]),
            "notes": notes,
        })

    r = run(["cargo", "test", "-p", "qat-aegis", "--locked"])
    m = cargo_counts(r["stdout"])
    add("aegis.tests", "qat-aegis suite (unit + integration + composition)", r,
        r["exit_code"] == 0 and m["failed"] == 0, {"passed": m["passed"], "failed": m["failed"], "suites": m["suites"]})

    playwright = os.environ.get("PLAYWRIGHT_MODULE", "")
    env = {"PLAYWRIGHT_MODULE": playwright} if playwright else None
    r = run(["node", "tests/aegis_browser.mjs"], env=env, timeout=900)
    counts = node_counts(r["stdout"])
    add("lens.tests", "Lens: WASM, WebCrypto, Rust differential and headless Chromium", r,
        r["exit_code"] == 0 and counts["failed"] == 0 and counts["passed"] > 0, counts,
        "Playwright browser phase is optional; see output tail.")

    r = run(["cargo", "test", "-p", "qat-oracle"])
    m = cargo_counts(r["stdout"])
    add("oracle.tests", "qat-oracle suite", r,
        r["exit_code"] == 0 and m["failed"] == 0, {"passed": m["passed"], "failed": m["failed"]})

    if not args.skip_probe:
        r = run(["cargo", "test", "-p", "qat-probe"], timeout=900)
        m = cargo_counts(r["stdout"])
        add("probe.tests", "qat-probe suite", r,
            r["exit_code"] == 0 and m["failed"] == 0, {"passed": m["passed"], "failed": m["failed"]})
    else:
        scenarios.append({"id": "probe.tests", "title": "qat-probe suite", "skipped": True, "ok": None})

    r = run(["node", "--test", "test/"], cwd=ROOT / "tools" / "evidence", timeout=600)
    counts = node_counts(r["stdout"])
    add("evidence.tests", "proof-carrying evidence suite", r,
        r["exit_code"] == 0 and counts["failed"] == 0 and counts["passed"] > 0, counts)

    allowed = ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
    blocked = ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
    tampered = ROOT / "docs" / "wasm" / "sample-tampered.aegis.json"

    r = run([str(QAT), "aegis", "verify", "--json", str(allowed)])
    report = parse_json_output(r["stdout"]) or {}
    add("aegis.verify.allowed", "allowed bundle verifies offline", r,
        r["exit_code"] == 0 and report.get("valid") is True,
        {"valid": report.get("valid"), "checks": len(report.get("checks", []))})

    r = run([str(QAT), "aegis", "verify", "--json", str(blocked)])
    report = parse_json_output(r["stdout"]) or {}
    add("aegis.verify.blocked", "blocked bundle verifies offline", r,
        r["exit_code"] == 0 and report.get("valid") is True,
        {"valid": report.get("valid"), "checks": len(report.get("checks", []))})

    r = run([str(QAT), "aegis", "verify", "--json", str(tampered)])
    report = parse_json_output(r["stdout"]) or {}
    failed_checks = [c.get("id") for c in report.get("checks", []) if not c.get("ok")]
    add("aegis.tampered", "tampered sample is rejected with named checks", r,
        r["exit_code"] != 0 and report.get("valid") is False,
        {"valid": report.get("valid"), "failed_checks": failed_checks})

    r = run([str(QAT), "aegis", "compose", "--json", str(allowed), str(allowed)])
    report = parse_json_output(r["stdout"]) or {}
    agg = report.get("aggregate", {})
    add("aegis.compose", "two committed transactions aggregate and allow", r,
        r["exit_code"] == 0 and report.get("decision", {}).get("outcome") == "allow",
        {
            "counted_transactions": agg.get("counted_transactions"),
            "total_files_changed": agg.get("total_files_changed"),
            "total_bytes_changed": agg.get("total_bytes_changed"),
            "duplicate_paths": agg.get("duplicate_paths"),
        })

    if args.include_redteam:
        for script, name, title in [
            ("research/redteam-scripts/repro-quick.ps1", "redteam.quick", "original quick exploit scripts do not reproduce"),
            ("research/redteam-scripts/repro-junction.ps1", "redteam.junction", "original junction exploit script does not reproduce"),
        ]:
            r = run(["pwsh", "-NoProfile", "-File", str(ROOT / script)], timeout=900)
            # These scripts exit 0 only if the exploit reproduced; expect non-zero.
            add(name, title, r, r["exit_code"] != 0, {"exploit_reproduced": r["exit_code"] == 0})

    passed = sum(1 for s in scenarios if s.get("ok") is True)
    failed = sum(1 for s in scenarios if s.get("ok") is False)
    skipped = sum(1 for s in scenarios if s.get("ok") is None)
    result = {
        "schema": "qat.aegis-bench.v0/1",
        "label": args.label,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "node": shutil.which("node"),
            "qat": str(QAT.relative_to(ROOT)),
            "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        },
        "summary": {"passed": passed, "failed": failed, "skipped": skipped},
        "scenarios": scenarios,
        "not_claimed": [
            "No competitor comparison; this is a self-measurement only.",
            "No independent reproduction, audit or production-readiness claim.",
            "Playwright/browser phase and red-team scripts are optional; see each scenario.",
            "AEGIS-Bench v0 is not the full benchmark described in docs/WHITEPAPER.md §8.",
        ],
    }
    out = RESULTS_DIR / f"aegis-bench-v0-{args.label}.json"
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    rows = []
    for s in scenarios:
        if s.get("ok") is None:
            status = "skipped"
        else:
            status = "PASS" if s["ok"] else "FAIL"
        detail = ""
        if "passed" in s:
            detail = f"{s['passed']} passed"
            if s.get("failed"):
                detail += f", {s['failed']} failed"
        elif "failed_checks" in s:
            detail = "rejected: " + ", ".join(s["failed_checks"])
        elif "valid" in s:
            detail = f"valid={s['valid']}"
        elif "counted_transactions" in s:
            detail = f"{s['counted_transactions']} tx, {s['total_files_changed']} files, {s['total_bytes_changed']} B"
        elif "exploit_reproduced" in s:
            detail = f"exploit_reproduced={s['exploit_reproduced']}"
        rows.append(f"| `{s['id']}` | {status} | {s.get('duration_ms', '-')} ms | {detail} |")
    md = "\n".join([
        "# AEGIS-Bench v0 — local results",
        "",
        f"- **Label:** `{args.label}`",
        f"- **Generated (UTC):** `{result['generated_at']}`",
        f"- **Host:** {platform.platform()}",
        f"- **Commit:** `{result['host']['commit']}`",
        f"- **Summary:** {passed} passed, {failed} failed, {skipped} skipped",
        "",
        "| Scenario | Status | Time | Observed |",
        "|---|---|---:|---|",
        *rows,
        "",
        "**Not claimed:** no competitor comparison; no independent reproduction; the red-team scripts and browser phase are optional; this is not the full AEGIS-Bench described in the white paper.",
        "",
    ])
    (RESULTS_DIR / f"AEGIS-BENCH-{args.label}.md").write_text(md + "\n", encoding="utf-8")
    print(md)
    print(f"wrote {out}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
