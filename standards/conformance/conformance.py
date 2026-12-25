#!/usr/bin/env python3
"""QAT verifier conformance runner (qat-conformance/1).

Runs the QAT conformance vectors for ``.qat-proof`` (``qat-sijill/1``) through
the shipped reference verifier: ``docs/wasm/qat_verify.wasm`` driven by
``docs/wasm/verify_shim.js`` under Node. The vectors themselves live in
``vectors/manifest.json`` and point at existing repository fixtures; no proof
bytes are copied into the vector directory.

Requirements: Python 3.9+, Node 18+ (tested on Node 24). No third-party Python
packages, no network, no Rust toolchain.

Usage (from the repository root)::

    python standards/conformance/conformance.py
    python standards/conformance/conformance.py --out standards/conformance/results/conformance-report.json
    python standards/conformance/conformance.py --node "C:/Program Files/nodejs/node.exe"

Exit codes: 0 = conformance report PASS; 1 = FAIL / environment mismatch;
2 = harness error (could not run the reference verifier at all).

The output is one JSON document, ``qat-conformance-report/1``. See
``CONFORMANCE.md`` for the contract it reports on.
"""

from __future__ import annotations

import argparse
import copy
import datetime as _dt
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

TOOL_NAME = "qat-conformance"
TOOL_VERSION = "1.0.0"
REPORT_SCHEMA = "qat-conformance-report/1"

# Node driver: loads the shared browser shim, reads all proofs in one process,
# and returns one row per case. It never touches the network.
NODE_DRIVER = r"""
'use strict';
const fs = require('fs');
const [shimPath, wasmPath, casesPath, rowsPath] = process.argv.slice(2);
const shim = require(shimPath);
const wasm = fs.readFileSync(wasmPath);
const cases = JSON.parse(fs.readFileSync(casesPath, 'utf8'));
(async () => {
  const rows = [];
  for (const c of cases) {
    try {
      const res = await shim.run(wasm, c.proof);
      rows.push({
        id: c.id,
        exit_code: res.exitCode,
        ms: Number(res.ms || 0),
        stderr: res.stderr || '',
        report: res.report || null
      });
    } catch (err) {
      rows.push({ id: c.id, driver_error: String((err && err.stack) || err) });
    }
  }
  fs.writeFileSync(rowsPath, JSON.stringify({ node: process.version, rows }));
})().catch((err) => { console.error(err); process.exit(2); });
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def flip_hex(text: str) -> str:
    """Flip the first hex nibble: 0 -> 1, anything else -> 0."""
    if not isinstance(text, str) or not text:
        raise ValueError("flip_hex target must be a non-empty string")
    return ("1" if text.startswith("0") else "0") + text[1:]


def _tokens(pointer: str) -> list[str]:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"JSON pointer must start with '/': {pointer!r}")
    return [t.replace("~1", "/").replace("~0", "~") for t in pointer[1:].split("/")]


def _parent(doc: Any, pointer: str) -> tuple[Any, str]:
    tokens = _tokens(pointer)
    if not tokens:
        raise ValueError("cannot address the document root with this operation")
    node = doc
    for token in tokens[:-1]:
        if isinstance(node, list):
            node = node[int(token)]
        else:
            node = node[token]
    return node, tokens[-1]


def _get(doc: Any, pointer: str) -> Any:
    node = doc
    for token in _tokens(pointer):
        node = node[int(token)] if isinstance(node, list) else node[token]
    return node


def _set(doc: Any, pointer: str, value: Any) -> None:
    parent, last = _parent(doc, pointer)
    if isinstance(parent, list):
        parent[int(last)] = value
    else:
        parent[last] = value


def _remove(doc: Any, pointer: str) -> None:
    parent, last = _parent(doc, pointer)
    if isinstance(parent, list):
        del parent[int(last)]
    else:
        del parent[last]


def apply_ops(base_text: str, ops: list[dict[str, Any]]) -> str:
    """Apply the manifest's small, deterministic JSON mutation vocabulary."""
    doc = json.loads(base_text)
    indent: int | None = None
    if not ops:
        return base_text
    for op in ops:
        kind = op["op"]
        if kind == "replace":
            _set(doc, op["pointer"], copy.deepcopy(op["value"]))
        elif kind == "add":
            _set(doc, op["pointer"], copy.deepcopy(op["value"]))
        elif kind == "remove":
            _remove(doc, op["pointer"])
        elif kind == "flip_hex":
            _set(doc, op["pointer"], flip_hex(_get(doc, op["pointer"])))
        elif kind == "pop_last_record":
            doc["snapshot"]["records"].pop()
        elif kind == "reserialize":
            indent = int(op.get("indent", 2))
        else:
            raise ValueError(f"unknown manifest op: {kind!r}")
    if indent is not None:
        return json.dumps(doc, ensure_ascii=False, indent=indent) + "\n"
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"))


def failed_check_ids(report: dict[str, Any]) -> list[str]:
    return sorted(c["id"] for c in (report.get("checks") or []) if not c.get("ok"))


def record_flags(report: dict[str, Any]) -> dict[str, list[str]]:
    return {
        str(r["position"]): list(r.get("flags") or [])
        for r in (report.get("record_reports") or [])
        if r.get("flags")
    }


def evaluate(expected: dict[str, Any], row: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Return (failure messages, observed fields) for one case."""
    failures: list[str] = []
    observed: dict[str, Any] = {}
    if "driver_error" in row:
        return [f"node driver error: {row['driver_error']}"], observed
    report = row.get("report")
    if not isinstance(report, dict):
        return ["verifier produced no parseable qat-verify-report/1 JSON"], {
            "exit_code": row.get("exit_code"),
            "stderr": (row.get("stderr") or "")[:400],
        }

    observed = {
        "exit_code": row.get("exit_code"),
        "verdict": report.get("verdict"),
        "ok": report.get("ok"),
        "verified": report.get("verified"),
        "records": report.get("records"),
        "flagged_records": report.get("flagged_records"),
        "failed_checks": failed_check_ids(report),
        "record_flags": record_flags(report),
        "head": report.get("head"),
        "bundle_hash": report.get("bundle_hash"),
    }
    err = report.get("error")
    if err:
        observed["error"] = err if len(err) <= 1200 else err[:1200] + "…"

    for key in ("exit_code", "verdict", "ok", "verified", "records", "flagged_records"):
        if key in expected and observed.get(key) != expected[key]:
            failures.append(f"{key}: expected {expected[key]!r}, got {observed.get(key)!r}")

    if "failed_checks" in expected:
        want = sorted(expected["failed_checks"])
        got = observed["failed_checks"]
        if got != want:
            failures.append(f"failed_checks: expected {want!r}, got {got!r}")

    if "record_flags" in expected:
        got_rf = observed["record_flags"]
        for pos, want_flags in expected["record_flags"].items():
            got_flags = got_rf.get(str(pos), [])
            if got_flags != list(want_flags):
                failures.append(
                    f"record_flags[{pos}]: expected {list(want_flags)!r}, got {got_flags!r}"
                )

    for key in ("head", "bundle_hash"):
        if key in expected and observed.get(key) != expected[key]:
            failures.append(f"{key}: expected {expected[key]!r}, got {observed.get(key)!r}")

    if "error_contains" in expected:
        text = err if isinstance(err, str) else ""
        if expected["error_contains"] not in text:
            failures.append(
                f"error must contain {expected['error_contains']!r}, got {text[:240]!r}"
            )

    return failures, observed


def build_cases(
    manifest: dict[str, Any], repo: Path, fixture_text: dict[str, str]
) -> tuple[list[dict[str, Any]], list[str]]:
    by_id = {f["id"]: f for f in manifest["fixtures"]}
    cases: list[dict[str, Any]] = []
    setup_errors: list[str] = []

    def add(case_id: str, group: str, description: str, proof: str, expected: dict[str, Any]) -> None:
        cases.append(
            {
                "id": case_id,
                "group": group,
                "description": description,
                "proof": proof,
                "expected": expected,
            }
        )

    for fixture in manifest["fixtures"]:
        text = fixture_text.get(fixture["id"])
        if text is None:
            setup_errors.append(f"{fixture['id']}: fixture file unreadable: {fixture['path']}")
            continue
        add(fixture["id"], "fixture", fixture["description"], text, fixture["expected"])

    def proof_for(spec: dict[str, Any]) -> str:
        if "raw" in spec:
            return spec["raw"]
        fixture = by_id[spec["fixture"]]
        base = fixture_text[spec["fixture"]]
        return apply_ops(base, spec.get("ops", []))

    for req in manifest["required"]:
        try:
            proof = proof_for(req)
        except Exception as exc:  # noqa: BLE001 - report as conformance setup error
            setup_errors.append(f"{req['id']}: {exc}")
            continue
        add(req["id"], "required", req["description"], proof, req["expected"])

    for vec in manifest["tamper_vectors"]:
        try:
            proof = proof_for(vec)
        except Exception as exc:  # noqa: BLE001
            setup_errors.append(f"{vec['id']}: {exc}")
            continue
        add(vec["id"], "tamper", vec["description"], proof, vec["expected"])

    return cases, setup_errors


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def shown(path: Any, root: Any) -> str:
    """The path as the report shows it: relative to the repository, never the folders of this computer."""
    try:
        return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return Path(path).name


def main(argv: list[str] | None = None) -> int:
    script_dir = Path(__file__).resolve().parent
    repo_default = script_dir.parents[1]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-root", default=str(repo_default), help="repository root (default: two levels above this script)")
    parser.add_argument("--manifest", default=str(script_dir / "vectors" / "manifest.json"), help="vector manifest path")
    parser.add_argument("--out", default=str(script_dir / "results" / "conformance-report.json"), help="JSON report output path")
    parser.add_argument("--node", default=None, help="node executable (default: node on PATH)")
    parser.add_argument("--timeout", type=int, default=300, help="reference-verifier timeout in seconds (default: 300)")
    parser.add_argument("--quiet", action="store_true", help="print only failures and the summary")
    args = parser.parse_args(argv)

    repo = Path(args.repo_root).resolve()
    manifest_path = Path(args.manifest).resolve()
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = (repo / out_path).resolve()
    started = time.monotonic()

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "generated_at": utc_now(),
        "manifest": {"path": shown(manifest_path, args.repo_root), "sha256": None, "schema": None, "version": None, "date": None},
        "verifier": {},
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "node": None,
        },
        "integrity": {"fixtures": [], "ok": False},
        "summary": {"status": "error", "cases": 0, "passed": 0, "failed": 0},
        "cases": [],
        "mismatches": [],
    }

    def finish(code: int) -> int:
        report["summary"]["duration_ms"] = int((time.monotonic() - started) * 1000)
        write_report(out_path, report)
        print(f"report: {out_path}")
        return code

    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        report["summary"]["error"] = f"cannot load manifest {manifest_path}: {exc}"
        print(f"ERROR: {report['summary']['error']}", file=sys.stderr)
        return finish(2)

    report["manifest"].update(
        {
            "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "schema": manifest.get("schema"),
            "version": manifest.get("version"),
            "date": manifest.get("date"),
        }
    )

    ref = manifest["reference_verifier"]
    wasm_path = repo / ref["wasm"]
    shim_path = repo / ref["shim"]
    node_exe = args.node or shutil.which("node")

    verifier: dict[str, Any] = {
        "name": ref.get("name", "qat-verify-wasm"),
        "wasm": ref["wasm"],
        "wasm_sha256_expected": ref["wasm_sha256"],
        "wasm_bytes_expected": ref.get("wasm_bytes"),
        "shim": ref["shim"],
        "shim_sha256_expected": ref.get("shim_sha256"),
        "report_schema": ref.get("report_schema"),
        "node": None,
        "node_version": None,
    }
    report["verifier"] = verifier
    report["environment"]["node"] = node_exe

    integrity_errors: list[str] = []
    for fixture in manifest["fixtures"]:
        p = repo / fixture["path"]
        row = {"id": fixture["id"], "path": fixture["path"], "expected_sha256": fixture["sha256"], "actual_sha256": None, "ok": False}
        if not p.is_file():
            integrity_errors.append(f"{fixture['id']}: missing fixture {fixture['path']}")
        else:
            actual = sha256_file(p)
            row["actual_sha256"] = actual
            row["ok"] = actual == fixture["sha256"]
            if not row["ok"]:
                integrity_errors.append(f"{fixture['id']}: sha256 mismatch for {fixture['path']}")
        report["integrity"]["fixtures"].append(row)

    for label, p, want in (
        ("wasm", wasm_path, ref["wasm_sha256"]),
        ("shim", shim_path, ref.get("shim_sha256")),
    ):
        if not p.is_file():
            integrity_errors.append(f"missing {label}: {p}")
            continue
        actual = sha256_file(p)
        if label == "wasm":
            verifier["wasm_sha256_actual"] = actual
            verifier["wasm_bytes"] = p.stat().st_size
        else:
            verifier["shim_sha256_actual"] = actual
        if actual != want:
            integrity_errors.append(f"{label}: sha256 mismatch for {p} (expected {want}, got {actual})")

    report["integrity"]["ok"] = not integrity_errors
    report["integrity"]["errors"] = integrity_errors

    if node_exe is None:
        integrity_errors.append("node executable not found on PATH; pass --node")
    else:
        try:
            nv = subprocess.run([node_exe, "--version"], capture_output=True, text=True, timeout=30)
            verifier["node_version"] = (nv.stdout or nv.stderr).strip()
            report["environment"]["node"] = node_exe
        except Exception as exc:  # noqa: BLE001
            integrity_errors.append(f"cannot run node {node_exe}: {exc}")

    if integrity_errors:
        report["summary"].update(
            {"status": "fail", "cases": 0, "passed": 0, "failed": 0, "error": "; ".join(integrity_errors)}
        )
        print("QAT verifier conformance - environment/integrity FAIL", file=sys.stderr)
        for e in integrity_errors:
            print(f"  - {e}", file=sys.stderr)
        return finish(1)

    fixture_text: dict[str, str] = {}
    for fixture in manifest["fixtures"]:
        fixture_text[fixture["id"]] = (repo / fixture["path"]).read_text(encoding="utf-8")

    cases, setup_errors = build_cases(manifest, repo, fixture_text)
    if setup_errors:
        report["summary"].update(
            {"status": "fail", "cases": 0, "passed": 0, "failed": 0, "error": "; ".join(setup_errors)}
        )
        print("QAT verifier conformance - vector setup FAIL", file=sys.stderr)
        for e in setup_errors:
            print(f"  - {e}", file=sys.stderr)
        return finish(1)

    print("QAT verifier conformance v1.0")
    print(f"repo:     {repo}")
    print(f"wasm:     {ref['wasm']} (sha256 {verifier.get('wasm_sha256_actual')}, {verifier.get('wasm_bytes')} bytes)")
    print(f"node:     {verifier.get('node_version')} ({node_exe})")
    print(
        "manifest: "
        f"{report['manifest']['schema']} {report['manifest']['version']} "
        f"({len(manifest['fixtures'])} fixtures, {len(manifest['required'])} required, "
        f"{len(manifest['tamper_vectors'])} tamper vectors)"
    )
    print("")

    rows_by_id: dict[str, dict[str, Any]] = {}
    harness_error: str | None = None
    with tempfile.TemporaryDirectory(prefix="qat-conformance-") as tmp:
        tmpdir = Path(tmp)
        driver = tmpdir / "driver.cjs"
        cases_file = tmpdir / "cases.json"
        rows_file = tmpdir / "rows.json"
        driver.write_text(NODE_DRIVER, encoding="utf-8", newline="\n")
        cases_file.write_text(
            json.dumps([{"id": c["id"], "proof": c["proof"]} for c in cases], ensure_ascii=False),
            encoding="utf-8",
        )
        try:
            proc = subprocess.run(
                [node_exe, str(driver), str(shim_path), str(wasm_path), str(cases_file), str(rows_file)],
                capture_output=True,
                text=True,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired:
            harness_error = f"node driver timed out after {args.timeout}s"
            proc = None
        except Exception as exc:  # noqa: BLE001
            harness_error = f"cannot launch node driver: {exc}"
            proc = None
        if proc is not None:
            if proc.returncode != 0 or not rows_file.is_file():
                harness_error = (
                    f"node driver exit {proc.returncode}: "
                    f"{(proc.stderr or proc.stdout or '').strip()[:800]}"
                )
            else:
                try:
                    rows = json.loads(rows_file.read_text(encoding="utf-8")).get("rows", [])
                    rows_by_id = {r["id"]: r for r in rows if "id" in r}
                except Exception as exc:  # noqa: BLE001
                    harness_error = f"cannot read node driver output: {exc}"

    report["cases"] = []
    passed = 0
    for case in cases:
        row = rows_by_id.get(case["id"])
        if row is None:
            failures = [harness_error or "no verifier result for case"]
            observed: dict[str, Any] = {}
        else:
            failures, observed = evaluate(case["expected"], row)
        ok = not failures
        passed += 1 if ok else 0
        case_row = {
            "id": case["id"],
            "group": case["group"],
            "description": case["description"],
            "status": "pass" if ok else "fail",
            "expected": case["expected"],
            "actual": observed,
            "failures": failures,
        }
        if row and "ms" in row:
            case_row["verifier_ms"] = round(float(row["ms"]), 2)
        report["cases"].append(case_row)
        if failures:
            report["mismatches"].append({"id": case["id"], "failures": failures})
            print(f"[FAIL] {case['id']} {case['description']}")
            for f in failures:
                print(f"       {f}")
        elif not args.quiet:
            print(f"[PASS] {case['id']} {case['description']}")

    total = len(cases)
    failed = total - passed
    groups: dict[str, dict[str, int]] = {}
    for c in report["cases"]:
        g = groups.setdefault(c["group"], {"cases": 0, "passed": 0})
        g["cases"] += 1
        g["passed"] += 1 if c["status"] == "pass" else 0
    report["summary"] = {
        "status": "pass" if failed == 0 and harness_error is None else "fail",
        "cases": total,
        "passed": passed,
        "failed": failed,
        "groups": groups,
        "duration_ms": 0,
    }
    if harness_error:
        report["summary"]["error"] = harness_error

    print("")
    if harness_error:
        print(f"HARNESS ERROR: {harness_error}", file=sys.stderr)
    print(
        f"SUMMARY: {passed}/{total} passed, {failed} failed - "
        f"{'PASS' if report['summary']['status'] == 'pass' else 'FAIL'}"
    )
    for name in ("fixture", "required", "tamper"):
        if name in groups:
            print(f"  {name}: {groups[name]['passed']}/{groups[name]['cases']} passed")
    return finish(0 if report["summary"]["status"] == "pass" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
