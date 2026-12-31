#!/usr/bin/env python3
"""Cross-language reproduction runner for QAT evidence.

Run:  python repro/verify.py --all

It generates a fresh Aegis demo bundle outside git, verifies it with the
project-run Python implementation in ``independent_verify.py``, runs tamper
rejection checks, cross-checks the Rust verifier (first-party, counted
separately), runs the Node ATI suite (first-party, counted separately), runs
the verifier's own unit tests, and discovers optional EAT/Passport/VM fixtures.
Writes ``repro/RESULTS.json`` and ``repro/RESULTS.md``.
"""

from __future__ import annotations

import argparse
import copy
import datetime as _dt
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional

REPRO_DIR = Path(__file__).resolve().parent
REPO_ROOT = REPRO_DIR.parent
if str(REPRO_DIR) not in sys.path:
    sys.path.insert(0, str(REPRO_DIR))
import independent_verify as iv  # noqa: E402

RESULTS_JSON = REPRO_DIR / "RESULTS.json"
RESULTS_MD = REPRO_DIR / "RESULTS.md"
DEFAULT_WORKDIR = Path(
    os.environ.get("QAT_REPRO_WORK", str(Path(tempfile.gettempdir()) / "qat-repro-work"))
)


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def artifact(path: Path, label: str) -> dict[str, Any]:
    try:
        rel = str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except Exception:  # noqa: BLE001
        rel = None
    return {
        "label": label,
        "path": str(path.resolve()),
        "repo_relative": rel,
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }


def is_skipped(check: dict[str, Any]) -> bool:
    return bool(check.get("skipped")) or check.get("ok") is None


def count_checks(checks: list[dict[str, Any]]) -> tuple[int, int, int, int]:
    passed = sum(1 for c in checks if not is_skipped(c) and c.get("ok") is True)
    failed = sum(1 for c in checks if not is_skipped(c) and c.get("ok") is False)
    skipped = sum(1 for c in checks if is_skipped(c))
    return passed + failed + skipped, passed, failed, skipped


def make_section(
    section_id: str,
    title: str,
    checks: list[dict[str, Any]],
    *,
    independent: bool,
    counted_in_totals: bool,
    required: bool,
    summary: str = "",
    **extra: Any,
) -> dict[str, Any]:
    total, passed, failed, skipped = count_checks(checks)
    if failed:
        status = "FAIL"
    elif skipped and passed == 0:
        status = "SKIPPED"
    else:
        status = "PASS"
    section: dict[str, Any] = {
        "id": section_id,
        "title": title,
        "status": status,
        "independent": independent,
        "counted_in_totals": counted_in_totals,
        "required": required,
        "checks_total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "checks": checks,
    }
    if summary:
        section["summary"] = summary
    section.update(extra)
    return section


def run_cmd(
    cmd: list[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[dict[str, str]] = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _append_check(checks: list[dict[str, Any]], prefix: str, check: dict[str, Any]) -> None:
    item = dict(check)
    item["id"] = f"{prefix}:{check['id']}"
    checks.append(item)


# ---------------------------------------------------------------------------
# Binary discovery / build
# ---------------------------------------------------------------------------


def locate_qat_binary(explicit: Optional[str], allow_build: bool) -> Path:
    names = ("qat.exe", "qat") if os.name == "nt" else ("qat", "qat.exe")
    default = REPO_ROOT / "target" / "debug" / ("qat.exe" if os.name == "nt" else "qat")
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("QAT_BIN"):
        candidates.append(os.environ["QAT_BIN"])
    candidates.extend(str(REPO_ROOT / "target" / "debug" / name) for name in names)
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path.resolve()
    if not allow_build:
        raise FileNotFoundError(
            f"qat binary not found; run `cargo build -p qat-cli --bin qat` or pass --binary (looked at {candidates})"
        )
    cargo = shutil.which("cargo")
    if not cargo:
        raise FileNotFoundError(
            "qat binary not found and `cargo` is not on PATH; install Rust or pass --binary"
        )
    print("[verify] built qat binary missing; running cargo build -p qat-cli --bin qat ...", flush=True)
    proc = run_cmd([cargo, "build", "-p", "qat-cli", "--bin", "qat"], cwd=REPO_ROOT, timeout=1800)
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo build failed (exit {proc.returncode}): {proc.stderr[-2000:]}"
        )
    for name in names:
        path = REPO_ROOT / "target" / "debug" / name
        if path.is_file():
            return path.resolve()
    raise FileNotFoundError("cargo build succeeded but target/debug/qat was not found")


# ---------------------------------------------------------------------------
# Fresh demo
# ---------------------------------------------------------------------------


def generate_fresh_demo(qat_bin: Path, workdir: Path) -> tuple[Path, dict[str, Any]]:
    workdir.mkdir(parents=True, exist_ok=True)
    fresh = workdir / "aegis-fresh"
    if fresh.exists():
        # Guard against accidentally deleting outside the work directory.
        if fresh.resolve().parent != workdir.resolve():
            raise RuntimeError(f"refusing to remove unexpected path {fresh}")
        shutil.rmtree(fresh)
    cmd = [str(qat_bin), "aegis", "demo", "--out", str(fresh), "--json"]
    proc = run_cmd(cmd, cwd=REPO_ROOT, timeout=300)
    (workdir / "aegis-demo.stdout.json").write_text(proc.stdout or "", encoding="utf-8")
    (workdir / "aegis-demo.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
    meta = {
        "command": cmd,
        "exit_code": proc.returncode,
        "stdout_path": str(workdir / "aegis-demo.stdout.json"),
        "stderr_path": str(workdir / "aegis-demo.stderr.txt"),
        "fresh_dir": str(fresh),
    }
    if proc.returncode != 0:
        raise RuntimeError(
            f"`qat aegis demo` failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[-2000:]}"
        )
    try:
        parsed = json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"cannot parse `qat aegis demo --json` output: {exc}") from exc
    if parsed.get("ok") is not True:
        raise RuntimeError(f"`qat aegis demo` reported ok != true: {parsed.get('ok')!r}")
    for name in ("allowed.aegis.json", "blocked.aegis.json", "allowed.qat-proof", "blocked.qat-proof"):
        if not (fresh / name).is_file():
            raise RuntimeError(f"fresh demo did not produce {name}")
    meta["demo_json_ok"] = parsed.get("ok")
    return fresh, meta


# ---------------------------------------------------------------------------
# Aegis bundle section builder
# ---------------------------------------------------------------------------


def verify_bundle_into_checks(
    path: Path,
    prefix: str,
    *,
    require_measured: bool = False,
    expected_outcome: Optional[tuple[str, str]] = None,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [{"id": f"{prefix}:load", "ok": False, "detail": f"cannot load bundle: {exc}"}]
    report = iv.verify_aegis_bundle(bundle)
    for check in report["checks"]:
        item = dict(check)
        item["id"] = f"{prefix}:{check['id']}"
        checks.append(item)
    if require_measured:
        measured = bool(report.get("confinement_measured"))
        backend = report.get("confinement_backend")
        checks.append(
            {
                "id": f"{prefix}:fresh-measured-evidence",
                "ok": measured,
                "detail": (
                    f"fresh bundle carries report/1 measured evidence (backend {backend})"
                    if measured
                    else f"fresh bundle lacks measured confinement evidence (backend {backend})"
                ),
            }
        )
    if expected_outcome is not None:
        receipt = bundle.get("receipt", {}) if isinstance(bundle, dict) else {}
        decision = receipt.get("decision", {}) if isinstance(receipt, dict) else {}
        commit = receipt.get("commit", {}) if isinstance(receipt, dict) else {}
        want_decision, want_commit = expected_outcome
        got = (decision.get("outcome"), commit.get("status"))
        ok = got == (want_decision, want_commit)
        checks.append(
            {
                "id": f"{prefix}:demo-semantics",
                "ok": ok,
                "detail": f"decision/commit={got!r}, expected={(want_decision, want_commit)!r}",
            }
        )
    return checks


# ---------------------------------------------------------------------------
# Tamper cases (independent negative controls)
# ---------------------------------------------------------------------------


def _flip_hex(value: str) -> str:
    return ("1" if value[0] == "0" else "0") + value[1:]


def _tamper_cases(bundle: dict[str, Any]) -> list[tuple[str, Callable[[dict[str, Any]], None], str]]:
    def receipt_id(b: dict[str, Any]) -> None:
        b["receipt"]["id"] = _flip_hex(b["receipt"]["id"])

    def effect_root(b: dict[str, Any]) -> None:
        b["receipt"]["effect_root"] = _flip_hex(b["receipt"]["effect_root"])

    def sid(b: dict[str, Any]) -> None:
        b["receipt"]["confinement"]["appcontainer_sid"] = "S-1-5-21-1-2-3-4"

    def denial_reporting(b: dict[str, Any]) -> None:
        b["receipt"]["confinement"]["denial_reporting"] = True

    def proof_bundle_signature(b: dict[str, Any]) -> None:
        b["proof"]["signature"] = _flip_hex(b["proof"]["signature"])

    def proof_bundle_hash(b: dict[str, Any]) -> None:
        b["proof"]["bundle_hash"] = _flip_hex(b["proof"]["bundle_hash"])

    def proof_record(b: dict[str, Any]) -> None:
        b["proof"]["snapshot"]["records"][0]["node"]["label"] += " TAMPERED"

    def tree_root(b: dict[str, Any]) -> None:
        entry = b["tree_after"]["files"][0]
        entry["sha256"] = _flip_hex(entry["sha256"])

    def policy_hash(b: dict[str, Any]) -> None:
        b["receipt"]["policy_hash"] = _flip_hex(b["receipt"]["policy_hash"])

    def policy_verdict(b: dict[str, Any]) -> None:
        b["receipt"]["decision"]["outcome"] = "block"
        b["receipt"]["decision"]["reasons"] = ["forced"]

    def commit_record(b: dict[str, Any]) -> None:
        b["receipt"]["commit"]["files_written"] = 999

    def ledger_key(b: dict[str, Any]) -> None:
        b["ledger"]["public_key"] = "00" * 32

    def transaction_node(b: dict[str, Any]) -> None:
        b["ledger"]["transaction_node_id"] = b["ledger"]["decision_node_id"]

    return [
        ("receipt-id", receipt_id, "receipt-id"),
        ("receipt-id-content-stale", lambda b: b["receipt"].__setitem__("actor", "tampered"), "receipt-id"),
        ("effect-root", effect_root, "effect-root"),
        ("kernel-appcontainer-sid", sid, "confinement-evidence"),
        ("kernel-denial-reporting", denial_reporting, "confinement-evidence"),
        ("proof-bundle-signature", proof_bundle_signature, "proof"),
        ("proof-bundle-hash", proof_bundle_hash, "proof"),
        ("proof-record-content", proof_record, "proof"),
        ("tree-root-content", tree_root, "tree-roots"),
        ("policy-hash", policy_hash, "policy-hash"),
        ("policy-verdict", policy_verdict, "policy-verdict"),
        ("commit-consistency", commit_record, "commit-consistency"),
        ("ledger-public-key", ledger_key, "ledger-public-key"),
        ("transaction-node-binding", transaction_node, "transaction-node"),
    ]


def run_aegis_tamper_suite(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for name, mutate, expected_check in _tamper_cases(bundle):
        mutated = copy.deepcopy(bundle)
        try:
            mutate(mutated)
            report = iv.verify_aegis_bundle(mutated)
            expected = next((c for c in report["checks"] if c["id"] == expected_check), None)
            expected_failed = expected is not None and expected["ok"] is False
            rejected = (not report["valid"]) and expected_failed
            failed_ids = [c["id"] for c in report["checks"] if not c["ok"]]
            detail = (
                f"rejected; expected check {expected_check!r} failed; failed checks: {failed_ids}"
                if rejected
                else (
                    f"NOT REJECTED as expected: valid={report['valid']}, "
                    f"expected check {expected_check!r} ok={expected.get('ok') if expected else None}, "
                    f"failed checks: {failed_ids}"
                )
            )
        except Exception as exc:  # noqa: BLE001
            rejected = False
            detail = f"tamper case raised {type(exc).__name__}: {exc}"
        checks.append(
            {
                "id": f"aegis-tamper:{name}",
                "ok": rejected,
                "detail": detail,
                "expected_check": expected_check,
            }
        )
    return checks


def run_proof_tamper_suite(proof: dict[str, Any]) -> list[dict[str, Any]]:
    cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        ("proof-record-content", lambda p: p["snapshot"]["records"][1]["node"]["attributes"].__setitem__("index", 99)),
        ("proof-bundle-signature", lambda p: p.__setitem__("signature", _flip_hex(p["signature"]))),
        ("proof-bundle-hash", lambda p: p.__setitem__("bundle_hash", _flip_hex(p["bundle_hash"]))),
    ]
    checks: list[dict[str, Any]] = []
    for name, mutate in cases:
        mutated = copy.deepcopy(proof)
        try:
            mutate(mutated)
            result = iv.verify_sijill_bundle(mutated)
            rejected = result["ok"] is False and bool(result["issues"])
            detail = (
                f"rejected; issues={result['issues'][:3]}"
                if rejected
                else f"NOT REJECTED: ok={result['ok']}, issues={result['issues']}"
            )
        except Exception as exc:  # noqa: BLE001
            rejected = False
            detail = f"tamper case raised {type(exc).__name__}: {exc}"
        checks.append({"id": f"sijill-tamper:{name}", "ok": rejected, "detail": detail})
    return checks


# ---------------------------------------------------------------------------
# First-party Rust verifier cross-check
# ---------------------------------------------------------------------------


def rust_verify_bundle(qat_bin: Path, bundle_path: Path) -> dict[str, Any]:
    proc = run_cmd([str(qat_bin), "aegis", "verify", "--json", str(bundle_path)], cwd=REPO_ROOT, timeout=120)
    try:
        parsed = json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"rust aegis verify did not emit JSON (exit {proc.returncode}): {proc.stdout[:500]!r} {proc.stderr[:500]!r}"
        ) from exc
    return {"exit_code": proc.returncode, "report": parsed, "stderr": proc.stderr}


def crosscheck_bundle(
    qat_bin: Path, label: str, bundle_path: Path
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    py = iv.verify_aegis_bundle(bundle)
    try:
        rust = rust_verify_bundle(qat_bin, bundle_path)
        rust_report = rust["report"]
        rust_valid = rust_report.get("valid") is True
        rust_checks = {c["id"]: c["ok"] for c in rust_report.get("checks", [])}
        py_checks = {c["id"]: c["ok"] for c in py["checks"]}
        common_ids = sorted(set(rust_checks) & set(py_checks))
        mismatched = [cid for cid in common_ids if bool(rust_checks[cid]) != bool(py_checks[cid])]
        valid_match = rust_valid == py["valid"]
        anchor_match = (
            rust_report.get("receipt_id") == py.get("receipt_id")
            and rust_report.get("proof_head") == py.get("proof_head")
        )
        agreed = (
            rust["exit_code"] == 0
            and valid_match
            and anchor_match
            and not mismatched
            and len(common_ids) == len(rust_checks)
        )
        detail = (
            f"rust valid={rust_valid} ({len(rust_checks)} checks), python valid={py['valid']} "
            f"({len(py['checks'])} checks); common={len(common_ids)}; mismatched={mismatched}; "
            f"anchors_match={anchor_match}"
        )
        check = {
            "id": f"rust-crosscheck:{label}",
            "ok": agreed,
            "detail": detail,
            "rust_checks": len(rust_checks),
            "python_checks": len(py["checks"]),
            "common_checks": len(common_ids),
        }
        meta = {
            "label": label,
            "rust_exit_code": rust["exit_code"],
            "rust_valid": rust_valid,
            "python_valid": py["valid"],
            "rust_check_ids": sorted(rust_checks),
            "python_only_check_ids": sorted(set(py_checks) - set(rust_checks)),
            "common_checks_agree": not mismatched,
        }
        return [check], meta
    except Exception as exc:  # noqa: BLE001
        return (
            [
                {
                    "id": f"rust-crosscheck:{label}",
                    "ok": False,
                    "detail": f"cross-check failed: {type(exc).__name__}: {exc}",
                }
            ],
            {"label": label, "error": str(exc)},
        )


# ---------------------------------------------------------------------------
# Node ATI first-party suite (isolated copy, no writes to tools/qat-ati)
# ---------------------------------------------------------------------------


def run_ati_suite(workdir: Path, qat_bin: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    source = REPO_ROOT / "tools" / "qat-ati"
    if not (source / "run-all.mjs").is_file():
        checks = [{"id": "ati:present", "ok": False, "detail": "tools/qat-ati/run-all.mjs is missing"}]
        return (
            {
                "id": "ati_node_first_party",
                "title": "Node ATI test suite (first-party, cross-language execution)",
                "status": "FAIL",
                "independent": False,
                "counted_in_totals": False,
                "required": True,
                "checks_total": 1,
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "checks": checks,
                "summary": "source suite missing",
            },
            {"error": "source suite missing"},
        )
    target = workdir / "ati-copy"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(
        source,
        target,
        ignore=shutil.ignore_patterns("__pycache__", "node_modules", ".git"),
    )
    env = os.environ.copy()
    env["QAT_BIN"] = str(qat_bin)
    env["QAT_REPO_ROOT"] = str(REPO_ROOT)
    node = shutil.which("node")
    if not node:
        checks = [{"id": "ati:node-present", "ok": False, "detail": "node is not on PATH"}]
        return (
            {
                "id": "ati_node_first_party",
                "title": "Node ATI test suite (first-party, cross-language execution)",
                "status": "FAIL",
                "independent": False,
                "counted_in_totals": False,
                "required": True,
                "checks_total": 1,
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "checks": checks,
                "summary": "node missing",
            },
            {"error": "node missing"},
        )
    proc = run_cmd([node, "run-all.mjs"], cwd=target, env=env, timeout=900)
    (workdir / "ati-run-all.stdout.json").write_text(proc.stdout or "", encoding="utf-8")
    (workdir / "ati-run-all.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
    report: dict[str, Any] = {}
    try:
        report = json.loads(proc.stdout)
    except Exception:  # noqa: BLE001
        ship = target / "SHIP_REPORT.json"
        if ship.is_file():
            try:
                report = json.loads(ship.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                report = {}
    checks: list[dict[str, Any]] = []
    suites = report.get("suites") if isinstance(report.get("suites"), list) else []
    for row in suites:
        suite = row.get("suite", "?")
        exit_code = row.get("exit")
        passed = row.get("passed", 0)
        checks.append(
            {
                "id": f"ati-suite:{suite}",
                "ok": exit_code == 0,
                "detail": f"assertions_passed={passed}, exit={exit_code}",
                "assertions_passed": passed,
            }
        )
    suites_failing = report.get("suites_failing")
    overall_ok = (
        proc.returncode == 0
        and bool(suites)
        and suites_failing == 0
        and all(c["ok"] for c in checks)
    )
    if not checks:
        checks.append(
            {
                "id": "ati:report",
                "ok": False,
                "detail": f"no suites parsed from run-all output; exit={proc.returncode}, stderr={proc.stderr[-500:]!r}",
            }
        )
    # This is a section-level check kept outside counted totals; include a
    # compact final check for the aggregate result too.
    checks.append(
        {
            "id": "ati:aggregate",
            "ok": overall_ok,
            "detail": (
                f"run-all exit={proc.returncode}, suites_failing={suites_failing}, "
                f"total_assertions={report.get('total_assertions')}, "
                f"adversarial_attacks={report.get('adversarial_attacks')}"
            ),
        }
    )
    total, passed, failed, skipped = count_checks(checks)
    checked_in_total = None
    checked_in_path = source / "SHIP_REPORT.json"
    if checked_in_path.is_file():
        try:
            checked_in_total = json.loads(checked_in_path.read_text(encoding="utf-8")).get("total_assertions")
        except Exception:  # noqa: BLE001
            checked_in_total = None
    summary_text = (
        f"{report.get('total_assertions', 0)} first-party assertions passed, "
        f"{report.get('adversarial_attacks', 0)} adversarial attacks, "
        f"{report.get('suites_failing', '?')} failing suites (not counted in project-run Python totals)"
    )
    if isinstance(checked_in_total, int) and checked_in_total != report.get("total_assertions"):
        summary_text += (
            f"; NOTE checked-in tools/qat-ati/SHIP_REPORT.json says {checked_in_total} "
            f"assertions (fresh vs checked-in delta {report.get('total_assertions', 0) - checked_in_total}); "
            "discrepancy recorded in METRICS.json"
        )
    section = {
        "id": "ati_node_first_party",
        "title": "Node ATI test suite (first-party, cross-language execution)",
        "status": "PASS" if overall_ok else "FAIL",
        "independent": False,
        "counted_in_totals": False,
        "required": True,
        "checks_total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "checks": checks,
        "summary": summary_text,
        "first_party": True,
        "assertions_passed": report.get("total_assertions"),
        "adversarial_attacks": report.get("adversarial_attacks"),
        "suites_failing": suites_failing,
        "verdict": report.get("verdict"),
        "exit_code": proc.returncode,
        "source_dir": str(source),
        "isolated_copy": str(target),
        "checked_in_total_assertions": checked_in_total,
    }
    meta = {
        "exit_code": proc.returncode,
        "report": report,
        "assertions_passed": report.get("total_assertions"),
        "adversarial_attacks": report.get("adversarial_attacks"),
        "suites_failing": suites_failing,
        "verdict": report.get("verdict"),
        "checked_in_total_assertions": checked_in_total,
    }
    return section, meta


# ---------------------------------------------------------------------------
# Verifier self-tests
# ---------------------------------------------------------------------------


def run_self_tests(workdir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    test_file = REPRO_DIR / "test_independent.py"
    proc = run_cmd([sys.executable, str(test_file), "-v"], cwd=REPO_ROOT, timeout=180)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    (workdir / "unittest.stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
    (workdir / "unittest.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
    match = re.search(r"Ran\s+(\d+)\s+tests?\s+in", combined)
    tests_run = int(match.group(1)) if match else None
    ok = proc.returncode == 0 and "OK" in combined and tests_run is not None
    detail = (
        f"unittest ran {tests_run} test(s), exit={proc.returncode}"
        if ok
        else f"unittest failed: exit={proc.returncode}, tail={combined[-900:]!r}"
    )
    checks = [{"id": "unittest:independent_verifier", "ok": ok, "detail": detail}]
    section = make_section(
        "verifier_self_tests",
        "Independent verifier self-tests (unittest)",
        checks,
        independent=False,
        counted_in_totals=False,
        required=True,
        summary=detail,
        tests_run=tests_run,
    )
    return section, {"tests_run": tests_run, "exit_code": proc.returncode, "ok": ok}


# ---------------------------------------------------------------------------
# Optional fixture sections: EAT/CWT, Passport, VM
# ---------------------------------------------------------------------------


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _iter_fixture_files(directories: list[Path], suffixes: tuple[str, ...]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            if any(part in ("target", ".git", "__pycache__", "node_modules") for part in path.parts):
                continue
            if path.suffix.lower() in suffixes and path not in seen:
                seen.add(path)
                out.append(path)
    return out


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except Exception:  # noqa: BLE001
        return str(path)


def _skipped_section(section_id: str, title: str, reason: str) -> dict[str, Any]:
    return make_section(
        section_id,
        title,
        [{"id": f"{section_id}:fixture", "ok": None, "skipped": True, "detail": reason}],
        independent=True,
        counted_in_totals=True,
        required=False,
        summary=reason,
    )


def _resolve_eat_key_text(base_dir: Path, doc: dict[str, Any]) -> str:
    key_value = doc.get("trust_key") or doc.get("public_key")
    key_file = doc.get("trust_key_file") or doc.get("public_key_file")
    if key_file:
        return (base_dir / str(key_file)).read_text(encoding="utf-8").strip()
    if isinstance(key_value, str):
        for candidate in (Path(key_value), base_dir / key_value):
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        return key_value.strip()
    return str(key_value or "").strip()


def run_eat_fixtures() -> dict[str, Any]:
    dirs = [REPRO_DIR / "fixtures" / "eat", REPRO_DIR / "fixtures" / "attest", REPO_ROOT / "crates" / "qat-attest"]
    json_files = _iter_fixture_files(dirs, (".json",))
    cbor_files = _iter_fixture_files(dirs, (".cbor",))
    checks: list[dict[str, Any]] = []
    consumed_cbor: set[Path] = set()
    verified_docs = 0

    for path in json_files:
        try:
            doc = _load_json(path)
        except Exception:  # noqa: BLE001 - not every json file is an attestation fixture
            continue
        if not isinstance(doc, dict):
            continue
        rel = _rel(path)
        if doc.get("schema") == "qat-attestation-binding/1":
            result = iv.verify_eat_binding(doc)
            verified_docs += 1
            for check in result["checks"]:
                _append_check(checks, rel, check)
            # Mark the token file referenced by a binding if it sits beside it.
            for candidate in cbor_files:
                if candidate.parent == path.parent:
                    consumed_cbor.add(candidate)
        elif any(key in doc for key in ("token_file", "token_path")) and any(
            key in doc for key in ("trust_key", "trust_key_file", "public_key", "public_key_file")
        ):
            # Manifest form: token path + pinned key + policy fields.
            try:
                token_rel = doc.get("token_file") or doc.get("token_path")
                token_path = (path.parent / str(token_rel)).resolve()
                token_bytes = token_path.read_bytes()
                consumed_cbor.add(token_path)
                key_text = _resolve_eat_key_text(path.parent, doc)
                key_bytes = bytes.fromhex(key_text.removeprefix("0x").removeprefix("0X"))
                algorithm = doc.get("algorithm") or doc.get("alg")
                policy = doc.get("policy") if isinstance(doc.get("policy"), dict) else None
                if policy is None and any(
                    k in doc
                    for k in (
                        "expected_nonce",
                        "expected_measurement",
                        "expected_subject_digest",
                        "require_secure",
                        "now_unix_secs",
                    )
                ):
                    policy = {
                        k: doc.get(k)
                        for k in (
                            "expected_nonce",
                            "expected_measurement",
                            "expected_subject_digest",
                            "require_secure",
                            "now_unix_secs",
                            "clock_skew_secs",
                        )
                        if k in doc
                    }
                result = iv.verify_eat_token(
                    token_bytes, algorithm=str(algorithm), trust_key=key_bytes, policy=policy
                )
                verified_docs += 1
                for check in result["checks"]:
                    _append_check(checks, rel, check)
            except Exception as exc:  # noqa: BLE001
                checks.append({"id": f"{rel}:fixture", "ok": False, "detail": f"manifest fixture error: {exc}"})

    # Raw .cbor tokens with a sibling policy.json (or <token>.json) describing
    # the pinned trust key and expectations.
    for path in cbor_files:
        if path in consumed_cbor:
            continue
        rel = _rel(path)
        policy_path = path.parent / "policy.json"
        if not policy_path.is_file():
            alt = path.with_suffix(".json")
            policy_path = alt if alt.is_file() else policy_path
        if not policy_path.is_file():
            checks.append(
                {
                    "id": f"{rel}:pinned-policy",
                    "ok": None,
                    "skipped": True,
                    "detail": "raw EAT/CWT token has no pinned trust key / policy.json; signature cannot be verified without a pin",
                }
            )
            continue
        try:
            policy_doc = _load_json(policy_path)
            token_bytes = path.read_bytes()
            algorithm = policy_doc.get("algorithm") or policy_doc.get("alg")
            key_text = _resolve_eat_key_text(policy_path.parent, policy_doc)
            key_bytes = bytes.fromhex(key_text.removeprefix("0x").removeprefix("0X"))
            policy = policy_doc.get("policy") if isinstance(policy_doc.get("policy"), dict) else policy_doc
            result = iv.verify_eat_token(
                token_bytes, algorithm=str(algorithm), trust_key=key_bytes, policy=policy
            )
            verified_docs += 1
            for check in result["checks"]:
                _append_check(checks, rel, check)
        except Exception as exc:  # noqa: BLE001
            checks.append({"id": f"{rel}:fixture", "ok": False, "detail": f"token fixture error: {exc}"})

    if not checks:
        return _skipped_section(
            "eat_cwt_fixtures_independent",
            "EAT/CWT COSE_Sign1 fixtures (project-run Python)",
            "SKIPPED: no EAT/CWT fixture found under repro/fixtures/eat/ or crates/qat-attest/ (awaiting feat/ati-eat merge or fixtures)",
        )
    return make_section(
        "eat_cwt_fixtures_independent",
        "EAT/CWT COSE_Sign1 fixtures (project-run Python)",
        checks,
        independent=True,
        counted_in_totals=True,
        required=False,
        summary=(
            f"{verified_docs} EAT/CWT fixture(s) processed; ES256/EdDSA COSE signatures and CWT claims checked in Python"
            if verified_docs
            else "EAT/CWT fixtures present but none complete"
        ),
        fixtures_processed=verified_docs,
    )


def run_passport_fixtures() -> dict[str, Any]:
    dirs = [REPRO_DIR / "fixtures" / "passport", REPO_ROOT / "crates" / "qat-passport"]
    json_files = _iter_fixture_files(dirs, (".json",))
    checks: list[dict[str, Any]] = []
    verified_docs = 0
    global_policy_path = REPRO_DIR / "fixtures" / "passport" / "policy.json"
    global_policy: dict[str, Any] = {}
    if global_policy_path.is_file():
        try:
            global_policy = _load_json(global_policy_path)
        except Exception:  # noqa: BLE001
            global_policy = {}
    known_schemas = {
        iv.PASSPORT_SCHEMA,
        iv.PASSPORT_DISCLOSURE_SCHEMA,
        iv.PASSPORT_PRESENTATION_SCHEMA,
        iv.PASSPORT_RANGE_SCHEMA,
    }

    def process_document(doc: dict[str, Any], label: str, policy: dict[str, Any]) -> None:
        nonlocal verified_docs
        now = policy.get("now_unix", policy.get("now_unix_secs"))
        result = iv.verify_passport_document(
            doc,
            now_unix=now,
            expected_issuer_public_key=policy.get("expected_issuer_public_key"),
            expected_root=policy.get("expected_root"),
            expected_nonce=policy.get("expected_nonce"),
        )
        verified_docs += 1
        for check in result["checks"]:
            _append_check(checks, label, check)
        if result.get("has_range_proofs") or any("Bulletproofs" in n for n in result.get("limitations", [])):
            checks.append(
                {
                    "id": f"{label}:bulletproofs",
                    "ok": None,
                    "skipped": True,
                    "detail": "Bulletproofs range proofs are verified by the browser/WASM verifier, not by Python; not claimed here",
                }
            )
        if any("Pedersen" in n for n in result.get("limitations", [])):
            checks.append(
                {
                    "id": f"{label}:pedersen-openings",
                    "ok": None,
                    "skipped": True,
                    "detail": "numeric_private disclosure: Pedersen opening was not re-verified in Python (Merkle inclusion checked against the stated commitment)",
                }
            )

    for path in json_files:
        try:
            doc = _load_json(path)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(doc, dict):
            continue
        rel = _rel(path)
        local_policy_path = path.parent / "policy.json"
        policy = global_policy
        if local_policy_path.is_file() and local_policy_path != global_policy_path:
            try:
                policy = _load_json(local_policy_path)
            except Exception:  # noqa: BLE001
                policy = global_policy
        schema = doc.get("schema")
        if schema in known_schemas:
            process_document(doc, rel, policy)
        elif ("document_file" in doc or "document" in doc) and (
            "now_unix" in doc or "now_unix_secs" in doc or "expected_root" in doc
        ):
            try:
                if isinstance(doc.get("document"), dict):
                    inner = doc["document"]
                else:
                    inner = _load_json((path.parent / str(doc["document_file"])).resolve())
                process_document(inner, rel, doc)
            except Exception as exc:  # noqa: BLE001
                checks.append({"id": f"{rel}:fixture", "ok": False, "detail": f"manifest fixture error: {exc}"})

    if not checks:
        return _skipped_section(
            "passport_fixtures_independent",
            "Passport Merkle + Ed25519 fixtures (project-run Python; no Bulletproofs)",
            "SKIPPED: no passport/disclosure/presentation fixture found under repro/fixtures/passport/ or crates/qat-passport/ (awaiting feat/ati-zk merge or fixtures)",
        )
    return make_section(
        "passport_fixtures_independent",
        "Passport Merkle + Ed25519 fixtures (project-run Python; no Bulletproofs)",
        checks,
        independent=True,
        counted_in_totals=True,
        required=False,
        summary=(
            f"{verified_docs} passport fixture(s) processed; issuer Ed25519 + Merkle inclusion checked in Python; "
            "Bulletproofs remain browser/WASM-only"
        ),
        fixtures_processed=verified_docs,
        bulletproofs_verified_in_python=False,
        bulletproofs_verifier="browser/WASM verifier (not run by this Python kit)",
    )


def run_vm_fixtures() -> dict[str, Any]:
    dirs = [REPO_ROOT / "tools" / "qat-vm" / "evidence", REPRO_DIR / "fixtures" / "vm"]
    json_files = _iter_fixture_files(dirs, (".json",))
    checks: list[dict[str, Any]] = []
    verified_receipts = 0
    for path in json_files:
        try:
            receipt = _load_json(path)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(receipt, dict):
            continue
        is_receipt = receipt.get("schema") == iv.VM_RECEIPT_SCHEMA or (
            isinstance(receipt.get("signature"), dict) and "signature_b64" in receipt["signature"]
        )
        if not is_receipt:
            continue
        rel = _rel(path)
        adjacent_pem_path = path.parent / "qat-vm-public.pem"
        adjacent_pem = adjacent_pem_path.read_text(encoding="utf-8") if adjacent_pem_path.is_file() else None
        serial = receipt.get("serial") if isinstance(receipt.get("serial"), dict) else {}
        summary_file = serial.get("summary_file")
        summary_bytes = None
        if isinstance(summary_file, str) and (path.parent / summary_file).is_file():
            summary_bytes = (path.parent / summary_file).read_bytes()
        result = iv.verify_vm_receipt(
            receipt,
            adjacent_pem=adjacent_pem,
            summary_bytes=summary_bytes,
        )
        verified_receipts += 1
        for check in result["checks"]:
            _append_check(checks, rel, check)
    if not checks:
        return _skipped_section(
            "vm_receipts_independent",
            "qat-vm receipt SHA-256 + Ed25519 fixtures (project-run Python)",
            "SKIPPED: no qat-vm receipt found under tools/qat-vm/evidence/ or repro/fixtures/vm/ (awaiting feat/ati-vm merge or fixtures)",
        )
    return make_section(
        "vm_receipts_independent",
        "qat-vm receipt SHA-256 + Ed25519 fixtures (project-run Python)",
        checks,
        independent=True,
        counted_in_totals=True,
        required=False,
        summary=f"{verified_receipts} qat-vm receipt(s) processed; canonical payload SHA-256 and Ed25519 signature checked in Python",
        fixtures_processed=verified_receipts,
    )


# ---------------------------------------------------------------------------
# Environment / artifacts
# ---------------------------------------------------------------------------


def collect_environment(qat_bin: Path, workdir: Path) -> dict[str, Any]:
    env: dict[str, Any] = {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "os_name": os.name,
        "workdir": str(workdir),
        "repo_root": str(REPO_ROOT),
        "packages": {},
        "tools": {},
    }
    for package in ("cryptography", "cbor2", "blake3", "cffi", "pycparser"):
        try:
            env["packages"][package] = importlib.metadata.version(package)
        except Exception:  # noqa: BLE001
            env["packages"][package] = None
    for tool in ("node", "cargo", "git"):
        path = shutil.which(tool)
        version = None
        if path:
            try:
                proc = run_cmd([path, "--version"], timeout=20)
                version = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr).strip() else None
            except Exception:  # noqa: BLE001
                version = None
        env["tools"][tool] = {"path": path, "version": version}
    try:
        proc = run_cmd([str(qat_bin), "--version"], timeout=20)
        qat_version = (proc.stdout or proc.stderr).strip() or None
    except Exception:  # noqa: BLE001
        qat_version = None
    env["qat_binary"] = {
        "path": str(qat_bin),
        "sha256": sha256_file(qat_bin),
        "bytes": qat_bin.stat().st_size,
        "version": qat_version,
    }
    git = shutil.which("git")
    if git:
        try:
            head = run_cmd([git, "rev-parse", "HEAD"], cwd=REPO_ROOT, timeout=20).stdout.strip()
            branch = run_cmd([git, "rev-parse", "--abbrev-ref", "HEAD"], cwd=REPO_ROOT, timeout=20).stdout.strip()
            status = run_cmd([git, "status", "--porcelain"], cwd=REPO_ROOT, timeout=20).stdout.strip()
            env["git"] = {"head": head, "branch": branch, "dirty": bool(status), "status_porcelain": status.splitlines() if status else []}
        except Exception as exc:  # noqa: BLE001
            env["git"] = {"error": str(exc)}
    return env


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------


def render_markdown(result: dict[str, Any]) -> str:
    lines: list[str] = []
    env = result.get("environment", {}) if isinstance(result.get("environment"), dict) else {}
    qat_env = env.get("qat_binary", {}) if isinstance(env.get("qat_binary"), dict) else {}
    fresh_demo = result.get("fresh_demo", {}) if isinstance(result.get("fresh_demo"), dict) else {}
    lines.append("# QAT Cross-language reproduction kit (project-run) — Results")
    lines.append("")
    lines.append(f"- Generated (UTC): `{result['generated_at_utc']}`")
    lines.append(f"- Verdict: **{result['verdict']}**")
    lines.append(f"- Duration: `{result['duration_ms']} ms`")
    lines.append(f"- Work directory (outside git): `{env.get('workdir')}`")
    if qat_env:
        lines.append(
            f"- QAT binary: `{qat_env.get('path')}` (`{qat_env.get('version')}`, "
            f"sha256 `{qat_env.get('sha256')}`)"
        )
        git_env = env.get("git", {}) if isinstance(env.get("git"), dict) else {}
        if git_env:
            lines.append(
                f"- Git provenance: `{git_env.get('head')}` "
                f"(`dirty={git_env.get('dirty')}`, status `{git_env.get('status_porcelain')}`)"
            )
    if result.get("error"):
        lines.append(f"- Runner error: `{result['error']}`")
    lines.append("")
    lines.append("## Machine-readable counts")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---:|")
    lines.append(f"| checks_total | {result['checks_total']} |")
    lines.append(f"| passed | {result['passed']} |")
    lines.append(f"| failed | {result['failed']} |")
    lines.append(f"| skipped | {result['skipped']} |")
    lines.append(f"| tamper_rejections | {result['tamper_rejections']} / {result['tamper_total']} |")
    lines.append(f"| independent_checks_total | {result['independent_checks_total']} |")
    lines.append(f"| duration_ms | {result['duration_ms']} |")
    lines.append("")
    lines.append(
        "`checks_total = passed + failed + skipped` covers project-run Python checks, tamper-rejection "
        "controls, and optional fixture checks (skipped when fixtures are absent). First-party cross-checks "
        "(Rust verifier, Node ATI suite, verifier self-tests) are reported below and excluded from these totals."
    )
    lines.append("")
    lines.append("## Sections")
    lines.append("")
    lines.append("| Section | Project-run Python | In totals | Status | Total | Passed | Failed | Skipped | Summary |")
    lines.append("|---|---|---|---|---:|---:|---:|---:|---|")
    for section in result["sections"]:
        summary = str(section.get("summary", "")).replace("|", "\\|")
        lines.append(
            f"| `{section['id']}` | {section['independent']} | {section['counted_in_totals']} | "
            f"**{section['status']}** | {section['checks_total']} | {section['passed']} | "
            f"{section['failed']} | {section['skipped']} | {summary} |"
        )
    lines.append("")
    lines.append("## Fresh Aegis demo evidence")
    lines.append("")
    fresh = next((s for s in result["sections"] if s["id"] == "aegis_fresh_independent"), None)
    if fresh and fresh_demo:
        lines.append(f"- Command: `{' '.join(fresh_demo.get('command', []))}`")
        lines.append(f"- Fresh directory: `{fresh_demo.get('fresh_dir')}`")
        lines.append("")
        lines.append("| Bundle | Valid (Python) | Checks | Measured confinement | Receipt id / proof head |")
        lines.append("|---|---|---:|---|---|")
        for item in fresh.get("bundles", []):
            lines.append(
                f"| `{item['name']}` | {item['valid']} | {item['checks_passed']}/{item['checks_total']} | "
                f"{item['measured_evidence']} (`{item['backend']}`) | receipt `{item['receipt_id']}`; head `{item['proof_head']}` |"
            )
        lines.append("")
    lines.append("## Tamper rejection controls")
    lines.append("")
    lines.append("| Case | Rejected as expected | Detail |")
    lines.append("|---|---|---|")
    for section in result["sections"]:
        if section["id"] in ("aegis_tamper_independent", "sijill_tamper_independent"):
            for check in section["checks"]:
                detail = str(check["detail"]).replace("|", "\\|")
                lines.append(f"| `{check['id']}` | {bool(check['ok'])} | {detail} |")
    lines.append("")
    lines.append("## First-party cross-checks (not counted in project-run Python totals)")
    lines.append("")
    cross = result["first_party"].get("rust_crosscheck", {})
    lines.append("| Bundle | Rust valid | Python valid | Common checks | Agreed |")
    lines.append("|---|---|---|---:|---|")
    for bundle_name, meta in cross.get("bundles", {}).items():
        lines.append(
            f"| `{bundle_name}` | {meta.get('rust_valid')} | {meta.get('python_valid')} | "
            f"{meta.get('rust_checks', 0)} common | {meta.get('agreed')} |"
        )
    lines.append("")
    ati = result["first_party"].get("ati_node", {})
    lines.append(
        f"- **Node ATI suite** (isolated copy): exit `{ati.get('exit_code')}`, "
        f"assertions passed `{ati.get('assertions_passed')}`, adversarial attacks `{ati.get('adversarial_attacks')}`, "
        f"failing suites `{ati.get('suites_failing')}`, verdict `{ati.get('verdict')}`. "
        "This is first-party test execution, not third-party verification."
    )
    suites = ati.get("report", {}).get("suites", []) if isinstance(ati.get("report"), dict) else []
    if suites:
        lines.append("")
        lines.append("| ATI suite | Assertions passed | Exit |")
        lines.append("|---|---:|---:|")
        for row in suites:
            lines.append(f"| `{row.get('suite')}` | {row.get('passed')} | {row.get('exit')} |")
    lines.append("")
    self_tests = result.get("self_tests", {})
    lines.append(
        f"- **Verifier self-tests**: `Ran {self_tests.get('tests_run')} tests`, exit `{self_tests.get('exit_code')}`, ok `{self_tests.get('ok')}`."
    )
    lines.append("")
    lines.append("## Optional fixtures")
    lines.append("")
    for sid in ("eat_cwt_fixtures_independent", "passport_fixtures_independent", "vm_receipts_independent"):
        sec = next((s for s in result["sections"] if s["id"] == sid), None)
        if sec:
            lines.append(f"- `{sid}`: **{sec['status']}** — {sec.get('summary', '')}")
    lines.append("")
    passport_sec = next((s for s in result["sections"] if s["id"] == "passport_fixtures_independent"), None)
    if passport_sec is not None:
        lines.append(
            "Passport Bulletproofs limitation: the browser/WASM verifier remains the independent verifier for "
            "Bulletproofs range proofs. Python only checks the issuer Ed25519 signature and Merkle paths."
        )
        lines.append("")
    lines.append("## Verified artifacts")
    lines.append("")
    lines.append("| Artifact | Path | Bytes | SHA-256 |")
    lines.append("|---|---|---:|---|")
    for art in result["verified_artifacts"]:
        lines.append(
            f"| {art['label']} | `{art['path']}` | {art['bytes']} | `{art['sha256']}` |"
        )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(result["environment"], indent=2, ensure_ascii=False))
    lines.append("```")
    lines.append("")
    lines.append("## Honest limits")
    lines.append("")
    for limit in result.get("limits", []):
        lines.append(f"- {limit}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="run every section (default)")
    parser.add_argument("--workdir", default=os.environ.get("QAT_REPRO_WORKDIR", str(DEFAULT_WORKDIR)))
    parser.add_argument("--binary", default=None, help="path to qat binary (default target/debug/qat[.exe])")
    parser.add_argument("--no-build", action="store_true", help="do not run cargo build if the binary is missing")
    parser.add_argument("--no-write", action="store_true", help="do not update RESULTS.json / RESULTS.md")
    args = parser.parse_args(argv)

    started = time.perf_counter()
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    sections: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    first_party: dict[str, Any] = {}
    limits = [
        "Project-run Python checks are self-measurements written from the formats/algorithms; they have not been externally audited.",
        "Sijill/Aegis proofs are self-consistent unless a ledger public key is pinned out of band; the demo bundles use per-run keys.",
        "Aegis verification checks regular-file effects in a trial copy; it is not an OS-sandbox escape proof or complete sandbox audit.",
        "Aegis previews are signed display hints and are not re-derived from tree hashes (matching the reference verifier).",
        "The Node ATI suite is first-party test execution, not third-party verification, and is excluded from checks_total.",
        "The Rust aegis verifier cross-check is first-party and is excluded from checks_total.",
        "Bulletproofs range proofs are not verified in Python; the browser/WASM verifier remains the verifier for Bulletproofs.",
        "Passport numeric_private disclosures are checked for Merkle inclusion using the stated commitment; Pedersen openings are not independently re-verified in Python.",
        "EAT/CWT hardware attestation is out of scope: fixtures are software tokens; pinned-key signature/claims are checked, not TEE hardware roots.",
        "The fresh Aegis bundle is deterministic in command/location only; keys, timestamps, workspace hash and AppContainer SID vary per run.",
        "No benchmark speedups are computed; this kit reports correctness/coverage counts only.",
    ]
    fresh_meta: dict[str, Any] = {}
    self_meta: dict[str, Any] = {}

    try:
        qat_bin = locate_qat_binary(args.binary, allow_build=not args.no_build)
        env_info = collect_environment(qat_bin, workdir)

        # 1. Fresh Aegis demo
        fresh_dir, fresh_meta = generate_fresh_demo(qat_bin, workdir)
        fresh_allowed = fresh_dir / "allowed.aegis.json"
        fresh_blocked = fresh_dir / "blocked.aegis.json"
        fresh_checks: list[dict[str, Any]] = []
        bundle_details: list[dict[str, Any]] = []
        for name, path, expected in (
            ("allowed", fresh_allowed, ("allow", "committed")),
            ("blocked", fresh_blocked, ("block", "rolled_back")),
        ):
            checks = verify_bundle_into_checks(
                path, f"fresh-{name}", require_measured=True, expected_outcome=expected
            )
            fresh_checks.extend(checks)
            bundle = json.loads(path.read_text(encoding="utf-8"))
            report = iv.verify_aegis_bundle(bundle)
            bundle_details.append(
                {
                    "name": path.name,
                    "valid": report["valid"],
                    "checks_passed": sum(1 for c in report["checks"] if c["ok"]),
                    "checks_total": len(report["checks"]),
                    "measured_evidence": report["confinement_measured"],
                    "backend": report["confinement_backend"],
                    "receipt_id": report["receipt_id"],
                    "proof_head": report["proof_head"],
                }
            )
            artifacts.append(artifact(path, f"fresh Aegis bundle ({name})"))
            artifacts.append(artifact(fresh_dir / f"{name}.qat-proof", f"fresh Sijill proof ({name})"))
        sections.append(
            make_section(
                "aegis_fresh_independent",
                "Fresh Aegis demo bundles — project-run Python verification",
                fresh_checks,
                independent=True,
                counted_in_totals=True,
                required=True,
                summary="two fresh bundles verified; measured confinement evidence + policy/commit semantics checked",
                bundles=bundle_details,
            )
        )

        # 2. Captured measured-evidence fixture regression
        fixture_dir = REPRO_DIR / "fixtures" / "aegis"
        fixture_files = sorted(fixture_dir.glob("*.aegis.json")) if fixture_dir.is_dir() else []
        fixture_checks: list[dict[str, Any]] = []
        for path in fixture_files:
            fixture_checks.extend(verify_bundle_into_checks(path, f"fixture-{path.stem}"))
            artifacts.append(artifact(path, f"captured Aegis fixture ({path.name})"))
        if fixture_checks:
            sections.append(
                make_section(
                    "aegis_fixtures_independent",
                    "Captured measured-evidence Aegis fixtures — project-run Python verification",
                    fixture_checks,
                    independent=True,
                    counted_in_totals=True,
                    required=True,
                    summary=f"{len(fixture_files)} captured fixture(s) verified offline",
                )
            )
        else:
            sections.append(
                make_section(
                    "aegis_fixtures_independent",
                    "Captured measured-evidence Aegis fixtures — project-run Python verification",
                    [{"id": "aegis-fixtures:present", "ok": False, "detail": "no fixture under repro/fixtures/aegis/"}],
                    independent=True,
                    counted_in_totals=True,
                    required=True,
                    summary="fixtures missing",
                )
            )

        # 3. Standalone Sijill proofs
        proof_checks: list[dict[str, Any]] = []
        for name in ("allowed", "blocked"):
            path = fresh_dir / f"{name}.qat-proof"
            result = iv.verify_proof_file(path)
            proof_checks.append(
                {
                    "id": f"fresh-proof:{name}",
                    "ok": result["ok"],
                    "detail": (
                        f"Sijill verifies {result['record_count']} record(s), head {result['head']}, key {result['ledger_public_key']}"
                        if result["ok"]
                        else "Sijill verification failed: " + "; ".join(result["issues"][:8])
                    ),
                }
            )
        sections.append(
            make_section(
                "sijill_proofs_independent",
                "Standalone .qat-proof files — independent Ed25519 + BLAKE3/SHA-256 chain verification",
                proof_checks,
                independent=True,
                counted_in_totals=True,
                required=True,
                summary="fresh demo .qat-proof files verified by the project-run Python implementation",
            )
        )

        # 4. Tamper controls
        allowed_bundle = json.loads(fresh_allowed.read_text(encoding="utf-8"))
        allowed_proof = json.loads((fresh_dir / "allowed.qat-proof").read_text(encoding="utf-8"))
        tamper_aegis_checks = run_aegis_tamper_suite(allowed_bundle)
        tamper_proof_checks = run_proof_tamper_suite(allowed_proof)
        sections.append(
            make_section(
                "aegis_tamper_independent",
                "Aegis tamper rejection controls — project-run Python verifier",
                tamper_aegis_checks,
                independent=True,
                counted_in_totals=True,
                required=True,
                summary=f"{sum(1 for c in tamper_aegis_checks if c['ok'])}/{len(tamper_aegis_checks)} tampered Aegis bundles rejected",
            )
        )
        sections.append(
            make_section(
                "sijill_tamper_independent",
                "Standalone Sijill tamper rejection controls — project-run Python verifier",
                tamper_proof_checks,
                independent=True,
                counted_in_totals=True,
                required=True,
                summary=f"{sum(1 for c in tamper_proof_checks if c['ok'])}/{len(tamper_proof_checks)} tampered proofs rejected",
            )
        )

        # 5. First-party Rust cross-check (separate)
        cross_checks: list[dict[str, Any]] = []
        cross_meta: dict[str, Any] = {"bundles": {}}
        for name, path in (("allowed.aegis.json", fresh_allowed), ("blocked.aegis.json", fresh_blocked)):
            checks, meta = crosscheck_bundle(qat_bin, name, path)
            cross_checks.extend(checks)
            meta["agreed"] = checks[0]["ok"]
            meta["rust_checks"] = checks[0].get("rust_checks", 0)
            cross_meta["bundles"][name] = meta
        cross_section = make_section(
            "rust_first_party_crosscheck",
            "Rust `qat aegis verify` cross-check (first-party, not independent)",
            cross_checks,
            independent=False,
            counted_in_totals=False,
            required=True,
            summary="Rust first-party verifier agrees with project-run Python on fresh bundles; excluded from counts",
            first_party=True,
        )
        sections.append(cross_section)
        first_party["rust_crosscheck"] = cross_meta

        # 6. Node ATI suite (isolated copy; separate counts)
        ati_section, ati_meta = run_ati_suite(workdir, qat_bin)
        sections.append(ati_section)
        first_party["ati_node"] = ati_meta

        # 7. Optional fixtures (EAT / Passport / VM)
        sections.append(run_eat_fixtures())
        sections.append(run_passport_fixtures())
        sections.append(run_vm_fixtures())

        # 8. Self-tests
        self_section, self_meta = run_self_tests(workdir)
        sections.append(self_section)

        # Totals: only counted sections
        counted_checks = [
            check
            for section in sections
            if section.get("counted_in_totals")
            for check in section.get("checks", [])
        ]
        checks_total, passed, failed, skipped = count_checks(counted_checks)
        tamper_checks = tamper_aegis_checks + tamper_proof_checks
        tamper_rejections = sum(1 for c in tamper_checks if c.get("ok") is True)
        tamper_total = len(tamper_checks)
        independent_checks_total = sum(
            section["checks_total"]
            for section in sections
            if section.get("counted_in_totals") and section.get("independent")
        )

        # Verdict: fail on any failed check anywhere, any failed required section,
        # or skipped required section.
        any_failed = any(section["status"] == "FAIL" for section in sections)
        required_failed = any(
            section.get("required") and section["status"] in ("FAIL", "SKIPPED")
            for section in sections
        )
        verdict = "PASS" if not any_failed and not required_failed else "FAIL"
        duration_ms = int(round((time.perf_counter() - started) * 1000))

        result: dict[str, Any] = {
            "schema": "qat-repro.results/1",
            "generated_at_utc": utc_now(),
            "verdict": verdict,
            "duration_ms": duration_ms,
            "checks_total": checks_total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "tamper_rejections": tamper_rejections,
            "tamper_total": tamper_total,
            "independent_checks_total": independent_checks_total,
            "counts": {
                "checks_total": checks_total,
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
                "tamper_rejections": tamper_rejections,
                "tamper_total": tamper_total,
                "independent_checks_total": independent_checks_total,
            },
            "environment": env_info,
            "fresh_demo": fresh_meta,
            "first_party": first_party,
            "self_tests": self_meta,
            "sections": sections,
            "verified_artifacts": artifacts,
            "limits": limits,
            "commands": {
                "reproduction": "python repro/verify.py --all",
                "unit_tests": "python repro/test_independent.py -v",
                "aegis_fresh": " ".join(fresh_meta.get("command", [])),
            },
        }
        if not args.no_write:
            RESULTS_JSON.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            RESULTS_MD.write_text(render_markdown(result), encoding="utf-8")

        print(
            f"[verify] verdict={verdict} checks={checks_total} passed={passed} failed={failed} "
            f"skipped={skipped} tamper_rejections={tamper_rejections}/{tamper_total} "
            f"duration_ms={duration_ms}",
            flush=True,
        )
        for section in sections:
            print(
                f"  - {section['id']}: {section['status']} "
                f"(total={section['checks_total']} passed={section['passed']} "
                f"failed={section['failed']} skipped={section['skipped']}; "
                f"counted={section['counted_in_totals']})",
                flush=True,
            )
        return 0 if verdict == "PASS" else 1
    except Exception as exc:  # noqa: BLE001
        duration_ms = int(round((time.perf_counter() - started) * 1000))
        error_section = make_section(
            "runner_infrastructure",
            "Runner infrastructure / QAT binary / fresh demo",
            [{"id": "runner:infrastructure", "ok": False, "detail": f"{type(exc).__name__}: {exc}"}],
            independent=False,
            counted_in_totals=False,
            required=True,
            summary=str(exc),
        )
        sections.append(error_section)
        result = {
            "schema": "qat-repro.results/1",
            "generated_at_utc": utc_now(),
            "verdict": "FAIL",
            "duration_ms": duration_ms,
            "checks_total": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "tamper_rejections": 0,
            "tamper_total": 0,
            "independent_checks_total": 0,
            "counts": {
                "checks_total": 0,
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "tamper_rejections": 0,
                "tamper_total": 0,
                "independent_checks_total": 0,
            },
            "environment": {"workdir": str(workdir), "repo_root": str(REPO_ROOT)},
            "error": f"{type(exc).__name__}: {exc}",
            "sections": sections,
            "verified_artifacts": artifacts,
            "limits": limits,
        }
        if not args.no_write:
            RESULTS_JSON.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            RESULTS_MD.write_text(render_markdown(result), encoding="utf-8")
        print(f"[verify] FAIL: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
