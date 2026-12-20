"""Command-line entry point for `python -m qat_bench`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .claims import check_claims
from .harness import run_suite, verify_run
from .suite import load_suite, repo_root, verify_lock


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qat_bench",
        description="QAT Bench v0 harness: run, verify, summarise and check claims.",
    )
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="run n trials of ready task(s) and write a raw run directory")
    run.add_argument(
        "--task",
        nargs="+",
        default=None,
        metavar="QB-XX",
        help="ready task id(s), comma or space separated; default = all ready tasks (QB-01..QB-04)",
    )
    run.add_argument("--trials", type=int, default=None, help="trials per task (default: registered n=5)")
    run.add_argument("--seed", type=int, default=1337, help="trial seed (default 1337)")
    run.add_argument(
        "--out",
        type=Path,
        default=None,
        help="results root; a <run-id>/ directory is created inside (default: bench/results/qat-bench-v0)",
    )
    run.add_argument("--run-id", default=None, help="explicit run directory name")
    run.add_argument("--binary", type=Path, default=None, help="QAT CLI binary (default: target/debug/qat.exe or QAT_BIN)")

    verify = sub.add_parser("verify", help="re-hash a run directory, rebuild its summary from raw JSONL and compare")
    verify.add_argument("run_dir", type=Path)
    verify.add_argument("--json", action="store_true")

    summary = sub.add_parser("summary", help="print a recorded run summary (latest if no run dir is given)")
    summary.add_argument("run_dir", nargs="?", type=Path, default=None)
    summary.add_argument("--json", action="store_true")

    claims = sub.add_parser("claims", help="validate claims/CLAIMS.json and scan claim surfaces")
    claims.add_argument("action", nargs="?", choices=["check"], default="check")
    claims.add_argument("--root", type=Path, default=None)
    claims.add_argument("--max-level", default="L1", choices=["L0", "L1", "L2", "L3", "L4"])
    claims.add_argument("--paths", nargs="+", default=None, help="Markdown files to scan (default: claim surfaces)")
    claims.add_argument("--json", action="store_true")

    lock = sub.add_parser("lock", help="verify fixtures.lock.json against the suite, grader and harness files")
    lock.add_argument("action", nargs="?", choices=["check"], default="check")
    lock.add_argument("--root", type=Path, default=None)
    lock.add_argument("--json", action="store_true")

    listing = sub.add_parser("list", help="list registered task cards and their status")
    listing.add_argument("--json", action="store_true")

    return parser


def _latest_run_dir(root: Path) -> Path | None:
    base = root / "bench" / "results" / "qat-bench-v0"
    if not base.is_dir():
        return None
    candidates = [path.parent for path in base.glob("*/summary.json")]
    if not candidates:
        return None
    return sorted(candidates, key=lambda path: (path.stat().st_mtime, path.name))[-1]


def _print_summary(summary: dict[str, Any]) -> None:
    print(f"run: {summary.get('run_id')}")
    print(
        f"suite: {summary.get('suite')} {summary.get('suite_version')} "
        f"· treatment: {summary.get('treatment')} · trials: {summary.get('trials_requested')} · seed: {summary.get('seed')}"
    )
    print(f"commit: {summary.get('commit')} · binary: {summary.get('binary_sha256')}")
    print("")
    print(f"{'task':8} {'status':8} {'TSR':6} {'TTA median [min, max] ms'}")
    for task_id, task in summary.get("tasks", {}).items():
        tta = task.get("tta_ms", {})
        tta_text = (
            f"{tta.get('median')} [{tta.get('min')}, {tta.get('max')}]"
            if tta.get("median") is not None
            else "-"
        )
        print(f"{task_id:8} {task.get('status', '').upper():8} {task.get('tsr', '-'):6} {tta_text}")
    score = summary.get("suite_score", {})
    print("")
    print(
        f"suite score: {score.get('passed')}/{score.get('registered')} registered tasks passed "
        f"(measured {score.get('measured')}, failed {len(score.get('failed_tasks', []))}, "
        f"blocked {score.get('blocked_tasks')}, not_run {score.get('not_run_tasks')})"
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0
    root = repo_root()

    if args.command == "run":
        try:
            result = run_suite(
                root=root,
                task_ids=args.task,
                trials=args.trials,
                seed=args.seed,
                out=args.out,
                run_id=args.run_id,
                binary=args.binary,
                command_argv=argv,
            )
        except (ValueError, RuntimeError, FileNotFoundError, FileExistsError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        return 0 if result["ok"] else 1

    if args.command == "verify":
        report = verify_run(args.run_dir)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"run: {report.get('run_dir')}")
            print(f"verify: {'OK' if report.get('ok') else 'FAILED'}")
            for name, check in report.get("checks", {}).items():
                status = "ok" if check.get("ok") else "FAIL"
                print(f"  [{status}] {name}")
            for error in report.get("errors", []):
                print(f"  error: {error}")
        return 0 if report.get("ok") else 1

    if args.command == "summary":
        run_dir = args.run_dir or _latest_run_dir(root)
        if run_dir is None:
            print("error: no recorded run found under bench/results/qat-bench-v0/", file=sys.stderr)
            return 2
        summary_path = Path(run_dir) / "summary.json"
        if not summary_path.is_file():
            print(f"error: {summary_path} not found", file=sys.stderr)
            return 2
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            _print_summary(summary)
        return 0

    if args.command == "claims":
        report = check_claims(
            root=args.root or root,
            max_level=args.max_level,
            paths=args.paths,
        )
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(
                f"claims check: {'OK' if report['ok'] else 'FAILED'} "
                f"({report['registry']['claims_checked']} claim(s), max level {report['max_level']})"
            )
            if report.get("docs", {}).get("scanned"):
                print("scanned: " + ", ".join(report["docs"]["scanned"]))
            baselined = report.get("docs", {}).get("site", {}).get("baselined")
            if baselined:
                print(f"site baseline: {baselined} pre-existing violation(s) unchanged")
            for violation in report.get("violations", []):
                print(f"  violation: {violation}")
        return 0 if report["ok"] else 1

    if args.command == "lock":
        report = verify_lock(args.root)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"fixture lock: {'OK' if report['ok'] else 'FAILED'} ({report['checked']} locked files)")
            for mismatch in report["mismatches"]:
                print(f"  mismatch: {mismatch['path']}")
            for path in report["missing"]:
                print(f"  missing: {path}")
            for path in report["unlisted"]:
                print(f"  unlisted: {path}")
        return 0 if report["ok"] else 1

    if args.command == "list":
        suite = load_suite(root)
        tasks = [
            {
                "id": task["id"],
                "title": task["title"],
                "category": task["category"],
                "status": task["status"],
                "time_cap_s": task["time_cap_s"],
            }
            for task in suite["tasks"]
        ]
        if args.json:
            print(json.dumps({"suite": suite["suite"], "suite_version": suite["suite_version"], "tasks": tasks}, indent=2))
        else:
            print(f"{suite['suite']} {suite['suite_version']} — {len(tasks)} registered task cards")
            for task in tasks:
                print(f"{task['id']}  {task['status']:8} {task['category']:24} {task['title']}")
        return 0

    parser.print_help()
    return 0
