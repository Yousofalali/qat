"""Command-line interface for the qat-proof package.

Every subcommand delegates verification to the signed qat binary. The CLI is
fail-closed: a bundle that is not explicitly valid exits non-zero.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from . import AegisClient, QatAegisError, __version__
from .proof import doctor as doctor_check
from .proof import verify_proof

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_BLOCKED = 2


def _emit(report: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _write_report(report: dict[str, Any], path: Optional[str]) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qat-proof",
        description=(
            "Thin Python client and CLI for QAT Aegis offline verification. "
            "The signed qat binary performs the verification; this tool does not "
            "re-implement it."
        ),
        epilog=(
            "Exit codes: 0 valid/allow/success; 1 invalid or error; 2 compose "
            "blocked (argparse also uses 2 for usage errors)."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"qat-proof {__version__}"
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    verify_p = sub.add_parser("verify", help="verify a .aegis.json bundle offline")
    verify_p.add_argument("bundle", help="path to the .aegis.json bundle")
    verify_p.add_argument(
        "--public-key", help="64-hex Ed25519 ledger public key to pin out of band"
    )
    verify_p.add_argument(
        "--qat-bin",
        help="path to the qat binary (default: QAT_BIN, repo target, PATH)",
    )
    verify_p.add_argument("--timeout", type=int, default=180)
    verify_p.add_argument(
        "--report-out", help="also write the JSON verification report to this file"
    )

    compose_p = sub.add_parser(
        "compose", help="compose committed .aegis.json bundles with one policy"
    )
    compose_p.add_argument("bundles", nargs="+", help="one or more .aegis.json bundles")
    compose_p.add_argument("--policy", help="composition policy JSON file")
    compose_p.add_argument(
        "--out", help="write qat's composition report to this file (qat compose --out)"
    )
    compose_p.add_argument("--qat-bin", help="path to the qat binary")
    compose_p.add_argument("--timeout", type=int, default=180)
    compose_p.add_argument(
        "--report-out", help="also write the JSON composition report to this file"
    )

    proof_p = sub.add_parser("proof", help="verify a signed .qat-proof file offline")
    proof_p.add_argument("proof", help="path to the .qat-proof file")
    proof_p.add_argument(
        "--public-key", help="64-hex Ed25519 ledger public key to pin out of band"
    )
    proof_p.add_argument("--qat-bin", help="path to the qat binary")
    proof_p.add_argument("--timeout", type=int, default=120)
    proof_p.add_argument(
        "--report-out", help="also write the JSON verification report to this file"
    )

    demo_p = sub.add_parser(
        "demo", help="run the zero-setup Aegis demo in a new output directory"
    )
    demo_p.add_argument(
        "--out", help="directory to create for the demo workspace, proofs and bundles"
    )
    demo_p.add_argument("--qat-bin", help="path to the qat binary")
    demo_p.add_argument("--timeout", type=int, default=180)

    doctor_p = sub.add_parser(
        "doctor", help="check that the qat binary and the aegis subcommand are usable"
    )
    doctor_p.add_argument("--qat-bin", help="path to the qat binary")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK
    try:
        if args.command == "verify":
            report = AegisClient(qat_bin=args.qat_bin, timeout=args.timeout).verify(
                args.bundle, args.public_key
            )
            _emit(report)
            _write_report(report, args.report_out)
            return EXIT_OK if report.get("valid") is True else EXIT_INVALID
        if args.command == "compose":
            report = AegisClient(qat_bin=args.qat_bin, timeout=args.timeout).compose(
                args.bundles, policy=args.policy, out=args.out
            )
            _emit(report)
            _write_report(report, args.report_out)
            outcome = (report.get("decision") or {}).get("outcome")
            if outcome == "allow":
                return EXIT_OK
            if outcome == "block":
                return EXIT_BLOCKED
            return EXIT_INVALID
        if args.command == "proof":
            report = verify_proof(
                args.proof,
                args.public_key,
                qat_bin=args.qat_bin,
                timeout=args.timeout,
            )
            _emit(report)
            _write_report(report, args.report_out)
            return EXIT_OK if report.get("ok") is True else EXIT_INVALID
        if args.command == "demo":
            report = AegisClient(qat_bin=args.qat_bin, timeout=args.timeout).demo(
                args.out
            )
            _emit(report)
            return EXIT_OK
        if args.command == "doctor":
            report = doctor_check(qat_bin=args.qat_bin)
            _emit(report)
            return EXIT_OK if report.get("ok") is True else EXIT_INVALID
    except QatAegisError as exc:
        message = str(exc)
        stderr = str(getattr(exc, "stderr", "") or "").strip()
        if stderr:
            message += f": {stderr[:500]}"
        print(f"qat-proof: {message}", file=sys.stderr)
        return EXIT_INVALID
    except (OSError, ValueError) as exc:
        print(f"qat-proof: {exc}", file=sys.stderr)
        return EXIT_INVALID
    return EXIT_INVALID


if __name__ == "__main__":
    raise SystemExit(main())

