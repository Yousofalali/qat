"""Command-line interface for the experimental remote-effect adapter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .adapter import RemoteEffectAdapter
from .mock_surface import serve_mock_cli
from .store import RemoteEffectError


def _emit(stream: TextIO, obj: dict[str, Any]) -> None:
    stream.write(json.dumps(obj, ensure_ascii=True, sort_keys=True) + "\n")
    stream.flush()


def _prepare_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    envelope = snapshot["envelope"]
    return {
        "ok": True,
        "action_id": snapshot["action_id"],
        "status": snapshot["status"],
        "surface": envelope["surface"],
        "operation": envelope["operation"],
        "service_origin": envelope["origin"]["service_origin"],
        "target": snapshot["target"],
        "idempotency_key": snapshot["idempotency_key"],
        "envelope_digest": snapshot["envelope_digest"],
        "payload_digest": snapshot["payload_digest"],
    }


def _status_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": True,
        "action_id": snapshot["action_id"],
        "status": snapshot["status"],
        "attempt": snapshot["attempt"],
        "idempotency_key": snapshot["idempotency_key"],
        "envelope_digest": snapshot["envelope_digest"],
        "payload_digest": snapshot["payload_digest"],
        "approvals_consumed": list(snapshot.get("approvals_consumed", [])),
        "pre_state": snapshot.get("pre_state"),
        "in_flight": snapshot.get("in_flight"),
        "dispatch_receipt": snapshot.get("dispatch_receipt"),
        "server_effect": snapshot.get("server_effect"),
        "result": snapshot.get("result"),
        "seen_observation_ids": list(snapshot.get("seen_observation_ids", [])),
        "seen_nonces": list(snapshot.get("seen_nonces", [])),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remote_effect.py",
        description=(
            "Experimental bounded remote-effect evidence adapter (local loopback "
            "mock only; not a production remote proof)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_mock = sub.add_parser(
        "mock-server",
        help="run the in-memory loopback mock HTTP surface",
    )
    p_mock.add_argument("--host", default="127.0.0.1")
    p_mock.add_argument("--port", type=int, default=8765)
    p_mock.add_argument("--port-file", default=None)

    p_prepare = sub.add_parser("prepare", help="create a canonical action + binding")
    p_prepare.add_argument("--state-dir", required=True)
    p_prepare.add_argument("--request", required=True)

    p_approve = sub.add_parser(
        "approve", help="create a single-use approval bound to envelope_digest"
    )
    p_approve.add_argument("--state-dir", required=True)
    p_approve.add_argument("--action-id", required=True)
    p_approve.add_argument("--ttl-seconds", type=float, default=300.0)
    p_approve.add_argument("--approver", default="fixture-reviewer")

    p_dispatch = sub.add_parser(
        "dispatch", help="observe pre-state, persist in-flight, send once, observe post-state"
    )
    p_dispatch.add_argument("--state-dir", required=True)
    p_dispatch.add_argument("--action-id", required=True)
    p_dispatch.add_argument("--approval-id", required=True)
    p_dispatch.add_argument("--timeout", type=float, default=2.0)

    p_reconcile = sub.add_parser(
        "reconcile",
        help="query surface by idempotency key + independent GET; never dispatches",
    )
    p_reconcile.add_argument("--state-dir", required=True)
    p_reconcile.add_argument("--action-id", required=True)
    p_reconcile.add_argument("--timeout", type=float, default=2.0)

    p_retry = sub.add_parser(
        "retry",
        help="explicit retry with a fresh approval after reconcile; never blind-retries",
    )
    p_retry.add_argument("--state-dir", required=True)
    p_retry.add_argument("--action-id", required=True)
    p_retry.add_argument("--approval-id", required=True)
    p_retry.add_argument("--timeout", type=float, default=2.0)

    p_status = sub.add_parser("status", help="show persisted action state")
    p_status.add_argument("--state-dir", required=True)
    p_status.add_argument("--action-id", required=True)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "mock-server":
            if args.host not in {"127.0.0.1", "localhost"}:
                raise ValueError(
                    "mock-server binds loopback only; use --host 127.0.0.1 or localhost"
                )
            return serve_mock_cli(args.host, args.port, args.port_file)

        if args.command == "prepare":
            request_path = Path(args.request)
            try:
                request = json.loads(request_path.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"cannot read request JSON: {exc}") from exc
            adapter = RemoteEffectAdapter(args.state_dir)
            snapshot = adapter.prepare(request)
            _emit(out, _prepare_summary(snapshot))
            return 0

        if args.command == "approve":
            adapter = RemoteEffectAdapter(args.state_dir)
            approval = adapter.approve(
                args.action_id,
                ttl_seconds=args.ttl_seconds,
                approver=args.approver,
            )
            _emit(out, {"ok": True, **approval})
            return 0

        if args.command == "dispatch":
            adapter = RemoteEffectAdapter(args.state_dir, timeout=args.timeout)
            result = adapter.dispatch(args.action_id, args.approval_id)
            _emit(out, {"ok": True, **result})
            return 0

        if args.command == "reconcile":
            adapter = RemoteEffectAdapter(args.state_dir, timeout=args.timeout)
            result = adapter.reconcile(args.action_id)
            _emit(out, {"ok": True, **result})
            return 0

        if args.command == "retry":
            adapter = RemoteEffectAdapter(args.state_dir, timeout=args.timeout)
            result = adapter.retry(args.action_id, args.approval_id)
            _emit(out, {"ok": True, **result})
            return 0

        if args.command == "status":
            adapter = RemoteEffectAdapter(args.state_dir)
            snapshot = adapter.status(args.action_id)
            _emit(out, _status_summary(snapshot))
            return 0

        raise ValueError(f"unknown command: {args.command}")
    except RemoteEffectError as exc:
        _emit(err, {"ok": False, **exc.details()})
        return exc.exit_code
    except (ValueError, OSError) as exc:
        _emit(err, {"ok": False, "error": "invalid_request", "message": str(exc)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

