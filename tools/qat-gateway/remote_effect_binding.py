#!/usr/bin/env python3
"""Bind settled canonical remote-effect evidence into a signed Aegis receipt.

This is an experimental bridge between two prototypes:

* ``tools/qat-remote-effect`` records the adapter-observed remote outcome.
* ``qat aegis run`` seals a signed receipt that hash-binds canonical evidence.

The binding kind is ``remote-effect-evidence`` and the issuer label names the
adapter source. Aegis did **not** observe network or remote effects; it only
signs the SHA-256 digest of the canonical evidence file. Only settled
``done/satisfied/effect_attributed`` observations are accepted, so ``unknown``
or unattributed outcomes cannot be promoted into a signed completion claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REMOTE_EFFECT_DIR = REPO_ROOT / "tools" / "qat-remote-effect"
if str(REMOTE_EFFECT_DIR) not in sys.path:
    sys.path.insert(0, str(REMOTE_EFFECT_DIR))

from qat_remote_effect.adapter import RemoteEffectAdapter  # noqa: E402
from qat_remote_effect.canonical import canonical_json  # noqa: E402

EVIDENCE_SCHEMA = "qat-gateway.remote-effect-evidence/1"
SOURCE_LABEL = "remote-effect-evidence"
PROVENANCE = "hash-bound adapter observation; Aegis did not observe network or remote effects"
ISSUER_LABEL = "remote-effect-evidence:qat-remote-effect-adapter"


class BindingError(RuntimeError):
    pass


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _hash_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def build_evidence(snapshot: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Return an allow-listed canonical evidence object or raise BindingError."""
    if not isinstance(snapshot, dict):
        raise BindingError("remote-effect snapshot must be an object")
    if snapshot.get("status") != "done":
        raise BindingError(
            f"refusing remote-effect binding: snapshot status must be done, got {snapshot.get('status')!r}"
        )
    result = snapshot.get("result")
    if not isinstance(result, dict):
        raise BindingError("refusing remote-effect binding: no result object")
    outcome = result.get("outcome")
    postcondition = result.get("postcondition_result")
    classification = result.get("label")
    freshness = result.get("freshness_basis")
    if (
        outcome != "done"
        or postcondition != "satisfied"
        or classification != "effect_attributed"
    ):
        raise BindingError(
            "refusing remote-effect binding: outcome must be settled "
            "done/satisfied/effect_attributed, got "
            f"{outcome!r}/{postcondition!r}/{classification!r}"
        )
    if freshness != "provider_echo":
        raise BindingError(
            "refusing remote-effect binding: freshness_basis must be provider_echo, "
            f"got {freshness!r}"
        )
    if result.get("needs_reconcile") is not False:
        raise BindingError("refusing remote-effect binding: result still needs reconciliation")
    if not events:
        raise BindingError("refusing remote-effect binding: action has no ledger events")
    for key in ("action_id", "idempotency_key"):
        if not isinstance(snapshot.get(key), str) or not snapshot[key]:
            raise BindingError(f"refusing remote-effect binding: missing {key}")
    for key in ("envelope_digest", "payload_digest"):
        if not _is_hex64(snapshot.get(key)):
            raise BindingError(f"refusing remote-effect binding: invalid {key}")

    evidence: dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "source_label": SOURCE_LABEL,
        "provenance": PROVENANCE,
        "adapter": "qat-remote-effect",
        "action_id": snapshot["action_id"],
        "status": "done",
        "outcome": outcome,
        "postcondition_result": postcondition,
        "classification_label": classification,
        "freshness_basis": freshness,
        "idempotency_key": snapshot["idempotency_key"],
        "envelope_digest": snapshot["envelope_digest"],
        "payload_digest": snapshot["payload_digest"],
        "approvals_consumed": list(snapshot.get("approvals_consumed", [])),
        "snapshot_sha256": _hash_json(snapshot),
        "dispatch_receipt_sha256": _hash_json(snapshot.get("dispatch_receipt")),
        "server_effect_sha256": _hash_json(snapshot.get("server_effect")),
        "result_evidence_sha256": _hash_json(result),
        "ledger_event_count": len(events),
        "ledger_head_hash": events[-1].get("hash"),
        "ledger_head_event_type": events[-1].get("type"),
    }
    if not isinstance(evidence["ledger_head_hash"], str) or not evidence["ledger_head_hash"]:
        raise BindingError("refusing remote-effect binding: ledger head hash is missing")
    return evidence


def run_qat(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--qat-bin", default="qat", help="QAT executable")
    p.add_argument("--state-dir", required=True, type=Path, help="Remote-effect adapter state directory")
    p.add_argument("--action-id", required=True, help="Settled remote-effect action id")
    p.add_argument("--workspace", required=True, type=Path, help="Aegis workspace for the binding receipt")
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--policy", type=Path)
    p.add_argument("--commit", action="store_true")
    p.add_argument("--actor", default="gateway:remote-effect-binding")
    p.add_argument("command", nargs=argparse.REMAINDER, help="Optional no-op command after --")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        command = ["cmd.exe", "/c", "exit", "0"] if sys.platform == "win32" else ["/bin/true"]
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        adapter = RemoteEffectAdapter(args.state_dir)
        snapshot = adapter.status(args.action_id)
        events = adapter.store.events(args.action_id)
        evidence = build_evidence(snapshot, events)
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "remote_effect_evidence_refused",
                    "message": str(exc),
                }
            ),
            file=sys.stderr,
        )
        return 1

    canonical_bytes = canonical_json(evidence)
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    evidence_path = out_dir / "remote-effect-evidence.json"
    evidence_path.write_bytes(canonical_bytes)
    bundle = out_dir / "remote-effect-binding.aegis.json"
    proof = out_dir / "remote-effect-binding.qat-proof"

    aegis = [
        args.qat_bin,
        "aegis",
        "run",
        "--workspace",
        str(args.workspace),
        "--auth-kind",
        "remote-effect-evidence",
        "--auth-digest",
        digest,
        "--auth-action-id",
        evidence["action_id"],
        "--auth-issuer",
        ISSUER_LABEL,
        "--actor",
        args.actor,
        "--bundle-out",
        str(bundle),
        "--proof-out",
        str(proof),
    ]
    if args.policy:
        aegis += ["--policy", str(args.policy)]
    if args.commit:
        aegis.append("--commit")
    aegis += ["--json", "--"] + command
    executed = run_qat(aegis)
    if executed.stdout:
        print(executed.stdout, end="" if executed.stdout.endswith("\n") else "\n")
    if executed.returncode != 0:
        sys.stderr.write(executed.stderr or "aegis remote-effect binding run failed\n")
        return executed.returncode or 1

    verify = run_qat(
        [
            args.qat_bin,
            "aegis",
            "verify",
            str(bundle),
            "--expect-auth-kind",
            "remote-effect-evidence",
            "--expect-auth-digest",
            digest,
            "--json",
        ]
    )
    if verify.returncode != 0:
        sys.stderr.write(verify.stderr or verify.stdout or "bound remote-effect receipt verification failed\n")
        return verify.returncode or 1

    summary = {
        "schema": "qat-gateway.remote-effect-binding-result/1",
        "status": "experimental-prototype",
        "source_label": SOURCE_LABEL,
        "provenance": PROVENANCE,
        "remote_effect_evidence_sha256": digest,
        "action_id": evidence["action_id"],
        "envelope_digest": evidence["envelope_digest"],
        "payload_digest": evidence["payload_digest"],
        "ledger_event_count": evidence["ledger_event_count"],
        "ledger_head_hash": evidence["ledger_head_hash"],
        "evidence_path": str(evidence_path),
        "bundle": str(bundle),
        "proof": str(proof),
        "binding_kind": "remote-effect-evidence",
        "issuer_label": ISSUER_LABEL,
        "note": "Aegis signed a hash binding to adapter evidence only; it did not observe or verify the remote effect. Settled adapter status is recorded; this is not production remote proof.",
    }
    (out_dir / "remote-effect-binding-result.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
