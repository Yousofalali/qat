#!/usr/bin/env python3
"""Experimental approval-gated dispatch + Aegis receipt binding.

Flow (fail closed):
1. `qat approve registry-verify` authorizes the pinned credential/role, verifies
   the WebAuthn assertion over the exact envelope digest, checks envelope time,
   durably consumes the single-use id, and writes an evidence record.
2. Only after exit 0, hash the exact evidence record bytes with SHA-256.
3. Run the requested command through `qat aegis run` with that digest embedded
   as an `approval-evidence` authorization binding in the signed receipt.
4. Verify the resulting bundle offline requiring that exact kind+digest.

Limitations: Aegis validates only the hash binding structure/match. The local
gateway step validates the approval before dispatch; a receipt alone does not
prove the approval signature was valid. No browser ceremony, target liveness
check, or rollback for remote effects is implemented here. Experimental only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def run_qat(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--qat-bin", default="qat", help="QAT executable")
    p.add_argument("--registry", required=True, type=Path)
    p.add_argument("--envelope", required=True, type=Path)
    p.add_argument("--assertion", required=True, type=Path)
    p.add_argument("--audience", required=True)
    p.add_argument("--rp-id", required=True)
    p.add_argument("--origin", required=True)
    p.add_argument("--require-role")
    p.add_argument("--state-dir", required=True, type=Path, help="Durable single-use registry directory")
    p.add_argument("--workspace", required=True, type=Path, help="Aegis workspace to trial/commit")
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--policy", type=Path)
    p.add_argument("--commit", action="store_true", help="Ask Aegis to commit allowed file effects")
    p.add_argument("--actor", default="gateway:qat-approval")
    p.add_argument("--update-registry", action="store_true", help="Persist WebAuthn counter in local registry file")
    p.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("gateway: a command is required after --", file=sys.stderr)
        return 2
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence = out_dir / "approval-evidence.json"
    bundle = out_dir / "dispatch.aegis.json"
    proof = out_dir / "dispatch.qat-proof"

    approve = [args.qat_bin, "approve", "registry-verify", "--registry", str(args.registry),
               "--envelope", str(args.envelope), "--assertion", str(args.assertion),
               "--audience", args.audience, "--rp-id", args.rp_id, "--origin", args.origin,
               "--state-dir", str(args.state_dir), "--receipt-out", str(evidence), "--json"]
    if args.require_role:
        approve += ["--require-role", args.require_role]
    if args.update_registry:
        approve.append("--update-registry")
    checked = run_qat(approve)
    if checked.returncode != 0:
        sys.stderr.write(checked.stderr or checked.stdout or "approval rejected\n")
        return checked.returncode or 1
    raw_evidence = evidence.read_bytes()
    digest = hashlib.sha256(raw_evidence).hexdigest()
    try:
        record = json.loads(raw_evidence)
    except Exception as exc:
        print(f"gateway: approval evidence is not valid JSON: {exc}", file=sys.stderr)
        return 1
    action_id = record.get("single_use_id")
    approver_id = record.get("approver_id")
    if not action_id or not approver_id or record.get("single_use_consumed") is not True:
        print("gateway: approval evidence lacks consumed single-use id / approver", file=sys.stderr)
        return 1

    aegis = [args.qat_bin, "aegis", "run", "--workspace", str(args.workspace),
             "--auth-kind", "approval-evidence", "--auth-digest", digest,
             "--auth-action-id", str(action_id), "--auth-issuer", str(approver_id)[:256],
             "--actor", args.actor, "--bundle-out", str(bundle), "--proof-out", str(proof)]
    if args.policy:
        aegis += ["--policy", str(args.policy)]
    if args.commit:
        aegis.append("--commit")
    aegis += ["--json", "--"] + command
    executed = run_qat(aegis)
    if executed.stdout:
        print(executed.stdout, end="" if executed.stdout.endswith("\n") else "\n")
    if executed.returncode != 0:
        sys.stderr.write(executed.stderr or "aegis dispatch failed\n")
        return executed.returncode or 1

    verify = run_qat([args.qat_bin, "aegis", "verify", str(bundle), "--expect-auth-kind",
                      "approval-evidence", "--expect-auth-digest", digest, "--json"])
    if verify.returncode != 0:
        sys.stderr.write(verify.stderr or verify.stdout or "bound receipt verification failed\n")
        return verify.returncode or 1
    summary = {"schema": "qat-gateway.dispatch-result/1", "status": "experimental-prototype",
               "approval_evidence_sha256": digest, "single_use_id": action_id,
               "approver_id": approver_id, "bundle": str(bundle), "proof": str(proof),
               "binding_kind": "approval-evidence",
               "note": "Aegis binds the evidence digest only; gateway validated approval before dispatch. Not a third-party proof of intent or remote effect."}
    (out_dir / "dispatch-result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
