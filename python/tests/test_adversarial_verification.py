"""Adversarial CLI checks: receipt chain, kill switch, policy exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from qat_bench import QatRunner


def test_proof_sha256_chain_detects_single_byte_tamper_reorder_and_truncation(
    qat: QatRunner,
) -> None:
    first = qat.json(
        ["ledger", "append", "--kind", "host", "--label", "chain-host", "--json"]
    )
    second = qat.json(
        [
            "ledger",
            "append",
            "--kind",
            "service",
            "--label",
            "chain-service",
            "--parent",
            first["id"],
            "--json",
        ]
    )
    proof_path = qat.home / "chain.qat-proof"
    qat.run(["replay", "--proof", str(proof_path)])
    verified = qat.json(["proof", "verify", str(proof_path)])
    assert verified["ok"] is True
    assert verified["records"] == 2
    assert verified["head"] == second["id"]

    raw = json.loads(proof_path.read_text(encoding="utf-8"))
    for record in raw["snapshot"]["records"]:
        payload = record.get("node") or record.get("edge")
        assert len(payload["sha256"]) == 64
        assert payload["sha256"] == payload["sha256"].lower()

    tampered = json.loads(proof_path.read_text(encoding="utf-8"))
    label = tampered["snapshot"]["records"][0]["node"]["label"]
    tampered["snapshot"]["records"][0]["node"]["label"] = ("X" + label[1:]) if label else "X"
    tampered_path = qat.home.parent / "tampered-byte.qat-proof"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    failed = qat.json(["proof", "verify", str(tampered_path)], expect=1)
    assert failed["ok"] is False

    reordered = json.loads(proof_path.read_text(encoding="utf-8"))
    reordered["snapshot"]["records"][0], reordered["snapshot"]["records"][1] = (
        reordered["snapshot"]["records"][1],
        reordered["snapshot"]["records"][0],
    )
    reordered_path = qat.home.parent / "reordered.qat-proof"
    reordered_path.write_text(json.dumps(reordered), encoding="utf-8")
    failed = qat.json(["proof", "verify", str(reordered_path)], expect=1)
    assert failed["ok"] is False

    truncated = json.loads(proof_path.read_text(encoding="utf-8"))
    truncated["snapshot"]["records"].pop()
    truncated_path = qat.home.parent / "truncated.qat-proof"
    truncated_path.write_text(json.dumps(truncated), encoding="utf-8")
    failed = qat.json(["proof", "verify", str(truncated_path)], expect=1)
    assert failed["ok"] is False

    receipt = qat.run(["proof", "verify", str(proof_path), "--receipt"])
    assert "SELF-CONSISTENT ONLY" in receipt.stdout or "VERIFIED" in receipt.stdout


def test_empty_and_garbage_proofs_are_rejected(qat: QatRunner) -> None:
    empty = qat.home.parent / "empty.qat-proof"
    empty.write_text("", encoding="utf-8")
    failed = qat.run(["proof", "verify", str(empty)], expect=1)
    assert failed.returncode == 1

    garbage = qat.home.parent / "garbage.qat-proof"
    garbage.write_text("{not-a-proof", encoding="utf-8")
    failed = qat.run(["proof", "verify", str(garbage)], expect=1)
    assert failed.returncode == 1


def test_kill_switch_status_arm_and_reset(qat: QatRunner) -> None:
    status = qat.json(["kill", "--status", "--json"])
    assert status["armed"] is False
    armed = qat.json(["kill", "--json", "--reason", "cli-test"])
    assert armed["armed"] is True
    assert armed["generation"] == 1
    marker = Path(qat.home) / "kill-switch.json"
    assert marker.is_file()
    reset = qat.json(["kill", "--reset", "--json"])
    assert reset["armed"] is False


def test_brain_deny_uses_exit_code_3(qat: QatRunner, tmp_path: Path) -> None:
    request = tmp_path / "deny.json"
    request.write_text(
        json.dumps(
            {
                "action": "exfiltrate",
                "target": "example.test",
                "scope": {
                    "allowed_operations": ["recon"],
                    "allowed_cidrs": ["127.0.0.1/32"],
                },
                "evidence": "observed",
                "risk": "low",
            }
        ),
        encoding="utf-8",
    )
    completed = qat.run(["brain", "decide", "--input", str(request)], expect=3)
    decision = json.loads(completed.stdout)
    assert decision["verdict"] == "deny"
    assert decision["decision_hash"]
