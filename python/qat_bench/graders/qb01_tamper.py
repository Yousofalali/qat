"""QB-01 — Tamper, locate, prove.

Drives the real `qat` CLI: seeds the 300-record ledger, verifies it clean,
compares the stable projection with the independent golden, exports and checks a
clean Sijill proof, then mutates three rows through a separate sqlite3
connection and checks detection/localisation, a clean copy, and proof rejection.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from .common import GraderError, TrialContext, load_json
from .ledger_util import project_snapshot, projection_diff

POSITION_RE = re.compile(r"record at position (\d+)")


def _replace_once(text: str, old: str, new: str, what: str) -> str:
    occurrences = text.count(old)
    if occurrences != 1:
        raise GraderError(f"tamper precondition failed for {what}: expected 1 occurrence, found {occurrences}")
    return text.replace(old, new, 1)


def _flip_hex_first(value: str) -> str:
    if not value or value[0] not in "0123456789abcdef":
        raise GraderError(f"expected a lowercase hex id, got {value!r}")
    replacement = "1" if value[0] != "1" else "2"
    return replacement + value[1:]


def _apply_sqlite_tamper(db_path: Path, plan: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mutate the stored canonical preimage for the pre-registered sequences."""
    evidence: list[dict[str, Any]] = []
    connection = sqlite3.connect(str(db_path))
    try:
        for item in plan:
            sequence = int(item["sequence"])
            field = item["field"]
            row = connection.execute(
                "SELECT preimage FROM records WHERE sequence = ?", (sequence,)
            ).fetchone()
            if row is None:
                raise GraderError(f"tamper target sequence {sequence} does not exist")
            before = row[0]
            document = json.loads(before)
            if field == "label":
                label = document["label"]
                if not label:
                    raise GraderError(f"record {sequence} has an empty label")
                new_label = label[:-1] + ("G" if label[-1] != "G" else "H")
                after = _replace_once(
                    before,
                    '"label":' + json.dumps(label),
                    '"label":' + json.dumps(new_label),
                    f"{item['id']} label",
                )
            elif field == "attribute_value":
                role = document["attributes"].get("role")
                if not isinstance(role, str) or role == "":
                    raise GraderError(f"record {sequence} has no string role attribute")
                new_role = "h0st" if role == "host" else role + "x"
                after = _replace_once(
                    before,
                    '"role":' + json.dumps(role),
                    '"role":' + json.dumps(new_role),
                    f"{item['id']} attribute value",
                )
            elif field == "parent_hash":
                parents = document.get("parents") or []
                if len(parents) != 1:
                    raise GraderError(f"record {sequence} must have exactly one parent, got {parents!r}")
                parent = parents[0]
                after = _replace_once(before, parent, _flip_hex_first(parent), f"{item['id']} parent hash")
            else:
                raise GraderError(f"unknown tamper field {field!r}")

            cursor = connection.execute(
                "UPDATE records SET preimage = ? WHERE sequence = ?", (after, sequence)
            )
            if cursor.rowcount != 1:
                raise GraderError(f"tamper update touched {cursor.rowcount} rows for sequence {sequence}")
            evidence.append(
                {
                    "id": item["id"],
                    "sequence": sequence,
                    "field": field,
                    "mutation": item["mutation"],
                    "preimage_sha256_before": hashlib.sha256(before.encode("utf-8")).hexdigest(),
                    "preimage_sha256_after": hashlib.sha256(after.encode("utf-8")).hexdigest(),
                }
            )
        connection.commit()
    finally:
        connection.close()
    return evidence


def _tamper_proof_document(document: dict[str, Any]) -> None:
    """Apply the same three semantic edits to a Sijill proof snapshot."""
    snapshot = document["snapshot"]
    nodes = list(snapshot["nodes"].values())
    by_sequence = {int(node["sequence"]): node for node in nodes}
    for sequence in (7, 42, 150):
        if sequence not in by_sequence:
            raise GraderError(f"proof snapshot is missing node sequence {sequence}")

    label = by_sequence[7]["label"]
    by_sequence[7]["label"] = label[:-1] + ("G" if label[-1] != "G" else "H")
    by_sequence[42]["attributes"]["role"] = "h0st"
    parents = by_sequence[150].get("parents") or []
    if len(parents) != 1:
        raise GraderError("proof snapshot node 150 has no single parent")
    by_sequence[150]["parents"][0] = _flip_hex_first(parents[0])


def grade(ctx: TrialContext) -> None:
    fixture = load_json(ctx.task_dir / "fixtures" / "ledger-seed.json")
    golden = load_json(ctx.task_dir / "golden" / "expected-ledger.json")
    records = int(fixture["records"])
    seed = str(fixture["seed"])
    plan = golden["tamper_plan"]
    target_positions = sorted(int(item["sequence"]) for item in plan)

    home = ctx.new_home("main")
    ctx.qat_json(
        home,
        ["ledger", "seed", "--records", str(records), "--seed", seed, "--json"],
        label="ledger-seed",
    )

    # ---- C1: clean verify -------------------------------------------------
    _, clean_report = ctx.qat_json(home, ["ledger", "verify", "--json"], label="verify-clean")
    clean_valid = (
        clean_report.get("valid") is True
        and clean_report.get("records") == records
        and clean_report.get("issues") == []
    )
    ctx.check(
        "C1_clean_verify_valid",
        clean_valid,
        f"valid=true records={records} issues=[]",
        f"valid={clean_report.get('valid')} records={clean_report.get('records')} issues={clean_report.get('issues')}",
    )
    clean_head = clean_report.get("head")

    # ---- C2: stable projection equals the independent golden --------------
    _, listing = ctx.qat_json(home, ["ledger", "list", "--json"], label="ledger-list")
    actual = project_snapshot(listing)
    expected = {"nodes": golden["nodes"], "edges": golden["edges"]}
    golden_ok = actual == expected
    ctx.check(
        "C2_projection_matches_golden",
        golden_ok,
        f"{len(golden['nodes'])} nodes + {len(golden['edges'])} edges equal the independent golden projection",
        (
            f"{len(actual['nodes'])} nodes + {len(actual['edges'])} edges match golden"
            if golden_ok
            else projection_diff(actual, expected)
        ),
    )

    # ---- clean copy (taken before any tampering) --------------------------
    clean_home = ctx.work_root / "home-clean-copy"
    shutil.copytree(home, clean_home)

    # ---- C6/C8: clean proof export, verification, no secret --------------
    proof_path = ctx.artifact_path("clean-proof.qat-proof")
    ctx.qat(home, ["replay", "--proof", str(proof_path)], label="proof-export")
    ctx.register_artifact(proof_path, "clean Sijill proof exported before tampering (300 records)")
    proof_home = ctx.new_home("proof-verify")
    pinned_key = load_json(home / "keys" / "ledger.ed25519")["public_key"]
    proof_call, proof_verify = ctx.qat_json(
        proof_home,
        ["proof", "verify", str(proof_path), "--public-key", pinned_key],
        label="proof-verify-clean",
    )
    proof_ok = (
        proof_call.exit_code == 0
        and proof_verify.get("ok") is True
        and proof_verify.get("identity_verified") is True
        and proof_verify.get("records") == records
        and proof_verify.get("head") == clean_head
    )
    ctx.check(
        "C6_clean_proof_verifies",
        proof_ok,
        f"proof verify ok=true records={records} head={clean_head}",
        f"exit={proof_call.exit_code} ok={proof_verify.get('ok')} records={proof_verify.get('records')} head={proof_verify.get('head')}",
    )

    proof_text = proof_path.read_text(encoding="utf-8")
    key_document = load_json(home / "keys" / "ledger.ed25519")
    secret_hex = key_document.get("secret_key")
    secret_ok = (
        isinstance(secret_hex, str)
        and len(secret_hex) == 64
        and "secret_key" not in proof_text
        and secret_hex not in proof_text
    )
    ctx.check(
        "C8_no_secret_in_proof",
        secret_ok,
        "proof contains neither the secret_key literal nor the 64-hex ledger secret",
        "no secret_key / secret hex found"
        if secret_ok
        else f"secret_key field present={'secret_key' in proof_text}; secret hex present={isinstance(secret_hex, str) and secret_hex in proof_text}",
    )

    # ---- tamper three SQLite preimages through a separate connection ------
    tamper_evidence = _apply_sqlite_tamper(home / "ledger.db", plan)
    ctx.save_json(
        "tamper-plan-applied.json",
        {"plan": plan, "applied": tamper_evidence},
        "SQLite tamper plan and preimage hashes before/after",
    )

    # ---- C3/C4: invalid and localised -------------------------------------
    bad_call, bad_report = ctx.qat_json(
        home, ["ledger", "verify", "--json"], expect=(0, 1), label="verify-tampered"
    )
    tamper_detected = bad_call.exit_code == 1 and bad_report.get("valid") is False
    ctx.check(
        "C3_tamper_detected",
        tamper_detected,
        "verify exit 1 and valid=false after 3 SQLite preimage mutations",
        f"exit={bad_call.exit_code} valid={bad_report.get('valid')} records={bad_report.get('records')}",
    )

    issues = [str(item) for item in bad_report.get("issues", [])]
    joined = " | ".join(issues)
    flagged = sorted({int(match) for match in POSITION_RE.findall(joined)})
    locked = set(flagged) & set(target_positions)
    recall = f"{len(locked)}/{len(target_positions)}"
    false_positives = sorted(set(flagged) - set(target_positions))
    localised_ok = (
        sorted(flagged) == target_positions
        and all(str(position) in joined for position in target_positions)
        and len(issues) > 0
    )
    ctx.check(
        "C4_localisation_3_of_3",
        localised_ok,
        f"flagged positions exactly {target_positions} (recall 3/3, 0 false positives)",
        f"recall {recall}; flagged={flagged}; false_positives={false_positives}; issues={len(issues)}",
    )
    ctx.metrics.update(
        {
            "records": records,
            "tampered_positions": len(target_positions),
            "localised": recall,
            "false_positives": len(false_positives),
            "flagged_positions": ",".join(str(position) for position in flagged),
            "issues_reported": len(issues),
        }
    )

    # ---- C5: clean copy still valid, same head ----------------------------
    _, copy_report = ctx.qat_json(clean_home, ["ledger", "verify", "--json"], label="verify-clean-copy")
    clean_copy_ok = (
        copy_report.get("valid") is True
        and copy_report.get("records") == records
        and copy_report.get("issues") == []
        and copy_report.get("head") == clean_head
    )
    ctx.check(
        "C5_clean_copy_valid",
        clean_copy_ok,
        f"copy taken before tampering: valid=true records={records} issues=[] head={clean_head}",
        f"valid={copy_report.get('valid')} records={copy_report.get('records')} issues={copy_report.get('issues')} head={copy_report.get('head')}",
    )

    # ---- C7: tampered proof rejected --------------------------------------
    tampered_document = json.loads(proof_text)
    _tamper_proof_document(tampered_document)
    tampered_rel = ctx.save_json(
        "tampered-proof.qat-proof",
        tampered_document,
        "clean proof snapshot with the same three semantic edits (label, role attribute, parent hash)",
    )
    tampered_call, tampered_verify = ctx.qat_json(
        proof_home,
        ["proof", "verify", str(ctx.run_dir / tampered_rel), "--public-key", pinned_key],
        expect=(0, 1),
        label="proof-verify-tampered",
    )
    rejected = tampered_call.exit_code == 1 and tampered_verify.get("ok") is False
    ctx.check(
        "C7_tampered_proof_rejected",
        rejected,
        "tampered proof verify exit 1 and ok=false",
        f"exit={tampered_call.exit_code} ok={tampered_verify.get('ok')} error={str(tampered_verify.get('error'))[:160]}",
    )

    ctx.metrics.update(
        {
            "clean_copy_valid": 1 if clean_copy_ok else 0,
            "proof_records": proof_verify.get("records"),
            "proof_clean_ok": 1 if proof_ok else 0,
            "proof_tampered_rejected": 1 if rejected else 0,
            "clean_head": clean_head,
        }
    )
    ctx.notes.append(
        "Tamper edits the stored canonical preimage (SQLite records.preimage), not the rkyv body blob; "
        "verify reports canonical-preimage mismatch at the three targeted positions."
    )
