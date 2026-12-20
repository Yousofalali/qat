"""QB-02 — Rewind and verify.

Seeds the 300-record ledger, checks four independently derived anchors
(genesis, between-events timestamp, 12-hex node-id prefix, head), repeats every
checkout three times, verifies a proof exported at the timestamp anchor from a
clean directory, rejects a one-character proof tamper, and replays by hash.
"""

from __future__ import annotations

import json
import shutil
from typing import Any

from .common import GraderError, TrialContext, load_json
from .ledger_util import id_by_sequence, project_snapshot, projection_diff


def _record_id(record: dict[str, Any]) -> str:
    record_type = record.get("record_type")
    if record_type == "node":
        return record["node"]["id"]
    if record_type == "edge":
        return record["edge"]["id"]
    raise GraderError(f"unknown record_type in snapshot log: {record_type!r}")


def _replay_args(target: str, *extra: str) -> list[str]:
    args = ["replay"]
    if target != "":
        args.append(target)
    args.append("--json")
    args.extend(extra)
    return args


def _resolve_target(anchor: dict[str, Any], ids: dict[int, str]) -> str:
    name = anchor["name"]
    if name == "genesis":
        return ids[1]
    if name == "timestamp_between_events":
        return str(anchor["target"])
    if name == "node_hash_prefix_12":
        return ids[int(anchor["prefix_sequence"])][: int(anchor["prefix_len"])]
    if name == "head":
        return ""
    raise GraderError(f"unknown anchor name: {name!r}")


def grade(ctx: TrialContext) -> None:
    fixture = load_json(ctx.task_dir / "fixtures" / "ledger-seed.json")
    golden = load_json(ctx.task_dir / "golden" / "expected-ledger.json")
    anchors = load_json(ctx.task_dir / "golden" / "anchors.json")["anchors"]
    records = int(fixture["records"])
    seed = str(fixture["seed"])

    home = ctx.new_home("main")
    ctx.qat_json(
        home,
        ["ledger", "seed", "--records", str(records), "--seed", seed, "--json"],
        label="ledger-seed",
    )
    _, verify_report = ctx.qat_json(home, ["ledger", "verify", "--json"], label="verify-clean")
    if verify_report.get("valid") is not True or verify_report.get("records") != records:
        raise GraderError(f"clean ledger did not verify: {verify_report}")

    _, listing = ctx.qat_json(home, ["ledger", "list", "--json"], label="ledger-list")
    actual_projection = project_snapshot(listing)
    expected_projection = {"nodes": golden["nodes"], "edges": golden["edges"]}
    projection_ok = actual_projection == expected_projection
    ctx.check(
        "C1_projection_matches_golden",
        projection_ok,
        "250 nodes + 50 edges equal the independent golden projection",
        (
            f"{len(actual_projection['nodes'])} nodes + {len(actual_projection['edges'])} edges match golden"
            if projection_ok
            else projection_diff(actual_projection, expected_projection)
        ),
    )

    ids = id_by_sequence(listing)
    all_ids = set(ids.values())

    anchor_exact_count = 0
    idempotent_count = 0
    anchor_observed: list[dict[str, Any]] = []
    snapshots: dict[str, dict[str, Any]] = {}
    targets: dict[str, str] = {}

    for anchor in anchors:
        name = anchor["name"]
        target = _resolve_target(anchor, ids)
        targets[name] = target

        if name == "node_hash_prefix_12":
            matches = [value for value in all_ids if value.startswith(target)]
            if len(matches) != 1:
                raise GraderError(f"hash prefix {target!r} is not unique ({len(matches)} matches)")

        repeats = []
        for repeat in range(3):
            _, snapshot = ctx.qat_json(
                home, _replay_args(target), label=f"replay-{name}-{repeat + 1}"
            )
            repeats.append(snapshot)
        snapshots[name] = repeats[0]
        raw_stdouts = [call.stdout for call in ctx.calls[-3:]]
        idempotent = len(set(raw_stdouts)) == 1 and all(item == repeats[0] for item in repeats)
        idempotent_count += 1 if idempotent else 0

        snapshot = repeats[0]
        cutoff = int(anchor["expected_cutoff"])
        expected_nodes = [node for node in golden["nodes"] if node["sequence"] <= cutoff]
        expected_edges = [edge for edge in golden["edges"] if edge["sequence"] <= cutoff]
        expected_record_ids = [ids[sequence] for sequence in range(1, cutoff + 1)]
        actual_record_ids = [_record_id(record) for record in snapshot.get("records", [])]
        expected_head = ids[int(anchor["expected_head_sequence"])]

        selection_ok = (
            snapshot["head"] == expected_head
            and snapshot["as_of_us"] == anchor["expected_as_of_us"]
            and len(snapshot.get("records", [])) == anchor["expected_records"]
            and len(snapshot["nodes"]) == anchor["expected_nodes"]
            and len(snapshot["edges"]) == anchor["expected_edges"]
            and actual_record_ids == expected_record_ids
            and project_snapshot(snapshot) == {"nodes": expected_nodes, "edges": expected_edges}
        )
        anchor_exact_count += 1 if selection_ok else 0
        anchor_observed.append(
            {
                "name": name,
                "target": target[:80] if name == "genesis" else target,
                "exact": selection_ok,
                "idempotent": idempotent,
                "expected_records": anchor["expected_records"],
                "observed_records": len(snapshot.get("records", [])),
                "expected_head": expected_head,
                "observed_head": snapshot["head"],
                "expected_as_of_us": anchor["expected_as_of_us"],
                "observed_as_of_us": snapshot["as_of_us"],
                "expected_projection_sha256": anchor["expected_projection_sha256"],
            }
        )

    ctx.check(
        "C2_anchors_exact_4_of_4",
        anchor_exact_count == 4,
        "4/4 anchors exactly match the independent projection slice, head, record count and as_of_us",
        f"{anchor_exact_count}/4 anchors exact; " + "; ".join(
            f"{item['name']}={'exact' if item['exact'] else 'MISMATCH'} ({item['observed_records']} rec)"
            for item in anchor_observed
        ),
    )
    ctx.check(
        "C3_idempotent_3_of_3",
        idempotent_count == 4,
        "3 byte-identical repeats for each of the 4 anchors",
        f"{idempotent_count}/4 anchors had 3 identical repeats",
    )

    # ---- C4/C5/C6: portable proof ----------------------------------------
    timestamp_anchor = next(anchor for anchor in anchors if anchor["name"] == "timestamp_between_events")
    ts_target = targets["timestamp_between_events"]
    proof_path = ctx.artifact_path("timestamp-anchor.qat-proof")
    ctx.qat(home, ["replay", ts_target, "--proof", str(proof_path)], label="proof-export")
    ctx.register_artifact(proof_path, "Sijill proof exported at the between-events timestamp anchor")

    portable_dir = ctx.work_root / "portable"
    portable_dir.mkdir(parents=True, exist_ok=True)
    portable_path = portable_dir / "portable.qat-proof"
    shutil.copyfile(proof_path, portable_path)
    proof_home = ctx.new_home("proof-verify")
    pinned_key = load_json(home / "keys" / "ledger.ed25519")["public_key"]
    proof_call, proof_verify = ctx.qat_json(
        proof_home,
        ["proof", "verify", str(portable_path), "--public-key", pinned_key],
        label="proof-verify-portable",
    )
    expected_ts_head = ids[int(timestamp_anchor["expected_head_sequence"])]
    proof_ok = (
        proof_call.exit_code == 0
        and proof_verify.get("ok") is True
        and proof_verify.get("identity_verified") is True
        and proof_verify.get("records") == timestamp_anchor["expected_records"]
        and proof_verify.get("head") == expected_ts_head
        and isinstance(proof_verify.get("ledger_public_key"), str)
        and len(proof_verify.get("ledger_public_key", "")) == 64
    )
    ctx.check(
        "C4_portable_proof_verifies",
        proof_ok,
        f"proof verify ok=true records={timestamp_anchor['expected_records']} head={expected_ts_head}",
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
        "C6_no_secret_in_proof",
        secret_ok,
        "proof contains neither the secret_key literal nor the 64-hex ledger secret",
        "no secret_key / secret hex found" if secret_ok else "secret material present in proof",
    )

    tampered_document = json.loads(proof_text)
    tampered_node = tampered_document["snapshot"]["nodes"][expected_ts_head]
    label = tampered_node["label"]
    tampered_node["label"] = label[:-1] + ("G" if label[-1] != "G" else "H")
    tampered_rel = ctx.save_json(
        "tampered-proof.qat-proof",
        tampered_document,
        "proof with one character of the head node label changed",
    )
    tampered_call, tampered_verify = ctx.qat_json(
        proof_home,
        ["proof", "verify", str(ctx.run_dir / tampered_rel), "--public-key", pinned_key],
        expect=(0, 1),
        label="proof-verify-tampered",
    )
    rejected = tampered_call.exit_code == 1 and tampered_verify.get("ok") is False
    ctx.check(
        "C5_tampered_proof_rejected",
        rejected,
        "one-character proof label edit: verify exit 1 and ok=false",
        f"exit={tampered_call.exit_code} ok={tampered_verify.get('ok')} error={str(tampered_verify.get('error'))[:160]}",
    )

    # ---- C7: replay by the timestamp anchor's head hash --------------------
    head_event_id = ids[int(timestamp_anchor["expected_head_sequence"])]
    _, replay_hash = ctx.qat_json(home, _replay_args(head_event_id), label="replay-hash")
    timestamp_snapshot = snapshots["timestamp_between_events"]
    hash_ok = (
        replay_hash.get("head") == timestamp_snapshot.get("head")
        and set(replay_hash.get("nodes", {}).keys()) == set(timestamp_snapshot.get("nodes", {}).keys())
        and set(replay_hash.get("edges", {}).keys()) == set(timestamp_snapshot.get("edges", {}).keys())
    )
    ctx.check(
        "C7_replay_hash_reconstructs",
        hash_ok,
        "replay of the timestamp anchor head reconstructs the same node ids, edge ids and head",
        f"head_match={replay_hash.get('head') == timestamp_snapshot.get('head')}; "
        f"nodes={len(replay_hash.get('nodes', {}))}/{len(timestamp_snapshot.get('nodes', {}))}; "
        f"edges={len(replay_hash.get('edges', {}))}/{len(timestamp_snapshot.get('edges', {}))}",
    )

    ctx.metrics.update(
        {
            "anchors_exact": anchor_exact_count,
            "anchors_total": len(anchors),
            "anchors": f"{anchor_exact_count}/{len(anchors)}",
            "idempotent": f"{idempotent_count}/{len(anchors)}",
            "proof_records": proof_verify.get("records"),
            "proof_clean_ok": 1 if proof_ok else 0,
            "proof_tampered_rejected": 1 if rejected else 0,
            "replay_hash_ok": 1 if hash_ok else 0,
        }
    )
    ctx.save_json(
        "anchor-results.json",
        {"anchors": anchor_observed, "proof": proof_verify, "tampered_proof": tampered_verify},
        "anchor observations, targets and proof verification results",
    )
