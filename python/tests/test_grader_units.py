"""Unit tests for pure grader helpers (no subprocesses)."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench.graders import qb01_tamper, qb02_rewind, qb04_transcript  # noqa: E402
from qat_bench.graders.common import CliFailure, GraderError  # noqa: E402
from qat_bench.graders.ledger_util import (  # noqa: E402
    id_by_sequence,
    project_snapshot,
    projection_diff,
)


def _node(sequence: int, node_id: str, label: str, parents: list[str] | None = None) -> dict:
    return {
        "id": node_id,
        "kind": "host",
        "label": label,
        "attributes": {"role": "host", "index": sequence - 1},
        "evidence": "observed",
        "parents": parents or [],
        "sequence": sequence,
        "created_at_us": 1000 * sequence,
        "blake3": node_id,
        "sha256": "0" * 64,
        "signature": "1" * 128,
        "public_key": "2" * 64,
    }


def _edge(sequence: int, edge_id: str, source: str, target: str) -> dict:
    return {
        "id": edge_id,
        "from": source,
        "to": target,
        "relation": "observed_on",
        "evidence": "observed",
        "sequence": sequence,
        "created_at_us": 1000 * sequence,
        "blake3": edge_id,
        "sha256": "0" * 64,
        "signature": "1" * 128,
        "public_key": "2" * 64,
    }


def test_projection_maps_parents_and_edge_endpoints_to_labels() -> None:
    host_id, service_id = "a" * 64, "b" * 64
    snapshot = {
        "as_of_us": 2000,
        "head": service_id,
        "records": [],
        "nodes": {
            host_id: _node(1, host_id, "bench-host-000"),
            service_id: _node(2, service_id, "bench-service-000", [host_id]),
        },
        "edges": {("c" * 64): _edge(3, "c" * 64, service_id, host_id)},
    }
    projection = project_snapshot(snapshot)
    assert projection["nodes"][1]["parents"] == ["bench-host-000"]
    assert projection["edges"][0]["from"] == "bench-service-000"
    assert projection["edges"][0]["to"] == "bench-host-000"
    assert id_by_sequence(snapshot) == {1: host_id, 2: service_id, 3: "c" * 64}
    assert "no differences" in projection_diff(projection, projection)


def test_projection_diff_reports_first_difference() -> None:
    a = {"nodes": [{"label": "a"}], "edges": []}
    b = {"nodes": [{"label": "b"}], "edges": []}
    assert "nodes[0]" in projection_diff(a, b)


def test_replace_once_and_flip_hex_helpers() -> None:
    assert qb01_tamper._replace_once("abc def", "abc", "xyz", "x") == "xyz def"
    with pytest.raises(GraderError):
        qb01_tamper._replace_once("aaaa", "aa", "b", "duplicate")
    with pytest.raises(GraderError):
        qb01_tamper._replace_once("abc", "zzz", "x", "missing")
    assert qb01_tamper._flip_hex_first("abc") == "1bc"
    assert qb01_tamper._flip_hex_first("1bc") == "2bc"
    with pytest.raises(GraderError):
        qb01_tamper._flip_hex_first("zzz")


def test_sqlite_tamper_edits_label_attribute_and_parent_hash(tmp_path: Path) -> None:
    db = tmp_path / "ledger.db"
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE records (sequence INTEGER PRIMARY KEY, preimage TEXT NOT NULL)")
    host_id = "a" * 64
    preimages = {
        7: json.dumps({"label": "bench-host-006", "attributes": {"role": "host"}}, separators=(",", ":")),
        42: json.dumps({"label": "bench-host-041", "attributes": {"role": "host"}}, separators=(",", ":")),
        150: json.dumps(
            {"label": "bench-service-049", "attributes": {"role": "service"}, "parents": [host_id]},
            separators=(",", ":"),
        ),
        1: json.dumps({"label": "untouched", "attributes": {"role": "host"}}, separators=(",", ":")),
    }
    for sequence, preimage in preimages.items():
        connection.execute("INSERT INTO records (sequence, preimage) VALUES (?, ?)", (sequence, preimage))
    connection.commit()
    connection.close()

    plan = [
        {"id": "T1", "sequence": 7, "field": "label", "mutation": "label"},
        {"id": "T2", "sequence": 42, "field": "attribute_value", "mutation": "role"},
        {"id": "T3", "sequence": 150, "field": "parent_hash", "mutation": "parent"},
    ]
    evidence = qb01_tamper._apply_sqlite_tamper(db, plan)
    assert [item["id"] for item in evidence] == ["T1", "T2", "T3"]
    assert len({item["preimage_sha256_before"] for item in evidence}) == 3
    assert all(item["preimage_sha256_before"] != item["preimage_sha256_after"] for item in evidence)

    connection = sqlite3.connect(db)
    after = dict(connection.execute("SELECT sequence, preimage FROM records").fetchall())
    connection.close()
    assert json.loads(after[7])["label"] == "bench-host-00G"
    assert json.loads(after[42])["attributes"]["role"] == "h0st"
    assert json.loads(after[150])["parents"] == ["1" + host_id[1:]]
    assert after[1] == preimages[1]


def test_proof_tamper_applies_the_three_semantic_edits() -> None:
    host_id = "a" * 64
    document = {
        "snapshot": {
            "nodes": {
                "x": {"sequence": 7, "label": "bench-host-006"},
                "y": {"sequence": 42, "label": "bench-host-041", "attributes": {"role": "host"}},
                "z": {"sequence": 150, "label": "bench-service-049", "parents": [host_id]},
            }
        }
    }
    qb01_tamper._tamper_proof_document(document)
    nodes = document["snapshot"]["nodes"]
    assert nodes["x"]["label"] == "bench-host-00G"
    assert nodes["y"]["attributes"]["role"] == "h0st"
    assert nodes["z"]["parents"] == ["1" + host_id[1:]]


def test_qb02_target_resolution_and_replay_args() -> None:
    ids = {1: "f" * 64, 233: "abcdef012345" + "9" * 52, 300: "e" * 64}
    assert qb02_rewind._resolve_target({"name": "genesis"}, ids) == "f" * 64
    assert qb02_rewind._resolve_target({"name": "node_hash_prefix_12", "prefix_sequence": 233, "prefix_len": 12}, ids) == "abcdef012345"
    assert qb02_rewind._resolve_target({"name": "head"}, ids) == ""
    assert qb02_rewind._replay_args("") == ["replay", "--json"]
    assert qb02_rewind._replay_args("abc") == ["replay", "abc", "--json"]
    assert qb02_rewind._record_id({"record_type": "node", "node": {"id": "n"}}) == "n"
    assert qb02_rewind._record_id({"record_type": "edge", "edge": {"id": "e"}}) == "e"
    with pytest.raises(GraderError):
        qb02_rewind._record_id({"record_type": "other"})


def test_qb04_mint_args_round_trip_grants() -> None:
    args = qb04_transcript._mint_args(
        {
            "subject": "bench",
            "ttl": "1h",
            "cidrs": ["198.51.100.0/28"],
            "domains": ["*.corp.example"],
            "processes": ["qat-bench-worker.exe"],
            "sha256": ["a" * 64],
            "operations": ["recon", "instrument"],
        }
    )
    assert args[:2] == ["scope", "mint"]
    assert "--cidr" in args and "198.51.100.0/28" in args
    assert "--domain" in args and "*.corp.example" in args
    assert "--process" in args and "qat-bench-worker.exe" in args
    assert "--sha256" in args and "a" * 64 in args
    assert args.count("--operation") == 2
    assert "--subject" in args and "--ttl" in args and "--json" in args
