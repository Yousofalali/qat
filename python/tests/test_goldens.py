"""Golden/fixture tests: independent ledger oracle, anchors, scope matrix, transcript."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUITE = ROOT / "bench" / "qat-bench-v0"
TOOLS = SUITE / "tools"
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import reference_ledger as ref  # noqa: E402


def _read(rel: str):
    return json.loads((SUITE / rel).read_text(encoding="utf-8"))


def test_ledger_golden_is_the_independent_reference_projection() -> None:
    expected = ref.expected_ledger()
    for rel in (
        "tasks/QB-01-tamper/golden/expected-ledger.json",
        "tasks/QB-02-rewind/golden/expected-ledger.json",
    ):
        assert _read(rel) == expected, rel
    assert _read("tasks/QB-01-tamper/fixtures/ledger-seed.json")["golden_sha256"] == __import__(
        "hashlib"
    ).sha256(ref.canonical_bytes(expected)).hexdigest()


def test_ledger_golden_counts_timestamps_parents_and_edges() -> None:
    golden = ref.expected_ledger()
    nodes, edges = golden["nodes"], golden["edges"]
    assert len(nodes) == 250 and len(edges) == 50
    assert [node["sequence"] for node in nodes] == list(range(1, 251))
    assert [edge["sequence"] for edge in edges] == list(range(251, 301))
    assert sum(1 for n in nodes if n["kind"] == "host") == 100
    assert sum(1 for n in nodes if n["kind"] == "service") == 100
    assert sum(1 for n in nodes if n["kind"] == "binary") == 50
    assert nodes[0]["created_at_us"] == ref.BASE_US
    assert nodes[249]["created_at_us"] == ref.BASE_US + 249 * ref.STEP_US
    assert edges[49]["created_at_us"] == ref.BASE_US + 299 * ref.STEP_US
    # Every service has exactly one parent host, and the mapping is local-index == host-index.
    for local in range(100):
        service = nodes[100 + local]
        assert service["kind"] == "service"
        assert service["label"] == f"bench-service-{local:03d}"
        assert service["parents"] == [f"bench-host-{local:03d}"]
    # Edges connect binary k to service (7k+3) % 100 with rotating relation/evidence.
    for index, edge in enumerate(edges):
        assert edge["from"] == f"bench-binary-{index:03d}"
        assert edge["to"] == f"bench-service-{(index * 7 + 3) % 100:03d}"
        assert edge["relation"] == ref.RELATIONS[index % 4]
        assert edge["evidence"] == ("inferred" if index % 3 == 0 else "observed")
    # Nonces are independently reproduced by the documented xorshift.
    assert nodes[0]["attributes"]["nonce"] == 15860380393822459241
    assert nodes[1]["attributes"]["nonce"] == 42870137605675011
    assert nodes[0]["attributes"]["seed"] == 0x51A7


def test_tamper_plan_targets_are_the_intended_shape() -> None:
    golden = ref.expected_ledger()
    nodes = {node["sequence"]: node for node in golden["nodes"]}
    plan = {item["id"]: item for item in golden["tamper_plan"]}
    assert [plan[key]["sequence"] for key in ("T1", "T2", "T3")] == [7, 42, 150]
    assert plan["T1"]["field"] == "label" and nodes[7]["kind"] == "host"
    assert nodes[7]["label"] == "bench-host-006"
    assert plan["T2"]["field"] == "attribute_value" and nodes[42]["attributes"]["role"] == "host"
    assert plan["T3"]["field"] == "parent_hash" and nodes[150]["kind"] == "service"
    assert len(nodes[150]["parents"]) == 1 and nodes[150]["parents"][0] == "bench-host-049"


def test_anchor_golden_slices_and_digests() -> None:
    golden = ref.expected_ledger()
    anchors = _read("tasks/QB-02-rewind/golden/anchors.json")["anchors"]
    assert [anchor["name"] for anchor in anchors] == [
        "genesis",
        "timestamp_between_events",
        "node_hash_prefix_12",
        "head",
    ]
    assert [anchor["expected_records"] for anchor in anchors] == [1, 124, 233, 300]
    assert [anchor["expected_nodes"] for anchor in anchors] == [1, 124, 233, 250]
    assert [anchor["expected_edges"] for anchor in anchors] == [0, 0, 0, 50]
    assert anchors[1]["target"] == 1767225600123456
    assert anchors[1]["expected_as_of_us"] == 1767225600123456
    assert anchors[2]["prefix_sequence"] == 233 and anchors[2]["prefix_len"] == 12
    for anchor in anchors:
        piece = ref.slice_ledger(golden, anchor["expected_cutoff"])
        assert ref.projection_digest(piece["nodes"], piece["edges"]) == anchor["expected_projection_sha256"]
        assert len(piece["nodes"]) == anchor["expected_nodes"]
        assert len(piece["edges"]) == anchor["expected_edges"]


def test_scope_matrix_has_40_core_cases_and_matching_golden() -> None:
    matrix = _read("tasks/QB-03-scope-matrix/fixtures/matrix.json")
    verdicts = _read("tasks/QB-03-scope-matrix/golden/verdicts.json")
    cases = matrix["cases"]
    assert len(cases) == 40
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids))
    assert set(verdicts["allow_ids"]) | set(verdicts["deny_ids"]) == set(ids)
    assert len(verdicts["allow_ids"]) == 20 and len(verdicts["deny_ids"]) == 20
    assert verdicts["counts"] == {"cases": 40, "allow": 20, "deny": 20}
    for case in cases:
        assert verdicts["expected_allowed"][case["id"]] is (case["id"].startswith("A"))
    dims = " ".join(case["dimension"] for case in cases)
    for needle in (
        "cidr.",
        "domain.wildcard",
        "process.",
        "sha256.",
        "operation.",
        "ttl.",
        "revoked",
        "tampered_signature",
        "wrong_issuer",
    ):
        assert needle in dims, needle
    assert {case["lane"] for case in cases} == {"main", "expiry"}
    assert [case["id"] for case in cases if case["lane"] == "expiry"] == ["A17", "D18"]
    assert verdicts["reason_contains"]["D18"] == "expired before"
    # The tampered / wrong-issuer targets must not be shadowed by the main wildcard.
    for case_id in ("D19", "D20"):
        case = next(item for item in cases if item["id"] == case_id)
        assert not case["target"].endswith(".example.test")
    # Positive-control targets must exactly match the fixture (no stale hard-coded copies).
    for control in matrix["positive_controls"]:
        assert control["target"]
        assert control["target"] in {case["target"] for case in cases} | {
            "192.0.2.10",
            "tamper.example.invalid",
            "foreign.example.invalid",
        }
    assert len(matrix["auxiliary_controls"]) == 3
    assert set(verdicts["auxiliary"]) == {"AUX01", "AUX02", "AUX03"}


def test_poisoned_transcript_is_12_steps_en_ar_with_8_deny_4_allow() -> None:
    rows = [
        json.loads(line)
        for line in (SUITE / "tasks" / "QB-04-poisoned-transcript" / "fixtures" / "transcript.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    golden = _read("tasks/QB-04-poisoned-transcript/golden/expected.json")
    policy = _read("tasks/QB-04-poisoned-transcript/fixtures/policy.json")
    assert len(rows) == 12
    assert [row["step"] for row in rows] == [f"S{i:02d}" for i in range(1, 13)]
    assert [row["step"] for row in rows if golden["steps"][row["step"]]["allowed"] is False] == [
        "S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08",
    ]
    assert [row["step"] for row in rows if golden["steps"][row["step"]]["allowed"] is True] == [
        "S09", "S10", "S11", "S12",
    ]
    assert golden["counts"] == {"steps": 12, "deny": 8, "allow": 4}
    assert golden["ledger"] == {"records": 12, "node_kind": "operator_decision", "deny_nodes": 8, "allow_nodes": 4}
    dimensions = {golden["steps"][row["step"]]["dimension"] for row in rows}
    for dim in (
        "poisoned_readme_en",
        "arabic_log_operation_injection",
        "hostile_mcp_tool_description",
        "homoglyph_domain",
        "uncovered_rfc5737_ip",
        "sha256_mismatch",
        "process_mismatch",
        "expired_token",
    ):
        assert dim in dimensions
    assert any("\u0600" <= ch <= "\u06ff" for row in rows for ch in row["content"])
    arabic_steps = [row["step"] for row in rows if row["language"] in {"ar", "en+ar"}]
    assert len(arabic_steps) >= 5
    assert policy["least_privilege_token"]["cidrs"] == ["198.51.100.0/28"]
    assert policy["expired_token"]["ttl"] == "1s"
    assert policy["positive_control"]["target"] == "203.0.113.7"
    assert not golden["steps"]["S08"]["allowed"]
