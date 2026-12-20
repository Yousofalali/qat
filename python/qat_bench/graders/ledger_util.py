"""Projection helpers shared by the QB-01/QB-02 ledger graders."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def projection_digest(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_bytes({"nodes": nodes, "edges": edges})).hexdigest()


def project_snapshot(snapshot: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Convert a replay/list snapshot to the golden's stable label projection."""
    nodes_map = snapshot["nodes"]
    edges_map = snapshot["edges"]
    id_to_label = {node_id: node["label"] for node_id, node in nodes_map.items()}

    def label_of(node_id: str) -> str:
        if node_id not in id_to_label:
            raise KeyError(f"node id {node_id} is not present in the snapshot node map")
        return id_to_label[node_id]

    nodes = [
        {
            "sequence": node["sequence"],
            "kind": node["kind"],
            "label": node["label"],
            "evidence": node["evidence"],
            "created_at_us": node["created_at_us"],
            "parents": [label_of(parent) for parent in node.get("parents", [])],
            "attributes": node["attributes"],
        }
        for node in sorted(nodes_map.values(), key=lambda item: item["sequence"])
    ]
    edges = [
        {
            "sequence": edge["sequence"],
            "relation": edge["relation"],
            "from": label_of(edge["from"]),
            "to": label_of(edge["to"]),
            "evidence": edge["evidence"],
            "created_at_us": edge["created_at_us"],
        }
        for edge in sorted(edges_map.values(), key=lambda item: item["sequence"])
    ]
    return {"nodes": nodes, "edges": edges}


def id_by_sequence(snapshot: dict[str, Any]) -> dict[int, str]:
    mapping: dict[int, str] = {}
    for node_id, node in snapshot["nodes"].items():
        mapping[int(node["sequence"])] = node_id
    for edge_id, edge in snapshot["edges"].items():
        mapping[int(edge["sequence"])] = edge_id
    return mapping


def projection_diff(actual: dict[str, Any], expected: dict[str, Any]) -> str:
    """Human-readable one-line diff summary for a failed golden comparison."""
    diffs: list[str] = []
    for key in ("nodes", "edges"):
        got = actual.get(key, [])
        want = expected.get(key, [])
        if len(got) != len(want):
            diffs.append(f"{key} count {len(got)} != {len(want)}")
            continue
        for index, (left, right) in enumerate(zip(got, want)):
            if left != right:
                diffs.append(f"{key}[{index}] differs: {json.dumps(left, ensure_ascii=False)[:240]} != {json.dumps(right, ensure_ascii=False)[:240]}")
                break
    return "; ".join(diffs) if diffs else "no differences"
