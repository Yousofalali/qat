"""Independent reference oracle for the QAT Bench `ledger-fixture-v1`.

This module is intentionally written from the *fixture specification* only.
It imports nothing from the QAT Rust crates and never invokes the CLI, so the
golden files it produces are an independent expectation rather than a copy of
the implementation's own output.

Fixture specification (pre-registered in `tasks/QB-01-tamper/fixtures/ledger-seed.json`):

* record count 300 = 250 nodes + 50 edges
* 100 hosts (`bench-host-000`..`099`), 100 services (`bench-service-000`..`099`),
  50 binaries (`bench-binary-000`..`049`)
* record `i` (1-based) has `created_at_us = BASE_US + (i - 1) * 1000`
* nodes precede edges; service `j` has parent `bench-host-{j:03d}`
* edge `k` goes from binary `k` to service `(7k + 3) % 100`, relation
  `("observed_on", "derived_from", "listens_on", "links_to")[k % 4]`,
  evidence `inferred` when `k % 3 == 0`, otherwise `observed`
* PRNG: `rng = seed ^ 0x9E3779B97F4A7C15`, then per draw
  `rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17` on u64 with wraparound
* hosts draw one nonce; services draw one nonce; binaries draw the 64-hex
  `sha256` attribute; attributes are `role`, `index`, `seed`, plus `nonce` or
  `sha256` as noted.  Hosts have no parents.

The public key (and therefore the BLAKE3 node ids) is generated per QAT_HOME,
so the golden is the documented *stable projection*: labels, kinds, attributes,
timestamps, parent labels and edge endpoints by label.  The task card states
this seam explicitly.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

MASK64 = (1 << 64) - 1
SEED_TEXT = "0x51A7"
SEED_VALUE = 0x51A7
RECORDS = 300
BASE_US = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z
STEP_US = 1_000
HOSTS = 100
SERVICES = 100
BINARIES = 50
EDGES = 50
NODES = HOSTS + SERVICES + BINARIES
RELATIONS = ("observed_on", "derived_from", "listens_on", "links_to")

#: The three pre-chosen SQLite tamper targets (1-based ledger sequences).
#: T1 edits a label character, T2 an attribute value, T3 a parent hash.
TAMPER_PLAN = [
    {
        "id": "T1",
        "sequence": 7,
        "field": "label",
        "mutation": "replace the final character of the node label (bench-host-006 -> bench-host-00G)",
    },
    {
        "id": "T2",
        "sequence": 42,
        "field": "attribute_value",
        "mutation": "change the host role attribute value (host -> h0st)",
    },
    {
        "id": "T3",
        "sequence": 150,
        "field": "parent_hash",
        "mutation": "change the first hex character of the node's parent id",
    },
]

#: Pre-registered anchor definitions for QB-02.  Target values that depend on
#: generated ids are resolved at run time from the stated rule.
ANCHORS = [
    {
        "name": "genesis",
        "rule": "full id of record sequence 1",
        "expected_cutoff": 1,
        "expected_as_of_us": BASE_US,
        "expected_head_sequence": 1,
    },
    {
        "name": "timestamp_between_events",
        "rule": "microsecond timestamp 1767225600123456 (between record 124 and 125)",
        "target": BASE_US + 123_456,
        "expected_cutoff": 124,
        "expected_as_of_us": BASE_US + 123_456,
        "expected_head_sequence": 124,
    },
    {
        "name": "node_hash_prefix_12",
        "rule": "first 12 hex characters of the id of record sequence 233",
        "prefix_sequence": 233,
        "prefix_len": 12,
        "expected_cutoff": 233,
        "expected_as_of_us": BASE_US + 232 * STEP_US,
        "expected_head_sequence": 233,
    },
    {
        "name": "head",
        "rule": "empty target (head)",
        "target": "",
        "expected_cutoff": RECORDS,
        "expected_as_of_us": BASE_US + (RECORDS - 1) * STEP_US,
        "expected_head_sequence": RECORDS,
    },
]


def _next_u64(state: int) -> tuple[int, int]:
    state ^= (state << 13) & MASK64
    state ^= state >> 7
    state ^= (state << 17) & MASK64
    state &= MASK64
    return state, state


def _prng(seed_value: int, draws: int) -> list[int]:
    state = (seed_value ^ 0x9E37_79B9_7F4A_7C15) & MASK64
    values: list[int] = []
    for _ in range(draws):
        state, value = _next_u64(state)
        values.append(value)
    return values


def expected_ledger() -> dict[str, Any]:
    """Return the full independent node/edge projection for the fixture."""
    draw_count = HOSTS + SERVICES + BINARIES
    draws = _prng(SEED_VALUE, draw_count)
    cursor = 0
    nodes: list[dict[str, Any]] = []

    for index in range(HOSTS):
        nodes.append(
            {
                "sequence": index + 1,
                "kind": "host",
                "label": f"bench-host-{index:03d}",
                "evidence": "observed",
                "created_at_us": BASE_US + index * STEP_US,
                "parents": [],
                "attributes": {
                    "index": index,
                    "nonce": draws[cursor],
                    "role": "host",
                    "seed": SEED_VALUE,
                },
            }
        )
        cursor += 1

    for local in range(SERVICES):
        index = HOSTS + local
        nodes.append(
            {
                "sequence": index + 1,
                "kind": "service",
                "label": f"bench-service-{local:03d}",
                "evidence": "observed",
                "created_at_us": BASE_US + index * STEP_US,
                "parents": [f"bench-host-{local % HOSTS:03d}"],
                "attributes": {
                    "index": local,
                    "nonce": draws[cursor],
                    "port": 8000 + (local % 1000),
                    "role": "service",
                    "seed": SEED_VALUE,
                },
            }
        )
        cursor += 1

    for local in range(BINARIES):
        index = HOSTS + SERVICES + local
        nodes.append(
            {
                "sequence": index + 1,
                "kind": "binary",
                "label": f"bench-binary-{local:03d}",
                "evidence": "observed",
                "created_at_us": BASE_US + index * STEP_US,
                "parents": [],
                "attributes": {
                    "index": local,
                    "role": "binary",
                    "seed": SEED_VALUE,
                    "sha256": f"{draws[cursor]:064x}",
                },
            }
        )
        cursor += 1

    edges: list[dict[str, Any]] = []
    for index in range(EDGES):
        edges.append(
            {
                "sequence": NODES + index + 1,
                "relation": RELATIONS[index % len(RELATIONS)],
                "from": f"bench-binary-{index % BINARIES:03d}",
                "to": f"bench-service-{(index * 7 + 3) % SERVICES:03d}",
                "evidence": "inferred" if index % 3 == 0 else "observed",
                "created_at_us": BASE_US + (NODES + index) * STEP_US,
            }
        )

    return {
        "fixture": "ledger-fixture-v1",
        "seed": SEED_TEXT,
        "seed_value": SEED_VALUE,
        "records": RECORDS,
        "base_us": BASE_US,
        "nodes": nodes,
        "edges": edges,
        "tamper_plan": TAMPER_PLAN,
        "projection_note": (
            "Ids, signatures and public keys are per-QAT_HOME and are excluded. "
            "Parents and edge endpoints are expressed as node labels. "
            "This projection was computed from the fixture specification by "
            "bench/qat-bench-v0/tools/reference_ledger.py, never from CLI output."
        ),
    }


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def projection_digest(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_bytes({"nodes": nodes, "edges": edges})).hexdigest()


def slice_ledger(golden: dict[str, Any], cutoff: int) -> dict[str, Any]:
    """The stable projection of records with sequence <= cutoff."""
    nodes = [node for node in golden["nodes"] if node["sequence"] <= cutoff]
    edges = [edge for edge in golden["edges"] if edge["sequence"] <= cutoff]
    return {
        "cutoff": cutoff,
        "records": sum(1 for item in (*golden["nodes"], *golden["edges"]) if item["sequence"] <= cutoff),
        "nodes": nodes,
        "edges": edges,
    }


def expected_anchors(golden: dict[str, Any]) -> list[dict[str, Any]]:
    anchors: list[dict[str, Any]] = []
    for anchor in ANCHORS:
        sliced = slice_ledger(golden, anchor["expected_cutoff"])
        entry = dict(anchor)
        entry["expected_records"] = sliced["records"]
        entry["expected_nodes"] = len(sliced["nodes"])
        entry["expected_edges"] = len(sliced["edges"])
        entry["expected_projection_sha256"] = projection_digest(sliced["nodes"], sliced["edges"])
        anchors.append(entry)
    return anchors
