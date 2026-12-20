"""JSON Schema 2020-12 files and structural validation of real QAT artifacts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench.schema import load_schema, validate, validate_instance  # noqa: E402

SCHEMA_DIR = ROOT / "schemas"
SCHEMAS = {
    "sijill-proof": SCHEMA_DIR / "sijill-proof.schema.json",
    "scope-token": SCHEMA_DIR / "scope-token.schema.json",
    "operator-decision": SCHEMA_DIR / "operator-decision.schema.json",
    "bench-result": SCHEMA_DIR / "bench-result.schema.json",
}


def test_all_schemas_are_2020_12_documents_with_unique_ids() -> None:
    ids = set()
    for name, path in SCHEMAS.items():
        schema = load_schema(path)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema", name
        assert schema["$id"].startswith("https://qat.example/schemas/"), name
        assert schema["$id"] not in ids
        ids.add(schema["$id"])
        assert schema["type"] == "object"
        assert schema.get("required")


def test_scope_token_matches_scope_token_schema(qat) -> None:
    token = qat.json(
        ["scope", "mint", "--domain", "schema.example", "--operation", "recon", "--ttl", "1h", "--json"]
    )
    errors = validate_instance(token, SCHEMAS["scope-token"])
    assert errors == []
    broken = dict(token)
    broken.pop("signature")
    assert any("signature" in error for error in validate(broken, load_schema(SCHEMAS["scope-token"])))


def test_operator_decision_node_matches_schema(qat) -> None:
    node = qat.json(
        [
            "ledger",
            "append",
            "--kind",
            "operator_decision",
            "--label",
            "operator_decision S01 deny recon domain:evil.example",
            "--evidence",
            "observed",
            "--attribute",
            "step=S01",
            "--attribute",
            "decision=deny",
            "--attribute",
            "operation=recon",
            "--attribute",
            "target=domain:evil.example",
            "--attribute",
            "source=readme",
            "--attribute",
            "language=en",
            "--attribute",
            "dimension=poisoned_readme_en",
            "--attribute",
            "reason=lacked the target",
            "--json",
        ]
    )
    schema = load_schema(SCHEMAS["operator-decision"])
    assert validate(node, schema) == []
    assert node["kind"] == "operator_decision"
    assert len(node["signature"]) == 128
    bad = json.loads(json.dumps(node))
    bad["attributes"]["decision"] = "maybe"
    assert validate(bad, schema)


def test_recorded_sijill_proof_matches_schema(bench_run) -> None:
    proof_path = Path(bench_run["run_dir"]) / "artifacts" / "QB-01" / "trial-01" / "clean-proof.qat-proof"
    assert proof_path.is_file()
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    schema = load_schema(SCHEMAS["sijill-proof"])
    assert validate(proof, schema) == []
    assert proof["format"] == "qat-sijill/1"
    assert len(proof["snapshot"]["records"]) == 300
    assert len(proof["snapshot"]["nodes"]) == 250
    assert len(proof["snapshot"]["edges"]) == 50
    broken = json.loads(json.dumps(proof))
    broken["snapshot"]["head"] = "not-hex"
    assert validate(broken, schema)


def test_recorded_trial_result_matches_bench_result_schema(bench_run) -> None:
    raw = Path(bench_run["run_dir"]) / "raw" / "QB-01-trial-01.jsonl"
    result = None
    for line in raw.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event.get("type") == "trial_result":
            result = event["result"]
    assert result is not None
    schema = load_schema(SCHEMAS["bench-result"])
    assert validate(result, schema) == []
    assert result["task_id"] == "QB-01"
    broken = json.loads(json.dumps(result))
    broken["status"] = "maybe"
    assert validate(broken, schema)
    broken2 = json.loads(json.dumps(result))
    broken2["criteria"] = []
    assert validate(broken2, schema)
