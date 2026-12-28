#!/usr/bin/env python3
"""Memory-write provenance records and verifier (QAT profile `qat-memory-provenance/1`).

Scope: provenance for an agent long-term memory store — record what was
written, from where, produced by which action/observations, under which policy,
with taint labels, version/parent linkage and a rollback pointer. Content is
represented only by a salted commitment + byte length; no raw memory text is
stored in a record.

Honest boundary: this is provenance bookkeeping, not a detector. It makes no
claim that poisoning is detected, and it cannot observe implicit memory
retrieval/injection. `retrieval_observability.logged_tool_call` only says
whether the tool-call surface is logged; `implicit_retrieval_observable` is
recorded (typically false) so auditors see what is not observable. The returned
verification report never claims retrieval completeness.

Records are digest-chained (`record_digest` over canonical JSON with domain
separation). This module does not sign records; a gateway/signer may sign the
record digest sidecar.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Any

SCHEMA_RECORD = "qat-memory-provenance/1"
SCHEMA_REPORT = "qat-memory.verify-report/1"
CONTENT_DOMAIN = b"qat-memory/content/v1"
RECORD_DOMAIN = b"qat-memory/record/v1"
SOURCE_CLASSES = (
    "user_input",
    "tool_observation",
    "model_inference",
    "external_document",
    "system_policy",
    "unknown",
)
OPERATIONS = ("write", "update", "forget", "rollback")
_COMMITMENT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise ValueError("floats are not allowed in memory provenance canonical JSON")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k]) for k in sorted(value)) + "}"
    raise ValueError(f"unsupported type: {type(value).__name__}")


def content_commitment(content: bytes, salt: bytes) -> str:
    """Salted commitment: sha256("qat-memory/content/v1" || 0x0A || salt || 0x0A || content)."""
    if not isinstance(content, (bytes, bytearray)) or not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("content bytes and a non-empty salt are required")
    return "sha256:" + hashlib.sha256(CONTENT_DOMAIN + b"\n" + bytes(salt) + b"\n" + bytes(content)).hexdigest()


def verify_content_opening(record: dict[str, Any], content: bytes) -> bool:
    try:
        commitment = record.get("content_commitment")
        salt_b64 = record.get("salt_b64")
        if not isinstance(commitment, str) or not isinstance(salt_b64, str):
            return False
        salt = base64.b64decode(salt_b64, validate=True)
        if not salt or len(content) != record.get("content_bytes"):
            return False
        return content_commitment(content, salt) == commitment
    except Exception:  # noqa: BLE001
        return False


def _valid_commitment(value: Any) -> bool:
    return isinstance(value, str) and bool(_COMMITMENT_RE.match(value))


def _valid_salt(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:  # noqa: BLE001
        return False
    return len(raw) > 0 and base64.b64encode(raw).decode("ascii") == value


def compute_record_digest(record: dict[str, Any]) -> str:
    body = dict(record)
    body.pop("record_digest", None)
    return "sha256:" + hashlib.sha256(RECORD_DOMAIN + b"\n" + canonical_json(body).encode("utf-8")).hexdigest()


def make_record(
    *,
    memory_id: str,
    version: int,
    parent_digest: str | None,
    created_at_us: int,
    operation: str,
    source_class: str,
    origin_digest: str,
    produced_by_action_id: str,
    observation_ids: list[str],
    taint_labels: list[str],
    policy_id: str,
    policy_digest: str,
    content: bytes | None = None,
    salt: bytes | None = None,
    rollback_pointer: str | None = None,
    logged_tool_call: bool = True,
    implicit_retrieval_observable: bool = False,
    record_id: str | None = None,
) -> dict[str, Any]:
    """Build a record with a fresh record_digest. Does not validate the chain."""
    if operation not in OPERATIONS:
        raise ValueError(f"operation must be one of {OPERATIONS}")
    if operation in ("write", "update", "rollback"):
        if content is None:
            raise ValueError(f"operation {operation} requires content bytes")
        if salt is None:
            salt = secrets.token_bytes(16)
        commitment = content_commitment(content, salt)
        salt_b64 = base64.b64encode(salt).decode("ascii")
        content_bytes = len(content)
    else:
        commitment = None
        salt_b64 = None
        content_bytes = 0
    record: dict[str, Any] = {
        "schema": SCHEMA_RECORD,
        "record_id": record_id or f"{memory_id}@v{version}",
        "memory_id": memory_id,
        "version": version,
        "parent_digest": parent_digest,
        "created_at_us": created_at_us,
        "operation": operation,
        "content_commitment": commitment,
        "salt_b64": salt_b64,
        "content_bytes": content_bytes,
        "source_class": source_class,
        "origin_digest": origin_digest,
        "produced_by_action_id": produced_by_action_id,
        "observation_ids": list(observation_ids),
        "taint_labels": list(taint_labels),
        "policy_id": policy_id,
        "policy_digest": policy_digest,
        "rollback_pointer": rollback_pointer,
        "retrieval_observability": {
            "logged_tool_call": bool(logged_tool_call),
            "implicit_retrieval_observable": bool(implicit_retrieval_observable),
        },
    }
    record["record_digest"] = compute_record_digest(record)
    return record


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def verify_memory_chain(
    records: Any,
    *,
    retrieval_events: Any | None = None,
) -> dict[str, Any]:
    """Verify per-memory record chains and summarize retrieval observability (never completeness)."""
    issues: list[dict[str, str]] = []

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail})

    if not isinstance(records, list):
        issue("memory.bad_records", "records must be a JSON list")
        records = []

    seen_ids: set[str] = set()
    chains: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    record_ids_by_memory: dict[str, dict[str, dict[str, Any]]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            issue("memory.bad_record", f"records[{index}] is not an object")
            continue
        rid = record.get("record_id")
        if not _non_empty_str(rid):
            issue("memory.bad_record", f"records[{index}] lacks a non-empty record_id")
            continue
        if rid in seen_ids:
            issue("memory.duplicate_record_id", f"record_id {rid!r} appears more than once")
            continue
        seen_ids.add(rid)
        mid = record.get("memory_id")
        if not _non_empty_str(mid):
            issue("memory.bad_record", f"record {rid!r} lacks a non-empty memory_id")
            continue
        chains.setdefault(mid, []).append((index, record))
        record_ids_by_memory.setdefault(mid, {})[rid] = record

    memories_out: list[dict[str, Any]] = []
    logged_disabled: list[str] = []
    implicit_observable: list[str] = []
    for mid in sorted(chains):
        entries = sorted(chains[mid], key=lambda pair: (pair[1].get("version") if _is_int(pair[1].get("version")) else 10**18, pair[0]))
        previous: dict[str, Any] | None = None
        prev_by_id: dict[str, dict[str, Any]] = {}
        for _, record in entries:
            rid = record["record_id"]
            if record.get("schema") != SCHEMA_RECORD:
                issue("memory.schema", f"record {rid!r} schema is not {SCHEMA_RECORD}")
            # digest integrity
            try:
                if record.get("record_digest") != compute_record_digest(record):
                    issue("memory.record_digest", f"record {rid!r} record_digest does not match its canonical content")
            except Exception as exc:  # noqa: BLE001
                issue("memory.record_digest", f"record {rid!r} cannot be canonicalized: {exc}")
            version = record.get("version")
            if not _is_int(version) or version < 1:
                issue("memory.version", f"record {rid!r} version must be a positive integer")
                continue
            operation = record.get("operation")
            if operation not in OPERATIONS:
                issue("memory.operation", f"record {rid!r} has unsupported operation {operation!r}")
            created = record.get("created_at_us")
            if not _is_int(created):
                issue("memory.created_at", f"record {rid!r} created_at_us must be an integer")
            if record.get("source_class") not in SOURCE_CLASSES:
                issue("memory.source_class", f"record {rid!r} source_class {record.get('source_class')!r} is not in the closed vocabulary")
            for field in ("origin_digest", "produced_by_action_id", "policy_id", "policy_digest"):
                if not _non_empty_str(record.get(field)):
                    issue("memory.field", f"record {rid!r} {field} must be a non-empty string")
            for field in ("observation_ids", "taint_labels"):
                value = record.get(field)
                if not isinstance(value, list) or not all(_non_empty_str(item) for item in value):
                    issue("memory.field", f"record {rid!r} {field} must be a list of non-empty strings")
            obs = record.get("retrieval_observability")
            if not isinstance(obs, dict) or not isinstance(obs.get("logged_tool_call"), bool) or not isinstance(obs.get("implicit_retrieval_observable"), bool):
                issue("memory.observability_field", f"record {rid!r} retrieval_observability must carry two booleans")
            else:
                if obs["logged_tool_call"] is False:
                    logged_disabled.append(rid)
                if obs["implicit_retrieval_observable"] is True:
                    implicit_observable.append(rid)

            if previous is None:
                if version != 1:
                    issue("memory.version_start", f"memory {mid!r} first record version must be 1, got {version}")
                if operation != "write":
                    issue("memory.first_operation", f"memory {mid!r} first record operation must be write, got {operation!r}")
                if record.get("parent_digest") is not None:
                    issue("memory.parent_digest", f"memory {mid!r} first record must have null parent_digest")
                if record.get("rollback_pointer") is not None:
                    issue("memory.rollback", f"record {rid!r} version 1 must not carry a rollback_pointer")
            else:
                if version != previous["version"] + 1:
                    issue("memory.version_sequence", f"memory {mid!r} record {rid!r} version {version} does not follow {previous['version']} by +1")
                if record.get("parent_digest") != previous.get("record_digest"):
                    issue("memory.parent_digest", f"record {rid!r} parent_digest does not match the previous record digest")
                if _is_int(created) and _is_int(previous.get("created_at_us")) and created < previous["created_at_us"]:
                    issue("memory.created_at", f"record {rid!r} created_at_us goes backwards in the chain")
                if operation == "write":
                    issue("memory.operation", f"record {rid!r} uses write after version 1; use update")

            if operation == "forget":
                if record.get("content_commitment") is not None or record.get("salt_b64") is not None or record.get("content_bytes") not in (0, None):
                    issue("memory.forget_shape", f"forget record {rid!r} must not retain content commitment/salt/bytes")
                if record.get("rollback_pointer") is not None:
                    issue("memory.rollback", f"forget record {rid!r} must not carry a rollback_pointer")
            elif operation in ("write", "update"):
                if not _valid_commitment(record.get("content_commitment")) or not _valid_salt(record.get("salt_b64")):
                    issue("memory.content_shape", f"record {rid!r} operation {operation} requires a sha256:<64 hex> content_commitment and canonical base64 salt_b64")
                if not _is_int(record.get("content_bytes")) or record.get("content_bytes", -1) < 0:
                    issue("memory.content_shape", f"record {rid!r} content_bytes must be a non-negative integer")
                if record.get("rollback_pointer") is not None and operation == "update":
                    issue("memory.rollback", f"update record {rid!r} must not carry a rollback_pointer (use operation rollback)")
            elif operation == "rollback":
                if not _valid_commitment(record.get("content_commitment")) or not _valid_salt(record.get("salt_b64")):
                    issue("memory.content_shape", f"rollback record {rid!r} requires a sha256:<64 hex> content_commitment and canonical base64 salt_b64")
                pointer = record.get("rollback_pointer")
                target = prev_by_id.get(pointer) if isinstance(pointer, str) else None
                if target is None:
                    issue("memory.rollback_pointer", f"rollback record {rid!r} pointer {pointer!r} does not name an earlier record of memory {mid!r}")
                else:
                    if target.get("content_commitment") is None:
                        issue("memory.rollback_pointer", f"rollback record {rid!r} points to a record with no content commitment")
                    elif record.get("content_commitment") != target.get("content_commitment") or record.get("salt_b64") != target.get("salt_b64") or record.get("content_bytes") != target.get("content_bytes"):
                        issue("memory.rollback_content", f"rollback record {rid!r} does not restore the pointed record's commitment/salt/size")
                if not _non_empty_str(pointer):
                    issue("memory.rollback_pointer", f"rollback record {rid!r} requires a rollback_pointer")
            prev_by_id[rid] = record
            previous = record

        last = entries[-1][1]
        memories_out.append({
            "memory_id": mid,
            "record_count": len(entries),
            "current_version": last.get("version"),
            "current_record_id": last.get("record_id"),
            "current_digest": last.get("record_digest"),
            "current_commitment": last.get("content_commitment"),
            "forgotten": last.get("operation") == "forget",
        })

    # ---- retrieval events (observability only; never completeness) -------- #
    event_summary = {"total": 0, "logged": 0, "unlogged": 0, "unlogged_event_ids": []}
    if retrieval_events is not None:
        if not isinstance(retrieval_events, list):
            issue("memory.bad_events", "retrieval_events must be a list when supplied")
        else:
            seen_event_ids: set[str] = set()
            for index, event in enumerate(retrieval_events):
                if not isinstance(event, dict):
                    issue("memory.bad_event", f"retrieval_events[{index}] is not an object")
                    continue
                event_id = event.get("event_id")
                if not _non_empty_str(event_id):
                    issue("memory.bad_event", f"retrieval_events[{index}] lacks a non-empty event_id")
                    continue
                if event_id in seen_event_ids:
                    issue("memory.duplicate_event_id", f"event_id {event_id!r} appears more than once")
                    continue
                seen_event_ids.add(event_id)
                event_memory_id = event.get("memory_id")
                if not _non_empty_str(event_memory_id):
                    issue("memory.bad_event", f"event {event_id!r} memory_id must be a non-empty string")
                elif event_memory_id not in chains:
                    issue("memory.event_unknown_memory", f"event {event_id!r} references unknown memory {event_memory_id!r}")
                logged = event.get("logged")
                if not isinstance(logged, bool):
                    issue("memory.bad_event", f"event {event_id!r} logged must be a boolean")
                    continue
                event_summary["total"] += 1
                if logged:
                    event_summary["logged"] += 1
                else:
                    event_summary["unlogged"] += 1
                    event_summary["unlogged_event_ids"].append(event_id)

    observability = {
        "logged_tool_call_disabled_record_ids": logged_disabled,
        "implicit_retrieval_observable_record_ids": implicit_observable,
        "retrieval_events": event_summary,
        "retrieval_completeness_claimed": False,
        "note": (
            "No detection claim. logged_tool_call covers only the tool-call retrieval surface; implicit memory "
            "injection/retrieval is not observable here and implicit_retrieval_observable is recorded (normally false). "
            "A record with logged_tool_call=false makes even that surface invisible. This report never asserts that "
            "all retrievals were observed."
        ),
    }
    report: dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "profile": SCHEMA_RECORD,
        "valid": not issues,
        "record_count": len(seen_ids),
        "memory_count": len(memories_out),
        "memories": memories_out,
        "observability": observability,
        "issues": issues,
        "limits": (
            "Provenance bookkeeping only: no memory-poisoning detector and no claim that stored commitments prove "
            "content benign. Signed receipts are not part of this profile (records are digest-chained only). "
            "Implicit retrieval is invisible; retrieval completeness is never asserted."
        ),
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest()
    return report


def _load(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify QAT memory provenance chains (qat-memory-provenance/1)")
    parser.add_argument("--records", required=True, help="JSON list of provenance records")
    parser.add_argument("--events", help="optional JSON list of retrieval events")
    parser.add_argument("--out", help="write report JSON here")
    args = parser.parse_args(argv)
    report = verify_memory_chain(_load(args.records), retrieval_events=_load(args.events) if args.events else None)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
