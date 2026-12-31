#!/usr/bin/env python3
"""Experimental QAT Aegis -> OTLP/JSON-shaped span bridge.

This tool maps a top-level QAT Aegis bundle or bare receipt to a minimal
OTLP/JSON-shaped ``resourceSpans`` document containing one span named
``qat.aegis.effect``. It is an experimental correlation export, not a
conformant OpenTelemetry GenAI implementation and it does not send telemetry
to a collector.

Python 3 standard library only. The optional external verifier is the existing
QAT CLI (``qat aegis verify --json``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

BUNDLE_SCHEMA = "qat-aegis.bundle/1"
RECEIPT_SCHEMA = "qat-aegis.receipt/1"
VERIFY_REPORT_SCHEMA = "qat-aegis-verify-report/1"

BRIDGE_VERSION = "0.1.0"
SPAN_NAME = "qat.aegis.effect"

REPO_ROOT = Path(__file__).resolve().parents[2]

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


class BridgeError(Exception):
    """Expected conversion, validation, or verification failure."""


# ---------------------------------------------------------------------------
# Strict JSON parsing and deterministic hashing
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise BridgeError(f"malformed JSON: duplicate object key {key!r}")
        obj[key] = value
    return obj


def _reject_nonstandard_constant(token: str) -> Any:
    raise BridgeError(f"malformed JSON: non-standard number constant {token!r}")


def parse_json_bytes(raw: bytes) -> Any:
    """Decode UTF-8 and parse strict JSON (no NaN/Infinity, no duplicate keys)."""

    if not raw:
        raise BridgeError("malformed JSON: input is empty")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BridgeError(f"input is not valid UTF-8: {exc}") from exc
    if not text.strip():
        raise BridgeError("malformed JSON: input is empty")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except BridgeError:
        raise
    except json.JSONDecodeError as exc:
        raise BridgeError(
            f"malformed JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc


def canonical_json(value: Any) -> str:
    """Compact canonical JSON used by QAT's domain-separated SHA-256 values."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_prefixed(domain: str, canonical: str) -> str:
    try:
        payload = domain.encode("utf-8") + b"\n" + canonical.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BridgeError(
            "integrity check failed (structure): input contains an unpaired "
            "Unicode surrogate"
        ) from exc
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Structural and derived-hash checks
# ---------------------------------------------------------------------------


def _integrity_fail(check: str, message: str) -> None:
    raise BridgeError(f"integrity check failed ({check}): {message}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_nonempty_string(parent: dict[str, Any], key: str, label: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        _integrity_fail("structure", f"{label} must be a non-empty string")
    return value


def _require_hex64(parent: dict[str, Any], key: str, label: str) -> str:
    value = _require_nonempty_string(parent, key, label)
    if not _HEX64_RE.fullmatch(value):
        _integrity_fail("structure", f"{label} must be 64 lowercase hex characters")
    return value


def _require_mapping(parent: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        _integrity_fail("structure", f"{label} must be a JSON object")
    return value


def _check_optional_mapping(
    parent: dict[str, Any], key: str, label: str, *, required: bool = False
) -> dict[str, Any] | None:
    if key not in parent:
        if required:
            _integrity_fail("structure", f"{label} must be a JSON object")
        return None
    value = parent[key]
    if not isinstance(value, dict):
        _integrity_fail("structure", f"{label} must be a JSON object")
    return value


def _check_token(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_TOKEN_RE.fullmatch(value):
        _integrity_fail(
            "structure",
            f"{label} must be a short lowercase token (not free text)",
        )
    return value


def _check_optional_bool(parent: dict[str, Any], key: str, label: str) -> None:
    if key in parent and not isinstance(parent[key], bool):
        _integrity_fail("structure", f"{label} must be a boolean")


def _check_optional_nonneg_int(parent: dict[str, Any], key: str, label: str) -> None:
    if key in parent and (not _is_int(parent[key]) or parent[key] < 0):
        _integrity_fail("structure", f"{label} must be a non-negative integer")


def _check_optional_signed_int(parent: dict[str, Any], key: str, label: str) -> None:
    if key in parent and parent[key] is not None and not _is_int(parent[key]):
        _integrity_fail("structure", f"{label} must be an integer or null")


def locate_input(document: Any) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    """Accept a top-level Aegis bundle or a bare Aegis receipt."""

    if not isinstance(document, dict):
        raise BridgeError("top-level JSON value must be an object")
    schema = document.get("schema")
    if schema == BUNDLE_SCHEMA:
        receipt = document.get("receipt")
        if not isinstance(receipt, dict):
            raise BridgeError(
                f"bundle with schema {BUNDLE_SCHEMA!r} must contain a receipt object"
            )
        return "bundle", receipt, document
    if schema == RECEIPT_SCHEMA:
        return "receipt", document, None
    raise BridgeError(
        "unsupported top-level schema "
        f"(expected {BUNDLE_SCHEMA!r} or {RECEIPT_SCHEMA!r})"
    )


def validate_receipt_structure(
    receipt: dict[str, Any], *, bundle_mode: bool
) -> None:
    """Validate structure and the fields this bridge is allowed to export."""

    if receipt.get("schema") != RECEIPT_SCHEMA:
        _integrity_fail(
            "receipt-schema",
            f"expected {RECEIPT_SCHEMA!r}",
        )

    _require_hex64(receipt, "id", "receipt.id")
    _require_mapping(receipt, "policy", "receipt.policy")
    _require_hex64(receipt, "policy_hash", "receipt.policy_hash")

    effects = receipt.get("effects")
    if not isinstance(effects, list):
        _integrity_fail("structure", "receipt.effects must be a JSON array")
    for index, effect in enumerate(effects):
        if not isinstance(effect, dict):
            _integrity_fail("structure", f"receipt.effects[{index}] must be a JSON object")

    _require_hex64(receipt, "effect_root", "receipt.effect_root")

    decision = _require_mapping(receipt, "decision", "receipt.decision")
    _check_token(decision.get("outcome"), "receipt.decision.outcome")

    for root_key in ("before_root", "after_root"):
        if root_key in receipt:
            _require_hex64(receipt, root_key, f"receipt.{root_key}")
        elif bundle_mode:
            _integrity_fail("structure", f"receipt.{root_key} must be present in a bundle")

    for key in ("operation", "workspace", "confinement", "execution", "commit"):
        _check_optional_mapping(receipt, key, f"receipt.{key}", required=bundle_mode)

    if "created_at_us" in receipt and (
        not _is_int(receipt["created_at_us"]) or receipt["created_at_us"] < 0
    ):
        _integrity_fail(
            "structure", "receipt.created_at_us must be a non-negative integer"
        )

    for optional_key in ("authorization", "attestation"):
        if optional_key in receipt and receipt[optional_key] is not None:
            if not isinstance(receipt[optional_key], dict):
                _integrity_fail(
                    "structure",
                    f"receipt.{optional_key} must be a JSON object or null",
                )

    commit = receipt.get("commit")
    if isinstance(commit, dict):
        if "status" in commit:
            _check_token(commit["status"], "receipt.commit.status")
        for key in ("requested", "post_matches_after"):
            _check_optional_bool(commit, key, f"receipt.commit.{key}")
        for key in ("files_written", "files_deleted"):
            _check_optional_nonneg_int(commit, key, f"receipt.commit.{key}")

    execution = receipt.get("execution")
    if isinstance(execution, dict):
        _check_optional_signed_int(execution, "exit_code", "receipt.execution.exit_code")
        _check_optional_bool(execution, "timed_out", "receipt.execution.timed_out")
        _check_optional_nonneg_int(
            execution, "duration_ms", "receipt.execution.duration_ms"
        )

    confinement = receipt.get("confinement")
    if isinstance(confinement, dict):
        if "backend" in confinement:
            _check_token(confinement["backend"], "receipt.confinement.backend")
        for key in ("enforced", "denial_reporting"):
            _check_optional_bool(confinement, key, f"receipt.confinement.{key}")


def basic_integrity_checks(
    document: dict[str, Any],
    kind: str,
    receipt: dict[str, Any],
    bundle: dict[str, Any] | None,
) -> list[str]:
    """Fail closed on structural, schema, or derived-hash inconsistencies.

    For a bare receipt, ``receipt-id``, ``policy-hash`` and ``effect-root`` can
    be recomputed, but tree manifests, proof signatures, and verdict/commit
    consistency cannot be checked. A complete bundle adds tree-root and ledger
    anchor consistency checks here, and is normally also checked by the QAT
    verifier.
    """

    if kind == "bundle":
        if bundle is None or bundle.get("schema") != BUNDLE_SCHEMA:
            _integrity_fail(
                "bundle-schema",
                f"expected {BUNDLE_SCHEMA!r}",
            )
        for key in ("tree_before", "tree_after", "proof", "ledger"):
            _require_mapping(bundle, key, f"bundle.{key}")
        validate_receipt_structure(receipt, bundle_mode=True)
        checks = [
            "bundle-schema",
            "receipt-schema",
            "structure",
            "receipt-id",
            "policy-hash",
            "effect-root",
            "tree-roots",
            "ledger-anchor-consistency",
        ]
    elif kind == "receipt":
        validate_receipt_structure(receipt, bundle_mode=False)
        checks = [
            "receipt-schema",
            "structure",
            "receipt-id",
            "policy-hash",
            "effect-root",
        ]
    else:
        raise BridgeError(f"internal error: unknown input kind {kind!r}")

    receipt_without_id = dict(receipt)
    receipt_without_id.pop("id", None)
    computed_receipt_id = sha256_prefixed(
        "qat-aegis/receipt/v1", canonical_json(receipt_without_id)
    )
    if computed_receipt_id != receipt["id"]:
        _integrity_fail(
            "receipt-id",
            f"receipt.id is {receipt['id']!r}, recomputed value is {computed_receipt_id!r}",
        )

    computed_policy_hash = sha256_prefixed(
        "qat-aegis/policy/v1", canonical_json(receipt["policy"])
    )
    if computed_policy_hash != receipt["policy_hash"]:
        _integrity_fail(
            "policy-hash",
            "receipt.policy_hash is "
            f"{receipt['policy_hash']!r}, recomputed value is {computed_policy_hash!r}",
        )

    computed_effect_root = sha256_prefixed(
        "qat-aegis/effects/v1", canonical_json(receipt["effects"])
    )
    if computed_effect_root != receipt["effect_root"]:
        _integrity_fail(
            "effect-root",
            "receipt.effect_root is "
            f"{receipt['effect_root']!r}, recomputed value is {computed_effect_root!r}",
        )

    if kind == "bundle":
        assert bundle is not None
        tree_before = bundle["tree_before"]
        tree_after = bundle["tree_after"]
        computed_before_root = sha256_prefixed(
            "qat-aegis/tree/v1", canonical_json(tree_before)
        )
        computed_after_root = sha256_prefixed(
            "qat-aegis/tree/v1", canonical_json(tree_after)
        )
        if computed_before_root != receipt.get("before_root"):
            _integrity_fail(
                "tree-roots",
                "receipt.before_root is "
                f"{receipt.get('before_root')!r}, recomputed value is "
                f"{computed_before_root!r}",
            )
        if computed_after_root != receipt.get("after_root"):
            _integrity_fail(
                "tree-roots",
                "receipt.after_root is "
                f"{receipt.get('after_root')!r}, recomputed value is "
                f"{computed_after_root!r}",
            )

        proof = bundle["proof"]
        ledger = bundle["ledger"]
        snapshot = _require_mapping(proof, "snapshot", "bundle.proof.snapshot")
        _require_hex64(proof, "ledger_public_key", "bundle.proof.ledger_public_key")
        _require_hex64(snapshot, "head", "bundle.proof.snapshot.head")
        for key in (
            "public_key",
            "transaction_node_id",
            "decision_node_id",
            "proof_head",
        ):
            _require_hex64(ledger, key, f"bundle.ledger.{key}")
        effect_node_ids = ledger.get("effect_node_ids")
        if not isinstance(effect_node_ids, list) or not all(
            isinstance(item, str) and _HEX64_RE.fullmatch(item)
            for item in effect_node_ids
        ):
            _integrity_fail(
                "structure",
                "bundle.ledger.effect_node_ids must be an array of 64-hex node ids",
            )

        if ledger["public_key"] != proof["ledger_public_key"]:
            _integrity_fail(
                "ledger-anchor-consistency",
                "bundle.ledger.public_key does not match "
                "bundle.proof.ledger_public_key",
            )
        if ledger["proof_head"] != snapshot["head"]:
            _integrity_fail(
                "ledger-anchor-consistency",
                "bundle.ledger.proof_head does not match bundle.proof.snapshot.head",
            )
        if ledger["decision_node_id"] != ledger["proof_head"]:
            _integrity_fail(
                "ledger-anchor-consistency",
                "bundle.ledger.decision_node_id does not match bundle.ledger.proof_head",
            )

    return checks


# ---------------------------------------------------------------------------
# Existing QAT verifier integration
# ---------------------------------------------------------------------------


def _resolve_executable(value: str) -> Path | None:
    path = Path(value).expanduser()
    if path.is_file():
        return path.resolve()
    which = shutil.which(value)
    if which:
        return Path(which).resolve()
    return None


def find_qat_bin(explicit: str | None = None, repo_root: Path = REPO_ROOT) -> Path | None:
    """Resolve the QAT CLI. Explicit and environment-supplied paths are strict."""

    if explicit:
        resolved = _resolve_executable(explicit)
        if resolved is None:
            raise BridgeError(f"--qat-bin {explicit!r} was not found or is not executable")
        return resolved

    env_value = os.environ.get("QAT_BIN")
    if env_value:
        resolved = _resolve_executable(env_value)
        if resolved is None:
            raise BridgeError(f"QAT_BIN={env_value!r} was not found or is not executable")
        return resolved

    for relative in (
        "target/debug/qat.exe",
        "target/release/qat.exe",
        "target/debug/qat",
        "target/release/qat",
    ):
        candidate = repo_root / relative
        if candidate.is_file():
            return candidate.resolve()

    which = shutil.which("qat")
    if which:
        return Path(which).resolve()
    return None


def _short_text(text: str, limit: int = 1200) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def _describe_verify_failure(stdout: str, stderr: str) -> str:
    try:
        report = json.loads(stdout)
    except (json.JSONDecodeError, ValueError):
        report = None
    if isinstance(report, dict):
        issues = report.get("issues")
        if isinstance(issues, list) and issues:
            return _short_text("; ".join(str(item) for item in issues))
        checks = report.get("checks")
        if isinstance(checks, list):
            failed = [
                str(item.get("id"))
                for item in checks
                if isinstance(item, dict) and item.get("ok") is False
            ]
            if failed:
                return "failed checks: " + ", ".join(failed)
    for candidate in (stderr, stdout):
        if candidate and candidate.strip():
            return _short_text(candidate)
    return "verifier reported failure with no diagnostic output"


def validate_verifier_report(
    report: Any, expected_receipt_id: str, expected_proof_head: str, key_pinned: bool
) -> None:
    if not isinstance(report, dict):
        raise BridgeError("qat verifier returned a non-object JSON verification report")
    if report.get("schema") != VERIFY_REPORT_SCHEMA:
        raise BridgeError(
            f"unexpected qat verification report schema {report.get('schema')!r}"
        )
    if report.get("valid") is not True:
        raise BridgeError("qat verifier report is not valid")
    issues = report.get("issues")
    if issues != []:
        raise BridgeError(f"qat verifier report contains issues: {issues!r}")
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        raise BridgeError("qat verifier report has no checks array")
    for index, check in enumerate(checks):
        if not isinstance(check, dict):
            raise BridgeError(f"qat verifier check[{index}] is not an object")
        if not isinstance(check.get("id"), str) or not check["id"]:
            raise BridgeError(f"qat verifier check[{index}].id is missing")
        if check.get("ok") is not True:
            raise BridgeError(f"qat verifier check {check['id']!r} did not pass")
        if not isinstance(check.get("detail"), str):
            raise BridgeError(f"qat verifier check {check['id']!r} has no string detail")
    if report.get("receipt_id") != expected_receipt_id:
        raise BridgeError(
            "qat verifier report receipt_id does not match the receipt being mapped"
        )
    if report.get("proof_head") != expected_proof_head:
        raise BridgeError(
            "qat verifier report proof_head does not match the bundle proof snapshot head"
        )
    expected_mode = "pinned" if key_pinned else "self-consistent"
    if report.get("key_pinned") is not key_pinned:
        raise BridgeError("qat verifier report key_pinned flag does not match request")
    if report.get("verification_mode") != expected_mode:
        raise BridgeError(
            "qat verifier report verification_mode does not match request "
            f"(expected {expected_mode!r}, got {report.get('verification_mode')!r})"
        )


def run_qat_verifier(
    qat_bin: Path,
    input_path: Path,
    bundle: dict[str, Any],
    public_key: str | None,
) -> dict[str, Any]:
    """Run the existing QAT verifier, fail closed, and return its parsed report."""

    command = [str(qat_bin), "aegis", "verify", "--json"]
    if public_key is not None:
        command.extend(["--public-key", public_key])
    command.append(str(input_path))

    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except OSError as exc:
        raise BridgeError(f"could not execute qat verifier {qat_bin}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BridgeError("qat verifier timed out after 120 seconds") from exc

    if completed.returncode != 0:
        detail = _describe_verify_failure(completed.stdout, completed.stderr)
        raise BridgeError(
            f"qat verifier rejected bundle (exit {completed.returncode}): {detail}"
        )

    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        detail = _short_text(completed.stderr or completed.stdout or "<empty output>")
        raise BridgeError(
            f"qat verifier returned non-JSON output on stdout: {detail}"
        ) from exc

    validate_verifier_report(
        report,
        expected_receipt_id=bundle["receipt"]["id"],
        expected_proof_head=bundle["proof"]["snapshot"]["head"],
        key_pinned=public_key is not None,
    )
    return report


def _verified_summary(report: dict[str, Any]) -> dict[str, Any]:
    checks = report["checks"]
    return {
        "status": "verified",
        "method": "qat aegis verify --json",
        "mode": report["verification_mode"],
        "key_pinned": report["key_pinned"],
        "checks_passed": len(checks),
        "checks_total": len(checks),
        "tamper_check": "passed",
    }


def _structural_summary() -> dict[str, Any]:
    return {
        "status": "structural_only",
        "method": "structural_hash_checks",
        "tamper_check": "not_run",
    }


# ---------------------------------------------------------------------------
# W3C trace context and deterministic identifiers
# ---------------------------------------------------------------------------


def _derive_hex_id(domain: str, receipt_id: str, hex_length: int) -> str:
    seed = f"{domain}\n{receipt_id}".encode("ascii")
    counter = 0
    while True:
        material = seed if counter == 0 else seed + f"\n{counter}".encode("ascii")
        candidate = hashlib.sha256(material).hexdigest()[:hex_length]
        if any(char != "0" for char in candidate):
            return candidate
        counter += 1


def derive_trace_id(receipt_id: str) -> str:
    """Derive a nonzero 128-bit W3C-compatible trace id from the receipt id."""

    return _derive_hex_id("qat-otel/trace-id/v1", receipt_id, 32)


def derive_span_id(receipt_id: str) -> str:
    """Derive a nonzero 64-bit W3C-compatible span id from the receipt id."""

    return _derive_hex_id("qat-otel/span-id/v1", receipt_id, 16)


def parse_traceparent(value: str) -> tuple[str, str, str]:
    """Parse a W3C traceparent v00 value: (trace_id, parent_span_id, flags)."""

    if not isinstance(value, str):
        raise BridgeError("--traceparent must be a string")
    match = _TRACEPARENT_RE.fullmatch(value)
    if match is None:
        raise BridgeError(
            "--traceparent must be a W3C traceparent v00 value "
            "'00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>'"
        )
    trace_id, parent_span_id, flags = match.groups()
    if trace_id == "0" * 32:
        raise BridgeError("--traceparent trace-id must not be all zero")
    if parent_span_id == "0" * 16:
        raise BridgeError("--traceparent parent-id must not be all zero")
    return trace_id, parent_span_id, flags


# ---------------------------------------------------------------------------
# OTLP/JSON-shaped export
# ---------------------------------------------------------------------------


def _string_attr(key: str, value: str) -> dict[str, Any]:
    return {"key": key, "value": {"stringValue": value}}


def _bool_attr(key: str, value: bool) -> dict[str, Any]:
    return {"key": key, "value": {"boolValue": value}}


def _int_attr(key: str, value: int) -> dict[str, Any]:
    # OTLP/JSON encodes int64 values as decimal strings.
    return {"key": key, "value": {"intValue": str(value)}}


def _extract_span_attributes(
    raw: bytes,
    kind: str,
    receipt: dict[str, Any],
    bundle: dict[str, Any] | None,
    verification: dict[str, Any],
    trace_context: str,
) -> list[dict[str, Any]]:
    """Allowlist only structured, QAT-namespaced metadata.

    Free-text actor/program/workspace labels, effect paths, previews, notes,
    stdout/stderr previews, and decision reason strings are never copied.
    """

    raw_digest = hashlib.sha256(raw).hexdigest()
    attributes: list[dict[str, Any]] = [
        _string_attr(
            "qat.aegis.schema",
            BUNDLE_SCHEMA if kind == "bundle" else RECEIPT_SCHEMA,
        ),
        _string_attr("qat.aegis.receipt.schema", receipt["schema"]),
        _string_attr("qat.aegis.receipt.id", receipt["id"]),
        _string_attr("qat.aegis.receipt.digest.sha256", raw_digest),
        _int_attr("qat.aegis.receipt.digest.bytes", len(raw)),
        _string_attr("qat.aegis.policy.digest.sha256", receipt["policy_hash"]),
        _string_attr("qat.aegis.effect.root.sha256", receipt["effect_root"]),
    ]

    if "before_root" in receipt:
        attributes.append(
            _string_attr("qat.aegis.tree.before.root.sha256", receipt["before_root"])
        )
    if "after_root" in receipt:
        attributes.append(
            _string_attr("qat.aegis.tree.after.root.sha256", receipt["after_root"])
        )

    decision = receipt["decision"]
    attributes.append(_string_attr("qat.aegis.decision.outcome", decision["outcome"]))

    commit = receipt.get("commit")
    if isinstance(commit, dict):
        if "status" in commit:
            attributes.append(_string_attr("qat.aegis.commit.status", commit["status"]))
        if "requested" in commit:
            attributes.append(
                _bool_attr("qat.aegis.commit.requested", commit["requested"])
            )
        if "files_written" in commit:
            attributes.append(
                _int_attr("qat.aegis.commit.files_written", commit["files_written"])
            )
        if "files_deleted" in commit:
            attributes.append(
                _int_attr("qat.aegis.commit.files_deleted", commit["files_deleted"])
            )
        if "post_matches_after" in commit:
            attributes.append(
                _bool_attr(
                    "qat.aegis.commit.post_matches_after",
                    commit["post_matches_after"],
                )
            )

    execution = receipt.get("execution")
    if isinstance(execution, dict):
        if "exit_code" in execution and execution["exit_code"] is not None:
            attributes.append(
                _int_attr("qat.aegis.execution.exit_code", execution["exit_code"])
            )
        if "timed_out" in execution:
            attributes.append(
                _bool_attr("qat.aegis.execution.timed_out", execution["timed_out"])
            )
        if "duration_ms" in execution:
            attributes.append(
                _int_attr("qat.aegis.execution.duration_ms", execution["duration_ms"])
            )

    confinement = receipt.get("confinement")
    if isinstance(confinement, dict):
        if "backend" in confinement:
            attributes.append(
                _string_attr("qat.aegis.confinement.backend", confinement["backend"])
            )
        if "enforced" in confinement:
            attributes.append(
                _bool_attr("qat.aegis.confinement.enforced", confinement["enforced"])
            )
        if "denial_reporting" in confinement:
            attributes.append(
                _bool_attr(
                    "qat.aegis.confinement.denial_reporting",
                    confinement["denial_reporting"],
                )
            )

    if "created_at_us" in receipt:
        attributes.append(
            _int_attr("qat.aegis.receipt.created_at_us", receipt["created_at_us"])
        )

    if kind == "bundle" and isinstance(bundle, dict):
        ledger = bundle["ledger"]
        attributes.append(
            _string_attr("qat.aegis.bundle.proof_head", ledger["proof_head"])
        )

    attributes.append(
        _string_attr("qat.aegis.verification.status", verification["status"])
    )
    attributes.append(
        _string_attr("qat.aegis.verification.method", verification["method"])
    )
    if verification["status"] == "verified":
        attributes.append(
            _string_attr("qat.aegis.verification.mode", verification["mode"])
        )
        attributes.append(
            _bool_attr(
                "qat.aegis.verification.key_pinned", verification["key_pinned"]
            )
        )
        attributes.append(
            _int_attr(
                "qat.aegis.verification.checks_passed",
                verification["checks_passed"],
            )
        )
        attributes.append(
            _int_attr(
                "qat.aegis.verification.checks_total",
                verification["checks_total"],
            )
        )
    attributes.append(_string_attr("qat.aegis.tamper.check", verification["tamper_check"]))

    attributes.append(
        _string_attr("qat.aegis.time.trust", "recorder_reported_not_trusted")
    )
    attributes.append(_string_attr("qat.aegis.span.timestamps", "omitted"))
    attributes.append(_string_attr("qat.aegis.trace.context", trace_context))
    return attributes


def _build_export(
    raw: bytes,
    kind: str,
    receipt: dict[str, Any],
    bundle: dict[str, Any] | None,
    verification: dict[str, Any],
    traceparent: str | None,
) -> dict[str, Any]:
    receipt_id = receipt["id"]
    span_id = derive_span_id(receipt_id)
    parent_span_id: str | None = None

    if traceparent is None:
        trace_id = derive_trace_id(receipt_id)
        trace_context = "derived_root"
    else:
        trace_id, parent_span_id, _flags = parse_traceparent(traceparent)
        trace_context = "caller_traceparent"
        if parent_span_id == span_id:
            span_id = _derive_hex_id(
                "qat-otel/span-id/v1/parent-collision", receipt_id, 16
            )

    attributes = _extract_span_attributes(
        raw, kind, receipt, bundle, verification, trace_context
    )

    span: dict[str, Any] = {
        "traceId": trace_id,
        "spanId": span_id,
    }
    if parent_span_id is not None:
        span["parentSpanId"] = parent_span_id
    span["name"] = SPAN_NAME
    span["kind"] = 1  # SPAN_KIND_INTERNAL
    span["attributes"] = attributes
    span["status"] = {"code": 1}  # STATUS_CODE_OK for a successfully validated receipt
    # startTimeUnixNano / endTimeUnixNano are deliberately omitted: the receipt
    # has producer-reported timestamps, not trusted time.

    resource_attributes = [
        _string_attr("qat.aegis.resource.service", "qat-aegis"),
        _string_attr("qat.aegis.bridge.name", "qat-otel"),
        _string_attr("qat.aegis.bridge.version", BRIDGE_VERSION),
        _bool_attr("qat.aegis.bridge.experimental", True),
    ]

    return {
        "resourceSpans": [
            {
                "resource": {"attributes": resource_attributes},
                "scopeSpans": [
                    {
                        "scope": {"name": "qat-otel", "version": BRIDGE_VERSION},
                        "spans": [span],
                    }
                ],
            }
        ]
    }


def render_export(export: dict[str, Any]) -> str:
    return json.dumps(export, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def convert_bytes(
    raw: bytes,
    *,
    input_path: Path | None = None,
    qat_bin: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    require_verify: bool = False,
    traceparent: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], str]:
    """Convert raw JSON bytes to an OTLP/JSON-shaped export and rendered JSON."""

    if traceparent is not None:
        parse_traceparent(traceparent)

    if public_key is not None:
        if not isinstance(public_key, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", public_key
        ):
            raise BridgeError("--public-key must be exactly 64 hex characters")
        public_key = public_key.lower()
        if no_verify:
            raise BridgeError("--public-key cannot be combined with --no-verify")

    if no_verify and require_verify:
        raise BridgeError("--no-verify cannot be combined with --require-verify")

    document = parse_json_bytes(raw)
    kind, receipt, bundle = locate_input(document)
    basic_integrity_checks(document, kind, receipt, bundle)

    if kind == "receipt":
        if public_key is not None:
            raise BridgeError(
                "--public-key requires a complete bundle; a bare receipt cannot be "
                "verified by qat aegis verify"
            )
        if require_verify:
            raise BridgeError(
                "--require-verify requires a complete qat-aegis.bundle/1 input"
            )
        verification = _structural_summary()
    else:
        assert bundle is not None
        if no_verify:
            verification = _structural_summary()
        else:
            verifier = find_qat_bin(qat_bin, repo_root=repo_root)
            if verifier is None:
                if public_key is not None:
                    raise BridgeError(
                        "--public-key requires the external QAT verifier, but no "
                        "local QAT verifier was found (looked for "
                        "target/{debug,release}/qat[.exe] and `qat` on PATH)"
                    )
                if require_verify:
                    raise BridgeError(
                        "no local QAT verifier found (looked for "
                        "target/{debug,release}/qat[.exe] and `qat` on PATH); "
                        "build the verifier, pass --qat-bin PATH, or omit "
                        "--require-verify to emit a structural_only export"
                    )
                verification = _structural_summary()
            else:
                if input_path is None:
                    raise BridgeError(
                        "an input file path is required to run the external QAT verifier"
                    )
                report = run_qat_verifier(
                    verifier, Path(input_path), bundle, public_key=public_key
                )
                verification = _verified_summary(report)

    export = _build_export(
        raw=raw,
        kind=kind,
        receipt=receipt,
        bundle=bundle,
        verification=verification,
        traceparent=traceparent,
    )
    return export, render_export(export)


def convert_file(
    input_path: Path,
    *,
    qat_bin: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    require_verify: bool = False,
    traceparent: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], str]:
    input_path = Path(input_path)
    try:
        input_abs = input_path.resolve()
        raw = input_abs.read_bytes()
    except OSError as exc:
        raise BridgeError(f"could not read receipt {input_path}: {exc}") from exc
    return convert_bytes(
        raw,
        input_path=input_abs,
        qat_bin=qat_bin,
        public_key=public_key,
        no_verify=no_verify,
        require_verify=require_verify,
        traceparent=traceparent,
        repo_root=repo_root,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Experimental bridge: map a QAT Aegis bundle or bare receipt to "
            "a minimal OTLP/JSON-shaped resourceSpans export with QAT-namespaced "
            "correlation attributes. Not conformant OTel GenAI semconv and not "
            "a collector exporter."
        ),
        epilog=(
            "The input digest attribute covers the raw input file bytes. For a "
            "bundle, the existing local `qat aegis verify --json` verifier is "
            "used when available; --no-verify skips it and marks verification "
            "status as structural_only, which is also the status for a bare receipt."
        ),
    )
    parser.add_argument(
        "receipt",
        type=Path,
        help="Path to a QAT Aegis bundle or bare receipt JSON file",
    )
    parser.add_argument(
        "output_pos",
        nargs="?",
        type=Path,
        metavar="OUTPUT",
        help="Optional output path (same as --output); stdout if omitted",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output_opt",
        type=Path,
        metavar="PATH",
        help="Optional output path; stdout if omitted",
    )
    parser.add_argument(
        "--qat-bin",
        metavar="PATH",
        help=(
            "Path or name of the QAT CLI used for verification (default: QAT_BIN, "
            "repo target/{debug,release}/qat[.exe], then qat on PATH)"
        ),
    )
    parser.add_argument(
        "--public-key",
        metavar="HEX",
        help="Pin the expected 64-hex ledger public key when running qat aegis verify",
    )
    parser.add_argument(
        "--traceparent",
        metavar="TRACEPARENT",
        help=(
            "Optional W3C traceparent v00 value. Its trace-id becomes this span's "
            "traceId and its parent-id becomes parentSpanId; the Aegis span id "
            "remains deterministic from the receipt id."
        ),
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help=(
            "Do not run the external QAT verifier; emit verification.status="
            "structural_only after structural and derived-hash checks"
        ),
    )
    parser.add_argument(
        "--require-verify",
        action="store_true",
        help=(
            "Fail if the external QAT verifier is unavailable or the input is a "
            "bare receipt instead of a complete bundle"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"qat-otel {BRIDGE_VERSION}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.output_pos is not None and args.output_opt is not None:
        if args.output_pos.resolve() != args.output_opt.resolve():
            parser.error("output was given twice with different paths")
    output_path: Path | None = args.output_opt or args.output_pos

    try:
        if output_path is not None:
            try:
                if output_path.resolve() == args.receipt.resolve():
                    raise BridgeError(
                        "output path must differ from the input receipt path"
                    )
            except OSError:
                pass

        _export, rendered = convert_file(
            args.receipt,
            qat_bin=args.qat_bin,
            public_key=args.public_key,
            no_verify=args.no_verify,
            require_verify=args.require_verify,
            traceparent=args.traceparent,
        )

        payload = rendered.encode("utf-8")
        if output_path is None:
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        else:
            try:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_bytes(payload)
            except OSError as exc:
                raise BridgeError(
                    f"could not write output {output_path}: {exc}"
                ) from exc
    except BridgeError as exc:
        print(f"aegis_to_otel: error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
