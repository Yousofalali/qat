#!/usr/bin/env python3
"""Map a QAT Aegis evidence bundle to an in-toto Statement v1-shaped JSON document.

This is a local, unsigned, Statement-shaped mapping prototype. It is not an
official in-toto attestation, does not emit a DSSE or Sigstore envelope, and
makes no conformance claim. The QAT verifier is run before a verified mapping
is emitted; malformed JSON or a rejected bundle exits nonzero.

Python 3 standard library only. The optional external verifier is the existing
QAT CLI (`qat aegis verify --json`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable, Sequence

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://qat.steadywrk.app/attestation/aegis-receipt/v1"
PREDICATE_SCHEMA = "qat.aegis-receipt-predicate.v1"
BUNDLE_SCHEMA = "qat-aegis.bundle/1"
RECEIPT_SCHEMA = "qat-aegis.receipt/1"
VERIFY_REPORT_SCHEMA = "qat-aegis-verify-report/1"

REPO_ROOT = Path(__file__).resolve().parents[2]

BASIC_CHECKS = [
    "bundle-schema",
    "receipt-schema",
    "structure",
    "receipt-id",
    "policy-hash",
    "effect-root",
    "tree-roots",
    "ledger-anchor-consistency",
]

POLICY_FIELDS = (
    "schema",
    "id",
    "allow_write",
    "deny_write",
    "allow_delete",
    "max_files_changed",
    "max_bytes_changed",
    "allow_process_create",
    "capture_previews",
    "preview_bytes",
    "copy_excludes",
    "max_workspace_files",
    "max_workspace_bytes",
    "commit_only_on_success",
)

# Structured confinement fields only. Free-text `notes` are deliberately
# excluded because they can embed local workstation paths or user names.
CONFINEMENT_FIELDS = (
    "backend",
    "enforced",
    "policy_id",
    "denial_reporting",
    "report_schema",
    "landlock_abi",
    "seccomp",
    "bpf_lsm",
    "cgroup",
    "appcontainer_sid",
)

EXECUTION_FIELDS = (
    "exit_code",
    "timed_out",
    "duration_ms",
    "stdout_sha256",
    "stderr_sha256",
    "stdout_bytes",
    "stderr_bytes",
    "sandbox_denials",
)

COMMIT_FIELDS = (
    "requested",
    "status",
    "files_written",
    "files_deleted",
    "post_root",
    "post_matches_after",
    "error",
)

AUTHORIZATION_FIELDS = (
    "schema",
    "kind",
    "algorithm",
    "digest",
    "action_id",
    "issuer",
)

ATTESTATION_FIELDS = (
    "schema",
    "evidence_format",
    "evidence_sha256",
    "alg",
    "key_fingerprint",
    "evaluated_at_unix_secs",
    "appraiser_version",
)

APPRAISAL_FIELDS = (
    "schema",
    "algorithm",
    "key_fingerprint",
    "signature_valid",
    "nonce_matches",
    "measurement_matches",
    "subject_digest_matches",
    "time_valid",
    "debug_disabled",
    "evaluated_at_unix_secs",
    "clock_skew_secs",
    "require_secure",
    "verdict",
    "issues",
    "evidence_sha256",
)

APPRAISED_FLAGS = (
    "signature_valid",
    "nonce_matches",
    "measurement_matches",
    "subject_digest_matches",
    "time_valid",
    "debug_disabled",
)


class BridgeError(Exception):
    """Expected conversion, validation, or verification failure."""


# ---------------------------------------------------------------------------
# Parsing and nested bundle location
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


def _pointer_escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _is_bundle_candidate(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("schema") == BUNDLE_SCHEMA
        and isinstance(value.get("receipt"), dict)
    )


def _find_bundle_candidates(
    node: Any, pointer: str, found: list[tuple[str, dict[str, Any]]]
) -> None:
    if _is_bundle_candidate(node):
        found.append((pointer, node))
        return
    if isinstance(node, dict):
        for key in sorted(node):
            _find_bundle_candidates(
                node[key], pointer + "/" + _pointer_escape(key), found
            )
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _find_bundle_candidates(item, pointer + f"/{index}", found)


def locate_bundle(document: Any) -> tuple[str, dict[str, Any]]:
    """Locate exactly one embedded Aegis bundle, preferring a top-level bundle.

    The search descends through wrapper objects and arrays and stops at a
    candidate, so an outer bundle is not confused with copies inside its proof.
    A wrapper may hold unrelated sibling metadata; the raw-input digest still
    commits those bytes. Multiple candidates are rejected as ambiguous.
    """

    found: list[tuple[str, dict[str, Any]]] = []
    _find_bundle_candidates(document, "", found)
    if not found:
        hint = ""
        if isinstance(document, dict) and "schema" in document:
            hint = f"; top-level schema is {document.get('schema')!r}"
        raise BridgeError(
            "no Aegis bundle with schema "
            f"{BUNDLE_SCHEMA!r} and a receipt object was found{hint}"
        )
    if len(found) > 1:
        pointers = ", ".join(pointer or "<root>" for pointer, _ in found)
        raise BridgeError(
            f"multiple Aegis bundles found at JSON pointers: {pointers}; refusing ambiguous input"
        )
    return found[0]


# ---------------------------------------------------------------------------
# Basic receipt-integrity checks (mirrors the documented Aegis derivations)
# ---------------------------------------------------------------------------


def canonical_json(value: Any) -> str:
    """Compact canonical JSON used by QAT's domain-separated SHA-256 values."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_prefixed(domain: str, canonical: str) -> str:
    payload = domain.encode("utf-8") + b"\n" + canonical.encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _integrity_fail(check: str, message: str) -> None:
    raise BridgeError(f"integrity check failed ({check}): {message}")


def _require_mapping(parent: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        _integrity_fail("structure", f"{label} must be a JSON object")
    return value


def _require_nonempty_string(
    parent: dict[str, Any], key: str, label: str
) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        _integrity_fail("structure", f"{label} must be a non-empty string")
    return value


def basic_integrity_checks(bundle: dict[str, Any]) -> list[str]:
    """Fail closed on structural, schema, or derived-hash inconsistencies.

    These checks mirror the deterministic derivations documented for Aegis v0:
    receipt id, policy hash, effect root and before/after tree roots, plus key
    and proof-head consistency. Full Sijill signature verification, tree-diff
    recomputation, policy re-evaluation and commit consistency are done by the
    QAT verifier when verification runs.
    """

    if bundle.get("schema") != BUNDLE_SCHEMA:
        _integrity_fail(
            "bundle-schema",
            f"expected {BUNDLE_SCHEMA!r}, found {bundle.get('schema')!r}",
        )

    receipt = _require_mapping(bundle, "receipt", "bundle.receipt")
    if receipt.get("schema") != RECEIPT_SCHEMA:
        _integrity_fail(
            "receipt-schema",
            f"expected {RECEIPT_SCHEMA!r}, found {receipt.get('schema')!r}",
        )

    # Structural requirements for a complete, verifiable bundle.
    for key in ("tree_before", "tree_after", "proof", "ledger"):
        _require_mapping(bundle, key, f"bundle.{key}")
    for key in (
        "operation",
        "workspace",
        "policy",
        "confinement",
        "execution",
        "decision",
        "commit",
    ):
        _require_mapping(receipt, key, f"receipt.{key}")
    if not isinstance(receipt.get("effects"), list):
        _integrity_fail("structure", "receipt.effects must be a JSON array")
    for index, effect in enumerate(receipt["effects"]):
        if not isinstance(effect, dict):
            _integrity_fail("structure", f"receipt.effects[{index}] must be a JSON object")

    for key in ("id", "before_root", "after_root", "policy_hash", "effect_root"):
        _require_nonempty_string(receipt, key, f"receipt.{key}")

    proof = bundle["proof"]
    snapshot = _require_mapping(proof, "snapshot", "bundle.proof.snapshot")
    _require_nonempty_string(proof, "ledger_public_key", "bundle.proof.ledger_public_key")
    _require_nonempty_string(snapshot, "head", "bundle.proof.snapshot.head")

    ledger = bundle["ledger"]
    for key in (
        "public_key",
        "transaction_node_id",
        "decision_node_id",
        "proof_head",
    ):
        _require_nonempty_string(ledger, key, f"bundle.ledger.{key}")
    effect_node_ids = ledger.get("effect_node_ids")
    if not isinstance(effect_node_ids, list) or not all(
        isinstance(item, str) for item in effect_node_ids
    ):
        _integrity_fail(
            "structure", "bundle.ledger.effect_node_ids must be an array of strings"
        )

    for optional_key in ("authorization", "attestation"):
        if optional_key in receipt and receipt[optional_key] is not None:
            if not isinstance(receipt[optional_key], dict):
                _integrity_fail(
                    "structure", f"receipt.{optional_key} must be a JSON object or null"
                )

    # Receipt id: recompute over the receipt without its id field.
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
            f"receipt.policy_hash is {receipt['policy_hash']!r}, recomputed value is {computed_policy_hash!r}",
        )

    computed_effect_root = sha256_prefixed(
        "qat-aegis/effects/v1", canonical_json(receipt["effects"])
    )
    if computed_effect_root != receipt["effect_root"]:
        _integrity_fail(
            "effect-root",
            f"receipt.effect_root is {receipt['effect_root']!r}, recomputed value is {computed_effect_root!r}",
        )

    computed_before_root = sha256_prefixed(
        "qat-aegis/tree/v1", canonical_json(bundle["tree_before"])
    )
    computed_after_root = sha256_prefixed(
        "qat-aegis/tree/v1", canonical_json(bundle["tree_after"])
    )
    if computed_before_root != receipt["before_root"]:
        _integrity_fail(
            "tree-roots",
            f"receipt.before_root is {receipt['before_root']!r}, recomputed value is {computed_before_root!r}",
        )
    if computed_after_root != receipt["after_root"]:
        _integrity_fail(
            "tree-roots",
            f"receipt.after_root is {receipt['after_root']!r}, recomputed value is {computed_after_root!r}",
        )

    if ledger["public_key"] != proof["ledger_public_key"]:
        _integrity_fail(
            "ledger-anchor-consistency",
            "bundle.ledger.public_key does not match bundle.proof.ledger_public_key",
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

    return list(BASIC_CHECKS)


# ---------------------------------------------------------------------------
# Local QAT verifier integration
# ---------------------------------------------------------------------------


def _resolve_executable(value: str) -> Path | None:
    path = Path(value).expanduser()
    if path.is_file():
        return path.resolve()
    which = shutil.which(value)
    if which:
        return Path(which).resolve()
    return None


def find_qat_bin(explicit: str | None = None, repo_root: Path = REPO_ROOT) -> Path:
    """Resolve the local QAT verifier; explicit/environment values are strict."""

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

    raise BridgeError(
        "no local QAT verifier found (looked for target/{debug,release}/qat[.exe] "
        "and `qat` on PATH). Build the existing verifier, pass --qat-bin PATH, "
        "or explicitly pass --no-verify to emit a statement marked verification.status=not_run"
    )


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
    pointer: str,
    public_key: str | None,
) -> dict[str, Any]:
    """Run the existing QAT verifier, fail closed, and return its parsed report.

    A top-level bundle is verified from the original input file. A nested bundle
    is extracted to a private temporary file (never persisted) and verified with
    the same `qat aegis verify --json` command.
    """

    with tempfile.TemporaryDirectory(prefix="qat-intoto-") as temp_dir:
        if pointer == "":
            verify_target = input_path
        else:
            verify_target = Path(temp_dir) / "extracted.aegis.json"
            extracted_text = json.dumps(bundle, ensure_ascii=False, separators=(",", ":"))
            verify_target.write_bytes((extracted_text + "\n").encode("utf-8"))

        command = [str(qat_bin), "aegis", "verify", "--json"]
        if public_key is not None:
            command.extend(["--public-key", public_key])
        command.append(str(verify_target))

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


def _verified_summary(report: dict[str, Any], basic_checks: list[str]) -> dict[str, Any]:
    return {
        "status": "verified",
        "method": "qat aegis verify --json",
        "report_schema": report["schema"],
        "valid": report["valid"],
        "verification_mode": report["verification_mode"],
        "key_pinned": report["key_pinned"],
        "basic_checks": basic_checks,
        "checks": [
            {"id": check["id"], "ok": check["ok"], "detail": check["detail"]}
            for check in report["checks"]
        ],
    }


def _skipped_summary(basic_checks: list[str]) -> dict[str, Any]:
    return {
        "status": "not_run",
        "method": "structural_checks_only",
        "basic_checks": basic_checks,
    }


# ---------------------------------------------------------------------------
# Predicate extraction (only fields actually present are copied)
# ---------------------------------------------------------------------------


def _pick(source: dict[str, Any], keys: Iterable[str]) -> dict[str, Any]:
    return {key: source[key] for key in keys if key in source}


def _require_mapping_for_extract(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _integrity_fail("structure", f"{label} must be a JSON object")
    return value


def _extract_digest_ref(value: Any) -> Any:
    # A missing or explicit null `before`/`after` side is meaningful and kept.
    if isinstance(value, dict):
        return _pick(value, ("sha256", "blake3", "bytes"))
    return value


def _extract_effect(effect: Any, index: int) -> dict[str, Any]:
    if not isinstance(effect, dict):
        _integrity_fail("structure", f"receipt.effects[{index}] must be a JSON object")
    # Previews are signed display hints and are deliberately not copied.
    result = _pick(
        effect,
        ("kind", "path", "before", "after", "bytes_changed", "allowed", "reasons"),
    )
    for side in ("before", "after"):
        if side in result:
            result[side] = _extract_digest_ref(result[side])
    return result


def _extract_attestation(attestation: dict[str, Any]) -> dict[str, Any]:
    # The raw token (`evidence_base64`) and claims are deliberately omitted.
    result = _pick(attestation, ATTESTATION_FIELDS)
    appraisal = attestation.get("appraisal")
    if isinstance(appraisal, dict):
        result["appraisal"] = _pick(appraisal, APPRAISAL_FIELDS)
    appraised = attestation.get("appraised")
    if isinstance(appraised, dict):
        result["appraised"] = _pick(appraised, APPRAISED_FLAGS)
    if "appraisal_digest" in attestation:
        result["appraisal_digest"] = attestation["appraisal_digest"]
    return result


def extract_receipt(receipt: dict[str, Any], bundle: dict[str, Any]) -> dict[str, Any]:
    """Extract verified receipt fields; never synthesize fields absent in input."""

    if not isinstance(receipt, dict):
        _integrity_fail("structure", "receipt must be a JSON object")

    result: dict[str, Any] = {}
    for key in ("schema", "id", "created_at_us", "actor"):
        if key in receipt:
            result[key] = receipt[key]

    operation = _require_mapping_for_extract(receipt.get("operation"), "receipt.operation")
    result["operation"] = _pick(operation, ("program", "argv_sha256", "argv_count"))

    workspace = _require_mapping_for_extract(receipt.get("workspace"), "receipt.workspace")
    result["workspace"] = _pick(workspace, ("label", "path_sha256"))

    policy = _require_mapping_for_extract(receipt.get("policy"), "receipt.policy")
    result["policy"] = _pick(policy, POLICY_FIELDS)

    if "policy_hash" in receipt:
        result["policy_hash"] = receipt["policy_hash"]

    confinement = _require_mapping_for_extract(
        receipt.get("confinement"), "receipt.confinement"
    )
    result["confinement"] = _pick(confinement, CONFINEMENT_FIELDS)

    for key in ("before_root", "after_root"):
        if key in receipt:
            result[key] = receipt[key]

    effects = receipt.get("effects")
    if not isinstance(effects, list):
        _integrity_fail("structure", "receipt.effects must be a JSON array")
    result["effects"] = [
        _extract_effect(effect, index) for index, effect in enumerate(effects)
    ]

    if "effect_root" in receipt:
        result["effect_root"] = receipt["effect_root"]

    execution = _require_mapping_for_extract(
        receipt.get("execution"), "receipt.execution"
    )
    # stdout_preview / stderr_preview are deliberately omitted.
    result["execution"] = _pick(execution, EXECUTION_FIELDS)

    decision = _require_mapping_for_extract(receipt.get("decision"), "receipt.decision")
    result["decision"] = _pick(decision, ("outcome", "reasons"))

    commit = _require_mapping_for_extract(receipt.get("commit"), "receipt.commit")
    result["commit"] = _pick(commit, COMMIT_FIELDS)

    authorization = receipt.get("authorization")
    if isinstance(authorization, dict):
        result["authorization"] = _pick(authorization, AUTHORIZATION_FIELDS)

    attestation = receipt.get("attestation")
    if isinstance(attestation, dict):
        result["attestation"] = _extract_attestation(attestation)

    return result


def extract_bundle_anchors(bundle: dict[str, Any]) -> dict[str, Any]:
    proof = _require_mapping_for_extract(bundle.get("proof"), "bundle.proof")
    ledger = _require_mapping_for_extract(bundle.get("ledger"), "bundle.ledger")
    snapshot = proof.get("snapshot")

    proof_out: dict[str, Any] = {}
    for key in ("format", "issued_at_us", "ledger_public_key"):
        if key in proof:
            proof_out[key] = proof[key]
    if isinstance(snapshot, dict) and "head" in snapshot:
        proof_out["snapshot_head"] = snapshot["head"]
    if "bundle_hash" in proof:
        proof_out["bundle_hash"] = proof["bundle_hash"]

    ledger_out = _pick(
        ledger,
        (
            "public_key",
            "transaction_node_id",
            "decision_node_id",
            "effect_node_ids",
            "proof_head",
        ),
    )
    return {"proof": proof_out, "ledger": ledger_out}


def build_evidence_boundary(
    receipt: dict[str, Any], verification: dict[str, Any]
) -> dict[str, Any]:
    limitations = [
        (
            "This is a Statement-shaped JSON mapping, NOT an official in-toto "
            "attestation; it has not been validated with upstream in-toto, SLSA, "
            "or Sigstore tooling, and no conformance or upstream interoperability "
            "is claimed."
        ),
        (
            "The statement is unsigned: it contains no DSSE envelope, Sigstore "
            "bundle, Rekor/transparency-log entry, or trusted timestamp. Signing "
            "is a separate step."
        ),
        (
            "The verifier trusts the recorder: a compromised host or recorder can "
            "produce self-consistent evidence that does not reflect actual effects. "
            "Sandbox confinement is reported by the sandbox, not hardware-attested."
        ),
        (
            "Aegis v0 covers file-content effects only. File metadata, alternate "
            "data streams, network, process, messages, payments, and computer-use "
            "effects are outside the covered effect set; previews and raw "
            "stdout/stderr are omitted from this predicate."
        ),
        (
            "Timestamps such as created_at_us are producer-reported receipt fields, "
            "not trusted time."
        ),
    ]

    status = verification.get("status")
    if status == "verified":
        if verification.get("key_pinned") is True:
            limitations.append(
                "Verification used the caller-supplied ledger public-key pin; this "
                "checks possession of the pinned key, not the real-world identity "
                "or honesty of the signer."
            )
        else:
            limitations.append(
                "Verification is self-consistent only (no out-of-band public-key "
                "pin): the ledger signature was checked against the public key "
                "embedded in the bundle; signer identity and external witnessing "
                "are not established."
            )
    else:
        limitations.append(
            "External QAT verification was skipped (--no-verify): ledger "
            "signatures, tree diff, policy verdict, effect-node bindings, and "
            "commit consistency were NOT checked; only structural and "
            "hash-consistency checks ran."
        )

    if isinstance(receipt.get("authorization"), dict):
        limitations.append(
            "The optional authorization field is a hash commitment only (the raw "
            "token or passport is not in the receipt); Aegis and this bridge did "
            "not validate token/passport signatures, issuer, audience, expiry, "
            "revocation, or proof-of-possession."
        )
    if isinstance(receipt.get("attestation"), dict):
        limitations.append(
            "The optional attestation field is an appraised EAT/CWT software "
            "binding recorded by Aegis; it is not evidence of hardware-backed "
            "attestation, a vendor endorsement chain, or trusted time."
        )

    return {
        "summary": (
            "Statement-shaped mapping of a QAT Aegis effect bundle. It is NOT an "
            "official in-toto attestation, is unsigned (no DSSE/Sigstore), and "
            "makes no conformance claim."
        ),
        "limitations": limitations,
    }


def build_statement(
    raw: bytes,
    bundle: dict[str, Any],
    pointer: str,
    subject_name: str,
    verification: dict[str, Any],
) -> dict[str, Any]:
    if not subject_name or not subject_name.strip():
        raise BridgeError("subject name must be a non-empty string")
    receipt = _require_mapping_for_extract(bundle.get("receipt"), "bundle.receipt")
    raw_digest = hashlib.sha256(raw).hexdigest()

    predicate = {
        "schema": PREDICATE_SCHEMA,
        "receipt_digest": {"sha256": raw_digest},
        "receipt_size": len(raw),
        "extraction": {
            "bundle_schema": bundle["schema"],
            "json_pointer": pointer,
            "nested": pointer != "",
        },
        "receipt": extract_receipt(receipt, bundle),
        "bundle": extract_bundle_anchors(bundle),
        "verification": verification,
        "evidence_boundary": build_evidence_boundary(receipt, verification),
    }

    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": subject_name, "digest": {"sha256": raw_digest}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def render_statement(statement: dict[str, Any]) -> str:
    return (
        json.dumps(statement, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    )


def convert_file(
    input_path: Path,
    *,
    qat_bin: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    subject_name: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], str]:
    input_path = Path(input_path)
    try:
        input_abs = input_path.resolve()
        raw = input_abs.read_bytes()
    except OSError as exc:
        raise BridgeError(f"could not read receipt {input_path}: {exc}") from exc

    document = parse_json_bytes(raw)
    pointer, bundle = locate_bundle(document)
    basic_checks = basic_integrity_checks(bundle)

    if no_verify:
        if public_key is not None:
            raise BridgeError("--public-key cannot be combined with --no-verify")
        verification = _skipped_summary(basic_checks)
    else:
        verifier = find_qat_bin(qat_bin, repo_root=repo_root)
        report = run_qat_verifier(
            verifier, input_abs, bundle, pointer, public_key=public_key
        )
        verification = _verified_summary(report, basic_checks)

    name = subject_name if subject_name is not None else input_path.name
    statement = build_statement(
        raw=raw,
        bundle=bundle,
        pointer=pointer,
        subject_name=name,
        verification=verification,
    )
    return statement, render_statement(statement)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Map a QAT Aegis evidence bundle to an in-toto Statement v1-shaped "
            "JSON document (local, unsigned prototype; no conformance claim)."
        ),
        epilog=(
            "By default the existing local `qat aegis verify --json` verifier must "
            "accept the bundle before any output is emitted. A bundle nested in a "
            "wrapper object/array is located by schema and verified via a temporary "
            "extracted copy. The subject and receipt digest cover the raw input bytes."
        ),
    )
    parser.add_argument("receipt", type=Path, help="Path to a QAT Aegis JSON bundle")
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
        "--subject-name",
        metavar="NAME",
        help="Override the in-toto subject name (default: input file basename)",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help=(
            "Skip the external QAT verifier; emit verification.status=not_run "
            "after structural/hash checks only (explicit, non-default downgrade)"
        ),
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

        _statement, rendered = convert_file(
            args.receipt,
            qat_bin=args.qat_bin,
            public_key=args.public_key,
            no_verify=args.no_verify,
            subject_name=args.subject_name,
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
        print(f"aegis_to_intoto: error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
