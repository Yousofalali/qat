#!/usr/bin/env python3
"""Experimental QAT Aegis -> unsigned COSE_Sign1-shaped hash envelope.

This tool maps a top-level QAT Aegis bundle (``qat-aegis.bundle/1``) or a
bare receipt (``qat-aegis.receipt/1``) to a deterministic, explicitly
non-conformant COSE_Sign1-shaped / SCITT Signed Statement-shaped artifact.

The artifact is an UNSIGNED commitment envelope:

* outer CBOR tag 18 around ``[protected, unprotected, payload, signature]``;
* protected header: CWT Claims (label 15), payload-hash-alg 258 = -16
  (SHA-256), preimage content type 259, and QAT non-conformance labels;
* payload: the 32-byte SHA-256 digest of the canonical JSON serialization of
  the Aegis receipt object;
* signature: an empty byte string (there is NO signature);
* unprotected header: SHA-256 of the COSE Sig_structure bytes as an unkeyed
  integrity commitment, not an issuer signature.

There is no signing algorithm header, issuer key identifier, X.509 chain,
transparency receipt, transparency service registration, or trusted time.
This is NOT an official SCITT statement, NOT an RFC 9943 / RFC 9597 /
RFC 9995 conformant COSE object, and NOT evidence of issuer authenticity.

Python 3 standard library only. The optional external verifier is the local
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

BUNDLE_SCHEMA = "qat-aegis.bundle/1"
RECEIPT_SCHEMA = "qat-aegis.receipt/1"
QAT_VERIFY_REPORT_SCHEMA = "qat-aegis-verify-report/1"
SCITT_VERIFY_REPORT_SCHEMA = "qat-scitt-verify-report/1"

BRIDGE_VERSION = "0.1.0"

PROFILE = "qat-scitt-experimental-unsigned-hash-envelope/v1"
PROFILE_MEDIA_TYPE = "application/vnd.qat.aegis-hash-envelope+cbor"
RECEIPT_PREIMAGE_CONTENT_TYPE = "application/vnd.qat.aegis-receipt+json"
CLAIMS_SCHEMA = "qat.aegis-scitt-claims/v1"
NON_CONFORMANCE_STATUS = "non_conformant_experimental_unsigned_commitment"
UNSIGNED_DOCUMENT_KIND = "unsigned_cose_sign1_shaped_hash_envelope"
SIGNATURE_STATE = "empty_bstr_no_signature"
UNSIGNED_ISSUER_LABEL = "urn:qat:aegis:unsigned-commitment:v1"
VERIFY_REPORT_SCOPE = (
    "unsigned_envelope_commitment_and_source_consistency_not_signature_verification"
)

CONFORMANCE_GAPS = (
    "no_issuer_signature",
    "no_cose_algorithm_header",
    "no_issuer_key_identifier",
    "no_transparency_receipt",
    "no_trusted_time",
    "unregistered_profile_media_type",
)

STATUS_SELF_CONSISTENT = "self_consistent_local_verifier"
STATUS_PINNED = "pinned_local_verifier"
STATUS_STRUCTURAL_ONLY = "structural_only"
STATUS_NOT_RUN = "not_run"

MODE_SELF_CONSISTENT = "self-consistent"
MODE_PINNED = "pinned"
MODE_STRUCTURAL_ONLY = "structural-only"
MODE_NOT_RUN = "not-run"

SCOPE_LOCAL = "local_verifier_report_not_independent_audit"
SCOPE_STRUCTURAL = (
    "python_structural_preflight_only_not_cryptographic_verification"
)
SCOPE_NOT_RUN = "python_structural_preflight_only_not_verified"

STATUS_LABELS = {
    STATUS_PINNED: (MODE_PINNED, SCOPE_LOCAL),
    STATUS_SELF_CONSISTENT: (MODE_SELF_CONSISTENT, SCOPE_LOCAL),
    STATUS_STRUCTURAL_ONLY: (MODE_STRUCTURAL_ONLY, SCOPE_STRUCTURAL),
    STATUS_NOT_RUN: (MODE_NOT_RUN, SCOPE_NOT_RUN),
}

# COSE / CWT labels used by this profile.
COSE_HEADER_ALG = 1
COSE_HEADER_CONTENT_TYPE = 3
COSE_HEADER_CWT_CLAIMS = 15
COSE_HEADER_PAYLOAD_HASH_ALG = 258
COSE_HEADER_PREIMAGE_CONTENT_TYPE = 259
COSE_ALG_SHA256 = -16
CWT_ISS = 1
CWT_SUB = 2
COSE_SIGN1_TAG = 18

MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024
MAX_CBOR_DEPTH = 24

REPO_ROOT = Path(__file__).resolve().parents[2]

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")

# Exact check IDs emitted by QAT 3.0.0 ``qat aegis verify --json`` for a base
# bundle. Optional authorization/attestation checks are appended only when
# the receipt carries those bindings.
QAT_MANDATORY_VERIFY_CHECKS = (
    "proof",
    "ledger-public-key",
    "schemas",
    "receipt-id",
    "tree-roots",
    "effect-diff",
    "policy-hash",
    "policy-verdict",
    "effect-root",
    "effect-nodes",
    "transaction-node",
    "decision-node",
    "ledger-anchors",
    "commit-consistency",
)


class BridgeError(Exception):
    """Expected conversion, validation, or verification failure."""


# ---------------------------------------------------------------------------
# Deterministic CBOR subset (RFC 8949 section 4.2.1 style)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CBORTag:
    tag: int
    value: Any


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _cbor_head(major: int, value: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise BridgeError("CBOR integer/length out of range")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    return bytes([prefix | 27]) + value.to_bytes(8, "big")


def _cbor_encode(value: Any, depth: int = 0) -> bytes:
    if depth > MAX_CBOR_DEPTH:
        raise BridgeError("CBOR nesting depth limit exceeded")
    if isinstance(value, CBORTag):
        if not _is_int(value.tag) or value.tag < 0:
            raise BridgeError("CBOR tag must be a non-negative integer")
        return _cbor_head(6, value.tag) + _cbor_encode(value.value, depth + 1)
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if _is_int(value):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise BridgeError(
                "CBOR text string contains an unpaired Unicode surrogate"
            ) from exc
        return _cbor_head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(
            _cbor_encode(item, depth + 1) for item in value
        )
    if isinstance(value, dict):
        encoded_pairs: list[tuple[bytes, bytes]] = []
        for key, item in value.items():
            if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
                raise BridgeError(
                    "CBOR map keys must be integers, text strings, or byte strings"
                )
            encoded_key = _cbor_encode(key, depth + 1)
            encoded_value = _cbor_encode(item, depth + 1)
            encoded_pairs.append((encoded_key, encoded_value))
        encoded_pairs.sort(key=lambda pair: pair[0])
        previous: bytes | None = None
        for encoded_key, _ in encoded_pairs:
            if previous == encoded_key:
                raise BridgeError("CBOR map contains a duplicate encoded key")
            previous = encoded_key
        body = b"".join(key + item for key, item in encoded_pairs)
        return _cbor_head(5, len(encoded_pairs)) + body
    raise BridgeError(
        "unsupported CBOR value type "
        f"{type(value).__name__}; only deterministic subset types are allowed"
    )


def cbor_encode(value: Any) -> bytes:
    """Encode a value with definite lengths, minimal integers and sorted keys."""

    return _cbor_encode(value)


class _CBORDecoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def _take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise BridgeError("malformed CBOR: unexpected end of input")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def _argument(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            value = self._take(1)[0]
            if value < 24:
                raise BridgeError("malformed CBOR: non-minimal additional info")
            return value
        if ai == 25:
            value = int.from_bytes(self._take(2), "big")
            if value <= 0xFF:
                raise BridgeError("malformed CBOR: non-minimal two-byte argument")
            return value
        if ai == 26:
            value = int.from_bytes(self._take(4), "big")
            if value <= 0xFFFF:
                raise BridgeError("malformed CBOR: non-minimal four-byte argument")
            return value
        if ai == 27:
            value = int.from_bytes(self._take(8), "big")
            if value <= 0xFFFFFFFF:
                raise BridgeError("malformed CBOR: non-minimal eight-byte argument")
            return value
        if ai in (28, 29, 30):
            raise BridgeError("malformed CBOR: reserved additional info")
        raise BridgeError(
            "malformed CBOR: indefinite-length items and indefinite maps are "
            "not allowed in the deterministic subset"
        )

    def decode_value(self, depth: int = 0) -> Any:
        if depth > MAX_CBOR_DEPTH:
            raise BridgeError("malformed CBOR: nesting depth limit exceeded")
        initial = self._take(1)[0]
        major = initial >> 5
        ai = initial & 0x1F

        if major in (0, 1):
            number = self._argument(ai)
            return number if major == 0 else -1 - number

        if major in (2, 3):
            length = self._argument(ai)
            raw = self._take(length)
            if major == 2:
                return raw
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise BridgeError("malformed CBOR: invalid UTF-8 text string") from exc

        if major == 4:
            length = self._argument(ai)
            return [self.decode_value(depth + 1) for _ in range(length)]

        if major == 5:
            length = self._argument(ai)
            result: dict[Any, Any] = {}
            previous_key_raw: bytes | None = None
            for _ in range(length):
                key_start = self.pos
                key = self.decode_value(depth + 1)
                key_raw = self.data[key_start : self.pos]
                if previous_key_raw is not None and key_raw <= previous_key_raw:
                    raise BridgeError(
                        "malformed CBOR: map keys are not in deterministic "
                        "bytewise order or contain duplicates"
                    )
                previous_key_raw = key_raw
                if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
                    raise BridgeError(
                        "malformed CBOR: map keys in this profile must be "
                        "integers or text/byte strings"
                    )
                if key in result:
                    raise BridgeError("malformed CBOR: duplicate map key")
                result[key] = self.decode_value(depth + 1)
            return result

        if major == 6:
            tag = self._argument(ai)
            return CBORTag(tag, self.decode_value(depth + 1))

        # major == 7: only false/true/null are in the supported subset.
        if ai == 20:
            return False
        if ai == 21:
            return True
        if ai == 22:
            return None
        raise BridgeError(
            "malformed CBOR: unsupported simple value, float, break, or "
            "indefinite marker"
        )


def cbor_decode(raw: bytes, *, max_bytes: int = MAX_ARTIFACT_BYTES) -> Any:
    """Decode strict deterministic-subset CBOR and reject trailing bytes."""

    if not isinstance(raw, (bytes, bytearray)):
        raise BridgeError("CBOR input must be bytes")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise BridgeError(f"CBOR input exceeds {max_bytes} byte limit")
    if not data:
        raise BridgeError("malformed CBOR: empty input")
    decoder = _CBORDecoder(data)
    value = decoder.decode_value()
    if decoder.pos != len(data):
        raise BridgeError("malformed CBOR: trailing bytes after data item")
    return value


# ---------------------------------------------------------------------------
# Strict JSON parsing and QAT canonical JSON hashing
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


def parse_json_bytes(raw: bytes, *, max_bytes: int = MAX_SOURCE_BYTES) -> Any:
    """Decode UTF-8 and parse strict JSON (no NaN/Infinity, no duplicate keys)."""

    if not isinstance(raw, (bytes, bytearray)):
        raise BridgeError("source input must be bytes")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise BridgeError(f"source input exceeds {max_bytes} byte limit")
    if not data:
        raise BridgeError("malformed JSON: input is empty")
    try:
        text = data.decode("utf-8-sig")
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

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _utf8_bytes(text: str, label: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BridgeError(f"{label} contains an unpaired Unicode surrogate") from exc


def sha256_prefixed(domain: str, canonical: str) -> str:
    payload = _utf8_bytes(domain, "domain") + b"\n" + _utf8_bytes(
        canonical, "canonical JSON"
    )
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Structural and derived-hash checks
# ---------------------------------------------------------------------------


def _integrity_fail(check: str, message: str) -> None:
    raise BridgeError(f"integrity check failed ({check}): {message}")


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
    """Validate structure and the fields this bridge exports or hashes."""

    if receipt.get("schema") != RECEIPT_SCHEMA:
        _integrity_fail("receipt-schema", f"expected {RECEIPT_SCHEMA!r}")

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
    """Fail closed on structural, schema, or derived-hash inconsistencies."""

    if kind == "bundle":
        if bundle is None or bundle.get("schema") != BUNDLE_SCHEMA:
            _integrity_fail("bundle-schema", f"expected {BUNDLE_SCHEMA!r}")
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
        _integrity_fail("receipt-id", "receipt.id does not match recomputed value")

    computed_policy_hash = sha256_prefixed(
        "qat-aegis/policy/v1", canonical_json(receipt["policy"])
    )
    if computed_policy_hash != receipt["policy_hash"]:
        _integrity_fail("policy-hash", "receipt.policy_hash does not match recomputed value")

    computed_effect_root = sha256_prefixed(
        "qat-aegis/effects/v1", canonical_json(receipt["effects"])
    )
    if computed_effect_root != receipt["effect_root"]:
        _integrity_fail("effect-root", "receipt.effect_root does not match recomputed value")

    if kind == "bundle":
        assert bundle is not None
        computed_before_root = sha256_prefixed(
            "qat-aegis/tree/v1", canonical_json(bundle["tree_before"])
        )
        computed_after_root = sha256_prefixed(
            "qat-aegis/tree/v1", canonical_json(bundle["tree_after"])
        )
        if computed_before_root != receipt.get("before_root"):
            _integrity_fail(
                "tree-roots", "receipt.before_root does not match recomputed value"
            )
        if computed_after_root != receipt.get("after_root"):
            _integrity_fail(
                "tree-roots", "receipt.after_root does not match recomputed value"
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

    return checks


# ---------------------------------------------------------------------------
# Existing QAT verifier integration
# ---------------------------------------------------------------------------


def normalize_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise BridgeError(f"{label} must be a 64-character hex string")
    normalized = value.strip().lower()
    if not _HEX64_RE.fullmatch(normalized):
        raise BridgeError(f"{label} must be exactly 64 hexadecimal characters")
    return normalized


def _resolve_executable(value: str) -> Path | None:
    path = Path(value).expanduser()
    if path.is_file():
        return path.resolve()
    which = shutil.which(value)
    if which:
        return Path(which).resolve()
    return None


def find_qat_bin(
    explicit: str | None = None, repo_root: Path = REPO_ROOT
) -> Path | None:
    """Resolve the local QAT CLI. Explicit and environment paths are strict."""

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


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise BridgeError(f"could not read verifier binary: {exc}") from exc
    return digest.hexdigest()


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


def expected_verify_check_ids(receipt: dict[str, Any]) -> list[str]:
    check_ids = list(QAT_MANDATORY_VERIFY_CHECKS)
    if isinstance(receipt.get("authorization"), dict):
        check_ids.append("authorization-binding")
    if isinstance(receipt.get("attestation"), dict):
        check_ids.append("attestation-binding")
    return check_ids


def validate_verifier_report(
    report: Any, bundle: dict[str, Any], public_key: str | None
) -> None:
    if not isinstance(report, dict):
        raise BridgeError("qat verifier returned a non-object JSON verification report")
    if report.get("schema") != QAT_VERIFY_REPORT_SCHEMA:
        raise BridgeError(
            f"unexpected qat verification report schema {report.get('schema')!r}"
        )
    if report.get("valid") is not True:
        raise BridgeError("qat verifier report is not valid")
    if report.get("issues") != []:
        raise BridgeError("qat verifier report contains issues")
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        raise BridgeError("qat verifier report has no checks array")

    actual_ids: list[str] = []
    for index, check in enumerate(checks):
        if not isinstance(check, dict):
            raise BridgeError(f"qat verifier check[{index}] is not an object")
        check_id = check.get("id")
        if not isinstance(check_id, str) or not check_id:
            raise BridgeError(f"qat verifier check[{index}].id is missing")
        actual_ids.append(check_id)
        if check.get("ok") is not True:
            raise BridgeError(f"qat verifier check {check_id!r} did not pass")
        if not isinstance(check.get("detail"), str) or not check["detail"].strip():
            raise BridgeError(
                f"qat verifier check {check_id!r} has no non-empty string detail"
            )

    duplicates = sorted(
        {check_id for check_id in actual_ids if actual_ids.count(check_id) > 1}
    )
    if duplicates:
        raise BridgeError(
            "qat verifier report has duplicate check IDs: " + ", ".join(duplicates)
        )
    expected_ids = expected_verify_check_ids(bundle["receipt"])
    missing = [check_id for check_id in expected_ids if check_id not in actual_ids]
    unexpected = [check_id for check_id in actual_ids if check_id not in expected_ids]
    if missing or unexpected or len(actual_ids) != len(expected_ids):
        raise BridgeError(
            "qat verifier report check IDs do not exactly match the mandatory "
            "check set and count"
        )

    expected_receipt_id = bundle["receipt"]["id"]
    expected_proof_head = bundle["proof"]["snapshot"]["head"]
    if report.get("receipt_id") != expected_receipt_id:
        raise BridgeError(
            "qat verifier report receipt_id does not match the receipt being mapped"
        )
    if report.get("proof_head") != expected_proof_head:
        raise BridgeError(
            "qat verifier report proof_head does not match the bundle proof snapshot head"
        )
    key_pinned = public_key is not None
    if report.get("key_pinned") is not key_pinned:
        raise BridgeError("qat verifier report key_pinned flag does not match request")
    expected_mode = "pinned" if key_pinned else "self-consistent"
    if report.get("verification_mode") != expected_mode:
        raise BridgeError(
            "qat verifier report verification_mode does not match request"
        )


def run_qat_verifier(
    qat_bin: Path, input_path: Path, bundle: dict[str, Any], public_key: str | None
) -> dict[str, Any]:
    """Run the local QAT verifier, fail closed, and return its parsed report."""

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
        raise BridgeError(f"could not execute qat verifier: {exc}") from exc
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
        raise BridgeError("qat verifier returned non-JSON output on stdout") from exc
    validate_verifier_report(report, bundle, public_key=public_key)
    return report


def _normalize_verify_options(
    kind: str,
    *,
    verifier_sha256: str | None,
    public_key: str | None,
    no_verify: bool,
) -> tuple[str | None, str | None]:
    expected_sha = (
        normalize_hex64(verifier_sha256, "--verifier-sha256")
        if verifier_sha256 is not None
        else None
    )
    key = normalize_hex64(public_key, "--public-key") if public_key is not None else None
    if no_verify and key is not None:
        raise BridgeError("--public-key cannot be combined with --no-verify")
    if no_verify and expected_sha is not None:
        raise BridgeError("--verifier-sha256 cannot be combined with --no-verify")
    if kind == "receipt":
        if key is not None:
            raise BridgeError(
                "--public-key requires a complete bundle; a bare receipt cannot "
                "be verified by qat aegis verify"
            )
        if expected_sha is not None:
            raise BridgeError(
                "--verifier-sha256 requires a complete bundle; no external "
                "verifier is run for a bare receipt"
            )
    return expected_sha, key


def _verification_summary(
    *,
    status: str,
    mode: str,
    scope: str,
    key_pinned: bool,
    verifier_pinned: bool,
) -> dict[str, Any]:
    return {
        "status": status,
        "mode": mode,
        "scope": scope,
        "key_pinned": key_pinned,
        "verifier_pinned": verifier_pinned,
        "independent_audit": False,
    }


def _analyze_source_bytes(
    raw: bytes,
    *,
    kind: str,
    receipt: dict[str, Any],
    bundle: dict[str, Any] | None,
    source_path: Path | None,
    qat_bin: str | None,
    verifier_sha256: str | None,
    public_key: str | None,
    no_verify: bool,
    repo_root: Path,
) -> dict[str, Any]:
    expected_sha, key = _normalize_verify_options(
        kind,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
    )
    if no_verify:
        return _verification_summary(
            status=STATUS_NOT_RUN,
            mode=MODE_NOT_RUN,
            scope=SCOPE_NOT_RUN,
            key_pinned=False,
            verifier_pinned=False,
        )
    if kind == "receipt":
        return _verification_summary(
            status=STATUS_STRUCTURAL_ONLY,
            mode=MODE_STRUCTURAL_ONLY,
            scope=SCOPE_STRUCTURAL,
            key_pinned=False,
            verifier_pinned=False,
        )

    assert bundle is not None
    if source_path is None:
        raise BridgeError(
            "an input file path is required to run the external QAT verifier"
        )
    verifier = find_qat_bin(qat_bin, repo_root=repo_root)
    if verifier is None:
        raise BridgeError(
            "no local QAT verifier found (looked for "
            "target/{debug,release}/qat[.exe] and `qat` on PATH); build the "
            "verifier, pass --qat-bin PATH, or pass --no-verify explicitly"
        )
    sha_before = file_sha256(verifier)
    if expected_sha is not None and sha_before != expected_sha:
        raise BridgeError(
            "verifier binary SHA-256 mismatch against --verifier-sha256; "
            "refusing to run verifier"
        )
    report = run_qat_verifier(verifier, source_path, bundle, public_key=key)
    sha_after = file_sha256(verifier)
    if sha_after != sha_before:
        raise BridgeError(
            "verifier binary changed during execution; refusing verifier result"
        )
    key_pinned = report["key_pinned"] is True
    verifier_pinned = expected_sha is not None
    if key_pinned and verifier_pinned:
        return _verification_summary(
            status=STATUS_PINNED,
            mode=MODE_PINNED,
            scope=SCOPE_LOCAL,
            key_pinned=True,
            verifier_pinned=True,
        )
    return _verification_summary(
        status=STATUS_SELF_CONSISTENT,
        mode=MODE_SELF_CONSISTENT,
        scope=SCOPE_LOCAL,
        key_pinned=key_pinned,
        verifier_pinned=verifier_pinned,
    )


def analyze_source_bytes(
    raw: bytes,
    *,
    source_path: Path | None = None,
    qat_bin: str | None = None,
    verifier_sha256: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    repo_root: Path = REPO_ROOT,
) -> tuple[str, dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    """Validate a source bundle/receipt and return its scoped verification state."""

    if len(raw) > MAX_SOURCE_BYTES:
        raise BridgeError(f"source input exceeds {MAX_SOURCE_BYTES} byte limit")
    document = parse_json_bytes(raw)
    kind, receipt, bundle = locate_input(document)
    basic_integrity_checks(document, kind, receipt, bundle)
    verification = _analyze_source_bytes(
        raw,
        kind=kind,
        receipt=receipt,
        bundle=bundle,
        source_path=source_path,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )
    return kind, receipt, bundle, verification


def _read_limited_file(path: Path, limit: int, label: str) -> bytes:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        raise BridgeError(f"could not read {label} file: {exc}") from exc
    if len(raw) > limit:
        raise BridgeError(f"{label} file exceeds {limit} byte limit")
    return raw


def canonical_receipt_bytes(receipt: dict[str, Any]) -> bytes:
    """Canonical receipt preimage bytes: UTF-8 compact sorted-key JSON."""

    return _utf8_bytes(canonical_json(receipt), "canonical receipt JSON")


# ---------------------------------------------------------------------------
# Profile claims and deterministic COSE_Sign1-shaped envelope
# ---------------------------------------------------------------------------


def build_claims(
    raw: bytes,
    kind: str,
    receipt: dict[str, Any],
    verification: dict[str, Any],
) -> dict[str, Any]:
    """Build the allowlisted QAT claims placed in protected CWT Claims."""

    canonical_receipt = canonical_receipt_bytes(receipt)
    receipt_digest = hashlib.sha256(canonical_receipt).hexdigest()
    raw_digest = hashlib.sha256(raw).hexdigest()
    decision = receipt["decision"]
    claims: dict[Any, Any] = {
        CWT_ISS: UNSIGNED_ISSUER_LABEL,
        CWT_SUB: receipt["id"],
        "qat.claims.schema": CLAIMS_SCHEMA,
        "qat.profile": PROFILE,
        "qat.document.kind": UNSIGNED_DOCUMENT_KIND,
        "qat.document.signed": False,
        "qat.document.signature_state": SIGNATURE_STATE,
        "qat.conformance.status": NON_CONFORMANCE_STATUS,
        "qat.conformance.official_scitt": False,
        "qat.conformance.rfc9995": False,
        "qat.conformance.official_signed_statement": False,
        "qat.conformance.transparency_registration": False,
        "qat.conformance.gaps": list(CONFORMANCE_GAPS),
        "qat.aegis.input.kind": kind,
        "qat.aegis.receipt.schema": receipt["schema"],
        "qat.aegis.receipt.id": receipt["id"],
        "qat.aegis.receipt.digest.alg": "sha-256",
        "qat.aegis.receipt.digest.sha256": receipt_digest,
        "qat.aegis.receipt.digest.bytes": len(canonical_receipt),
        "qat.aegis.input.raw.digest.alg": "sha-256",
        "qat.aegis.input.raw.digest.sha256": raw_digest,
        "qat.aegis.input.raw.bytes": len(raw),
        "qat.aegis.effect.root.sha256": receipt["effect_root"],
        "qat.aegis.policy.digest.sha256": receipt["policy_hash"],
        "qat.aegis.policy.verdict": decision["outcome"],
        "qat.aegis.verification.status": verification["status"],
        "qat.aegis.verification.mode": verification["mode"],
        "qat.aegis.verification.scope": verification["scope"],
        "qat.aegis.verification.key_pinned": verification["key_pinned"],
        "qat.aegis.verification.verifier_pinned": verification["verifier_pinned"],
        "qat.aegis.verification.independent_audit": verification["independent_audit"],
    }
    for key in ("before_root", "after_root"):
        if key in receipt:
            claim_key = f"qat.aegis.tree.{key[:-5]}.root.sha256"
            claims[claim_key] = receipt[key]
    commit = receipt.get("commit")
    if isinstance(commit, dict) and "status" in commit:
        claims["qat.aegis.commit.status"] = commit["status"]
    return claims


def build_protected_header(claims: dict[Any, Any]) -> dict[Any, Any]:
    return {
        COSE_HEADER_CWT_CLAIMS: dict(claims),
        COSE_HEADER_PAYLOAD_HASH_ALG: COSE_ALG_SHA256,
        COSE_HEADER_PREIMAGE_CONTENT_TYPE: RECEIPT_PREIMAGE_CONTENT_TYPE,
        "qat.profile": PROFILE,
        "qat.unsigned": True,
        "qat.conformance.status": NON_CONFORMANCE_STATUS,
    }


def compute_sig_structure(protected_bytes: bytes, payload_bytes: bytes) -> bytes:
    """COSE_Sign1 Sig_structure bytes (RFC 9052 section 4.4, empty external AAD)."""

    return cbor_encode(["Signature1", protected_bytes, b"", payload_bytes])


def compute_commitment(protected_bytes: bytes, payload_bytes: bytes) -> bytes:
    """Unkeyed SHA-256 commitment to the COSE Sig_structure bytes."""

    return hashlib.sha256(
        compute_sig_structure(protected_bytes, payload_bytes)
    ).digest()


def build_unprotected_header(
    protected_bytes: bytes, payload_bytes: bytes
) -> dict[Any, Any]:
    return {
        "qat.unsigned": True,
        "qat.commitment.alg": "sha-256",
        "qat.commitment.sha256": compute_commitment(protected_bytes, payload_bytes),
    }


def build_unsigned_envelope(
    protected_bytes: bytes, payload_bytes: bytes
) -> bytes:
    """Wrap protected+payload bytes in CBOR tag 18 with an empty signature."""

    unprotected = build_unprotected_header(protected_bytes, payload_bytes)
    outer = CBORTag(
        COSE_SIGN1_TAG,
        [protected_bytes, unprotected, payload_bytes, b""],
    )
    return cbor_encode(outer)


def _artifact_from_source(
    raw: bytes,
    kind: str,
    receipt: dict[str, Any],
    verification: dict[str, Any],
) -> bytes:
    claims = build_claims(raw, kind, receipt, verification)
    protected_map = build_protected_header(claims)
    protected_bytes = cbor_encode(protected_map)
    payload_bytes = bytes.fromhex(claims["qat.aegis.receipt.digest.sha256"])
    return build_unsigned_envelope(protected_bytes, payload_bytes)


def encode_bytes(
    raw: bytes,
    *,
    qat_bin: str | None = None,
    verifier_sha256: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    repo_root: Path = REPO_ROOT,
) -> bytes:
    """Encode raw Aegis bundle/receipt JSON bytes to the unsigned artifact."""

    kind, receipt, _bundle, verification = analyze_source_bytes(
        raw,
        source_path=None,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )
    return _artifact_from_source(raw, kind, receipt, verification)


def encode_file(
    input_path: Path,
    *,
    qat_bin: str | None = None,
    verifier_sha256: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    repo_root: Path = REPO_ROOT,
) -> bytes:
    """Read a source file, encode it, and fail if the input changed while reading."""

    path = Path(input_path)
    try:
        input_abs = path.resolve()
    except OSError as exc:
        raise BridgeError(f"could not resolve source file: {exc}") from exc
    raw = _read_limited_file(input_abs, MAX_SOURCE_BYTES, "source")
    kind, receipt, _bundle, verification = analyze_source_bytes(
        raw,
        source_path=input_abs,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )
    artifact = _artifact_from_source(raw, kind, receipt, verification)
    raw_after = _read_limited_file(input_abs, MAX_SOURCE_BYTES, "source")
    if raw_after != raw:
        raise BridgeError("source file changed during encoding; refusing output")
    return artifact


# ---------------------------------------------------------------------------
# Profile parsing and verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodedArtifact:
    protected_bytes: bytes
    protected: dict[Any, Any]
    unprotected: dict[Any, Any]
    payload_bytes: bytes
    signature: bytes


def parse_artifact(raw: bytes) -> DecodedArtifact:
    """Strictly decode the deterministic CBOR COSE_Sign1-shaped structure."""

    if len(raw) > MAX_ARTIFACT_BYTES:
        raise BridgeError(f"artifact exceeds {MAX_ARTIFACT_BYTES} byte limit")
    value = cbor_decode(raw, max_bytes=MAX_ARTIFACT_BYTES)
    if not isinstance(value, CBORTag) or value.tag != COSE_SIGN1_TAG:
        raise BridgeError("artifact must be CBOR tag 18 (COSE_Sign1-shaped)")
    body = value.value
    if not isinstance(body, list) or len(body) != 4:
        raise BridgeError("COSE_Sign1-shaped body must be a 4-element array")
    protected_bytes, unprotected, payload_bytes, signature = body
    if not isinstance(protected_bytes, bytes):
        raise BridgeError("protected header must be a byte string")
    if not isinstance(unprotected, dict):
        raise BridgeError("unprotected header must be a CBOR map")
    if not isinstance(payload_bytes, bytes):
        raise BridgeError("payload must be an embedded byte string")
    if not isinstance(signature, bytes):
        raise BridgeError("signature slot must be a byte string")
    if cbor_encode(value) != raw:
        raise BridgeError("artifact is not in deterministic canonical CBOR form")
    protected = cbor_decode(protected_bytes, max_bytes=MAX_ARTIFACT_BYTES)
    if not isinstance(protected, dict):
        raise BridgeError("decoded protected header must be a CBOR map")
    if cbor_encode(protected) != protected_bytes:
        raise BridgeError("protected header bytes are not deterministic canonical CBOR")
    return DecodedArtifact(
        protected_bytes=protected_bytes,
        protected=protected,
        unprotected=unprotected,
        payload_bytes=payload_bytes,
        signature=signature,
    )


_REQUIRED_CLAIM_KEYS = frozenset(
    {
        CWT_ISS,
        CWT_SUB,
        "qat.claims.schema",
        "qat.profile",
        "qat.document.kind",
        "qat.document.signed",
        "qat.document.signature_state",
        "qat.conformance.status",
        "qat.conformance.official_scitt",
        "qat.conformance.rfc9995",
        "qat.conformance.official_signed_statement",
        "qat.conformance.transparency_registration",
        "qat.conformance.gaps",
        "qat.aegis.input.kind",
        "qat.aegis.receipt.schema",
        "qat.aegis.receipt.id",
        "qat.aegis.receipt.digest.alg",
        "qat.aegis.receipt.digest.sha256",
        "qat.aegis.receipt.digest.bytes",
        "qat.aegis.input.raw.digest.alg",
        "qat.aegis.input.raw.digest.sha256",
        "qat.aegis.input.raw.bytes",
        "qat.aegis.effect.root.sha256",
        "qat.aegis.policy.digest.sha256",
        "qat.aegis.policy.verdict",
        "qat.aegis.verification.status",
        "qat.aegis.verification.mode",
        "qat.aegis.verification.scope",
        "qat.aegis.verification.key_pinned",
        "qat.aegis.verification.verifier_pinned",
        "qat.aegis.verification.independent_audit",
    }
)
_OPTIONAL_CLAIM_KEYS = frozenset(
    {
        "qat.aegis.tree.before.root.sha256",
        "qat.aegis.tree.after.root.sha256",
        "qat.aegis.commit.status",
    }
)
_PROTECTED_KEYS = frozenset(
    {
        COSE_HEADER_CWT_CLAIMS,
        COSE_HEADER_PAYLOAD_HASH_ALG,
        COSE_HEADER_PREIMAGE_CONTENT_TYPE,
        "qat.profile",
        "qat.unsigned",
        "qat.conformance.status",
    }
)
_UNPROTECTED_KEYS = frozenset(
    {
        "qat.unsigned",
        "qat.commitment.alg",
        "qat.commitment.sha256",
    }
)


def _claim_fail(message: str) -> None:
    raise BridgeError(f"profile validation failed: {message}")


def _require_claim_hex64(claims: dict[Any, Any], key: str) -> str:
    value = claims.get(key)
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        _claim_fail(f"{key} must be 64 lowercase hex characters")
    return value


def _require_claim_bool(claims: dict[Any, Any], key: str, expected: bool) -> None:
    if claims.get(key) is not expected:
        _claim_fail(f"{key} must be {expected}")


def _require_claim_token(claims: dict[Any, Any], key: str) -> str:
    value = claims.get(key)
    if not isinstance(value, str) or not _SAFE_TOKEN_RE.fullmatch(value):
        _claim_fail(f"{key} must be a short lowercase token")
    return value


def _require_claim_nonneg_int(claims: dict[Any, Any], key: str) -> int:
    value = claims.get(key)
    if not _is_int(value) or value < 0:
        _claim_fail(f"{key} must be a non-negative integer")
    return value


def validate_claims(claims: Any) -> dict[Any, Any]:
    """Validate the QAT CWT Claims map and return it."""

    if not isinstance(claims, dict):
        _claim_fail("CWT Claims header (15) must be a CBOR map")
    keys = set(claims)
    if not _REQUIRED_CLAIM_KEYS.issubset(keys):
        _claim_fail("CWT Claims map is missing required QAT claims")
    if not keys.issubset(_REQUIRED_CLAIM_KEYS | _OPTIONAL_CLAIM_KEYS):
        _claim_fail("CWT Claims map contains unexpected claims")

    if claims.get(CWT_ISS) != UNSIGNED_ISSUER_LABEL:
        _claim_fail("issuer label must be the unsigned profile placeholder")
    receipt_id = _require_claim_hex64(claims, "qat.aegis.receipt.id")
    if claims.get(CWT_SUB) != receipt_id:
        _claim_fail("CWT sub claim must match qat.aegis.receipt.id")
    if claims.get("qat.claims.schema") != CLAIMS_SCHEMA:
        _claim_fail("qat.claims.schema is unsupported")
    if claims.get("qat.profile") != PROFILE:
        _claim_fail("qat.profile is unsupported")
    if claims.get("qat.document.kind") != UNSIGNED_DOCUMENT_KIND:
        _claim_fail("qat.document.kind is unsupported")
    _require_claim_bool(claims, "qat.document.signed", False)
    if claims.get("qat.document.signature_state") != SIGNATURE_STATE:
        _claim_fail("qat.document.signature_state is unsupported")
    if claims.get("qat.conformance.status") != NON_CONFORMANCE_STATUS:
        _claim_fail("qat.conformance.status is unsupported")
    _require_claim_bool(claims, "qat.conformance.official_scitt", False)
    _require_claim_bool(claims, "qat.conformance.rfc9995", False)
    _require_claim_bool(claims, "qat.conformance.official_signed_statement", False)
    _require_claim_bool(claims, "qat.conformance.transparency_registration", False)
    if claims.get("qat.conformance.gaps") != list(CONFORMANCE_GAPS):
        _claim_fail("qat.conformance.gaps does not match the profile gaps")

    kind = claims.get("qat.aegis.input.kind")
    if kind not in ("bundle", "receipt"):
        _claim_fail("qat.aegis.input.kind must be bundle or receipt")
    if claims.get("qat.aegis.receipt.schema") != RECEIPT_SCHEMA:
        _claim_fail("qat.aegis.receipt.schema is unsupported")
    if claims.get("qat.aegis.receipt.digest.alg") != "sha-256":
        _claim_fail("qat.aegis.receipt.digest.alg must be sha-256")
    digest_hex = _require_claim_hex64(claims, "qat.aegis.receipt.digest.sha256")
    digest_bytes = _require_claim_nonneg_int(claims, "qat.aegis.receipt.digest.bytes")
    if digest_bytes == 0:
        _claim_fail("qat.aegis.receipt.digest.bytes must be positive")
    if claims.get("qat.aegis.input.raw.digest.alg") != "sha-256":
        _claim_fail("qat.aegis.input.raw.digest.alg must be sha-256")
    _require_claim_hex64(claims, "qat.aegis.input.raw.digest.sha256")
    raw_bytes = _require_claim_nonneg_int(claims, "qat.aegis.input.raw.bytes")
    if raw_bytes == 0:
        _claim_fail("qat.aegis.input.raw.bytes must be positive")
    _require_claim_hex64(claims, "qat.aegis.effect.root.sha256")
    _require_claim_hex64(claims, "qat.aegis.policy.digest.sha256")
    _require_claim_token(claims, "qat.aegis.policy.verdict")
    for optional_hex in (
        "qat.aegis.tree.before.root.sha256",
        "qat.aegis.tree.after.root.sha256",
    ):
        if optional_hex in claims:
            _require_claim_hex64(claims, optional_hex)
    if "qat.aegis.commit.status" in claims:
        _require_claim_token(claims, "qat.aegis.commit.status")

    status = claims.get("qat.aegis.verification.status")
    if status not in STATUS_LABELS:
        _claim_fail("qat.aegis.verification.status is unsupported")
    expected_mode, expected_scope = STATUS_LABELS[status]
    if claims.get("qat.aegis.verification.mode") != expected_mode:
        _claim_fail("qat.aegis.verification.mode does not match status")
    if claims.get("qat.aegis.verification.scope") != expected_scope:
        _claim_fail("qat.aegis.verification.scope does not match status")
    key_pinned = claims.get("qat.aegis.verification.key_pinned")
    verifier_pinned = claims.get("qat.aegis.verification.verifier_pinned")
    if not isinstance(key_pinned, bool) or not isinstance(verifier_pinned, bool):
        _claim_fail("verification pin flags must be booleans")
    _require_claim_bool(claims, "qat.aegis.verification.independent_audit", False)
    if status == STATUS_PINNED:
        if not (key_pinned and verifier_pinned):
            _claim_fail("pinned status requires both key_pinned and verifier_pinned")
        if kind != "bundle":
            _claim_fail("pinned status requires bundle input")
    elif status == STATUS_SELF_CONSISTENT:
        if key_pinned and verifier_pinned:
            _claim_fail("self-consistent status cannot have both pins")
        if kind != "bundle":
            _claim_fail("self-consistent status requires bundle input")
    elif key_pinned or verifier_pinned:
        _claim_fail("non-verified statuses must not set pin flags")
    if status == STATUS_STRUCTURAL_ONLY and kind != "receipt":
        _claim_fail("structural-only status requires bare receipt input")

    # Payload bytes are already compared separately by the profile validator.
    return claims


def validate_decoded_artifact(decoded: DecodedArtifact) -> dict[Any, Any]:
    """Validate profile labels, signature emptiness, commitment and claims."""

    if decoded.signature != b"":
        _claim_fail("signature slot must be the empty byte string in this profile")
    if set(decoded.protected) != _PROTECTED_KEYS:
        _claim_fail("protected header labels do not match the unsigned profile")
    if COSE_HEADER_ALG in decoded.protected or COSE_HEADER_CONTENT_TYPE in decoded.protected:
        _claim_fail("alg/content_type headers are forbidden in this hash-envelope profile")
    if decoded.protected.get(COSE_HEADER_PAYLOAD_HASH_ALG) != COSE_ALG_SHA256:
        _claim_fail("protected payload-hash-alg 258 must be -16 (SHA-256)")
    if (
        decoded.protected.get(COSE_HEADER_PREIMAGE_CONTENT_TYPE)
        != RECEIPT_PREIMAGE_CONTENT_TYPE
    ):
        _claim_fail("protected preimage content type 259 is unsupported")
    if decoded.protected.get("qat.profile") != PROFILE:
        _claim_fail("protected qat.profile is unsupported")
    _require_claim_bool(decoded.protected, "qat.unsigned", True)
    if decoded.protected.get("qat.conformance.status") != NON_CONFORMANCE_STATUS:
        _claim_fail("protected qat.conformance.status is unsupported")

    claims = validate_claims(decoded.protected.get(COSE_HEADER_CWT_CLAIMS))
    if set(decoded.unprotected) != _UNPROTECTED_KEYS:
        _claim_fail("unprotected header fields do not match the unsigned profile")
    _require_claim_bool(decoded.unprotected, "qat.unsigned", True)
    if decoded.unprotected.get("qat.commitment.alg") != "sha-256":
        _claim_fail("unprotected commitment algorithm must be sha-256")
    stored_commitment = decoded.unprotected.get("qat.commitment.sha256")
    if not isinstance(stored_commitment, bytes) or len(stored_commitment) != 32:
        _claim_fail("unprotected commitment must be a 32-byte SHA-256 value")
    expected_commitment = compute_commitment(
        decoded.protected_bytes, decoded.payload_bytes
    )
    if stored_commitment != expected_commitment:
        raise BridgeError(
            "commitment mismatch: protected header or payload bytes were changed"
        )
    digest_hex = claims["qat.aegis.receipt.digest.sha256"]
    if decoded.payload_bytes != bytes.fromhex(digest_hex):
        raise BridgeError(
            "payload digest mismatch: payload is not the claimed receipt SHA-256"
        )
    return claims


def _first_claim_mismatch(
    actual: dict[Any, Any], expected: dict[Any, Any]
) -> str:
    all_keys = set(actual) | set(expected)
    differing = [key for key in all_keys if actual.get(key) != expected.get(key)]
    if not differing:
        return "claims"
    differing.sort(key=lambda key: str(key))
    return str(differing[0])


def _verify_decoded_against_source(
    artifact_raw: bytes,
    decoded: DecodedArtifact,
    actual_claims: dict[Any, Any],
    source_raw: bytes,
    *,
    source_path: Path | None,
    qat_bin: str | None,
    verifier_sha256: str | None,
    public_key: str | None,
    no_verify: bool,
    repo_root: Path,
) -> dict[str, Any]:
    kind, receipt, _bundle, verification = analyze_source_bytes(
        source_raw,
        source_path=source_path,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )
    expected_claims = build_claims(source_raw, kind, receipt, verification)
    if actual_claims != expected_claims:
        mismatch = _first_claim_mismatch(actual_claims, expected_claims)
        raise BridgeError(f"source mismatch for claim {mismatch!r}")

    expected_protected_map = build_protected_header(expected_claims)
    expected_protected_bytes = cbor_encode(expected_protected_map)
    if decoded.protected_bytes != expected_protected_bytes:
        raise BridgeError("source mismatch for protected header")

    expected_payload_bytes = bytes.fromhex(
        expected_claims["qat.aegis.receipt.digest.sha256"]
    )
    if decoded.payload_bytes != expected_payload_bytes:
        raise BridgeError(
            "source mismatch for claim 'qat.aegis.receipt.digest.sha256'"
        )
    expected_unprotected = build_unprotected_header(
        expected_protected_bytes, expected_payload_bytes
    )
    if decoded.unprotected != expected_unprotected:
        raise BridgeError("source mismatch for unprotected commitment")
    expected_raw = build_unsigned_envelope(
        expected_protected_bytes, expected_payload_bytes
    )
    if artifact_raw != expected_raw:
        raise BridgeError(
            "artifact bytes do not match the deterministic expected encoding"
        )

    checks = [
        "cbor-deterministic",
        "cose-sign1-shaped-unsigned",
        "non-conformance-labels",
        "sig-structure-commitment",
        "source-receipt-id",
        "source-receipt-digest",
        "source-effect-root",
        "source-policy-and-verdict",
        "source-verification-mode",
    ]
    return {
        "schema": SCITT_VERIFY_REPORT_SCHEMA,
        "check_status": "passed",
        "scope": VERIFY_REPORT_SCOPE,
        "signed": False,
        "issuer_signature_verified": False,
        "signature_check": "not_applicable_empty_signature",
        "official_scitt_conformance": False,
        "official_rfc9995_conformance": False,
        "source_checked": True,
        "source_match": "passed",
        "checks": [{"id": check_id, "ok": True} for check_id in checks],
        "verification": dict(verification),
        "artifact": {
            "profile": PROFILE,
            "media_type": PROFILE_MEDIA_TYPE,
            "cbor_tag": COSE_SIGN1_TAG,
            "signature_state": SIGNATURE_STATE,
            "commitment_alg": "sha-256",
            "commitment_sha256": decoded.unprotected["qat.commitment.sha256"].hex(),
            "receipt_id": actual_claims["qat.aegis.receipt.id"],
            "receipt_digest_sha256": actual_claims[
                "qat.aegis.receipt.digest.sha256"
            ],
            "effect_root_sha256": actual_claims["qat.aegis.effect.root.sha256"],
            "policy_verdict": actual_claims["qat.aegis.policy.verdict"],
        },
    }


def verify_artifact_bytes(
    artifact_raw: bytes,
    source_raw: bytes,
    *,
    source_path: Path | None = None,
    qat_bin: str | None = None,
    verifier_sha256: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Verify unsigned artifact integrity and exact agreement with its source."""

    decoded = parse_artifact(artifact_raw)
    claims = validate_decoded_artifact(decoded)
    return _verify_decoded_against_source(
        artifact_raw,
        decoded,
        claims,
        source_raw,
        source_path=source_path,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )


def verify_artifact_file(
    artifact_path: Path,
    source_path: Path,
    *,
    qat_bin: str | None = None,
    verifier_sha256: str | None = None,
    public_key: str | None = None,
    no_verify: bool = False,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Read artifact and source files, verify them, and reject concurrent edits."""

    artifact_abs = Path(artifact_path).resolve()
    source_abs = Path(source_path).resolve()
    artifact_raw = _read_limited_file(artifact_abs, MAX_ARTIFACT_BYTES, "artifact")
    source_raw = _read_limited_file(source_abs, MAX_SOURCE_BYTES, "source")
    report = verify_artifact_bytes(
        artifact_raw,
        source_raw,
        source_path=source_abs,
        qat_bin=qat_bin,
        verifier_sha256=verifier_sha256,
        public_key=public_key,
        no_verify=no_verify,
        repo_root=repo_root,
    )
    artifact_after = _read_limited_file(
        artifact_abs, MAX_ARTIFACT_BYTES, "artifact"
    )
    source_after = _read_limited_file(source_abs, MAX_SOURCE_BYTES, "source")
    if artifact_after != artifact_raw or source_after != source_raw:
        raise BridgeError("input changed during verification; refusing result")
    return report


def render_verify_report(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_verifier_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--qat-bin",
        metavar="PATH",
        help=(
            "QAT CLI used for full bundle verification (default: QAT_BIN, repo "
            "target/{debug,release}/qat[.exe], then qat on PATH)"
        ),
    )
    parser.add_argument(
        "--verifier-sha256",
        "--qat-sha256",
        dest="verifier_sha256",
        metavar="HEX",
        help="Pin the expected 64-hex SHA-256 of the verifier executable",
    )
    parser.add_argument(
        "--public-key",
        metavar="HEX",
        help="Pin the expected 64-hex QAT ledger public key",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help=(
            "Skip the external QAT verifier and emit scoped status not_run after "
            "Python structural/hash preflight checks only"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis_to_scitt",
        description=(
            "Experimental QAT Aegis -> unsigned COSE_Sign1-shaped hash envelope. "
            "Explicitly non-conformant to SCITT/RFC 9943/RFC 9597/RFC 9995 and "
            "not an issuer-signed statement."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"qat-scitt {BRIDGE_VERSION}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encode_parser = subparsers.add_parser(
        "encode", help="Encode a top-level Aegis bundle or bare receipt"
    )
    encode_parser.add_argument(
        "source", type=Path, help="Path to a QAT Aegis bundle or bare receipt JSON"
    )
    encode_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="PATH",
        help="Output artifact path; binary artifact goes to stdout if omitted",
    )
    _add_verifier_options(encode_parser)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify unsigned artifact integrity and exact agreement with a source",
    )
    verify_parser.add_argument("artifact", type=Path, help="Path to .scitt artifact")
    verify_parser.add_argument(
        "--source",
        type=Path,
        required=True,
        help="Path to the original Aegis bundle or bare receipt JSON",
    )
    _add_verifier_options(verify_parser)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "encode":
            output_path: Path | None = args.output
            if output_path is not None:
                try:
                    if output_path.resolve() == args.source.resolve():
                        raise BridgeError("output path must differ from the source path")
                except OSError:
                    pass
            artifact = encode_file(
                args.source,
                qat_bin=args.qat_bin,
                verifier_sha256=args.verifier_sha256,
                public_key=args.public_key,
                no_verify=args.no_verify,
            )
            if output_path is None:
                sys.stdout.buffer.write(artifact)
                sys.stdout.buffer.flush()
            else:
                try:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    output_path.write_bytes(artifact)
                except OSError as exc:
                    raise BridgeError(f"could not write output artifact: {exc}") from exc
        elif args.command == "verify":
            report = verify_artifact_file(
                args.artifact,
                args.source,
                qat_bin=args.qat_bin,
                verifier_sha256=args.verifier_sha256,
                public_key=args.public_key,
                no_verify=args.no_verify,
            )
            sys.stdout.buffer.write(render_verify_report(report).encode("utf-8"))
            sys.stdout.buffer.flush()
        else:  # pragma: no cover - argparse enforces the subcommand
            raise BridgeError("unknown command")
    except BridgeError as exc:
        print(f"aegis_to_scitt: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
