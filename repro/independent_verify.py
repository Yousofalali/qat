#!/usr/bin/env python3
"""Independent, cross-language verifier for QAT evidence artifacts.

This module re-implements the verification logic from the written formats and
reference algorithms in pure Python using only the standard library plus
``cryptography``, ``blake3`` and (for EAT/CWT) ``cbor2``.  It never invokes the
Rust verifier, the Node test suite, or a QAT binary to decide any check made
here.

Covered independently:
  * Aegis ``.aegis.json`` bundles: canonical JSON, receipt content id,
    effect root, tree roots, tree diff, policy hash/verdict, commit state,
    measured confinement evidence, transaction/effect/decision ledger nodes,
    and the full embedded Sijill proof (BLAKE3 + SHA-256 + Ed25519 + chain).
  * Standalone Sijill ``.qat-proof`` files.
  * EAT/CWT COSE_Sign1 tokens (ES256 / EdDSA) and
    ``qat-attestation-binding/1`` bindings.
  * ``qat-passport`` Ed25519 issuer signatures, metadata/disclosure Merkle
    inclusion, and full-passport Merkle root recomputation.  Bulletproofs
    range proofs are intentionally NOT verified here; the browser/WASM
    verifier remains the Bulletproofs verifier.
  * ``qat-vm.receipt/1`` canonical payload SHA-256 and Ed25519 signature.

Limits are stated in ``repro/README.md`` and in each result's ``limitations``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from blake3 import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# ---------------------------------------------------------------------------
# Format constants (copied from the public format definitions, not imported
# from running QAT code).
# ---------------------------------------------------------------------------

GENESIS_HASH = "0" * 64
BUNDLE_SCHEMA = "qat-aegis.bundle/1"
RECEIPT_SCHEMA = "qat-aegis.receipt/1"
POLICY_SCHEMA = "qat-aegis.policy/1"
TREE_SCHEMA = "qat-aegis.tree/1"
VERIFY_REPORT_SCHEMA = "qat-aegis-verify-report/1"
TRANSACTION_NODE_SCHEMA = "qat-aegis.transaction/1"
DECISION_NODE_SCHEMA = "qat-aegis.decision/1"
EFFECT_NODE_SCHEMA = "qat-aegis.effect/1"
AUTHORIZATION_BINDING_SCHEMA = "qat-aegis.authorization-binding/1"
CONFINEMENT_REPORT_SCHEMA = "qat.sandbox.report/1"
SIJILL_FORMAT = "qat-sijill/1"
BODY_VERSION = 1

PASSPORT_SCHEMA = "qat-passport/2"
PASSPORT_DISCLOSURE_SCHEMA = "qat-passport.disclosure/1"
PASSPORT_PRESENTATION_SCHEMA = "qat-passport.presentation/1"
PASSPORT_RANGE_SCHEMA = "qat-passport.range/1"
PASSPORT_DOMAIN_ROOT = b"qat-passport/v2/root"
PASSPORT_DOMAIN_METADATA = b"qat-passport/v2/metadata"
PASSPORT_DOMAIN_ATTRIBUTES = b"qat-passport/v2/attributes"
PASSPORT_DOMAIN_SUBJECT = b"qat-passport/v2/subject"
PASSPORT_DOMAIN_LEAF = b"qat-passport/v2/leaf"
PASSPORT_DOMAIN_NODE = b"qat-passport/v2/node"
PASSPORT_METADATA_PATH = "$metadata"
PASSPORT_METADATA_KIND = "metadata"

VM_RECEIPT_SCHEMA = "qat-vm.receipt/1"


# ---------------------------------------------------------------------------
# Basic helpers
# ---------------------------------------------------------------------------


def is_hash_hex(value: Any) -> bool:
    """True for a 64-character lowercase hex SHA-256/BLAKE3 digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _write_json_string(text: str, out: list[str]) -> None:
    # serde_json's writer uses the standard short escapes, lowercase \u00xx
    # for other C0 controls, and emits non-ASCII UTF-8 literally.
    out.append(json.dumps(text, ensure_ascii=False))


def _write_canonical(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("canonical JSON rejects NaN and Infinity")
        # Aegis/Sijill wire values are integer-only.  If a float ever appears,
        # Python's shortest-roundtrip JSON representation is used.
        out.append(json.dumps(value, allow_nan=False))
    elif isinstance(value, str):
        _write_json_string(value, out)
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _write_canonical(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"canonical JSON object key is not a string: {key!r}")
        out.append("{")
        for index, key in enumerate(sorted(value.keys())):
            if index:
                out.append(",")
            _write_json_string(key, out)
            out.append(":")
            _write_canonical(value[key], out)
        out.append("}")
    else:
        raise TypeError(f"unsupported type in canonical JSON: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Compact JSON with object keys sorted by Unicode code point.

    Matches ``qat_ledger::canonical_json`` for the integer/string/bool/null
    values used by Aegis and Sijill.
    """
    out: list[str] = []
    _write_canonical(value, out)
    return "".join(out)


def canonical_json_int_only(value: Any) -> str:
    """Canonical JSON with floats rejected (passport v2 rule)."""
    if isinstance(value, float):
        raise ValueError("canonical JSON rejects floating-point numbers")
    if isinstance(value, list):
        return "[" + ",".join(canonical_json_int_only(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value.keys()):
            if not isinstance(key, str):
                raise TypeError("canonical JSON object key is not a string")
            parts.append(
                json.dumps(key, ensure_ascii=False)
                + ":"
                + canonical_json_int_only(value[key])
            )
        return "{" + ",".join(parts) + "}"
    # Reuse the scalar rules from canonical_json.
    out: list[str] = []
    _write_canonical(value, out)
    return "".join(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(domain: str, canonical: str) -> str:
    return sha256_bytes(domain.encode("utf-8") + b"\n" + canonical.encode("utf-8"))


def blake3_digest(data: bytes) -> bytes:
    return blake3(data).digest()


def blake3_hex(data: bytes) -> str:
    return blake3(data).hexdigest()


def _hex_bytes(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected a hex string")
    if len(text) % 2:
        raise ValueError("hex string has odd length")
    return bytes.fromhex(text)


def ed25519_verify(public_key_hex: str, message: bytes, signature_hex: str) -> tuple[bool, str]:
    """Verify a hexadecimal Ed25519 signature over raw message bytes."""
    try:
        pub_bytes = _hex_bytes(public_key_hex)
        sig_bytes = _hex_bytes(signature_hex)
    except ValueError as exc:
        return False, f"invalid hex: {exc}"
    if len(pub_bytes) != 32:
        return False, f"Ed25519 public key must be 32 bytes, got {len(pub_bytes)}"
    if len(sig_bytes) != 64:
        return False, f"Ed25519 signature must be 64 bytes, got {len(sig_bytes)}"
    try:
        key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        key.verify(sig_bytes, message)
        return True, "ok"
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except ValueError as exc:
        return False, f"Ed25519 key/signature error: {exc}"


def _ed25519_verify_digest(
    public_key_hex: str, digest: bytes, signature_hex: str
) -> tuple[bool, str]:
    if len(digest) != 32:
        return False, f"digest must be 32 bytes, got {len(digest)}"
    return ed25519_verify(public_key_hex, digest, signature_hex)


def _check(check_id: str, ok: bool, detail: str, **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {"id": check_id, "ok": bool(ok), "detail": detail}
    item.update(extra)
    return item


def _safe_check(
    check_id: str,
    fn: Callable[[], tuple[bool, str]],
    **extra: Any,
) -> dict[str, Any]:
    try:
        ok, detail = fn()
        return _check(check_id, ok, detail, **extra)
    except Exception as exc:  # noqa: BLE001 - a malformed bundle must fail closed
        return _check(check_id, False, f"check error: {type(exc).__name__}: {exc}", **extra)


# ---------------------------------------------------------------------------
# Sijill proof verification (Ed25519 + BLAKE3 + SHA-256 + hash chain)
# ---------------------------------------------------------------------------


def _record_payload(record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    record_type = record.get("record_type")
    if record_type == "node":
        node = record.get("node")
        if not isinstance(node, dict):
            raise ValueError("node record has no node object")
        return "node", node
    if record_type == "edge":
        edge = record.get("edge")
        if not isinstance(edge, dict):
            raise ValueError("edge record has no edge object")
        return "edge", edge
    raise ValueError(f"unknown record_type {record_type!r}")


def record_preimage(record: dict[str, Any]) -> str:
    """Rebuild the exact canonical preimage of a ledger node/edge record."""
    record_type, payload = _record_payload(record)
    prev_hash = record.get("prev_hash")
    if record_type == "node":
        fields = {
            "attributes": payload["attributes"],
            "created_at_us": payload["created_at_us"],
            "evidence": payload["evidence"],
            "kind": payload["kind"],
            "label": payload["label"],
            "parents": payload["parents"],
            "prev_hash": prev_hash,
            "public_key": payload["public_key"],
            "record_type": "node",
            "sequence": payload["sequence"],
            "version": BODY_VERSION,
        }
    else:
        fields = {
            "created_at_us": payload["created_at_us"],
            "evidence": payload["evidence"],
            "from": payload["from"],
            "prev_hash": prev_hash,
            "public_key": payload["public_key"],
            "record_type": "edge",
            "relation": payload["relation"],
            "sequence": payload["sequence"],
            "to": payload["to"],
            "version": BODY_VERSION,
        }
    return canonical_json(fields)


def verify_sijill_bundle(
    proof: Any, expected_public_key: Optional[str] = None
) -> dict[str, Any]:
    """Independently verify a Sijill proof bundle.

    Checks the bundle format/hash/signature, every record's canonical
    preimage/BLAKE3/SHA-256/Ed25519 signature, chain contiguity, timestamp
    monotonicity, parent/endpoint ordering, snapshot mirror maps, head and the
    snapshot ``as_of_us`` bound.  With ``expected_public_key``, also enforces
    the out-of-band key pin.
    """
    issues: list[str] = []
    if not isinstance(proof, dict):
        return {
            "ok": False,
            "issues": ["proof is not a JSON object"],
            "record_count": 0,
            "node_count": 0,
            "edge_count": 0,
            "head": None,
            "ledger_public_key": None,
            "bundle_hash": None,
            "pinned": expected_public_key is not None,
        }

    fmt = proof.get("format")
    if fmt != SIJILL_FORMAT:
        issues.append(f"unexpected format {fmt!r} (expected {SIJILL_FORMAT!r})")

    lpk = proof.get("ledger_public_key")
    if not is_hash_hex(lpk):
        issues.append("ledger_public_key is not a 64-character lowercase hex key")
    if expected_public_key is not None:
        if not isinstance(lpk, str) or lpk != expected_public_key.strip().lower():
            issues.append(
                f"bundle key {lpk!r} does not match pinned key {expected_public_key.strip().lower()!r}"
            )

    snapshot = proof.get("snapshot")
    if not isinstance(snapshot, dict):
        issues.append("snapshot is missing or not an object")
        snapshot = {}
    records = snapshot.get("records")
    if not isinstance(records, list):
        issues.append("snapshot.records is missing or not an array")
        records = []
    nodes_map = snapshot.get("nodes")
    if not isinstance(nodes_map, dict):
        issues.append("snapshot.nodes is missing or not an object")
        nodes_map = {}
    edges_map = snapshot.get("edges")
    if not isinstance(edges_map, dict):
        issues.append("snapshot.edges is missing or not an object")
        edges_map = {}

    expected_nodes: dict[str, Any] = {}
    expected_edges: dict[str, Any] = {}
    seen_ids: set[str] = set()
    seen_node_ids: set[str] = set()
    expected_prev = GENESIS_HASH
    last_timestamp: Optional[int] = None
    last_record_id = ""

    for index, record in enumerate(records):
        position = index + 1
        if not isinstance(record, dict):
            issues.append(f"record at position {position}: not an object")
            expected_prev = ""
            continue
        try:
            record_type, payload = _record_payload(record)
        except ValueError as exc:
            issues.append(f"record at position {position}: {exc}")
            expected_prev = ""
            continue

        rid = payload.get("id")
        sequence = payload.get("sequence")
        label = f"record at position {position} (sequence {sequence})"
        if not is_int(sequence) or sequence != position:
            issues.append(f"{label}: sequence is not contiguous from 1 (expected {position})")

        if not is_hash_hex(rid):
            issues.append(f"{label}: id is not a 64-character lowercase hex digest")
        if payload.get("blake3") != rid:
            issues.append(f"{label}: blake3 field does not equal id")
        if isinstance(rid, str):
            if rid in seen_ids:
                issues.append(f"{label}: duplicate record id {rid}")
            seen_ids.add(rid)
        else:
            issues.append(f"{label}: id is not a string")

        prev_hash = record.get("prev_hash")
        if prev_hash != expected_prev:
            issues.append(f"{label}: prev_hash does not match the previous record id")
        if not isinstance(lpk, str) or payload.get("public_key") != lpk:
            issues.append(f"{label}: public_key is not the ledger's public key")

        created_at = payload.get("created_at_us")
        if not is_int(created_at):
            issues.append(f"{label}: created_at_us is not an integer")
        else:
            if last_timestamp is not None and created_at < last_timestamp:
                issues.append(
                    f"{label}: timestamp goes backwards ({last_timestamp} -> {created_at})"
                )
            last_timestamp = created_at

        try:
            preimage = record_preimage(record)
            raw = preimage.encode("utf-8")
            digest = blake3_digest(raw)
            computed_b3 = digest.hex()
            computed_sha = sha256_bytes(raw)
            if payload.get("blake3") != computed_b3:
                issues.append(f"{label}: BLAKE3 digest does not match the canonical preimage")
            if payload.get("sha256") != computed_sha:
                issues.append(f"{label}: SHA-256 digest does not match the canonical preimage")
            sig_ok, sig_reason = _ed25519_verify_digest(
                payload.get("public_key", ""),
                digest,
                payload.get("signature", ""),
            )
            if not sig_ok:
                issues.append(f"{label}: {sig_reason}")
        except Exception as exc:  # noqa: BLE001
            issues.append(f"{label}: cannot rebuild canonical preimage: {exc}")

        if record_type == "node":
            parents = payload.get("parents")
            if not isinstance(parents, list):
                issues.append(f"{label}: node parents is not an array")
                parents = []
            seen_parents: set[str] = set()
            for parent in parents:
                if not isinstance(parent, str):
                    issues.append(f"{label}: parent {parent!r} is not a string")
                    continue
                if parent in seen_parents:
                    issues.append(f"{label}: duplicate parent {parent}")
                seen_parents.add(parent)
                if not is_hash_hex(parent):
                    issues.append(f"{label}: parent {parent} is not a full lowercase node id")
                elif parent not in seen_node_ids:
                    issues.append(f"{label}: parent {parent} is not an earlier node in the chain")
            if isinstance(rid, str):
                seen_node_ids.add(rid)
                expected_nodes[rid] = payload
        else:
            for endpoint_name in ("from", "to"):
                endpoint = payload.get(endpoint_name)
                if not isinstance(endpoint, str) or not is_hash_hex(endpoint):
                    issues.append(
                        f"{label}: edge {endpoint_name} {endpoint!r} is not a full lowercase node id"
                    )
                elif endpoint not in seen_node_ids:
                    issues.append(
                        f"{label}: edge {endpoint_name} {endpoint} is not an earlier node in the chain"
                    )
            if isinstance(rid, str):
                expected_edges[rid] = payload

        expected_prev = rid if isinstance(rid, str) else ""
        last_record_id = rid if isinstance(rid, str) else ""

    if expected_nodes != nodes_map:
        issues.append("snapshot.nodes does not exactly mirror the node records in the replay log")
    if expected_edges != edges_map:
        issues.append("snapshot.edges does not exactly mirror the edge records in the replay log")

    expected_head = last_record_id if records else ""
    if snapshot.get("head") != expected_head:
        issues.append(
            f"snapshot head {snapshot.get('head')!r} does not equal the newest record id {expected_head!r}"
        )
    if records and last_timestamp is not None:
        as_of = snapshot.get("as_of_us")
        if not is_int(as_of) or as_of < last_timestamp:
            issues.append(
                f"snapshot as_of_us {as_of!r} precedes the newest included record timestamp {last_timestamp}"
            )

    payload_fields = {
        "format": fmt,
        "issued_at_us": proof.get("issued_at_us"),
        "ledger_public_key": lpk,
        "snapshot": snapshot,
    }
    computed_bundle_hash: Optional[str] = None
    try:
        payload = canonical_json(payload_fields).encode("utf-8")
        bundle_digest = blake3_digest(payload)
        computed_bundle_hash = bundle_digest.hex()
        if proof.get("bundle_hash") != computed_bundle_hash:
            issues.append("bundle_hash does not match the canonical bundle payload")
        sig_ok, sig_reason = _ed25519_verify_digest(
            lpk if isinstance(lpk, str) else "",
            bundle_digest,
            proof.get("signature", ""),
        )
        if not sig_ok:
            issues.append(f"bundle signature: {sig_reason}")
    except Exception as exc:  # noqa: BLE001
        issues.append(f"cannot rebuild the canonical bundle payload: {exc}")

    return {
        "ok": not issues,
        "issues": issues,
        "record_count": len(records),
        "node_count": len(expected_nodes),
        "edge_count": len(expected_edges),
        "head": snapshot.get("head"),
        "ledger_public_key": lpk,
        "bundle_hash": proof.get("bundle_hash"),
        "computed_bundle_hash": computed_bundle_hash,
        "pinned": expected_public_key is not None,
    }


# ---------------------------------------------------------------------------
# Aegis bundle independent verification
# ---------------------------------------------------------------------------


def validate_confinement(confinement: Any) -> tuple[bool, str, bool]:
    """Validate measured confinement evidence.

    Returns ``(ok, detail, measured)``.  Legacy five-field summaries carry no
    measured evidence and return ``measured=False`` (matching the Rust verifier
    which keeps legacy receipts valid); fresh bundles should carry measured
    evidence.
    """
    if not isinstance(confinement, dict):
        return False, "confinement is not an object", False
    for field, expected_type in (
        ("backend", str),
        ("enforced", bool),
        ("policy_id", str),
        ("denial_reporting", bool),
        ("notes", list),
    ):
        if field not in confinement or not isinstance(confinement[field], expected_type):
            return False, f"confinement field {field!r} is missing or has the wrong type", False

    carries_measured = (
        confinement.get("report_schema") is not None
        or confinement.get("landlock_abi") is not None
        or confinement.get("seccomp") is True
        or confinement.get("bpf_lsm") is True
        or confinement.get("cgroup") is not None
        or confinement.get("appcontainer_sid") is not None
    )
    if not carries_measured:
        return True, "legacy confinement summary (no measured evidence)", False
    if confinement.get("report_schema") != CONFINEMENT_REPORT_SCHEMA:
        return (
            False,
            f"measured confinement fields require report_schema {CONFINEMENT_REPORT_SCHEMA!r}",
            True,
        )

    backend = confinement.get("backend")
    abi = confinement.get("landlock_abi")
    seccomp = confinement.get("seccomp") is True
    bpf_lsm = confinement.get("bpf_lsm") is True
    cgroup = confinement.get("cgroup")
    sid = confinement.get("appcontainer_sid")
    enforced = confinement.get("enforced") is True
    denial_reporting = confinement.get("denial_reporting") is True

    if backend == "unconfined":
        if enforced:
            return False, "unconfined backend cannot report enforced=true", True
        if bpf_lsm or cgroup is not None or sid is not None:
            return False, "unconfined backend carries privileged or Windows evidence", True
        if denial_reporting:
            return False, "unconfined backend cannot report denial_reporting=true", True
        return True, "measured confinement evidence: unconfined", True

    if backend == "windows-appcontainer-job":
        if not enforced:
            return False, "Windows AppContainer backend must report enforced=true", True
        if not (isinstance(sid, str) and sid.startswith("S-1-15-2-") and len(sid) > 9):
            return False, "Windows AppContainer backend requires a measured S-1-15-2-* SID", True
        if abi is not None or seccomp or bpf_lsm or cgroup is not None:
            return False, "Windows AppContainer evidence contains Linux-only fields", True
        if denial_reporting:
            return False, "Windows per-operation denial reporting is not implemented; it must be false", True
        return True, "measured confinement evidence: Windows AppContainer SID + Job Object", True

    if backend == "linux-landlock-seccomp":
        if sid is not None or bpf_lsm or cgroup is not None:
            return False, "unprivileged Linux backend carries BPF, cgroup or AppContainer evidence", True
        if not is_int(abi):
            return False, "Linux backend requires a measured landlock_abi", True
        if abi < 1:
            return False, f"Landlock ABI must be >= 1, got {abi}", True
        if enforced and not seccomp:
            return False, "enforced Linux backend requires seccomp=true", True
        return True, "measured confinement evidence: Landlock ABI + seccomp", True

    if backend == "linux-landlock-seccomp-bpf-lsm":
        if sid is not None:
            return False, "Linux backend carries a Windows AppContainer SID", True
        if not is_int(abi):
            return False, "BPF-LSM backend requires a measured landlock_abi", True
        if abi < 1:
            return False, f"Landlock ABI must be >= 1, got {abi}", True
        if not seccomp or not bpf_lsm:
            return False, "BPF-LSM backend requires seccomp=true and bpf_lsm=true", True
        if not enforced:
            return False, "BPF-LSM backend must report enforced=true", True
        if not (isinstance(cgroup, str) and cgroup.strip()):
            return False, "BPF-LSM backend requires a measured cgroup path", True
        return (
            True,
            "measured confinement evidence: Landlock ABI + seccomp + cgroup-scoped BPF-LSM",
            True,
        )

    return False, f"unknown confinement backend {backend!r} with measured evidence", True


def validate_authorization_binding(binding: Any) -> tuple[bool, str]:
    if not isinstance(binding, dict):
        return False, "authorization binding is not an object"
    if binding.get("schema") != AUTHORIZATION_BINDING_SCHEMA:
        return False, f"schema {binding.get('schema')!r} is not {AUTHORIZATION_BINDING_SCHEMA!r}"
    if binding.get("kind") not in ("wag-token", "agent-passport"):
        return False, f"kind {binding.get('kind')!r} is not wag-token or agent-passport"
    if binding.get("algorithm") != "sha-256":
        return False, f"algorithm {binding.get('algorithm')!r} is not sha-256"
    if not is_hash_hex(binding.get("digest")):
        return False, "digest must be 64 lowercase hex characters"
    for field in ("action_id", "issuer"):
        if field in binding and binding[field] is not None:
            text = binding[field]
            if not isinstance(text, str) or not text.strip():
                return False, f"{field} must not be empty when present"
            if len(text) > 256:
                return False, f"{field} must be at most 256 characters"
    return True, "authorization binding structure is valid"


def recompute_receipt_id(receipt: dict[str, Any]) -> str:
    copy = dict(receipt)
    copy.pop("id", None)
    return sha256_prefixed("qat-aegis/receipt/v1", canonical_json(copy))


def recompute_effect_root(effects: list[Any]) -> str:
    return sha256_prefixed("qat-aegis/effects/v1", canonical_json(effects))


def _manifest_root(tree: Any) -> tuple[str, list[str]]:
    problems: list[str] = []
    if not isinstance(tree, dict):
        raise ValueError("tree manifest is not an object")
    files = tree.get("files")
    if not isinstance(files, list):
        raise ValueError("tree manifest files is not an array")
    if tree.get("schema") != TREE_SCHEMA:
        problems.append(f"schema {tree.get('schema')!r} != {TREE_SCHEMA!r}")
    if tree.get("file_count") != len(files):
        problems.append(f"file_count {tree.get('file_count')!r} != {len(files)}")
    total = 0
    paths: list[str] = []
    for entry in files:
        if not isinstance(entry, dict):
            problems.append("non-object file entry")
            continue
        size = entry.get("size")
        if not is_int(size) or size < 0:
            problems.append(f"invalid size in entry {entry.get('path')!r}")
        else:
            total += size
        path = entry.get("path")
        if isinstance(path, str):
            paths.append(path)
        else:
            problems.append("non-string path")
    if tree.get("total_bytes") != total:
        problems.append(f"total_bytes {tree.get('total_bytes')!r} != {total}")
    if paths != sorted(paths):
        problems.append("files are not sorted by path")
    return sha256_prefixed("qat-aegis/tree/v1", canonical_json(tree)), problems


def recompute_tree_diff(before: Any, after: Any) -> list[dict[str, Any]]:
    def by_path(tree: Any) -> dict[str, dict[str, Any]]:
        if not isinstance(tree, dict) or not isinstance(tree.get("files"), list):
            raise ValueError("invalid tree manifest")
        out: dict[str, dict[str, Any]] = {}
        for entry in tree["files"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                raise ValueError("invalid tree entry")
            out[entry["path"]] = entry
        return out

    def digest(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "sha256": entry.get("sha256"),
            "blake3": entry.get("blake3"),
            "bytes": entry.get("size"),
        }

    before_map = by_path(before)
    after_map = by_path(after)
    out: list[dict[str, Any]] = []
    for path in sorted(set(before_map) | set(after_map)):
        old = before_map.get(path)
        new = after_map.get(path)
        if old is not None and new is not None:
            if old.get("sha256") == new.get("sha256"):
                continue
            out.append(
                {
                    "kind": "modified",
                    "path": path,
                    "before": digest(old),
                    "after": digest(new),
                    "bytes_changed": new.get("size"),
                }
            )
        elif new is not None:
            out.append(
                {
                    "kind": "created",
                    "path": path,
                    "before": None,
                    "after": digest(new),
                    "bytes_changed": new.get("size"),
                }
            )
        else:
            assert old is not None
            out.append(
                {
                    "kind": "deleted",
                    "path": path,
                    "before": digest(old),
                    "after": None,
                    "bytes_changed": 0,
                }
            )
    return out


def _normalize_glob(text: str) -> str:
    normal = text.replace("\\", "/")
    while normal.startswith("./"):
        normal = normal[2:]
    return normal.rstrip("/")


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _segment_matches(pattern: str, text: str) -> bool:
    p = pattern.encode("utf-8")
    t = text.encode("utf-8")
    dp = [[False] * (len(t) + 1) for _ in range(len(p) + 1)]
    dp[0][0] = True
    for i in range(1, len(p) + 1):
        if p[i - 1] == ord("*"):
            dp[i][0] = dp[i - 1][0]
    for i in range(1, len(p) + 1):
        for j in range(1, len(t) + 1):
            if p[i - 1] == ord("*"):
                dp[i][j] = dp[i - 1][j] or dp[i][j - 1]
            elif p[i - 1] == ord("?"):
                dp[i][j] = dp[i - 1][j - 1]
            else:
                dp[i][j] = p[i - 1] == t[j - 1] and dp[i - 1][j - 1]
    return dp[len(p)][len(t)]


def glob_matches(pattern: str, path: str, case_insensitive: bool = False) -> bool:
    """Mirror of qat-aegis/src/glob.rs."""
    pattern_n = _normalize_glob(pattern)
    path_n = _normalize_glob(path)
    if case_insensitive:
        pattern_n = _ascii_lower(pattern_n)
        path_n = _ascii_lower(path_n)
    if path_n.startswith("/") or any(seg in (".", "..") for seg in path_n.split("/")):
        return False
    p = [seg for seg in pattern_n.split("/") if seg]
    s = [seg for seg in path_n.split("/") if seg]
    if not p:
        return not s
    p_len, s_len = len(p), len(s)
    dp = [[False] * (s_len + 1) for _ in range(p_len + 1)]
    dp[p_len][s_len] = True
    for i in range(p_len - 1, -1, -1):
        for j in range(s_len, -1, -1):
            if p[i] == "**":
                dp[i][j] = dp[i + 1][j] or (j < s_len and dp[i][j + 1])
            else:
                dp[i][j] = (
                    j < s_len
                    and _segment_matches(p[i], s[j])
                    and dp[i + 1][j + 1]
                )
    return dp[0][0]


def _matches_any(patterns: Iterable[str], path: str, case_insensitive: bool) -> bool:
    return any(glob_matches(pattern, path, case_insensitive) for pattern in patterns)


def evaluate_policy(
    policy: dict[str, Any],
    effects: list[dict[str, Any]],
    execution: dict[str, Any],
    case_insensitive: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Deterministic policy verdict, mirroring receipt.rs."""
    recomputed: list[dict[str, Any]] = []
    allow_write = policy["allow_write"]
    deny_write = policy["deny_write"]
    allow_delete = bool(policy["allow_delete"])
    for signed in effects:
        effect = dict(signed)
        path = effect["path"]
        reasons: list[str] = []
        if _matches_any(deny_write, path, case_insensitive):
            reasons.append("denied_path")
        else:
            if not _matches_any(allow_write, path, case_insensitive):
                reasons.append("write_not_allowed")
            if effect.get("kind") == "deleted" and not allow_delete:
                reasons.append("delete_not_allowed")
        effect["allowed"] = not reasons
        effect["reasons"] = reasons
        recomputed.append(effect)

    total_files = len(recomputed)
    total_bytes = sum(effect.get("bytes_changed", 0) for effect in recomputed)
    global_reasons: list[str] = []
    if total_files > policy["max_files_changed"]:
        global_reasons.append("max_files_changed_exceeded")
    if total_bytes > policy["max_bytes_changed"]:
        global_reasons.append("max_bytes_changed_exceeded")
    timed_out = execution.get("timed_out") is True
    exit_code = execution.get("exit_code")
    succeeded = (not timed_out) and exit_code == 0 and is_int(exit_code)
    if timed_out:
        global_reasons.append("execution_timed_out")
    elif policy.get("commit_only_on_success", False) and not succeeded:
        if exit_code is not None:
            global_reasons.append("command_exited_nonzero")
        else:
            global_reasons.append("command_not_successful")

    reasons: list[str] = []
    for effect in recomputed:
        for reason in effect["reasons"]:
            if reason not in reasons:
                reasons.append(reason)
    for reason in global_reasons:
        if reason not in reasons:
            reasons.append(reason)
    outcome = (
        "allow"
        if all(effect["allowed"] for effect in recomputed) and not global_reasons
        else "block"
    )
    return {"outcome": outcome, "reasons": reasons}, recomputed


def _effect_nodes_check(
    bundle: dict[str, Any], receipt: dict[str, Any], nodes: dict[str, Any]
) -> tuple[bool, str]:
    ledger = bundle.get("ledger")
    if not isinstance(ledger, dict):
        return False, "bundle.ledger is missing"
    effect_ids = ledger.get("effect_node_ids")
    effects = receipt.get("effects")
    if not isinstance(effect_ids, list) or not isinstance(effects, list):
        return False, "effect node ids or receipt effects missing"
    if len(effect_ids) != len(effects):
        return False, f"effect node count {len(effect_ids)} != receipt effects {len(effects)}"
    receipt_id = receipt.get("id", "")
    for index, (node_id, effect) in enumerate(zip(effect_ids, effects)):
        node = nodes.get(node_id) if isinstance(node_id, str) else None
        if not isinstance(node, dict):
            return False, f"effect node {node_id!r} is missing from snapshot.nodes"
        attributes = node.get("attributes")
        if not isinstance(attributes, dict):
            return False, f"effect node {index} has no attributes"
        if node.get("kind") != "patch":
            return False, f"effect node {index} kind is {node.get('kind')!r}, expected patch"
        if node.get("parents") != []:
            return False, f"effect node {index} must have no parents"
        if attributes.get("schema") != EFFECT_NODE_SCHEMA:
            return False, f"effect node {index} schema is {attributes.get('schema')!r}"
        if attributes.get("tx_id") != receipt_id:
            return False, f"effect node {index} tx_id does not match receipt id"
        stored_index = attributes.get("index")
        if not is_int(stored_index) or stored_index != index:
            return False, f"effect node {index} index mismatch: {stored_index!r}"
        if attributes.get("effect") != effect:
            return False, f"effect node {index} embedded effect does not match receipt"
    return True, f"{len(effect_ids)} effect node(s) are signed and bind the receipt"


def _transaction_node_check(
    bundle: dict[str, Any], receipt: dict[str, Any], nodes: dict[str, Any]
) -> tuple[bool, str]:
    ledger = bundle.get("ledger")
    if not isinstance(ledger, dict):
        return False, "bundle.ledger is missing"
    node_id = ledger.get("transaction_node_id")
    node = nodes.get(node_id) if isinstance(node_id, str) else None
    if not isinstance(node, dict):
        return False, "transaction node missing from snapshot.nodes"
    if node.get("kind") != "skill_artifact":
        return False, f"transaction node kind is {node.get('kind')!r}"
    attributes = node.get("attributes")
    if not isinstance(attributes, dict):
        return False, "transaction node has no attributes"
    if attributes.get("schema") != TRANSACTION_NODE_SCHEMA:
        return False, f"transaction node schema is {attributes.get('schema')!r}"
    receipt_id = receipt.get("id", "")
    if attributes.get("receipt_id") != receipt_id:
        return False, "transaction node receipt_id does not match receipt id"
    if attributes.get("receipt") != receipt:
        return False, "transaction node embedded receipt differs from bundle receipt"
    effect_ids = ledger.get("effect_node_ids")
    stored_ids = attributes.get("effect_node_ids")
    if stored_ids != effect_ids:
        return False, "transaction node effect_node_ids differ from bundle ledger"
    if node.get("parents") != effect_ids:
        return False, "transaction node parents are not the effect node ids"
    return True, "signed transaction node embeds the exact receipt and effect parents"


def _decision_node_check(
    bundle: dict[str, Any], receipt: dict[str, Any], nodes: dict[str, Any]
) -> tuple[bool, str]:
    ledger = bundle.get("ledger")
    if not isinstance(ledger, dict):
        return False, "bundle.ledger is missing"
    node_id = ledger.get("decision_node_id")
    node = nodes.get(node_id) if isinstance(node_id, str) else None
    if not isinstance(node, dict):
        return False, "decision node missing from snapshot.nodes"
    if node.get("kind") != "skill_artifact":
        return False, f"decision node kind is {node.get('kind')!r}"
    attributes = node.get("attributes")
    if not isinstance(attributes, dict):
        return False, "decision node has no attributes"
    if attributes.get("schema") != DECISION_NODE_SCHEMA:
        return False, f"decision node schema is {attributes.get('schema')!r}"
    receipt_id = receipt.get("id", "")
    if attributes.get("receipt_id") != receipt_id:
        return False, "decision node receipt_id does not match receipt id"
    decision = receipt.get("decision", {}) if isinstance(receipt.get("decision"), dict) else {}
    commit = receipt.get("commit", {}) if isinstance(receipt.get("commit"), dict) else {}
    if attributes.get("outcome") != decision.get("outcome"):
        return False, "decision node outcome differs from receipt"
    if attributes.get("reasons") != decision.get("reasons"):
        return False, "decision node reasons differ from receipt"
    if attributes.get("policy_hash") != receipt.get("policy_hash"):
        return False, "decision node policy_hash differs from receipt"
    if attributes.get("commit_status") != commit.get("status"):
        return False, "decision node commit_status differs from receipt"
    transaction_id = ledger.get("transaction_node_id")
    if node.get("parents") != [transaction_id]:
        return False, "decision node parent is not the transaction node"
    return True, "signed decision node matches the receipt verdict and policy hash"


def _commit_consistency_check(receipt: dict[str, Any]) -> tuple[bool, str]:
    decision = receipt.get("decision", {}) if isinstance(receipt.get("decision"), dict) else {}
    commit = receipt.get("commit", {}) if isinstance(receipt.get("commit"), dict) else {}
    confinement = (
        receipt.get("confinement", {})
        if isinstance(receipt.get("confinement"), dict)
        else {}
    )
    effects = receipt.get("effects", []) if isinstance(receipt.get("effects"), list) else []
    outcome = decision.get("outcome")
    requested = commit.get("requested")
    status = commit.get("status")
    problems: list[str] = []
    if confinement.get("enforced") is not True:
        problems.append(
            "transaction was not OS-confined (confinement.enforced=false); Aegis only verifies confined trials"
        )
    expected_written = sum(
        1 for effect in effects if isinstance(effect, dict) and effect.get("kind") in ("created", "modified")
    )
    expected_deleted = sum(
        1 for effect in effects if isinstance(effect, dict) and effect.get("kind") == "deleted"
    )
    status_allowed = (requested, outcome, status) in {
        (False, "allow", "dry_run"),
        (False, "block", "blocked"),
        (True, "block", "rolled_back"),
        (True, "allow", "committed"),
        (True, "allow", "failed"),
    }
    if not status_allowed:
        problems.append(
            f"status {status!r} is invalid for requested={requested!r} outcome={outcome!r}"
        )
    if status == "committed":
        if commit.get("post_matches_after") is not True:
            problems.append("committed transaction did not verify its post-commit tree")
        if commit.get("post_root") != receipt.get("after_root"):
            problems.append("committed post root does not equal the signed after root")
        if commit.get("files_written") != expected_written or commit.get("files_deleted") != expected_deleted:
            problems.append("committed file counts do not match the effects")
        if commit.get("error") is not None:
            problems.append("committed transaction carries an error")
    elif status == "failed":
        error = commit.get("error")
        if not isinstance(error, str) or not error:
            problems.append("failed commit has no error")
        elif "rollback was incomplete" in error:
            problems.append(
                "rollback was incomplete; the workspace may be partially changed and this receipt is not a valid success or safe-failure record"
            )
    elif status in ("dry_run", "blocked", "rolled_back"):
        if commit.get("files_written") != 0 or commit.get("files_deleted") != 0:
            problems.append("non-committing transaction reports changed files")
        if commit.get("post_root") is not None or commit.get("error") is not None:
            problems.append("non-committing transaction carries commit output")
    if problems:
        return False, "; ".join(problems)
    return (
        True,
        f"commit state {status!r} is consistent with outcome {outcome!r} "
        f"({commit.get('files_written')} written, {commit.get('files_deleted')} deleted)",
    )


def verify_aegis_bundle(
    bundle: Any, expected_public_key: Optional[str] = None
) -> dict[str, Any]:
    """Independently verify an Aegis effect bundle."""
    pinned = expected_public_key is not None
    if not isinstance(bundle, dict):
        checks = [_check("bundle-shape", False, "bundle is not a JSON object")]
        return {
            "schema": VERIFY_REPORT_SCHEMA,
            "ok": False,
            "valid": False,
            "checks": checks,
            "issues": ["bundle-shape: bundle is not a JSON object"],
            "receipt_id": None,
            "proof_head": None,
            "ledger_public_key": None,
            "key_pinned": pinned,
            "verification_mode": "pinned" if pinned else "self-consistent",
            "confinement_measured": False,
            "proof": None,
        }

    receipt = bundle.get("receipt")
    if not isinstance(receipt, dict):
        receipt = {}
    proof = bundle.get("proof")
    ledger = bundle.get("ledger")
    if not isinstance(ledger, dict):
        ledger = {}
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def add(item: dict[str, Any]) -> None:
        checks.append(item)
        if not item["ok"]:
            issues.append(f"{item['id']}: {item['detail']}")

    # 1. Full embedded Sijill proof
    proof_result = verify_sijill_bundle(proof, expected_public_key)
    if proof_result["ok"]:
        proof_detail = (
            f"Sijill verifies: {proof_result['record_count']} record(s), "
            f"head {proof_result['head']}, key {proof_result['ledger_public_key']}"
        )
    else:
        proof_detail = "Sijill verification failed: " + "; ".join(proof_result["issues"][:12])
        if len(proof_result["issues"]) > 12:
            proof_detail += f" (+{len(proof_result['issues']) - 12} more)"
    add(_check("proof", proof_result["ok"], proof_detail))

    # 2. Ledger public key match
    add(
        _safe_check(
            "ledger-public-key",
            lambda: (
                ledger.get("public_key") == proof_result.get("ledger_public_key"),
                "bundle ledger public key matches the signed proof"
                if ledger.get("public_key") == proof_result.get("ledger_public_key")
                else "bundle ledger public key does not match the signed proof",
            ),
        )
    )

    # 3. Schema checks + authorization binding structure
    def schemas_check() -> tuple[bool, str]:
        ok = bundle.get("schema") == BUNDLE_SCHEMA and receipt.get("schema") == RECEIPT_SCHEMA
        details = [
            f"bundle schema {bundle.get('schema')!r}, receipt schema {receipt.get('schema')!r}"
        ]
        binding = receipt.get("authorization")
        if binding is None:
            details.append("authorization binding absent")
        else:
            bind_ok, bind_detail = validate_authorization_binding(binding)
            if not bind_ok:
                ok = False
            details.append(f"authorization binding present: {bind_detail}")
        return ok, "; ".join(details)

    add(_safe_check("schemas", schemas_check))

    # 4. Measured confinement evidence (split out as its own explicit check)
    confinement = receipt.get("confinement")
    conf_ok, conf_detail, conf_measured = validate_confinement(confinement)
    add(
        _check(
            "confinement-evidence",
            conf_ok,
            conf_detail,
            measured_evidence=conf_measured,
        )
    )

    # 5. Receipt content id
    def receipt_id_check() -> tuple[bool, str]:
        recorded = receipt.get("id")
        if not isinstance(recorded, str) or not recorded:
            return False, "receipt has no id"
        computed = recompute_receipt_id(receipt)
        if recorded == computed:
            return True, f"receipt id recomputes: {computed}"
        return False, f"receipt id mismatch: recorded {recorded!r}, recomputed {computed}"

    add(_safe_check("receipt-id", receipt_id_check))

    # 6. Tree roots
    def tree_roots_check() -> tuple[bool, str]:
        before_root, before_issues = _manifest_root(bundle.get("tree_before"))
        after_root, after_issues = _manifest_root(bundle.get("tree_after"))
        before_match = before_root == receipt.get("before_root")
        after_match = after_root == receipt.get("after_root")
        ok = before_match and after_match and not before_issues and not after_issues
        details = (
            f"before {'matches' if before_match else 'MISMATCH'} "
            f"({bundle.get('tree_before', {}).get('file_count')} files), "
            f"after {'matches' if after_match else 'MISMATCH'} "
            f"({bundle.get('tree_after', {}).get('file_count')} files)"
        )
        if before_issues:
            details += "; before manifest issues: " + "; ".join(before_issues)
        if after_issues:
            details += "; after manifest issues: " + "; ".join(after_issues)
        return ok, details

    add(_safe_check("tree-roots", tree_roots_check))

    # 7. Effect diff against signed effects
    def effect_diff_check() -> tuple[bool, str]:
        diff = recompute_tree_diff(bundle.get("tree_before"), bundle.get("tree_after"))
        signed = receipt.get("effects")
        if not isinstance(signed, list):
            return False, "receipt effects is missing or not an array"
        ok = len(diff) == len(signed)
        if ok:
            for observed, expected in zip(diff, signed):
                if not isinstance(expected, dict):
                    ok = False
                    break
                for field in ("kind", "path", "before", "after", "bytes_changed"):
                    if observed.get(field) != expected.get(field):
                        ok = False
                        break
                if not ok:
                    break
        if ok:
            return True, f"{len(diff)} effect(s) recomputed from the trees and match the signed receipt"
        return (
            False,
            f"tree diff ({len(diff)} effect(s)) does not match receipt effects ({len(signed)})",
        )

    add(_safe_check("effect-diff", effect_diff_check))

    # 8. Policy hash
    def policy_hash_check() -> tuple[bool, str]:
        policy = receipt.get("policy")
        computed = sha256_prefixed("qat-aegis/policy/v1", canonical_json(policy))
        if computed == receipt.get("policy_hash"):
            return True, f"policy hash recomputes: {computed}"
        return (
            False,
            f"policy hash mismatch: receipt {receipt.get('policy_hash')}, recomputed {computed}",
        )

    add(_safe_check("policy-hash", policy_hash_check))

    # 9. Policy verdict
    def policy_verdict_check() -> tuple[bool, str]:
        policy = receipt.get("policy")
        effects = receipt.get("effects")
        execution = receipt.get("execution")
        if not isinstance(policy, dict) or not isinstance(effects, list) or not isinstance(execution, dict):
            return False, "policy, effects or execution missing"
        backend = str(confinement.get("backend", "")) if isinstance(confinement, dict) else ""
        case_insensitive = _ascii_lower(backend).startswith("windows")
        decision, recomputed = evaluate_policy(policy, effects, execution, case_insensitive)
        signed_decision = receipt.get("decision")
        decision_ok = (
            isinstance(signed_decision, dict)
            and decision["outcome"] == signed_decision.get("outcome")
            and decision["reasons"] == signed_decision.get("reasons")
        )
        effects_ok = len(recomputed) == len(effects) and all(
            isinstance(signed, dict)
            and recomputed_e.get("allowed") == signed.get("allowed")
            and recomputed_e.get("reasons") == signed.get("reasons")
            for recomputed_e, signed in zip(recomputed, effects)
        )
        if decision_ok and effects_ok:
            return (
                True,
                f"policy verdict recomputes: {decision['outcome']} {decision['reasons']}",
            )
        signed_summary = (
            signed_decision.get("outcome") if isinstance(signed_decision, dict) else None,
            signed_decision.get("reasons") if isinstance(signed_decision, dict) else None,
        )
        return (
            False,
            f"policy verdict mismatch: receipt {signed_summary}, "
            f"recomputed ({decision['outcome']!r}, {decision['reasons']!r}), effects_ok={effects_ok}",
        )

    add(_safe_check("policy-verdict", policy_verdict_check))

    # 10. Effect root
    def effect_root_check() -> tuple[bool, str]:
        computed = recompute_effect_root(receipt.get("effects"))
        if computed == receipt.get("effect_root"):
            return True, f"effect root recomputes: {computed}"
        return (
            False,
            f"effect root mismatch: receipt {receipt.get('effect_root')}, recomputed {computed}",
        )

    add(_safe_check("effect-root", effect_root_check))

    # Nodes map for ledger-node checks
    proof_snapshot = proof.get("snapshot") if isinstance(proof, dict) else None
    raw_nodes = proof_snapshot.get("nodes") if isinstance(proof_snapshot, dict) else None
    nodes = raw_nodes if isinstance(raw_nodes, dict) else {}

    # 11-13. Ledger nodes
    add(_safe_check("effect-nodes", lambda: _effect_nodes_check(bundle, receipt, nodes)))
    add(_safe_check("transaction-node", lambda: _transaction_node_check(bundle, receipt, nodes)))
    add(_safe_check("decision-node", lambda: _decision_node_check(bundle, receipt, nodes)))

    # 14. Ledger anchors
    def ledger_anchors_check() -> tuple[bool, str]:
        proof_head = proof_snapshot.get("head") if isinstance(proof_snapshot, dict) else None
        decision_id = ledger.get("decision_node_id")
        transaction_id = ledger.get("transaction_node_id")
        ok = (
            ledger.get("proof_head") == proof_head
            and ledger.get("proof_head") == decision_id
            and isinstance(decision_id, str)
            and decision_id in nodes
            and isinstance(transaction_id, str)
            and transaction_id in nodes
        )
        return (
            ok,
            "signed proof head is the decision node and contains the transaction"
            if ok
            else "proof head, decision node id and transaction anchors disagree",
        )

    add(_safe_check("ledger-anchors", ledger_anchors_check))

    # 15. Commit consistency
    add(_safe_check("commit-consistency", lambda: _commit_consistency_check(receipt)))

    # Optional authorization binding content check (only when present)
    if receipt.get("authorization") is not None:
        def auth_check() -> tuple[bool, str]:
            binding = receipt.get("authorization")
            ok, detail = validate_authorization_binding(binding)
            if not ok:
                return False, f"receipt authorization binding is structurally invalid: {detail}"
            return (
                True,
                f"receipt binds authorization kind={binding['kind']} "
                f"algorithm={binding['algorithm']} digest={binding['digest']} "
                "(hash binding only; the token or passport itself is not validated)",
            )

        add(_safe_check("authorization-binding", auth_check))

    valid = all(check["ok"] for check in checks)
    return {
        "schema": VERIFY_REPORT_SCHEMA,
        "ok": valid,
        "valid": valid,
        "checks": checks,
        "issues": issues,
        "receipt_id": receipt.get("id"),
        "proof_head": proof_snapshot.get("head") if isinstance(proof_snapshot, dict) else None,
        "ledger_public_key": ledger.get("public_key"),
        "key_pinned": pinned,
        "verification_mode": "pinned" if pinned else "self-consistent",
        "confinement_measured": conf_measured,
        "confinement_backend": confinement.get("backend") if isinstance(confinement, dict) else None,
        "proof": proof_result,
    }


def verify_proof_file(path: os.PathLike[str] | str, expected_public_key: Optional[str] = None) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        proof = json.load(handle)
    return verify_sijill_bundle(proof, expected_public_key)


def verify_bundle_file(path: os.PathLike[str] | str, expected_public_key: Optional[str] = None) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        bundle = json.load(handle)
    return verify_aegis_bundle(bundle, expected_public_key)


# ---------------------------------------------------------------------------
# EAT / CWT (COSE_Sign1) and attestation binding verification
# ---------------------------------------------------------------------------

CLAIM_SLOTS_BY_INT = {
    1: "iss",
    2: "sub",
    3: "aud",
    4: "exp",
    5: "nbf",
    6: "iat",
    7: "cti",
    10: "nonce",
    256: "ueid",
    258: "oemid",
    259: "hwmodel",
    260: "hwversion",
    263: "dbgstat",
    1000: "measurement",
    1001: "subject_digest",
    1002: "report_data",
}
CLAIM_SLOTS_BY_TEXT = {
    "iss": "iss",
    "sub": "sub",
    "aud": "aud",
    "exp": "exp",
    "nbf": "nbf",
    "iat": "iat",
    "cti": "cti",
    "eat_nonce": "nonce",
    "nonce": "nonce",
    "ueid": "ueid",
    "oemid": "oemid",
    "hwmodel": "hwmodel",
    "hwversion": "hwversion",
    "dbgstat": "dbgstat",
    "measurement": "measurement",
    "subject_digest": "subject_digest",
    "report_data": "report_data",
}
DEBUG_STATUS_NAMES = {
    "enabled": 0,
    "disabled": 1,
    "disabled-since-boot": 2,
    "disabled-permanently": 3,
    "disabled-fully-and-permanently": 4,
}


def _decode_cbor_exact(data: bytes) -> Any:
    import cbor2  # imported lazily; only EAT/CWT needs it

    stream = __import__("io").BytesIO(data)
    value = cbor2.CBORDecoder(stream).decode()
    if stream.tell() != len(data):
        raise ValueError(f"trailing bytes after CBOR item: {len(data) - stream.tell()}")
    return value


def _cbor_tag_parts(value: Any) -> tuple[Optional[int], Any]:
    import cbor2

    if isinstance(value, cbor2.CBORTag):
        return value.tag, value.value
    return None, value


def _parse_cose_sign1(token_bytes: bytes) -> tuple[bytes, dict[int, Any], bytes, bytes, str]:
    """Parse COSE_Sign1 and return protected bytes, headers, payload, signature, alg."""
    outer_tag, value = _cbor_tag_parts(_decode_cbor_exact(token_bytes))
    was_cwt = False
    was_sign1 = False
    if outer_tag == 61:
        was_cwt = True
        inner_tag, value = _cbor_tag_parts(value)
        if inner_tag == 18:
            was_sign1 = True
        elif inner_tag is not None:
            raise ValueError(f"unsupported CBOR tag {inner_tag} inside tag 61")
    elif outer_tag == 18:
        was_sign1 = True
    elif outer_tag is not None:
        raise ValueError(f"unsupported CBOR tag {outer_tag}")
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise ValueError("COSE_Sign1 is not a 4-element array")
    protected_bstr, unprotected, payload_bstr, signature = value
    if not isinstance(protected_bstr, bytes):
        raise ValueError("COSE_Sign1 protected header is not a byte string")
    if not isinstance(unprotected, Mapping):
        raise ValueError("COSE_Sign1 unprotected header is not a map")
    if payload_bstr is None:
        raise ValueError("detached COSE_Sign1 payload is unsupported")
    if not isinstance(payload_bstr, bytes):
        raise ValueError("COSE_Sign1 payload is not a byte string")
    if not isinstance(signature, bytes):
        raise ValueError("COSE_Sign1 signature is not a byte string")
    protected = _decode_cbor_exact(protected_bstr)
    if not isinstance(protected, Mapping):
        raise ValueError("COSE protected header is not a CBOR map")
    if 2 in protected and protected[2]:
        raise ValueError("protected crit header is present; only alg is supported")
    protected_alg = protected.get(1)
    unprotected_alg = unprotected.get(1)
    if unprotected_alg is not None and unprotected_alg != protected_alg:
        raise ValueError("unprotected alg header conflicts with protected alg header")
    if protected_alg not in (-7, -8):
        raise ValueError(f"protected alg {protected_alg!r} is not ES256(-7) or EdDSA(-8)")
    alg = "es256" if protected_alg == -7 else "eddsa"
    return protected_bstr, protected, payload_bstr, signature, alg


def _cose_signature_ok(alg: str, public_key_bytes: bytes, tbs: bytes, signature: bytes) -> bool:
    try:
        if alg == "es256":
            if len(signature) != 64:
                return False
            if len(public_key_bytes) == 64:
                public_key_bytes = b"\x04" + public_key_bytes
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key_bytes)
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der = encode_dss_signature(r, s)
            key.verify(der, tbs, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == "eddsa":
            if len(public_key_bytes) != 32 or len(signature) != 64:
                return False
            Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, tbs)
            return True
        return False
    except Exception:  # noqa: BLE001
        return False


def _canonical_cose_tbs(protected_bstr: bytes, payload_bstr: bytes) -> bytes:
    import cbor2

    try:
        return cbor2.dumps(["Signature1", protected_bstr, b"", payload_bstr], canonical=True)
    except TypeError:
        return cbor2.dumps(["Signature1", protected_bstr, b"", payload_bstr])


def _claim_bytes(value: Any, name: str, allow_hex_text: bool) -> str:
    if isinstance(value, bytes) and value:
        return value.hex()
    if allow_hex_text and isinstance(value, str):
        text = value.strip()
        if text.startswith(("0x", "0X")):
            text = text[2:]
        if text and len(text) % 2 == 0:
            try:
                bytes.fromhex(text)
                return text.lower()
            except ValueError:
                pass
    raise ValueError(f"claim {name} must be non-empty bytes or valid hex text")


def _cbor_json_value(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return [_cbor_json_value(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _cbor_json_value(item) for key, item in value.items()}
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise ValueError(f"unsupported CBOR claim value type: {type(value).__name__}")


def parse_eat_claims(payload_bytes: bytes) -> dict[str, Any]:
    """Parse the EAT/CWT claim profile into the same JSON shape as qat-attest."""
    value = _decode_cbor_exact(payload_bytes)
    if not isinstance(value, Mapping):
        raise ValueError("claims payload is not a CBOR map")
    claims: dict[str, Any] = {}
    seen_slots: set[str] = set()
    for key, raw in value.items():
        if is_int(key):
            slot = CLAIM_SLOTS_BY_INT.get(int(key))
        elif isinstance(key, str):
            slot = CLAIM_SLOTS_BY_TEXT.get(key)
        else:
            slot = None
        if slot is None:
            continue
        if slot in seen_slots:
            raise ValueError(f"duplicate claim key {key!r}")
        seen_slots.add(slot)
        if slot in ("iss", "sub"):
            if not isinstance(raw, str):
                raise ValueError(f"claim {slot} must be text")
            claims[slot] = raw
        elif slot == "aud":
            if isinstance(raw, str):
                claims["aud"] = raw
            elif isinstance(raw, (list, tuple)) and raw and all(isinstance(x, str) for x in raw):
                claims["aud"] = list(raw)
            else:
                raise ValueError("claim aud must be text or non-empty array of text")
        elif slot in ("exp", "nbf", "iat"):
            if not is_int(raw):
                raise ValueError(f"claim {slot} must be an integer")
            claims[slot] = raw
        elif slot == "cti":
            if not isinstance(raw, bytes):
                raise ValueError("claim cti must be bytes")
            claims["cti"] = raw.hex()
        elif slot in ("nonce", "ueid", "hwmodel"):
            if isinstance(raw, (list, tuple)):
                raise ValueError("eat_nonce arrays are not supported by this single-nonce profile")
            claims[slot] = _claim_bytes(raw, slot, False)
        elif slot == "oemid":
            if isinstance(raw, bytes):
                claims["oemid"] = raw.hex()
            elif isinstance(raw, (int, str)) and not isinstance(raw, bool):
                claims["oemid"] = raw
            else:
                raise ValueError("claim oemid must be int, bytes, or text")
        elif slot == "hwversion":
            claims["hwversion"] = _cbor_json_value(raw)
        elif slot == "dbgstat":
            if is_int(raw):
                code = int(raw)
            elif isinstance(raw, str):
                code = DEBUG_STATUS_NAMES.get(raw, -1)
            else:
                raise ValueError("claim dbgstat must be integer or registered text name")
            if code not in (0, 1, 2, 3, 4):
                raise ValueError(f"claim dbgstat value {raw!r} is not registered")
            claims["dbgstat"] = code
        elif slot in ("measurement", "subject_digest", "report_data"):
            claims[slot] = _claim_bytes(raw, slot, True)
    if "subject_digest" in claims and "report_data" in claims:
        if claims["subject_digest"] != claims["report_data"]:
            raise ValueError("subject_digest and report_data claims are both present but disagree")
    return claims


def verify_eat_token(
    token_bytes: bytes,
    *,
    algorithm: str,
    trust_key: bytes,
    policy: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Verify a COSE_Sign1 EAT/CWT token under a pinned public key.

    ``policy`` (optional) keys: ``expected_nonce`` (hex), ``expected_measurement``
    (hex), ``expected_subject_digest`` (hex), ``require_secure`` (bool),
    ``now_unix_secs`` (int), ``clock_skew_secs`` (int).
    """
    alg = algorithm.lower()
    issues: list[str] = []
    checks: list[dict[str, Any]] = []
    if alg not in ("es256", "eddsa"):
        return {
            "ok": False,
            "issues": [f"unsupported algorithm {algorithm!r}"],
            "checks": [],
            "claims": {},
            "algorithm": algorithm,
        }
    if alg == "es256" and len(trust_key) == 64:
        public_key_bytes = b"\x04" + trust_key
    else:
        public_key_bytes = trust_key

    try:
        protected_bstr, _protected, payload_bstr, signature, token_alg = _parse_cose_sign1(token_bytes)
        checks.append(_check("cose-parse", True, "COSE_Sign1 parsed"))
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "issues": [f"cose-parse: {exc}"],
            "checks": [_check("cose-parse", False, str(exc))],
            "claims": {},
            "algorithm": alg,
            "evidence_sha256": sha256_bytes(token_bytes),
        }

    if token_alg != alg:
        issues.append(f"algorithm mismatch: token protected alg is {token_alg}, expected {alg}")
        checks.append(_check("cose-alg", False, f"token alg {token_alg} != expected {alg}"))
    else:
        checks.append(_check("cose-alg", True, f"protected alg matches {alg}"))

    tbs = _canonical_cose_tbs(protected_bstr, payload_bstr)
    sig_ok = _cose_signature_ok(alg, public_key_bytes, tbs, signature)
    checks.append(_check("cose-signature", sig_ok, "COSE_Sign1 signature verifies" if sig_ok else "COSE_Sign1 signature is invalid"))
    if not sig_ok:
        issues.append("COSE_Sign1 signature did not verify under the pinned trust key")

    claims: dict[str, Any] = {}
    try:
        claims = parse_eat_claims(payload_bstr)
        checks.append(_check("cwt-claims", True, f"parsed claims: {', '.join(sorted(claims)) or '(empty)'}"))
    except Exception as exc:  # noqa: BLE001
        issues.append(f"claims: {exc}")
        checks.append(_check("cwt-claims", False, str(exc)))

    # Pinned-key fingerprint (canonical uncompressed SEC1 / raw Ed25519).
    if alg == "es256" and len(public_key_bytes) == 64:
        public_key_bytes = b"\x04" + public_key_bytes
    fingerprint = sha256_bytes(public_key_bytes)
    checks.append(_check("trust-key-fingerprint", True, f"sha256={fingerprint}"))

    if policy is not None:
        policy_checks, policy_issues = _appraise_claims(claims, policy)
        checks.extend(policy_checks)
        issues.extend(policy_issues)

    ok = all(check["ok"] for check in checks) and not issues
    return {
        "ok": ok,
        "issues": issues,
        "checks": checks,
        "claims": claims,
        "algorithm": alg,
        "key_fingerprint": fingerprint,
        "evidence_sha256": sha256_bytes(token_bytes),
    }


def _appraise_claims(
    claims: dict[str, Any], policy: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_check(name, ok, detail))
        if not ok:
            issues.append(f"{name}: {detail}")

    def expected_hex(key: str) -> Optional[str]:
        value = policy.get(key)
        if value is None:
            return None
        if isinstance(value, bytes):
            return value.hex()
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        return text

    exp_nonce = expected_hex("expected_nonce")
    if exp_nonce is not None:
        actual = claims.get("nonce")
        add("nonce", actual == exp_nonce, f"expected {exp_nonce}, got {actual}")
    exp_measurement = expected_hex("expected_measurement")
    if exp_measurement is not None:
        actual = claims.get("measurement")
        add("measurement", actual == exp_measurement, f"expected {exp_measurement}, got {actual}")
    exp_subject = expected_hex("expected_subject_digest")
    if exp_subject is not None:
        actual = claims.get("subject_digest", claims.get("report_data"))
        add("subject-digest", actual == exp_subject, f"expected {exp_subject}, got {actual}")

    exp, nbf, iat = claims.get("exp"), claims.get("nbf"), claims.get("iat")
    if any(field in policy for field in ("now_unix_secs", "require_secure", "clock_skew_secs")):
        now = policy.get("now_unix_secs")
        if now is not None:
            skew = int(policy.get("clock_skew_secs", 0))
            time_ok = True
            if not all(is_int(v) for v in (exp, nbf, iat)):
                time_ok = False
                detail = "exp, nbf and iat are all required"
            else:
                detail_parts = []
                if exp + skew <= now:
                    time_ok = False
                    detail_parts.append(f"exp {exp}+skew {skew} <= now {now}")
                if nbf > now + skew:
                    time_ok = False
                    detail_parts.append(f"nbf {nbf} > now+skew {now + skew}")
                if iat > now + skew:
                    time_ok = False
                    detail_parts.append(f"iat {iat} > now+skew {now + skew}")
                detail = "time claims valid at now" if time_ok else "; ".join(detail_parts)
            add("time-valid", time_ok, detail)

    dbg = claims.get("dbgstat")
    debug_ok = dbg in (1, 2, 3, 4)
    add("debug-disabled", debug_ok, f"dbgstat={dbg!r}")
    if policy.get("require_secure"):
        secure_ok = dbg in (2, 3, 4)
        add("debug-secure", secure_ok, f"require_secure dbgstat={dbg!r} must be in 2,3,4")
    return checks, issues


def verify_eat_binding(binding: Any) -> dict[str, Any]:
    """Independently verify a qat-attestation-binding/1 JSON object."""
    if not isinstance(binding, dict):
        return {"ok": False, "issues": ["binding is not an object"], "checks": []}
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_check(name, ok, detail))
        if not ok:
            issues.append(f"{name}: {detail}")

    add("schema", binding.get("schema") == "qat-attestation-binding/1", f"schema={binding.get('schema')!r}")
    add("evidence-format", binding.get("evidence_format") == "cose-sign1-cwt", f"format={binding.get('evidence_format')!r}")
    alg = binding.get("alg")
    add("algorithm", alg in ("es256", "eddsa"), f"alg={alg!r}")

    token_bytes = b""
    try:
        evidence_b64 = binding.get("evidence_base64")
        if not isinstance(evidence_b64, str) or not evidence_b64:
            raise ValueError("evidence_base64 missing")
        token_bytes = base64.b64decode(evidence_b64, validate=True)
        add("evidence-base64", True, f"decoded {len(token_bytes)} bytes")
    except Exception as exc:  # noqa: BLE001
        add("evidence-base64", False, str(exc))

    evidence_sha = sha256_bytes(token_bytes) if token_bytes else None
    appraisal = binding.get("appraisal") if isinstance(binding.get("appraisal"), dict) else {}
    add(
        "evidence-sha256",
        evidence_sha is not None
        and binding.get("evidence_sha256") == evidence_sha
        and appraisal.get("evidence_sha256") == evidence_sha,
        f"computed={evidence_sha} binding={binding.get('evidence_sha256')} appraisal={appraisal.get('evidence_sha256')}",
    )

    trusted_key_hex = appraisal.get("trusted_key")
    key_ok = False
    public_key_bytes = b""
    try:
        if alg not in ("es256", "eddsa"):
            raise ValueError("unsupported alg")
        public_key_bytes = bytes.fromhex(str(trusted_key_hex))
        if alg == "es256":
            if len(public_key_bytes) == 64:
                public_key_bytes = b"\x04" + public_key_bytes
            if len(public_key_bytes) != 65 or public_key_bytes[0] != 0x04:
                raise ValueError("ES256 trusted_key must be 65-byte uncompressed SEC1")
            # Ensure it parses as a P-256 point and re-encode canonically.
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key_bytes)
            canonical = key.public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        else:
            if len(public_key_bytes) != 32:
                raise ValueError("EdDSA trusted_key must be 32 bytes")
            Ed25519PublicKey.from_public_bytes(public_key_bytes)
            canonical = public_key_bytes
        canonical_hex = canonical.hex()
        fingerprint = sha256_bytes(canonical)
        key_ok = (
            trusted_key_hex == canonical_hex
            and appraisal.get("key_fingerprint") == fingerprint
            and binding.get("key_fingerprint") == fingerprint
            and appraisal.get("algorithm") == alg
        )
        add("key-fingerprint", key_ok, f"canonical={canonical_hex[:16]}… fingerprint={fingerprint}")
    except Exception as exc:  # noqa: BLE001
        add("key-fingerprint", False, str(exc))

    # Verify the raw token independently under the embedded pinned key.
    if token_bytes and key_ok:
        policy = {
            "expected_nonce": binding.get("expected_nonce"),
            "expected_measurement": binding.get("expected_measurement"),
            "expected_subject_digest": binding.get("expected_subject_digest"),
            "require_secure": binding.get("require_secure", False),
            "now_unix_secs": binding.get("evaluated_at_unix_secs", appraisal.get("evaluated_at_unix_secs")),
            "clock_skew_secs": binding.get("clock_skew_secs", appraisal.get("clock_skew_secs", 0)),
        }
        token_result = verify_eat_token(
            token_bytes, algorithm=str(alg), trust_key=public_key_bytes, policy=policy
        )
        checks.extend(token_result["checks"])
        issues.extend(token_result["issues"])
        claims = token_result.get("claims", {})
        add("claims-match-appraisal", claims == appraisal.get("claims"), "re-extracted claims equal appraisal.claims")
        for claim_key, field in (
            ("nonce", "nonce"),
            ("measurement", "measurement"),
            ("subject_digest", "subject_digest"),
        ):
            add(
                f"binding-{field}-copy",
                binding.get(field) == claims.get(claim_key),
                f"binding.{field}={binding.get(field)!r}, token={claims.get(claim_key)!r}",
            )
        add(
            "appraisal-verdict",
            appraisal.get("verdict") == "APPRAISED",
            f"verdict={appraisal.get('verdict')!r}",
        )
        appraised = binding.get("appraised") if isinstance(binding.get("appraised"), dict) else {}
        expected_flags = {
            "signature_valid": True,
            "nonce_matches": True,
            "measurement_matches": True,
            "subject_digest_matches": True,
            "time_valid": True,
            "debug_disabled": True,
        }
        add(
            "appraised-flags",
            all(appraised.get(k) is v for k, v in expected_flags.items())
            and all(appraisal.get(k) is v for k, v in expected_flags.items()),
            f"binding.appraised={appraised}",
        )
        # qat-attest hashes compact serde JSON of the appraisal struct.  Python
        # preserves the member order of the parsed JSON object, so this works
        # for bindings produced by `qat-attest bind`; it is recorded separately
        # from the cryptographic token/signature checks.
        try:
            compact = json.dumps(appraisal, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            digest = sha256_bytes(compact.encode("utf-8"))
            add(
                "appraisal-digest",
                digest == binding.get("appraisal_digest"),
                f"computed={digest} stored={binding.get('appraisal_digest')}",
            )
        except Exception as exc:  # noqa: BLE001
            add("appraisal-digest", False, str(exc))

    ok = not issues and bool(checks) and all(check["ok"] for check in checks)
    return {"ok": ok, "issues": issues, "checks": checks, "algorithm": alg, "claims": appraisal.get("claims", {})}


# ---------------------------------------------------------------------------
# Passport: Merkle inclusion + Ed25519 issuer signature
# ---------------------------------------------------------------------------


def passport_leaf_hash(path: str, kind: str, value: bytes) -> bytes:
    def framed(text: str) -> bytes:
        raw = text.encode("utf-8")
        return len(raw).to_bytes(4, "big") + raw

    h = hashlib.sha256()
    h.update(PASSPORT_DOMAIN_LEAF)
    h.update(b"\x00")
    h.update(framed(path))
    h.update(b"\x00")
    h.update(framed(kind))
    h.update(b"\x00")
    h.update(len(value).to_bytes(4, "big"))
    h.update(value)
    return h.digest()


def passport_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(PASSPORT_DOMAIN_NODE + b"\x00" + left + right).digest()


def passport_reconstruct_root(leaf: bytes, siblings: Any) -> tuple[Optional[bytes], Optional[str]]:
    if not isinstance(siblings, list):
        return None, "siblings is not an array"
    if len(siblings) > 64:
        return None, "merkle proof has more than 64 siblings"
    current = leaf
    for index, sibling in enumerate(siblings):
        if not isinstance(sibling, dict):
            return None, f"sibling {index} is not an object"
        side = sibling.get("side")
        digest_hex = sibling.get("hash")
        if side not in ("left", "right"):
            return None, f"sibling {index} side {side!r} is invalid"
        if not is_hash_hex(digest_hex):
            return None, f"sibling {index} hash is not 32-byte lowercase hex"
        sibling_bytes = bytes.fromhex(digest_hex)
        current = (
            passport_node_hash(sibling_bytes, current)
            if side == "left"
            else passport_node_hash(current, sibling_bytes)
        )
    return current, None


def _passport_metadata_digest(metadata: dict[str, Any]) -> bytes:
    return hashlib.sha256(
        PASSPORT_DOMAIN_METADATA
        + b"\x00"
        + canonical_json_int_only(metadata).encode("utf-8")
    ).digest()


def _passport_attributes_digest(attributes: list[Any]) -> bytes:
    return hashlib.sha256(
        PASSPORT_DOMAIN_ATTRIBUTES
        + b"\x00"
        + canonical_json_int_only(attributes).encode("utf-8")
    ).digest()


def _passport_subject_digest(subject: str) -> bytes:
    return hashlib.sha256(PASSPORT_DOMAIN_SUBJECT + b"\x00" + subject.encode("utf-8")).digest()


def _passport_issuer_signature_check(
    issuer: Any, issuer_root_hex: Any, signature_hex: Any
) -> tuple[bool, str]:
    if not is_hash_hex(issuer_root_hex):
        return False, "issuer_root is not 32-byte lowercase hex"
    payload = PASSPORT_DOMAIN_ROOT + b"\x00" + bytes.fromhex(issuer_root_hex)
    ok, reason = ed25519_verify(str(issuer), payload, str(signature_hex))
    return ok, "issuer Ed25519 signature over issuer_root verifies" if ok else reason


def _valid_passport_path(path: Any) -> bool:
    return (
        isinstance(path, str)
        and 0 < len(path.encode("utf-8")) <= 128
        and not path.startswith("$")
        and all(ch.isascii() and (ch.isalnum() or ch in "_.-") for ch in path)
    )


def _verify_passport_header(
    document: dict[str, Any],
    now_unix: Optional[int],
    pins: dict[str, Any],
    checks: list[dict[str, Any]],
    issues: list[str],
) -> Optional[bytes]:
    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_check(name, ok, detail))
        if not ok:
            issues.append(f"{name}: {detail}")

    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        add("metadata-binding", False, "metadata is missing")
        return None
    binding_ok = (
        metadata.get("schema") == PASSPORT_SCHEMA
        and metadata.get("version") == 2
        and is_int(metadata.get("issued_at"))
        and is_int(metadata.get("expires_at"))
        and metadata.get("expires_at") > metadata.get("issued_at")
        and is_hash_hex(metadata.get("issuer"))
        and is_hash_hex(document.get("issuer"))
        and metadata.get("issuer") == document.get("issuer")
        and document.get("expires_at") == metadata.get("expires_at")
    )
    add("metadata-binding", binding_ok, f"issuer={metadata.get('issuer')}, expires_at={metadata.get('expires_at')}")

    root_hex = document.get("issuer_root")
    root_bytes = bytes.fromhex(root_hex) if is_hash_hex(root_hex) else None
    if root_bytes is None:
        add("metadata-inclusion", False, "issuer_root is not 32-byte lowercase hex")
        add("issuer-signature", False, "cannot check signature without issuer_root")
        return None

    metadata_leaf = passport_leaf_hash(
        PASSPORT_METADATA_PATH, PASSPORT_METADATA_KIND, _passport_metadata_digest(metadata)
    )
    reconstructed, error = passport_reconstruct_root(metadata_leaf, document.get("metadata_proof", {}).get("siblings") if isinstance(document.get("metadata_proof"), dict) else None)
    inclusion_ok = reconstructed == root_bytes and error is None
    add(
        "metadata-inclusion",
        inclusion_ok,
        "metadata leaf reconstructs issuer_root" if inclusion_ok else f"metadata Merkle inclusion failed: {error or 'root mismatch'}",
    )

    sig_ok, sig_detail = _passport_issuer_signature_check(
        document.get("issuer"), root_hex, document.get("signature")
    )
    add("issuer-signature", sig_ok, sig_detail)

    if now_unix is not None:
        if not is_int(now_unix):
            add("freshness", False, "now_unix is not an integer")
        else:
            expired = now_unix >= metadata.get("expires_at", 0)
            future = now_unix < metadata.get("issued_at", 0)
            add(
                "freshness",
                not expired and not future,
                f"checked_at={now_unix}, issued_at={metadata.get('issued_at')}, expires_at={metadata.get('expires_at')}",
            )

    for pin_name, actual, expected in (
        ("expected-issuer", document.get("issuer"), pins.get("expected_issuer_public_key")),
        ("expected-root", root_hex, pins.get("expected_root")),
    ):
        if expected is not None:
            ok = str(actual).lower() == str(expected).strip().lower()
            add(pin_name, ok, f"actual={actual}, expected={expected}")

    return root_bytes


def verify_passport_document(
    document: Any,
    *,
    now_unix: Optional[int] = None,
    expected_issuer_public_key: Optional[str] = None,
    expected_root: Optional[str] = None,
    expected_nonce: Optional[str] = None,
) -> dict[str, Any]:
    """Independent passport checks (Ed25519 + Merkle; no Bulletproofs).

    For standalone disclosure, presentation, range, and full passport
    documents.  For range proofs this verifies the public statement's
    commitment leaf inclusion but explicitly does NOT claim the Bulletproofs
    are valid; that remains the browser/WASM verifier's job.
    """
    checks: list[dict[str, Any]] = []
    issues: list[str] = []
    limitations: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_check(name, ok, detail))
        if not ok:
            issues.append(f"{name}: {detail}")

    if not isinstance(document, dict):
        return {"ok": False, "issues": ["document is not an object"], "checks": [], "limitations": []}
    schema = document.get("schema")
    pins = {
        "expected_issuer_public_key": expected_issuer_public_key,
        "expected_root": expected_root,
        "expected_nonce": expected_nonce,
    }

    if schema == PASSPORT_SCHEMA:
        # Full passport: recompute metadata, leaves, Merkle root and signature.
        issuer = document.get("issuer") if isinstance(document.get("issuer"), dict) else {}
        issuer_key = issuer.get("public_key")
        metadata = {
            "schema": PASSPORT_SCHEMA,
            "version": 2,
            "issuer": issuer_key,
            "issued_at": document.get("issued_at"),
            "expires_at": document.get("expires_at"),
        }
        attributes = document.get("attributes") if isinstance(document.get("attributes"), list) else []
        paths = [attr.get("path") if isinstance(attr, dict) else None for attr in attributes]
        sorted_unique = all(isinstance(path, str) and _valid_passport_path(path) for path in paths) and paths == sorted(paths) and len(set(paths)) == len(paths)
        add(
            "metadata-binding",
            document.get("schema") == PASSPORT_SCHEMA
            and document.get("version") == 2
            and is_hash_hex(issuer_key)
            and is_int(document.get("issued_at"))
            and is_int(document.get("expires_at"))
            and document.get("expires_at") > document.get("issued_at")
            and sorted_unique,
            f"issuer={issuer_key}, attributes={len(attributes)}, sorted_unique={sorted_unique}",
        )
        leaves: list[tuple[str, str, bytes]] = [
            (PASSPORT_METADATA_PATH, PASSPORT_METADATA_KIND, _passport_metadata_digest(metadata))
        ]
        try:
            leaves.append(("$attributes", "attributes", _passport_attributes_digest(attributes)))
            if "subject" in document and document["subject"] is not None:
                if not isinstance(document["subject"], str) or not (1 <= len(document["subject"].encode("utf-8")) <= 256):
                    raise ValueError("subject must be 1..256 bytes")
                leaves.append(("$subject", "subject", _passport_subject_digest(document["subject"])))
            for attr in attributes:
                if not isinstance(attr, dict) or not _valid_passport_path(attr.get("path")):
                    raise ValueError(f"invalid attribute path in {attr!r}")
                kind = attr.get("kind")
                if kind == "public":
                    if "value" not in attr:
                        raise ValueError(f"public attribute {attr.get('path')} has no value")
                    leaves.append(
                        (attr["path"], "public", canonical_json_int_only(attr["value"]).encode("utf-8"))
                    )
                elif kind == "numeric_private":
                    commitment = attr.get("commitment")
                    if not is_hash_hex(commitment):
                        raise ValueError(f"numeric_private attribute {attr.get('path')} commitment invalid")
                    leaves.append((attr["path"], "numeric_private", bytes.fromhex(commitment)))
                    limitations.append(
                        "numeric_private Pedersen commitments were hashed as stated; Python did not re-verify Pedersen openings or Bulletproofs"
                    )
                else:
                    raise ValueError(f"unsupported attribute kind {kind!r}")
            leaves.sort(key=lambda item: item[0].encode("utf-8"))
            level = [passport_leaf_hash(path, kind, value) for path, kind, value in leaves]
            while len(level) > 1:
                nxt = []
                for index in range(0, len(level), 2):
                    left = level[index]
                    right = level[index + 1] if index + 1 < len(level) else left
                    nxt.append(passport_node_hash(left, right))
                level = nxt
            computed_root = level[0].hex()
            add(
                "merkle-root",
                computed_root == document.get("issuer_root"),
                f"recomputed={computed_root} stored={document.get('issuer_root')}",
            )
            sig_ok, sig_detail = _passport_issuer_signature_check(
                issuer_key, document.get("issuer_root"), document.get("signature")
            )
            add("issuer-signature", sig_ok, sig_detail)
            if expected_issuer_public_key is not None:
                add(
                    "expected-issuer",
                    is_hash_hex(issuer_key)
                    and issuer_key.lower() == expected_issuer_public_key.strip().lower(),
                    f"actual={issuer_key}, expected={expected_issuer_public_key}",
                )
            if expected_root is not None:
                add(
                    "expected-root",
                    str(document.get("issuer_root", "")).lower() == expected_root.strip().lower(),
                    f"actual={document.get('issuer_root')}, expected={expected_root}",
                )
            if now_unix is not None:
                add(
                    "freshness",
                    is_int(document.get("issued_at"))
                    and is_int(document.get("expires_at"))
                    and document.get("issued_at") <= now_unix < document.get("expires_at"),
                    f"checked_at={now_unix}, issued_at={document.get('issued_at')}, expires_at={document.get('expires_at')}",
                )
        except Exception as exc:  # noqa: BLE001
            add("merkle-root", False, str(exc))
        return {
            "ok": not issues,
            "issues": issues,
            "checks": checks,
            "limitations": list(dict.fromkeys(limitations)),
            "bulletproofs_checked": False,
            "kind": "passport",
        }

    if schema not in (PASSPORT_DISCLOSURE_SCHEMA, PASSPORT_PRESENTATION_SCHEMA, PASSPORT_RANGE_SCHEMA):
        return {
            "ok": False,
            "issues": [f"unsupported passport document schema {schema!r}"],
            "checks": [_check("schema", False, f"unsupported schema {schema!r}")],
            "limitations": [],
            "bulletproofs_checked": False,
        }
    add("schema", True, f"supported schema {schema}")

    # Header is flattened into disclosure/presentation/range objects.
    if schema == PASSPORT_RANGE_SCHEMA:
        # RangeProofObject has header fields and item fields flattened together;
        # reconstruct a view for shared header verification.
        header_view = {
            k: document.get(k)
            for k in ("issuer", "issuer_root", "signature", "expires_at", "metadata", "metadata_proof")
        }
        nonce = None
        disclosures: list[Any] = []
        ranges: list[Any] = [document]
        if expected_nonce is not None:
            add("nonce-present", False, "range-only proof objects do not carry a nonce")
    elif schema == PASSPORT_DISCLOSURE_SCHEMA:
        header_view = document
        nonce = document.get("nonce")
        disclosures = document.get("reveals") if isinstance(document.get("reveals"), list) else []
        ranges = []
    else:
        header_view = document
        nonce = document.get("nonce")
        disclosures = document.get("disclosures") if isinstance(document.get("disclosures"), list) else []
        ranges = document.get("range_proofs") if isinstance(document.get("range_proofs"), list) else []

    root_bytes = _verify_passport_header(header_view, now_unix, pins, checks, issues)

    if expected_nonce is not None and schema != PASSPORT_RANGE_SCHEMA:
        add("expected-nonce", nonce == expected_nonce, f"actual={nonce!r}, expected={expected_nonce!r}")

    if schema == PASSPORT_DISCLOSURE_SCHEMA:
        if len(disclosures) == 1:
            expected_proof_path = disclosures[0].get("path") if isinstance(disclosures[0], dict) else None
        else:
            expected_proof_path = "*"
        add(
            "proof-path",
            document.get("proof_path") == expected_proof_path,
            f"proof_path={document.get('proof_path')!r}, expected={expected_proof_path!r}",
        )

    total_claims = len(disclosures) + len(ranges)
    add(
        "claim-shape",
        0 < total_claims <= 256
        and (schema != PASSPORT_DISCLOSURE_SCHEMA or (len(disclosures) > 0 and not ranges))
        and (schema != PASSPORT_RANGE_SCHEMA or (len(ranges) == 1 and not disclosures)),
        f"disclosures={len(disclosures)}, ranges={len(ranges)}",
    )

    seen_paths: set[str] = set()
    for index, reveal in enumerate(disclosures):
        if not isinstance(reveal, dict):
            add(f"disclosure-{index}", False, "reveal is not an object")
            continue
        path = reveal.get("path")
        kind = reveal.get("kind")
        if not _valid_passport_path(path):
            add(f"disclosure-{index}", False, f"invalid path {path!r}")
            continue
        if path in seen_paths:
            add(f"disclosure-{index}", False, f"duplicate presented path {path!r}")
            continue
        seen_paths.add(path)
        if kind == "public":
            if reveal.get("blinding") is not None or reveal.get("commitment") is not None:
                add(f"disclosure-{path}", False, "public disclosure must not carry blinding/commitment")
                continue
            if "value" not in reveal:
                add(f"disclosure-{path}", False, "public disclosure has no value")
                continue
            try:
                value_bytes = canonical_json_int_only(reveal["value"]).encode("utf-8")
            except Exception as exc:  # noqa: BLE001
                add(f"disclosure-{path}", False, f"value error: {exc}")
                continue
            leaf = passport_leaf_hash(path, "public", value_bytes)
        elif kind == "numeric_private":
            # Without a Ristretto implementation we verify inclusion of the
            # STATED commitment; the Pedersen opening check is a documented
            # limitation.
            commitment = reveal.get("commitment")
            if not is_hash_hex(commitment):
                add(f"disclosure-{path}", False, "numeric_private disclosure has no valid stated commitment")
                continue
            limitations.append(
                "numeric_private disclosure: Merkle inclusion checked for the stated commitment; Pedersen opening (value/blinding) was not re-verified in Python"
            )
            leaf = passport_leaf_hash(path, "numeric_private", bytes.fromhex(commitment))
        else:
            add(f"disclosure-{path}", False, f"unsupported disclosure kind {kind!r}")
            continue

        if reveal.get("leaf_hash") is not None:
            stated_leaf = reveal.get("leaf_hash")
            if stated_leaf != leaf.hex():
                add(f"disclosure-{path}", False, f"leaf_hash differs: stated={stated_leaf}, computed={leaf.hex()}")
                continue
        reconstructed, error = passport_reconstruct_root(leaf, reveal.get("siblings"))
        included = root_bytes is not None and reconstructed == root_bytes and error is None
        add(
            f"disclosure-{path}",
            included,
            f"kind={kind}, Merkle inclusion {'verified' if included else 'FAILED: ' + str(error or 'root mismatch')}",
        )

    for index, item in enumerate(ranges):
        if not isinstance(item, dict):
            add(f"range-leaf-{index}", False, "range item is not an object")
            continue
        path = item.get("path")
        if not _valid_passport_path(path) or path in seen_paths:
            add(f"range-leaf-{index}", False, f"invalid or duplicate path {path!r}")
            continue
        seen_paths.add(path)
        bits = item.get("bits")
        lo, hi = item.get("min"), item.get("max")
        commitment = item.get("commitment")
        statement_ok = (
            bits in (8, 16, 32, 64)
            and is_int(lo)
            and is_int(hi)
            and 0 <= lo <= hi
            and (hi - lo) < (1 << bits)
            and is_hash_hex(commitment)
        )
        leaf = (
            passport_leaf_hash(path, "numeric_private", bytes.fromhex(commitment))
            if statement_ok
            else b""
        )
        reconstructed, error = passport_reconstruct_root(leaf, item.get("siblings")) if statement_ok else (None, "invalid range statement")
        included = root_bytes is not None and reconstructed == root_bytes and error is None
        add(
            f"range-leaf-{path}",
            statement_ok and included,
            f"bits={bits}, bounds=[{lo},{hi}], commitment Merkle inclusion {'verified' if included else 'FAILED: ' + str(error or 'root mismatch')}",
        )

    if ranges:
        limitations.append(
            "Bulletproofs range proofs (proof_lower/proof_upper) were NOT verified in Python; the browser/WASM verifier is the independent verifier for Bulletproofs"
        )
    return {
        "ok": not issues and bool(checks) and all(check["ok"] for check in checks),
        "issues": issues,
        "checks": checks,
        "limitations": list(dict.fromkeys(limitations)),
        "bulletproofs_checked": False,
        "has_range_proofs": bool(ranges),
        "kind": schema,
    }


# ---------------------------------------------------------------------------
# qat-vm receipt verification
# ---------------------------------------------------------------------------


def verify_vm_receipt(
    receipt: Any,
    *,
    public_key_path: Optional[os.PathLike[str] | str] = None,
    adjacent_pem: Optional[str] = None,
    summary_bytes: Optional[bytes] = None,
) -> dict[str, Any]:
    """Independently verify a qat-vm.receipt/1 JSON receipt.

    Checks canonical unsigned payload SHA-256, Ed25519 signature, embedded key
    id, optional pinned key (explicit path or adjacent PEM), transcript hash,
    guest probe output hash, and companion serial summary hash when present.
    """
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_check(name, ok, detail))
        if not ok:
            issues.append(f"{name}: {detail}")

    if not isinstance(receipt, dict):
        return {"ok": False, "issues": ["receipt is not an object"], "checks": []}

    add("schema", receipt.get("schema") == VM_RECEIPT_SCHEMA, f"schema={receipt.get('schema')!r}")
    sig = receipt.get("signature")
    if not isinstance(sig, dict):
        add("signature-present", False, "signature object is missing")
        return {"ok": False, "issues": issues, "checks": checks}
    add("signature-present", True, "signature object present")
    add("signature-alg", sig.get("alg") == "Ed25519", f"alg={sig.get('alg')!r}")

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    try:
        payload = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        payload_sha = sha256_bytes(payload)
        add(
            "signature-payload-sha256",
            sig.get("payload_sha256") == payload_sha,
            f"computed={payload_sha}, stored={sig.get('payload_sha256')}",
        )
    except Exception as exc:  # noqa: BLE001
        payload = b""
        payload_sha = None
        add("signature-payload-sha256", False, str(exc))

    embedded_pem = sig.get("public_key_pem")
    embedded_key_id = sig.get("key_id")
    signature_b64 = sig.get("signature_b64")
    pub: Any = None
    embedded_ok = False
    try:
        if not all(isinstance(x, str) and x for x in (embedded_pem, embedded_key_id, signature_b64)):
            raise ValueError("signature fields missing or wrong type")
        pub = serialization.load_pem_public_key(embedded_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("embedded public key is not Ed25519")
        der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        computed_key_id = sha256_bytes(der)
        embedded_ok = computed_key_id == embedded_key_id
        add(
            "signature-key-id",
            embedded_ok,
            f"embedded_key_id={embedded_key_id}, computed={computed_key_id}",
        )
    except Exception as exc:  # noqa: BLE001
        add("signature-key-id", False, str(exc))

    # Pinned/adjacent key selection mirrors the receipt directory rule.
    pinned_pem = None
    key_source = "embedded-self-consistent"
    if public_key_path is not None:
        try:
            pinned_pem = Path(public_key_path).read_text(encoding="utf-8")
            key_source = "explicit-public-key"
        except Exception as exc:  # noqa: BLE001
            add("signature-pinned-key", False, f"cannot read {public_key_path}: {exc}")
    elif adjacent_pem:
        pinned_pem = adjacent_pem
        key_source = "adjacent-pinned"
    if pinned_pem is not None:
        try:
            pinned_pub = serialization.load_pem_public_key(pinned_pem.encode("utf-8"))
            if not isinstance(pinned_pub, Ed25519PublicKey):
                raise ValueError("pinned key is not Ed25519")
            pder = pinned_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            pinned_key_id = sha256_bytes(pder)
            add(
                "signature-pinned-key",
                pinned_key_id == embedded_key_id,
                f"pinned_key_id={pinned_key_id}, embedded_key_id={embedded_key_id}",
            )
            pub = pinned_pub
        except Exception as exc:  # noqa: BLE001
            add("signature-pinned-key", False, str(exc))

    try:
        if pub is None or not isinstance(signature_b64, str) or payload_sha is None:
            raise ValueError("signature material unavailable")
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        if len(sig_bytes) != 64:
            raise ValueError(f"Ed25519 signature must be 64 bytes, got {len(sig_bytes)}")
        pub.verify(sig_bytes, payload)
        add("signature-valid", True, f"Ed25519 valid, key_source={key_source}")
    except Exception as exc:  # noqa: BLE001
        add("signature-valid", False, f"Ed25519 verification failed: {exc}")

    # Transcript SHA-256
    try:
        transcript = receipt["transcript"]
        tbytes = json.dumps(
            transcript, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        tsha = sha256_bytes(tbytes)
        add("transcript-sha256", receipt.get("transcript_sha256") == tsha, f"computed={tsha}, stored={receipt.get('transcript_sha256')}")
    except Exception as exc:  # noqa: BLE001
        add("transcript-sha256", False, str(exc))

    # Guest probe raw output hash
    try:
        gp = receipt["guest_probe"]
        raw = gp["raw_output"]
        if not isinstance(raw, str):
            raise ValueError("guest_probe.raw_output is not a string")
        psha = sha256_bytes(raw.encode("utf-8"))
        add("probe-output-sha256", gp.get("probe_output_sha256") == psha, f"computed={psha}, stored={gp.get('probe_output_sha256')}")
    except Exception as exc:  # noqa: BLE001
        add("probe-output-sha256", False, str(exc))

    # Companion serial summary (when the receipt references one).
    serial = receipt.get("serial")
    if isinstance(serial, dict) and serial.get("summary_file"):
        if summary_bytes is None:
            add("serial-summary-sha256", False, "companion serial summary bytes were not provided")
        else:
            sha = sha256_bytes(summary_bytes)
            add(
                "serial-summary-sha256",
                sha == serial.get("summary_sha256") and len(summary_bytes) == serial.get("summary_bytes"),
                f"computed={sha} bytes={len(summary_bytes)}, stored={serial.get('summary_sha256')} bytes={serial.get('summary_bytes')}",
            )

    return {
        "ok": not issues and bool(checks) and all(check["ok"] for check in checks),
        "issues": issues,
        "checks": checks,
        "key_source": key_source,
    }


# ---------------------------------------------------------------------------
# Tiny CLI for manual spot checks
# ---------------------------------------------------------------------------


def _main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_bundle = sub.add_parser("aegis", help="verify an .aegis.json bundle")
    p_bundle.add_argument("path")
    p_bundle.add_argument("--public-key")
    p_proof = sub.add_parser("proof", help="verify a .qat-proof file")
    p_proof.add_argument("path")
    p_proof.add_argument("--public-key")
    p_eat = sub.add_parser("eat-binding", help="verify a qat-attestation-binding/1 JSON file")
    p_eat.add_argument("path")
    p_pass = sub.add_parser("passport", help="verify a passport/disclosure/presentation JSON file")
    p_pass.add_argument("path")
    p_pass.add_argument("--now-unix", type=int)
    p_pass.add_argument("--expected-issuer")
    p_pass.add_argument("--expected-root")
    p_pass.add_argument("--expected-nonce")
    p_vm = sub.add_parser("vm", help="verify a qat-vm receipt JSON file")
    p_vm.add_argument("path")
    p_vm.add_argument("--public-key")
    args = parser.parse_args(argv)
    try:
        if args.command == "aegis":
            result = verify_bundle_file(args.path, args.public_key)
        elif args.command == "proof":
            result = verify_proof_file(args.path, args.public_key)
        elif args.command == "eat-binding":
            result = verify_eat_binding(json.loads(Path(args.path).read_text(encoding="utf-8")))
        elif args.command == "passport":
            result = verify_passport_document(
                json.loads(Path(args.path).read_text(encoding="utf-8")),
                now_unix=args.now_unix,
                expected_issuer_public_key=args.expected_issuer,
                expected_root=args.expected_root,
                expected_nonce=args.expected_nonce,
            )
        elif args.command == "vm":
            path = Path(args.path)
            receipt = json.loads(path.read_text(encoding="utf-8"))
            adjacent = path.parent / "qat-vm-public.pem"
            adjacent_pem = adjacent.read_text(encoding="utf-8") if adjacent.is_file() else None
            summary_path = None
            serial = receipt.get("serial") if isinstance(receipt.get("serial"), dict) else {}
            summary_file = serial.get("summary_file")
            summary_bytes = None
            if isinstance(summary_file, str) and (path.parent / summary_file).is_file():
                summary_bytes = (path.parent / summary_file).read_bytes()
            result = verify_vm_receipt(
                receipt,
                public_key_path=args.public_key,
                adjacent_pem=adjacent_pem,
                summary_bytes=summary_bytes,
            )
        else:  # pragma: no cover
            parser.error("unknown command")
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(_main())
