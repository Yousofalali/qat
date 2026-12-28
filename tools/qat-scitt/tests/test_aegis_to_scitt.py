#!/usr/bin/env python3
"""Tests for the experimental QAT Aegis -> unsigned SCITT-shaped envelope."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import aegis_to_scitt as bridge  # noqa: E402

ALLOWED = REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
BLOCKED = REPO_ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
SCRIPT = TOOL_DIR / "aegis_to_scitt.py"
PUBLIC_KEY = "cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373"
ALLOWED_RECEIPT_ID = (
    "588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf"
)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def refresh_receipt_id(receipt: dict) -> None:
    receipt.pop("id", None)
    receipt["id"] = bridge.sha256_prefixed(
        "qat-aegis/receipt/v1", bridge.canonical_json(receipt)
    )


def make_bare_receipt(
    *, include_roots: bool = True, secret: str | None = None
) -> dict:
    receipt = copy.deepcopy(load_json(ALLOWED)["receipt"])
    receipt.pop("id", None)
    if not include_roots:
        for key in ("before_root", "after_root"):
            receipt.pop(key, None)
        for key in (
            "created_at_us",
            "actor",
            "operation",
            "workspace",
            "confinement",
            "execution",
            "commit",
        ):
            receipt.pop(key, None)
    if secret is not None:
        receipt["actor"] = rf"{secret}\actor"
        receipt["operation"]["program"] = rf"C:\Users\alice\{secret}\tool.exe"
        receipt["operation"]["argv"] = [secret, "--token", f"{secret}-ARG"]
        receipt["workspace"]["label"] = rf"C:\Users\alice\{secret}\workspace"
        receipt["confinement"]["notes"] = [
            rf"QAT home C:\Users\alice\{secret}\.qat",
            "PRIVATE_NOTE_MARKER",
        ]
        receipt["effects"][0]["path"] = rf"C:\Users\alice\{secret}\created.md"
        receipt["effects"][0]["preview_after"] = rf"{secret} preview text"
        receipt["effects"][1]["preview_before"] = rf"{secret} before preview"
        receipt["effects"][1]["preview_after"] = rf"{secret} after preview"
        receipt["execution"]["stdout_preview"] = rf"{secret} stdout preview"
        receipt["execution"]["stderr_preview"] = rf"{secret} stderr preview"
        receipt["decision"]["reasons"] = [rf"C:\Users\alice\{secret}\reason"]
        receipt["policy"]["id"] = rf"C:\Users\alice\{secret}\policy"
        receipt["private_notes"] = [rf"{secret} extra private note"]

    receipt["policy_hash"] = bridge.sha256_prefixed(
        "qat-aegis/policy/v1", bridge.canonical_json(receipt["policy"])
    )
    receipt["effect_root"] = bridge.sha256_prefixed(
        "qat-aegis/effects/v1", bridge.canonical_json(receipt["effects"])
    )
    refresh_receipt_id(receipt)
    return receipt


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def artifact_claims(raw: bytes) -> dict:
    return bridge.parse_artifact(raw).protected[bridge.COSE_HEADER_CWT_CLAIMS]


def mutate_claims(
    artifact_raw: bytes,
    updates: dict,
    *,
    recompute_commitment: bool = True,
    update_payload_digest: bool = False,
) -> bytes:
    """Rebuild an artifact with changed claims, optionally valid commitment."""

    decoded = bridge.parse_artifact(artifact_raw)
    claims = copy.deepcopy(decoded.protected[bridge.COSE_HEADER_CWT_CLAIMS])
    claims.update(updates)
    protected = copy.deepcopy(decoded.protected)
    protected[bridge.COSE_HEADER_CWT_CLAIMS] = claims
    protected_bytes = bridge.cbor_encode(protected)
    payload_bytes = (
        bytes.fromhex(claims["qat.aegis.receipt.digest.sha256"])
        if update_payload_digest
        else decoded.payload_bytes
    )
    if recompute_commitment:
        return bridge.build_unsigned_envelope(protected_bytes, payload_bytes)
    outer = bridge.CBORTag(
        bridge.COSE_SIGN1_TAG,
        [
            protected_bytes,
            decoded.unprotected,
            payload_bytes,
            b"",
        ],
    )
    return bridge.cbor_encode(outer)


def collect_strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, bytes):
        return [value.decode("utf-8", errors="ignore")]
    if isinstance(value, bridge.CBORTag):
        return collect_strings(value.value)
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            result.extend(collect_strings(item))
        return result
    if isinstance(value, dict):
        result = []
        for key, item in value.items():
            result.extend(collect_strings(key))
            result.extend(collect_strings(item))
        return result
    return []


class CanonicalCborTests(unittest.TestCase):
    def test_canonical_cbor_vectors_and_map_order(self) -> None:
        self.assertEqual(
            bridge.cbor_encode([1, -1, 23, 24, 256, b"", "a"]),
            bytes.fromhex("870120171818190100406161"),
        )
        self.assertEqual(
            bridge.cbor_encode({"a": 1, 2: 3}),
            bytes.fromhex("a20203616101"),
        )
        self.assertEqual(
            bridge.cbor_encode({"b": 1, "a": 2}),
            bytes.fromhex("a2616102616201"),
        )
        self.assertEqual(
            bridge.cbor_encode("a" * 24),
            bytes.fromhex("7818") + b"a" * 24,
        )
        value = {
            15: {"iss": "x", 2: True, 1: False},
            "bytes": b"\x00\xff",
            "nil": None,
            "tag": bridge.CBORTag(18, [1, 2]),
        }
        encoded = bridge.cbor_encode(value)
        self.assertEqual(bridge.cbor_decode(encoded), value)
        self.assertEqual(bridge.cbor_encode(bridge.cbor_decode(encoded)), encoded)
        with self.assertRaises(bridge.BridgeError):
            bridge.cbor_encode(1.5)
        with self.assertRaises(bridge.BridgeError):
            bridge.cbor_encode({True: 1})

    def test_strict_cbor_decoder_rejects_noncanonical_and_malformed(self) -> None:
        malformed = [
            b"",
            b"\x18\x17",  # non-minimal integer 23
            b"\x58\x00",  # non-minimal zero-length bstr
            b"\x9f\x01\xff",  # indefinite array
            b"\xbf\xff",  # indefinite map
            b"\xa2\x61b\x01\x61a\x02",  # unsorted map keys
            b"\xa2\x01\x01\x01\x02",  # duplicate key
            b"\x61\xff",  # invalid UTF-8
            b"\xf9\x00\x00",  # float not in subset
            b"\x01\x00",  # trailing bytes
        ]
        for raw in malformed:
            with self.subTest(raw=raw.hex()):
                with self.assertRaises(bridge.BridgeError):
                    bridge.cbor_decode(raw)
        self.assertEqual(bridge.cbor_decode(b"\xa1\x01\x01"), {1: 1})

    def test_profile_artifact_is_deterministic_cbor_with_empty_signature(self) -> None:
        raw = ALLOWED.read_bytes()
        artifact = bridge.encode_bytes(raw, no_verify=True)
        decoded = bridge.parse_artifact(artifact)
        self.assertEqual(bridge.cbor_encode(bridge.cbor_decode(artifact)), artifact)
        self.assertEqual(decoded.signature, b"")
        self.assertEqual(decoded.unprotected["qat.unsigned"], True)
        self.assertEqual(
            decoded.unprotected["qat.commitment.sha256"],
            hashlib.sha256(
                bridge.compute_sig_structure(
                    decoded.protected_bytes, decoded.payload_bytes
                )
            ).digest(),
        )
        self.assertEqual(len(decoded.payload_bytes), 32)
        self.assertNotIn(bridge.COSE_HEADER_ALG, decoded.protected)
        self.assertNotIn(bridge.COSE_HEADER_CONTENT_TYPE, decoded.protected)


class EncoderTests(unittest.TestCase):
    def test_allowed_bundle_claims_and_non_conformance_labels(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        raw = ALLOWED.read_bytes()
        fixture = load_json(ALLOWED)
        receipt = fixture["receipt"]
        artifact = bridge.encode_file(ALLOWED)
        decoded = bridge.parse_artifact(artifact)
        claims = decoded.protected[bridge.COSE_HEADER_CWT_CLAIMS]

        self.assertEqual(set(decoded.protected), bridge._PROTECTED_KEYS)
        self.assertEqual(set(decoded.unprotected), bridge._UNPROTECTED_KEYS)
        self.assertEqual(
            decoded.protected[bridge.COSE_HEADER_PAYLOAD_HASH_ALG], -16
        )
        self.assertEqual(
            decoded.protected[bridge.COSE_HEADER_PREIMAGE_CONTENT_TYPE],
            bridge.RECEIPT_PREIMAGE_CONTENT_TYPE,
        )
        self.assertEqual(
            decoded.protected["qat.profile"], bridge.PROFILE
        )
        self.assertTrue(decoded.protected["qat.unsigned"])
        self.assertEqual(
            decoded.protected["qat.conformance.status"],
            bridge.NON_CONFORMANCE_STATUS,
        )
        self.assertEqual(decoded.signature, b"")
        self.assertNotIn(bridge.COSE_HEADER_ALG, decoded.protected)
        self.assertNotIn(bridge.COSE_HEADER_CONTENT_TYPE, decoded.protected)
        self.assertNotIn("kid", decoded.protected)
        self.assertEqual(decoded.unprotected["qat.commitment.alg"], "sha-256")
        self.assertEqual(
            decoded.unprotected["qat.commitment.sha256"],
            bridge.compute_commitment(
                decoded.protected_bytes, decoded.payload_bytes
            ),
        )

        canonical_receipt = bridge.canonical_receipt_bytes(receipt)
        receipt_digest = hashlib.sha256(canonical_receipt).hexdigest()
        self.assertEqual(
            claims[bridge.CWT_ISS], bridge.UNSIGNED_ISSUER_LABEL
        )
        self.assertEqual(claims[bridge.CWT_SUB], ALLOWED_RECEIPT_ID)
        self.assertEqual(claims["qat.claims.schema"], bridge.CLAIMS_SCHEMA)
        self.assertEqual(claims["qat.profile"], bridge.PROFILE)
        self.assertEqual(claims["qat.document.kind"], bridge.UNSIGNED_DOCUMENT_KIND)
        self.assertFalse(claims["qat.document.signed"])
        self.assertEqual(
            claims["qat.document.signature_state"], bridge.SIGNATURE_STATE
        )
        self.assertEqual(claims["qat.conformance.status"], bridge.NON_CONFORMANCE_STATUS)
        self.assertFalse(claims["qat.conformance.official_scitt"])
        self.assertFalse(claims["qat.conformance.rfc9995"])
        self.assertFalse(claims["qat.conformance.official_signed_statement"])
        self.assertFalse(claims["qat.conformance.transparency_registration"])
        self.assertEqual(claims["qat.conformance.gaps"], list(bridge.CONFORMANCE_GAPS))

        self.assertEqual(claims["qat.aegis.input.kind"], "bundle")
        self.assertEqual(claims["qat.aegis.receipt.schema"], bridge.RECEIPT_SCHEMA)
        self.assertEqual(claims["qat.aegis.receipt.id"], receipt["id"])
        self.assertEqual(claims["qat.aegis.receipt.digest.alg"], "sha-256")
        self.assertEqual(
            claims["qat.aegis.receipt.digest.sha256"], receipt_digest
        )
        self.assertEqual(
            claims["qat.aegis.receipt.digest.bytes"], len(canonical_receipt)
        )
        self.assertEqual(decoded.payload_bytes, bytes.fromhex(receipt_digest))
        self.assertEqual(claims["qat.aegis.input.raw.digest.alg"], "sha-256")
        self.assertEqual(
            claims["qat.aegis.input.raw.digest.sha256"],
            hashlib.sha256(raw).hexdigest(),
        )
        self.assertEqual(claims["qat.aegis.input.raw.bytes"], len(raw))
        self.assertEqual(claims["qat.aegis.effect.root.sha256"], receipt["effect_root"])
        self.assertEqual(claims["qat.aegis.policy.digest.sha256"], receipt["policy_hash"])
        self.assertEqual(claims["qat.aegis.policy.verdict"], "allow")
        self.assertEqual(claims["qat.aegis.commit.status"], "committed")
        self.assertEqual(
            claims["qat.aegis.tree.before.root.sha256"], receipt["before_root"]
        )
        self.assertEqual(
            claims["qat.aegis.tree.after.root.sha256"], receipt["after_root"]
        )
        self.assertEqual(
            claims["qat.aegis.verification.status"],
            bridge.STATUS_SELF_CONSISTENT,
        )
        self.assertEqual(
            claims["qat.aegis.verification.mode"], bridge.MODE_SELF_CONSISTENT
        )
        self.assertEqual(claims["qat.aegis.verification.scope"], bridge.SCOPE_LOCAL)
        self.assertFalse(claims["qat.aegis.verification.key_pinned"])
        self.assertFalse(claims["qat.aegis.verification.verifier_pinned"])
        self.assertFalse(claims["qat.aegis.verification.independent_audit"])

        strings = "\n".join(collect_strings(bridge.cbor_decode(artifact)))
        for needle in (
            "private_user",
            "notes",
            "preview",
            "AppContainer",
            "qat-demo",
            "cmd.exe",
            "allowed.aegis.json",
            "src/lib.rs",
            "docs/new.md",
            "C:\\\\",
        ):
            self.assertNotIn(needle, strings, needle)
            self.assertNotIn(needle.encode("utf-8"), artifact, needle)

    def test_blocked_bundle_verdict_and_commit_semantics(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        fixture = load_json(BLOCKED)
        artifact = bridge.encode_file(BLOCKED)
        claims = artifact_claims(artifact)
        self.assertEqual(claims["qat.aegis.policy.verdict"], "block")
        self.assertEqual(claims["qat.aegis.commit.status"], "rolled_back")
        self.assertEqual(
            claims["qat.aegis.effect.root.sha256"],
            fixture["receipt"]["effect_root"],
        )
        self.assertEqual(
            claims["qat.aegis.verification.status"],
            bridge.STATUS_SELF_CONSISTENT,
        )
        strings = "\n".join(collect_strings(bridge.cbor_decode(artifact)))
        for needle in ("write_not_allowed", "blocked.aegis.json", "notes", "preview"):
            self.assertNotIn(needle, strings)
            self.assertNotIn(needle.encode("utf-8"), artifact)

    def test_status_labels_bare_receipt_and_no_verify(self) -> None:
        fixture = load_json(ALLOWED)
        bare_receipt = copy.deepcopy(fixture["receipt"])
        bare_receipt.pop("commit", None)
        refresh_receipt_id(bare_receipt)
        bare_raw = (
            json.dumps(bare_receipt, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        bare_artifact = bridge.encode_bytes(bare_raw)
        bare_claims = artifact_claims(bare_artifact)
        self.assertEqual(bare_claims["qat.aegis.input.kind"], "receipt")
        self.assertEqual(
            bare_claims["qat.aegis.verification.status"],
            bridge.STATUS_STRUCTURAL_ONLY,
        )
        self.assertEqual(
            bare_claims["qat.aegis.verification.mode"],
            bridge.MODE_STRUCTURAL_ONLY,
        )
        self.assertEqual(
            bare_claims["qat.aegis.verification.scope"], bridge.SCOPE_STRUCTURAL
        )
        self.assertFalse(bare_claims["qat.aegis.verification.key_pinned"])
        self.assertFalse(bare_claims["qat.aegis.verification.verifier_pinned"])
        self.assertFalse(bare_claims["qat.aegis.verification.independent_audit"])
        self.assertNotIn("qat.aegis.commit.status", bare_claims)

        skipped_artifact = bridge.encode_file(ALLOWED, no_verify=True)
        skipped_claims = artifact_claims(skipped_artifact)
        self.assertEqual(skipped_claims["qat.aegis.input.kind"], "bundle")
        self.assertEqual(
            skipped_claims["qat.aegis.verification.status"], bridge.STATUS_NOT_RUN
        )
        self.assertEqual(
            skipped_claims["qat.aegis.verification.mode"], bridge.MODE_NOT_RUN
        )
        self.assertEqual(
            skipped_claims["qat.aegis.verification.scope"], bridge.SCOPE_NOT_RUN
        )
        self.assertFalse(skipped_claims["qat.aegis.verification.key_pinned"])
        self.assertFalse(skipped_claims["qat.aegis.verification.verifier_pinned"])

        bare_skipped = artifact_claims(bridge.encode_bytes(bare_raw, no_verify=True))
        self.assertEqual(
            bare_skipped["qat.aegis.verification.status"], bridge.STATUS_NOT_RUN
        )
        self.assertEqual(
            bare_skipped["qat.aegis.verification.mode"], bridge.MODE_NOT_RUN
        )
        self.assertEqual(
            set(bridge.STATUS_LABELS),
            {
                bridge.STATUS_PINNED,
                bridge.STATUS_SELF_CONSISTENT,
                bridge.STATUS_STRUCTURAL_ONLY,
                bridge.STATUS_NOT_RUN,
            },
        )

    def test_pinned_status_requires_both_pins(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        qat_bin = bridge.find_qat_bin()
        assert qat_bin is not None
        qat_sha = bridge.file_sha256(qat_bin)

        verifier_only = artifact_claims(
            bridge.encode_file(ALLOWED, verifier_sha256=qat_sha)
        )
        self.assertEqual(
            verifier_only["qat.aegis.verification.status"],
            bridge.STATUS_SELF_CONSISTENT,
        )
        self.assertFalse(verifier_only["qat.aegis.verification.key_pinned"])
        self.assertTrue(verifier_only["qat.aegis.verification.verifier_pinned"])

        key_only = artifact_claims(bridge.encode_file(ALLOWED, public_key=PUBLIC_KEY))
        self.assertEqual(
            key_only["qat.aegis.verification.status"],
            bridge.STATUS_SELF_CONSISTENT,
        )
        self.assertTrue(key_only["qat.aegis.verification.key_pinned"])
        self.assertFalse(key_only["qat.aegis.verification.verifier_pinned"])

        both = artifact_claims(
            bridge.encode_file(
                ALLOWED, verifier_sha256=qat_sha, public_key=PUBLIC_KEY
            )
        )
        self.assertEqual(
            both["qat.aegis.verification.status"], bridge.STATUS_PINNED
        )
        self.assertEqual(both["qat.aegis.verification.mode"], bridge.MODE_PINNED)
        self.assertTrue(both["qat.aegis.verification.key_pinned"])
        self.assertTrue(both["qat.aegis.verification.verifier_pinned"])
        self.assertFalse(both["qat.aegis.verification.independent_audit"])

        pinned_artifact = bridge.encode_file(
            ALLOWED, verifier_sha256=qat_sha, public_key=PUBLIC_KEY
        )
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            path = Path(temp_dir) / "pinned.scitt"
            path.write_bytes(pinned_artifact)
            report = bridge.verify_artifact_file(
                path,
                ALLOWED,
                verifier_sha256=qat_sha,
                public_key=PUBLIC_KEY,
            )
            self.assertEqual(
                report["verification"]["status"], bridge.STATUS_PINNED
            )
            self.assertEqual(report["verification"]["mode"], bridge.MODE_PINNED)
            self.assertTrue(report["verification"]["key_pinned"])
            self.assertTrue(report["verification"]["verifier_pinned"])
            with self.assertRaisesRegex(bridge.BridgeError, r"source mismatch"):
                bridge.verify_artifact_file(path, ALLOWED)

        with self.assertRaisesRegex(bridge.BridgeError, r"rejected"):
            bridge.encode_file(ALLOWED, public_key="0" * 64)
        with self.assertRaisesRegex(bridge.BridgeError, r"SHA-256 mismatch"):
            bridge.encode_file(ALLOWED, verifier_sha256="0" * 64)

    def test_deterministic_output_and_digest_semantics(self) -> None:
        raw = ALLOWED.read_bytes()
        a1 = bridge.encode_bytes(raw, no_verify=True)
        a2 = bridge.encode_bytes(raw, no_verify=True)
        self.assertEqual(a1, a2)
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            first = Path(temp_dir) / "first.json"
            second = Path(temp_dir) / "other-name.json"
            first.write_bytes(raw)
            second.write_bytes(raw)
            self.assertEqual(
                bridge.encode_file(first, no_verify=True),
                bridge.encode_file(second, no_verify=True),
            )
        fixture = load_json(ALLOWED)
        reserialized = json.dumps(
            fixture, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        a3 = bridge.encode_bytes(reserialized, no_verify=True)
        claims1 = artifact_claims(a1)
        claims3 = artifact_claims(a3)
        self.assertNotEqual(a1, a3)
        self.assertEqual(
            claims1["qat.aegis.receipt.digest.sha256"],
            claims3["qat.aegis.receipt.digest.sha256"],
        )
        self.assertEqual(
            bridge.parse_artifact(a1).payload_bytes,
            bridge.parse_artifact(a3).payload_bytes,
        )
        self.assertNotEqual(
            claims1["qat.aegis.input.raw.digest.sha256"],
            claims3["qat.aegis.input.raw.digest.sha256"],
        )
        self.assertEqual(
            claims3["qat.aegis.input.raw.digest.sha256"],
            hashlib.sha256(reserialized).hexdigest(),
        )
        self.assertEqual(
            claims1["qat.aegis.receipt.id"], claims3["qat.aegis.receipt.id"]
        )

    def test_option_conflicts_and_bare_receipt_pins_rejected(self) -> None:
        raw = ALLOWED.read_bytes()
        bare = json.dumps(load_json(ALLOWED)["receipt"]).encode("utf-8")
        with self.assertRaisesRegex(bridge.BridgeError, r"cannot be combined"):
            bridge.encode_bytes(raw, no_verify=True, public_key=PUBLIC_KEY)
        with self.assertRaisesRegex(bridge.BridgeError, r"cannot be combined"):
            bridge.encode_bytes(raw, no_verify=True, verifier_sha256="0" * 64)
        with self.assertRaisesRegex(bridge.BridgeError, r"--public-key"):
            bridge.encode_bytes(bare, public_key=PUBLIC_KEY)
        with self.assertRaisesRegex(bridge.BridgeError, r"--verifier-sha256"):
            bridge.encode_bytes(bare, verifier_sha256="0" * 64)
        with self.assertRaisesRegex(bridge.BridgeError, r"--qat-bin"):
            bridge.encode_file(
                ALLOWED, qat_bin="definitely-not-a-qat-binary-xyz"
            )

    def test_verifier_report_gate_rejects_bad_reports(self) -> None:
        bundle = load_json(ALLOWED)
        base_checks = [
            {"id": check_id, "ok": True, "detail": "ok"}
            for check_id in bridge.expected_verify_check_ids(bundle["receipt"])
        ]
        base_report = {
            "schema": bridge.QAT_VERIFY_REPORT_SCHEMA,
            "valid": True,
            "issues": [],
            "receipt_id": bundle["receipt"]["id"],
            "proof_head": bundle["proof"]["snapshot"]["head"],
            "key_pinned": False,
            "verification_mode": "self-consistent",
            "checks": base_checks,
        }
        bridge.validate_verifier_report(base_report, bundle, public_key=None)

        mutations = []
        missing = copy.deepcopy(base_report)
        missing["checks"].pop()
        mutations.append(missing)
        extra = copy.deepcopy(base_report)
        extra["checks"].append({"id": "extra-check", "ok": True, "detail": "ok"})
        mutations.append(extra)
        duplicate = copy.deepcopy(base_report)
        duplicate["checks"].append(copy.deepcopy(base_checks[0]))
        mutations.append(duplicate)
        invalid = copy.deepcopy(base_report)
        invalid["valid"] = False
        mutations.append(invalid)
        issue = copy.deepcopy(base_report)
        issue["issues"] = ["bad"]
        mutations.append(issue)
        wrong_receipt = copy.deepcopy(base_report)
        wrong_receipt["receipt_id"] = "0" * 64
        mutations.append(wrong_receipt)
        wrong_mode = copy.deepcopy(base_report)
        wrong_mode["verification_mode"] = "pinned"
        mutations.append(wrong_mode)
        wrong_pin = copy.deepcopy(base_report)
        wrong_pin["key_pinned"] = True
        mutations.append(wrong_pin)
        for index, report in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(bridge.BridgeError):
                    bridge.validate_verifier_report(report, bundle, public_key=None)
        with self.assertRaises(bridge.BridgeError):
            bridge.validate_verifier_report(base_report, bundle, public_key=PUBLIC_KEY)

    def test_no_raw_arguments_paths_previews_or_notes_leak(self) -> None:
        secret = "ALICE_SECRET_PATH_7f3a"
        receipt = make_bare_receipt(secret=secret)
        raw = json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        artifact = bridge.encode_bytes(raw)
        claims = artifact_claims(artifact)
        strings = "\n".join(collect_strings(bridge.cbor_decode(artifact)))
        needles = (
            secret,
            "alice",
            "PRIVATE_NOTE_MARKER",
            "Users\\alice",
            "preview text",
            "stdout preview",
            "stderr preview",
            "private_notes",
            "token",
        )
        for needle in needles:
            self.assertNotIn(needle, strings, needle)
            self.assertNotIn(needle.encode("utf-8"), artifact, needle)
        self.assertEqual(claims["qat.aegis.policy.verdict"], "allow")
        self.assertEqual(
            claims["qat.aegis.verification.status"], bridge.STATUS_STRUCTURAL_ONLY
        )
        self.assertEqual(claims["qat.aegis.receipt.id"], receipt["id"])
        self.assertEqual(
            claims["qat.aegis.effect.root.sha256"], receipt["effect_root"]
        )
        report = bridge.verify_artifact_bytes(artifact, raw)
        self.assertEqual(report["check_status"], "passed")

        bad_receipt = make_bare_receipt(secret=secret)
        bad_receipt["decision"]["outcome"] = r"C:\Users\alice\secret"
        refresh_receipt_id(bad_receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"decision\.outcome"):
            bridge.encode_bytes(
                json.dumps(bad_receipt, ensure_ascii=False).encode("utf-8")
            )

    def test_integrity_tamper_refusals(self) -> None:
        fixture = load_json(ALLOWED)
        tampered = copy.deepcopy(fixture)
        tampered["receipt"]["id"] = "0" * 64
        with self.assertRaisesRegex(bridge.BridgeError, r"receipt-id"):
            bridge.encode_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        receipt = make_bare_receipt(include_roots=False)
        receipt["effect_root"] = "2" * 64
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"effect-root"):
            bridge.encode_bytes(json.dumps(receipt).encode("utf-8"))

        receipt = make_bare_receipt(include_roots=False)
        receipt["policy_hash"] = "3" * 64
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"policy-hash"):
            bridge.encode_bytes(json.dumps(receipt).encode("utf-8"))

        tampered = copy.deepcopy(fixture)
        tampered["tree_before"]["file_count"] += 1
        with self.assertRaisesRegex(bridge.BridgeError, r"tree-roots"):
            bridge.encode_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        tampered = copy.deepcopy(fixture)
        tampered["ledger"]["proof_head"] = "4" * 64
        with self.assertRaisesRegex(
            bridge.BridgeError, r"ledger-anchor-consistency"
        ):
            bridge.encode_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        if bridge.find_qat_bin() is not None:
            tampered = copy.deepcopy(fixture)
            tampered["proof"]["signature"] = "00" * 64
            with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
                path = Path(temp_dir) / "tampered.aegis.json"
                path.write_text(
                    json.dumps(tampered, ensure_ascii=False), encoding="utf-8"
                )
                with self.assertRaisesRegex(
                    bridge.BridgeError, r"qat verifier rejected"
                ):
                    bridge.encode_file(path)

    def test_oversize_source_and_malformed_json_refused(self) -> None:
        oversize = b" " * (bridge.MAX_SOURCE_BYTES + 1)
        with self.assertRaisesRegex(bridge.BridgeError, r"exceeds"):
            bridge.encode_bytes(oversize, no_verify=True)
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            path = Path(temp_dir) / "oversize.json"
            path.write_bytes(oversize)
            with self.assertRaisesRegex(bridge.BridgeError, r"exceeds"):
                bridge.encode_file(path, no_verify=True)

        malformed = [
            b"",
            b"   \n",
            b"{",
            b'{"schema":"qat-aegis.receipt/1","schema":"other"}',
            b'{"x": NaN}',
            b'{"x": Infinity}',
            b"\xff\xfe\x00",
            b"[]",
            b'"text"',
            b'{"schema":"qat-aegis.bundle/1"}',
            b'{"schema":"qat-aegis.receipt/2"}',
            b'{"schema":"unknown"}',
            b"{}",
        ]
        for raw in malformed:
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(bridge.BridgeError):
                    bridge.encode_bytes(raw, no_verify=True)

    def test_missing_external_verifier_fails_closed(self) -> None:
        with mock.patch.object(bridge, "find_qat_bin", return_value=None):
            with self.assertRaisesRegex(
                bridge.BridgeError, r"no local QAT verifier"
            ):
                bridge.encode_file(ALLOWED)
            artifact = bridge.encode_file(ALLOWED, no_verify=True)
            claims = artifact_claims(artifact)
            self.assertEqual(
                claims["qat.aegis.verification.status"], bridge.STATUS_NOT_RUN
            )
            self.assertEqual(
                claims["qat.aegis.verification.mode"], bridge.MODE_NOT_RUN
            )


class VerifierTests(unittest.TestCase):
    def test_verify_valid_artifact_report_and_scope(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        artifact = bridge.encode_file(ALLOWED)
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            path = Path(temp_dir) / "allowed.scitt"
            path.write_bytes(artifact)
            report = bridge.verify_artifact_file(path, ALLOWED)
        self.assertEqual(report["schema"], bridge.SCITT_VERIFY_REPORT_SCHEMA)
        self.assertEqual(report["check_status"], "passed")
        self.assertEqual(report["scope"], bridge.VERIFY_REPORT_SCOPE)
        self.assertFalse(report["signed"])
        self.assertFalse(report["issuer_signature_verified"])
        self.assertEqual(
            report["signature_check"], "not_applicable_empty_signature"
        )
        self.assertFalse(report["official_scitt_conformance"])
        self.assertFalse(report["official_rfc9995_conformance"])
        self.assertTrue(report["source_checked"])
        self.assertEqual(report["source_match"], "passed")
        self.assertTrue(report["checks"])
        self.assertTrue(all(item["ok"] is True for item in report["checks"]))
        self.assertEqual(
            report["verification"]["status"], bridge.STATUS_SELF_CONSISTENT
        )
        self.assertEqual(
            report["verification"]["mode"], bridge.MODE_SELF_CONSISTENT
        )
        self.assertEqual(report["verification"]["scope"], bridge.SCOPE_LOCAL)
        self.assertFalse(report["verification"]["key_pinned"])
        self.assertFalse(report["verification"]["verifier_pinned"])
        self.assertFalse(report["verification"]["independent_audit"])
        self.assertEqual(report["artifact"]["profile"], bridge.PROFILE)
        self.assertEqual(report["artifact"]["cbor_tag"], 18)
        self.assertEqual(report["artifact"]["signature_state"], bridge.SIGNATURE_STATE)
        self.assertEqual(report["artifact"]["media_type"], bridge.PROFILE_MEDIA_TYPE)
        self.assertEqual(report["artifact"]["receipt_id"], ALLOWED_RECEIPT_ID)
        fixture = load_json(ALLOWED)
        self.assertEqual(
            report["artifact"]["effect_root_sha256"],
            fixture["receipt"]["effect_root"],
        )
        self.assertEqual(
            report["artifact"]["receipt_digest_sha256"],
            hashlib.sha256(
                bridge.canonical_receipt_bytes(fixture["receipt"])
            ).hexdigest(),
        )
        self.assertEqual(report["artifact"]["policy_verdict"], "allow")

    def test_verify_rejects_mutated_effect_root_even_with_recomputed_commitment(
        self,
    ) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        artifact = bridge.encode_file(ALLOWED)
        mutated = mutate_claims(
            artifact,
            {"qat.aegis.effect.root.sha256": "f" * 64},
            recompute_commitment=True,
        )
        # The unkeyed envelope checksum is self-consistent; only source
        # comparison catches the forged effect digest.
        decoded = bridge.parse_artifact(mutated)
        bridge.validate_decoded_artifact(decoded)
        self.assertEqual(
            decoded.unprotected["qat.commitment.sha256"],
            bridge.compute_commitment(
                decoded.protected_bytes, decoded.payload_bytes
            ),
        )
        with self.assertRaisesRegex(
            bridge.BridgeError, r"qat\.aegis\.effect\.root\.sha256"
        ):
            bridge.verify_artifact_bytes(
                mutated,
                ALLOWED.read_bytes(),
                source_path=ALLOWED,
            )
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            artifact_path = Path(temp_dir) / "mutated.scitt"
            artifact_path.write_bytes(mutated)
            result = run_cli(
                "verify", str(artifact_path), "--source", str(ALLOWED)
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("qat.aegis.effect.root.sha256", result.stderr)
            self.assertNotIn("f" * 64, result.stderr)

    def test_verify_rejects_mutated_receipt_digest_even_with_recomputed_commitment(
        self,
    ) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        artifact = bridge.encode_file(ALLOWED)
        mutated = mutate_claims(
            artifact,
            {"qat.aegis.receipt.digest.sha256": "e" * 64},
            recompute_commitment=True,
            update_payload_digest=True,
        )
        bridge.validate_decoded_artifact(bridge.parse_artifact(mutated))
        with self.assertRaisesRegex(
            bridge.BridgeError, r"qat\.aegis\.receipt\.digest\.sha256"
        ):
            bridge.verify_artifact_bytes(
                mutated,
                ALLOWED.read_bytes(),
                source_path=ALLOWED,
            )

    def test_verify_rejects_tamper_without_commitment_update(self) -> None:
        artifact = bridge.encode_bytes(ALLOWED.read_bytes(), no_verify=True)
        source = ALLOWED.read_bytes()
        mutated = mutate_claims(
            artifact,
            {"qat.aegis.effect.root.sha256": "a" * 64},
            recompute_commitment=False,
        )
        with self.assertRaisesRegex(bridge.BridgeError, r"commitment mismatch"):
            bridge.verify_artifact_bytes(mutated, source, no_verify=True)

    def test_verify_rejects_mutated_source_receipt_and_effect(self) -> None:
        receipt = make_bare_receipt(include_roots=False)
        raw = json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        artifact = bridge.encode_bytes(raw)
        self.assertEqual(
            bridge.verify_artifact_bytes(artifact, raw)["check_status"], "passed"
        )

        changed_receipt = copy.deepcopy(receipt)
        changed_receipt["actor"] = "different-actor"
        refresh_receipt_id(changed_receipt)
        changed_raw = json.dumps(changed_receipt, ensure_ascii=False).encode("utf-8")
        with self.assertRaisesRegex(bridge.BridgeError, r"source mismatch"):
            bridge.verify_artifact_bytes(artifact, changed_raw)

        changed_effect = copy.deepcopy(receipt)
        changed_effect["effects"][0]["bytes_changed"] += 1
        changed_effect["effect_root"] = bridge.sha256_prefixed(
            "qat-aegis/effects/v1", bridge.canonical_json(changed_effect["effects"])
        )
        refresh_receipt_id(changed_effect)
        changed_effect_raw = json.dumps(
            changed_effect, ensure_ascii=False
        ).encode("utf-8")
        with self.assertRaisesRegex(bridge.BridgeError, r"source mismatch"):
            bridge.verify_artifact_bytes(artifact, changed_effect_raw)

    def test_verify_rejects_status_mode_mismatch_with_source(self) -> None:
        artifact = bridge.encode_bytes(ALLOWED.read_bytes(), no_verify=True)
        source = ALLOWED.read_bytes()
        self.assertEqual(
            bridge.verify_artifact_bytes(artifact, source, no_verify=True)[
                "verification"
            ]["status"],
            bridge.STATUS_NOT_RUN,
        )
        if bridge.find_qat_bin() is not None:
            with self.assertRaisesRegex(bridge.BridgeError, r"source mismatch"):
                bridge.verify_artifact_bytes(
                    artifact, source, source_path=ALLOWED, no_verify=False
                )

    def test_verify_rejects_malformed_and_nonconformant_artifacts(self) -> None:
        source = ALLOWED.read_bytes()
        good = bridge.encode_bytes(source, no_verify=True)
        decoded = bridge.parse_artifact(good)
        bad_blobs = [
            b"",
            good + b"\x00",
            bridge.cbor_encode(
                bridge.CBORTag(bridge.COSE_SIGN1_TAG, [decoded.protected_bytes])
            ),
            bridge.cbor_encode(
                bridge.CBORTag(
                    17, [decoded.protected_bytes, decoded.unprotected, decoded.payload_bytes, b""]
                )
            ),
            bridge.cbor_encode(
                bridge.CBORTag(
                    bridge.COSE_SIGN1_TAG,
                    [
                        decoded.protected_bytes,
                        decoded.unprotected,
                        decoded.payload_bytes,
                        b"not-empty",
                    ],
                )
            ),
            bridge.cbor_encode(
                bridge.CBORTag(
                    bridge.COSE_SIGN1_TAG,
                    [
                        b"\x01",
                        decoded.unprotected,
                        decoded.payload_bytes,
                        b"",
                    ],
                )
            ),
            b"\x00" * (bridge.MAX_ARTIFACT_BYTES + 1),
        ]
        for index, blob in enumerate(bad_blobs):
            with self.subTest(blob_index=index):
                with self.assertRaises(bridge.BridgeError):
                    bridge.verify_artifact_bytes(blob, source, no_verify=True)

        def wrap(protected=None, unprotected=None, payload=None, signature=b""):
            p_bytes = (
                bridge.cbor_encode(protected)
                if protected is not None
                else decoded.protected_bytes
            )
            pld = decoded.payload_bytes if payload is None else payload
            unprot = (
                bridge.build_unprotected_header(p_bytes, pld)
                if unprotected is None
                else unprotected
            )
            return bridge.cbor_encode(
                bridge.CBORTag(
                    bridge.COSE_SIGN1_TAG, [p_bytes, unprot, pld, signature]
                )
            )

        def claims_with(**updates):
            claims = copy.deepcopy(
                decoded.protected[bridge.COSE_HEADER_CWT_CLAIMS]
            )
            for key, value in updates.items():
                if value is _DELETE:
                    claims.pop(key, None)
                else:
                    claims[key] = value
            return claims

        _DELETE = object()
        profile_mutations = []

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_ALG] = -7
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CONTENT_TYPE] = bridge.PROFILE_MEDIA_TYPE
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_PAYLOAD_HASH_ALG] = -17
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_PREIMAGE_CONTENT_TYPE] = "application/json"
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected["qat.conformance.status"] = "conformant"
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CWT_CLAIMS] = claims_with(
            **{"qat.conformance.official_scitt": True}
        )
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CWT_CLAIMS] = claims_with(
            **{"qat.conformance.status": "conformant"}
        )
        profile_mutations.append(wrap(protected=protected))

        cwt = copy.deepcopy(decoded.protected[bridge.COSE_HEADER_CWT_CLAIMS])
        cwt["qat.unexpected"] = "value"
        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CWT_CLAIMS] = cwt
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CWT_CLAIMS] = claims_with(
            **{"qat.aegis.effect.root.sha256": "not-hex"}
        )
        profile_mutations.append(wrap(protected=protected))

        protected = copy.deepcopy(decoded.protected)
        protected[bridge.COSE_HEADER_CWT_CLAIMS] = claims_with(
            **{"qat.aegis.verification.mode": bridge.MODE_PINNED}
        )
        profile_mutations.append(wrap(protected=protected))

        bad_unprotected = dict(decoded.unprotected)
        bad_unprotected["qat.commitment.alg"] = "sha-512"
        profile_mutations.append(wrap(unprotected=bad_unprotected))

        bad_unprotected = dict(decoded.unprotected)
        bad_unprotected["qat.commitment.sha256"] = b"\x00" * 32
        profile_mutations.append(wrap(unprotected=bad_unprotected))

        profile_mutations.append(wrap(payload=b"\x00" * 32))

        for index, blob in enumerate(profile_mutations):
            with self.subTest(profile_index=index):
                with self.assertRaises(bridge.BridgeError):
                    bridge.verify_artifact_bytes(blob, source, no_verify=True)

        with self.assertRaises(bridge.BridgeError):
            bridge.verify_artifact_bytes(
                wrap(signature=b"x"), source, no_verify=True
            )


class CliTests(unittest.TestCase):
    def test_cli_encode_verify_and_failure_without_partial_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            out = Path(temp_dir) / "nested" / "allowed.scitt"
            result = run_cli(
                "encode", str(ALLOWED), "--no-verify", "-o", str(out)
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            self.assertTrue(out.is_file())
            self.assertEqual(
                out.read_bytes(), bridge.encode_file(ALLOWED, no_verify=True)
            )

            verified = run_cli(
                "verify",
                str(out),
                "--source",
                str(ALLOWED),
                "--no-verify",
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(verified.stderr, "")
            report = json.loads(verified.stdout)
            self.assertEqual(report["check_status"], "passed")
            self.assertEqual(
                report["verification"]["status"], bridge.STATUS_NOT_RUN
            )

            bad = Path(temp_dir) / "bad.json"
            bad.write_bytes(b'{"schema":"qat-aegis.receipt/1","schema":"duplicate"}')
            bad_out = Path(temp_dir) / "should-not-exist.scitt"
            failed = run_cli(
                "encode", str(bad), "--no-verify", "-o", str(bad_out)
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, "")
            self.assertIn("aegis_to_scitt: error:", failed.stderr)
            self.assertFalse(bad_out.exists())

            original = ALLOWED.read_bytes()
            collision = run_cli(
                "encode", str(ALLOWED), "--no-verify", "-o", str(ALLOWED)
            )
            self.assertNotEqual(collision.returncode, 0)
            self.assertEqual(collision.stdout, "")
            self.assertIn("output path must differ", collision.stderr)
            self.assertEqual(ALLOWED.read_bytes(), original)

            version = run_cli("--version")
            self.assertEqual(version.returncode, 0)
            self.assertEqual(version.stdout.strip(), "qat-scitt 0.1.0")

    def test_cli_default_verification_and_bare_receipt_verify(self) -> None:
        fixture = load_json(ALLOWED)
        with tempfile.TemporaryDirectory(prefix="qat-scitt-test-") as temp_dir:
            bare = Path(temp_dir) / "bare.json"
            bare.write_text(
                json.dumps(fixture["receipt"], ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            artifact = Path(temp_dir) / "bare.scitt"
            encoded = run_cli("encode", str(bare), "-o", str(artifact))
            self.assertEqual(encoded.returncode, 0, encoded.stderr)
            self.assertEqual(encoded.stdout, "")
            checked = run_cli(
                "verify", str(artifact), "--source", str(bare)
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)
            report = json.loads(checked.stdout)
            self.assertEqual(
                report["verification"]["status"],
                bridge.STATUS_STRUCTURAL_ONLY,
            )
            self.assertEqual(
                report["verification"]["mode"], bridge.MODE_STRUCTURAL_ONLY
            )
            self.assertEqual(
                report["verification"]["scope"], bridge.SCOPE_STRUCTURAL
            )

            if bridge.find_qat_bin() is not None:
                bundle_out = Path(temp_dir) / "allowed.scitt"
                encoded_bundle = run_cli(
                    "encode", str(ALLOWED), "-o", str(bundle_out)
                )
                self.assertEqual(
                    encoded_bundle.returncode, 0, encoded_bundle.stderr
                )
                verified = run_cli(
                    "verify", str(bundle_out), "--source", str(ALLOWED)
                )
                self.assertEqual(verified.returncode, 0, verified.stderr)
                bundle_report = json.loads(verified.stdout)
                self.assertEqual(
                    bundle_report["verification"]["status"],
                    bridge.STATUS_SELF_CONSISTENT,
                )
                self.assertFalse(bundle_report["signed"])
                self.assertFalse(bundle_report["official_scitt_conformance"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
