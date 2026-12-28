#!/usr/bin/env python3
"""Self-tests for the independent verifier (stdlib unittest).

Run directly:  python repro/test_independent.py -v
or from repo:  python -m unittest discover -s repro -p "test_*.py" -v

These tests use the captured measured-evidence Aegis fixture in
repro/fixtures/aegis/ and synthetic EAT/CWT, passport and VM vectors built
inside the test process.  Synthetic fixtures are software test vectors, not
hardware attestation evidence.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from . import independent_verify as iv
except ImportError:  # direct script execution
    import independent_verify as iv

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

REPRO_DIR = Path(__file__).resolve().parent
FIXTURE_ALLOWED = REPRO_DIR / "fixtures" / "aegis" / "allowed.aegis.json"
FIXTURE_BLOCKED = REPRO_DIR / "fixtures" / "aegis" / "blocked.aegis.json"


def load_allowed() -> dict:
    return json.loads(FIXTURE_ALLOWED.read_text(encoding="utf-8"))


def check_by_id(report: dict, check_id: str) -> dict:
    for check in report["checks"]:
        if check["id"] == check_id:
            return check
    raise AssertionError(f"check {check_id!r} not found in {[c['id'] for c in report['checks']]}")


def flip_hex_char(value: str) -> str:
    return ("1" if value[0] == "0" else "0") + value[1:]


class CanonicalJsonTests(unittest.TestCase):
    def test_nested_keys_sorted_and_compact(self):
        value = {"z": 1, "a": {"y": [3, {"b": 2, "a": 1}], "x": "line\nbreak"}}
        self.assertEqual(
            iv.canonical_json(value),
            '{"a":{"x":"line\\nbreak","y":[3,{"a":1,"b":2}]},"z":1}',
        )

    def test_escapes_and_unicode(self):
        value = 'quote" slash\\ tab\t ctrl\x01 unicode\u00e9'
        self.assertEqual(
            iv.canonical_json(value),
            '"quote\\" slash\\\\ tab\\t ctrl\\u0001 unicode\u00e9"',
        )

    def test_passport_canonical_rejects_float(self):
        with self.assertRaises(ValueError):
            iv.canonical_json_int_only({"x": 1.5})
        self.assertEqual(
            iv.canonical_json_int_only({"b": [1, True, None], "a": "x"}),
            '{"a":"x","b":[1,true,null]}',
        )


class SijillAndAegisTests(unittest.TestCase):
    def test_captured_allowed_fixture_verifies_independently(self):
        bundle = load_allowed()
        report = iv.verify_aegis_bundle(bundle)
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(len(report["checks"]), 15)
        self.assertTrue(all(c["ok"] for c in report["checks"]))
        self.assertTrue(report["confinement_measured"])
        self.assertEqual(report["proof"]["record_count"], 4)
        self.assertEqual(
            iv.recompute_receipt_id(bundle["receipt"]), bundle["receipt"]["id"]
        )
        self.assertEqual(
            iv.recompute_effect_root(bundle["receipt"]["effects"]),
            bundle["receipt"]["effect_root"],
        )

    def test_captured_blocked_fixture_verifies_and_records_rollback(self):
        bundle = json.loads(FIXTURE_BLOCKED.read_text(encoding="utf-8"))
        report = iv.verify_aegis_bundle(bundle)
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(bundle["receipt"]["decision"]["outcome"], "block")
        self.assertEqual(bundle["receipt"]["commit"]["status"], "rolled_back")
        self.assertIn("write_not_allowed", bundle["receipt"]["decision"]["reasons"])
        self.assertTrue(all(e["allowed"] is False for e in bundle["receipt"]["effects"]))

    def test_tamper_receipt_id_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["id"] = flip_hex_char(bundle["receipt"]["id"])
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "receipt-id")["ok"])

    def test_tamper_effect_root_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["effect_root"] = flip_hex_char(bundle["receipt"]["effect_root"])
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "effect-root")["ok"])

    def test_tamper_kernel_appcontainer_sid_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["confinement"]["appcontainer_sid"] = "S-1-5-21-1-2-3-4"
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "confinement-evidence")["ok"])

    def test_tamper_denial_reporting_claim_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["confinement"]["denial_reporting"] = True
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "confinement-evidence")["ok"])

    def test_tamper_proof_bundle_signature_is_rejected(self):
        bundle = load_allowed()
        bundle["proof"]["signature"] = flip_hex_char(bundle["proof"]["signature"])
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "proof")["ok"])

    def test_tamper_proof_record_is_rejected(self):
        bundle = load_allowed()
        bundle["proof"]["snapshot"]["records"][0]["node"]["label"] += " TAMPERED"
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "proof")["ok"])

    def test_tamper_tree_root_is_rejected(self):
        bundle = load_allowed()
        bundle["tree_after"]["files"][0]["sha256"] = flip_hex_char(
            bundle["tree_after"]["files"][0]["sha256"]
        )
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "tree-roots")["ok"])

    def test_tamper_policy_hash_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["policy_hash"] = flip_hex_char(bundle["receipt"]["policy_hash"])
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "policy-hash")["ok"])

    def test_tamper_policy_verdict_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["decision"]["outcome"] = "block"
        bundle["receipt"]["decision"]["reasons"] = ["forced"]
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "policy-verdict")["ok"])

    def test_tamper_commit_record_is_rejected(self):
        bundle = load_allowed()
        bundle["receipt"]["commit"]["files_written"] = 999
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "commit-consistency")["ok"])

    def test_tamper_ledger_public_key_is_rejected(self):
        bundle = load_allowed()
        bundle["ledger"]["public_key"] = "00" * 32
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "ledger-public-key")["ok"])

    def test_tamper_transaction_node_binding_is_rejected(self):
        bundle = load_allowed()
        bundle["ledger"]["transaction_node_id"] = bundle["ledger"]["decision_node_id"]
        report = iv.verify_aegis_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "transaction-node")["ok"])

    def test_pinned_public_key_rejects_different_key(self):
        bundle = load_allowed()
        report = iv.verify_aegis_bundle(bundle, expected_public_key="11" * 32)
        self.assertFalse(report["valid"])
        self.assertFalse(check_by_id(report, "proof")["ok"])
        self.assertTrue(report["key_pinned"])

    def test_standalone_sijill_tampering(self):
        proof = copy.deepcopy(load_allowed()["proof"])
        self.assertTrue(iv.verify_sijill_bundle(proof)["ok"])
        tampered = copy.deepcopy(proof)
        tampered["signature"] = flip_hex_char(tampered["signature"])
        self.assertFalse(iv.verify_sijill_bundle(tampered)["ok"])
        tampered = copy.deepcopy(proof)
        tampered["bundle_hash"] = flip_hex_char(tampered["bundle_hash"])
        self.assertFalse(iv.verify_sijill_bundle(tampered)["ok"])
        tampered = copy.deepcopy(proof)
        tampered["snapshot"]["records"][1]["node"]["attributes"]["index"] = 99
        self.assertFalse(iv.verify_sijill_bundle(tampered)["ok"])
        self.assertFalse(
            iv.verify_sijill_bundle(proof, expected_public_key="22" * 32)["ok"]
        )


class ConfinementAndGlobTests(unittest.TestCase):
    def _base(self, backend: str) -> dict:
        return {
            "backend": backend,
            "enforced": True,
            "policy_id": "p",
            "denial_reporting": False,
            "notes": [],
            "report_schema": "qat.sandbox.report/1",
        }

    def test_legacy_summary_is_accepted_but_not_measured(self):
        legacy = {
            "backend": "windows-appcontainer-job",
            "enforced": True,
            "policy_id": "p",
            "denial_reporting": False,
            "notes": [],
        }
        ok, _detail, measured = iv.validate_confinement(legacy)
        self.assertTrue(ok)
        self.assertFalse(measured)

    def test_windows_measured_evidence_rules(self):
        c = self._base("windows-appcontainer-job")
        self.assertFalse(iv.validate_confinement(c)[0])
        c["appcontainer_sid"] = "S-1-15-2-100-200-300"
        ok, detail, measured = iv.validate_confinement(c)
        self.assertTrue(ok)
        self.assertTrue(measured)
        self.assertIn("AppContainer", detail)
        c["denial_reporting"] = True
        self.assertFalse(iv.validate_confinement(c)[0])
        c["denial_reporting"] = False
        c["landlock_abi"] = 5
        self.assertFalse(iv.validate_confinement(c)[0])
        c.pop("landlock_abi")
        c["report_schema"] = "qat.sandbox.report/2"
        self.assertFalse(iv.validate_confinement(c)[0])

    def test_linux_landlock_and_bpf_rules(self):
        c = self._base("linux-landlock-seccomp")
        c["landlock_abi"] = 5
        c["seccomp"] = True
        self.assertTrue(iv.validate_confinement(c)[0])
        c["seccomp"] = False
        self.assertFalse(iv.validate_confinement(c)[0])
        c["seccomp"] = True
        c["bpf_lsm"] = True
        self.assertFalse(iv.validate_confinement(c)[0])

        b = self._base("linux-landlock-seccomp-bpf-lsm")
        b["landlock_abi"] = 6
        b["seccomp"] = True
        b["bpf_lsm"] = True
        b["cgroup"] = "/sys/fs/cgroup/qat/session"
        b["denial_reporting"] = True
        self.assertTrue(iv.validate_confinement(b)[0])
        b.pop("cgroup")
        self.assertFalse(iv.validate_confinement(b)[0])

    def test_unconfined_rules(self):
        c = self._base("unconfined")
        c["enforced"] = False
        self.assertTrue(iv.validate_confinement(c)[0])
        c["enforced"] = True
        self.assertFalse(iv.validate_confinement(c)[0])
        c["enforced"] = False
        c["denial_reporting"] = True
        self.assertFalse(iv.validate_confinement(c)[0])

    def test_glob_semantics(self):
        self.assertTrue(iv.glob_matches("src/*.rs", "src/lib.rs"))
        self.assertFalse(iv.glob_matches("src/*.rs", "src/nested/lib.rs"))
        self.assertTrue(iv.glob_matches("src/?.rs", "src/a.rs"))
        self.assertFalse(iv.glob_matches("src/?.rs", "src/ab.rs"))
        self.assertTrue(iv.glob_matches("**/.env", ".env"))
        self.assertTrue(iv.glob_matches("**/.env", "apps/web/.env"))
        self.assertTrue(iv.glob_matches("src/**", "src/deep/a.rs"))
        self.assertTrue(iv.glob_matches("**/target/**", "target/debug/x"))
        self.assertTrue(iv.glob_matches("**/target/**", "a/target/debug/x"))
        self.assertFalse(iv.glob_matches("**/target/**", "src/targetfile/x"))
        self.assertTrue(iv.glob_matches("src/**", r"src\main.rs"))
        self.assertTrue(iv.glob_matches("src/*.rs", "SRC/Lib.RS", case_insensitive=True))
        self.assertFalse(iv.glob_matches("src/*.rs", "SRC/Lib.RS", case_insensitive=False))
        self.assertFalse(iv.glob_matches("../**", "../secret"))
        self.assertTrue(iv.glob_matches("README.md", "./README.md"))
        self.assertFalse(iv.glob_matches("src/*", "src/a/b"))


class EatVectorTests(unittest.TestCase):
    NOW = 1_900_000_000

    def _claims(self) -> dict:
        return {
            1: "https://software-test-attester.invalid/qat",
            2: "qat-ati-software-fixture",
            3: ["qat-receipt"],
            4: self.NOW + 3600,
            5: self.NOW - 60,
            6: self.NOW - 60,
            7: bytes([0xC7]) * 16,
            10: bytes([0x11]) * 32,
            256: bytes(range(16)),
            258: 32473,
            259: b"QAT-SW-MODEL",
            260: ["1.0.0", "semver"],
            263: 2,
            1000: bytes([0x22]) * 32,
            1001: bytes([0x33]) * 48,
        }

    def _make_token(self, alg: str) -> tuple[bytes, bytes, str]:
        import cbor2

        claims_cbor = cbor2.dumps(self._claims())
        protected = cbor2.dumps({1: -7 if alg == "es256" else -8})
        tbs = cbor2.dumps(["Signature1", protected, b"", claims_cbor], canonical=True)
        if alg == "es256":
            priv = ec.generate_private_key(ec.SECP256R1())
            der_sig = priv.sign(tbs, ec.ECDSA(hashes.SHA256()))
            r, s = decode_dss_signature(der_sig)
            signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            public = priv.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
        else:
            priv = Ed25519PrivateKey.generate()
            signature = priv.sign(tbs)
            public = priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        sign1 = [protected, {}, claims_cbor, signature]
        token = cbor2.dumps(cbor2.CBORTag(61, cbor2.CBORTag(18, sign1)))
        return token, public, alg

    def _policy(self) -> dict:
        return {
            "expected_nonce": "11" * 32,
            "expected_measurement": "22" * 32,
            "expected_subject_digest": "33" * 48,
            "require_secure": True,
            "now_unix_secs": self.NOW,
            "clock_skew_secs": 0,
        }

    def test_es256_and_eddsa_tokens(self):
        for alg in ("es256", "eddsa"):
            token, public, _ = self._make_token(alg)
            result = iv.verify_eat_token(
                token, algorithm=alg, trust_key=public, policy=self._policy()
            )
            self.assertTrue(result["ok"], (alg, result["issues"]))
            self.assertEqual(result["claims"]["nonce"], "11" * 32)
            self.assertEqual(result["claims"]["measurement"], "22" * 32)
            self.assertEqual(result["claims"]["subject_digest"], "33" * 48)
            self.assertEqual(result["claims"]["dbgstat"], 2)
            self.assertEqual(result["claims"]["cti"], "c7" * 16)

            # Flip a byte in the final CBOR byte-string signature; easiest safe
            # tamper is re-encoding with a mutated signature from a fresh call.
            import cbor2

            inner = cbor2.loads(token).value
            if isinstance(inner, cbor2.CBORTag):
                inner = inner.value
            sign1 = list(inner)
            sig_bytes = bytearray(sign1[3])
            sig_bytes[0] ^= 0x01
            sign1[3] = bytes(sig_bytes)
            bad = cbor2.dumps(cbor2.CBORTag(61, cbor2.CBORTag(18, sign1)))
            bad_result = iv.verify_eat_token(
                bad, algorithm=alg, trust_key=public, policy=self._policy()
            )
            self.assertFalse(bad_result["ok"])
            self.assertFalse(
                next(c for c in bad_result["checks"] if c["id"] == "cose-signature")["ok"]
            )

            wrong_nonce = dict(self._policy(), expected_nonce="44" * 32)
            wrong = iv.verify_eat_token(
                token, algorithm=alg, trust_key=public, policy=wrong_nonce
            )
            self.assertFalse(wrong["ok"])
            self.assertFalse(next(c for c in wrong["checks"] if c["id"] == "nonce")["ok"])

    def test_binding_reappraisal(self):
        token, public, alg = self._make_token("es256")
        base = iv.verify_eat_token(
            token, algorithm=alg, trust_key=public, policy=self._policy()
        )
        self.assertTrue(base["ok"], base["issues"])
        claims = base["claims"]
        # Preserve the Claim struct's field order so the compact appraisal JSON
        # matches serde serialization for appraisal_digest.
        ordered_claims = {
            key: claims[key]
            for key in (
                "iss",
                "sub",
                "aud",
                "exp",
                "nbf",
                "iat",
                "cti",
                "nonce",
                "ueid",
                "oemid",
                "hwmodel",
                "hwversion",
                "dbgstat",
                "measurement",
                "subject_digest",
                "report_data",
            )
            if key in claims
        }
        appraisal = {
            "schema": "qat-eat-appraisal/1",
            "algorithm": alg,
            "trusted_key": public.hex(),
            "key_fingerprint": base["key_fingerprint"],
            "signature_valid": True,
            "nonce_matches": True,
            "measurement_matches": True,
            "subject_digest_matches": True,
            "time_valid": True,
            "debug_disabled": True,
            "evaluated_at_unix_secs": self.NOW,
            "clock_skew_secs": 0,
            "require_secure": True,
            "claims": ordered_claims,
            "verdict": "APPRAISED",
            "issues": [],
            "evidence_sha256": hashlib.sha256(token).hexdigest(),
        }
        compact = json.dumps(appraisal, separators=(",", ":"), ensure_ascii=False)
        binding = {
            "schema": "qat-attestation-binding/1",
            "evidence_sha256": hashlib.sha256(token).hexdigest(),
            "evidence_format": "cose-sign1-cwt",
            "evidence_base64": base64.b64encode(token).decode("ascii"),
            "alg": alg,
            "key_fingerprint": base["key_fingerprint"],
            "nonce": "11" * 32,
            "subject_digest": "33" * 48,
            "measurement": "22" * 32,
            "expected_nonce": "11" * 32,
            "expected_measurement": "22" * 32,
            "expected_subject_digest": "33" * 48,
            "require_secure": True,
            "clock_skew_secs": 0,
            "evaluated_at_unix_secs": self.NOW,
            "appraisal": appraisal,
            "appraisal_digest": hashlib.sha256(compact.encode()).hexdigest(),
            "appraised": {
                "signature_valid": True,
                "nonce_matches": True,
                "measurement_matches": True,
                "subject_digest_matches": True,
                "time_valid": True,
                "debug_disabled": True,
            },
            "appraiser_version": "qat-attest/2.7.0",
        }
        result = iv.verify_eat_binding(binding)
        self.assertTrue(result["ok"], result["issues"])
        bad = copy.deepcopy(binding)
        bad["evidence_base64"] = base64.b64encode(
            token[:-1] + bytes([token[-1] ^ 1])
        ).decode("ascii")
        self.assertFalse(iv.verify_eat_binding(bad)["ok"])


def _build_merkle(leaves: list[tuple[str, str, bytes]]) -> tuple[bytes, dict[str, list[dict]]]:
    leaves = sorted(leaves, key=lambda item: item[0].encode("utf-8"))
    level = [iv.passport_leaf_hash(path, kind, value) for path, kind, value in leaves]
    levels = [level]
    while len(levels[-1]) > 1:
        current = levels[-1]
        nxt = []
        for index in range(0, len(current), 2):
            left = current[index]
            right = current[index + 1] if index + 1 < len(current) else left
            nxt.append(iv.passport_node_hash(left, right))
        levels.append(nxt)
    proofs: dict[str, list[dict]] = {}
    for index, (path, _kind, _value) in enumerate(leaves):
        siblings = []
        cursor = index
        for level_hashes in levels[:-1]:
            is_right = cursor % 2 == 1
            sibling_index = cursor - 1 if is_right else cursor + 1
            sibling = level_hashes[sibling_index] if sibling_index < len(level_hashes) else level_hashes[cursor]
            siblings.append({"side": "left" if is_right else "right", "hash": sibling.hex()})
            cursor //= 2
        proofs[path] = siblings
    return levels[-1][0], proofs


class PassportVectorTests(unittest.TestCase):
    NOW = 1_900_000_000

    def setUp(self):
        self.priv = Ed25519PrivateKey.generate()
        self.pub_bytes = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.pub_hex = self.pub_bytes.hex()
        self.metadata = {
            "schema": "qat-passport/2",
            "version": 2,
            "issuer": self.pub_hex,
            "issued_at": self.NOW - 60,
            "expires_at": self.NOW + 3600,
        }
        self.attributes = [
            {"kind": "numeric_private", "path": "clearance", "bits": 8, "range": {"min": 3, "max": 10}, "commitment": "aa" * 32},
            {"kind": "public", "path": "jurisdiction", "value": "JO"},
            {"kind": "public", "path": "level", "value": 5},
        ]
        leaves = [
            ("$metadata", "metadata", iv._passport_metadata_digest(self.metadata)),
            ("$attributes", "attributes", iv._passport_attributes_digest(self.attributes)),
            ("$subject", "subject", iv._passport_subject_digest("alice")),
            ("clearance", "numeric_private", bytes.fromhex("aa" * 32)),
            ("jurisdiction", "public", b'"JO"'),
            ("level", "public", b"5"),
        ]
        self.root, self.proofs = _build_merkle(leaves)
        self.root_hex = self.root.hex()
        payload = iv.PASSPORT_DOMAIN_ROOT + b"\x00" + self.root
        self.signature_hex = self.priv.sign(payload).hex()
        self.header = {
            "issuer": self.pub_hex,
            "issuer_root": self.root_hex,
            "signature": self.signature_hex,
            "expires_at": self.metadata["expires_at"],
            "metadata": self.metadata,
            "metadata_proof": {"siblings": self.proofs["$metadata"]},
        }

    def test_full_passport_merkle_root_and_signature(self):
        passport = {
            "schema": "qat-passport/2",
            "version": 2,
            "issuer": {"id": "test", "public_key": self.pub_hex},
            "subject": "alice",
            "issued_at": self.metadata["issued_at"],
            "expires_at": self.metadata["expires_at"],
            "attributes": self.attributes,
            "issuer_root": self.root_hex,
            "signature": self.signature_hex,
        }
        result = iv.verify_passport_document(passport, now_unix=self.NOW)
        self.assertTrue(result["ok"], result["issues"])
        self.assertTrue(any("Pedersen" in note for note in result["limitations"]))
        tampered = copy.deepcopy(passport)
        tampered["attributes"][1]["value"] = "US"
        self.assertFalse(iv.verify_passport_document(tampered, now_unix=self.NOW)["ok"])

    def test_public_disclosure_signature_and_merkle_path(self):
        document = {
            "schema": "qat-passport.disclosure/1",
            "proof_path": "jurisdiction",
            "nonce": "test-nonce-1",
            **self.header,
            "reveals": [
                {
                    "path": "jurisdiction",
                    "kind": "public",
                    "value": "JO",
                    "leaf_hash": iv.passport_leaf_hash("jurisdiction", "public", b'"JO"').hex(),
                    "siblings": self.proofs["jurisdiction"],
                }
            ],
        }
        result = iv.verify_passport_document(
            document,
            now_unix=self.NOW,
            expected_issuer_public_key=self.pub_hex,
            expected_root=self.root_hex,
            expected_nonce="test-nonce-1",
        )
        self.assertTrue(result["ok"], result["issues"])
        self.assertFalse(result["bulletproofs_checked"])

        bad_value = copy.deepcopy(document)
        bad_value["reveals"][0]["value"] = "US"
        self.assertFalse(iv.verify_passport_document(bad_value, now_unix=self.NOW)["ok"])

        bad_sig = copy.deepcopy(document)
        bad_sig["signature"] = flip_hex_char(bad_sig["signature"])
        self.assertFalse(iv.verify_passport_document(bad_sig, now_unix=self.NOW)["ok"])

        self.assertFalse(
            iv.verify_passport_document(document, now_unix=self.metadata["expires_at"])["ok"]
        )
        self.assertFalse(
            iv.verify_passport_document(
                document, now_unix=self.NOW, expected_issuer_public_key="00" * 32
            )["ok"]
        )

    def test_range_proof_object_is_only_partially_verified(self):
        document = {
            "schema": "qat-passport.range/1",
            **self.header,
            "path": "clearance",
            "commitment": "aa" * 32,
            "min": 3,
            "max": 10,
            "bits": 8,
            "proof_lower": "00" * 224,
            "proof_upper": "00" * 224,
            "siblings": self.proofs["clearance"],
        }
        result = iv.verify_passport_document(document, now_unix=self.NOW)
        self.assertTrue(result["ok"], result["issues"])
        self.assertFalse(result["bulletproofs_checked"])
        self.assertTrue(result["has_range_proofs"])
        self.assertTrue(any("Bulletproofs" in note for note in result["limitations"]))

        # Tampering the public commitment leaf/statement breaks inclusion.
        bad = copy.deepcopy(document)
        bad["commitment"] = "bb" * 32
        self.assertFalse(iv.verify_passport_document(bad, now_unix=self.NOW)["ok"])


class VmReceiptVectorTests(unittest.TestCase):
    def _make_receipt(self):
        raw = "probe_ok=1\nnetns_only_lo=1\n"
        summary = b"serial summary line\n"
        transcript = {"events": [{"kind": "boot", "n": 1}, {"kind": "mutation", "text": "caf\u00e9"}]}
        transcript_bytes = json.dumps(
            transcript, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        unsigned = {
            "schema": "qat-vm.receipt/1",
            "run_id": "synthetic-vm-test",
            "status": "passed",
            "transcript": transcript,
            "transcript_sha256": hashlib.sha256(transcript_bytes).hexdigest(),
            "guest_probe": {
                "raw_output": raw,
                "probe_output_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            },
            "serial": {
                "summary_file": "serial_summary.txt",
                "summary_sha256": hashlib.sha256(summary).hexdigest(),
                "summary_bytes": len(summary),
            },
        }
        payload = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        pem = pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        der = pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        sig = {
            "alg": "Ed25519",
            "key_id": hashlib.sha256(der).hexdigest(),
            "public_key_pem": pem,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "canonicalization": "python-json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')",
            "signature_b64": base64.b64encode(priv.sign(payload)).decode("ascii"),
        }
        return {**unsigned, "signature": sig}, pem, summary

    def test_vm_receipt_signature_and_hashes(self):
        receipt, pem, summary = self._make_receipt()
        result = iv.verify_vm_receipt(receipt, summary_bytes=summary)
        self.assertTrue(result["ok"], result["issues"])
        self.assertEqual(result["key_source"], "embedded-self-consistent")
        pinned = iv.verify_vm_receipt(receipt, adjacent_pem=pem, summary_bytes=summary)
        self.assertTrue(pinned["ok"], pinned["issues"])
        self.assertEqual(pinned["key_source"], "adjacent-pinned")

        bad = copy.deepcopy(receipt)
        bad["transcript"]["events"][0]["n"] = 2
        self.assertFalse(iv.verify_vm_receipt(bad, summary_bytes=summary)["ok"])

        bad_sig = copy.deepcopy(receipt)
        raw = bytearray(base64.b64decode(bad_sig["signature"]["signature_b64"]))
        raw[0] ^= 1
        bad_sig["signature"]["signature_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        self.assertFalse(iv.verify_vm_receipt(bad_sig, summary_bytes=summary)["ok"])

        other_priv = Ed25519PrivateKey.generate()
        other_pem = other_priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        wrong_pin = iv.verify_vm_receipt(receipt, adjacent_pem=other_pem, summary_bytes=summary)
        self.assertFalse(wrong_pin["ok"])
        self.assertFalse(next(c for c in wrong_pin["checks"] if c["id"] == "signature-pinned-key")["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
