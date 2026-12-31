#!/usr/bin/env python3
"""Tests for the QAT Aegis -> in-toto Statement-shaped bridge.

Standard-library unittest only. Uses real tracked Aegis fixtures from this
repository and, when available, the existing built QAT verifier.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Iterator

TESTS_DIR = Path(__file__).resolve().parent
TOOL_DIR = TESTS_DIR.parent
REPO_ROOT = TOOL_DIR.parents[1]
SCRIPT = TOOL_DIR / "aegis_to_intoto.py"

sys.path.insert(0, str(TOOL_DIR))
import aegis_to_intoto as bridge  # noqa: E402

ALLOWED = REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
BLOCKED = REPO_ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
BOUND = REPO_ROOT / "docs" / "wasm" / "sample-bound.aegis.json"
TAMPERED = REPO_ROOT / "docs" / "wasm" / "sample-tampered.aegis.json"

ALLOWED_SHA256 = "56bcb003be3602aeb8bec66f97ab792d427f9a633725ff6121f8583c1577ca42"
ALLOWED_RECEIPT_ID = "588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf"
ALLOWED_LEDGER_KEY = "cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373"
PREDICATE_TYPE = "https://qat.steadywrk.app/attestation/aegis-receipt/v2"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"

# Built at runtime so this regression test does not itself contain literal
# private workstation markers that the repository privacy scan looks for.
PRIVATE_MARKERS = (
    "C:" + chr(92) + "Users",
    "D:" + chr(92) + "Steady" + "Wrk",
    "kha" + "led",
    "Steady" + "Wrk",
)


def _iter_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _iter_strings(key)
            yield from _iter_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item)


def _assert_no_private_markers(test: unittest.TestCase, value: object) -> None:
    joined = "\n".join(str(item) for item in _iter_strings(value))
    for marker in PRIVATE_MARKERS:
        test.assertNotIn(marker, joined)


def _find_repo_qat() -> Path | None:
    for relative in (
        "target/debug/qat.exe",
        "target/release/qat.exe",
        "target/debug/qat",
        "target/release/qat",
    ):
        candidate = REPO_ROOT / relative
        if candidate.is_file():
            return candidate.resolve()
    which = shutil.which("qat")
    return Path(which).resolve() if which else None


def _make_fake_verifier(directory: Path, mode: str) -> Path:
    """Create a throwaway fake QAT CLI for negative/report-gating tests."""

    impl = directory / f"fake-{mode}.py"
    impl.write_text(
        "\n".join(
            [
                "import json, sys",
                "from pathlib import Path",
                f"MODE = {mode!r}",
                "BASE = ['proof','ledger-public-key','schemas','receipt-id','tree-roots','effect-diff','policy-hash','policy-verdict','effect-root','effect-nodes','transaction-node','decision-node','ledger-anchors','commit-consistency']",
                "args = sys.argv[1:]",
                "if '--version' in args:",
                "    print('qat fake 9.9.9')",
                "    raise SystemExit(0)",
                "bundle = json.loads(Path(args[-1]).read_text(encoding='utf-8'))",
                "receipt = bundle['receipt']",
                "expected = list(BASE)",
                "if isinstance(receipt.get('authorization'), dict):",
                "    expected.append('authorization-binding')",
                "if isinstance(receipt.get('attestation'), dict):",
                "    expected.append('attestation-binding')",
                "if MODE == 'minimal':",
                "    checks = [{'id': 'ok', 'ok': True, 'detail': 'trust me'}]",
                "else:",
                "    checks = [{'id': item, 'ok': True, 'detail': 'ok'} for item in expected]",
                "    if MODE == 'missing_commit':",
                "        checks = [item for item in checks if item['id'] != 'commit-consistency']",
                "    elif MODE == 'unknown':",
                "        checks.append({'id': 'extra-trusted-check', 'ok': True, 'detail': 'ok'})",
                "    elif MODE == 'duplicate':",
                "        checks.append(dict(checks[0]))",
                "key_pinned = '--public-key' in args",
                "report = {'schema': 'qat-aegis-verify-report/1', 'valid': True, 'receipt_id': receipt['id'], 'proof_head': bundle['proof']['snapshot']['head'], 'key_pinned': key_pinned, 'verification_mode': 'pinned' if key_pinned else 'self-consistent', 'checks': checks, 'issues': []}",
                "print(json.dumps(report))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = directory / f"fake-{mode}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl}" %*\r\n', encoding="ascii"
        )
    else:
        wrapper = directory / f"fake-{mode}"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{impl}" "$@"\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)
    return wrapper


QAT_BIN = _find_repo_qat()
NEEDS_QAT = unittest.skipUnless(
    QAT_BIN is not None,
    "existing QAT verifier binary is not built; qat-dependent tests skipped",
)


def run_cli(*args: object, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    command = [sys.executable, str(SCRIPT), *(str(arg) for arg in args)]
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


class AegisToIntotoCliTests(unittest.TestCase):
    maxDiff = None

    @NEEDS_QAT
    def test_real_tracked_allowed_fixture_maps_and_verifies(self) -> None:
        proc = run_cli(ALLOWED, "--qat-bin", QAT_BIN)
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        self.assertEqual(proc.stderr, b"")

        raw = ALLOWED.read_bytes()
        raw_digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(raw_digest, ALLOWED_SHA256)
        statement = json.loads(proc.stdout)

        self.assertEqual(
            list(statement.keys()),
            ["_type", "subject", "predicateType", "predicate"],
        )
        self.assertEqual(statement["_type"], STATEMENT_TYPE)
        self.assertEqual(statement["predicateType"], PREDICATE_TYPE)
        self.assertEqual(
            statement["subject"],
            [{"name": "allowed.aegis.json", "digest": {"sha256": raw_digest}}],
        )

        predicate = statement["predicate"]
        self.assertEqual(predicate["schema"], bridge.PREDICATE_SCHEMA)
        self.assertEqual(
            predicate["document"],
            {
                "kind": "unsigned_statement_shaped_evidence_mapping",
                "signed": False,
                "official_in_toto_attestation": False,
            },
        )
        self.assertEqual(predicate["input_raw_sha256"], raw_digest)
        self.assertEqual(predicate["input_raw_size"], len(raw))
        self.assertEqual(predicate["verified_object_sha256"], raw_digest)
        self.assertEqual(predicate["verified_object_size"], len(raw))
        self.assertEqual(predicate["verified_object_encoding"], "raw_input_file_bytes")
        self.assertNotIn("receipt_digest", predicate)
        self.assertNotIn("receipt_size", predicate)
        self.assertEqual(
            predicate["extraction"],
            {
                "bundle_schema": "qat-aegis.bundle/1",
                "json_pointer": "",
                "nested": False,
            },
        )

        receipt = predicate["receipt"]
        self.assertEqual(receipt["schema"], "qat-aegis.receipt/1")
        self.assertEqual(receipt["id"], ALLOWED_RECEIPT_ID)
        self.assertEqual(receipt["actor"], "qat-demo")
        self.assertEqual(receipt["operation"]["program"], "cmd.exe")
        self.assertEqual(receipt["operation"]["argv_count"], 3)
        self.assertEqual(receipt["workspace"]["label"], "workspace")
        self.assertEqual(receipt["policy"]["id"], "qat-aegis/default")
        self.assertEqual(receipt["confinement"]["backend"], "windows-appcontainer-job")
        self.assertIs(receipt["confinement"]["enforced"], True)
        self.assertEqual(
            set(receipt["confinement"]),
            {"backend", "enforced", "policy_id", "denial_reporting"},
        )
        self.assertNotIn("notes", receipt["confinement"])
        self.assertIn("notes", json.loads(raw)["receipt"]["confinement"])
        _assert_no_private_markers(self, statement)
        self.assertEqual(len(receipt["effects"]), 2)
        self.assertEqual(receipt["effects"][0]["path"], "docs/new.md")
        self.assertEqual(receipt["effects"][0]["kind"], "created")
        self.assertIsNone(receipt["effects"][0]["before"])
        self.assertEqual(receipt["effects"][1]["path"], "src/lib.rs")
        self.assertTrue(all("preview_before" not in e for e in receipt["effects"]))
        self.assertTrue(all("preview_after" not in e for e in receipt["effects"]))
        self.assertEqual(receipt["decision"], {"outcome": "allow", "reasons": []})
        self.assertEqual(receipt["commit"]["status"], "committed")
        self.assertIs(receipt["commit"]["post_matches_after"], True)
        self.assertNotIn("authorization", receipt)
        self.assertNotIn("attestation", receipt)
        self.assertNotIn("stdout_preview", receipt["execution"])
        self.assertNotIn("stderr_preview", receipt["execution"])

        anchors = predicate["bundle"]
        self.assertEqual(anchors["ledger"]["proof_head"], anchors["proof"]["snapshot_head"])
        self.assertEqual(anchors["ledger"]["public_key"], ALLOWED_LEDGER_KEY)
        self.assertEqual(anchors["proof"]["ledger_public_key"], ALLOWED_LEDGER_KEY)

        verification = predicate["verification"]
        self.assertEqual(verification["status"], "self_consistent_local_verifier")
        self.assertEqual(verification["scope"], bridge.VERIFICATION_SCOPE)
        self.assertIs(verification["signed"], False)
        self.assertIs(verification["independent_audit"], False)
        self.assertEqual(verification["method"], "qat aegis verify --json")
        self.assertEqual(verification["report_schema"], "qat-aegis-verify-report/1")
        self.assertNotIn("valid", verification)
        self.assertIs(verification["verifier_report_valid"], True)
        self.assertEqual(verification["verification_mode"], "self-consistent")
        self.assertIs(verification["key_pinned"], False)
        self.assertIs(verification["verifier_pinned"], False)
        self.assertIs(verification["checks_exact_match"], True)
        self.assertEqual(
            verification["mandatory_checks"], list(bridge.QAT_MANDATORY_VERIFY_CHECKS)
        )
        self.assertEqual(
            [check["id"] for check in verification["checks"]],
            list(bridge.QAT_MANDATORY_VERIFY_CHECKS),
        )
        self.assertEqual(len(verification["checks"]), 14)
        self.assertTrue(all(check["ok"] is True for check in verification["checks"]))
        self.assertIn("receipt-id", verification["basic_checks"])
        verifier = verification["verifier"]
        self.assertEqual(verifier["resolved_path"], "target/debug/qat.exe")
        self.assertEqual(verifier["path_scope"], "repo-relative")
        self.assertEqual(verifier["selection"], "explicit --qat-bin")
        self.assertRegex(verifier["binary_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(verifier["resolved_absolute_path_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            verifier["binary_sha256"], hashlib.sha256(QAT_BIN.read_bytes()).hexdigest()
        )
        self.assertTrue(verifier["version"])
        self.assertEqual(verifier["version_source"], "qat --version")
        self.assertIs(verifier["pinned"], False)
        self.assertNotIn("pin_sha256", verifier)

        boundary = predicate["evidence_boundary"]
        self.assertIn("NOT an official in-toto attestation", boundary["summary"])
        self.assertIn("unsigned", boundary["summary"])
        limitations = "\n".join(boundary["limitations"])
        self.assertIn("NOT an official in-toto", limitations)
        self.assertIn("no DSSE envelope", limitations)
        self.assertIn("self-consistent local-tool result", limitations)
        self.assertIn("not cryptographic verification", limitations)
        self.assertIn("poisoned local verifier", limitations)
        self.assertIn("file-content effects only", limitations)
        self.assertIn("input_raw_sha256 and verified_object_sha256 are identical", limitations)
        self.assertNotIn("authorization field is a hash commitment", limitations)
        self.assertNotIn("attestation field is", limitations)

    @NEEDS_QAT
    def test_deterministic_across_runs_cwds_and_output_modes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            first = run_cli(ALLOWED, "--qat-bin", QAT_BIN, cwd=REPO_ROOT)
            self.assertEqual(first.returncode, 0, decode(first.stderr))
            second = run_cli(ALLOWED, "--qat-bin", QAT_BIN, cwd=temp)
            self.assertEqual(second.returncode, 0, decode(second.stderr))
            self.assertEqual(first.stdout, second.stdout)
            self.assertTrue(first.stdout.endswith(b"\n"))
            self.assertNotIn(b"\r\n", first.stdout)
            self.assertNotIn(str(REPO_ROOT).encode("utf-8"), first.stdout)
            self.assertNotIn(str(temp).encode("utf-8"), first.stdout)

            output = temp / "nested" / "statement.json"
            positional = run_cli(ALLOWED, output, "--qat-bin", QAT_BIN, cwd=temp)
            self.assertEqual(positional.returncode, 0, decode(positional.stderr))
            self.assertEqual(positional.stdout, b"")
            self.assertEqual(positional.stderr, b"")
            self.assertEqual(output.read_bytes(), first.stdout)

            output_flag = temp / "statement-flag.json"
            flagged = run_cli(
                "--qat-bin", QAT_BIN, "-o", output_flag, ALLOWED, cwd=temp
            )
            self.assertEqual(flagged.returncode, 0, decode(flagged.stderr))
            self.assertEqual(flagged.stdout, b"")
            self.assertEqual(output_flag.read_bytes(), first.stdout)

    def test_malformed_json_refused_nonzero_without_output(self) -> None:
        cases = {
            "broken.aegis.json": b"{not valid json",
            "empty.aegis.json": b"",
            "duplicate.aegis.json": b'{"schema":"x","schema":"y"}',
            "nonstandard.aegis.json": b'{"value":NaN}',
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            for name, content in cases.items():
                with self.subTest(name=name):
                    source = temp / name
                    output = temp / (name + ".out.json")
                    source.write_bytes(content)
                    proc = run_cli(source, "-o", output, "--no-verify")
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(proc.stdout, b"")
                    self.assertIn(b"error:", proc.stderr)
                    self.assertFalse(output.exists())

    @NEEDS_QAT
    def test_tracked_tampered_fixture_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "tampered.statement.json"
            proc = run_cli(TAMPERED, "-o", output, "--qat-bin", QAT_BIN)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(b"integrity check failed", proc.stderr)
            self.assertIn(b"receipt-id", proc.stderr)
            self.assertFalse(output.exists())

    @NEEDS_QAT
    def test_qat_verifier_rejection_is_fail_closed(self) -> None:
        # This mutation survives the pure-Python basic checks, so refusal must
        # come from the real qat verifier's Sijill signature check.
        bundle = json.loads(ALLOWED.read_text(encoding="utf-8"))
        bundle = copy.deepcopy(bundle)
        signature = bundle["proof"]["signature"]
        bundle["proof"]["signature"] = ("0" if signature[0] != "0" else "1") + signature[1:]
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "bad-signature.aegis.json"
            output = Path(temp_dir) / "out.json"
            source.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
            proc = run_cli(source, "-o", output, "--qat-bin", QAT_BIN)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(b"qat verifier rejected", proc.stderr)
            self.assertFalse(output.exists())

    @NEEDS_QAT
    def test_raw_byte_tamper_changes_digest_while_semantics_verify(self) -> None:
        original = ALLOWED.read_bytes()
        tampered = original + b"\n\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "allowed-with-trailing-space.aegis.json"
            source.write_bytes(tampered)
            proc = run_cli(source, "--qat-bin", QAT_BIN)
            self.assertEqual(proc.returncode, 0, decode(proc.stderr))
            statement = json.loads(proc.stdout)
            new_digest = hashlib.sha256(tampered).hexdigest()
            self.assertNotEqual(new_digest, ALLOWED_SHA256)
            self.assertEqual(statement["subject"][0]["digest"]["sha256"], new_digest)
            self.assertEqual(statement["predicate"]["input_raw_sha256"], new_digest)
            self.assertEqual(statement["predicate"]["verified_object_sha256"], new_digest)
            self.assertEqual(statement["predicate"]["receipt"]["id"], ALLOWED_RECEIPT_ID)
            self.assertEqual(
                statement["predicate"]["verification"]["status"],
                "self_consistent_local_verifier",
            )
            self.assertEqual(
                statement["subject"][0]["name"], "allowed-with-trailing-space.aegis.json"
            )

    @NEEDS_QAT
    def test_nested_bundle_extraction_and_nested_tamper_refusal(self) -> None:
        original_bundle = json.loads(ALLOWED.read_text(encoding="utf-8"))
        wrapper = {
            "note": "unrelated wrapper metadata; committed by the raw input digest",
            "evidence": [{"ignored": True}, {"aegis": original_bundle}],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            source = temp / "wrapped-evidence.json"
            wrapper_bytes = (json.dumps(wrapper, indent=2) + "\n").encode("utf-8")
            source.write_bytes(wrapper_bytes)

            proc = run_cli(source, "--qat-bin", QAT_BIN)
            self.assertEqual(proc.returncode, 0, decode(proc.stderr))
            statement = json.loads(proc.stdout)
            raw_digest = hashlib.sha256(wrapper_bytes).hexdigest()
            verified_bytes = bridge.serialize_extracted_bundle(original_bundle)
            verified_digest = hashlib.sha256(verified_bytes).hexdigest()
            self.assertNotEqual(raw_digest, ALLOWED_SHA256)
            self.assertNotEqual(raw_digest, verified_digest)
            predicate = statement["predicate"]
            self.assertEqual(statement["subject"][0]["digest"]["sha256"], raw_digest)
            self.assertEqual(
                statement["subject"][1],
                {
                    "name": "wrapped-evidence.json#/evidence/1/aegis",
                    "digest": {"sha256": verified_digest},
                },
            )
            self.assertEqual(predicate["input_raw_sha256"], raw_digest)
            self.assertEqual(predicate["input_raw_size"], len(wrapper_bytes))
            self.assertEqual(predicate["verified_object_sha256"], verified_digest)
            self.assertEqual(predicate["verified_object_size"], len(verified_bytes))
            self.assertEqual(
                predicate["verified_object_encoding"], "canonical_json_utf8_lf"
            )
            self.assertEqual(
                predicate["extraction"],
                {
                    "bundle_schema": "qat-aegis.bundle/1",
                    "json_pointer": "/evidence/1/aegis",
                    "nested": True,
                },
            )
            self.assertEqual(
                predicate["receipt"]["id"], ALLOWED_RECEIPT_ID
            )
            self.assertEqual(
                predicate["verification"]["status"], "self_consistent_local_verifier"
            )
            self.assertEqual(statement["subject"][0]["name"], "wrapped-evidence.json")
            nested_limitations = "\n".join(predicate["evidence_boundary"]["limitations"])
            self.assertIn("wrapper siblings are covered only by input_raw_sha256", nested_limitations)
            self.assertIn("are NOT verified", nested_limitations)
            _assert_no_private_markers(self, statement)

            # A wrapper-only change alters input_raw_sha256/subject[0] but not
            # the verified object bytes, receipt id, or subject[1].
            sibling_wrapper = copy.deepcopy(wrapper)
            sibling_wrapper["note"] = "different unverified sibling"
            sibling_source = temp / "wrapped-sibling.json"
            sibling_bytes = (json.dumps(sibling_wrapper, indent=2) + "\n").encode("utf-8")
            sibling_source.write_bytes(sibling_bytes)
            sibling_proc = run_cli(sibling_source, "--qat-bin", QAT_BIN)
            self.assertEqual(sibling_proc.returncode, 0, decode(sibling_proc.stderr))
            sibling_statement = json.loads(sibling_proc.stdout)
            sibling_predicate = sibling_statement["predicate"]
            self.assertNotEqual(
                sibling_predicate["input_raw_sha256"],
                predicate["input_raw_sha256"],
            )
            self.assertEqual(
                sibling_predicate["input_raw_sha256"],
                hashlib.sha256(sibling_bytes).hexdigest(),
            )
            self.assertEqual(
                sibling_predicate["verified_object_sha256"], verified_digest
            )
            self.assertEqual(
                sibling_statement["subject"][1]["digest"]["sha256"], verified_digest
            )
            self.assertEqual(
                sibling_predicate["receipt"]["id"], ALLOWED_RECEIPT_ID
            )

            tampered_wrapper = copy.deepcopy(wrapper)
            tampered_wrapper["evidence"][1]["aegis"]["receipt"]["actor"] = "tampered"
            bad_source = temp / "wrapped-tampered.json"
            bad_source.write_text(
                json.dumps(tampered_wrapper, indent=2) + "\n", encoding="utf-8"
            )
            bad_output = temp / "wrapped-tampered.out.json"
            bad = run_cli(bad_source, "-o", bad_output, "--qat-bin", QAT_BIN)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")
            self.assertIn(b"integrity check failed", bad.stderr)
            self.assertFalse(bad_output.exists())

    @NEEDS_QAT
    def test_blocked_fixture_omits_absent_optional_fields(self) -> None:
        proc = run_cli(BLOCKED, "--qat-bin", QAT_BIN)
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        statement = json.loads(proc.stdout)
        receipt = statement["predicate"]["receipt"]
        self.assertEqual(receipt["decision"]["outcome"], "block")
        self.assertEqual(receipt["effects"][0]["allowed"], False)
        self.assertEqual(receipt["effects"][0]["reasons"], ["write_not_allowed"])
        self.assertEqual(
            receipt["commit"],
            {
                "requested": True,
                "status": "rolled_back",
                "files_written": 0,
                "files_deleted": 0,
            },
        )
        self.assertNotIn("post_root", receipt["commit"])
        self.assertNotIn("post_matches_after", receipt["commit"])
        self.assertNotIn("error", receipt["commit"])
        self.assertNotIn("authorization", receipt)
        self.assertNotIn("attestation", receipt)
        self.assertNotIn("seccomp", receipt["confinement"])
        self.assertNotIn("appcontainer_sid", receipt["confinement"])
        self.assertNotIn("notes", receipt["confinement"])
        _assert_no_private_markers(self, statement)
        self.assertEqual(
            statement["predicate"]["verification"]["status"],
            "self_consistent_local_verifier",
        )

    @NEEDS_QAT
    def test_bound_fixture_carries_present_authorization_binding(self) -> None:
        proc = run_cli(BOUND, "--qat-bin", QAT_BIN)
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        statement = json.loads(proc.stdout)
        predicate = statement["predicate"]
        receipt = predicate["receipt"]
        self.assertEqual(
            receipt["authorization"],
            {
                "schema": "qat-aegis.authorization-binding/1",
                "kind": "wag-token",
                "algorithm": "sha-256",
                "digest": "f6236c236f2febcf9ece17840e72751282dcef9cb2ea5e23229a802b005dd61c",
                "action_id": "action-lens",
                "issuer": "issuer-lens",
            },
        )
        self.assertNotIn("attestation", receipt)
        self.assertNotIn("notes", receipt["confinement"])
        _assert_no_private_markers(self, statement)
        self.assertEqual(receipt["commit"]["status"], "dry_run")
        self.assertNotIn("post_root", receipt["commit"])
        self.assertEqual(
            predicate["verification"]["status"], "self_consistent_local_verifier"
        )
        expected_checks = [
            *bridge.QAT_MANDATORY_VERIFY_CHECKS,
            "authorization-binding",
        ]
        self.assertEqual(predicate["verification"]["mandatory_checks"], expected_checks)
        self.assertEqual(
            [check["id"] for check in predicate["verification"]["checks"]],
            expected_checks,
        )
        self.assertEqual(len(predicate["verification"]["checks"]), 15)
        limitations = "\n".join(predicate["evidence_boundary"]["limitations"])
        self.assertIn("authorization field is a hash commitment only", limitations)
        self.assertNotIn("attestation field is", limitations)

    @NEEDS_QAT
    def test_public_key_pin_is_reflected_and_wrong_pin_fails(self) -> None:
        partial = run_cli(
            ALLOWED, "--qat-bin", QAT_BIN, "--public-key", ALLOWED_LEDGER_KEY
        )
        self.assertEqual(partial.returncode, 0, decode(partial.stderr))
        partial_statement = json.loads(partial.stdout)
        verification = partial_statement["predicate"]["verification"]
        self.assertEqual(verification["status"], "self_consistent_local_verifier")
        self.assertEqual(verification["verification_mode"], "pinned")
        self.assertIs(verification["key_pinned"], True)
        self.assertIs(verification["verifier_pinned"], False)
        limitations = "\n".join(
            partial_statement["predicate"]["evidence_boundary"]["limitations"]
        )
        self.assertIn("verifier executable was not content-pinned", limitations)
        self.assertIn("poisoned local verifier could forge", limitations)

        qat_sha = hashlib.sha256(QAT_BIN.read_bytes()).hexdigest()
        fully_pinned = run_cli(
            ALLOWED,
            "--qat-bin",
            QAT_BIN,
            "--verifier-sha256",
            qat_sha,
            "--public-key",
            ALLOWED_LEDGER_KEY,
        )
        self.assertEqual(fully_pinned.returncode, 0, decode(fully_pinned.stderr))
        pinned_statement = json.loads(fully_pinned.stdout)
        pinned = pinned_statement["predicate"]["verification"]
        self.assertEqual(pinned["status"], "pinned_local_verifier")
        self.assertIs(pinned["key_pinned"], True)
        self.assertIs(pinned["verifier_pinned"], True)
        self.assertIs(pinned["verifier"]["pinned"], True)
        self.assertEqual(pinned["verifier"]["pin_sha256"], qat_sha)
        self.assertEqual(
            pinned["scope"], "local_verifier_report_not_independent_audit"
        )
        pinned_limitations = "\n".join(
            pinned_statement["predicate"]["evidence_boundary"]["limitations"]
        )
        self.assertIn("Explicit pins matched", pinned_limitations)
        self.assertIn("not an independent audit", pinned_limitations)
        self.assertNotIn('"status": "verified"', fully_pinned.stdout.decode("utf-8"))

        wrong = run_cli(
            ALLOWED, "--qat-bin", QAT_BIN, "--public-key", "0" * 64
        )
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual(wrong.stdout, b"")
        self.assertIn(b"qat verifier rejected", wrong.stderr)

    def test_no_verify_is_explicit_and_honest(self) -> None:
        proc = run_cli(ALLOWED, "--no-verify")
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        statement = json.loads(proc.stdout)
        predicate = statement["predicate"]
        verification = predicate["verification"]
        self.assertEqual(verification["status"], "not_run")
        self.assertEqual(verification["scope"], bridge.SKIPPED_SCOPE)
        self.assertIs(verification["signed"], False)
        self.assertIs(verification["independent_audit"], False)
        self.assertEqual(verification["method"], "python_structural_checks_only")
        self.assertNotIn("valid", verification)
        self.assertNotIn("verifier_report_valid", verification)
        self.assertNotIn("checks", verification)
        self.assertIn("receipt-id", verification["basic_checks"])
        self.assertEqual(predicate["receipt"]["id"], ALLOWED_RECEIPT_ID)
        limitations = "\n".join(predicate["evidence_boundary"]["limitations"])
        self.assertIn("--no-verify", limitations)
        self.assertIn("NOT checked", limitations)
        self.assertIn("no cryptographic verification", limitations)

        conflict = run_cli(
            ALLOWED, "--no-verify", "--public-key", ALLOWED_LEDGER_KEY
        )
        self.assertNotEqual(conflict.returncode, 0)
        self.assertEqual(conflict.stdout, b"")
        self.assertIn(b"cannot be combined", conflict.stderr)

        verifier_conflict = run_cli(
            ALLOWED, "--no-verify", "--verifier-sha256", "0" * 64
        )
        self.assertNotEqual(verifier_conflict.returncode, 0)
        self.assertIn(b"cannot be combined", verifier_conflict.stderr)

    @NEEDS_QAT
    def test_default_qat_auto_detection_works(self) -> None:
        proc = run_cli(ALLOWED)
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        verification = json.loads(proc.stdout)["predicate"]["verification"]
        self.assertEqual(verification["status"], "self_consistent_local_verifier")
        self.assertEqual(verification["verifier"]["selection"], "repo:target/debug/qat.exe")
        self.assertEqual(verification["verifier"]["path_scope"], "repo-relative")
        self.assertEqual(verification["verifier"]["resolved_path"], "target/debug/qat.exe")

    @NEEDS_QAT
    def test_missing_verifier_fails_closed_without_no_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "out.json"
            proc = run_cli(
                ALLOWED,
                "-o",
                output,
                "--qat-bin",
                str(Path(temp_dir) / "does-not-exist-qat"),
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(b"--qat-bin", proc.stderr)
            self.assertFalse(output.exists())

    def test_verifier_report_gate_requires_exact_mandatory_check_ids(self) -> None:
        bundle = json.loads(ALLOWED.read_text(encoding="utf-8"))
        base_checks = [
            {"id": check_id, "ok": True, "detail": "ok"}
            for check_id in bridge.QAT_MANDATORY_VERIFY_CHECKS
        ]
        good_report = {
            "schema": "qat-aegis-verify-report/1",
            "valid": True,
            "receipt_id": bundle["receipt"]["id"],
            "proof_head": bundle["proof"]["snapshot"]["head"],
            "key_pinned": False,
            "verification_mode": "self-consistent",
            "checks": base_checks,
            "issues": [],
        }
        self.assertEqual(
            bridge.validate_verifier_report(good_report, bundle, key_pinned=False),
            list(bridge.QAT_MANDATORY_VERIFY_CHECKS),
        )
        bad_check_sets = [
            [{"id": "ok", "ok": True, "detail": "trust me"}],
            [item for item in base_checks if item["id"] != "proof"],
            [item for item in base_checks if item["id"] != "commit-consistency"],
            base_checks + [{"id": "extra-check", "ok": True, "detail": "ok"}],
            base_checks + [dict(base_checks[0])],
        ]
        for bad_checks in bad_check_sets:
            bad_report = copy.deepcopy(good_report)
            bad_report["checks"] = bad_checks
            with self.assertRaises(bridge.BridgeError):
                bridge.validate_verifier_report(bad_report, bundle, key_pinned=False)

        bound = json.loads(BOUND.read_text(encoding="utf-8"))
        with self.assertRaises(bridge.BridgeError):
            bridge.validate_verifier_report(
                copy.deepcopy(good_report) | {
                    "receipt_id": bound["receipt"]["id"],
                    "proof_head": bound["proof"]["snapshot"]["head"],
                },
                bound,
                key_pinned=False,
            )
        bound_checks = base_checks + [
            {"id": "authorization-binding", "ok": True, "detail": "ok"}
        ]
        bound_report = copy.deepcopy(good_report)
        bound_report.update(
            {
                "receipt_id": bound["receipt"]["id"],
                "proof_head": bound["proof"]["snapshot"]["head"],
                "checks": bound_checks,
            }
        )
        self.assertEqual(
            bridge.validate_verifier_report(bound_report, bound, key_pinned=False),
            [*bridge.QAT_MANDATORY_VERIFY_CHECKS, "authorization-binding"],
        )

    @NEEDS_QAT
    def test_verifier_hash_pin_mismatch_refuses_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "out.json"
            proc = run_cli(
                ALLOWED,
                "-o",
                output,
                "--qat-bin",
                QAT_BIN,
                "--verifier-sha256",
                "0" * 64,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(b"verifier binary SHA-256 mismatch", proc.stderr)
            self.assertFalse(output.exists())

    def test_fake_verifier_reports_are_gated_and_never_bare_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            for mode in ("minimal", "missing_commit", "unknown", "duplicate"):
                with self.subTest(mode=mode):
                    fake = _make_fake_verifier(temp, mode)
                    output = temp / f"{mode}.out.json"
                    proc = run_cli(ALLOWED, "-o", output, "--qat-bin", fake)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(proc.stdout, b"")
                    self.assertIn(b"qat verifier report", proc.stderr)
                    self.assertFalse(output.exists())

            full_fake = _make_fake_verifier(temp, "full")
            proc = run_cli(ALLOWED, "--qat-bin", full_fake)
            self.assertEqual(proc.returncode, 0, decode(proc.stderr))
            statement = json.loads(proc.stdout)
            verification = statement["predicate"]["verification"]
            self.assertEqual(
                verification["status"], "self_consistent_local_verifier"
            )
            self.assertNotIn('"status": "verified"', proc.stdout.decode("utf-8"))
            self.assertIs(verification["verifier_pinned"], False)
            self.assertIs(verification["key_pinned"], False)
            verifier = verification["verifier"]
            self.assertEqual(verifier["path_scope"], "absolute")
            self.assertEqual(verifier["selection"], "explicit --qat-bin")
            self.assertEqual(verifier["version"], "qat fake 9.9.9")
            self.assertEqual(
                verifier["binary_sha256"],
                hashlib.sha256(full_fake.read_bytes()).hexdigest(),
            )
            limitations = "\n".join(
                statement["predicate"]["evidence_boundary"]["limitations"]
            )
            self.assertIn("poisoned local verifier", limitations)

    def test_output_cannot_overwrite_input(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "copy.aegis.json"
            original = ALLOWED.read_bytes()
            source.write_bytes(original)
            proc = run_cli(source, source, "--no-verify")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b"must differ", proc.stderr)
            self.assertEqual(source.read_bytes(), original)

    def test_subject_name_override(self) -> None:
        proc = run_cli(
            ALLOWED, "--no-verify", "--subject-name", "urn:qat:aegis:fixture:allowed"
        )
        self.assertEqual(proc.returncode, 0, decode(proc.stderr))
        statement = json.loads(proc.stdout)
        self.assertEqual(
            statement["subject"][0]["name"], "urn:qat:aegis:fixture:allowed"
        )

    def test_unit_helpers_extract_only_present_fields_and_find_nested(self) -> None:
        minimal_receipt = {
            "schema": "qat-aegis.receipt/1",
            "id": "a" * 64,
            "operation": {},
            "workspace": {},
            "policy": {},
            "confinement": {},
            "effects": [],
            "execution": {},
            "decision": {},
            "commit": {},
        }
        extracted = bridge.extract_receipt(minimal_receipt, {})
        self.assertEqual(extracted["operation"], {})
        self.assertEqual(extracted["commit"], {})
        self.assertEqual(extracted["confinement"], {})
        for absent in (
            "created_at_us",
            "actor",
            "authorization",
            "attestation",
            "before_root",
            "after_root",
            "policy_hash",
            "effect_root",
        ):
            self.assertNotIn(absent, extracted)

        bundle_document = json.loads(ALLOWED.read_text(encoding="utf-8"))
        pointer, located = bridge.locate_bundle(
            {"evidence": [{"ignored": True}, {"aegis": bundle_document}]}
        )
        self.assertEqual(pointer, "/evidence/1/aegis")
        self.assertEqual(located["receipt"]["id"], ALLOWED_RECEIPT_ID)

        with self.assertRaises(bridge.BridgeError):
            bridge.locate_bundle({"a": bundle_document, "b": bundle_document})
        with self.assertRaises(bridge.BridgeError):
            bridge.locate_bundle({"not_a_bundle": True})

    def test_free_text_confinement_notes_and_paths_are_not_copied(self) -> None:
        bundle = json.loads(ALLOWED.read_text(encoding="utf-8"))
        receipt = copy.deepcopy(bundle["receipt"])
        self.assertIn("notes", receipt["confinement"])

        private_path = (
            "C:" + chr(92) + "Users" + chr(92) + "fixture-user" + chr(92) + ".qat"
        )
        receipt["confinement"]["notes"] = ["QAT home " + private_path + " is private"]
        sid = "S-1-15-2-" + "-".join(str(index) for index in range(1, 15))
        receipt["confinement"]["appcontainer_sid"] = sid

        extracted = bridge.extract_receipt(receipt, bundle)
        confinement = extracted["confinement"]
        self.assertNotIn("notes", confinement)
        self.assertEqual(confinement["appcontainer_sid"], sid)
        self.assertIn("backend", confinement)
        _assert_no_private_markers(self, extracted)
        self.assertNotIn(private_path, json.dumps(extracted, ensure_ascii=False))

    def test_committed_example_is_sanitized(self) -> None:
        example = TOOL_DIR / "examples" / "allowed.intoto.json"
        text = example.read_text(encoding="utf-8")
        statement = json.loads(text)
        confinement = statement["predicate"]["receipt"]["confinement"]
        self.assertNotIn("notes", confinement)
        self.assertEqual(
            set(confinement),
            {"backend", "enforced", "policy_id", "denial_reporting"},
        )
        self.assertNotIn("QAT home", text)
        _assert_no_private_markers(self, statement)
        predicate = statement["predicate"]
        self.assertEqual(
            predicate["verification"]["status"], "self_consistent_local_verifier"
        )
        self.assertNotIn('"status": "verified"', text)
        self.assertEqual(
            predicate["verification"]["verifier"]["resolved_path"],
            "target/debug/qat.exe",
        )
        self.assertEqual(
            predicate["verification"]["verifier"]["path_scope"], "repo-relative"
        )
        self.assertEqual(
            predicate["input_raw_sha256"], predicate["verified_object_sha256"]
        )
        self.assertNotIn("receipt_digest", predicate)


if __name__ == "__main__":
    unittest.main(verbosity=2)
