#!/usr/bin/env python3
"""Tests for the experimental QAT Aegis -> OTLP/JSON-shaped bridge."""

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

import aegis_to_otel as bridge  # noqa: E402

ALLOWED = REPO_ROOT / "examples" / "aegis-demo" / "allowed.aegis.json"
BLOCKED = REPO_ROOT / "examples" / "aegis-demo" / "blocked.aegis.json"
SCRIPT = TOOL_DIR / "aegis_to_otel.py"
PUBLIC_KEY = "cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373"

ALLOWED_RECEIPT_ID = (
    "588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf"
)
BLOCKED_RECEIPT_ID = (
    "c5f31c5e2b8cbf43be203f78da022a4805a782fdb024081eaa8e34469d9280d8"
)
ALLOWED_TRACE_ID = "ba1073121a3dc4f882fdc5988f19d61b"
ALLOWED_SPAN_ID = "d401a6bc81c9d1e0"
BLOCKED_TRACE_ID = "c123aa932512a98b4e33a087c86e42ed"
BLOCKED_SPAN_ID = "3739372574a8503c"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def get_span(export: dict) -> dict:
    resource_spans = export["resourceSpans"]
    assert len(resource_spans) == 1
    scope_spans = resource_spans[0]["scopeSpans"]
    assert len(scope_spans) == 1
    spans = scope_spans[0]["spans"]
    assert len(spans) == 1
    return spans[0]


def attr_map(span: dict) -> dict:
    result = {}
    for attr in span["attributes"]:
        key = attr["key"]
        assert key.startswith("qat."), key
        value = attr["value"]
        assert len(value) == 1, value
        result[key] = next(iter(value.values()))
    return result


def make_bare_receipt(*, include_roots: bool = True, secret: str | None = None) -> dict:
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
    receipt["id"] = bridge.sha256_prefixed(
        "qat-aegis/receipt/v1", bridge.canonical_json(receipt)
    )
    return receipt


def refresh_receipt_id(receipt: dict) -> None:
    receipt.pop("id", None)
    receipt["id"] = bridge.sha256_prefixed(
        "qat-aegis/receipt/v1", bridge.canonical_json(receipt)
    )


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


class AegisToOtelTests(unittest.TestCase):
    def test_allowed_fixture_verified_shape_and_correlation(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        raw = ALLOWED.read_bytes()
        fixture = load_json(ALLOWED)
        export, rendered = bridge.convert_file(ALLOWED)

        self.assertEqual(json.loads(rendered), export)
        self.assertEqual(list(export), ["resourceSpans"])
        resource_span = export["resourceSpans"][0]
        resource_attrs = {
            attr["key"]: attr["value"] for attr in resource_span["resource"]["attributes"]
        }
        self.assertTrue(all(key.startswith("qat.") for key in resource_attrs))
        self.assertEqual(
            resource_attrs["qat.aegis.bridge.experimental"], {"boolValue": True}
        )
        self.assertEqual(
            resource_attrs["qat.aegis.bridge.name"], {"stringValue": "qat-otel"}
        )
        scope = resource_span["scopeSpans"][0]["scope"]
        self.assertEqual(scope, {"name": "qat-otel", "version": "0.1.0"})

        span = get_span(export)
        self.assertEqual(
            list(span), ["traceId", "spanId", "name", "kind", "attributes", "status"]
        )
        self.assertEqual(span["traceId"], ALLOWED_TRACE_ID)
        self.assertEqual(span["spanId"], ALLOWED_SPAN_ID)
        self.assertRegex(span["traceId"], r"^[0-9a-f]{32}$")
        self.assertRegex(span["spanId"], r"^[0-9a-f]{16}$")
        self.assertNotEqual(span["traceId"], "0" * 32)
        self.assertNotEqual(span["spanId"], "0" * 16)
        self.assertNotIn("parentSpanId", span)
        self.assertEqual(span["name"], "qat.aegis.effect")
        self.assertEqual(span["kind"], 1)
        self.assertEqual(span["status"], {"code": 1})
        self.assertNotIn("startTimeUnixNano", span)
        self.assertNotIn("endTimeUnixNano", span)
        self.assertNotIn("startTimeUnixNano", rendered)
        self.assertNotIn("endTimeUnixNano", rendered)

        attrs = attr_map(span)
        receipt = fixture["receipt"]
        self.assertEqual(attrs["qat.aegis.schema"], "qat-aegis.bundle/1")
        self.assertEqual(attrs["qat.aegis.receipt.schema"], "qat-aegis.receipt/1")
        self.assertEqual(attrs["qat.aegis.receipt.id"], ALLOWED_RECEIPT_ID)
        self.assertEqual(
            attrs["qat.aegis.receipt.digest.sha256"],
            hashlib.sha256(raw).hexdigest(),
        )
        self.assertEqual(attrs["qat.aegis.receipt.digest.bytes"], str(len(raw)))
        self.assertEqual(
            attrs["qat.aegis.policy.digest.sha256"], receipt["policy_hash"]
        )
        self.assertEqual(attrs["qat.aegis.effect.root.sha256"], receipt["effect_root"])
        self.assertEqual(
            attrs["qat.aegis.tree.before.root.sha256"], receipt["before_root"]
        )
        self.assertEqual(
            attrs["qat.aegis.tree.after.root.sha256"], receipt["after_root"]
        )
        self.assertEqual(attrs["qat.aegis.decision.outcome"], "allow")
        self.assertEqual(attrs["qat.aegis.commit.status"], "committed")
        self.assertEqual(attrs["qat.aegis.commit.requested"], True)
        self.assertEqual(attrs["qat.aegis.commit.files_written"], "2")
        self.assertEqual(attrs["qat.aegis.commit.files_deleted"], "0")
        self.assertEqual(attrs["qat.aegis.commit.post_matches_after"], True)
        self.assertEqual(attrs["qat.aegis.execution.exit_code"], "0")
        self.assertEqual(attrs["qat.aegis.execution.duration_ms"], "40")
        self.assertEqual(attrs["qat.aegis.confinement.backend"], "windows-appcontainer-job")
        self.assertEqual(attrs["qat.aegis.confinement.enforced"], True)
        self.assertEqual(attrs["qat.aegis.confinement.denial_reporting"], False)
        self.assertEqual(
            attrs["qat.aegis.receipt.created_at_us"],
            str(receipt["created_at_us"]),
        )
        self.assertEqual(
            attrs["qat.aegis.bundle.proof_head"], fixture["ledger"]["proof_head"]
        )
        self.assertEqual(attrs["qat.aegis.verification.status"], "verified")
        self.assertEqual(
            attrs["qat.aegis.verification.method"], "qat aegis verify --json"
        )
        self.assertEqual(attrs["qat.aegis.verification.mode"], "self-consistent")
        self.assertEqual(attrs["qat.aegis.verification.key_pinned"], False)
        self.assertEqual(attrs["qat.aegis.verification.checks_passed"], "14")
        self.assertEqual(attrs["qat.aegis.verification.checks_total"], "14")
        self.assertEqual(attrs["qat.aegis.tamper.check"], "passed")
        self.assertEqual(
            attrs["qat.aegis.time.trust"], "recorder_reported_not_trusted"
        )
        self.assertEqual(attrs["qat.aegis.span.timestamps"], "omitted")
        self.assertEqual(attrs["qat.aegis.trace.context"], "derived_root")

        # Allowlisted projection: private notes, paths, previews, actor/program,
        # effect paths and raw output must not appear anywhere in the export.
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
            self.assertNotIn(needle, rendered, needle)

    def test_blocked_fixture_verified_semantics(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        fixture = load_json(BLOCKED)
        export, rendered = bridge.convert_file(BLOCKED)
        span = get_span(export)
        attrs = attr_map(span)
        self.assertEqual(span["traceId"], BLOCKED_TRACE_ID)
        self.assertEqual(span["spanId"], BLOCKED_SPAN_ID)
        self.assertNotEqual(span["traceId"], ALLOWED_TRACE_ID)
        self.assertEqual(attrs["qat.aegis.receipt.id"], BLOCKED_RECEIPT_ID)
        self.assertEqual(attrs["qat.aegis.decision.outcome"], "block")
        self.assertEqual(attrs["qat.aegis.commit.status"], "rolled_back")
        self.assertEqual(attrs["qat.aegis.commit.files_written"], "0")
        self.assertEqual(attrs["qat.aegis.commit.files_deleted"], "0")
        self.assertNotIn("qat.aegis.commit.post_matches_after", attrs)
        self.assertEqual(
            attrs["qat.aegis.tree.before.root.sha256"],
            fixture["receipt"]["before_root"],
        )
        self.assertEqual(
            attrs["qat.aegis.tree.after.root.sha256"],
            fixture["receipt"]["after_root"],
        )
        self.assertEqual(attrs["qat.aegis.verification.status"], "verified")
        self.assertEqual(attrs["qat.aegis.tamper.check"], "passed")
        # The span status reflects successful receipt validation/export, not the
        # policy verdict; the block verdict is carried in qat.* attributes.
        self.assertEqual(span["status"], {"code": 1})
        for needle in ("private_user", "Cargo.toml", "blocked.aegis.json", "notes"):
            self.assertNotIn(needle, rendered, needle)

    def test_no_verify_structural_only_keeps_same_derived_ids(self) -> None:
        verified_export, _ = bridge.convert_file(ALLOWED, no_verify=True)
        span = get_span(verified_export)
        attrs = attr_map(span)
        self.assertEqual(span["traceId"], ALLOWED_TRACE_ID)
        self.assertEqual(span["spanId"], ALLOWED_SPAN_ID)
        self.assertEqual(attrs["qat.aegis.verification.status"], "structural_only")
        self.assertEqual(
            attrs["qat.aegis.verification.method"], "structural_hash_checks"
        )
        self.assertEqual(attrs["qat.aegis.tamper.check"], "not_run")
        self.assertNotIn("qat.aegis.verification.mode", attrs)
        self.assertNotIn("qat.aegis.verification.key_pinned", attrs)
        self.assertNotIn("qat.aegis.verification.checks_passed", attrs)
        self.assertNotIn("qat.aegis.verification.checks_total", attrs)

    def test_bare_receipt_with_and_without_roots(self) -> None:
        fixture = load_json(ALLOWED)
        raw = (
            json.dumps(fixture["receipt"], ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")
        export, rendered = bridge.convert_bytes(raw)
        span = get_span(export)
        attrs = attr_map(span)
        self.assertEqual(span["traceId"], ALLOWED_TRACE_ID)
        self.assertEqual(span["spanId"], ALLOWED_SPAN_ID)
        self.assertEqual(attrs["qat.aegis.schema"], "qat-aegis.receipt/1")
        self.assertEqual(
            attrs["qat.aegis.receipt.digest.sha256"],
            hashlib.sha256(raw).hexdigest(),
        )
        self.assertEqual(
            attrs["qat.aegis.receipt.digest.bytes"], str(len(raw))
        )
        self.assertEqual(attrs["qat.aegis.verification.status"], "structural_only")
        self.assertEqual(attrs["qat.aegis.tamper.check"], "not_run")
        self.assertIn("qat.aegis.tree.before.root.sha256", attrs)
        self.assertIn("qat.aegis.tree.after.root.sha256", attrs)
        self.assertNotIn("qat.aegis.bundle.proof_head", attrs)

        receipt = make_bare_receipt(include_roots=False)
        raw_without_roots = json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        export2, rendered2 = bridge.convert_bytes(raw_without_roots)
        attrs2 = attr_map(get_span(export2))
        self.assertNotIn("qat.aegis.tree.before.root.sha256", attrs2)
        self.assertNotIn("qat.aegis.tree.after.root.sha256", attrs2)
        self.assertNotIn("qat.aegis.receipt.created_at_us", attrs2)
        self.assertNotIn("qat.aegis.commit.status", attrs2)
        self.assertNotIn("qat.aegis.execution.duration_ms", attrs2)
        self.assertNotIn("qat.aegis.confinement.backend", attrs2)
        self.assertNotIn("startTimeUnixNano", rendered2)
        self.assertNotIn("endTimeUnixNano", rendered2)
        self.assertEqual(attrs2["qat.aegis.schema"], "qat-aegis.receipt/1")
        self.assertEqual(attrs2["qat.aegis.receipt.id"], receipt["id"])

    def test_synthetic_private_paths_and_notes_are_redacted(self) -> None:
        secret = "ALICE_SECRET_PATH_7f3a"
        receipt = make_bare_receipt(secret=secret)
        raw = json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        export, rendered = bridge.convert_bytes(raw)
        attrs = attr_map(get_span(export))
        for needle in (
            secret,
            "alice",
            "PRIVATE_NOTE_MARKER",
            "Users\\alice",
            "preview text",
            "stdout preview",
            "stderr preview",
            "private_notes",
        ):
            self.assertNotIn(needle, rendered, needle)
        self.assertEqual(attrs["qat.aegis.decision.outcome"], "allow")
        self.assertEqual(attrs["qat.aegis.verification.status"], "structural_only")
        self.assertEqual(attrs["qat.aegis.tamper.check"], "not_run")
        self.assertEqual(attrs["qat.aegis.receipt.id"], receipt["id"])
        self.assertEqual(
            attrs["qat.aegis.policy.digest.sha256"], receipt["policy_hash"]
        )

    def test_traceparent_override_and_validation(self) -> None:
        trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
        parent_id = "00f067aa0ba902b7"
        traceparent = f"00-{trace_id}-{parent_id}-01"
        export, rendered = bridge.convert_file(
            ALLOWED, no_verify=True, traceparent=traceparent
        )
        span = get_span(export)
        attrs = attr_map(span)
        self.assertEqual(span["traceId"], trace_id)
        self.assertEqual(span["parentSpanId"], parent_id)
        self.assertEqual(span["spanId"], ALLOWED_SPAN_ID)
        self.assertEqual(attrs["qat.aegis.trace.context"], "caller_traceparent")
        self.assertNotIn("startTimeUnixNano", rendered)
        self.assertNotIn("parentSpanId", get_span(bridge.convert_file(ALLOWED, no_verify=True)[0]))

        invalid = [
            "",
            "00-" + "0" * 32 + f"-{parent_id}-01",
            f"00-{trace_id}-" + "0" * 16 + "-01",
            f"00-{trace_id.upper()}-{parent_id}-01",
            f"01-{trace_id}-{parent_id}-01",
            f"ff-{trace_id}-{parent_id}-01",
            f"00-{trace_id}-{parent_id}-0",
            f"00-{trace_id}-{parent_id}-zz",
            f"00-{trace_id}-{parent_id}",
            f"00-{trace_id}-{parent_id}-01-extra",
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(bridge.BridgeError):
                    bridge.parse_traceparent(value)
                with self.assertRaises(bridge.BridgeError):
                    bridge.convert_file(
                        ALLOWED, no_verify=True, traceparent=value
                    )

    def test_id_derivation_is_nonzero_and_deterministic(self) -> None:
        for receipt_id in (ALLOWED_RECEIPT_ID, "0" * 64, "f" * 64):
            with self.subTest(receipt_id=receipt_id[:8]):
                trace_id = bridge.derive_trace_id(receipt_id)
                span_id = bridge.derive_span_id(receipt_id)
                self.assertRegex(trace_id, r"^[0-9a-f]{32}$")
                self.assertRegex(span_id, r"^[0-9a-f]{16}$")
                self.assertNotEqual(trace_id, "0" * 32)
                self.assertNotEqual(span_id, "0" * 16)
                self.assertEqual(trace_id, bridge.derive_trace_id(receipt_id))
                self.assertEqual(span_id, bridge.derive_span_id(receipt_id))

    def test_strict_json_and_schema_refusals(self) -> None:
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
                    bridge.convert_bytes(raw, no_verify=True)

    def test_hash_integrity_failures_are_refused(self) -> None:
        fixture = load_json(ALLOWED)
        tampered = copy.deepcopy(fixture)
        tampered["receipt"]["id"] = "0" * 64
        with self.assertRaisesRegex(bridge.BridgeError, r"receipt-id"):
            bridge.convert_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        tampered = copy.deepcopy(fixture)
        tampered["receipt"]["effect_root"] = "1" * 64
        with self.assertRaisesRegex(bridge.BridgeError, r"receipt-id"):
            bridge.convert_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        # Keep receipt id valid but corrupt the effect root: effect-root fails.
        receipt = make_bare_receipt(include_roots=False)
        receipt["effect_root"] = "2" * 64
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"effect-root"):
            bridge.convert_bytes(
                json.dumps(receipt).encode("utf-8"), no_verify=True
            )

        # Keep receipt id valid but corrupt the policy hash: policy-hash fails.
        receipt = make_bare_receipt(include_roots=False)
        receipt["policy_hash"] = "3" * 64
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"policy-hash"):
            bridge.convert_bytes(
                json.dumps(receipt).encode("utf-8"), no_verify=True
            )

        tampered = copy.deepcopy(fixture)
        tampered["tree_before"]["file_count"] += 1
        with self.assertRaisesRegex(bridge.BridgeError, r"tree-roots"):
            bridge.convert_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

        tampered = copy.deepcopy(fixture)
        tampered["ledger"]["proof_head"] = "4" * 64
        with self.assertRaisesRegex(
            bridge.BridgeError, r"ledger-anchor-consistency"
        ):
            bridge.convert_bytes(
                json.dumps(tampered).encode("utf-8"), no_verify=True
            )

    def test_free_text_tokens_rejected(self) -> None:
        receipt = make_bare_receipt(include_roots=False)
        receipt["decision"]["outcome"] = r"C:\Users\alice\secret"
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"decision\.outcome"):
            bridge.convert_bytes(
                json.dumps(receipt).encode("utf-8"), no_verify=True
            )

        receipt = make_bare_receipt(include_roots=False)
        receipt["confinement"] = {"backend": r"C:\Users\alice\secret"}
        refresh_receipt_id(receipt)
        with self.assertRaisesRegex(bridge.BridgeError, r"confinement\.backend"):
            bridge.convert_bytes(
                json.dumps(receipt).encode("utf-8"), no_verify=True
            )

    def test_determinism_and_whitespace_independence_of_ids(self) -> None:
        raw = ALLOWED.read_bytes()
        export1, rendered1 = bridge.convert_bytes(raw, no_verify=True)
        export2, rendered2 = bridge.convert_bytes(raw, no_verify=True)
        self.assertEqual(rendered1, rendered2)
        self.assertEqual(export1, export2)

        fixture = load_json(ALLOWED)
        reserialized = json.dumps(
            fixture, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        export3, _ = bridge.convert_bytes(reserialized, no_verify=True)
        span1 = get_span(export1)
        span3 = get_span(export3)
        self.assertEqual(span1["traceId"], span3["traceId"])
        self.assertEqual(span1["spanId"], span3["spanId"])
        attrs1 = attr_map(span1)
        attrs3 = attr_map(span3)
        self.assertEqual(attrs1["qat.aegis.receipt.id"], attrs3["qat.aegis.receipt.id"])
        self.assertNotEqual(
            attrs1["qat.aegis.receipt.digest.sha256"],
            attrs3["qat.aegis.receipt.digest.sha256"],
        )
        self.assertEqual(
            attrs3["qat.aegis.receipt.digest.sha256"],
            hashlib.sha256(reserialized).hexdigest(),
        )

    def test_external_verifier_rejects_tampered_proof(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        fixture = load_json(ALLOWED)
        fixture["proof"]["signature"] = "00" * 64
        with tempfile.TemporaryDirectory(prefix="qat-otel-test-") as temp_dir:
            tampered_path = Path(temp_dir) / "tampered.aegis.json"
            tampered_path.write_text(
                json.dumps(fixture, ensure_ascii=False), encoding="utf-8"
            )
            with self.assertRaisesRegex(bridge.BridgeError, r"qat verifier rejected"):
                bridge.convert_file(tampered_path)

    def test_public_key_pin_and_option_validation(self) -> None:
        with self.assertRaisesRegex(bridge.BridgeError, r"--public-key"):
            bridge.convert_file(ALLOWED, public_key="abc", no_verify=True)
        with self.assertRaisesRegex(bridge.BridgeError, r"cannot be combined"):
            bridge.convert_file(ALLOWED, public_key=PUBLIC_KEY, no_verify=True)
        with self.assertRaisesRegex(bridge.BridgeError, r"cannot be combined"):
            bridge.convert_file(ALLOWED, no_verify=True, require_verify=True)
        with self.assertRaisesRegex(bridge.BridgeError, r"--qat-bin"):
            bridge.convert_file(ALLOWED, qat_bin="definitely-not-a-qat-binary-xyz")

        receipt = make_bare_receipt(include_roots=False)
        raw = json.dumps(receipt).encode("utf-8")
        with self.assertRaisesRegex(bridge.BridgeError, r"--public-key"):
            bridge.convert_bytes(raw, public_key=PUBLIC_KEY)
        with self.assertRaisesRegex(bridge.BridgeError, r"--require-verify"):
            bridge.convert_bytes(raw, require_verify=True)

        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        export, _ = bridge.convert_file(ALLOWED, public_key=PUBLIC_KEY)
        attrs = attr_map(get_span(export))
        self.assertEqual(attrs["qat.aegis.verification.status"], "verified")
        self.assertEqual(attrs["qat.aegis.verification.mode"], "pinned")
        self.assertEqual(attrs["qat.aegis.verification.key_pinned"], True)
        self.assertEqual(attrs["qat.aegis.tamper.check"], "passed")
        self.assertEqual(
            attrs["qat.aegis.verification.checks_passed"],
            attrs["qat.aegis.verification.checks_total"],
        )

    def test_missing_verifier_fallback_and_pin_requirement(self) -> None:
        with mock.patch.object(bridge, "find_qat_bin", return_value=None):
            export, _ = bridge.convert_file(ALLOWED)
            attrs = attr_map(get_span(export))
            self.assertEqual(attrs["qat.aegis.verification.status"], "structural_only")
            self.assertEqual(
                attrs["qat.aegis.verification.method"], "structural_hash_checks"
            )
            self.assertEqual(attrs["qat.aegis.tamper.check"], "not_run")

            with self.assertRaisesRegex(bridge.BridgeError, r"--public-key"):
                bridge.convert_file(ALLOWED, public_key=PUBLIC_KEY)
            with self.assertRaisesRegex(bridge.BridgeError, r"no local QAT verifier"):
                bridge.convert_file(ALLOWED, require_verify=True)

    def test_cli_success_output_file_and_failure_without_partial_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qat-otel-test-") as temp_dir:
            out = Path(temp_dir) / "nested" / "allowed.otel.json"
            result = run_cli(str(ALLOWED), "--no-verify", "-o", str(out))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertTrue(out.is_file())
            rendered = out.read_text(encoding="utf-8")
            _export, expected = bridge.convert_file(ALLOWED, no_verify=True)
            self.assertEqual(rendered, expected)
            parsed = json.loads(rendered)
            self.assertEqual(get_span(parsed)["name"], "qat.aegis.effect")

            bad = Path(temp_dir) / "bad.json"
            bad.write_bytes(b'{"schema":"qat-aegis.receipt/1","schema":"duplicate"}')
            bad_out = Path(temp_dir) / "should-not-exist.json"
            failed = run_cli(str(bad), "--no-verify", "-o", str(bad_out))
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, "")
            self.assertIn("aegis_to_otel: error:", failed.stderr)
            self.assertFalse(bad_out.exists())

            collision = run_cli(str(ALLOWED), "--no-verify", "-o", str(ALLOWED))
            self.assertNotEqual(collision.returncode, 0)
            self.assertEqual(collision.stdout, "")
            self.assertIn("output path must differ", collision.stderr)

            version = run_cli("--version")
            self.assertEqual(version.returncode, 0)
            self.assertEqual(version.stdout.strip(), "qat-otel 0.1.0")

    def test_cli_default_verification_when_qat_is_available(self) -> None:
        if bridge.find_qat_bin() is None:
            self.skipTest("local QAT verifier not built")
        result = run_cli(str(ALLOWED))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        parsed = json.loads(result.stdout)
        attrs = attr_map(get_span(parsed))
        self.assertEqual(attrs["qat.aegis.verification.status"], "verified")
        self.assertEqual(attrs["qat.aegis.verification.mode"], "self-consistent")
        self.assertEqual(attrs["qat.aegis.tamper.check"], "passed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
