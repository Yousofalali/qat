from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qat_remote_effect.canonical import (  # noqa: E402
    build_envelope,
    canonical_json,
    payload_digest,
    validate_loopback_url,
)
from qat_remote_effect.store import (  # noqa: E402
    ApprovalError,
    DurableStore,
    IdempotencyKeyConflict,
    StoreIntegrityError,
)


def base_request(**overrides):
    req = {
        "base_url": "http://127.0.0.1:8765",
        "account_ref": "acct_fixture",
        "tenant_ref": "tenant_fixture",
        "target": {"namespace": "fixture", "key": "item-001"},
        "payload": {"message": "hello", "count": 1},
    }
    req.update(overrides)
    return req


class CoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_canonical_json_and_payload_digest_stable(self):
        a = {"b": 1, "a": [2, {"z": 0, "y": 1}], "u": "caf\u00e9"}
        b = {"u": "caf\u00e9", "a": [2, {"y": 1, "z": 0}], "b": 1}
        self.assertEqual(
            canonical_json(a),
            '{"a":[2,{"y":1,"z":0}],"b":1,"u":"caf\u00e9"}'.encode("utf-8"),
        )
        self.assertEqual(canonical_json(a), canonical_json(b))
        self.assertEqual(payload_digest(a), payload_digest(b))
        self.assertNotEqual(payload_digest(a), payload_digest({**a, "b": 2}))
        with self.assertRaises(ValueError):
            canonical_json({"bad": float("nan")})

    def test_envelope_and_derived_idempotency_key_are_stable_and_bound(self):
        env1, d1 = build_envelope(base_request(action_id="act_fixture_0001"))
        env2, d2 = build_envelope(base_request(action_id="act_fixture_0001"))
        self.assertEqual(d1, d2)
        self.assertEqual(env1["idempotency_key"], env2["idempotency_key"])
        self.assertEqual(
            env1["payload"]["digest_sha256"],
            payload_digest(base_request()["payload"]),
        )
        env3, _ = build_envelope(
            base_request(action_id="act_fixture_0001", payload={"message": "different"})
        )
        self.assertNotEqual(env1["idempotency_key"], env3["idempotency_key"])
        self.assertNotEqual(
            env1["payload"]["digest_sha256"], env3["payload"]["digest_sha256"]
        )
        explicit_a, _ = build_envelope(
            base_request(action_id="act_fixture_0002", idempotency_key="idem_explicit_fixed_01")
        )
        explicit_b, _ = build_envelope(
            base_request(
                action_id="act_fixture_0003",
                payload={"message": "other"},
                idempotency_key="idem_explicit_fixed_01",
            )
        )
        self.assertEqual(explicit_a["idempotency_key"], explicit_b["idempotency_key"])
        self.assertEqual(explicit_a["idempotency_key"], "idem_explicit_fixed_01")

    def test_non_loopback_urls_rejected(self):
        self.assertEqual(
            validate_loopback_url("http://127.0.0.1:8765/"),
            "http://127.0.0.1:8765",
        )
        self.assertEqual(
            validate_loopback_url("http://localhost:9000"), "http://localhost:9000"
        )
        for bad in (
            "http://example.com:80",
            "https://127.0.0.1:8765",
            "http://127.0.0.1",
            "http://127.0.0.1:8765/api",
            "http://user:pass@127.0.0.1:8765",
            "http://10.0.0.5:8765",
            "file:///etc/passwd",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_loopback_url(bad)
        with self.assertRaises(ValueError):
            build_envelope(base_request(base_url="http://example.com:8765"))

    def test_ledger_hash_chain_detects_tamper(self):
        root = self.tmp / "ledger-state"
        store = DurableStore(root)
        store.append_event("act_fixture_0001", "alpha", {"n": 1})
        store.append_event("act_fixture_0001", "beta", {"n": 2})
        self.assertEqual(len(store.events()), 2)
        reopened = DurableStore(root)
        self.assertEqual([e["type"] for e in reopened.events()], ["alpha", "beta"])
        ledger = root / "ledger.jsonl"
        text = ledger.read_text(encoding="utf-8")
        self.assertIn('"type":"alpha"', text)
        ledger.write_text(
            text.replace('"type":"alpha"', '"type":"tampered"'), encoding="utf-8"
        )
        with self.assertRaises(StoreIntegrityError):
            DurableStore(root)

    def test_approval_exact_binding_expiry_and_single_use(self):
        store = DurableStore(self.tmp / "state")
        snap_a = store.prepare_action(base_request(action_id="act_fixture_0001"))
        snap_b = store.prepare_action(
            base_request(
                action_id="act_fixture_0002",
                target={"namespace": "fixture", "key": "item-002"},
            )
        )
        approval = store.create_approval("act_fixture_0001", ttl_seconds=300)
        self.assertEqual(approval["envelope_digest"], snap_a["envelope_digest"])
        self.assertTrue(approval["single_use"])

        with self.assertRaises(ApprovalError) as ctx:
            store.check_approval(approval["approval_id"], snap_b)
        self.assertEqual(ctx.exception.details()["reason"], "approval_action_mismatch")

        consumed = store.consume_approval(
            approval["approval_id"], snap_a, attempt=1
        )
        self.assertIsNotNone(consumed["consumed_at"])
        self.assertEqual(consumed["consumed_attempt"], 1)
        with self.assertRaises(ApprovalError) as ctx:
            store.check_approval(approval["approval_id"], snap_a)
        self.assertEqual(ctx.exception.details()["reason"], "approval_already_consumed")

        expired = store.create_approval("act_fixture_0001", ttl_seconds=0)
        with self.assertRaises(ApprovalError) as ctx:
            store.check_approval(expired["approval_id"], snap_a)
        self.assertEqual(ctx.exception.details()["reason"], "approval_expired")

        mismatch = store.create_approval("act_fixture_0001", ttl_seconds=300)
        path = store.approval_path(mismatch["approval_id"])
        data = json.loads(path.read_text(encoding="utf-8"))
        data["envelope_digest"] = "f" * 64
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(ApprovalError) as ctx:
            store.check_approval(mismatch["approval_id"], snap_a)
        details = ctx.exception.details()
        self.assertEqual(details["reason"], "approval_envelope_digest_mismatch")
        self.assertEqual(details["mismatched"], "envelope_digest")

    def test_prepare_rejects_same_explicit_key_with_different_payload_digest(self):
        store = DurableStore(self.tmp / "state")
        key = "idem_explicit_conflict_01"
        first = store.prepare_action(
            base_request(
                action_id="act_fixture_0010",
                idempotency_key=key,
                payload={"v": 1},
            )
        )
        with self.assertRaises(IdempotencyKeyConflict) as ctx:
            store.prepare_action(
                base_request(
                    action_id="act_fixture_0011",
                    idempotency_key=key,
                    payload={"v": 2},
                )
            )
        details = ctx.exception.details()
        self.assertEqual(details["mismatched"], "payload_digest")
        self.assertEqual(details["stored_payload_digest"], first["payload_digest"])
        self.assertNotEqual(
            details["stored_payload_digest"], details["received_payload_digest"]
        )
        self.assertFalse(store.action_exists("act_fixture_0011"))
        self.assertEqual(
            [e["type"] for e in store.events("act_fixture_0010")], ["action_prepared"]
        )


if __name__ == "__main__":
    unittest.main()
