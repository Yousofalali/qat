import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import remote_effect_binding as bridge


def settled_snapshot(**overrides):
    snapshot = {
        "schema": "qat-remote.action-state/experimental-1",
        "action_id": "act_0123456789abcdef",
        "status": "done",
        "attempt": 1,
        "idempotency_key": "idem_" + "a" * 40,
        "envelope_digest": "b" * 64,
        "payload_digest": "c" * 64,
        "approvals_consumed": ["apr_" + "d" * 24],
        "dispatch_receipt": {"status_code": 200, "proves": "attempt_only"},
        "server_effect": {"effect_id": "eff_1", "causal_anchor": "anchor-1"},
        "result": {
            "outcome": "done",
            "postcondition_result": "satisfied",
            "label": "effect_attributed",
            "freshness_basis": "provider_echo",
            "needs_reconcile": False,
        },
        "seen_observation_ids": ["obs_1"],
        "seen_nonces": ["nonce_1"],
    }
    snapshot.update(overrides)
    return snapshot


def ledger_events():
    return [
        {"seq": 1, "type": "prepared", "hash": "1" * 64},
        {"seq": 2, "type": "done", "hash": "2" * 64},
    ]


class EvidenceBuildTests(unittest.TestCase):
    def test_settled_evidence_is_allowlisted_canonical_and_labeled(self):
        snap = settled_snapshot(secret_marker="must-not-enter-evidence")
        evidence = bridge.build_evidence(snap, ledger_events())
        raw = bridge.canonical_json(evidence)
        self.assertEqual(
            evidence["schema"], "qat-gateway.remote-effect-evidence/1"
        )
        self.assertEqual(evidence["source_label"], "remote-effect-evidence")
        self.assertEqual(evidence["adapter"], "qat-remote-effect")
        self.assertIn("Aegis did not observe", evidence["provenance"])
        self.assertEqual(evidence["outcome"], "done")
        self.assertEqual(evidence["postcondition_result"], "satisfied")
        self.assertEqual(evidence["classification_label"], "effect_attributed")
        self.assertEqual(evidence["ledger_event_count"], 2)
        self.assertEqual(evidence["ledger_head_hash"], "2" * 64)
        self.assertNotIn(b"secret_marker", raw)
        self.assertNotIn(b"fixture-secret", raw)
        # Canonical serialization is deterministic across dict insertion order.
        reordered = dict(reversed(list(evidence.items())))
        self.assertEqual(bridge.canonical_json(reordered), raw)

    def test_rejects_unknown_unattributed_and_freshness_downgrades(self):
        cases = [
            settled_snapshot(result={"outcome": "unknown", "postcondition_result": "indeterminate", "label": "effect_observed_unattributed", "freshness_basis": "provider_echo", "needs_reconcile": False}),
            settled_snapshot(result={"outcome": "unknown", "postcondition_result": "indeterminate", "label": "dispatch_timeout_unknown", "freshness_basis": None, "needs_reconcile": True}),
            settled_snapshot(result={"outcome": "done", "postcondition_result": "satisfied", "label": "effect_attributed", "freshness_basis": "observer_asserted", "needs_reconcile": False}),
            settled_snapshot(status="unknown_pending_reconcile"),
        ]
        for snapshot in cases:
            with self.subTest(snapshot=snapshot):
                with self.assertRaises(bridge.BindingError):
                    bridge.build_evidence(snapshot, ledger_events())

    def test_rejects_missing_result_events_and_bad_digests(self):
        bad = settled_snapshot()
        bad.pop("result")
        with self.assertRaises(bridge.BindingError):
            bridge.build_evidence(bad, ledger_events())
        with self.assertRaises(bridge.BindingError):
            bridge.build_evidence(settled_snapshot(), [])
        with self.assertRaises(bridge.BindingError):
            bridge.build_evidence(settled_snapshot(envelope_digest="not-hex"), ledger_events())


class BridgeCliTests(unittest.TestCase):
    def test_happy_path_hashes_file_and_binds_explicit_kind_and_announces_source(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            snapshot = settled_snapshot()
            events = ledger_events()
            calls = []

            def fake(cmd):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, '{"ok": true}', "")

            args = [
                "--qat-bin", "qat", "--state-dir", str(tmp / "state"), "--action-id", snapshot["action_id"],
                "--workspace", str(tmp / "ws"), "--out-dir", str(tmp / "out"), "--", "cmd.exe", "/c", "exit", "0",
            ]
            with mock.patch.object(bridge, "RemoteEffectAdapter") as adapter_cls, \
                 mock.patch.object(bridge, "run_qat", side_effect=fake):
                adapter = adapter_cls.return_value
                adapter.status.return_value = snapshot
                adapter.store.events.return_value = events
                self.assertEqual(bridge.main(args), 0)

            evidence_path = tmp / "out" / "remote-effect-evidence.json"
            raw = evidence_path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            self.assertEqual(json.loads(raw)["source_label"], "remote-effect-evidence")
            self.assertEqual([c[1] for c in calls], ["aegis", "aegis"])
            run, verify = calls
            self.assertEqual(run[run.index("--auth-kind") + 1], "remote-effect-evidence")
            self.assertEqual(run[run.index("--auth-digest") + 1], digest)
            self.assertEqual(run[run.index("--auth-action-id") + 1], snapshot["action_id"])
            self.assertEqual(run[run.index("--auth-issuer") + 1], bridge.ISSUER_LABEL)
            self.assertIn("remote-effect-evidence", run[run.index("--auth-issuer") + 1])
            self.assertEqual(run[-4:], ["cmd.exe", "/c", "exit", "0"])
            self.assertEqual(verify[verify.index("--expect-auth-kind") + 1], "remote-effect-evidence")
            self.assertEqual(verify[verify.index("--expect-auth-digest") + 1], digest)
            summary = json.loads((tmp / "out" / "remote-effect-binding-result.json").read_text())
            self.assertEqual(summary["remote_effect_evidence_sha256"], digest)
            self.assertEqual(summary["binding_kind"], "remote-effect-evidence")

    def test_unsettled_evidence_refuses_before_any_qat_call(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            snapshot = settled_snapshot(
                status="unknown_pending_reconcile",
                result={"outcome": "unknown", "postcondition_result": "indeterminate", "label": "dispatch_timeout_unknown", "freshness_basis": None, "needs_reconcile": True},
            )
            with mock.patch.object(bridge, "RemoteEffectAdapter") as adapter_cls, \
                 mock.patch.object(bridge, "run_qat") as run:
                adapter = adapter_cls.return_value
                adapter.status.return_value = snapshot
                adapter.store.events.return_value = ledger_events()
                rc = bridge.main([
                    "--state-dir", str(tmp / "state"), "--action-id", snapshot["action_id"],
                    "--workspace", str(tmp / "ws"), "--out-dir", str(tmp / "out"),
                ])
            self.assertEqual(rc, 1)
            run.assert_not_called()
            self.assertFalse((tmp / "out" / "remote-effect-evidence.json").exists())

    def test_aegis_or_verify_failure_is_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            snapshot = settled_snapshot()
            args = [
                "--state-dir", str(tmp / "state"), "--action-id", snapshot["action_id"],
                "--workspace", str(tmp / "ws"), "--out-dir", str(tmp / "out"),
            ]
            with mock.patch.object(bridge, "RemoteEffectAdapter") as adapter_cls, \
                 mock.patch.object(bridge, "run_qat", return_value=subprocess.CompletedProcess([], 1, "", "boom")):
                adapter = adapter_cls.return_value
                adapter.status.return_value = snapshot
                adapter.store.events.return_value = ledger_events()
                self.assertEqual(bridge.main(args), 1)
            with mock.patch.object(bridge, "RemoteEffectAdapter") as adapter_cls, \
                 mock.patch.object(bridge, "run_qat", side_effect=[subprocess.CompletedProcess([], 0, "{}", ""), subprocess.CompletedProcess([], 1, "", "bad digest")]):
                adapter = adapter_cls.return_value
                adapter.status.return_value = snapshot
                adapter.store.events.return_value = ledger_events()
                self.assertEqual(bridge.main(args), 1)


if __name__ == "__main__":
    unittest.main()
