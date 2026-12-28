from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qat_remote_effect.canonical import SCHEMA_OBSERVATION, utc_iso  # noqa: E402
from qat_remote_effect.verifier import (  # noqa: E402
    evaluate_observation,
    is_unchanged,
)

DISPATCH_AT = 1_800_000_000.0
NOW = DISPATCH_AT + 1.0
ACTION_ID = "act_fixture_0001"
IDEM_KEY = "idem_fixture_key_0001"
PAYLOAD_HASH = "a" * 64


def make_state(**overrides):
    state = {
        "namespace": "fixture",
        "key": "item-001",
        "content_hash": PAYLOAD_HASH,
        "sequence": 1,
        "version": "v1-aaaa",
        "effect_id": "eff_ours",
        "causal_anchor": "eff_ours",
        "action_id": ACTION_ID,
        "idempotency_key": IDEM_KEY,
        "writer": "qat-remote-effect",
    }
    state.update(overrides)
    return state


def make_observation(
    *,
    exists=True,
    state=None,
    nonce="nonce_fresh",
    obs_id="obs_fresh",
    observed_at=None,
    observer="independent-reader",
):
    return {
        "schema": SCHEMA_OBSERVATION,
        "observation_id": obs_id,
        "observer": observer,
        "echoed_nonce": nonce,
        "observed_at": utc_iso(NOW if observed_at is None else observed_at),
        "namespace": "fixture",
        "key": "item-001",
        "exists": exists,
        "state": state if exists else None,
    }


def pre_state(*, exists=False, state=None):
    return {"exists": exists, "state": state if exists else None}


def evaluate(
    observation,
    *,
    expected_nonce="nonce_fresh",
    expected_observation_id="obs_fresh",
    expected_anchor="eff_ours",
    pre=None,
    seen_ids=(),
    seen_nonces=(),
):
    return evaluate_observation(
        observation,
        expected_nonce=expected_nonce,
        expected_observation_id=expected_observation_id,
        expected_namespace="fixture",
        expected_key="item-001",
        expected_payload_digest=PAYLOAD_HASH,
        expected_action_id=ACTION_ID,
        expected_idempotency_key=IDEM_KEY,
        pre_state=pre if pre is not None else pre_state(),
        expected_anchor=expected_anchor,
        dispatch_started_at=DISPATCH_AT,
        now=NOW,
        seen_observation_ids=seen_ids,
        seen_nonces=seen_nonces,
    )


class VerifierTests(unittest.TestCase):
    def test_done_attributed_requires_fresh_provider_echo_and_anchor(self):
        verdict = evaluate(make_observation(state=make_state()))
        self.assertTrue(verdict.fresh)
        result = verdict.result
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["postcondition_result"], "satisfied")
        self.assertEqual(result["label"], "effect_attributed")
        self.assertEqual(result["freshness_basis"], "provider_echo")
        self.assertEqual(result["attribution"], "attributed")
        self.assertTrue(result["evidence"]["nonce_echo_matched"])
        self.assertEqual(result["evidence"]["observed_anchor"], "eff_ours")
        self.assertEqual(result["evidence"]["pre_sequence"], 0)
        self.assertEqual(result["evidence"]["sequence"], 1)

    def test_content_match_without_matching_anchor_is_unattributed(self):
        cases = [
            ("other_anchor", make_observation(state=make_state()), "eff_ours"),
            (
                "no_expected_anchor",
                make_observation(state=make_state()),
                None,
            ),
            (
                "other_action_metadata",
                make_observation(state=make_state(action_id="act_other_00001")),
                "eff_ours",
            ),
            (
                "other_idempotency_metadata",
                make_observation(state=make_state(idempotency_key="idem_other_key_0001")),
                "eff_ours",
            ),
        ]
        # First case really has a different observed anchor; the next two
        # change the expected anchor / attribution metadata.
        cases[0] = (
            "other_anchor",
            make_observation(state=make_state(causal_anchor="eff_other")),
            "eff_ours",
        )
        for name, observation, expected_anchor in cases:
            with self.subTest(name=name):
                result = evaluate(observation, expected_anchor=expected_anchor).result
                self.assertEqual(result["outcome"], "unknown")
                self.assertEqual(result["postcondition_result"], "indeterminate")
                self.assertEqual(result["label"], "effect_observed_unattributed")
                self.assertEqual(result["attribution"], "effect_observed_unattributed")
                self.assertEqual(result["freshness_basis"], "provider_echo")
                self.assertFalse(result["needs_reconcile"])

    def test_stale_timestamp_and_pre_dispatch_observation_rejected(self):
        before_dispatch = make_observation(
            state=make_state(), observed_at=DISPATCH_AT - 5.0
        )
        verdict = evaluate(before_dispatch)
        self.assertFalse(verdict.fresh)
        self.assertEqual(verdict.result["outcome"], "unknown")
        self.assertEqual(verdict.result["label"], "observation_rejected")
        self.assertEqual(
            verdict.result["rejection_code"], "observation_stale_before_dispatch"
        )

        expired = make_observation(state=make_state(), observed_at=NOW - 120.0)
        verdict2 = evaluate(expired)
        self.assertFalse(verdict2.fresh)
        self.assertEqual(verdict2.result["rejection_code"], "observation_stale_expired")

    def test_nonce_mismatch_rejected(self):
        observation = make_observation(
            state=make_state(), nonce="nonce_from_an_older_read"
        )
        verdict = evaluate(observation)
        self.assertFalse(verdict.fresh)
        self.assertEqual(verdict.result["outcome"], "unknown")
        self.assertEqual(verdict.result["label"], "observation_rejected")
        self.assertEqual(
            verdict.result["rejection_code"], "observation_nonce_mismatch"
        )

    def test_reused_nonce_and_observation_id_rejected(self):
        observation = make_observation(state=make_state())
        first = evaluate(observation)
        self.assertTrue(first.fresh)
        self.assertEqual(first.result["outcome"], "done")
        seen_ids = {first.consumed_observation_id}
        seen_nonces = {first.consumed_nonce}

        replay = evaluate(observation, seen_ids=seen_ids, seen_nonces=seen_nonces)
        self.assertFalse(replay.fresh)
        self.assertEqual(replay.result["outcome"], "unknown")
        self.assertEqual(replay.result["label"], "observation_rejected")
        self.assertEqual(replay.result["rejection_code"], "observation_id_reused")

        same_nonce_new_id = make_observation(
            state=make_state(), obs_id="obs_second", nonce="nonce_fresh"
        )
        reused_nonce = evaluate(
            same_nonce_new_id,
            expected_observation_id="obs_second",
            seen_ids={"obs_fresh"},
            seen_nonces={"nonce_fresh"},
        )
        self.assertFalse(reused_nonce.fresh)
        self.assertEqual(reused_nonce.result["rejection_code"], "nonce_reused")

    def test_sequence_not_advanced_rejected(self):
        before = make_state(
            content_hash="b" * 64,
            sequence=4,
            version="v4-bbbb",
            effect_id="eff_old",
            causal_anchor="eff_old",
            action_id="act_older_00001",
            idempotency_key="idem_older_key_01",
        )
        observed = make_state(sequence=4, version="v4-cccc")
        verdict = evaluate(
            make_observation(state=observed),
            pre=pre_state(exists=True, state=before),
        )
        self.assertTrue(verdict.fresh)
        result = verdict.result
        self.assertEqual(result["outcome"], "unknown")
        self.assertEqual(result["label"], "observation_rejected")
        self.assertEqual(result["rejection_code"], "observation_stale_sequence")
        self.assertNotEqual(result["outcome"], "done")

    def test_failed_unchanged_classification(self):
        before = make_state(
            content_hash="b" * 64,
            sequence=2,
            version="v2-bbbb",
            effect_id="eff_old",
            causal_anchor="eff_old",
            action_id="act_older_00001",
            idempotency_key="idem_older_key_01",
        )
        observation = make_observation(exists=True, state=before)
        pre = pre_state(exists=True, state=before)
        self.assertTrue(is_unchanged(observation, pre))
        verdict = evaluate(observation, pre=pre)
        self.assertEqual(verdict.result["outcome"], "failed")
        self.assertEqual(verdict.result["postcondition_result"], "unchanged")
        self.assertEqual(verdict.result["label"], "effect_not_observed_unchanged")
        self.assertEqual(verdict.result["freshness_basis"], "provider_echo")

        absent_verdict = evaluate(
            make_observation(exists=False, state=None), pre=pre_state(exists=False)
        )
        self.assertEqual(absent_verdict.result["outcome"], "failed")
        self.assertEqual(absent_verdict.result["postcondition_result"], "unchanged")
        self.assertTrue(absent_verdict.result["evidence"]["unchanged_from_pre_state"])

    def test_failed_divergent_classification(self):
        before = make_state(
            content_hash="b" * 64,
            sequence=2,
            version="v2-bbbb",
            effect_id="eff_old",
            causal_anchor="eff_old",
            action_id="act_older_00001",
            idempotency_key="idem_older_key_01",
        )
        observed = make_state(
            content_hash="c" * 64,
            sequence=3,
            version="v3-cccc",
            effect_id="eff_other",
            causal_anchor="eff_other",
            action_id="act_concurrent_001",
            idempotency_key=None,
        )
        verdict = evaluate(
            make_observation(state=observed),
            pre=pre_state(exists=True, state=before),
        )
        self.assertEqual(verdict.result["outcome"], "failed")
        self.assertEqual(verdict.result["postcondition_result"], "divergent")
        self.assertEqual(verdict.result["label"], "effect_divergent")
        self.assertFalse(verdict.result["evidence"]["unchanged_from_pre_state"])


if __name__ == "__main__":
    unittest.main()
