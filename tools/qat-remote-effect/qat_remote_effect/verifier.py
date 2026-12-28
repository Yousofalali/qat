"""Freshness gate and outcome classifier for independent read-back observations.

These functions are pure and deterministic given the observation, expected
bindings, pre-state, replay cache, and timestamps. The adapter persists the
replay cache; this module does not do I/O.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Iterable

from .canonical import SCHEMA_OBSERVATION, parse_utc

FRESHNESS_WINDOW_SEC = 30.0
CLOCK_SKEW_SEC = 0.5
FUTURE_TOLERANCE_SEC = 5.0

OUTCOME_PAIRS = {
    ("done", "satisfied"),
    ("refused", "unchanged"),
    ("failed", "unchanged"),
    ("failed", "divergent"),
    ("unknown", "indeterminate"),
}


def make_result(
    outcome: str,
    postcondition_result: str,
    label: str,
    reason: str,
    *,
    needs_reconcile: bool = False,
    freshness_basis: str | None = None,
    evidence: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    if (outcome, postcondition_result) not in OUTCOME_PAIRS:
        raise ValueError(
            f"invalid outcome/postcondition_result pair: "
            f"{outcome}/{postcondition_result}"
        )
    result: dict[str, Any] = {
        "outcome": outcome,
        "postcondition_result": postcondition_result,
        "label": label,
        "reason": reason,
        "needs_reconcile": bool(needs_reconcile),
        "freshness_basis": freshness_basis,
        "evidence": dict(evidence or {}),
    }
    result.update(extra)
    return result


def normalize_pre_state(observation: dict[str, Any]) -> dict[str, Any]:
    exists = bool(observation.get("exists"))
    return {
        "exists": exists,
        "state": copy.deepcopy(observation.get("state")) if exists else None,
    }


def validate_fresh_observation(
    observation: Any,
    *,
    expected_nonce: str,
    expected_observation_id: str,
    expected_namespace: str,
    expected_key: str,
    now: float,
    dispatch_started_at: float | None = None,
    seen_observation_ids: Iterable[str] = (),
    seen_nonces: Iterable[str] = (),
    max_age_sec: float = FRESHNESS_WINDOW_SEC,
    clock_skew_sec: float = CLOCK_SKEW_SEC,
) -> tuple[bool, str | None, str | None]:
    """Validate identity, freshness, nonce echo, replay cache, and shape."""
    if not isinstance(observation, dict):
        return False, "malformed_observation", "observation body is not a JSON object"

    obs_id = observation.get("observation_id")
    echoed_nonce = observation.get("echoed_nonce")
    if not isinstance(obs_id, str) or not obs_id:
        return False, "malformed_observation", "observation_id is missing"
    if not isinstance(echoed_nonce, str) or not echoed_nonce:
        return False, "malformed_observation", "echoed_nonce is missing"

    seen_ids = set(seen_observation_ids)
    seen_ns = set(seen_nonces)
    if obs_id in seen_ids:
        return (
            False,
            "observation_id_reused",
            f"observation_id {obs_id!r} was already consumed (replay rejected)",
        )
    if echoed_nonce in seen_ns:
        return (
            False,
            "nonce_reused",
            "observation nonce was already consumed (nonce reuse rejected)",
        )
    if obs_id != expected_observation_id:
        return (
            False,
            "observation_id_mismatch",
            "observation_id does not match the fresh read request",
        )
    if echoed_nonce != expected_nonce:
        return (
            False,
            "observation_nonce_mismatch",
            "observation does not echo the fresh read nonce (stale or replayed)",
        )

    try:
        observed_at = parse_utc(observation.get("observed_at"))
    except (TypeError, ValueError):
        return False, "observation_stale_timestamp", "observed_at is missing or malformed"

    if observed_at < now - max_age_sec:
        return (
            False,
            "observation_stale_expired",
            f"observation is older than the {max_age_sec:.0f}s freshness window",
        )
    if dispatch_started_at is not None and observed_at < dispatch_started_at - clock_skew_sec:
        return (
            False,
            "observation_stale_before_dispatch",
            "observation timestamp predates this dispatch attempt",
        )
    if observed_at > now + FUTURE_TOLERANCE_SEC:
        return (
            False,
            "observation_timestamp_future",
            "observation timestamp is implausibly far in the future",
        )

    if observation.get("schema") != SCHEMA_OBSERVATION:
        return False, "malformed_observation", "observation schema mismatch"
    if observation.get("namespace") != expected_namespace:
        return False, "observation_target_mismatch", "observation namespace mismatch"
    if observation.get("key") != expected_key:
        return False, "observation_target_mismatch", "observation target key mismatch"
    if not isinstance(observation.get("exists"), bool):
        return False, "malformed_observation", "observation exists field must be boolean"

    if observation["exists"]:
        state = observation.get("state")
        if not isinstance(state, dict):
            return False, "malformed_observation", "existing state must be an object"
        seq = state.get("sequence")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            return False, "malformed_observation", "state.sequence must be a non-negative int"
        if not isinstance(state.get("content_hash"), str) or not state["content_hash"]:
            return False, "malformed_observation", "state.content_hash is missing"
        if not isinstance(state.get("causal_anchor"), str) or not state["causal_anchor"]:
            return False, "malformed_observation", "state.causal_anchor is missing"
    return True, None, None


def is_unchanged(observation: dict[str, Any], pre_state: dict[str, Any] | None) -> bool:
    obs_exists = bool(observation.get("exists"))
    pre_exists = bool(pre_state and pre_state.get("exists"))
    if not obs_exists and not pre_exists:
        return True
    if obs_exists != pre_exists:
        return False
    state = observation.get("state") or {}
    pre = (pre_state or {}).get("state") or {}
    return all(
        state.get(field) == pre.get(field)
        for field in ("content_hash", "sequence", "causal_anchor", "version")
    )


def _rejected_result(reason_code: str, detail: str, *, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    extras = dict(extra or {})
    merged_evidence = {"rejection_code": reason_code}
    if isinstance(extras.get("evidence"), dict):
        merged_evidence.update(extras.pop("evidence"))
    return make_result(
        "unknown",
        "indeterminate",
        "observation_rejected",
        detail,
        needs_reconcile=True,
        freshness_basis=None,
        evidence=merged_evidence,
        rejection_code=reason_code,
        **extras,
    )


def classify_fresh_observation(
    observation: dict[str, Any],
    *,
    expected_payload_digest: str,
    expected_action_id: str,
    expected_idempotency_key: str,
    pre_state: dict[str, Any],
    expected_anchor: str | None,
) -> dict[str, Any]:
    """Classify a structurally valid, fresh, non-replayed observation."""
    exists = bool(observation["exists"])
    state = observation.get("state") if exists else None
    pre_exists = bool(pre_state.get("exists"))
    pre = pre_state.get("state") if pre_exists else None
    pre_sequence = int(pre["sequence"]) if pre_exists and pre else 0
    unchanged = is_unchanged(observation, pre_state)

    base_evidence: dict[str, Any] = {
        "observer": observation.get("observer"),
        "observation_id": observation.get("observation_id"),
        "observed_at": observation.get("observed_at"),
        "nonce_echo_matched": True,
        "pre_exists": pre_exists,
        "pre_sequence": pre_sequence,
        "observed_exists": exists,
        "observed_sequence": state.get("sequence") if state else 0,
        "observed_content_hash": state.get("content_hash") if state else None,
    }

    content_matches = state is not None and (
        state.get("content_hash") == expected_payload_digest
    )
    if content_matches:
        observed_anchor = state.get("causal_anchor")
        observed_action = state.get("action_id")
        observed_key = state.get("idempotency_key")
        sequence = int(state["sequence"])
        attribution_ok = (
            expected_anchor is not None
            and observed_anchor == expected_anchor
            and observed_action == expected_action_id
            and observed_key == expected_idempotency_key
        )
        if not attribution_ok:
            evidence = dict(base_evidence)
            evidence.update(
                {
                    "expected_anchor": expected_anchor,
                    "observed_anchor": observed_anchor,
                    "observed_action_id": observed_action,
                    "observed_idempotency_key": observed_key,
                    "expected_action_id": expected_action_id,
                    "content_match": True,
                }
            )
            return make_result(
                "unknown",
                "indeterminate",
                "effect_observed_unattributed",
                "matching content was observed, but the server-supplied causal "
                "anchor/id is absent or belongs to another writer rather than "
                "this dispatch",
                needs_reconcile=False,
                freshness_basis="provider_echo",
                evidence=evidence,
                attribution="effect_observed_unattributed",
            )

        if sequence <= pre_sequence:
            return _rejected_result(
                "observation_stale_sequence",
                "matching content and anchor were observed, but the per-key "
                "monotonic sequence did not advance beyond the pre-state",
                extra={"evidence": {**base_evidence, "content_match": True}},
            )

        evidence = dict(base_evidence)
        evidence.update(
            {
                "expected_anchor": expected_anchor,
                "observed_anchor": observed_anchor,
                "effect_id": state.get("effect_id", observed_anchor),
                "sequence": sequence,
                "pre_sequence": pre_sequence,
                "content_hash": state.get("content_hash"),
            }
        )
        return make_result(
            "done",
            "satisfied",
            "effect_attributed",
            "independent GET observed the expected content and the server-"
            "generated causal anchor/id for this dispatch with fresh nonce echo",
            needs_reconcile=False,
            freshness_basis="provider_echo",
            evidence=evidence,
            attribution="attributed",
        )

    evidence = dict(base_evidence)
    evidence.update(
        {
            "expected_content_hash": expected_payload_digest,
            "observed_anchor": state.get("causal_anchor") if state else None,
            "observed_action_id": state.get("action_id") if state else None,
            "unchanged_from_pre_state": unchanged,
        }
    )
    if unchanged:
        return make_result(
            "failed",
            "unchanged",
            "effect_not_observed_unchanged",
            "fresh independent read shows the scoped target is unchanged from "
            "pre-state and does not satisfy the expected content",
            needs_reconcile=False,
            freshness_basis="provider_echo",
            evidence=evidence,
        )
    return make_result(
        "failed",
        "divergent",
        "effect_divergent",
        "fresh independent read shows the target changed from pre-state but "
        "does not satisfy the expected content",
        needs_reconcile=False,
        freshness_basis="provider_echo",
        evidence=evidence,
    )


@dataclass
class ObservationVerdict:
    fresh: bool
    result: dict[str, Any]
    reason_code: str | None
    consumed_observation_id: str | None
    consumed_nonce: str | None


def evaluate_observation(
    observation: Any,
    *,
    expected_nonce: str,
    expected_observation_id: str,
    expected_namespace: str,
    expected_key: str,
    expected_payload_digest: str,
    expected_action_id: str,
    expected_idempotency_key: str,
    pre_state: dict[str, Any],
    expected_anchor: str | None,
    dispatch_started_at: float | None,
    now: float,
    seen_observation_ids: Iterable[str] = (),
    seen_nonces: Iterable[str] = (),
    max_age_sec: float = FRESHNESS_WINDOW_SEC,
    clock_skew_sec: float = CLOCK_SKEW_SEC,
) -> ObservationVerdict:
    """Freshness gate + attribution/outcome classification in one pure call."""
    ok, code, detail = validate_fresh_observation(
        observation,
        expected_nonce=expected_nonce,
        expected_observation_id=expected_observation_id,
        expected_namespace=expected_namespace,
        expected_key=expected_key,
        now=now,
        dispatch_started_at=dispatch_started_at,
        seen_observation_ids=seen_observation_ids,
        seen_nonces=seen_nonces,
        max_age_sec=max_age_sec,
        clock_skew_sec=clock_skew_sec,
    )
    raw_id = observation.get("observation_id") if isinstance(observation, dict) else None
    raw_nonce = observation.get("echoed_nonce") if isinstance(observation, dict) else None
    consumed_id = raw_id if isinstance(raw_id, str) and raw_id else None
    consumed_nonce = raw_nonce if isinstance(raw_nonce, str) and raw_nonce else None
    if not ok:
        return ObservationVerdict(
            fresh=False,
            result=_rejected_result(code or "observation_rejected", detail or "rejected"),
            reason_code=code,
            consumed_observation_id=consumed_id,
            consumed_nonce=consumed_nonce,
        )
    result = classify_fresh_observation(
        observation,
        expected_payload_digest=expected_payload_digest,
        expected_action_id=expected_action_id,
        expected_idempotency_key=expected_idempotency_key,
        pre_state=pre_state,
        expected_anchor=expected_anchor,
    )
    final_code = result.get("rejection_code") if result.get("label") == "observation_rejected" else None
    return ObservationVerdict(
        fresh=True,
        result=result,
        reason_code=final_code,
        consumed_observation_id=consumed_id,
        consumed_nonce=consumed_nonce,
    )
