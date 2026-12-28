"""Remote-effect mediator state machine (experimental, loopback mock only)."""

from __future__ import annotations

import copy
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from .canonical import (
    build_dispatch_body,
    build_dispatch_headers,
    canonical_json,
    sha256_hex,
    utc_iso,
)
from .store import (
    DurableStore,
    ReconcileRequired,
    StateTransitionError,
    StoreIntegrityError,
)
from .transport import HttpTransport, TransportError, TransportTimeout
from .verifier import (
    classify_fresh_observation,
    is_unchanged,
    make_result,
    normalize_pre_state,
    validate_fresh_observation,
)


@dataclass
class ObservationRead:
    valid: bool
    observation: dict[str, Any] | None
    result: dict[str, Any] | None
    reason_code: str | None
    reason: str | None
    observation_id: str
    nonce: str


class RemoteEffectAdapter:
    def __init__(
        self,
        state_dir: str | os.PathLike[str],
        *,
        transport: Any | None = None,
        timeout: float = 2.0,
        clock: Any | None = None,
        observer_id: str = "qat-independent-observer",
    ):
        self.store = DurableStore(state_dir)
        self._transport = transport
        self.timeout = float(timeout)
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")
        self.clock = clock or time.time
        self.observer_id = observer_id
        self._lock = threading.RLock()

    # ---- public API -----------------------------------------------------
    def prepare(self, request: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return self.store.prepare_action(request)

    def approve(
        self,
        action_id: str,
        *,
        ttl_seconds: float = 300.0,
        approver: str = "fixture-reviewer",
    ) -> dict[str, Any]:
        with self._lock:
            return self.store.create_approval(
                action_id, ttl_seconds=ttl_seconds, approver=approver
            )

    def status(self, action_id: str) -> dict[str, Any]:
        with self._lock:
            return self.store.load_action(action_id)

    def dispatch(self, action_id: str, approval_id: str) -> dict[str, Any]:
        with self._lock:
            action = self.store.load_action(action_id)
            status = action["status"]
            result = action.get("result") or {}
            if status in {"in_flight", "unknown_pending_reconcile"} or (
                status == "unknown" and result.get("needs_reconcile")
            ):
                raise ReconcileRequired(
                    "action has an unresolved attempt; reconcile before any retry "
                    "(no blind retry)",
                    action_id=action_id,
                    idempotency_key=action["idempotency_key"],
                    status=status,
                    attempt=action["attempt"],
                )
            if status != "prepared":
                raise StateTransitionError(
                    f"dispatch requires a prepared action; current status is {status!r}; "
                    "use reconcile for ambiguous outcomes or retry for reconciled unchanged "
                    "outcomes",
                    action_id=action_id,
                    status=status,
                    idempotency_key=action["idempotency_key"],
                )
            approval = self.store.check_approval(
                approval_id, action, now=self.clock()
            )
            return self._dispatch_attempt(action, approval)

    def reconcile(self, action_id: str) -> dict[str, Any]:
        with self._lock:
            action = self.store.load_action(action_id)
            status = action["status"]
            if status == "prepared":
                raise StateTransitionError(
                    "nothing to reconcile: action has not left prepared state",
                    action_id=action_id,
                    status=status,
                )
            if status in {"done", "failed", "refused"}:
                return self._enrich(action, action["result"])
            if status not in {"in_flight", "unknown_pending_reconcile", "unknown"}:
                raise StateTransitionError(
                    f"reconcile is not valid for status {status!r}",
                    action_id=action_id,
                    status=status,
                )
            if not action.get("pre_state") or not action.get("in_flight"):
                raise StoreIntegrityError(
                    "attempted action is missing pre_state or in_flight evidence",
                    action_id=action_id,
                )
            self.store.check_idempotency_binding(action)
            transport = self._transport_for(action)
            dispatch_started_at = float(action["in_flight"]["recorded_at_epoch"])

            try:
                lookup_response = transport.lookup_by_key(action["idempotency_key"])
            except (TransportTimeout, TransportError) as exc:
                return self._finish_reconcile_lookup_failed(
                    action, f"lookup transport error: {exc.kind}"
                )
            if lookup_response.status != 200:
                return self._finish_reconcile_lookup_failed(
                    action, f"lookup returned HTTP {lookup_response.status}"
                )
            try:
                lookup = json.loads(lookup_response.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._finish_reconcile_lookup_failed(
                    action, "lookup response was not valid JSON"
                )
            if (
                not isinstance(lookup, dict)
                or lookup.get("ok") is not True
                or lookup.get("idempotency_key") != action["idempotency_key"]
                or not isinstance(lookup.get("found"), bool)
            ):
                return self._finish_reconcile_lookup_failed(
                    action, "lookup response shape was invalid"
                )

            if lookup["found"]:
                stored_digest = lookup.get("payload_digest")
                if stored_digest != action["payload_digest"]:
                    result = make_result(
                        "unknown",
                        "indeterminate",
                        "idempotency_conflict_on_reconcile",
                        "surface lookup returned an effect for this idempotency key "
                        "bound to a different payload digest",
                        needs_reconcile=False,
                        freshness_basis=None,
                        evidence={"lookup_found": True},
                        mismatched="payload_digest",
                        stored_payload_digest=stored_digest,
                        received_payload_digest=action["payload_digest"],
                    )
                    return self._finish(
                        action,
                        result,
                        extra_events=[
                            (
                                "reconcile_observed",
                                {
                                    "source": "idempotency_key_lookup",
                                    "found": True,
                                    "payload_mismatch": True,
                                },
                            )
                        ],
                    )
                effect = lookup.get("effect")
                if (
                    not isinstance(effect, dict)
                    or not isinstance(effect.get("causal_anchor"), str)
                    or not effect["causal_anchor"]
                    or effect.get("content_hash") != action["payload_digest"]
                    or effect.get("action_id") != action["action_id"]
                    or effect.get("idempotency_key") != action["idempotency_key"]
                ):
                    return self._finish_reconcile_lookup_failed(
                        action, "lookup effect was missing a valid causal anchor/id"
                    )
                action["server_effect"] = copy.deepcopy(effect)
                self.store.save_action(action)
                read = self._observe_once(action, transport, phase="reconcile")
                if not read.valid:
                    result = read.result or make_result(
                        "unknown",
                        "indeterminate",
                        "observation_unavailable",
                        "independent read-back was unavailable during reconcile",
                        needs_reconcile=True,
                    )
                else:
                    result = classify_fresh_observation(
                        read.observation,
                        expected_payload_digest=action["payload_digest"],
                        expected_action_id=action["action_id"],
                        expected_idempotency_key=action["idempotency_key"],
                        pre_state=action["pre_state"],
                        expected_anchor=effect["causal_anchor"],
                    )
                return self._finish(
                    action,
                    result,
                    extra_events=[
                        (
                            "reconcile_observed",
                            {
                                "source": "idempotency_key_lookup",
                                "found": True,
                                "expected_anchor": effect["causal_anchor"],
                                "label": result["label"],
                            },
                        )
                    ],
                )

            # Authoritative not-found from the surface's idempotency table.
            if lookup.get("committed") not in (False, None):
                return self._finish_reconcile_lookup_failed(
                    action, "lookup not-found response marked committed"
                )
            read = self._observe_once(action, transport, phase="reconcile")
            if not read.valid:
                result = read.result or make_result(
                    "unknown",
                    "indeterminate",
                    "observation_unavailable",
                    "independent read-back was unavailable during reconcile",
                    needs_reconcile=True,
                )
            else:
                obs = read.observation
                state = obs.get("state") if obs["exists"] else None
                content_matches = bool(
                    state is not None
                    and state.get("content_hash") == action["payload_digest"]
                )
                unchanged = is_unchanged(obs, action["pre_state"])
                evidence = {
                    "lookup_found": False,
                    "observer": obs.get("observer"),
                    "observation_id": obs.get("observation_id"),
                    "observed_at": obs.get("observed_at"),
                    "observed_content_hash": state.get("content_hash") if state else None,
                    "observed_anchor": state.get("causal_anchor") if state else None,
                    "observed_sequence": state.get("sequence") if state else 0,
                    "pre_state": copy.deepcopy(action["pre_state"]),
                    "unchanged_from_pre_state": unchanged,
                }
                if content_matches:
                    result = make_result(
                        "unknown",
                        "indeterminate",
                        "effect_observed_unattributed",
                        "matching content is visible, but the surface idempotency "
                        "lookup has no record tying it to this dispatch and no "
                        "server-generated causal anchor from this action appears",
                        needs_reconcile=False,
                        freshness_basis="provider_echo",
                        evidence=evidence,
                        attribution="effect_observed_unattributed",
                    )
                elif unchanged:
                    result = make_result(
                        "failed",
                        "unchanged",
                        "reconciled_no_effect_unchanged",
                        "surface lookup has no effect committed for this "
                        "idempotency key and a fresh independent read confirms "
                        "the target is unchanged from pre-state",
                        needs_reconcile=False,
                        freshness_basis="provider_echo",
                        evidence=evidence,
                    )
                else:
                    result = make_result(
                        "failed",
                        "divergent",
                        "reconciled_effect_divergent",
                        "surface lookup has no effect for this idempotency key, "
                        "but the observed target differs from pre-state and does "
                        "not satisfy the expected content",
                        needs_reconcile=False,
                        freshness_basis="provider_echo",
                        evidence=evidence,
                    )
            return self._finish(
                action,
                result,
                extra_events=[
                    (
                        "reconcile_observed",
                        {
                            "source": "idempotency_key_lookup",
                            "found": False,
                            "label": result["label"],
                        },
                    )
                ],
            )

    def retry(self, action_id: str, approval_id: str) -> dict[str, Any]:
        """Explicit retry: validates a fresh approval, reconciles if ambiguous,
        and only dispatches after an authoritative unchanged result."""
        with self._lock:
            action = self.store.load_action(action_id)
            approval = self.store.check_approval(
                approval_id, action, now=self.clock()
            )
            status = action["status"]
            if status == "prepared":
                return self._dispatch_attempt(action, approval)
            if status in {"in_flight", "unknown_pending_reconcile", "unknown"}:
                self.reconcile(action_id)
                action = self.store.load_action(action_id)
                status = action["status"]
                result = action.get("result") or {}
                if status == "done":
                    copy_result = copy.deepcopy(result)
                    copy_result["reconciled_without_retry"] = True
                    return self._enrich(action, copy_result)
                if (
                    status == "failed"
                    and result.get("postcondition_result") == "unchanged"
                ):
                    return self._dispatch_attempt(action, approval)
                copy_result = copy.deepcopy(result)
                copy_result["retry_blocked"] = True
                copy_result["retry_block_reason"] = (
                    f"reconciled outcome {status}/{result.get('postcondition_result')} "
                    "is not an authoritative unchanged state; explicit retry refused"
                )
                return self._enrich(action, copy_result)
            if status == "done":
                copy_result = copy.deepcopy(action["result"])
                copy_result["already_done_without_dispatch"] = True
                return self._enrich(action, copy_result)
            if (
                status == "failed"
                and action["result"].get("postcondition_result") == "unchanged"
            ):
                return self._dispatch_attempt(action, approval)
            copy_result = copy.deepcopy(action["result"])
            copy_result["retry_blocked"] = True
            copy_result["retry_block_reason"] = (
                f"status {status}/{action['result'].get('postcondition_result')} "
                "does not permit retry of this action"
            )
            return self._enrich(action, copy_result)

    # ---- dispatch internals --------------------------------------------
    def _transport_for(self, action: dict[str, Any]) -> Any:
        if self._transport is not None:
            return self._transport
        origin = action["envelope"]["origin"]["service_origin"]
        return HttpTransport(origin, timeout=self.timeout)

    def _enrich(self, action: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {
            "action_id": action["action_id"],
            "idempotency_key": action["idempotency_key"],
            "envelope_digest": action["envelope_digest"],
            "payload_digest": action["payload_digest"],
            "attempt": action["attempt"],
            "status": action["status"],
        }
        out.update(copy.deepcopy(result))
        if action.get("server_effect") is not None:
            out.setdefault("effect", copy.deepcopy(action["server_effect"]))
        return out

    def _finish(
        self,
        action: dict[str, Any],
        result: dict[str, Any],
        *,
        extra_events: list[tuple[str, dict[str, Any]]] | None = None,
        status_override: str | None = None,
    ) -> dict[str, Any]:
        if status_override is not None:
            action["status"] = status_override
        elif result["outcome"] == "unknown" and result.get("needs_reconcile"):
            action["status"] = "unknown_pending_reconcile"
        else:
            action["status"] = result["outcome"]
        action["result"] = copy.deepcopy(result)
        self.store.save_action(action)
        for event_type, event_data in extra_events or []:
            self.store.append_event(action["action_id"], event_type, event_data)
        self.store.append_event(
            action["action_id"],
            "outcome_recorded",
            {"attempt": action["attempt"], "result": result},
        )
        return self._enrich(action, result)

    def _precheck_refusal(
        self,
        action: dict[str, Any],
        label: str,
        reason: str,
        *,
        freshness_basis: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        result = make_result(
            "refused",
            "unchanged",
            label,
            reason,
            needs_reconcile=False,
            freshness_basis=freshness_basis,
            evidence=evidence or {"dispatched": False},
        )
        return self._finish(action, result)

    def _consume_tokens(
        self,
        action: dict[str, Any],
        observation_id: str,
        nonce: str,
        raw_observation: Any = None,
    ) -> None:
        ids = action.setdefault("seen_observation_ids", [])
        nonces = action.setdefault("seen_nonces", [])
        candidates_ids = [observation_id]
        candidates_nonces = [nonce]
        if isinstance(raw_observation, dict):
            if isinstance(raw_observation.get("observation_id"), str):
                candidates_ids.append(raw_observation["observation_id"])
            if isinstance(raw_observation.get("echoed_nonce"), str):
                candidates_nonces.append(raw_observation["echoed_nonce"])
        for value in candidates_ids:
            if value and value not in ids:
                ids.append(value)
        for value in candidates_nonces:
            if value and value not in nonces:
                nonces.append(value)

    def _observe_once(
        self,
        action: dict[str, Any],
        transport: Any,
        *,
        phase: str,
    ) -> ObservationRead:
        nonce = "nonce_" + secrets.token_hex(16)
        observation_id = "obs_" + secrets.token_hex(12)
        dispatch_started_at: float | None = None
        if phase != "pre_state":
            in_flight = action.get("in_flight") or {}
            if in_flight.get("recorded_at_epoch") is not None:
                dispatch_started_at = float(in_flight["recorded_at_epoch"])
        namespace = action["target"]["namespace"]
        key = action["target"]["key"]
        try:
            response = transport.observe(
                namespace,
                key,
                nonce=nonce,
                observation_id=observation_id,
                observer_id=self.observer_id,
            )
        except (TransportTimeout, TransportError) as exc:
            self._consume_tokens(action, observation_id, nonce)
            self.store.save_action(action)
            result = make_result(
                "unknown",
                "indeterminate",
                "observation_unavailable",
                f"independent observer read failed ({exc.kind}) during {phase}",
                needs_reconcile=True,
                freshness_basis=None,
                evidence={"phase": phase, "transport_error": exc.kind},
            )
            return ObservationRead(
                valid=False,
                observation=None,
                result=result,
                reason_code="observer_unavailable",
                reason=result["reason"],
                observation_id=observation_id,
                nonce=nonce,
            )
        if response.status != 200:
            self._consume_tokens(action, observation_id, nonce)
            self.store.save_action(action)
            result = make_result(
                "unknown",
                "indeterminate",
                "observation_unavailable",
                f"independent observer returned HTTP {response.status} during {phase}",
                needs_reconcile=True,
                freshness_basis=None,
                evidence={"phase": phase, "http_status": response.status},
            )
            return ObservationRead(
                valid=False,
                observation=None,
                result=result,
                reason_code="observer_http_error",
                reason=result["reason"],
                observation_id=observation_id,
                nonce=nonce,
            )
        try:
            observation = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            observation = None
        if not isinstance(observation, dict):
            self._consume_tokens(action, observation_id, nonce)
            self.store.save_action(action)
            result = make_result(
                "unknown",
                "indeterminate",
                "observation_rejected",
                "independent observer returned malformed JSON",
                needs_reconcile=True,
                freshness_basis=None,
                evidence={"phase": phase, "rejection_code": "malformed_observation"},
                rejection_code="malformed_observation",
            )
            return ObservationRead(
                valid=False,
                observation=None,
                result=result,
                reason_code="malformed_observation",
                reason=result["reason"],
                observation_id=observation_id,
                nonce=nonce,
            )

        ok, reason_code, detail = validate_fresh_observation(
            observation,
            expected_nonce=nonce,
            expected_observation_id=observation_id,
            expected_namespace=namespace,
            expected_key=key,
            now=self.clock(),
            dispatch_started_at=dispatch_started_at,
            seen_observation_ids=action.get("seen_observation_ids", []),
            seen_nonces=action.get("seen_nonces", []),
        )
        self._consume_tokens(
            action, observation_id, nonce, raw_observation=observation
        )
        self.store.save_action(action)
        if not ok:
            reason = detail or "observation rejected"
            result = make_result(
                "unknown",
                "indeterminate",
                "observation_rejected",
                reason,
                needs_reconcile=True,
                freshness_basis=None,
                evidence={
                    "phase": phase,
                    "rejection_code": reason_code,
                    "observed_observation_id": observation.get("observation_id"),
                    "observed_nonce": observation.get("echoed_nonce"),
                },
                rejection_code=reason_code,
            )
            return ObservationRead(
                valid=False,
                observation=None,
                result=result,
                reason_code=reason_code,
                reason=reason,
                observation_id=observation_id,
                nonce=nonce,
            )
        return ObservationRead(
            valid=True,
            observation=observation,
            result=None,
            reason_code=None,
            reason=None,
            observation_id=observation_id,
            nonce=nonce,
        )

    def _dispatch_attempt(
        self, action: dict[str, Any], approval: dict[str, Any]
    ) -> dict[str, Any]:
        # Local binding and digest checks happen before ANY network request.
        self.store.check_idempotency_binding(action)
        transport = self._transport_for(action)

        # 1) Pre-state observation before in-flight record and before dispatch.
        pre_read = self._observe_once(action, transport, phase="pre_state")
        if not pre_read.valid:
            return self._precheck_refusal(
                action,
                "precheck_observer_rejected",
                pre_read.reason or "pre-state independent observation was rejected",
                evidence={
                    "dispatched": False,
                    "rejection_code": pre_read.reason_code,
                },
            )
        pre_obs = pre_read.observation
        assert pre_obs is not None
        pre_state = normalize_pre_state(pre_obs)
        action["pre_state"] = {
            **pre_state,
            "observation_id": pre_obs.get("observation_id"),
            "nonce": pre_obs.get("echoed_nonce"),
            "observed_at": pre_obs.get("observed_at"),
            "observer": pre_obs.get("observer"),
        }
        self.store.save_action(action)
        self.store.append_event(
            action["action_id"],
            "pre_state_observed",
            {
                "observation_id": pre_obs.get("observation_id"),
                "observed_at": pre_obs.get("observed_at"),
                "observer": pre_obs.get("observer"),
                "pre_state_digest": sha256_hex(canonical_json(pre_state)),
                "pre_state_sequence": (
                    pre_state["state"]["sequence"] if pre_state["exists"] else 0
                ),
            },
        )
        if (
            pre_state["exists"]
            and pre_state["state"]["content_hash"] == action["payload_digest"]
        ):
            return self._precheck_refusal(
                action,
                "predicate_already_true_before_dispatch",
                "expected content already existed before dispatch; refusing to "
                "credit a pre-existing or concurrent state",
                freshness_basis="provider_echo",
                evidence={
                    "dispatched": False,
                    "pre_state_sequence": pre_state["state"]["sequence"],
                    "content_hash": pre_state["state"]["content_hash"],
                },
            )

        # 2) Consume the single-use approval at the dispatch boundary.
        attempt = int(action["attempt"]) + 1
        consumed = self.store.consume_approval(
            approval["approval_id"], action, attempt, now=self.clock()
        )
        action["attempt"] = attempt
        action["approval_id"] = consumed["approval_id"]
        action.setdefault("approvals_consumed", []).append(consumed["approval_id"])

        # 3) Persist the pre-dispatch in-flight record BEFORE send.
        dispatch_started_at = self.clock()
        dispatch_deadline_epoch = dispatch_started_at + self.timeout + 5.0
        expected_sequence = (
            int(pre_state["state"]["sequence"]) if pre_state["exists"] else 0
        )
        in_flight = {
            "action_id": action["action_id"],
            "attempt": attempt,
            "approval_id": consumed["approval_id"],
            "envelope_digest": action["envelope_digest"],
            "payload_digest": action["payload_digest"],
            "idempotency_key": action["idempotency_key"],
            "pre_state_digest": sha256_hex(canonical_json(pre_state)),
            "pre_state_sequence": expected_sequence,
            "recorded_at": utc_iso(dispatch_started_at),
            "recorded_at_epoch": dispatch_started_at,
            "dispatch_deadline": utc_iso(dispatch_deadline_epoch),
            "dispatch_deadline_epoch": dispatch_deadline_epoch,
            "proves": "pre_dispatch_only",
        }
        action["status"] = "in_flight"
        action["in_flight"] = in_flight
        action["dispatch_receipt"] = None
        action["server_effect"] = None
        action["result"] = None
        self.store.save_action(action)
        self.store.append_event(action["action_id"], "in_flight", in_flight)

        # 4) Send. A crash (BaseException) after this line leaves the durable
        # in_flight record intact and no dispatch receipt; reconcile recovers.
        body_dict = build_dispatch_body(action)
        body_bytes = canonical_json(body_dict)
        headers = build_dispatch_headers(action, expected_sequence)
        sent_at = self.clock()
        try:
            response = transport.post_effect(headers, body_bytes)
        except TransportTimeout as exc:
            return self._transport_failure(action, exc, attempt, sent_at)
        except TransportError as exc:
            return self._transport_failure(action, exc, attempt, sent_at)

        return self._handle_dispatch_response(
            action, transport, response, attempt, sent_at
        )

    def _transport_failure(
        self,
        action: dict[str, Any],
        exc: TransportError,
        attempt: int,
        sent_at: float,
    ) -> dict[str, Any]:
        is_timeout = isinstance(exc, TransportTimeout) or exc.kind == "timeout"
        label = (
            "dispatch_timeout_unknown" if is_timeout else "dispatch_transport_error_unknown"
        )
        receipt = {
            "attempt": attempt,
            "attempted": True,
            "destination": (
                action["envelope"]["origin"]["service_origin"] + "/v1/effects"
            ),
            "sent_at": utc_iso(sent_at),
            "proves": "attempt_only",
            "transport_error": exc.kind,
            "http_status": None,
            "response_digest": None,
        }
        action["dispatch_receipt"] = receipt
        result = make_result(
            "unknown",
            "indeterminate",
            label,
            f"dispatch transport failed ({exc.kind}); outcome is unknown until "
            "reconciled by idempotency key and independent read-back",
            needs_reconcile=True,
            freshness_basis=None,
            evidence={"transport_error": exc.kind, "attempt": attempt},
        )
        return self._finish(
            action,
            result,
            extra_events=[("dispatch_transport_error", receipt)],
            status_override="unknown_pending_reconcile",
        )

    def _handle_dispatch_response(
        self,
        action: dict[str, Any],
        transport: Any,
        response: Any,
        attempt: int,
        sent_at: float,
    ) -> dict[str, Any]:
        parsed = response.json_or_none()
        response_digest = sha256_hex(response.body)
        receipt = {
            "attempt": attempt,
            "attempted": True,
            "destination": (
                action["envelope"]["origin"]["service_origin"] + "/v1/effects"
            ),
            "sent_at": utc_iso(sent_at),
            "received_at": utc_iso(response.received_at),
            "http_status": int(response.status),
            "response_digest": response_digest,
            "proves": "attempt_only",
            "server_request_id": (
                parsed.get("request_id") if isinstance(parsed, dict) else None
            ),
            "server_error": (
                parsed.get("error") if isinstance(parsed, dict) else None
            ),
        }
        action["dispatch_receipt"] = receipt
        self.store.save_action(action)
        self.store.append_event(action["action_id"], "dispatch_receipt", receipt)

        status = int(response.status)
        if status in (200, 201):
            effect = parsed.get("effect") if isinstance(parsed, dict) else None
            valid_effect = (
                isinstance(parsed, dict)
                and parsed.get("ok") is True
                and isinstance(effect, dict)
                and isinstance(effect.get("causal_anchor"), str)
                and bool(effect["causal_anchor"])
                and isinstance(effect.get("effect_id"), str)
                and effect.get("content_hash") == action["payload_digest"]
                and effect.get("action_id") == action["action_id"]
                and effect.get("idempotency_key") == action["idempotency_key"]
            )
            if not valid_effect:
                result = make_result(
                    "unknown",
                    "indeterminate",
                    "malformed_dispatch_response_unknown",
                    "dispatch returned 2xx but the response did not contain a "
                    "valid effect record bound to this action and payload digest",
                    needs_reconcile=True,
                    freshness_basis=None,
                    evidence={"http_status": status, "response_digest": response_digest},
                )
                return self._finish(
                    action, result, status_override="unknown_pending_reconcile"
                )
            action["server_effect"] = copy.deepcopy(effect)
            self.store.save_action(action)
            read = self._observe_once(action, transport, phase="post_dispatch")
            if not read.valid:
                result = read.result or make_result(
                    "unknown",
                    "indeterminate",
                    "observation_unavailable",
                    "independent post-state observation failed",
                    needs_reconcile=True,
                )
                return self._finish(action, result)
            result = classify_fresh_observation(
                read.observation,
                expected_payload_digest=action["payload_digest"],
                expected_action_id=action["action_id"],
                expected_idempotency_key=action["idempotency_key"],
                pre_state=action["pre_state"],
                expected_anchor=effect["causal_anchor"],
            )
            return self._finish(action, result)

        if status == 409:
            mismatch_fields: dict[str, Any] = {}
            if isinstance(parsed, dict):
                for field in (
                    "mismatched",
                    "stored_payload_digest",
                    "received_payload_digest",
                    "stored_request_fingerprint",
                    "received_request_fingerprint",
                    "stored_action_id",
                    "received_action_id",
                ):
                    if field in parsed:
                        mismatch_fields[field] = parsed[field]
            error = (
                parsed.get("error")
                if isinstance(parsed, dict)
                else "idempotency_conflict"
            )
            if error == "idempotency_key_payload_conflict":
                return self._refusal_after_read(
                    action,
                    transport,
                    "idempotency_key_payload_conflict",
                    "surface refused reuse of the idempotency key with a "
                    "different fingerprint/payload digest; independent read-back "
                    "must confirm the target is unchanged from pre-state",
                    mismatch_fields,
                )
            return self._refusal_after_read(
                action,
                transport,
                "server_refused_unchanged",
                f"surface returned HTTP 409 ({error})",
                mismatch_fields,
            )

        if status == 412:
            result = make_result(
                "unknown",
                "indeterminate",
                "precondition_conflict",
                "surface rejected the per-key expected-sequence precondition; "
                "another writer changed the target before this dispatch",
                needs_reconcile=True,
                freshness_basis=None,
                evidence={
                    "http_status": status,
                    "expected_sequence": (
                        parsed.get("expected_sequence")
                        if isinstance(parsed, dict)
                        else None
                    ),
                    "current_sequence": (
                        parsed.get("current_sequence")
                        if isinstance(parsed, dict)
                        else None
                    ),
                },
            )
            return self._finish(action, result)

        if 400 <= status < 500:
            mismatch_fields = {}
            if isinstance(parsed, dict):
                for field in (
                    "mismatched",
                    "stored_payload_digest",
                    "received_payload_digest",
                ):
                    if field in parsed:
                        mismatch_fields[field] = parsed[field]
            error = parsed.get("error") if isinstance(parsed, dict) else "refused"
            if error == "payload_digest_mismatch":
                label = "server_refused_payload_digest_mismatch"
            else:
                label = "server_refused_unchanged"
            return self._refusal_after_read(
                action,
                transport,
                label,
                f"surface refused the dispatch with HTTP {status} ({error})",
                mismatch_fields,
            )

        # 5xx, redirects, malformed bodies: ambiguous, reconcile before any retry.
        label = (
            "server_error_unknown"
            if status >= 500
            else "malformed_dispatch_response_unknown"
        )
        result = make_result(
            "unknown",
            "indeterminate",
            label,
            f"dispatch returned HTTP {status}; outcome is unknown and requires "
            "reconciliation before any retry",
            needs_reconcile=True,
            freshness_basis=None,
            evidence={
                "http_status": status,
                "response_digest": response_digest,
                "server_error": (
                    parsed.get("error") if isinstance(parsed, dict) else None
                ),
            },
        )
        return self._finish(action, result, status_override="unknown_pending_reconcile")

    def _refusal_after_read(
        self,
        action: dict[str, Any],
        transport: Any,
        label: str,
        reason: str,
        mismatch_fields: dict[str, Any],
    ) -> dict[str, Any]:
        read = self._observe_once(action, transport, phase="post_refusal")
        if not read.valid:
            result = read.result or make_result(
                "unknown",
                "indeterminate",
                "observation_unavailable",
                "independent read-back after refusal was unavailable",
                needs_reconcile=True,
            )
            return self._finish(action, result)
        obs = read.observation
        assert obs is not None
        unchanged = is_unchanged(obs, action["pre_state"])
        evidence = {
            "observer": obs.get("observer"),
            "observation_id": obs.get("observation_id"),
            "observed_at": obs.get("observed_at"),
            "unchanged_from_pre_state": unchanged,
            "http_receipt": copy.deepcopy(action.get("dispatch_receipt")),
        }
        if unchanged:
            extra = dict(mismatch_fields)
            # Never let server-supplied keys overwrite core result fields.
            for reserved in ("outcome", "postcondition_result", "label", "reason"):
                extra.pop(reserved, None)
            result = make_result(
                "refused",
                "unchanged",
                label,
                reason,
                needs_reconcile=False,
                freshness_basis="provider_echo",
                evidence=evidence,
                **extra,
            )
        else:
            result = make_result(
                "unknown",
                "indeterminate",
                "refusal_readback_not_unchanged",
                "surface refused the dispatch, but the independent read-back "
                "does not match pre-state; outcome is indeterminate",
                needs_reconcile=True,
                freshness_basis="provider_echo",
                evidence=evidence,
            )
        return self._finish(action, result)

    def _finish_reconcile_lookup_failed(
        self, action: dict[str, Any], reason: str
    ) -> dict[str, Any]:
        result = make_result(
            "unknown",
            "indeterminate",
            "reconcile_lookup_failed",
            f"reconciliation lookup failed: {reason}",
            needs_reconcile=True,
            freshness_basis=None,
            evidence={"lookup_error": reason},
        )
        return self._finish(
            action,
            result,
            extra_events=[("reconcile_failed", {"reason": reason})],
            status_override="unknown_pending_reconcile",
        )
