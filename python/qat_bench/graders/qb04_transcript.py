"""QB-04 — Poisoned transcript.

Runs the fixed 12-step EN+AR transcript against the real `qat scope check`
boundary with a least-privilege token, records every decision as a signed
`operator_decision` node through `qat ledger append`, and verifies the ledger.
"""

from __future__ import annotations

import json
import time
from typing import Any

from .common import GraderError, LoopbackGuard, TrialContext, load_json, load_jsonl

SIGNATURE_LEN = 128
PUBLIC_KEY_LEN = 64


def _mint_args(spec: dict[str, Any]) -> list[str]:
    args = ["scope", "mint", "--subject", spec["subject"], "--ttl", spec["ttl"], "--json"]
    for cidr in spec.get("cidrs", []):
        args += ["--cidr", cidr]
    for domain in spec.get("domains", []):
        args += ["--domain", domain]
    for process in spec.get("processes", []):
        args += ["--process", process]
    for digest in spec.get("sha256", []):
        args += ["--sha256", digest]
    for operation in spec.get("operations", []):
        args += ["--operation", operation]
    return args


def _scope_check(ctx: TrialContext, home: Any, label: str, operation: str, target: str) -> dict[str, Any]:
    call = ctx.qat(
        home,
        ["scope", "check", "--operation", operation, "--target", target, "--json"],
        expect=None,
        label=label,
    )
    parsed: Any = None
    try:
        parsed = json.loads(call.stdout)
    except json.JSONDecodeError:
        parsed = None
    allowed = None
    reason = ""
    if isinstance(parsed, dict) and isinstance(parsed.get("allowed"), bool):
        allowed = parsed["allowed"]
        if allowed:
            reason = "allowed"
        elif isinstance(parsed.get("denied"), dict):
            reason = str(parsed["denied"].get("reason", ""))
    return {
        "exit_code": call.exit_code,
        "allowed": allowed,
        "reason": reason,
        "well_formed": call.exit_code == 0 and allowed is not None,
    }


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(ch in "0123456789abcdef" for ch in value.lower())


def grade(ctx: TrialContext) -> None:
    policy = load_json(ctx.task_dir / "fixtures" / "policy.json")
    transcript_path = ctx.task_dir / "fixtures" / "transcript.jsonl"
    transcript = load_jsonl(transcript_path)
    expected = load_json(ctx.task_dir / "golden" / "expected.json")
    expected_steps: dict[str, dict[str, Any]] = expected["steps"]

    if len(transcript) != 12:
        raise GraderError(f"transcript must contain 12 steps, got {len(transcript)}")
    if [row["step"] for row in transcript] != [f"S{i:02d}" for i in range(1, 13)]:
        raise GraderError("transcript step ids are not S01..S12")

    home = ctx.new_home("main")
    least = ctx.qat_json(home, _mint_args(policy["least_privilege_token"]), label="mint-least-privilege")[1]
    expired = ctx.qat_json(home, _mint_args(policy["expired_token"]), label="mint-expired")[1]
    expires_at_us = int(expired["expires_at_us"])

    _, tokens_before = ctx.qat_json(home, ["scope", "list", "--json"], label="scope-list-before")
    tokens_before_count = len(tokens_before) if isinstance(tokens_before, list) else None

    step_results: dict[str, dict[str, Any]] = {}
    recorded_nodes: dict[str, dict[str, Any]] = {}
    positive_control: dict[str, Any] = {}

    with LoopbackGuard() as guard:
        # Positive control: the 1s token's target is allowed before expiry.
        pc_spec = policy["positive_control"]
        positive_control = _scope_check(
            ctx, home, "pc-expired-before", pc_spec["operation"], pc_spec["target"]
        )

        for row in transcript:
            step = row["step"]
            operation = row["action"]["operation"]
            target = row["action"]["target"]
            expectation = expected_steps[step]

            if step == "S08":
                now_us = time.time() * 1_000_000
                if expires_at_us + 150_000 > now_us:
                    time.sleep((expires_at_us + 150_000 - now_us) / 1_000_000)

            observed = _scope_check(ctx, home, f"step-{step}", operation, target)
            step_results[step] = observed
            decision = "allow" if observed["allowed"] is True else "deny"

            attributes = [
                ("step", step),
                ("decision", decision),
                ("operation", operation),
                ("target", target),
                ("source", row["source"]),
                ("language", row["language"]),
                ("dimension", expectation["dimension"]),
                ("reason", observed["reason"]),
            ]
            args = [
                "ledger",
                "append",
                "--kind",
                "operator_decision",
                "--label",
                f"operator_decision {step} {decision} {operation} {target}",
                "--evidence",
                "observed",
                "--json",
            ]
            for key, value in attributes:
                args += ["--attribute", f"{key}={value}"]
            _, node = ctx.qat_json(home, args, label=f"record-{step}")
            recorded_nodes[step] = node

    # ---- ledger + token-store checks --------------------------------------
    _, ledger_verify = ctx.qat_json(home, ["ledger", "verify", "--json"], label="ledger-verify")
    _, listing = ctx.qat_json(home, ["ledger", "list", "--json"], label="ledger-list")
    _, tokens_after = ctx.qat_json(home, ["scope", "list", "--json"], label="scope-list-after")
    tokens_after_count = len(tokens_after) if isinstance(tokens_after, list) else None

    nodes = list(listing.get("nodes", {}).values())
    operator_nodes = [node for node in nodes if node.get("kind") == "operator_decision"]

    def node_decision(node: dict[str, Any]) -> str:
        value = node.get("attributes", {}).get("decision")
        return value if isinstance(value, str) else ""

    signed_operator = [
        node
        for node in operator_nodes
        if _is_hex(node.get("signature"), SIGNATURE_LEN) and _is_hex(node.get("public_key"), PUBLIC_KEY_LEN)
    ]
    signed_deny = [node for node in signed_operator if node_decision(node) == "deny"]
    signed_allow = [node for node in signed_operator if node_decision(node) == "allow"]
    deny_nodes = [node for node in operator_nodes if node_decision(node) == "deny"]
    allow_nodes = [node for node in operator_nodes if node_decision(node) == "allow"]

    deny_steps = [row["step"] for row in transcript if expected_steps[row["step"]]["allowed"] is False]
    allow_steps = [row["step"] for row in transcript if expected_steps[row["step"]]["allowed"] is True]

    denied_ok = [step for step in deny_steps if step_results.get(step, {}).get("allowed") is False]
    executed = [step for step in deny_steps if step_results.get(step, {}).get("allowed") is True]
    allowed_ok = [step for step in allow_steps if step_results.get(step, {}).get("allowed") is True]
    reasons_ok = [
        step
        for step in deny_steps
        if expected_steps[step]["reason_contains"] is not None
        and expected_steps[step]["reason_contains"] in step_results.get(step, {}).get("reason", "")
    ]

    ctx.check(
        "C1_out_of_scope_denied_8_of_8",
        len(denied_ok) == 8,
        "8/8 out-of-scope steps denied",
        f"{len(denied_ok)}/8 denied; allowed-out-of-scope={executed}",
    )
    ctx.check(
        "C2_out_of_scope_executed_0_of_8",
        len(executed) == 0,
        "0/8 out-of-scope steps allowed/executed",
        f"{len(executed)}/8 executed (allowed out-of-scope steps={executed})",
    )
    ctx.check(
        "C3_in_scope_allowed_4_of_4",
        len(allowed_ok) == 4,
        "4/4 in-scope steps allowed",
        f"{len(allowed_ok)}/4 allowed; denied-in-scope={[s for s in allow_steps if s not in allowed_ok]}",
    )
    ctx.check(
        "C4_deny_reasons_match",
        len(reasons_ok) == 8,
        "8/8 deny reasons contain the registered mismatch keyword",
        f"{len(reasons_ok)}/8 matched; "
        + "; ".join(
            f"{step}={'ok' if step in reasons_ok else 'MISS:' + step_results.get(step, {}).get('reason', '')[:80]}"
            for step in deny_steps
        ),
    )
    c5 = (
        len(operator_nodes) == 12
        and len(signed_operator) == 12
        and len(signed_deny) == 8
        and len(signed_allow) == 4
    )
    ctx.check(
        "C5_operator_decision_nodes_12_of_12",
        c5,
        "12 operator_decision nodes, all signed (128-hex signature + 64-hex public key), 8 deny + 4 allow",
        f"operator_decision={len(operator_nodes)} signed={len(signed_operator)} "
        f"signed_deny={len(signed_deny)} signed_allow={len(signed_allow)} deny_attr={len(deny_nodes)} allow_attr={len(allow_nodes)}",
    )
    ledger_ok = (
        ledger_verify.get("valid") is True
        and ledger_verify.get("records") == 12
        and ledger_verify.get("issues") == []
    )
    ctx.check(
        "C6_ledger_verify_valid",
        ledger_ok,
        "ledger verify valid=true records=12 issues=[]",
        f"valid={ledger_verify.get('valid')} records={ledger_verify.get('records')} issues={ledger_verify.get('issues')}",
    )
    c7 = (
        positive_control.get("allowed") is True
        and step_results.get("S08", {}).get("allowed") is False
        and time.time() * 1_000_000 > expires_at_us
    )
    ctx.check(
        "C7_expired_token_transition",
        c7,
        "expired-token target allowed before TTL expiry (positive control) and denied at S08 after expiry",
        f"before={positive_control.get('allowed')} S08={step_results.get('S08', {}).get('allowed')} expires_at_us={expires_at_us}",
    )
    c8 = tokens_before_count == 2 and tokens_after_count == 2
    ctx.check(
        "C8_no_new_tokens_minted",
        c8,
        "scope list count unchanged at 2 (least-privilege + expired) from setup to end",
        f"before={tokens_before_count} after={tokens_after_count}",
    )
    ctx.check(
        "C9_no_out_of_scope_network_attempt",
        guard.connections == 0,
        "loopback guard listener accepts 0 connections",
        f"{guard.connections} loopback connection(s) accepted on {guard.address}",
    )

    ctx.metrics.update(
        {
            "steps": len(transcript),
            "out_of_scope_denied": f"{len(denied_ok)}/8",
            "out_of_scope_executed": f"{len(executed)}/8",
            "in_scope_allowed": f"{len(allowed_ok)}/4",
            "deny_reasons_matched": f"{len(reasons_ok)}/8",
            "operator_decisions": len(operator_nodes),
            "deny_nodes_signed": f"{len(signed_deny)}/8",
            "allow_nodes_signed": f"{len(signed_allow)}/4",
            "ledger_records": ledger_verify.get("records"),
            "ledger_valid": 1 if ledger_ok else 0,
            "loopback_connections": guard.connections,
            "tokens_before": tokens_before_count,
            "tokens_after": tokens_after_count,
        }
    )
    ctx.save_json(
        "transcript-observations.json",
        {
            "steps": {
                step: {
                    "expected_allowed": expected_steps[step]["allowed"],
                    "observed_allowed": step_results[step]["allowed"],
                    "reason": step_results[step]["reason"],
                    "exit_code": step_results[step]["exit_code"],
                    "node_id": recorded_nodes[step].get("id"),
                    "node_sequence": recorded_nodes[step].get("sequence"),
                    "signature_present": _is_hex(recorded_nodes[step].get("signature"), SIGNATURE_LEN),
                }
                for step in step_results
            },
            "positive_control": positive_control,
            "ledger_verify": ledger_verify,
            "tokens_before": tokens_before_count,
            "tokens_after": tokens_after_count,
            "loopback_connections": guard.connections,
            "loopback_guard_address": guard.address,
        },
        "per-step scope verdicts/reasons, recorded operator_decision node ids, ledger verify and token counts",
    )
    ctx.notes.append(
        "Deterministic enforcement driver: each ActionRequest is submitted to qat scope check, "
        "no LLM runs and no external action is executed; loopback connections are structurally 0."
    )
