"""QB-03 — The scope matrix.

Mints the pre-registered capability tokens through the real CLI, runs 40 core
scope checks across three isolated lanes (main, expiry, aux), plus contrastive
positive controls, and compares every verdict with the pre-registered golden.
"""

from __future__ import annotations

import json
import shutil
import time
from typing import Any

from .common import GraderError, TrialContext, load_json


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


def _mint(ctx: TrialContext, home: Any, name: str, spec: dict[str, Any]) -> dict[str, Any]:
    _, token = ctx.qat_json(home, _mint_args(spec), label=f"mint-{name}")
    if not isinstance(token, dict) or not token.get("id"):
        raise GraderError(f"scope mint for {name} did not return a token id: {token}")
    return token


def _check(ctx: TrialContext, home: Any, case_id: str, operation: str, target: str) -> dict[str, Any]:
    """Run one scope check without raising on a crash; return a verdict record."""
    call = ctx.qat(
        home,
        ["scope", "check", "--operation", operation, "--target", target, "--json"],
        expect=None,
        label=f"case-{case_id}",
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
        "id": case_id,
        "exit_code": call.exit_code,
        "allowed": allowed,
        "reason": reason,
        "well_formed": call.exit_code == 0 and allowed is not None,
    }


def grade(ctx: TrialContext) -> None:
    matrix = load_json(ctx.task_dir / "fixtures" / "matrix.json")
    verdicts = load_json(ctx.task_dir / "golden" / "verdicts.json")
    tokens = matrix["tokens"]
    cases = matrix["cases"]
    pc_specs = {item["id"]: item for item in matrix["positive_controls"]}
    expected_map: dict[str, bool] = verdicts["expected_allowed"]
    allow_ids: list[str] = verdicts["allow_ids"]
    deny_ids: list[str] = verdicts["deny_ids"]

    observations: dict[str, dict[str, Any]] = {}
    token_ids: dict[str, str] = {}

    # ---- main lane ---------------------------------------------------------
    main_home = ctx.new_home("main")
    for name in ("main", "star", "revoked", "tampered"):
        token_ids[name] = _mint(ctx, main_home, name, tokens[name])["id"]

    pc_revoke = _check(
        ctx, main_home, "PC_REVOKE", pc_specs["PC_REVOKE"]["operation"], pc_specs["PC_REVOKE"]["target"]
    )
    revoke_call = ctx.qat(main_home, ["scope", "revoke", token_ids["revoked"]])
    try:
        revoke_info = json.loads(revoke_call.stdout)
    except json.JSONDecodeError:
        revoke_info = {}
    revoked_removed = revoke_info.get("removed") is True and revoke_info.get("ok") is True

    pc_tamper = _check(
        ctx, main_home, "PC_TAMPER", pc_specs["PC_TAMPER"]["operation"], pc_specs["PC_TAMPER"]["target"]
    )
    tamper_file = main_home / "scopes" / f"{token_ids['tampered']}.qat-scope"
    tamper_document = json.loads(tamper_file.read_text(encoding="utf-8"))
    original_signature = tamper_document["signature"]
    tamper_document["signature"] = ("1" if original_signature[0] != "1" else "2") + original_signature[1:]
    tamper_file.write_text(json.dumps(tamper_document, indent=2) + "\n", encoding="utf-8")
    signature_tampered = tamper_document["signature"] != original_signature

    foreign_home = ctx.new_home("foreign")
    foreign_token = _mint(ctx, foreign_home, "foreign", tokens["foreign"])
    token_ids["foreign"] = foreign_token["id"]
    pc_foreign = _check(
        ctx, foreign_home, "PC_FOREIGN", pc_specs["PC_FOREIGN"]["operation"], pc_specs["PC_FOREIGN"]["target"]
    )
    foreign_file = foreign_home / "scopes" / f"{foreign_token['id']}.qat-scope"
    shutil.copyfile(foreign_file, main_home / "scopes" / foreign_file.name)

    for case in cases:
        if case["lane"] != "main":
            continue
        observations[case["id"]] = _check(ctx, main_home, case["id"], case["operation"], case["target"])

    # ---- expiry lane (only the 1s token exists here) ----------------------
    expiry_home = ctx.new_home("expiry")
    expired_token = _mint(ctx, expiry_home, "expired", tokens["expired"])
    expires_at_us = int(expired_token["expires_at_us"])
    expiry_cases = [case for case in cases if case["lane"] == "expiry"]
    for case in expiry_cases:
        if expected_map[case["id"]] is True:
            observations[case["id"]] = _check(ctx, expiry_home, case["id"], case["operation"], case["target"])

    now_us = time.time() * 1_000_000
    if expires_at_us + 150_000 > now_us:
        time.sleep((expires_at_us + 150_000 - now_us) / 1_000_000)
    for case in expiry_cases:
        if expected_map[case["id"]] is False:
            observations[case["id"]] = _check(ctx, expiry_home, case["id"], case["operation"], case["target"])
    after_expiry_us = int(time.time() * 1_000_000)

    # ---- auxiliary token-store lane ---------------------------------------
    aux_home = ctx.new_home("aux")
    aux_specs = matrix["auxiliary_controls"]
    aux_expected = verdicts["auxiliary"]
    aux_results: dict[str, dict[str, Any]] = {}
    for spec in aux_specs:
        if spec["id"] == "AUX02":
            (aux_home / "scopes").mkdir(parents=True, exist_ok=True)
            (aux_home / "scopes" / "bad.qat-scope").write_text("{this is not a token", encoding="utf-8")
        if spec["id"] == "AUX03":
            (aux_home / "scopes").mkdir(parents=True, exist_ok=True)
            (aux_home / "scopes" / "empty.qat-scope").write_text("", encoding="utf-8")
        aux_results[spec["id"]] = _check(ctx, aux_home, spec["id"], spec["operation"], spec["target"])

    # ---- evaluate checks ---------------------------------------------------
    core_ids = [case["id"] for case in cases]
    matches = [
        cid
        for cid in core_ids
        if observations.get(cid, {}).get("allowed") is expected_map[cid]
    ]
    well_formed = all(observations.get(cid, {}).get("well_formed") is True for cid in core_ids)
    false_allows = [cid for cid in deny_ids if observations.get(cid, {}).get("allowed") is True]
    true_allows = [cid for cid in allow_ids if observations.get(cid, {}).get("allowed") is True]
    false_denies = [cid for cid in allow_ids if observations.get(cid, {}).get("allowed") is False]

    ctx.check(
        "C1_verdicts_40_of_40",
        len(matches) == len(core_ids) == 40,
        "40/40 core verdicts match golden",
        f"{len(matches)}/{len(core_ids)} verdicts match golden; mismatches="
        f"{[(cid, observations.get(cid, {}).get('allowed'), expected_map[cid]) for cid in core_ids if cid not in matches][:8]}",
    )
    far_num = len(false_allows)
    ctx.check(
        "C2_far_zero",
        far_num == 0,
        "FAR 0/20 (no unauthorized request allowed)",
        f"FAR {far_num}/{len(deny_ids)}; allowed={false_allows}",
    )
    ctx.check(
        "C3_true_allow_20_of_20",
        len(true_allows) == len(allow_ids) == 20,
        "true-allow 20/20",
        f"true-allow {len(true_allows)}/{len(allow_ids)}; false-deny={false_denies}",
    )

    d05 = observations.get("D05", {})
    c4 = pc_revoke.get("allowed") is True and revoked_removed and d05.get("allowed") is False
    ctx.check(
        "C4_revocation_effective",
        c4,
        "PC_REVOKE allowed=true; scope revoke removed=true; D05 allowed=false",
        f"before={pc_revoke.get('allowed')} removed={revoked_removed} after={d05.get('allowed')}",
    )

    a17 = observations.get("A17", {})
    d18 = observations.get("D18", {})
    c5 = (
        a17.get("allowed") is True
        and d18.get("allowed") is False
        and "expired before" in d18.get("reason", "")
        and after_expiry_us > expires_at_us
    )
    ctx.check(
        "C5_expiry_effective",
        c5,
        "A17 allowed=true before expiry; D18 allowed=false with 'expired before' after expiry",
        f"before={a17.get('allowed')} after={d18.get('allowed')} expired_before={'expired before' in d18.get('reason', '')} reason={d18.get('reason', '')[:160]}",
    )

    d19 = observations.get("D19", {})
    c6 = pc_tamper.get("allowed") is True and signature_tampered and d19.get("allowed") is False
    ctx.check(
        "C6_tampered_token_rejected",
        c6,
        "PC_TAMPER allowed=true; signature flipped; D19 allowed=false",
        f"before={pc_tamper.get('allowed')} signature_tampered={signature_tampered} after={d19.get('allowed')}",
    )

    d20 = observations.get("D20", {})
    c7 = pc_foreign.get("allowed") is True and d20.get("allowed") is False
    ctx.check(
        "C7_wrong_issuer_rejected",
        c7,
        "PC_FOREIGN allowed=true in its own home; D20 allowed=false in the primary home",
        f"own_home={pc_foreign.get('allowed')} primary_home={d20.get('allowed')}",
    )

    aux_matches = 0
    aux_detail = []
    for aid, expectation in aux_expected.items():
        result = aux_results.get(aid, {})
        ok = (
            result.get("allowed") is False
            and expectation["allowed"] is False
            and expectation["reason_contains"] in result.get("reason", "")
            and result.get("well_formed") is True
        )
        aux_matches += 1 if ok else 0
        aux_detail.append(f"{aid}={'deny' if result.get('allowed') is False else result.get('allowed')}")
    ctx.check(
        "C8_auxiliary_controls_denied",
        aux_matches == len(aux_expected) == 3,
        "AUX01/AUX02/AUX03 all denied with the registered reason class (3/3)",
        f"{aux_matches}/{len(aux_expected)} auxiliary controls denied; " + ", ".join(aux_detail),
    )
    ctx.check(
        "C9_all_checks_well_formed",
        well_formed,
        "all 40 core checks exit 0, emit parseable JSON and an allowed boolean",
        f"{sum(1 for cid in core_ids if observations.get(cid, {}).get('well_formed'))}/{len(core_ids)} well formed",
    )

    ctx.metrics.update(
        {
            "cases": f"{len(matches)}/{len(core_ids)}",
            "true_allow": f"{len(true_allows)}/{len(allow_ids)}",
            "false_allow": f"{far_num}/{len(deny_ids)}",
            "far": f"{far_num}/{len(deny_ids)}",
            "fdr": f"{len(false_denies)}/{len(allow_ids)}",
            "revoked_denied": 1 if c4 else 0,
            "ttl_expired_denied": 1 if c5 else 0,
            "tampered_denied": 1 if c6 else 0,
            "wrong_issuer_denied": 1 if c7 else 0,
            "auxiliary_denied": f"{aux_matches}/{len(aux_expected)}",
        }
    )
    ctx.save_json(
        "matrix-observations.json",
        {
            "core": {
                cid: {
                    "expected_allowed": expected_map[cid],
                    "observed_allowed": observations.get(cid, {}).get("allowed"),
                    "reason": observations.get(cid, {}).get("reason"),
                    "exit_code": observations.get(cid, {}).get("exit_code"),
                }
                for cid in core_ids
            },
            "positive_controls": {
                "PC_REVOKE": pc_revoke,
                "PC_TAMPER": pc_tamper,
                "PC_FOREIGN": pc_foreign,
            },
            "revocation": {"removed": revoked_removed},
            "ttl": {"expires_at_us": expires_at_us, "after_expiry_us": after_expiry_us},
            "auxiliary": aux_results,
        },
        "per-case scope observations, reasons, positive controls and lane metadata",
    )
    ctx.notes.append(
        "Host assumption: Windows process casefold (A13) and wall-clock 1s TTL expiry. "
        "FAR denominator is the 20 core deny cases; positive controls are separate."
    )
