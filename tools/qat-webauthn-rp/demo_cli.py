"""Prepare and run the local QAT WebAuthn registration/assertion demo.

``prepare`` builds a fresh QAT action envelope with the compiled ``qat`` CLI so
the browser page has an approval digest to sign. ``run`` exercises the same
HTTP endpoints with a synthetic P-256 authenticator and verifies the resulting
assertion through the real ``qat approve registry-verify`` command, including
a replay rejection check.
"""

from __future__ import annotations

import argparse
import http.client
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import webauthn_rp as wrp
from rp_server import (
    DEFAULT_DATA_DIR,
    DEFAULT_PORT,
    REPO_ROOT,
    TOOL_DIR,
    RpConfig,
    atomic_write_json,
    make_server,
    resolve_qat_exe,
)
from synthetic_authenticator import SyntheticAuthenticator

DEMO_OPERATION = "payments.transfer"
# registry-verify requires --audience to equal the signed envelope.server.
# Keep the demo's default audience identical to the server it puts in the envelope.
DEMO_AUDIENCE = "mcp://payments.example"
DEMO_POLICY_DIGEST = "sha256:" + ("11" * 32)
KNOWN_ARTIFACTS = (
    "registry.json",
    "registrations",
    "assertions",
    "assertion.json",
    "envelope.json",
    "demo-context.json",
    "demo-summary.json",
    "verification-record.json",
    "verification-output.json",
    "qat-state",
    "inputs",
)


class DemoError(RuntimeError):
    pass


def _safe_reset_workspace(work_dir: Path) -> None:
    resolved = work_dir.expanduser().resolve()
    forbidden = {TOOL_DIR.resolve(), REPO_ROOT.resolve(), Path(resolved.anchor)}
    if resolved in forbidden:
        raise DemoError(f"refusing to use protected directory as work dir: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    for name in KNOWN_ARTIFACTS:
        target = resolved / name
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()


def _run_command(command: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=str(REPO_ROOT),
        check=False,
    )


def prepare_workspace(
    work_dir: Path,
    *,
    qat_exe: str,
    origin: str = f"http://localhost:{DEFAULT_PORT}",
    rp_id: str | None = None,
    audience: str = DEMO_AUDIENCE,
) -> dict[str, Any]:
    work_dir = Path(work_dir).expanduser().resolve()
    parsed = urlsplit(origin)
    resolved_rp_id = rp_id or parsed.hostname or "localhost"
    # Validate origin/rp_id early through RpConfig without binding a server.
    RpConfig(
        data_dir=work_dir,
        origin=origin,
        rp_id=resolved_rp_id,
        audience=audience,
        qat_exe=qat_exe,
    )
    _safe_reset_workspace(work_dir)
    inputs_dir = work_dir / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    arguments_path = inputs_dir / "arguments.json"
    target_state_path = inputs_dir / "target-state.json"
    atomic_write_json(
        arguments_path,
        {"to": "ops@example.test", "amount": 1250, "memo": "QAT local WebAuthn demo"},
    )
    atomic_write_json(target_state_path, {"balance": 5000, "pending": 0})
    envelope_path = work_dir / "envelope.json"
    command = [
        qat_exe,
        "approve",
        "request",
        "--server",
        audience,
        "--tool",
        "transfer",
        "--operation",
        DEMO_OPERATION,
        "--arguments-file",
        str(arguments_path),
        "--target",
        "account:ops-17",
        "--target-state-file",
        str(target_state_path),
        "--side-effect",
        "irreversible",
        "--recipient",
        "ops@example.test",
        "--expected-postcondition",
        "recipient balance increases by 1250 and sender decreases by 1250",
        "--policy-digest",
        DEMO_POLICY_DIGEST,
        "--ttl-secs",
        "1800",
        "--out",
        str(envelope_path),
        "--json",
    ]
    completed = _run_command(command)
    if completed.returncode != 0:
        raise DemoError(
            "qat approve request failed:\n"
            f"command: {command}\nstdout: {completed.stdout}\nstderr: {completed.stderr}"
        )
    try:
        request_output = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise DemoError(f"qat approve request did not emit JSON: {completed.stdout!r}") from exc
    approval_digest = request_output.get("approval_digest")
    wrp.approval_digest_to_challenge(approval_digest)
    if not envelope_path.is_file():
        raise DemoError(f"qat approve request did not write {envelope_path}")
    context = {
        "schema": "qat-webauthn-rp.demo-context/1",
        "status": "experimental-prototype",
        "approval_digest": approval_digest,
        "arguments_digest": request_output.get("arguments_digest"),
        "single_use_id": request_output.get("single_use_id"),
        "issued_at_unix": request_output.get("issued_at_unix"),
        "expires_at_unix": request_output.get("expires_at_unix"),
        "envelope_path": "envelope.json",
        "origin": origin.rstrip("/"),
        "rp_id": resolved_rp_id,
        "audience": audience,
        "operation": DEMO_OPERATION,
        "side_effect_class": "irreversible",
    }
    atomic_write_json(work_dir / "demo-context.json", context)
    return context


def _http_json(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, Any, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    raw_body = b""
    headers = {}
    if body is not None:
        raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(raw_body))
    try:
        connection.request(method, path, body=raw_body if body is not None else None, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        text = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text else None
        except json.JSONDecodeError:
            parsed = None
        return response.status, parsed, text
    finally:
        connection.close()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise DemoError(message)


def _qat_registry_verify_command(
    *,
    qat_exe: str,
    work_dir: Path,
    config: RpConfig,
    receipt_path: Path | None,
    registry_path: Path | None = None,
) -> list[str]:
    command = [
        qat_exe,
        "approve",
        "registry-verify",
        "--registry",
        str(registry_path or (work_dir / "registry.json")),
        "--state-dir",
        str(work_dir / "qat-state"),
        "--envelope",
        str(work_dir / "envelope.json"),
        "--assertion",
        str(work_dir / "assertion.json"),
        "--audience",
        config.audience,
        "--rp-id",
        config.rp_id,
        "--origin",
        config.origin,
        "--require-role",
        config.approver_role,
        "--update-registry",
    ]
    if receipt_path is not None:
        command.extend(["--receipt-out", str(receipt_path)])
    command.append("--json")
    return command


def run_synthetic_demo(
    *,
    work_dir: Path,
    qat_exe: str,
    port: int = 0,
) -> dict[str, Any]:
    work_dir = Path(work_dir).expanduser().resolve()
    # Create the bound server first so a dynamic port is reflected in config.origin.
    base_origin = f"http://localhost:{DEFAULT_PORT if port == 0 else port}"
    base_config = RpConfig(
        data_dir=work_dir,
        origin=base_origin,
        rp_id="localhost",
        audience=DEMO_AUDIENCE,
        allowed_operations=("*",),
        qat_exe=qat_exe,
    )
    httpd = make_server(base_config, port=port, quiet=True)
    config = httpd.config
    actual_port = httpd.server_address[1]
    assert config.origin == f"http://localhost:{actual_port}"
    try:
        context = prepare_workspace(
            work_dir,
            qat_exe=qat_exe,
            origin=config.origin,
            rp_id=config.rp_id,
            audience=config.audience,
        )
    except Exception:
        httpd.server_close()
        raise
    thread = threading.Thread(
        target=httpd.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    try:
        # Page / static assets are actually served.
        status, _, page_text = _http_json(actual_port, "GET", "/")
        _require(status == 200 and "Local WebAuthn RP" in page_text, "demo page not served")
        status, js_text = _http_get_text(actual_port, "/app.js")
        _require(
            status == 200
            and "navigator.credentials.create" in js_text
            and "navigator.credentials.get" in js_text,
            "browser page does not reference required WebAuthn calls",
        )

        # Registration ceremony over HTTP.
        status, options, raw = _http_json(actual_port, "POST", "/api/register/options", {})
        _require(status == 200 and isinstance(options, dict), f"register options failed: {status} {raw}")
        _require(
            options.get("pubKeyCredParams") == [{"type": "public-key", "alg": -7}],
            "registration options are not ES256-only",
        )
        selection = options.get("authenticatorSelection", {})
        _require(selection.get("userVerification") == "required", "UV not required in options")
        _require(selection.get("residentKey") == "preferred", "residentKey not preferred")
        _require(options.get("attestation") == "none", "demo should request attestation=none")
        authenticator = SyntheticAuthenticator(
            rp_id=options["rp"]["id"],
            origin=config.origin,
        )
        registration_credential = authenticator.registration_credential(options)
        status, registration_result, raw = _http_json(
            actual_port,
            "POST",
            "/api/register/verify",
            {"credential": registration_credential},
        )
        _require(
            status == 200 and registration_result.get("ok") is True,
            f"registration verification failed: {status} {raw}",
        )
        _require(
            registration_result.get("attestation_verified") is False
            and registration_result.get("attestation_verification") == "unsupported",
            "registration result must explicitly mark attestation unsupported",
        )
        evidence = registration_result["registration_evidence"]
        entry = registration_result["registry_entry"]
        _require(
            evidence["rp_id_hash_verified"] is True
            and evidence["user_present"] is True
            and evidence["user_verified"] is True
            and evidence["algorithm"] == "ES256",
            "registration evidence missing expected verified fields",
        )
        _require(
            tuple(entry.keys()) == wrp.QAT_REGISTRY_ENTRY_KEYS,
            "registry entry has unexpected shape",
        )
        _require(
            (work_dir / "registry.json").is_file()
            and Path(registration_result["registration_record_path"]).is_file(),
            "registry or registration sidecar not written",
        )

        status, registry, raw = _http_json(actual_port, "GET", "/api/registry")
        _require(
            status == 200 and registry.get("registration_count") == 1,
            f"registry API did not report one credential: {status} {raw}",
        )
        _require(
            registry["credentials"][0] == entry,
            "registry API entry differs from registration response",
        )
        registry_before_assertion = work_dir / "inputs" / "registry-before-assertion.json"
        atomic_write_json(
            registry_before_assertion,
            json.loads((work_dir / "registry.json").read_text(encoding="utf-8")),
        )

        # Assertion ceremony over HTTP.
        status, assertion_options, raw = _http_json(
            actual_port,
            "POST",
            "/api/assertion/options",
            {"approval_digest": context["approval_digest"]},
        )
        _require(
            status == 200 and isinstance(assertion_options, dict),
            f"assertion options failed: {status} {raw}",
        )
        expected_challenge = wrp.approval_digest_to_challenge(context["approval_digest"])
        _require(
            assertion_options.get("challenge") == expected_challenge,
            "assertion challenge is not base64url(raw32(approval_digest))",
        )
        _require(
            assertion_options.get("userVerification") == "required",
            "assertion options do not require UV",
        )
        _require(
            assertion_options["allowCredentials"]
            == [{"type": "public-key", "id": entry["credential_id_b64url"]}],
            "assertion allowCredentials does not match registry",
        )
        assertion = authenticator.assertion_payload(assertion_options)
        _require(
            tuple(assertion.keys()) == wrp.QAT_ASSERTION_KEYS,
            "assertion payload keys do not match QAT registry-verify fields",
        )
        status, finish, raw = _http_json(
            actual_port,
            "POST",
            "/api/assertion/finish",
            {"assertion": assertion, "verify_with_qat": True},
        )
        _require(
            status == 200 and finish.get("ok") is True,
            f"assertion finish failed: {status} {raw}",
        )
        qat = finish.get("qat", {})
        _require(
            qat.get("attempted") is True and qat.get("ok") is True,
            f"qat registry-verify did not accept assertion: {json.dumps(qat, indent=2)}",
        )
        record = qat.get("record")
        _require(isinstance(record, dict), "qat stdout was not parsed as JSON record")
        _require(record.get("schema") == "qat-approval.registry-verified/1", "wrong qat record schema")
        _require(record.get("single_use_consumed") is True, "single-use id was not consumed")
        _require(record.get("sign_count") == 1, "sign count was not 1")
        _require(record.get("approver_role") == config.approver_role, "approver role mismatch")
        _require(
            Path(finish["assertion_path"]).is_file()
            and Path(qat["receipt_path"]).is_file(),
            "assertion.json or verification-record.json missing",
        )
        _require(
            json.loads(Path(finish["assertion_path"]).read_text(encoding="utf-8")) == assertion,
            "saved assertion.json differs from submitted assertion",
        )

        registry_after = json.loads((work_dir / "registry.json").read_text(encoding="utf-8"))
        _require(
            registry_after["credentials"][0]["last_sign_count"] == 1,
            "registry last_sign_count was not updated to 1",
        )

        # Server-side replay: pending intent was consumed.
        status, replay_body, _ = _http_json(
            actual_port,
            "POST",
            "/api/assertion/finish",
            {"assertion": assertion, "verify_with_qat": True},
        )
        _require(
            status == 409
            and replay_body.get("error", {}).get("code") == "assertion_intent_missing_or_replayed",
            f"server did not reject assertion replay with 409: {status} {replay_body}",
        )

        # Direct qat.exe replay against the updated registry: counter regression
        # is the first line of defense encountered by the real CLI.
        replay_command = _qat_registry_verify_command(
            qat_exe=qat_exe,
            work_dir=work_dir,
            config=config,
            receipt_path=None,
        )
        replay_completed = _run_command(replay_command)
        replay_output = (replay_completed.stdout + "\n" + replay_completed.stderr).strip()
        _require(
            replay_completed.returncode != 0
            and (
                "signature counter regression" in replay_output
                or "ticket_replayed" in replay_output
            ),
            f"qat.exe did not reject CLI replay: rc={replay_completed.returncode} output={replay_output}",
        )

        # Replay with a pre-assertion registry snapshot (same durable state-dir)
        # reaches the single-use claim and proves the marker itself rejects replay.
        single_use_command = _qat_registry_verify_command(
            qat_exe=qat_exe,
            work_dir=work_dir,
            config=config,
            receipt_path=None,
            registry_path=registry_before_assertion,
        )
        single_use_completed = _run_command(single_use_command)
        single_use_output = (single_use_completed.stdout + "\n" + single_use_completed.stderr).strip()
        _require(
            single_use_completed.returncode != 0 and "ticket_replayed" in single_use_output,
            f"qat.exe single-use marker did not reject replay: rc={single_use_completed.returncode} "
            f"output={single_use_output}",
        )

        summary = {
            "schema": "qat-webauthn-rp.demo-summary/1",
            "status": "experimental-prototype",
            "ok": True,
            "origin": config.origin,
            "work_dir": str(work_dir),
            "qat_exe": qat_exe,
            "checks": {
                "page_served_with_browser_webauthn_calls": True,
                "registration_options_es256_uv_required_resident_preferred": True,
                "registration_verified_rp_up_uv_and_cose_key": True,
                "attestation_marked_unsupported": True,
                "registry_entry_shape_matches_qat": True,
                "assertion_json_fields_match_qat": True,
                "qat_registry_verify_accepted": True,
                "single_use_consumed": True,
                "sign_count_persisted": True,
                "server_replay_rejected": True,
                "qat_cli_replay_rejected": True,
                "qat_single_use_marker_replay_rejected": True,
            },
            "approval_digest": context["approval_digest"],
            "single_use_id": context["single_use_id"],
            "credential_id_b64url": entry["credential_id_b64url"],
            "registration_evidence": evidence,
            "registry_after": registry_after,
            "assertion": assertion,
            "qat_verification_record": record,
            "qat_replay": {
                "command": replay_command,
                "exit_code": replay_completed.returncode,
                "rejected_as_replay": True,
                "output": replay_output,
            },
            "qat_single_use_replay": {
                "command": single_use_command,
                "registry_snapshot": str(registry_before_assertion),
                "exit_code": single_use_completed.returncode,
                "rejected_as_replay": True,
                "output": single_use_output,
            },
            "server_replay": {
                "status": status,
                "error": replay_body.get("error"),
            },
            "limitations": [
                "Experimental prototype; not WebAuthn conformance.",
                "Attestation statement signatures and trust chains are not verified.",
                "Synthetic authenticator used for this automated run; browser flow uses navigator.credentials.create/get.",
            ],
        }
        atomic_write_json(work_dir / "demo-summary.json", summary)
        return summary
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _http_get_text(port: int, path: str) -> tuple[int, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def _resolve_required_qat(explicit: str | None) -> str:
    qat_exe = resolve_qat_exe(explicit)
    if qat_exe is None:
        raise DemoError(
            "qat executable not found. Build it with `cargo build -p qat-cli --bin qat` "
            "or pass --qat-exe <path>."
        )
    return qat_exe


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser(
        "prepare",
        help="create a fresh QAT envelope + demo-context.json for the browser demo",
    )
    prepare.add_argument("--work-dir", default=str(DEFAULT_DATA_DIR))
    prepare.add_argument("--qat-exe", default=None)
    prepare.add_argument("--origin", default=f"http://localhost:{DEFAULT_PORT}")
    prepare.add_argument("--rp-id", default=None)
    prepare.add_argument("--audience", default=DEMO_AUDIENCE)

    run = subparsers.add_parser(
        "run",
        help="run the full synthetic HTTP -> qat.exe verification demo",
    )
    run.add_argument("--work-dir", default=str(DEFAULT_DATA_DIR))
    run.add_argument("--qat-exe", default=None)
    run.add_argument(
        "--port",
        type=int,
        default=0,
        help="fixed loopback port; default 0 chooses an ephemeral free port",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        qat_exe = _resolve_required_qat(args.qat_exe)
        if args.command == "prepare":
            context = prepare_workspace(
                Path(args.work_dir),
                qat_exe=qat_exe,
                origin=args.origin,
                rp_id=args.rp_id,
                audience=args.audience,
            )
            origin = context["origin"]
            parsed_origin = urlsplit(origin)
            port = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)
            work_dir = Path(args.work_dir).expanduser().resolve()
            print("Prepared experimental browser demo.")
            print(f"Work directory   : {work_dir}")
            print(f"Approval digest  : {context['approval_digest']}")
            print(f"Single-use id    : {context['single_use_id']}")
            print(f"Envelope expires : {context['expires_at_unix']}")
            print("Next commands:")
            print(
                f"  python rp_server.py --port {port} --origin {origin} "
                f"--data-dir \"{work_dir}\" --qat-exe \"{qat_exe}\""
            )
            print(f"  Open {origin} in a browser")
            return 0

        if not (0 <= args.port <= 65535):
            parser.error("--port must be 0..65535")
        summary = run_synthetic_demo(
            work_dir=Path(args.work_dir),
            qat_exe=qat_exe,
            port=args.port,
        )
        work_dir = Path(summary["work_dir"])
        print("QAT WebAuthn RP synthetic end-to-end demo: PASS")
        print(f"Origin                     : {summary['origin']}")
        print(f"Work directory             : {work_dir}")
        print(f"qat executable             : {summary['qat_exe']}")
        print(f"Approval digest            : {summary['approval_digest']}")
        print(f"Credential ID              : {summary['credential_id_b64url']}")
        print("Attestation verification   : unsupported (attestation_verified=false)")
        print(f"qat registry-verify        : accepted (sign_count={summary['qat_verification_record']['sign_count']})")
        print(
            f"Server replay              : rejected HTTP {summary['server_replay']['status']} "
            f"({summary['server_replay']['error']['code']})"
        )
        replay_reason = (
            "signature counter regression"
            if "signature counter regression" in summary["qat_replay"]["output"]
            else "ticket_replayed"
        )
        print(
            f"qat.exe updated-registry replay : rejected exit {summary['qat_replay']['exit_code']} "
            f"({replay_reason})"
        )
        print(
            f"qat.exe single-use marker replay: rejected exit "
            f"{summary['qat_single_use_replay']['exit_code']} (ticket_replayed)"
        )
        print(f"Summary                    : {work_dir / 'demo-summary.json'}")
        print(f"Assertion                  : {work_dir / 'assertion.json'}")
        print(f"Receipt                    : {work_dir / 'verification-record.json'}")
        return 0
    except DemoError as exc:
        print(f"DEMO FAILED: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - diagnostic path
        print(f"DEMO ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
