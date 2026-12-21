"""QB-CORE contract tests: doctor, scope, ledger, time travel, proof and QUIC.

These are real process-level checks against the built QAT binary. They are
deterministic, offline, loopback-only and use a temporary QAT_HOME.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from qat_bench import QatRunner


def _mint_localhost(qat: QatRunner) -> dict:
    token = qat.json(
        [
            "scope",
            "mint",
            "--cidr",
            "127.0.0.1/32",
            "--domain",
            "localhost",
            "--operation",
            "recon",
            "--ttl",
            "1h",
            "--json",
        ]
    )
    assert token["id"]
    assert token["grants"]["domains"] == ["localhost"]
    return token


def _append(qat: QatRunner, kind: str, label: str, evidence: str = "observed", **attrs: str) -> dict:
    args = ["ledger", "append", "--kind", kind, "--label", label, "--evidence", evidence, "--json"]
    for key, value in attrs.items():
        args += ["--attribute", f"{key}={value}"]
    return qat.json(args)


def test_doctor_reports_toolchain_and_unverified_linux(qat: QatRunner) -> None:
    report = qat.json(["doctor", "--json"])
    assert report["ok"] is True
    assert report["component"] == "qat-doctor"
    assert report["toolchain"]["rustc"]
    assert report["toolchain"]["wasm32_wasip2"] is True
    assert report["runtime"]["ledger_valid"] is True
    assert report["runtime"]["route_label"].startswith("local:")
    assert "intel_arc_igpu" in report["hardware"]
    assert report["wsl2"]["state"] in {"available", "unavailable"}
    if report["wsl2"]["state"] == "unavailable":
        assert report["linux_ring0"]["status"] == "UNVERIFIED"
        assert "not installed" in report["linux_ring0"]["reason"].lower()


def test_default_deny_mint_allow_outside_and_revoke(qat: QatRunner) -> None:
    before = qat.json(
        ["scope", "check", "--operation", "recon", "--target", "domain:localhost", "--json"]
    )
    assert before["allowed"] is False
    assert before["denied"]["reason"]

    token = _mint_localhost(qat)
    allowed = qat.json(
        ["scope", "check", "--operation", "recon", "--target", "domain:localhost", "--json"]
    )
    assert allowed["allowed"] is True
    assert allowed["authorization"]["token_id"] == token["id"]

    outside = qat.json(
        ["scope", "check", "--operation", "recon", "--target", "example.invalid", "--json"]
    )
    assert outside["allowed"] is False

    wrong_operation = qat.json(
        ["scope", "check", "--operation", "fuzz", "--target", "domain:localhost", "--json"]
    )
    assert wrong_operation["allowed"] is False

    revoked = qat.json(["scope", "revoke", token["id"]])
    assert revoked["removed"] is True
    after = qat.json(
        ["scope", "check", "--operation", "recon", "--target", "domain:localhost", "--json"]
    )
    assert after["allowed"] is False


def test_ledger_append_verify_replay_prefix_and_proof(qat: QatRunner) -> None:
    first = _append(qat, "host", "bench host", os="windows", score="42")
    second = _append(qat, "service", "bench loopback service", port="8080")
    third = _append(qat, "vulnerability", "inferred bench finding", evidence="inferred")

    verify = qat.json(["ledger", "verify", "--json"])
    assert verify["valid"] is True
    assert verify["records"] == 3
    assert verify["head"] == third["id"]

    head = qat.json(["replay", "--json"])
    assert set(head["nodes"]) == {first["id"], second["id"], third["id"]}
    assert head["head"] == third["id"]

    historical = qat.json(["replay", first["id"][:12], "--json"])
    assert set(historical["nodes"]) == {first["id"]}
    assert historical["head"] == first["id"]

    proof_path = qat.home / "proofs" / "manual-proof.qat-proof"
    qat.run(["replay", second["id"], "--proof", str(proof_path)])
    assert proof_path.is_file()

    # Portability: verification does not need the ledger, key or QAT_HOME.
    portable = qat.home.parent / "portable.qat-proof"
    portable.write_bytes(proof_path.read_bytes())
    other_home = qat.home.parent / "unrelated-home"
    other = QatRunner(binary=qat.binary, home=other_home)
    key_doc = json.loads((qat.home / "keys" / "ledger.ed25519").read_text(encoding="utf-8"))
    pinned_key = key_doc["public_key"]
    unpinned = other.run(["proof", "verify", str(portable)], expect=2)
    unpinned_report = json.loads(unpinned.stdout)
    assert unpinned_report["ok"] is False
    assert unpinned_report["self_consistent"] is True
    assert unpinned_report["identity_verified"] is False
    assert unpinned_report["trust"] == "unpinned"
    verified = other.json(["proof", "verify", str(portable), "--public-key", pinned_key])
    assert verified["ok"] is True
    assert verified["identity_verified"] is True
    assert verified["trust"] == "pinned"
    assert verified["records"] == 2

    raw = json.loads(portable.read_text(encoding="utf-8"))
    raw["snapshot"]["nodes"][first["id"]]["label"] = "tampered label"
    tampered = qat.home.parent / "tampered.qat-proof"
    tampered.write_text(json.dumps(raw), encoding="utf-8")
    failed = qat.json(["proof", "verify", str(tampered), "--public-key", pinned_key], expect=1)
    assert failed["ok"] is False
    assert "verification failed" in failed["error"] or "digest" in failed["error"]


def test_ledger_verify_detects_sqlite_signature_tamper(qat: QatRunner) -> None:
    _append(qat, "host", "integrity host")
    _append(qat, "service", "integrity service", port="9000")
    db_path = qat.home / "ledger.db"
    assert db_path.is_file()
    connection = sqlite3.connect(db_path)
    try:
        signature = connection.execute(
            "SELECT signature FROM records WHERE sequence = 2"
        ).fetchone()[0]
        replacement = ("0" if signature[0] != "0" else "1") + signature[1:]
        connection.execute(
            "UPDATE records SET signature = ? WHERE sequence = 2", (replacement,)
        )
        connection.commit()
    finally:
        connection.close()

    failed = qat.json(["ledger", "verify", "--json"], expect=1)
    assert failed["valid"] is False
    assert any("2" in issue or "sequence" in issue for issue in failed["issues"])


def test_quic_mesh_join_uses_mutual_tls_and_echoes(qat: QatRunner) -> None:
    server = qat.start(["mesh", "serve", "--bind", "127.0.0.1:0", "--once", "1"])
    try:
        assert server.stdout is not None
        banner = server.stdout.readline().strip()
        assert banner.startswith("QAT mesh listener:"), banner
        address = banner.split(":", 1)[1].strip()
        assert address.startswith("127.0.0.1:")

        reply = qat.json(
            ["mesh", "join", address, "--message", "qat-bench-hello"]
        )
        assert reply["ok"] is True
        assert reply["peer"] == address
        assert reply["reply"]["event"] == "mesh.joined"
        assert reply["reply"]["echo"]["message"] == "qat-bench-hello"
        # ALPN is qat-mesh/1 and is rendered by the CLI as a JSON array of bytes.
        alpn_bytes = reply["alpn"]
        assert bytes(alpn_bytes) == b"qat-mesh/1"
        server.wait(timeout=15)
        assert server.returncode == 0
    finally:
        if server.poll() is None:
            server.kill()


def test_unknown_command_fails_cleanly(qat: QatRunner) -> None:
    completed = qat.run(["definitely-not-a-command"], expect=2)
    assert "unrecognized subcommand" in completed.stderr.lower()


def test_scope_mint_roundtrips_ttl_and_rejects_bad_ttl(qat: QatRunner) -> None:
    bad = qat.run(
        ["scope", "mint", "--domain", "localhost", "--ttl", "forever"],
        expect=1,
    )
    assert "ttl" in (bad.stderr + bad.stdout).lower()
    good = qat.run(["scope", "mint", "--domain", "localhost", "--ttl", "15m"])
    assert "capability minted" in good.stdout
