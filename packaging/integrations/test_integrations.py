#!/usr/bin/env python3
"""Stdlib-only tests for the QAT integration adapters.

Run from anywhere with::

    python packaging/integrations/test_integrations.py

No pytest, LangChain, OpenAI Agents SDK, or CrewAI is required.
A fake qat executable supplies deterministic ``brain decide`` decisions.
The signed-proof test runs only when ``QAT_BIN`` or a built ``qat`` binary is present.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import crewai_qat  # noqa: E402
import langgraph_qat  # noqa: E402
import openai_agents_qat  # noqa: E402
import qat_proof  # noqa: E402


FAKE_QAT = """\
import json
import os
import sys

args = sys.argv[1:]
request = None
if "decide" in args:
    request = json.loads(sys.stdin.read())
capture = os.environ.get("FAKE_QAT_CAPTURE")
if capture:
    with open(capture, "a", encoding="utf-8") as handle:
        print(json.dumps({"args": args, "request": request}), file=handle)
mode = os.environ.get("FAKE_QAT_MODE", "allow")
if mode == "allow":
    print(json.dumps({"tier": "T0", "verdict": "allow", "reasons": ["in scope"], "decision_hash": "sha256:allow", "policy_version": "t0-test"}))
    sys.exit(0)
if mode == "review":
    print(json.dumps({"tier": "T0", "verdict": "review", "reasons": ["needs review"], "decision_hash": "sha256:review", "policy_version": "t0-test"}))
    sys.exit(0)
if mode == "deny":
    print(json.dumps({"tier": "T0", "verdict": "deny", "reasons": ["out of scope"], "decision_hash": "sha256:deny", "policy_version": "t0-test"}))
    sys.exit(3)
print("not json")
sys.exit(1)
"""


def _write_fake_qat(directory: Path) -> Path:
    path = directory / "fake_qat.py"
    path.write_text(FAKE_QAT, encoding="utf-8")
    return path


def _read_jsonl(path: Path):
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _fake_guard_options(fake: Path, events: Path):
    return {
        "action": "recon",
        "target": "127.0.0.1",
        "scope": {"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]},
        "qat_cmd": [sys.executable, str(fake)],
        "events_file": events,
    }


def test_langgraph_callback_jsonl_and_payload_opt_in():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        events = tmp / "events.jsonl"
        env = {
            "QAT_EVENTS_FILE": str(events),
            "QAT_EVENTS_INCLUDE_PAYLOADS": "1",
            "QAT_MIRROR_LEDGER": "0",
        }
        with patch.dict(os.environ, env, clear=False):
            handler = langgraph_qat.QatFlightCallbackHandler()
            assert handler.events_file == events
            assert isinstance(handler, langgraph_qat.BaseCallbackHandler)
            assert handler.mirror_ledger is False
            handler.on_tool_start(
                {"name": "search_docs"},
                '{"query": "pdf"}',
                run_id="run-1",
                parent_run_id="parent-1",
            )
            handler.on_tool_end("found 3 results", run_id="run-1", parent_run_id="parent-1")

        rows = _read_jsonl(events)
        assert len(rows) == 2, rows
        start, end = rows
        assert start["event"] == "tool_start" and start["adapter"] == "langgraph_qat"
        assert start["tool"] == "search_docs"
        assert start["run_id"] == "run-1" and start["parent_run_id"] == "parent-1"
        assert start["input_sha256"] == hashlib.sha256(b'{"query": "pdf"}').hexdigest()
        assert start["input_bytes"] == len(b'{"query": "pdf"}')
        assert start["input_preview"] == '{"query": "pdf"}'
        assert end["event"] == "tool_end" and end["tool"] == "search_docs"
        assert end["start_event_id"] == start["event_id"]
        assert isinstance(end["duration_ms"], (int, float)) and end["duration_ms"] >= 0
        assert end["output_sha256"] == hashlib.sha256(b"found 3 results").hexdigest()
        assert end["output_preview"] == "found 3 results"
        assert handler.mirror_errors == []


def test_langgraph_digest_only_and_optional_ledger_mirror():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        events = tmp / "events.jsonl"
        capture = tmp / "mirror.jsonl"
        fake = _write_fake_qat(tmp)
        env = {"FAKE_QAT_CAPTURE": str(capture), "FAKE_QAT_MODE": "allow"}
        with patch.dict(os.environ, env, clear=False):
            handler = langgraph_qat.QatFlightCallbackHandler(
                events_file=events,
                include_payloads=False,
                mirror_ledger=True,
                qat_cmd=[sys.executable, str(fake)],
            )
            handler.on_tool_start({"name": "shell"}, "secret input", run_id="r2")
            handler.on_tool_end("secret output", run_id="r2")

        rows = _read_jsonl(events)
        assert len(rows) == 2
        assert "input_preview" not in rows[0] and "input_sha256" in rows[0]
        assert "output_preview" not in rows[1] and "output_sha256" in rows[1]
        assert handler.mirror_errors == [], handler.mirror_errors

        mirrored = _read_jsonl(capture)
        assert len(mirrored) == 2, mirrored
        assert mirrored[0]["args"][:5] == ["ledger", "append", "--kind", "skill-artifact", "--label"]
        assert "tool:shell" in mirrored[0]["args"]
        assert "event=tool_start" in mirrored[0]["args"]
        assert "event=tool_end" in mirrored[1]["args"]
        assert mirrored[0]["request"] is None


def test_openai_guard_allow_with_with_qat_guard():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        fake = _write_fake_qat(tmp)
        events = tmp / "guard.jsonl"
        capture = tmp / "brain.jsonl"
        calls = []

        @openai_agents_qat.with_qat_guard(**_fake_guard_options(fake, events))
        def lookup_host(host: str) -> str:
            calls.append(host)
            return "ok:" + host

        with patch.dict(
            os.environ,
            {"FAKE_QAT_CAPTURE": str(capture), "FAKE_QAT_MODE": "allow"},
            clear=False,
        ):
            assert lookup_host("127.0.0.1") == "ok:127.0.0.1"

        assert calls == ["127.0.0.1"]
        rows = _read_jsonl(events)
        assert len(rows) == 1
        assert rows[0]["event"] == "policy_decision"
        assert rows[0]["allowed"] is True and rows[0]["verdict"] == "allow"
        assert rows[0]["tool"] == "lookup_host"
        assert rows[0]["decision_hash"] == "sha256:allow"

        requests = _read_jsonl(capture)
        assert len(requests) == 1
        assert requests[0]["args"] == ["brain", "decide", "--input", "-"]
        req = requests[0]["request"]
        assert req["action"] == "recon" and req["target"] == "127.0.0.1"
        assert req["scope"] == _fake_guard_options(fake, events)["scope"]
        assert req["evidence"] == "observed" and req["risk"] == "low"
        assert req["attributes"]["adapter"] == "openai_agents_qat"
        assert req["attributes"]["tool"] == "lookup_host"
        assert lookup_host.__name__ == "lookup_host"


def test_openai_guard_deny_review_and_qatguard_decorator():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        fake = _write_fake_qat(tmp)
        deny_events = tmp / "deny.jsonl"
        review_events = tmp / "review.jsonl"
        calls = []

        @openai_agents_qat.QatGuard(
            action="recon",
            target="10.0.0.9",
            scope={"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]},
            qat_cmd=[sys.executable, str(fake)],
            events_file=deny_events,
        )
        def out_of_scope(host: str) -> str:
            calls.append(host)
            return "should not run"

        with patch.dict(os.environ, {"FAKE_QAT_MODE": "deny"}, clear=False):
            try:
                out_of_scope("10.0.0.9")
                raise AssertionError("deny should have raised QatPolicyDenied")
            except openai_agents_qat.QatPolicyDenied as exc:
                assert exc.verdict == "deny"
                assert exc.decision["decision_hash"] == "sha256:deny"
                assert "out of scope" in str(exc)
        assert calls == []
        deny_rows = _read_jsonl(deny_events)
        assert deny_rows[0]["allowed"] is False and deny_rows[0]["verdict"] == "deny"

        def plain_tool() -> str:
            calls.append("plain")
            return "should not run"

        guarded_plain = openai_agents_qat.with_qat_guard(
            plain_tool, **_fake_guard_options(fake, review_events)
        )
        with patch.dict(os.environ, {"FAKE_QAT_MODE": "review"}, clear=False):
            try:
                guarded_plain()
                raise AssertionError("review should be held by default")
            except openai_agents_qat.QatPolicyDenied as exc:
                assert exc.verdict == "review"
        assert calls == []
        assert _read_jsonl(review_events)[0]["allowed"] is False


def test_openai_guard_request_factory_and_missing_binary():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        fake = _write_fake_qat(tmp)
        events = tmp / "dynamic.jsonl"

        def make_request(host: str):
            return {
                "action": "read",
                "target": host,
                "scope": {"allowed_operations": ["read"], "allowed_cidrs": ["127.0.0.1/32"]},
            }

        @openai_agents_qat.with_qat_guard(
            request_factory=make_request,
            qat_cmd=[sys.executable, str(fake)],
            events_file=events,
        )
        def dynamic_tool(host: str) -> str:
            return "dynamic:" + host

        with patch.dict(os.environ, {"FAKE_QAT_MODE": "allow"}, clear=False):
            assert dynamic_tool("127.0.0.1") == "dynamic:127.0.0.1"
        assert _read_jsonl(events)[0]["action"] == "read"

        called = []

        @openai_agents_qat.with_qat_guard(
            action="recon",
            target="127.0.0.1",
            scope={"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]},
            qat_cmd=[str(tmp / "missing-qat-binary")],
            events_file=tmp / "missing.jsonl",
        )
        def blocked_tool() -> str:
            called.append(True)
            return "should not run"

        try:
            blocked_tool()
            raise AssertionError("a missing qat binary must fail closed")
        except openai_agents_qat.QatGuardError as exc:
            assert "not found" in str(exc).lower() or "could not run" in str(exc).lower()
        assert called == []


def test_crewai_callback_and_existing_callback_decorator():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        events = tmp / "crew.jsonl"
        callback = crewai_qat.QatCrewCallback(events_file=events, include_payloads=False)
        callback.step({"tool": "search", "log": "running"})
        callback.task("task done")
        callback("bare step")

        rows = _read_jsonl(events)
        assert [row["event"] for row in rows] == ["crew_step", "crew_task", "crew_step"]
        assert rows[0]["tool"] == "search" and rows[0]["callback"] == "step"
        assert rows[1]["payload_sha256"] == hashlib.sha256(b"task done").hexdigest()
        assert rows[2]["callback"] == "step"
        assert all("payload_preview" not in row for row in rows)
        assert all(len(row["payload_sha256"]) == 64 for row in rows)

        decorated_events = tmp / "decorated.jsonl"
        seen = []

        @crewai_qat.with_qat_crew_callback(kind="task", events_file=decorated_events)
        def existing_task_callback(output):
            seen.append(output)
            return "kept:" + output

        assert existing_task_callback("x") == "kept:x"
        assert seen == ["x"]
        decorated_rows = _read_jsonl(decorated_events)
        assert len(decorated_rows) == 1
        assert decorated_rows[0]["event"] == "crew_task"
        assert decorated_rows[0]["payload_sha256"] == hashlib.sha256(b"x").hexdigest()


def _real_qat():
    env = os.environ.get("QAT_BIN")
    if env and Path(env).is_file():
        return Path(env)
    root = HERE.parents[1]
    for candidate in (root / "target" / "debug" / "qat", root / "target" / "release" / "qat"):
        if candidate.is_file():
            return candidate
    return None


def test_openai_decorator_keeps_proof_out():
    proof = Path("/tmp/qat-decorator-proof.qat-proof")

    @openai_agents_qat.QatGuard(proof_out=proof, qat_cmd=["qat"])
    def lookup() -> str:
        return "ok"

    assert lookup.proof_out == proof


def test_adapters_write_signed_records_and_a_verifying_proof():
    qat = _real_qat()
    if qat is None:
        print("SKIP test_adapters_write_signed_records_and_a_verifying_proof: no qat binary")
        return
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        home = tmp / "qat-home"
        home.mkdir()
        proof = tmp / "session.qat-proof"
        with patch.dict(os.environ, {"QAT_HOME": str(home), "QAT_BIN": str(qat)}, clear=False):
            handler = langgraph_qat.QatFlightCallbackHandler(
                events_file=tmp / "lg.jsonl",
                qat_cmd=str(qat),
                proof_out=proof,
            )
            handler.on_tool_start({"name": "read_file"}, "notes.txt", run_id="run-1")
            handler.on_tool_end("hello", run_id="run-1")
            report = handler.seal()
            assert report["ok"] is True
            assert proof.is_file()

            hooks = openai_agents_qat.QatRunHooks(proof_out=tmp / "openai.qat-proof", qat_cmd=str(qat))
            context = type("Ctx", (), {"tool_name": "lookup_host"})()
            tool = type("Tool", (), {"name": "lookup_host"})()
            hooks.record_tool_start(context, None, tool)
            hooks.record_tool_end(context, None, tool, "ok")
            openai_report = hooks.seal()
            assert openai_report["ok"] is True

            crew = crewai_qat.QatCrewCallback(
                events_file=tmp / "crew-proof.jsonl",
                proof_out=tmp / "crew.qat-proof",
                qat_cmd=str(qat),
            )
            crew.pre_tool(type("Hook", (), {"tool_name": "search"})())
            crew.post_tool(type("Hook", (), {"tool_name": "search"})())
            crew_report = crew.seal()
            assert crew_report["ok"] is True
            assert (tmp / "crew.qat-proof").is_file()

        missing = langgraph_qat.QatFlightCallbackHandler(
            events_file=tmp / "missing.jsonl",
            qat_cmd=str(tmp / "no-such-qat"),
            proof_out=tmp / "missing.qat-proof",
        )
        try:
            missing.on_tool_start({"name": "read_file"}, "x", run_id="run-2")
            raise AssertionError("a missing qat binary must fail the signed record")
        except qat_proof.QatProofError:
            pass


TESTS = [
    test_langgraph_callback_jsonl_and_payload_opt_in,
    test_langgraph_digest_only_and_optional_ledger_mirror,
    test_openai_guard_allow_with_with_qat_guard,
    test_openai_guard_deny_review_and_qatguard_decorator,
    test_openai_guard_request_factory_and_missing_binary,
    test_crewai_callback_and_existing_callback_decorator,
    test_openai_decorator_keeps_proof_out,
    test_adapters_write_signed_records_and_a_verifying_proof,
]


def main() -> None:
    for test in TESTS:
        test()
        print("PASS", test.__name__)
    print(f"OK: {len(TESTS)} integration tests passed")


if __name__ == "__main__":
    main()
