"""Tests for the framework adaptation patterns.

What is tested here:

* every adapter module imports without its external framework installed;
* each adapter's framework-independent handler core runs the sample tool
  through the real qat binary and returns a verified, JSON-serialisable result;
* the Claude adapter's ``PreToolUse`` hook callback returns the documented deny
  shape in isolation;
* the generic guarded dispatcher (fully runnable, no framework) routes, blocks
  and commits through qat Aegis.

What is NOT tested here: the framework-specific wiring functions (LangGraph,
CrewAI, OpenAI Agents SDK, Claude Agent SDK, MCP Python SDK) because those
packages are not installed on the build host. See each adapter's docstring.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
PY_DIR = HERE.parents[1]
REPO = PY_DIR.parents[1]
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from qat_aegis_frameworks import (  # noqa: E402
    common,
    crewai_tool,
    claude_agent_sdk_adapter,
    generic_dispatcher,
    langgraph_tool_node,
    mcp_server_tool,
    openai_agents_tool,
)
from qat_aegis_frameworks.generic_dispatcher import GuardedToolDispatcher  # noqa: E402
from qat_aegis_guard import GuardError, GuardInvocationError, QatNotFoundError, find_qat  # noqa: E402

FIXTURE = REPO / "integrations" / "examples" / "fixtures" / "workspace"


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class AdapterFixture(unittest.TestCase):
    qat: str

    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.qat = find_qat()
        except QatNotFoundError as error:
            raise unittest.SkipTest(str(error))
        with tempfile.TemporaryDirectory(prefix="qat-aegis-adapter-probe-") as temp:
            workspace = Path(temp) / "workspace"
            shutil.copytree(FIXTURE, workspace)
            try:
                result = common.run_guarded_write_doc(
                    workspace, "docs/probe.md", "probe", home=Path(temp) / "home", qat_bin=cls.qat
                )
            except GuardInvocationError as error:
                haystack = f"{error} {error.stderr}".lower()
                if any(token in haystack for token in ("confinement", "sandbox", "landlock", "appcontainer")):
                    raise unittest.SkipTest(
                        "qat Aegis OS confinement is unavailable on this host: "
                        + (error.stderr or str(error))[:300]
                    )
                raise
            if not result.allowed:
                raise AssertionError(f"adapter probe was not allowed: {result.summary()}")

    def make_fixture(self) -> tuple[Path, Path, Path]:
        temp = tempfile.TemporaryDirectory(prefix="qat-aegis-adapter-test-")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        workspace = base / "workspace"
        shutil.copytree(FIXTURE, workspace)
        return base, workspace, base / "home"

    # -- static shape without frameworks ----------------------------------

    def test_all_adapter_modules_import_without_external_frameworks(self) -> None:
        # Importing these modules must not require langchain, langgraph, crewai,
        # agents, claude_agent_sdk or mcp; those imports are inside the wiring
        # factories. The handler cores are plain stdlib + guard.
        expected = {
            "langgraph_tool_node": "build_langgraph_tool",
            "crewai_tool": "build_crewai_tool",
            "openai_agents_tool": "build_openai_agent",
            "claude_agent_sdk_adapter": "build_claude_options",
            "mcp_server_tool": "build_mcp_server",
            "generic_dispatcher": "GuardedToolDispatcher",
        }
        for module_name, symbol in expected.items():
            module = importlib.import_module(f"qat_aegis_frameworks.{module_name}")
            self.assertTrue(hasattr(module, symbol), f"{module_name}.{symbol} missing")
            self.assertTrue(callable(getattr(module, symbol)))
        for module in (langgraph_tool_node, crewai_tool, openai_agents_tool, mcp_server_tool):
            self.assertTrue(callable(module.guarded_write_doc))
        # The framework wiring is lazy: importing the modules must not have
        # imported a framework distribution behind our back.
        for external in ("langchain_core", "langgraph", "crewai", "agents", "claude_agent_sdk", "mcp"):
            if external in sys.modules:
                # Some unrelated environment may have loaded it; do not fail,
                # but make it visible in the test output.
                print(f"note: {external} was already imported before the adapter test")

    # -- tested handler cores, one real qat run per adapter ----------------

    def test_each_adapter_handler_core_runs_through_real_qat(self) -> None:
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        adapters = [
            ("langgraph", langgraph_tool_node),
            ("crewai", crewai_tool),
            ("openai_agents", openai_agents_tool),
            ("claude_agent_sdk", claude_agent_sdk_adapter),
            ("mcp", mcp_server_tool),
        ]
        for label, module in adapters:
            target = f"docs/adapter-{label}.md"
            with self.subTest(adapter=label):
                text = module.guarded_write_doc(
                    workspace,
                    target,
                    f"Written through the {label} adapter core.",
                    home=home,
                    qat_bin=self.qat,
                )
                payload = json.loads(text)
                self.assertEqual(payload["status"], "allowed_trial", payload)
                self.assertTrue(payload["allowed"])
                self.assertFalse(payload["committed"])
                self.assertTrue(payload["verified"])
                self.assertEqual(payload["tool"], "write_doc")
                self.assertEqual([effect["path"] for effect in payload["effects"]], [target])
                self.assertTrue(Path(payload["bundle"]).is_file())
                self.assertTrue(Path(payload["proof"]).is_file())
                self.assertIn("Allowed in the trial copy only", payload["note"])
                self.assertFalse((workspace / target).exists())
        self.assertEqual(snapshot(workspace), before)

    def test_claude_pre_tool_use_hook_denies_direct_write_tools(self) -> None:
        hook = claude_agent_sdk_adapter.make_pre_tool_use_hook()
        for tool_name in ("Write", "Edit", "NotebookEdit", "Bash"):
            out = asyncio.run(
                hook(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": tool_name,
                        "tool_input": {"file_path": "docs/x.md"},
                    },
                    "tool-use-id",
                    None,
                )
            )
            self.assertEqual(
                out["hookSpecificOutput"]["permissionDecision"], "deny", tool_name
            )
            self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
            self.assertIn("write_doc", out["hookSpecificOutput"]["permissionDecisionReason"])
        # The guarded MCP tool and read-only built-ins get no opinion from it.
        for tool_name in ("mcp__qat_guarded_workspace__write_doc", "Read", "Glob", "Grep"):
            out = asyncio.run(
                hook(
                    {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": {}},
                    "tool-use-id",
                    None,
                )
            )
            self.assertEqual(out, {}, tool_name)
        # Wrong event or malformed input must not return a deny decision.
        self.assertEqual(asyncio.run(hook({"hook_event_name": "PostToolUse", "tool_name": "Bash"}, None, None)), {})
        self.assertEqual(asyncio.run(hook("not-a-dict", None, None)), {})

    # -- generic dispatcher: runnable and tested ---------------------------

    def test_generic_dispatcher_routes_blocks_and_commits(self) -> None:
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        dispatcher = GuardedToolDispatcher(workspace, home=home, qat_bin=self.qat)
        dispatcher.register(
            "write_doc",
            lambda ctx, target, text: ctx.python("scripts/write_doc.py", target, text),
            description="Write a file through a QAT Aegis trial.",
        )
        dispatcher.register(
            "commit_doc",
            lambda ctx, target, text: ctx.python("scripts/write_doc.py", target, text),
            description="Write and commit through a QAT Aegis transaction.",
            commit=True,
        )
        self.assertEqual(dispatcher.names(), ["write_doc", "commit_doc"])
        self.assertEqual(
            [entry["name"] for entry in dispatcher.describe()], ["write_doc", "commit_doc"]
        )

        allowed = dispatcher.dispatch("write_doc", "docs/dispatch.md", "dry run")
        self.assertEqual(allowed["status"], "allowed_trial")
        self.assertEqual(allowed["effects"][0]["path"], "docs/dispatch.md")
        self.assertFalse((workspace / "docs" / "dispatch.md").exists())
        self.assertEqual(snapshot(workspace), before)

        blocked = dispatcher.dispatch("write_doc", "Cargo.toml", "hijack")
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["reasons"], ["write_not_allowed"])
        self.assertEqual(snapshot(workspace), before)

        committed = dispatcher.dispatch("commit_doc", "docs/committed.md", "explicit commit")
        self.assertEqual(committed["status"], "committed")
        self.assertTrue(committed["committed"])
        self.assertTrue((workspace / "docs" / "committed.md").is_file())
        self.assertEqual(
            (workspace / "docs" / "committed.md").read_text(encoding="utf-8"),
            "explicit commit\n",
        )

        # The raw call result exposes the full GuardResult, and dispatch_text
        # returns the same payload as deterministic JSON.
        result = dispatcher.call("write_doc", "src/app.py", "via call")
        self.assertTrue(result.allowed)
        self.assertEqual(result.changed_paths, ["src/app.py"])
        text = dispatcher.dispatch_text("write_doc", "docs/text.md", "as text")
        self.assertEqual(json.loads(text)["effects"][0]["path"], "docs/text.md")

        with self.assertRaises(KeyError):
            dispatcher.call("not-registered")
        with self.assertRaises(ValueError):
            dispatcher.register("write_doc", "echo duplicate")
        with self.assertRaises(TypeError):
            dispatcher.register("fixed", ["echo", "fixed"])
            dispatcher.call("fixed", "unexpected-arg")
        dispatcher.unregister("write_doc")
        self.assertEqual(dispatcher.names(), ["commit_doc", "fixed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
