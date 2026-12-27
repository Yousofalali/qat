"""Real-binary tests for QAT's Claude Code evidence plugin.

Run from the repository root:

    python -m unittest discover -s integrations/claude-code/tests -v

The tests invoke the real hook script (``scripts/qat_evidence.py``) through
stdin/stdout exactly as Claude Code does, against the real ``qat`` CLI in a
throwaway ``QAT_HOME``. They never touch the real ``~/.qat``. ``QAT_BIN`` may be
set to a qat binary; otherwise the repository's ``target/debug`` binary is used when present,
then ``qat`` on PATH. Tests that need the binary skip when it is missing.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "qat_evidence.py"
HOOKS_JSON = REPO / "hooks" / "hooks.json"
PLUGIN_JSON = REPO / ".claude-plugin" / "plugin.json"
MARKETPLACE_JSON = REPO / ".claude-plugin" / "marketplace.json"
SKILL_ROOT = REPO / "skills" / "qat-evidence" / "SKILL.md"
EVIDENCE_DOC = REPO / "docs" / "CLAUDE_CODE_EVIDENCE_PLUGIN.md"
DEFAULT_BUILD_QAT = REPO / "target" / "debug" / ("qat.exe" if os.name == "nt" else "qat")


def find_qat() -> str | None:
    configured = os.environ.get("QAT_BIN", "").strip()
    if configured:
        return configured if Path(configured).exists() else None
    if DEFAULT_BUILD_QAT.exists():
        return str(DEFAULT_BUILD_QAT)
    found = shutil.which("qat")
    return found


QAT_BIN = find_qat()


def canon(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(value) -> str:
    return sha256_text(canon(value))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class EvidenceTestBase(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qat-claude-evidence-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.qat_home = self.root / "qat-home"
        self.qat_home.mkdir()
        self.offline_home = self.root / "offline-home"
        self.offline_home.mkdir()
        self.copies = self.root / "copies"
        self.copies.mkdir()
        self.session_id = "sess-test"
        self.env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("QAT_HOME", "QAT_BIN", "QAT_CLAUDE_POLICY", "QAT_CLAUDE_TIMEOUT")
        }
        self.env["QAT_HOME"] = str(self.qat_home)
        self.env["QAT_BIN"] = QAT_BIN or "qat"
        self.state_dir = self.qat_home / "claude-evidence"
        self.state_path = self.state_dir / f"{self.session_id}.json"
        self.proof_path = self.state_dir / f"{self.session_id}.qat-proof"
        self.status_path = self.state_dir / f"{self.session_id}.proof-status.json"

    # -- payload / process helpers ------------------------------------------------

    def run_hook(self, payload, env=None, session_id=None):
        environment = dict(self.env)
        if env:
            environment.update(env)
        body = dict(payload)
        if session_id is not None:
            body["session_id"] = session_id
        process = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=json.dumps(body),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(self.workspace),
            env=environment,
            timeout=180,
        )
        return process

    def hook(self, event, env=None, session_id=None, **fields):
        payload = {
            "hook_event_name": event,
            "session_id": self.session_id,
            "cwd": str(self.workspace),
        }
        payload.update(fields)
        return self.run_hook(payload, env=env, session_id=session_id)

    def start(self, env=None, session_id=None, **extra):
        return self.hook(
            "SessionStart",
            source="startup",
            model="claude-test",
            env=env,
            session_id=session_id,
            **extra,
        )

    def pre(self, tool, tool_input, tool_use_id, env=None, session_id=None, **extra):
        return self.hook(
            "PreToolUse",
            env=env,
            session_id=session_id,
            tool_name=tool,
            tool_input=tool_input,
            tool_use_id=tool_use_id,
            permission_mode="default",
            **extra,
        )

    def post(self, tool, tool_input, tool_response, tool_use_id, env=None, session_id=None, **extra):
        return self.hook(
            "PostToolUse",
            env=env,
            session_id=session_id,
            tool_name=tool,
            tool_input=tool_input,
            tool_response=tool_response,
            tool_use_id=tool_use_id,
            **extra,
        )

    def failure(self, tool, tool_input, error, tool_use_id, is_interrupt=False, env=None, session_id=None, **extra):
        return self.hook(
            "PostToolUseFailure",
            env=env,
            session_id=session_id,
            tool_name=tool,
            tool_input=tool_input,
            error=error,
            is_interrupt=is_interrupt,
            tool_use_id=tool_use_id,
            **extra,
        )

    def end(self, reason="exit", env=None, session_id=None):
        return self.hook("SessionEnd", reason=reason, env=env, session_id=session_id)

    # -- assertions ------------------------------------------------------------

    def assert_ok_silent(self, process, label=""):
        self.assertEqual(process.returncode, 0, f"{label}: exit code; stderr={process.stderr}")
        self.assertEqual(
            process.stdout.strip(),
            "",
            f"{label}: hooks must not write stdout unless denying; stdout={process.stdout!r}",
        )

    def assert_denied(self, process, label=""):
        self.assertEqual(process.returncode, 0, f"{label}: exit code; stderr={process.stderr}")
        try:
            output = json.loads(process.stdout)
        except json.JSONDecodeError:
            self.fail(f"{label}: stdout is not JSON: {process.stdout!r}; stderr={process.stderr}")
        self.assertEqual(set(output), {"hookSpecificOutput"}, f"{label}: unexpected output keys")
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PreToolUse")
        self.assertEqual(specific["permissionDecision"], "deny")
        self.assertIsInstance(specific["permissionDecisionReason"], str)
        self.assertTrue(specific["permissionDecisionReason"].strip())
        return specific["permissionDecisionReason"]

    # -- file / policy helpers -------------------------------------------------

    def write_file(self, relative: str, content: str) -> Path:
        path = self.workspace / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="")
        return path

    def write_policy(self, policy, filename: str | None = None) -> Path:
        if filename is None:
            path = self.workspace / ".qat" / "claude-evidence-policy.json"
        else:
            path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        text = policy if isinstance(policy, str) else json.dumps(policy)
        path.write_text(text, encoding="utf-8")
        return path

    def state(self, session_id=None) -> dict:
        sid = session_id or self.session_id
        return json.loads((self.state_dir / f"{sid}.json").read_text(encoding="utf-8"))

    def proof(self, session_id=None) -> dict:
        sid = session_id or self.session_id
        return json.loads((self.state_dir / f"{sid}.qat-proof").read_text(encoding="utf-8"))

    def status(self, session_id=None) -> dict:
        sid = session_id or self.session_id
        return json.loads((self.state_dir / f"{sid}.proof-status.json").read_text(encoding="utf-8"))

    def proof_nodes(self, session_id=None) -> list[dict]:
        proof = self.proof(session_id)
        return [
            record["node"]
            for record in proof["snapshot"]["records"]
            if record.get("record_type") == "node"
        ]

    def find_node(self, session_id=None, **match) -> dict:
        for node in self.proof_nodes(session_id):
            attrs = node.get("attributes", {})
            if all(attrs.get(key) == value for key, value in match.items()):
                return node
        self.fail(f"no proof node matching {match}")

    def run_qat(self, args, qat_home=None):
        environment = dict(self.env)
        environment["QAT_HOME"] = str(qat_home or self.qat_home)
        return subprocess.run(
            [QAT_BIN] + args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(self.workspace),
            env=environment,
            timeout=120,
        )

    def evidence_files(self) -> list[Path]:
        files = []
        for base in (self.qat_home, self.offline_home, self.copies):
            if base.exists():
                files.extend(path for path in base.rglob("*") if path.is_file())
        return files

    def assert_secrets_absent(self, secrets) -> None:
        for path in self.evidence_files():
            data = path.read_bytes()
            for secret in secrets:
                self.assertNotIn(
                    secret.encode("utf-8"),
                    data,
                    f"raw secret {secret!r} leaked into {path.relative_to(self.root)}",
                )


# ---------------------------------------------------------------------------
# manifest / docs checks (no qat binary needed)
# ---------------------------------------------------------------------------


class ManifestTest(EvidenceTestBase):
    def test_hooks_manifest_uses_exec_form_and_covers_all_events(self):
        manifest = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
        hooks = manifest["hooks"]
        expected = {
            "SessionStart",
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionEnd",
        }
        self.assertEqual(set(hooks), expected)
        for event in expected:
            entries = hooks[event]
            self.assertEqual(len(entries), 1, event)
            entry = entries[0]
            # Empty matcher matches every tool/source; "*" alone is not a valid regex.
            self.assertEqual(entry["matcher"], "", event)
            handlers = entry["hooks"]
            self.assertEqual(len(handlers), 1, event)
            handler = handlers[0]
            self.assertEqual(handler["type"], "command", event)
            self.assertEqual(handler["command"], "python", event)
            self.assertEqual(
                handler["args"], ["${CLAUDE_PLUGIN_ROOT}/scripts/qat_evidence.py"], event
            )
            self.assertGreater(handler["timeout"], 0, event)
        # SessionEnd default budget is 1.5s; proof export + verification needs more.
        self.assertGreaterEqual(hooks["SessionEnd"][0]["hooks"][0]["timeout"], 30)
        self.assertTrue(SCRIPT.is_file())

    def test_plugin_manifest_and_marketplace_versions_agree(self):
        plugin = json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))
        marketplace = json.loads(MARKETPLACE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "qat")
        self.assertEqual(plugin["version"], "2.7.0")
        self.assertIn("evidence", plugin["description"].lower())
        self.assertIn("hook", plugin["description"].lower())
        self.assertEqual(plugin["skills"], ["./skills/"])
        self.assertIn("qat", plugin["mcpServers"])
        entry = marketplace["plugins"][0]
        self.assertEqual(entry["name"], "qat")
        self.assertEqual(entry["source"], "./")
        self.assertEqual(entry["version"], plugin["version"])
        # One plugin directory only: the root manifest is extended in place.
        self.assertFalse((REPO / "integrations" / "claude-code" / ".claude-plugin").exists())

    def test_existing_skill_and_new_evidence_skill_are_in_tree(self):
        self.assertTrue((REPO / "skills" / "qat" / "SKILL.md").is_file())
        self.assertTrue(SKILL_ROOT.is_file())
        skill = SKILL_ROOT.read_text(encoding="utf-8")
        self.assertTrue(skill.startswith("---\n"))
        self.assertIn("name: qat-evidence", skill)
        self.assertIn("description:", skill)
        self.assertIn("qat proof verify", skill)

    def test_docs_cover_plugin(self):
        self.assertTrue(EVIDENCE_DOC.is_file())
        doc = EVIDENCE_DOC.read_text(encoding="utf-8")
        for phrase in (
            "Claude Code evidence plugin",
            "qat proof verify",
            "deny_tools",
            "deny_bash_patterns",
            "deny_paths",
            "Trust limits",
        ):
            self.assertIn(phrase, doc)
        integrations = (REPO / "docs" / "INTEGRATIONS.md").read_text(encoding="utf-8")
        self.assertIn("### Claude Code evidence plugin", integrations)
        readme = (REPO / "integrations" / "README.md").read_text(encoding="utf-8")
        self.assertIn("claude-code", readme)


# ---------------------------------------------------------------------------
# real-qat behaviour
# ---------------------------------------------------------------------------


@unittest.skipUnless(QAT_BIN, "real qat binary not found (set QAT_BIN or build the debug qat)")
class EvidenceHooksTest(EvidenceTestBase):
    def test_lifecycle_chains_nodes_and_records_before_after_hashes(self):
        target = self.write_file("notes.txt", "BEFORE-CONTENT")
        tool_input = {"file_path": str(target), "content": "AFTER-CONTENT"}
        response = {"type": "text", "text": "ok"}

        self.assert_ok_silent(self.start(), "SessionStart")
        self.assert_ok_silent(self.pre("Write", tool_input, "t-write"), "PreToolUse")
        pending = self.state()["pending"]["t-write"]
        self.assertEqual(pending["before_exists"], True)
        self.assertEqual(pending["before_sha256"], sha256_text("BEFORE-CONTENT"))
        self.assertEqual(pending["file_path"], str(target))
        self.assertTrue(pending["pre_node_id"])

        target.write_text("AFTER-CONTENT", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Write", tool_input, response, "t-write"), "PostToolUse")
        self.assertEqual(self.state()["pending"], {})
        self.assert_ok_silent(self.end(), "SessionEnd")

        self.assertTrue(self.proof_path.is_file())
        nodes = self.proof_nodes()
        self.assertEqual(
            [node["label"] for node in nodes],
            [
                "claude-code:session-start",
                "claude-code:pre-tool-use:Write",
                "claude-code:post-tool-use:Write",
                "claude-code:session-end",
            ],
        )
        self.assertEqual([node["sequence"] for node in nodes], [1, 2, 3, 4])
        for previous, current in zip(nodes, nodes[1:]):
            self.assertEqual(current["parents"], [previous["id"]], current["label"])
        self.assertTrue(all(node["kind"] == "syscall_event" for node in nodes))
        self.assertTrue(all(node["evidence"] == "observed" for node in nodes))

        pre = self.find_node(tool_use_id="t-write", phase="pre-tool-use")
        attrs = pre["attributes"]
        self.assertEqual(pre["label"], "claude-code:pre-tool-use:Write")
        self.assertEqual(attrs["decision"], "allow")
        self.assertEqual(attrs["tool_name"], "Write")
        self.assertEqual(attrs["session_id"], self.session_id)
        self.assertEqual(attrs["cwd"], str(self.workspace))
        self.assertEqual(attrs["permission_mode"], "default")
        self.assertEqual(attrs["tool_input_sha256"], sha256_json(tool_input))
        self.assertEqual(attrs["tool_input_len"], len(canon(tool_input)))
        self.assertEqual(attrs["file_path"], str(target))
        self.assertEqual(attrs["file_path_abs"], os.path.abspath(str(target)))
        self.assertEqual(attrs["before_exists"], True)
        self.assertEqual(attrs["before_sha256"], sha256_text("BEFORE-CONTENT"))
        self.assertIsNone(attrs["policy_source"])
        self.assertIs(attrs["policy_checked"], False)

        post = self.find_node(tool_use_id="t-write", phase="post-tool-use")
        attrs = post["attributes"]
        self.assertEqual(attrs["tool_response_sha256"], sha256_json(response))
        self.assertIs(attrs["is_error"], False)
        self.assertIs(attrs["before_known"], True)
        self.assertEqual(attrs["before_sha256"], sha256_text("BEFORE-CONTENT"))
        self.assertEqual(attrs["after_exists"], True)
        self.assertEqual(attrs["after_sha256"], sha256_text("AFTER-CONTENT"))
        self.assertNotEqual(attrs["before_sha256"], attrs["after_sha256"])
        self.assertEqual(attrs["pre_node_id"], pre["id"])

        end = self.find_node(phase="session-end")
        self.assertEqual(end["attributes"]["reason"], "exit")
        self.assertEqual(end["attributes"]["counts_start"], 1)
        self.assertEqual(end["attributes"]["counts_pre"], 1)
        self.assertEqual(end["attributes"]["counts_post"], 1)
        self.assertEqual(end["attributes"]["counts_failure"], 0)
        self.assertEqual(end["attributes"]["counts_denied"], 0)
        self.assertEqual(end["attributes"]["counts_errors"], 0)
        self.assertEqual(end["attributes"]["pending_count"], 0)

        state = self.state()
        self.assertEqual(state["counts"], {"start": 1, "pre": 1, "post": 1, "failure": 0, "denied": 0, "end": 1, "errors": 0})
        self.assertEqual(state["errors"], [])
        self.assertTrue(state["proof"]["ok"])
        self.assertTrue(state["proof"]["proof_verify_ok"])
        self.assertTrue(state["proof"]["ledger_verify_ok"])
        self.assertEqual(state["proof"]["sha256"], sha256_file(self.proof_path))
        self.assertEqual(state["proof"]["proof_verify"]["records"], 4)
        self.assertEqual(state["proof"]["ledger_verify"]["records"], 4)

        sidecar = self.status()
        self.assertTrue(sidecar["proof_ok"])
        self.assertEqual(sidecar["proof_sha256"], sha256_file(self.proof_path))
        self.assertEqual(sidecar["proof_verify"]["ok"], True)
        self.assertEqual(sidecar["ledger_verify"]["valid"], True)

    def test_new_file_records_absent_before_and_hash_after(self):
        target = self.workspace / "created.txt"
        tool_input = {"file_path": str(target), "content": "FRESH-CONTENT"}
        self.assert_ok_silent(self.start())
        self.assert_ok_silent(self.pre("Write", tool_input, "t-new"))
        pending = self.state()["pending"]["t-new"]
        self.assertIs(pending["before_exists"], False)
        self.assertIsNone(pending["before_sha256"])
        target.write_text("FRESH-CONTENT", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Write", tool_input, {"type": "text", "text": "created"}, "t-new"))
        self.assert_ok_silent(self.end())
        pre = self.find_node(tool_use_id="t-new", phase="pre-tool-use")["attributes"]
        self.assertIs(pre["before_exists"], False)
        self.assertIsNone(pre["before_sha256"])
        post = self.find_node(tool_use_id="t-new", phase="post-tool-use")["attributes"]
        self.assertIs(post["before_known"], True)
        self.assertIs(post["before_exists"], False)
        self.assertIsNone(post["before_sha256"])
        self.assertIs(post["after_exists"], True)
        self.assertEqual(post["after_sha256"], sha256_text("FRESH-CONTENT"))

    def test_edit_multi_edit_and_notebook_edit_hash_targets(self):
        edit = self.write_file("edit.txt", "before-edit")
        multi = self.write_file("multi.txt", "before-multi")
        notebook = self.write_file("book.ipynb", "before-notebook")
        jobs = [
            (
                "Edit",
                "t-edit",
                {"file_path": str(edit), "old_string": "before-edit", "new_string": "after-edit"},
                edit,
                "before-edit",
                "after-edit",
                "claude-code:pre-tool-use:Edit",
            ),
            (
                "MultiEdit",
                "t-multi",
                {"file_path": str(multi), "edits": [{"old_string": "before-multi", "new_string": "after-multi"}]},
                multi,
                "before-multi",
                "after-multi",
                "claude-code:pre-tool-use:MultiEdit",
            ),
            (
                "NotebookEdit",
                "t-book",
                {"notebook_path": str(notebook), "cell_id": "cell-1", "new_source": "print(1)", "edit_mode": "replace"},
                notebook,
                "before-notebook",
                "after-notebook",
                "claude-code:pre-tool-use:NotebookEdit",
            ),
        ]
        self.assert_ok_silent(self.start())
        for tool, use_id, tool_input, path, old_content, new_content, pre_label in jobs:
            self.assert_ok_silent(self.pre(tool, tool_input, use_id), f"pre {tool}")
            pending = self.state()["pending"][use_id]
            self.assertEqual(pending["before_sha256"], sha256_text(old_content))
            path.write_text(new_content, encoding="utf-8", newline="")
            self.assert_ok_silent(
                self.post(tool, tool_input, {"type": "text", "text": "ok"}, use_id), f"post {tool}"
            )
        self.assertEqual(self.state()["pending"], {})
        self.assert_ok_silent(self.end())
        self.assertTrue(self.proof(self.session_id)["snapshot"]["head"])
        self.assertEqual(self.state()["counts"]["pre"], 3)
        self.assertEqual(self.state()["counts"]["post"], 3)
        for tool, use_id, tool_input, path, old_content, new_content, pre_label in jobs:
            pre = self.find_node(tool_use_id=use_id, phase="pre-tool-use")
            self.assertEqual(pre["label"], pre_label)
            self.assertEqual(pre["attributes"]["file_path"], str(path))
            self.assertEqual(pre["attributes"]["before_sha256"], sha256_text(old_content))
            post = self.find_node(tool_use_id=use_id, phase="post-tool-use")["attributes"]
            self.assertEqual(post["file_path"], str(path))
            self.assertEqual(post["before_known"], True)
            self.assertEqual(post["before_sha256"], sha256_text(old_content))
            self.assertEqual(post["after_sha256"], sha256_text(new_content))
            self.assertNotEqual(post["before_sha256"], post["after_sha256"])
            self.assertEqual(post["tool_input_sha256"], sha256_json(tool_input))

    def test_non_file_tools_record_hash_only_no_paths_or_content(self):
        read_input = {"file_path": "C:/secrets/READ-TARGET-TOPSECRET.txt", "offset": 1}
        read_response = {"type": "text", "text": "READ-RESPONSE-TOPSECRET"}
        bash_command = "echo BASH-COMMAND-TOPSECRET"
        bash_input = {"command": bash_command}
        bash_response = {"stdout": "BASH-RESPONSE-TOPSECRET", "stderr": "", "interrupted": False}
        self.assert_ok_silent(self.start())
        self.assert_ok_silent(self.pre("Read", read_input, "t-read"))
        self.assert_ok_silent(self.post("Read", read_input, read_response, "t-read"))
        self.assert_ok_silent(self.pre("Bash", bash_input, "t-bash"))
        self.assert_ok_silent(self.post("Bash", bash_input, bash_response, "t-bash"))
        self.assert_ok_silent(self.end())
        read_pre = self.find_node(tool_use_id="t-read", phase="pre-tool-use")["attributes"]
        self.assertEqual(read_pre["tool_input_sha256"], sha256_json(read_input))
        self.assertNotIn("file_path", read_pre)
        self.assertNotIn("before_sha256", read_pre)
        self.assertNotIn("command", read_pre)
        read_post = self.find_node(tool_use_id="t-read", phase="post-tool-use")["attributes"]
        self.assertEqual(read_post["tool_response_sha256"], sha256_json(read_response))
        self.assertIs(read_post["is_error"], False)
        bash_pre = self.find_node(tool_use_id="t-bash", phase="pre-tool-use")["attributes"]
        self.assertEqual(bash_pre["tool_input_sha256"], sha256_json(bash_input))
        self.assertNotIn("command", bash_pre)
        bash_post = self.find_node(tool_use_id="t-bash", phase="post-tool-use")["attributes"]
        self.assertEqual(bash_post["tool_response_sha256"], sha256_json(bash_response))
        self.assertEqual(self.state()["counts"]["pre"], 2)
        self.assertEqual(self.state()["counts"]["post"], 2)
        self.assertTrue(self.state()["proof"]["ok"])
        for secret in (
            "READ-TARGET-TOPSECRET",
            "READ-RESPONSE-TOPSECRET",
            "BASH-COMMAND-TOPSECRET",
            "BASH-RESPONSE-TOPSECRET",
        ):
            self.assertNotIn(secret, self.proof_path.read_text(encoding="utf-8"))
            self.assertNotIn(secret, self.state_path.read_text(encoding="utf-8"))

    def test_session_end_exports_offline_verifiable_signed_proof(self):
        tool_input = {"command": "echo hello"}
        self.assert_ok_silent(self.start())
        self.assert_ok_silent(self.pre("Bash", tool_input, "t-bash"))
        self.assert_ok_silent(self.post("Bash", tool_input, {"stdout": "hello"}, "t-bash"))
        self.assert_ok_silent(self.end())
        self.assertTrue(self.proof_path.is_file())
        proof = self.proof()
        self.assertIn("format", proof)
        self.assertIn("bundle_hash", proof)
        self.assertIn("signature", proof)
        self.assertIn("ledger_public_key", proof)
        for node in self.proof_nodes():
            self.assertTrue(node["signature"])
            self.assertTrue(node["public_key"])

        # Copy the proof away from the ledger and verify it with a fresh, empty QAT_HOME.
        copy = self.copies / "offline-copy.qat-proof"
        shutil.copyfile(self.proof_path, copy)
        offline = self.run_qat(["proof", "verify", str(copy)], qat_home=self.offline_home)
        self.assertEqual(offline.returncode, 0, offline.stderr)
        verdict = json.loads(offline.stdout)
        self.assertIs(verdict["ok"], True)
        self.assertIs(verdict["key_pinned"], False)
        self.assertEqual(verdict["records"], 4)
        self.assertEqual(verdict["ledger_public_key"], proof["ledger_public_key"])
        self.assertFalse((self.offline_home / "ledger.db").exists(), "offline verify must not need the ledger")

        # Pin the ledger key out of band: right key passes, a wrong key fails.
        key = proof["ledger_public_key"]
        pinned = self.run_qat(
            ["proof", "verify", str(copy), "--public-key", key], qat_home=self.offline_home
        )
        self.assertEqual(pinned.returncode, 0, pinned.stderr)
        pinned_verdict = json.loads(pinned.stdout)
        self.assertIs(pinned_verdict["ok"], True)
        self.assertIs(pinned_verdict["key_pinned"], True)
        self.assertEqual(pinned_verdict["pinned_public_key"], key)
        wrong = self.run_qat(
            ["proof", "verify", str(copy), "--public-key", "0" * 64], qat_home=self.offline_home
        )
        self.assertNotEqual(wrong.returncode, 0)
        wrong_verdict = json.loads(wrong.stdout)
        self.assertIs(wrong_verdict["ok"], False)

        # A tampered proof must be rejected offline.
        tampered = self.copies / "tampered.qat-proof"
        original = self.proof_path.read_text(encoding="utf-8")
        self.assertIn("claude-code:session-end", original)
        tampered.write_text(original.replace("claude-code:session-end", "claude-code:session-END"), encoding="utf-8")
        bad = self.run_qat(["proof", "verify", str(tampered)], qat_home=self.offline_home)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIs(json.loads(bad.stdout)["ok"], False)

        # The originating ledger verifies and matches the proof head.
        ledger = self.run_qat(["ledger", "verify", "--json"])
        self.assertEqual(ledger.returncode, 0, ledger.stderr)
        ledger_verdict = json.loads(ledger.stdout)
        self.assertIs(ledger_verdict["valid"], True)
        self.assertEqual(ledger_verdict["records"], 4)
        self.assertEqual(ledger_verdict["head"], proof["snapshot"]["head"])
        self.assertEqual(ledger_verdict["issues"], [])

    def test_deny_tools_records_policy_denials_and_allows_others(self):
        policy_path = self.write_policy({"deny_tools": ["Bash", "Write"]})
        edit = self.write_file("allowed.txt", "old")
        self.assert_ok_silent(self.start(), "SessionStart")
        reason_bash = self.assert_denied(
            self.pre("Bash", {"command": "echo DENY-BASH-SECRET"}, "t-deny-bash"), "Bash"
        )
        self.assertIn("deny_tools[0]", reason_bash)
        self.assertIn('"Bash"', reason_bash)
        self.assertNotIn("DENY-BASH-SECRET", reason_bash)
        self.assertEqual(self.state()["pending"], {})

        reason_write = self.assert_denied(
            self.pre("Write", {"file_path": "x.txt", "content": "DENY-WRITE-SECRET"}, "t-deny-write"),
            "Write",
        )
        self.assertIn("deny_tools[1]", reason_write)
        self.assertNotIn("DENY-WRITE-SECRET", reason_write)
        self.assertEqual(self.state()["pending"], {})

        self.assert_ok_silent(self.pre("Read", {"file_path": "allowed.txt"}, "t-read"), "Read")
        self.assert_ok_silent(self.post("Read", {"file_path": "allowed.txt"}, {"type": "text", "text": "ok"}, "t-read"))
        edit_input = {"file_path": str(edit), "old_string": "old", "new_string": "new"}
        self.assert_ok_silent(self.pre("Edit", edit_input, "t-edit"), "Edit")
        edit.write_text("new", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Edit", edit_input, {"type": "text", "text": "ok"}, "t-edit"))
        self.assert_ok_silent(self.end())

        deny_bash = self.find_node(tool_use_id="t-deny-bash", phase="pre-tool-use")["attributes"]
        self.assertEqual(deny_bash["decision"], "deny")
        self.assertEqual(deny_bash["deny_kind"], "deny_tools")
        self.assertEqual(deny_bash["deny_rule"], "Bash")
        self.assertEqual(deny_bash["deny_rule_index"], 0)
        self.assertEqual(deny_bash["policy_source"], str(policy_path))
        self.assertIs(deny_bash["policy_checked"], True)
        self.assertEqual(deny_bash["tool_input_sha256"], sha256_json({"command": "echo DENY-BASH-SECRET"}))
        deny_write = self.find_node(tool_use_id="t-deny-write", phase="pre-tool-use")
        self.assertEqual(deny_write["label"], "claude-code:policy-deny:Write")
        self.assertEqual(deny_write["attributes"]["deny_kind"], "deny_tools")
        self.assertEqual(deny_write["attributes"]["decision"], "deny")

        read_pre = self.find_node(tool_use_id="t-read", phase="pre-tool-use")["attributes"]
        self.assertEqual(read_pre["decision"], "allow")
        self.assertEqual(read_pre["policy_source"], str(policy_path))
        self.assertIs(read_pre["policy_checked"], True)

        state = self.state()
        self.assertEqual(state["counts"]["denied"], 2)
        self.assertEqual(state["counts"]["pre"], 2)
        self.assertEqual(state["counts"]["post"], 2)
        self.assertEqual(state["pending"], {})
        self.assertTrue(state["proof"]["ok"])
        proof_text = self.proof_path.read_text(encoding="utf-8")
        self.assertNotIn("DENY-BASH-SECRET", proof_text)
        self.assertNotIn("DENY-WRITE-SECRET", proof_text)

    def test_deny_bash_patterns_regex_applies_only_to_bash(self):
        policy_path = self.write_policy(
            {"deny_bash_patterns": [r"curl\s+", r"rm\s+-rf\s+/"]}
        )
        self.assert_ok_silent(self.start())
        reason_curl = self.assert_denied(
            self.pre("Bash", {"command": "curl https://example.invalid/?token=CURL-SECRET"}, "t-curl"),
            "curl",
        )
        self.assertIn("deny_bash_patterns[0]", reason_curl)
        self.assertIn(r"curl\s+", reason_curl)
        self.assertNotIn("CURL-SECRET", reason_curl)
        reason_rm = self.assert_denied(
            self.pre("Bash", {"command": "rm -rf / --no-preserve-root"}, "t-rm"), "rm"
        )
        self.assertIn("deny_bash_patterns[1]", reason_rm)

        allowed_input = {"command": "echo harmless"}
        self.assert_ok_silent(self.pre("Bash", allowed_input, "t-ok"))
        self.assert_ok_silent(self.post("Bash", allowed_input, {"stdout": "harmless"}, "t-ok"))
        # The regex must not be applied to non-Bash tool payloads.
        read_input = {"command": "curl https://example.invalid/NON-BASH-SECRET"}
        self.assert_ok_silent(self.pre("Read", read_input, "t-read"))
        self.assert_ok_silent(self.post("Read", read_input, {"type": "text", "text": "ok"}, "t-read"))
        self.assert_ok_silent(self.end())

        for use_id, index, pattern in (("t-curl", 0, r"curl\s+"), ("t-rm", 1, r"rm\s+-rf\s+/")):
            attrs = self.find_node(tool_use_id=use_id, phase="pre-tool-use")["attributes"]
            self.assertEqual(attrs["decision"], "deny")
            self.assertEqual(attrs["deny_kind"], "deny_bash_patterns")
            self.assertEqual(attrs["deny_rule_index"], index)
            self.assertEqual(attrs["deny_rule"], pattern)
            self.assertEqual(attrs["policy_source"], str(policy_path))
        self.assertEqual(self.find_node(tool_use_id="t-ok", phase="pre-tool-use")["attributes"]["decision"], "allow")
        self.assertEqual(self.find_node(tool_use_id="t-read", phase="pre-tool-use")["attributes"]["decision"], "allow")
        state = self.state()
        self.assertEqual(state["counts"]["denied"], 2)
        self.assertEqual(state["counts"]["pre"], 2)
        self.assertEqual(state["counts"]["post"], 2)
        self.assertTrue(state["proof"]["ok"])
        self.assert_secrets_absent(["CURL-SECRET", "NON-BASH-SECRET"])

    def test_deny_paths_fnmatch_blocks_env_and_secrets_paths(self):
        env_file = self.write_file(".env", "OLD-ENV-SECRET")
        key_file = self.write_file("secrets/key.txt", "OLD-KEY-SECRET")
        app_file = self.write_file("src/app.py", "old-app")
        policy_path = self.write_policy({"deny_paths": ["*.env", "secrets/*"]})
        self.assert_ok_silent(self.start())

        reason_env = self.assert_denied(
            self.pre("Write", {"file_path": str(env_file), "content": "NEW-ENV-SECRET"}, "t-env"),
            ".env",
        )
        self.assertIn("deny_paths[0]", reason_env)
        self.assertIn("*.env", reason_env)
        self.assertIn(str(env_file), reason_env)
        self.assertNotIn("NEW-ENV-SECRET", reason_env)

        reason_key = self.assert_denied(
            self.pre("Edit", {"file_path": "secrets/key.txt", "old_string": "x", "new_string": "NEW-KEY-SECRET"}, "t-key"),
            "secrets/key.txt",
        )
        self.assertIn("deny_paths[1]", reason_key)
        self.assertIn("secrets/*", reason_key)

        # Lexical normalization: docs/../.env resolves to the denied .env target.
        reason_traversal = self.assert_denied(
            self.pre("Write", {"file_path": "docs/../.env", "content": "TRAVERSAL-SECRET"}, "t-dotdot"),
            "docs/../.env",
        )
        self.assertIn("deny_paths[0]", reason_traversal)

        # Read is not a file-mutating tool: deny_paths is documented to cover only the four.
        read_input = {"file_path": str(env_file)}
        self.assert_ok_silent(self.pre("Read", read_input, "t-read"))
        self.assert_ok_silent(self.post("Read", read_input, {"type": "text", "text": "OK-READ-SECRET"}, "t-read"))

        app_input = {"file_path": str(app_file), "content": "new-app"}
        self.assert_ok_silent(self.pre("Write", app_input, "t-app"))
        app_file.write_text("new-app", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Write", app_input, {"type": "text", "text": "ok"}, "t-app"))
        self.assert_ok_silent(self.end())

        env_pre = self.find_node(tool_use_id="t-env", phase="pre-tool-use")["attributes"]
        self.assertEqual(env_pre["decision"], "deny")
        self.assertEqual(env_pre["deny_kind"], "deny_paths")
        self.assertEqual(env_pre["deny_rule"], "*.env")
        self.assertEqual(env_pre["deny_rule_index"], 0)
        self.assertEqual(env_pre["file_path"], str(env_file))
        self.assertEqual(env_pre["before_sha256"], sha256_text("OLD-ENV-SECRET"))
        self.assertEqual(env_pre["policy_source"], str(policy_path))
        key_pre = self.find_node(tool_use_id="t-key", phase="pre-tool-use")["attributes"]
        self.assertEqual(key_pre["file_path"], "secrets/key.txt")
        self.assertEqual(key_pre["file_path_abs"], os.path.abspath(str(key_file)))
        self.assertEqual(key_pre["before_sha256"], sha256_text("OLD-KEY-SECRET"))
        dotdot_pre = self.find_node(tool_use_id="t-dotdot", phase="pre-tool-use")["attributes"]
        self.assertEqual(dotdot_pre["deny_kind"], "deny_paths")
        self.assertEqual(dotdot_pre["file_path_abs"], os.path.abspath(str(env_file)))
        self.assertEqual(dotdot_pre["before_sha256"], sha256_text("OLD-ENV-SECRET"))

        app_post = self.find_node(tool_use_id="t-app", phase="post-tool-use")["attributes"]
        self.assertEqual(app_post["after_sha256"], sha256_text("new-app"))
        state = self.state()
        self.assertEqual(state["counts"]["denied"], 3)
        self.assertEqual(state["counts"]["pre"], 2)
        self.assertEqual(state["counts"]["post"], 2)
        self.assertEqual(state["pending"], {})
        self.assertTrue(state["proof"]["ok"])
        self.assert_secrets_absent(
            ["NEW-ENV-SECRET", "NEW-KEY-SECRET", "TRAVERSAL-SECRET", "OK-READ-SECRET"]
        )

    def test_policy_from_env_and_default_location(self):
        env_policy = self.write_policy({"deny_tools": ["WebFetch"]}, filename="env-policy.json")
        self.assert_ok_silent(self.start())
        reason_env = self.assert_denied(
            self.pre("WebFetch", {"url": "https://example.invalid"}, "t-env", env={"QAT_CLAUDE_POLICY": str(env_policy)}),
            "env policy",
        )
        self.assertIn("deny_tools[0]", reason_env)

        relative_policy = self.write_policy({"deny_tools": ["WebFetch"]}, filename="workspace/rel-policy.json")
        reason_rel = self.assert_denied(
            self.pre("WebFetch", {"url": "https://example.invalid/2"}, "t-rel", env={"QAT_CLAUDE_POLICY": "rel-policy.json"}),
            "relative env policy",
        )
        self.assertIn("deny_tools[0]", reason_rel)

        default_policy = self.write_policy({"deny_tools": ["WebFetch"]})
        reason_default = self.assert_denied(
            self.pre("WebFetch", {"url": "https://example.invalid/3"}, "t-default"), "default policy"
        )
        self.assertIn("deny_tools[0]", reason_default)
        self.assert_ok_silent(self.end())

        sources = {
            use_id: self.find_node(tool_use_id=use_id, phase="pre-tool-use")["attributes"]["policy_source"]
            for use_id in ("t-env", "t-rel", "t-default")
        }
        self.assertEqual(sources["t-env"], str(env_policy))
        self.assertEqual(sources["t-rel"], str(relative_policy))
        self.assertEqual(sources["t-default"], str(default_policy))
        self.assertEqual(self.state()["counts"]["denied"], 3)
        self.assertTrue(self.state()["proof"]["ok"])

    def test_malformed_policy_fails_closed_and_non_pre_events_still_work(self):
        cases = [
            ("sess-mal-1", "{not json", "not valid JSON"),
            ("sess-mal-2", {"deny_tool": ["Bash"]}, "unknown key(s): deny_tool"),
            ("sess-mal-3", {"deny_bash_patterns": ["("]}, "not a valid regex"),
            ("sess-mal-4", {"deny_tools": "Bash"}, "must be a list of strings"),
        ]
        self.assert_secrets_absent(["POLICY-BASH-SECRET"])  # empty evidence tree
        for session_id, policy, expected in cases:
            self.write_policy(policy)
            process = self.pre(
                "Bash",
                {"command": "echo POLICY-BASH-SECRET"},
                "t-mal",
                session_id=session_id,
            )
            reason = self.assert_denied(process, session_id)
            self.assertIn("deny policy is invalid or unreadable (failing closed)", reason)
            self.assertIn(expected, reason)
            self.assertNotIn("POLICY-BASH-SECRET", reason)

        # Missing explicitly-configured policy also fails closed.
        self.write_policy({"deny_tools": []})  # valid default policy is irrelevant when env names a missing file
        missing = self.root / "missing-policy.json"
        reason_missing = self.assert_denied(
            self.pre(
                "Bash",
                {"command": "echo POLICY-BASH-SECRET"},
                "t-mal",
                session_id="sess-mal-5",
                env={"QAT_CLAUDE_POLICY": str(missing)},
            ),
            "missing policy",
        )
        self.assertIn("does not exist", reason_missing)
        self.assertIn(str(missing), reason_missing)

        # The denial (including the invalid-policy denial) is still recorded as evidence.
        self.assert_ok_silent(self.end(session_id="sess-mal-1"))
        proof = self.proof("sess-mal-1")
        # A proof snapshots the whole shared ledger; filter to this session for its nodes.
        nodes = [
            node
            for node in self.proof_nodes("sess-mal-1")
            if node["attributes"].get("session_id") == "sess-mal-1"
        ]
        self.assertEqual(len(nodes), 2)
        deny = self.find_node("sess-mal-1", tool_use_id="t-mal", phase="pre-tool-use")
        self.assertEqual(deny["label"], "claude-code:policy-deny:Bash")
        attrs = deny["attributes"]
        self.assertEqual(attrs["decision"], "deny")
        self.assertEqual(attrs["deny_kind"], "invalid_policy")
        self.assertIsNone(attrs["deny_rule"])
        self.assertIsNone(attrs["deny_rule_index"])
        self.assertIn("deny policy is invalid or unreadable", attrs["decision_reason"])
        state = self.state("sess-mal-1")
        self.assertEqual(state["counts"]["denied"], 1)
        self.assertTrue(state["proof"]["ok"])
        self.assertEqual(proof["snapshot"]["head"], state["proof"]["ledger_verify"]["head"])

        # A malformed policy must not affect PostToolUse or SessionEnd.
        self.write_policy("{still broken")
        self.assert_ok_silent(self.post("Bash", {"command": "echo ok"}, {"stdout": "ok"}, "t-post", session_id="sess-mal-post"))
        self.assert_ok_silent(self.end(session_id="sess-mal-post"))
        post_state = self.state("sess-mal-post")
        self.assertEqual(post_state["counts"]["post"], 1)
        self.assertTrue(post_state["proof"]["ok"])
        # The proof snapshots the whole shared ledger: 5 earlier malformed-policy
        # denials + the sess-mal-1 end node + this session's post + end.
        self.assertEqual(post_state["proof"]["proof_verify"]["records"], 8)

    def test_post_tool_use_failure_records_error_hash_and_unchanged_file(self):
        target = self.write_file("unchanged.txt", "ORIGINAL-CONTENT")
        write_input = {"file_path": str(target), "content": "FAILED-WRITE-SECRET"}
        self.assert_ok_silent(self.start())
        self.assert_ok_silent(self.pre("Write", write_input, "t-fail-write"))
        self.assert_ok_silent(
            self.failure("Write", write_input, "WRITE-ERROR-SECRET", "t-fail-write", is_interrupt=False),
            "PostToolUseFailure Write",
        )
        self.assertEqual(self.state()["pending"], {})

        bash_input = {"command": "false"}
        self.assert_ok_silent(self.pre("Bash", bash_input, "t-fail-bash"))
        self.assert_ok_silent(
            self.failure("Bash", bash_input, "COMMAND-ERROR-SECRET", "t-fail-bash", is_interrupt=True),
            "PostToolUseFailure Bash",
        )
        self.assert_ok_silent(self.end())

        nodes = self.proof_nodes()
        self.assertEqual(
            [node["label"] for node in nodes],
            [
                "claude-code:session-start",
                "claude-code:pre-tool-use:Write",
                "claude-code:post-tool-use-failure:Write",
                "claude-code:pre-tool-use:Bash",
                "claude-code:post-tool-use-failure:Bash",
                "claude-code:session-end",
            ],
        )
        write_failure = self.find_node(tool_use_id="t-fail-write", phase="post-tool-use-failure")["attributes"]
        self.assertIs(write_failure["is_error"], True)
        self.assertEqual(write_failure["error_sha256"], sha256_json("WRITE-ERROR-SECRET"))
        self.assertNotIn("tool_response_sha256", write_failure)
        self.assertIs(write_failure["before_known"], True)
        self.assertEqual(write_failure["before_sha256"], sha256_text("ORIGINAL-CONTENT"))
        self.assertIs(write_failure["after_exists"], True)
        self.assertEqual(write_failure["after_sha256"], sha256_text("ORIGINAL-CONTENT"))
        self.assertIs(write_failure["is_interrupt"], False)
        self.assertEqual(write_failure["tool_input_sha256"], sha256_json(write_input))
        bash_failure = self.find_node(tool_use_id="t-fail-bash", phase="post-tool-use-failure")["attributes"]
        self.assertIs(bash_failure["is_error"], True)
        self.assertEqual(bash_failure["error_sha256"], sha256_json("COMMAND-ERROR-SECRET"))
        self.assertIs(bash_failure["is_interrupt"], True)
        self.assertNotIn("file_path", bash_failure)
        state = self.state()
        self.assertEqual(state["counts"]["pre"], 2)
        self.assertEqual(state["counts"]["failure"], 2)
        self.assertEqual(state["counts"]["post"], 0)
        self.assertTrue(state["proof"]["ok"])
        self.assert_secrets_absent(
            ["FAILED-WRITE-SECRET", "WRITE-ERROR-SECRET", "COMMAND-ERROR-SECRET"]
        )

    def test_retried_pre_and_post_hooks_are_idempotent_per_tool_use_id(self):
        # Claude Code 2.1.354+ may retry a hook for the same tool call.
        target = self.write_file("retry.txt", "ORIGINAL-CONTENT")
        write_input = {"file_path": str(target), "content": "CHANGED-CONTENT"}
        self.assert_ok_silent(self.start())
        self.assert_ok_silent(self.pre("Write", write_input, "t-retry"), "first PreToolUse")
        self.assert_ok_silent(self.pre("Write", write_input, "t-retry"), "retried PreToolUse")
        state = self.state()
        self.assertEqual(state["counts"]["pre"], 1)
        self.assertEqual(state["counts"]["duplicates"], 1)
        self.assertIn("t-retry", state["pending"])

        target.write_text("CHANGED-CONTENT", encoding="utf-8", newline="")
        self.assert_ok_silent(
            self.post("Write", write_input, {"type": "text", "text": "ok"}, "t-retry"),
            "first PostToolUse",
        )
        self.assert_ok_silent(
            self.post("Write", write_input, {"type": "text", "text": "ok"}, "t-retry"),
            "retried PostToolUse",
        )
        state = self.state()
        self.assertEqual(state["counts"]["post"], 1)
        self.assertEqual(state["counts"]["duplicates"], 2)
        self.assertEqual(state["pending"], {})
        self.assert_ok_silent(self.end())

        nodes = self.proof_nodes()
        self.assertEqual(
            [node["label"] for node in nodes],
            [
                "claude-code:session-start",
                "claude-code:pre-tool-use:Write",
                "claude-code:post-tool-use:Write",
                "claude-code:session-end",
            ],
        )
        post = self.find_node(tool_use_id="t-retry", phase="post-tool-use")["attributes"]
        self.assertEqual(post["pre_state"], "present")
        self.assertIs(post["before_known"], True)
        self.assertEqual(post["before_sha256"], sha256_text("ORIGINAL-CONTENT"))
        self.assertEqual(post["after_sha256"], sha256_text("CHANGED-CONTENT"))
        end = self.find_node(phase="session-end")["attributes"]
        self.assertEqual(end["counts_pre"], 1)
        self.assertEqual(end["counts_post"], 1)
        self.assertEqual(end["counts_duplicates"], 2)
        self.assertTrue(self.state()["proof"]["ok"])

    def test_retried_deny_and_failure_hooks_do_not_duplicate_records(self):
        self.write_policy({"deny_bash_patterns": [r"curl\s+"]})
        self.assert_ok_silent(self.start())
        curl_input = {"command": "curl https://example.invalid"}
        self.assert_denied(self.pre("Bash", curl_input, "t-deny-retry"), "first denied PreToolUse")
        self.assert_denied(self.pre("Bash", curl_input, "t-deny-retry"), "retried denied PreToolUse")
        state = self.state()
        self.assertEqual(state["counts"]["denied"], 1)
        self.assertEqual(state["counts"]["duplicates"], 1)

        failing_input = {"command": "false"}
        self.assert_ok_silent(self.pre("Bash", failing_input, "t-fail-retry"), "first allow PreToolUse")
        self.assert_ok_silent(self.pre("Bash", failing_input, "t-fail-retry"), "retried allow PreToolUse")
        self.assert_ok_silent(
            self.failure("Bash", failing_input, "COMMAND-FAILED", "t-fail-retry"),
            "first PostToolUseFailure",
        )
        self.assert_ok_silent(
            self.failure("Bash", failing_input, "COMMAND-FAILED", "t-fail-retry"),
            "retried PostToolUseFailure",
        )
        state = self.state()
        self.assertEqual(state["counts"]["pre"], 1)
        self.assertEqual(state["counts"]["failure"], 1)
        self.assertEqual(state["counts"]["duplicates"], 3)
        self.assert_ok_silent(self.end())

        nodes = self.proof_nodes()
        self.assertEqual(
            [node["label"] for node in nodes],
            [
                "claude-code:session-start",
                "claude-code:policy-deny:Bash",
                "claude-code:pre-tool-use:Bash",
                "claude-code:post-tool-use-failure:Bash",
                "claude-code:session-end",
            ],
        )
        deny = self.find_node(tool_use_id="t-deny-retry", phase="pre-tool-use")["attributes"]
        self.assertEqual(deny["decision"], "deny")
        failed = self.find_node(tool_use_id="t-fail-retry", phase="post-tool-use-failure")["attributes"]
        self.assertIs(failed["is_error"], True)
        self.assertEqual(failed["error_sha256"], sha256_json("COMMAND-FAILED"))
        self.assertTrue(self.state()["proof"]["ok"])

    def test_no_raw_secret_leakage_in_state_ledger_or_proof(self):
        app = self.write_file("app.txt", "before-secret")
        policy = self.write_policy({"deny_bash_patterns": [r"curl\s+"], "deny_paths": ["*.env"]})
        self.assert_ok_silent(self.start())
        write_input = {"file_path": str(app), "content": "WRITE-SECRET-1"}
        self.assert_ok_silent(self.pre("Write", write_input, "t-write"))
        app.write_text("WRITE-SECRET-1", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Write", write_input, {"type": "text", "text": "POST-SECRET-2"}, "t-write"))
        edit_input = {"file_path": str(app), "old_string": "WRITE-SECRET-1", "new_string": "EDIT-SECRET-3"}
        self.assert_ok_silent(self.pre("Edit", edit_input, "t-edit"))
        app.write_text("EDIT-SECRET-3", encoding="utf-8", newline="")
        self.assert_ok_silent(self.post("Edit", edit_input, {"type": "text", "text": "EDIT-RESPONSE-SECRET-4"}, "t-edit"))
        read_input = {"file_path": str(self.root / "READ-SECRET-5.txt")}
        self.assert_ok_silent(self.pre("Read", read_input, "t-read"))
        self.assert_ok_silent(self.post("Read", read_input, {"type": "text", "text": "READ-RESPONSE-SECRET-6"}, "t-read"))
        bash_input = {"command": "echo BASH-SECRET-7"}
        self.assert_ok_silent(self.pre("Bash", bash_input, "t-bash"))
        self.assert_ok_silent(self.post("Bash", bash_input, {"stdout": "BASH-RESPONSE-SECRET-8"}, "t-bash"))
        self.assert_denied(
            self.pre("Bash", {"command": "curl https://example.invalid/?token=CURL-SECRET-9"}, "t-curl")
        )
        self.assert_ok_silent(self.pre("Bash", {"command": "echo FAIL-SECRET-10"}, "t-fail"))
        self.assert_ok_silent(self.failure("Bash", {"command": "echo FAIL-SECRET-10"}, "BOOM-SECRET-11", "t-fail"))
        self.assert_denied(self.pre("Write", {"file_path": ".env", "content": "ENV-SECRET-12"}, "t-env"))
        self.assert_ok_silent(self.end())

        secrets = [
            "WRITE-SECRET-1",
            "POST-SECRET-2",
            "EDIT-SECRET-3",
            "EDIT-RESPONSE-SECRET-4",
            "READ-SECRET-5",
            "READ-RESPONSE-SECRET-6",
            "BASH-SECRET-7",
            "BASH-RESPONSE-SECRET-8",
            "CURL-SECRET-9",
            "FAIL-SECRET-10",
            "BOOM-SECRET-11",
            "ENV-SECRET-12",
        ]
        # Every byte under QAT_HOME, including the SQLite ledger, keys, state, proof and sidecar.
        self.assert_secrets_absent(secrets)
        proof_text = self.proof_path.read_text(encoding="utf-8")
        for forbidden_key in ('"command"', '"content"', '"new_string"', '"stdout"', '"error"'):
            self.assertNotIn(forbidden_key, proof_text)
        state_text = self.state_path.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, state_text)

        # The allowed Write/Edit evidence still carries the correct input and before/after hashes.
        write_pre = self.find_node(tool_use_id="t-write", phase="pre-tool-use")["attributes"]
        self.assertEqual(write_pre["tool_input_sha256"], sha256_json(write_input))
        write_post = self.find_node(tool_use_id="t-write", phase="post-tool-use")["attributes"]
        self.assertEqual(write_post["after_sha256"], sha256_text("WRITE-SECRET-1"))
        edit_post = self.find_node(tool_use_id="t-edit", phase="post-tool-use")["attributes"]
        self.assertEqual(edit_post["before_sha256"], sha256_text("WRITE-SECRET-1"))
        self.assertEqual(edit_post["after_sha256"], sha256_text("EDIT-SECRET-3"))
        read_pre = self.find_node(tool_use_id="t-read", phase="pre-tool-use")["attributes"]
        self.assertEqual(read_pre["tool_input_sha256"], sha256_json(read_input))
        self.assertNotIn("file_path", read_pre)
        fail_post = self.find_node(tool_use_id="t-fail", phase="post-tool-use-failure")["attributes"]
        self.assertEqual(fail_post["error_sha256"], sha256_json("BOOM-SECRET-11"))

        state = self.state()
        self.assertEqual(state["counts"]["start"], 1)
        self.assertEqual(state["counts"]["pre"], 5)
        self.assertEqual(state["counts"]["post"], 4)
        self.assertEqual(state["counts"]["failure"], 1)
        self.assertEqual(state["counts"]["denied"], 2)
        self.assertEqual(state["counts"]["errors"], 0)
        self.assertTrue(state["proof"]["ok"])
        self.assertEqual(state["proof"]["proof_verify"]["records"], 14)
        self.assertEqual(self.find_node(tool_use_id="t-curl", phase="pre-tool-use")["attributes"]["deny_rule"], r"curl\s+")
        self.assertEqual(self.find_node(tool_use_id="t-env", phase="pre-tool-use")["attributes"]["deny_rule"], "*.env")
        self.assertTrue(policy.is_file())

    def test_qat_missing_fails_open_for_evidence_but_still_enforces_deny(self):
        missing_qat = str(self.root / "no-such-qat.exe")
        env = {"QAT_BIN": missing_qat}
        self.assert_ok_silent(self.start(env=env), "SessionStart")
        self.assert_ok_silent(
            self.pre("Write", {"file_path": "a.txt", "content": "x"}, "t-w", env=env), "PreToolUse"
        )
        self.assert_ok_silent(
            self.post("Write", {"file_path": "a.txt", "content": "x"}, {"type": "text", "text": "ok"}, "t-w", env=env),
            "PostToolUse",
        )
        self.assert_ok_silent(self.end(env=env), "SessionEnd")
        state = self.state()
        self.assertEqual(state["nodes"], [])
        self.assertGreaterEqual(state["counts"]["errors"], 1)
        self.assertTrue(state["errors"])
        self.assertIn("QAT CLI not found", state["errors"][0]["message"])
        self.assertFalse(self.proof_path.exists())
        self.assertIs(state["proof"]["ok"], False)
        self.assertIn("QAT CLI not found", state["proof"]["error"])
        sidecar = self.status()
        self.assertIs(sidecar["proof_ok"], False)
        self.assertIn("QAT CLI not found", sidecar["error"])
        self.assertEqual(sidecar["proof_verify_ok"], None)

        # A matching deny rule must still block even though evidence recording is broken.
        self.write_policy({"deny_tools": ["Bash"]})
        reason = self.assert_denied(
            self.pre("Bash", {"command": "echo DENY-STILL-WORKS"}, "t-deny", env=env), "deny with missing qat"
        )
        self.assertIn("deny_tools[0]", reason)
        state = self.state()
        self.assertEqual(state["counts"]["denied"], 1)
        self.assertGreaterEqual(state["counts"]["errors"], 2)
        self.assertFalse(self.proof_path.exists())

    def test_corrupt_state_is_quarantined_and_session_continues(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text("{broken state", encoding="utf-8")
        self.assert_ok_silent(self.pre("Bash", {"command": "echo recover"}, "t-rec"), "PreToolUse")
        backups = list(self.state_dir.glob("sess-test.json.corrupt-*"))
        self.assertEqual(len(backups), 1)
        state = self.state()
        self.assertEqual(state["errors"][0]["event"], "state")
        self.assertIn("unreadable state file", state["errors"][0]["message"])
        self.assertEqual(len(state["nodes"]), 1)
        self.assert_ok_silent(self.post("Bash", {"command": "echo recover"}, {"stdout": "recover"}, "t-rec"))
        self.assert_ok_silent(self.end())
        nodes = self.proof_nodes()
        self.assertEqual([node["label"] for node in nodes], [
            "claude-code:pre-tool-use:Bash",
            "claude-code:post-tool-use:Bash",
            "claude-code:session-end",
        ])
        self.assertEqual(nodes[1]["parents"], [nodes[0]["id"]])
        self.assertTrue(self.state()["proof"]["ok"])
        ledger = self.run_qat(["ledger", "verify", "--json"])
        self.assertEqual(ledger.returncode, 0, ledger.stderr)
        self.assertIs(json.loads(ledger.stdout)["valid"], True)

    def test_unsafe_session_id_cannot_escape_evidence_directory(self):
        unsafe = r"..\..\evil/sess"
        self.assert_ok_silent(self.start(session_id=unsafe))
        self.assert_ok_silent(self.pre("Bash", {"command": "echo safe"}, "t-safe", session_id=unsafe))
        self.assert_ok_silent(self.post("Bash", {"command": "echo safe"}, {"stdout": "safe"}, "t-safe", session_id=unsafe))
        self.assert_ok_silent(self.end(session_id=unsafe))
        proofs = list(self.state_dir.glob("*.qat-proof"))
        self.assertEqual(len(proofs), 1)
        state_files = [path for path in self.state_dir.glob("*.json") if not path.name.endswith(".proof-status.json")]
        self.assertEqual(len(state_files), 1)
        key = state_files[0].stem
        self.assertTrue(key.startswith("s-"), key)
        self.assertNotIn("..", key)
        self.assertEqual(proofs[0].name, f"{key}.qat-proof")
        self.assertEqual(self.state(key)["session_id"], unsafe)
        self.assertTrue(self.state(key)["proof"]["ok"])
        # Nothing was written to the QAT_HOME root or above it.
        self.assertFalse((self.qat_home / "evil.json").exists())
        self.assertFalse((self.root / "evil.json").exists())
        for path in self.evidence_files():
            self.assertTrue(
                path.parent == self.state_dir
                or path.parent == self.qat_home / "keys"
                or path.parent == self.qat_home / "scopes"
                or path == self.qat_home / "ledger.db",
                f"unexpected evidence path {path}",
            )

    def test_parallel_pre_tool_use_hooks_serialize_and_chain_stays_valid(self):
        self.assert_ok_silent(self.start())
        commands = [f"echo parallel-{index}" for index in range(4)]

        def call(index):
            return self.pre(
                "Bash",
                {"command": commands[index], "description": f"parallel {index}"},
                f"t-par-{index}",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            processes = list(pool.map(call, range(4)))
        for index, process in enumerate(processes):
            self.assert_ok_silent(process, f"parallel pre {index}")
        self.assert_ok_silent(self.end())

        state = self.state()
        self.assertEqual(state["counts"]["errors"], 0)
        self.assertEqual(state["errors"], [])
        self.assertEqual(state["counts"]["pre"], 4)
        self.assertEqual(len(state["nodes"]), 6)
        proof = self.proof()
        nodes = self.proof_nodes()
        self.assertEqual([node["sequence"] for node in nodes], [1, 2, 3, 4, 5, 6])
        for previous, current in zip(nodes, nodes[1:]):
            self.assertEqual(current["parents"], [previous["id"]])
        self.assertTrue(state["proof"]["ok"])
        self.assertEqual(state["proof"]["ledger_verify"]["records"], 6)
        self.assertEqual(state["proof"]["proof_verify"]["records"], 6)
        ledger = self.run_qat(["ledger", "verify", "--json"])
        self.assertEqual(ledger.returncode, 0, ledger.stderr)
        self.assertIs(json.loads(ledger.stdout)["valid"], True)
        self.assertEqual(len({node["id"] for node in nodes}), 6)
        self.assertEqual(proof["snapshot"]["head"], nodes[-1]["id"])


# ---------------------------------------------------------------------------
# fail-open input handling (no qat binary needed)
# ---------------------------------------------------------------------------


class HookInputFailureTest(EvidenceTestBase):
    def _run_raw(self, raw_input, env=None):
        environment = dict(self.env)
        environment["QAT_BIN"] = str(self.root / "missing-qat.exe")
        if env:
            environment.update(env)
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=raw_input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(self.workspace),
            env=environment,
            timeout=60,
        )

    def test_bad_stdin_and_unknown_events_fail_open_without_state(self):
        cases = [
            ("", "empty hook stdin"),
            ("{not json", "invalid hook JSON"),
            ("[1, 2, 3]", "not an object"),
            (json.dumps({"hook_event_name": "Notification", "session_id": "x"}), "ignoring unsupported hook event"),
        ]
        for raw, expected in cases:
            process = self._run_raw(raw)
            self.assertEqual(process.returncode, 0, raw)
            self.assertEqual(process.stdout.strip(), "", raw)
            self.assertIn(expected, process.stderr, raw)
        self.assertFalse(self.state_dir.exists(), "bad input must not create evidence state")


if __name__ == "__main__":
    unittest.main()
