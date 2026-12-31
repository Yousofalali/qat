"""End-to-end tests for qat_aegis_guard against the real qat binary.

Run from the repository root:

    python -m unittest discover -s integrations/python/tests -v

The suite is validated on Windows x64 with the debug ``qat.exe`` and its
AppContainer backend. It copies a harmless fixture workspace to temporary
directories for every test; no real repository files are modified. If the qat
binary is missing, tests skip with a clear reason. If qat cannot apply OS
confinement on the host, the class skips rather than claiming a pass.
"""
from __future__ import annotations

import json
import os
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

import qat_aegis_guard as guard  # noqa: E402
from qat_aegis_guard import (  # noqa: E402
    AegisBlocked,
    GuardError,
    GuardInvocationError,
    QatNotFoundError,
    ToolAction,
    find_qat,
    guard_command,
    guard_tool,
    verify_bundle,
)

FIXTURE = REPO / "integrations" / "examples" / "fixtures" / "workspace"
OBSERVABLE_ENV_POLICY = REPO / "integrations" / "examples" / "policies" / "observable-env.json"
TAMPERED = REPO / "docs" / "wasm" / "sample-tampered.aegis.json"
TRACKED_ALLOWED = REPO / "examples" / "aegis-demo" / "allowed.aegis.json"


def write_doc_action(ctx, target: str, text: str) -> ToolAction:
    """Run the fixture workspace's Python tool inside the qat trial."""
    return ctx.python("scripts/write_doc.py", target, text)


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class GuardFixture(unittest.TestCase):
    qat: str

    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.qat = find_qat()
        except QatNotFoundError as error:
            raise unittest.SkipTest(str(error))
        # Probe once so an unsupported host skips with an honest reason instead
        # of producing a wall of confinement errors.
        with tempfile.TemporaryDirectory(prefix="qat-aegis-guard-probe-") as temp:
            workspace = Path(temp) / "workspace"
            shutil.copytree(FIXTURE, workspace)
            try:
                probe = guard_tool(
                    "probe",
                    lambda ctx: write_doc_action(ctx, "docs/probe.md", "probe"),
                    workspace=workspace,
                    home=Path(temp) / "home",
                    qat_bin=cls.qat,
                )
            except GuardInvocationError as error:
                haystack = f"{error} {error.stderr}".lower()
                if any(token in haystack for token in ("confinement", "sandbox", "landlock", "appcontainer")):
                    raise unittest.SkipTest(
                        "qat Aegis OS confinement is unavailable on this host: "
                        + (error.stderr or str(error))[:300]
                    )
                raise
            if not probe.allowed:
                raise AssertionError(f"probe transaction was not allowed: {probe.summary()}")

    def make_fixture(self) -> tuple[Path, Path, Path]:
        temp = tempfile.TemporaryDirectory(prefix="qat-aegis-guard-test-")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        workspace = base / "workspace"
        shutil.copytree(FIXTURE, workspace)
        home = base / "home"
        return base, workspace, home

    def read_bundle(self, result: guard.GuardResult) -> dict:
        return json.loads(result.bundle.read_text(encoding="utf-8"))

    # -- discovery ---------------------------------------------------------

    def test_find_qat_explicit_and_missing(self) -> None:
        self.assertEqual(find_qat(self.qat), str(Path(self.qat).resolve()))
        with self.assertRaises(QatNotFoundError):
            find_qat(str(Path(self.qat).with_name("definitely-not-qat.exe")))
        with self.assertRaises(QatNotFoundError):
            guard_tool(
                "missing-binary",
                lambda ctx: ctx.shell("echo never"),
                workspace=self.make_fixture()[1],
                qat_bin=str(Path(self.qat).with_name("definitely-not-qat.exe")),
            )

    def test_verify_tracked_tampered_and_pinned(self) -> None:
        allowed = verify_bundle(TRACKED_ALLOWED, qat_bin=self.qat)
        self.assertTrue(allowed["valid"])
        self.assertFalse(allowed["key_pinned"])
        self.assertGreaterEqual(len(allowed["checks"]), 14)

        bundle = json.loads(TRACKED_ALLOWED.read_text(encoding="utf-8"))
        public_key = bundle["ledger"]["public_key"]
        pinned = verify_bundle(TRACKED_ALLOWED, public_key=public_key, qat_bin=self.qat)
        self.assertTrue(pinned["valid"])
        self.assertTrue(pinned["key_pinned"])

        tampered = verify_bundle(TAMPERED, qat_bin=self.qat)
        self.assertFalse(tampered["valid"])
        failed = {check["id"] for check in tampered["checks"] if not check["ok"]}
        self.assertIn("receipt-id", failed)

        with self.assertRaises(GuardError):
            verify_bundle(REPO / "does-not-exist.aegis.json", qat_bin=self.qat)

    # -- dry run, commit, verification ------------------------------------

    def test_dry_run_allows_but_leaves_workspace_unchanged(self) -> None:
        base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        original = (workspace / "src" / "app.py").read_text(encoding="utf-8")
        result = guard_tool(
            "write_doc",
            lambda ctx: write_doc_action(ctx, "src/app.py", "TRIAL ONLY"),
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
            preview=True,
        )
        self.assertTrue(result.ok, result.summary())
        self.assertTrue(result.allowed)
        self.assertFalse(result.blocked)
        self.assertFalse(result.committed)
        self.assertFalse(result.commit_requested)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.commit_status, "dry_run")
        self.assertTrue(result.verified)
        self.assertTrue(result.key_pinned)
        self.assertEqual(result.failed_checks, [])
        self.assertEqual(result.reasons, [])
        self.assertEqual(result.changed_paths, ["src/app.py"])
        effect = result.effects[0]
        self.assertEqual(effect["kind"], "modified")
        self.assertTrue(effect["allowed"])
        self.assertEqual(effect["reasons"], [])
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.proof.is_file())
        self.assertTrue(result.bundle.is_file())
        self.assertNotIn("\\\\?\\", str(result.proof))
        self.assertNotIn("\\\\?\\", str(result.bundle))
        self.assertEqual(result.public_key, result.raw["public_key"])
        self.assertEqual(len(result.public_key or ""), 64)
        self.assertEqual(result.receipt_id, result.verification["receipt_id"])
        self.assertTrue(result.confinement.get("enforced"))
        self.assertIn("wrote", result.stdout_preview or "")
        # The real workspace is byte-for-byte unchanged.
        self.assertEqual(snapshot(workspace), before)
        self.assertEqual((workspace / "src" / "app.py").read_text(encoding="utf-8"), original)
        # The bundle is independently valid offline under its own ledger key.
        report = verify_bundle(result.bundle, qat_bin=self.qat)
        self.assertTrue(report["valid"])
        self.assertEqual(report["receipt_id"], result.receipt_id)
        pinned = verify_bundle(result.bundle, public_key=result.public_key, qat_bin=self.qat)
        self.assertTrue(pinned["valid"])
        self.assertTrue(pinned["key_pinned"])
        # Nothing was written under the explicit home's aegis directory by us,
        # but qat did place its default outputs outside the workspace.
        self.assertTrue(str(result.bundle).startswith(str(home.resolve())))

    def test_explicit_commit_applies_allowed_effects(self) -> None:
        _base, workspace, home = self.make_fixture()
        target = workspace / "docs" / "release-notes.md"
        self.assertFalse(target.exists())
        result = guard_tool(
            "write_release_note",
            lambda ctx: write_doc_action(ctx, "docs/release-notes.md", "Shipped through a trial."),
            workspace=workspace,
            commit=True,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(result.ok, result.summary())
        self.assertTrue(result.allowed)
        self.assertTrue(result.committed)
        self.assertTrue(result.commit_requested)
        self.assertFalse(result.dry_run)
        self.assertEqual(result.commit_status, "committed")
        self.assertEqual(result.raw["receipt"]["commit"]["files_written"], 1)
        self.assertTrue(result.raw["receipt"]["commit"]["post_matches_after"])
        self.assertEqual(result.changed_paths, ["docs/release-notes.md"])
        self.assertEqual(result.effects[0]["kind"], "created")
        self.assertEqual(
            target.read_text(encoding="utf-8"), "Shipped through a trial.\n"
        )
        before = self.read_bundle(result)["tree_before"]
        after = self.read_bundle(result)["tree_after"]
        self.assertIn("docs/release-notes.md", [entry["path"] for entry in after["files"]])
        self.assertNotIn("docs/release-notes.md", [entry["path"] for entry in before["files"]])
        report = verify_bundle(result.bundle, qat_bin=self.qat)
        self.assertTrue(report["valid"])
        commit_check = next(check for check in report["checks"] if check["id"] == "commit-consistency")
        self.assertTrue(commit_check["ok"])
        self.assertIn("Committed", commit_check["detail"])

    # -- blocked writes ----------------------------------------------------

    def test_blocked_write_not_committed_and_on_block_hook(self) -> None:
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        seen: list[guard.GuardResult] = []
        result = guard_tool(
            "write_manifest",
            lambda ctx: write_doc_action(ctx, "Cargo.toml", "[package]\nname = 'hijacked'"),
            workspace=workspace,
            commit=True,
            home=home,
            qat_bin=self.qat,
            on_block=seen.append,
        )
        self.assertFalse(result.ok)
        self.assertFalse(result.allowed)
        self.assertTrue(result.blocked)
        self.assertFalse(result.committed)
        self.assertTrue(result.commit_requested)
        self.assertEqual(result.commit_status, "rolled_back")
        self.assertEqual(result.reasons, ["write_not_allowed"])
        self.assertEqual(result.changed_paths, ["Cargo.toml"])
        self.assertFalse(result.effects[0]["allowed"])
        self.assertEqual(result.effects[0]["reasons"], ["write_not_allowed"])
        self.assertEqual(result.exit_code, 0)  # the trial child itself succeeded
        self.assertEqual(len(seen), 1)
        self.assertIs(seen[0], result)
        self.assertTrue(result.verified)
        self.assertEqual(snapshot(workspace), before)
        self.assertEqual(
            (workspace / "Cargo.toml").read_text(encoding="utf-8"),
            (FIXTURE / "Cargo.toml").read_text(encoding="utf-8"),
        )
        report = verify_bundle(result.bundle, qat_bin=self.qat)
        self.assertTrue(report["valid"])
        self.assertIn("RolledBack", next(
            check["detail"] for check in report["checks"] if check["id"] == "commit-consistency"
        ))
        with self.assertRaises(AegisBlocked) as raised:
            result.raise_for_block()
        self.assertIs(raised.exception.result, result)

    def test_dry_run_block_on_block_return_and_raise_on_block(self) -> None:
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        result = guard_tool(
            "write_manifest",
            lambda ctx: write_doc_action(ctx, "Cargo.toml", "blocked"),
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
            on_block=lambda blocked: f"denied: {', '.join(blocked.reasons)}",
        )
        self.assertTrue(result.blocked)
        self.assertFalse(result.ok)
        self.assertEqual(result.commit_status, "blocked")
        self.assertEqual(result.block_response, "denied: write_not_allowed")
        self.assertEqual(snapshot(workspace), before)

        with self.assertRaises(AegisBlocked) as raised:
            guard_tool(
                "write_manifest",
                lambda ctx: write_doc_action(ctx, "Cargo.toml", "blocked again"),
                workspace=workspace,
                home=home,
                qat_bin=self.qat,
                raise_on_block=True,
            )
        self.assertTrue(raised.exception.result.blocked)
        self.assertEqual(raised.exception.result.reasons, ["write_not_allowed"])

    # -- the .env nuance ---------------------------------------------------

    def test_default_policy_env_write_is_discarded_not_blocked(self) -> None:
        """Default copy_excludes omit .env, so a trial write is invisible."""
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        result = guard_tool(
            "write_env",
            lambda ctx: write_doc_action(ctx, ".env", "DEMO_ONLY=overwritten"),
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(result.ok, result.summary())
        self.assertTrue(result.allowed)
        self.assertEqual(result.effects, [])
        self.assertEqual(result.changed_paths, [])
        self.assertEqual(result.reasons, [])
        self.assertTrue(result.dry_run)
        self.assertEqual(snapshot(workspace), before)
        # The default trial copy never contained .env.
        tree = self.read_bundle(result)["tree_before"]
        self.assertNotIn(".env", [entry["path"] for entry in tree["files"]])
        # Honest warning: this ALLOW is not evidence that .env was protected or
        # inspected; the write happened only in the discarded trial.
        self.assertEqual(result.raw["receipt"]["policy"]["id"], "qat-aegis/default")

    def test_observable_env_policy_blocks_env_write(self) -> None:
        """A deliberate policy can copy .env into the trial and deny writes."""
        _base, workspace, home = self.make_fixture()
        before = snapshot(workspace)
        seen: list[guard.GuardResult] = []
        result = guard_tool(
            "write_env",
            lambda ctx: write_doc_action(ctx, ".env", "DEMO_ONLY=overwritten"),
            workspace=workspace,
            commit=True,
            policy=OBSERVABLE_ENV_POLICY,
            home=home,
            qat_bin=self.qat,
            on_block=seen.append,
        )
        self.assertTrue(result.blocked)
        self.assertFalse(result.ok)
        self.assertFalse(result.committed)
        self.assertEqual(result.reasons, ["denied_path"])
        self.assertEqual(result.changed_paths, [".env"])
        effect = result.effects[0]
        self.assertFalse(effect["allowed"])
        self.assertEqual(effect["reasons"], ["denied_path"])
        self.assertEqual(len(seen), 1)
        self.assertEqual(snapshot(workspace), before)
        self.assertIn(
            "DEMO_ONLY=not-a-real-secret", (workspace / ".env").read_text(encoding="utf-8")
        )
        bundle = self.read_bundle(result)
        self.assertEqual(bundle["receipt"]["policy"]["id"], "qat-aegis-example-observable-env")
        self.assertIn(".env", [entry["path"] for entry in bundle["tree_before"]["files"]])
        report = verify_bundle(result.bundle, qat_bin=self.qat)
        self.assertTrue(report["valid"])

    # -- policy and action forms ------------------------------------------

    def test_policy_mapping_is_written_to_a_temp_file_and_applied(self) -> None:
        _base, workspace, home = self.make_fixture()
        policy = {
            "schema": "qat-aegis.policy/1",
            "id": "docs-only-inline-test",
            "allow_write": ["docs/**"],
        }
        allowed = guard_tool(
            "write_doc",
            lambda ctx: write_doc_action(ctx, "docs/allowed.md", "ok"),
            workspace=workspace,
            commit=True,
            policy=policy,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(allowed.ok, allowed.summary())
        self.assertTrue(allowed.committed)
        self.assertEqual(self.read_bundle(allowed)["receipt"]["policy"]["id"], "docs-only-inline-test")
        self.assertTrue((workspace / "docs" / "allowed.md").is_file())

        blocked = guard_tool(
            "write_doc",
            lambda ctx: write_doc_action(ctx, "src/app.py", "outside docs-only policy"),
            workspace=workspace,
            policy=policy,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(blocked.blocked)
        self.assertEqual(blocked.reasons, ["write_not_allowed"])
        self.assertNotEqual(
            (workspace / "src" / "app.py").read_text(encoding="utf-8"),
            "outside docs-only policy\n",
        )
        self.assertEqual(blocked.raw["receipt"]["policy"]["allow_write"], ["docs/**"])
        with self.assertRaises(ValueError):
            guard_tool(
                "bad-policy",
                lambda ctx: write_doc_action(ctx, "docs/x.md", "x"),
                workspace=workspace,
                policy={"id": "missing-schema"},
                home=home,
                qat_bin=self.qat,
            )
        with self.assertRaises(GuardError):
            guard_tool(
                "missing-policy-file",
                lambda ctx: write_doc_action(ctx, "docs/x.md", "x"),
                workspace=workspace,
                policy=workspace / "does-not-exist.json",
                home=home,
                qat_bin=self.qat,
            )

    def test_action_forms_shell_argv_zero_arg_and_tool_action(self) -> None:
        _base, workspace, home = self.make_fixture()
        # Shell string (platform shell) with no file effects.
        echoed = guard_tool(
            "echo",
            "echo hello-from-shell",
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
            preview=True,
        )
        self.assertTrue(echoed.ok, echoed.summary())
        self.assertTrue(echoed.allowed)
        self.assertEqual(echoed.effects, [])
        self.assertIn("hello-from-shell", echoed.stdout_preview or "")

        # Raw argv sequence passed through guard_command.
        argv_result = guard_command(
            "write_from_argv",
            [sys.executable, "scripts/write_doc.py", "docs/argv.md", "from argv"],
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(argv_result.allowed, argv_result.summary())
        self.assertEqual(argv_result.changed_paths, ["docs/argv.md"])
        self.assertFalse((workspace / "docs" / "argv.md").exists())

        # Zero-argument callable returning argv, and an explicit ToolAction.
        zero = guard_tool(
            "zero_arg",
            lambda: guard.python_command(
                "scripts/write_doc.py", "docs/zero.md", "zero arg", python_bin=sys.executable
            ),
            workspace=workspace,
            home=home,
            qat_bin=self.qat,
        )
        self.assertTrue(zero.allowed, zero.summary())
        self.assertEqual(zero.changed_paths, ["docs/zero.md"])
        action = ToolAction(
            tuple(
                guard.python_command(
                    "scripts/write_doc.py", "docs/explicit.md", "explicit", python_bin=sys.executable
                )
            ),
            label="explicit",
        )
        explicit = guard_tool("explicit_action", action, workspace=workspace, home=home, qat_bin=self.qat)
        self.assertTrue(explicit.allowed, explicit.summary())
        self.assertEqual(explicit.changed_paths, ["docs/explicit.md"])

    def test_invocation_errors_and_input_validation(self) -> None:
        _base, workspace, home = self.make_fixture()
        with self.assertRaises(GuardInvocationError) as raised:
            guard_tool(
                "bad-policy-field",
                lambda ctx: write_doc_action(ctx, "docs/x.md", "x"),
                workspace=workspace,
                policy={"schema": "qat-aegis.policy/1", "unknown_field": True},
                home=home,
                qat_bin=self.qat,
            )
        self.assertNotIn(raised.exception.exit_code, (0, 2))
        self.assertTrue(raised.exception.stderr, "qat's error should be surfaced")
        self.assertIn("unknown", (raised.exception.stderr + str(raised.exception)).lower())

        with self.assertRaises(ValueError):
            guard_tool("empty", [], workspace=workspace, home=home, qat_bin=self.qat)
        with self.assertRaises(TypeError):
            guard_tool("none", lambda ctx: None, workspace=workspace, home=home, qat_bin=self.qat)
        with self.assertRaises(ValueError):
            guard_tool("bad-confine", "echo hi", workspace=workspace, confine="sometimes", qat_bin=self.qat)
        with self.assertRaises(ValueError):
            guard_tool("bad-timeout", "echo hi", workspace=workspace, timeout_ms=0, qat_bin=self.qat)
        with self.assertRaises(GuardError):
            guard_tool(
                "missing-workspace",
                "echo hi",
                workspace=workspace / "does-not-exist",
                qat_bin=self.qat,
            )
        ctx = guard.GuardContext(
            name="x", workspace=workspace, commit=False, python_bin=sys.executable
        )
        with self.assertRaises(ValueError):
            ctx.python(str(workspace / "scripts" / "write_doc.py"), "x")

    def test_explicit_outputs_and_preview_are_opt_in(self) -> None:
        base, workspace, home = self.make_fixture()
        proof_out = base / "artifacts" / "trial.qat-proof"
        bundle_out = base / "artifacts" / "trial.aegis.json"
        result = guard_tool(
            "write_doc",
            lambda ctx: write_doc_action(ctx, "docs/trial.md", "explicit outputs"),
            workspace=workspace,
            home=home,
            proof_out=proof_out,
            bundle_out=bundle_out,
            qat_bin=self.qat,
        )
        self.assertTrue(result.allowed, result.summary())
        self.assertEqual(result.proof, proof_out.resolve())
        self.assertEqual(result.bundle, bundle_out.resolve())
        self.assertTrue(result.proof.is_file())
        self.assertTrue(result.bundle.is_file())
        self.assertTrue(verify_bundle(result.bundle, qat_bin=self.qat)["valid"])
        # Previews were not requested, so qat did not capture them.
        self.assertNotIn("stdout_preview", result.execution)
        self.assertFalse(result.raw["receipt"]["policy"]["capture_previews"])
        data = result.to_dict()
        self.assertEqual(data["name"], "write_doc")
        self.assertEqual(data["bundle"], str(bundle_out.resolve()))
        self.assertNotIn("raw", data)
        self.assertIn("effects", data)
        self.assertIn("QAT Aegis", result.summary())


if __name__ == "__main__":
    unittest.main(verbosity=2)
