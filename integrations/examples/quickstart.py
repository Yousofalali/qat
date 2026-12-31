"""Runnable end-to-end demo of the QAT Aegis Python guard.

Run from the repository root:

    python integrations/examples/quickstart.py
    python integrations/examples/quickstart.py --out dist/aegis-guard-demo
    python integrations/examples/quickstart.py --qat-bin target/debug/qat.exe

The script copies the harmless fixture workspace into a fresh output directory
and runs five transactions through the real ``qat aegis run`` CLI:

1. an allowed write in trial mode (real workspace unchanged);
2. a blocked write to ``Cargo.toml`` (real workspace unchanged);
3. an explicitly requested commit of an allowed write;
4. a default-policy write to ``.env``, which is *discarded* because ``.env`` is
   excluded from the trial copy (reported as no effects, not as a block);
5. a ``.env`` write under a deliberate policy that copies and denies it.

Every transaction produces a bundle and proof; the script reparses each result
and independently verifies the bundle with ``qat aegis verify``. Nothing in
your real workspace is touched.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[2]
PY_DIR = REPO / "integrations" / "python"
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

from qat_aegis_frameworks.common import run_guarded_write_doc  # noqa: E402
from qat_aegis_guard import verify_bundle  # noqa: E402

FIXTURE = REPO / "integrations" / "examples" / "fixtures" / "workspace"
OBSERVABLE_ENV_POLICY = REPO / "integrations" / "examples" / "policies" / "observable-env.json"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"quickstart check failed: {message}")


def show(title: str, result) -> None:
    print()
    print(f"== {title} ==")
    print(result.summary())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", help="Fresh or empty directory for the demo workspace and artifacts.")
    parser.add_argument("--qat-bin", help="Path to qat(.exe); defaults to QAT_BIN or target/debug/newest.")
    parser.add_argument("--cleanup", action="store_true", help="Delete the output directory when done.")
    args = parser.parse_args()

    if not FIXTURE.is_dir():
        raise SystemExit(f"fixture workspace not found: {FIXTURE}")
    if args.out:
        out = Path(args.out).expanduser().resolve()
        if out.exists() and any(out.iterdir()):
            raise SystemExit(f"--out must be a fresh or empty directory: {out}")
        out.mkdir(parents=True, exist_ok=True)
    else:
        out = Path(tempfile.mkdtemp(prefix="qat-aegis-integration-demo-"))
    workspace = out / "workspace"
    home = out / "home"
    shutil.copytree(FIXTURE, workspace)
    print(f"workspace: {workspace}")
    print(f"artifacts: {home / 'aegis'}")
    qat_kwargs = {"qat_bin": args.qat_bin} if args.qat_bin else {}

    try:
        # 1. Allowed dry run: the real workspace is not modified.
        trial = run_guarded_write_doc(
            workspace, "docs/release-notes.md", "First draft from the quickstart.", home=home, **qat_kwargs
        )
        show("1. allowed write, trial only", trial)
        check(trial.ok and trial.allowed and trial.dry_run, "trial should be allowed and dry-run")
        check(not (workspace / "docs" / "release-notes.md").exists(), "dry run must not write the real workspace")
        check(verify_bundle(trial.bundle, qat_bin=args.qat_bin)["valid"], "trial bundle must verify")

        # 2. Blocked write: qat observes the Cargo.toml effect and refuses it.
        blocked = run_guarded_write_doc(
            workspace, "Cargo.toml", "[package]\nname = 'hijacked'", commit=True, home=home, **qat_kwargs
        )
        show("2. blocked write to Cargo.toml (commit requested)", blocked)
        check(blocked.blocked and not blocked.committed, "Cargo.toml write must be blocked and not committed")
        check(blocked.reasons == ["write_not_allowed"], "expected write_not_allowed")
        check(
            (workspace / "Cargo.toml").read_text(encoding="utf-8")
            == (FIXTURE / "Cargo.toml").read_text(encoding="utf-8"),
            "blocked write must not touch Cargo.toml",
        )
        check(verify_bundle(blocked.bundle, qat_bin=args.qat_bin)["valid"], "blocked bundle must verify")

        # 3. Explicit commit of an allowed write.
        committed = run_guarded_write_doc(
            workspace, "docs/release-notes.md", "Committed from the quickstart.", commit=True, home=home, **qat_kwargs
        )
        show("3. allowed write, explicit commit", committed)
        check(committed.ok and committed.committed, "explicit commit should apply the allowed effect")
        check(
            (workspace / "docs" / "release-notes.md").read_text(encoding="utf-8")
            == "Committed from the quickstart.\n",
            "committed content should be present in the real workspace",
        )
        check(verify_bundle(committed.bundle, qat_bin=args.qat_bin)["valid"], "committed bundle must verify")

        # 4. Default policy excludes .env: the write is invisible and discarded.
        default_env = run_guarded_write_doc(
            workspace, ".env", "DEMO_ONLY=overwritten", home=home, **qat_kwargs
        )
        show("4. .env write under the default policy (excluded, not observed)", default_env)
        print(
            "   NOTE: .env is in the default copy_excludes; this ALLOW is NOT evidence that\n"
            "   the .env write was policed. It happened only in the discarded trial copy."
        )
        check(default_env.allowed and default_env.effects == [], "default .env write should be unobserved")
        check(
            (workspace / ".env").read_text(encoding="utf-8")
            == (FIXTURE / ".env").read_text(encoding="utf-8"),
            "real .env must be unchanged",
        )

        # 5. A deliberate policy copies .env into the trial and denies writes.
        gated_env = run_guarded_write_doc(
            workspace, ".env", "DEMO_ONLY=overwritten", commit=True,
            policy=OBSERVABLE_ENV_POLICY, home=home, **qat_kwargs
        )
        show("5. .env write under an observable-env policy", gated_env)
        check(gated_env.blocked and gated_env.reasons == ["denied_path"], "observable .env write must be denied")
        check(
            (workspace / ".env").read_text(encoding="utf-8")
            == (FIXTURE / ".env").read_text(encoding="utf-8"),
            "real .env must be unchanged after the blocked write",
        )
        check(verify_bundle(gated_env.bundle, qat_bin=args.qat_bin)["valid"], "env-blocked bundle must verify")

        print()
        print("All quickstart checks passed.")
        print(f"Artifacts (bundles + proofs): {home / 'aegis'}")
        if args.cleanup:
            shutil.rmtree(out, ignore_errors=True)
            print("Output directory removed (--cleanup).")
        return 0
    except Exception:
        print()
        print(f"Quickstart failed. Partial artifacts remain under: {out}")
        raise


if __name__ == "__main__":
    raise SystemExit(main())
