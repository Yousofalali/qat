#!/usr/bin/env python3
"""One-command offline QAT Shield attack simulation.

Locates or builds the `qat` CLI, runs `qat demo --attack-sim --non-interactive`,
then re-verifies the SHA-256 receipt bundle. Standard library only.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def qat_bin() -> Path:
    env = os.environ.get("QAT_BIN")
    if env:
        return Path(env)
    names = ["qat.exe", "qat"] if os.name == "nt" else ["qat"]
    for profile in ("release", "debug"):
        for name in names:
            candidate = ROOT / "target" / profile / name
            if candidate.is_file():
                return candidate
    cargo = shutil.which("cargo")
    if not cargo:
        raise SystemExit("qat binary not found and cargo is not on PATH")
    subprocess.run(
        [cargo, "build", "-p", "qat-cli", "--locked"],
        cwd=ROOT,
        check=True,
    )
    for name in names:
        candidate = ROOT / "target" / "debug" / name
        if candidate.is_file():
            return candidate
    raise SystemExit("cargo build finished but the qat binary is missing")


def run(args: list[str]) -> None:
    completed = subprocess.run(args, cwd=ROOT)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)


def main() -> int:
    binary = qat_bin()
    home = Path(os.environ.get("QAT_ATTACK_SIM_HOME") or tempfile.mkdtemp(prefix="qat-shield-"))
    proof = Path(os.environ.get("QAT_ATTACK_SIM_PROOF") or home / "session.qat-proof")
    receipts = Path(os.environ.get("QAT_ATTACK_SIM_RECEIPTS") or home / "shield-receipts.json")
    home.mkdir(parents=True, exist_ok=True)
    run(
        [
            str(binary),
            "demo",
            "--attack-sim",
            "--non-interactive",
            "--home",
            str(home),
            "--proof-out",
            str(proof),
            "--receipts-out",
            str(receipts),
        ]
    )
    run([str(binary), "shield", "verify", "--receipts", str(receipts)])
    run([str(binary), "proof", "verify", str(proof)])
    print(f"verified receipts: {receipts}")
    print(f"verified proof:    {proof}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
