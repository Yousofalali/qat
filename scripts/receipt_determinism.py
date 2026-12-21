#!/usr/bin/env python3
"""Check that a .qat-proof verifies and that LF/CRLF copies keep the same head.

Prints the SHA-256 of the exact proof bytes so CI logs can compare hosts.
Verification is content-addressed; line endings must not change the head.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def verify(qat: Path, proof: Path) -> dict:
    completed = subprocess.run(
        [str(qat), "proof", "verify", str(proof)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if completed.returncode != 0:
        raise SystemExit(
            f"proof verify failed for {proof} exit {completed.returncode}\n{completed.stderr}\n{completed.stdout}"
        )
    return json.loads(completed.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qat", required=True, type=Path)
    parser.add_argument("--proof", required=True, type=Path)
    args = parser.parse_args()
    raw = args.proof.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    lf = verify(args.qat, args.proof)
    text = raw.decode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        crlf = Path(tmp) / "crlf.qat-proof"
        lf_path = Path(tmp) / "lf.qat-proof"
        lf_path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
        crlf.write_bytes(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        lf_copy = verify(args.qat, lf_path)
        crlf_copy = verify(args.qat, crlf)
    if not (lf.get("ok") and lf_copy.get("ok") and crlf_copy.get("ok")):
        raise SystemExit("proof verify did not return ok=true")
    if not (lf["head"] == lf_copy["head"] == crlf_copy["head"]):
        raise SystemExit("LF/CRLF copies produced different heads")
    print(
        json.dumps(
            {
                "ok": True,
                "proof_sha256": digest,
                "head": lf["head"],
                "records": lf["records"],
                "os": os.name,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
