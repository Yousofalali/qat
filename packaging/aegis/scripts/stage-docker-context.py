#!/usr/bin/env python3
"""Stage the small build context for packaging/aegis/docker/Dockerfile.

The prebuilt-binary Dockerfile expects: qat (Linux ELF binary),
qat-aegis-smoke.sh, examples/{allowed,blocked}.aegis.json,
examples/{allowed,blocked}.qat-proof, examples/tampered.aegis.json, LICENSE,
NOTICE. This script copies those files, records SHA-256 hashes and refuses a
non-ELF binary unless --allow-non-linux is passed for structural testing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUT = ROOT / "packaging" / "aegis" / "dist" / "docker-context"
EXAMPLES = ROOT / "examples" / "aegis-demo"
TAMPERED = ROOT / "docs" / "wasm" / "sample-tampered.aegis.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qat-bin", required=True, help="path to a Linux qat binary")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output context directory")
    parser.add_argument("--version", default=None, help="package version recorded in context.json")
    parser.add_argument("--revision", default=os.environ.get("GITHUB_SHA", "unknown"), help="source revision recorded in context.json")
    parser.add_argument("--allow-non-linux", action="store_true", help="allow a non-ELF binary (structure checks only; never for a real image)")
    args = parser.parse_args()

    qat_bin = Path(args.qat_bin).resolve()
    if not qat_bin.is_file():
        print(f"ERROR: qat binary not found: {qat_bin}", file=sys.stderr)
        return 1
    head = qat_bin.read_bytes()[:4]
    is_elf = head == b"\x7fELF"
    if not is_elf and not args.allow_non_linux:
        print(
            "ERROR: qat binary is not a Linux ELF executable. Pass --allow-non-linux only for "
            "structural checks of the staging directory, never to build/push an image.",
            file=sys.stderr,
        )
        return 1

    out = Path(args.out).resolve()
    dist_root = (ROOT / "packaging" / "aegis" / "dist").resolve()
    if out == ROOT or out.parent == out or (dist_root not in out.parents and out != DEFAULT_OUT):
        print(f"ERROR: refusing to clean unexpected output directory: {out}", file=sys.stderr)
        return 1
    if out.exists():
        shutil.rmtree(out)
    (out / "examples").mkdir(parents=True, exist_ok=True)

    version = args.version
    if not version:
        import re
        match = re.search(r'(?m)^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        version = match.group(1) if match else "0.0.0"

    copied: list[tuple[Path, Path]] = [
        (qat_bin, out / "qat"),
        (ROOT / "packaging" / "aegis" / "docker" / "qat-aegis-smoke.sh", out / "qat-aegis-smoke.sh"),
        (EXAMPLES / "allowed.aegis.json", out / "examples" / "allowed.aegis.json"),
        (EXAMPLES / "blocked.aegis.json", out / "examples" / "blocked.aegis.json"),
        (EXAMPLES / "allowed.qat-proof", out / "examples" / "allowed.qat-proof"),
        (EXAMPLES / "blocked.qat-proof", out / "examples" / "blocked.qat-proof"),
        (TAMPERED, out / "examples" / "tampered.aegis.json"),
        (ROOT / "LICENSE", out / "LICENSE"),
        (ROOT / "NOTICE", out / "NOTICE"),
    ]
    files: dict[str, dict] = {}
    for source, destination in copied:
        if not source.is_file():
            print(f"ERROR: missing staging input: {source}", file=sys.stderr)
            return 1
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        mode = 0o755 if destination.name in {"qat", "qat-aegis-smoke.sh"} else 0o644
        os.chmod(destination, mode)
        rel = destination.relative_to(out).as_posix()
        files[rel] = {"sha256": sha256(destination), "size": destination.stat().st_size, "source": str(source.relative_to(ROOT)).replace(os.sep, "/") if source.is_relative_to(ROOT) else str(source)}

    context = {
        "schema": "qat-aegis.docker-context/1",
        "version": version,
        "revision": args.revision,
        "linux_elf": is_elf,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
        "note": "Staged build context for packaging/aegis/docker/Dockerfile. Do not commit; regenerate per build.",
    }
    (out / "context.json").write_text(json.dumps(context, indent=2) + "\n", encoding="utf-8")
    sums = []
    for rel in sorted(files):
        sums.append(f"{files[rel]['sha256']}  {rel}")
    sums.append(f"{sha256(out / 'context.json')}  context.json")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    print(f"staged docker context: {out}")
    print(f"  version={version} revision={args.revision} linux_elf={is_elf} files={len(files) + 1}")
    if not is_elf:
        print("WARNING: non-ELF binary staged with --allow-non-linux; do NOT run docker build with this context.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

