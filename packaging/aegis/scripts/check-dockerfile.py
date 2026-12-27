#!/usr/bin/env python3
"""Static checks for packaging/aegis/docker/Dockerfile{,.source}.

Validates the Dockerfiles and smoke script without a Docker daemon: required
OCI labels, non-root user, HEALTHCHECK/ENTRYPOINT/CMD, no ADD or piped
curl|sh, and that every COPY source exists (staged context or repo root).
Actual `docker build` runs in .github/workflows/aegis-publish.yml.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DOCKER_DIR = ROOT / "packaging" / "aegis" / "docker"
DEFAULT_CONTEXT = ROOT / "packaging" / "aegis" / "dist" / "docker-context"
EXPECTED_STAGED = {
    "qat",
    "qat-aegis-smoke.sh",
    "LICENSE",
    "NOTICE",
    "examples/allowed.aegis.json",
    "examples/blocked.aegis.json",
    "examples/allowed.qat-proof",
    "examples/blocked.qat-proof",
    "examples/tampered.aegis.json",
}


def logical_lines(text: str) -> list[str]:
    result: list[str] = []
    current = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not current and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.endswith("\\"):
            current += line[:-1].rstrip() + " "
        else:
            current += line.strip()
            if current.strip():
                result.append(current.strip())
            current = ""
    if current.strip():
        result.append(current.strip())
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--context", default=str(DEFAULT_CONTEXT), help="staged Docker build context")
    parser.add_argument("--skip-shellcheck", action="store_true")
    args = parser.parse_args()
    errors: list[str] = []
    checks: list[str] = []

    def check(condition: bool, message: str) -> None:
        if condition:
            checks.append(message)
        else:
            errors.append(message)
            print(f"ERROR  {message}", file=sys.stderr)

    for name in ("Dockerfile", "Dockerfile.source"):
        path = DOCKER_DIR / name
        if not path.is_file():
            errors.append(f"missing {path}")
            continue
        lines = logical_lines(path.read_text(encoding="utf-8"))
        joined = "\n".join(lines)
        instructions = [line.split(None, 1)[0].upper() for line in lines]
        checks.append(f"{name}: parsed {len(lines)} instructions")
        check("FROM" in instructions, f"{name}: has FROM")
        check("ADD" not in instructions, f"{name}: does not use ADD")
        check("USER" in instructions, f"{name}: sets a non-root USER")
        user_lines = [line for line in lines if line.upper().startswith("USER ")]
        check(
            any(not re.search(r"\b(root|0)\b", line.split(None, 1)[1]) for line in user_lines),
            f"{name}: USER is not root",
        )
        check("ENTRYPOINT" in instructions and "CMD" in instructions, f"{name}: sets ENTRYPOINT and CMD")
        check("HEALTHCHECK" in instructions, f"{name}: has HEALTHCHECK")
        check("org.opencontainers.image.source" in joined, f"{name}: has OCI source label")
        check("org.opencontainers.image.licenses" in joined, f"{name}: has OCI licenses label")
        check("org.opencontainers.image.version" in joined, f"{name}: has OCI version label")
        check(":latest" not in joined.lower(), f"{name}: no :latest base image")
        check("curl" not in joined.lower() and "wget" not in joined.lower(), f"{name}: does not download at build/run time")
        check("apt-get" not in joined.lower(), f"{name}: no apt-get package installation")
        check(not re.search(r"(?i)(token|password|secret)\s*=", joined), f"{name}: no credential-looking defaults")
        copy_lines = [line for line in lines if line.upper().startswith("COPY ")]
        if name == "Dockerfile":
            context = Path(args.context).resolve()
            for line in copy_lines:
                tokens = line.split()
                sources = [t for t in tokens[1:-1] if not t.startswith("--")]
                for source in sources:
                    if source.startswith("--from"):
                        continue
                    target = context / source.rstrip("/")
                    if source.endswith("/"):
                        ok = target.is_dir() and any(target.iterdir())
                    else:
                        ok = target.is_file()
                    check(ok, f"{name}: COPY source {source!r} exists in staged context")
            if context.is_dir():
                present = {p.relative_to(context).as_posix() for p in context.rglob("*") if p.is_file()}
                check(EXPECTED_STAGED <= present, f"{name}: staged context contains all expected files")
            else:
                check(False, f"{name}: staged context not found at {context} (run stage-docker-context.py)")
        else:
            for line in copy_lines:
                tokens = line.split()
                if "--from" in line:
                    continue
                sources = [t for t in tokens[1:-1] if not t.startswith("--")]
                for source in sources:
                    target = (ROOT / source.rstrip("/")).resolve()
                    ok = target.is_dir() or target.is_file()
                    check(ok, f"{name}: COPY source {source!r} exists in repository")
            check("COPY --from=builder" in joined, f"{name}: copies the built binary from the builder stage")
            check("cargo build --release --locked -p qat-cli --bin qat" in joined, f"{name}: builds qat-cli with --locked")

    smoke = DOCKER_DIR / "qat-aegis-smoke.sh"
    check(smoke.is_file(), "smoke script exists")
    if smoke.is_file():
        text = smoke.read_text(encoding="utf-8")
        check(text.startswith("#!/bin/sh\n"), "smoke script has a /bin/sh shebang")
        check("\r\n" not in text, "smoke script has LF line endings")
        for needle in ("allowed.aegis.json", "blocked.aegis.json", "tampered.aegis.json", "allowed.qat-proof", "aegis compose"):
            check(needle in text, f"smoke script exercises {needle}")
        check("tampered bundle was accepted" in text, "smoke script fails if the tampered bundle is accepted")
        bash = shutil.which("bash")
        if bash and not args.skip_shellcheck:
            proc = subprocess.run([bash, "-n", str(smoke)], capture_output=True, text=True)
            check(proc.returncode == 0, f"bash -n smoke script ({proc.stderr.strip() or 'ok'})")
        else:
            checks.append("bash -n smoke script skipped (bash not on PATH)")
    for line in checks:
        print(f"OK  {line}")
    if errors:
        print(f"\nFAILED: {len(errors)} Dockerfile check(s) failed.", file=sys.stderr)
        return 1
    print(f"\nOK  Dockerfile static checks passed ({len(checks)} checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
