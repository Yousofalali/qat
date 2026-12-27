#!/usr/bin/env python3
"""Validate built Aegis artifacts without network access or publishing.

Checks wheel/sdist contents and RECORD hashes, the npm tarball allowlist and
metadata, the .crate contents and manifest, and (when supplied) the Docker
build context. Used locally and by .github/workflows/aegis-publish.yml before
any publish job can run.
"""
from __future__ import annotations

import argparse
import base64
import csv
import email.parser
import hashlib
import io
import json
import re
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


class Checker:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.passed: list[str] = []

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.passed.append(message)
            print(f"OK  {message}")
        else:
            self.errors.append(message)
            print(f"ERROR  {message}")


def safe_name(name: str) -> bool:
    if name.startswith("/") or "\\" in name:
        return False
    parts = name.split("/")
    return ".." not in parts and not re.match(r"^[A-Za-z]:", name)


def validate_python(c: Checker, dist: Path, version: str) -> None:
    wheel = dist / f"qat_proof-{version}-py3-none-any.whl"
    sdist = dist / f"qat_proof-{version}.tar.gz"
    c.check(wheel.is_file(), f"python: wheel exists ({wheel.name})")
    c.check(sdist.is_file(), f"python: sdist exists ({sdist.name})")
    if wheel.is_file():
        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            c.check(all(safe_name(n) for n in names), "python wheel: all member paths are safe")
            c.check(len(names) == len(set(names)), "python wheel: no duplicate members")
            required = {
                "qat_proof/__init__.py",
                "qat_proof/__main__.py",
                "qat_proof/cli.py",
                "qat_proof/proof.py",
                "qat_proof/_locate.py",
                "qat_proof/_sdk/__init__.py",
                "qat_proof/_sdk/qat_aegis.py",
                "qat_proof/_sdk/SYNC.json",
                f"qat_proof-{version}.dist-info/METADATA",
                f"qat_proof-{version}.dist-info/WHEEL",
                f"qat_proof-{version}.dist-info/RECORD",
                f"qat_proof-{version}.dist-info/entry_points.txt",
            }
            missing = required - set(names)
            c.check(not missing, f"python wheel: required files present ({sorted(missing) if missing else 'all'})")
            unexpected = [n for n in names if not (n.startswith("qat_proof/") or n.startswith(f"qat_proof-{version}.dist-info/"))]
            c.check(not unexpected, f"python wheel: no unexpected top-level files ({unexpected[:5]})")
            c.check(not any(n.endswith((".pyc", "__pycache__")) or "__pycache__" in n for n in names), "python wheel: no bytecode/cache files")
            meta_name = f"qat_proof-{version}.dist-info/METADATA"
            metadata = email.parser.Parser().parsestr(zf.read(meta_name).decode("utf-8"))
            c.check(metadata.get("Name") == "qat-proof", f"python wheel: METADATA Name={metadata.get('Name')!r}")
            c.check(metadata.get("Version") == version, f"python wheel: METADATA Version={metadata.get('Version')!r}")
            c.check((metadata.get("Requires-Python") or "").startswith(">=3.9"), f"python wheel: Requires-Python={metadata.get('Requires-Python')!r}")
            c.check(not metadata.get_all("Requires-Dist"), "python wheel: no Requires-Dist (zero runtime dependencies)")
            license_expr = (metadata.get("License-Expression") or metadata.get("License") or "").strip()
            c.check("Apache-2.0" in license_expr, f"python wheel: Apache-2.0 license metadata ({license_expr!r})")
            c.check(any(n.endswith("/licenses/LICENSE") or n.endswith("/LICENSE") for n in names), "python wheel: LICENSE bundled")
            c.check(any(n.endswith("/licenses/NOTICE") or n.endswith("/NOTICE") for n in names), "python wheel: NOTICE bundled")
            entry_points = zf.read(f"qat_proof-{version}.dist-info/entry_points.txt").decode("utf-8")
            c.check("qat-proof = qat_proof.cli:main" in entry_points, "python wheel: qat-proof console script declared")
            record_name = f"qat_proof-{version}.dist-info/RECORD"
            record = list(csv.reader(io.StringIO(zf.read(record_name).decode("utf-8"))))
            recorded = {row[0]: (row[1] if len(row) > 1 else "", row[2] if len(row) > 2 else "") for row in record if row}
            c.check(set(recorded) == set(names), "python wheel: RECORD lists every member")
            bad_hashes = []
            for name, (hash_field, size) in recorded.items():
                if name == record_name:
                    continue
                data = zf.read(name)
                if hash_field.startswith("sha256="):
                    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                    if digest != hash_field.split("=", 1)[1]:
                        bad_hashes.append(name)
                elif name in names:
                    bad_hashes.append(name)
                if size and int(size) != len(data):
                    bad_hashes.append(name)
            c.check(not bad_hashes, f"python wheel: RECORD hashes/sizes match ({bad_hashes[:3]})")
    if sdist.is_file():
        with tarfile.open(sdist, "r:gz") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            prefix = f"qat_proof-{version}/"
            c.check(all(n.startswith(prefix) and safe_name(n) for n in names), "python sdist: all members under qat_proof-<version>/ with safe paths")
            required = {
                prefix + "PKG-INFO",
                prefix + "pyproject.toml",
                prefix + "README.md",
                prefix + "LICENSE",
                prefix + "NOTICE",
                prefix + "src/qat_proof/__init__.py",
                prefix + "src/qat_proof/cli.py",
                prefix + "src/qat_proof/_sdk/qat_aegis.py",
                prefix + "src/qat_proof/_sdk/SYNC.json",
                prefix + "tests/test_qat_proof.py",
            }
            missing = required - set(names)
            c.check(not missing, f"python sdist: required files present ({sorted(missing) if missing else 'all'})")
            c.check(not any("__pycache__" in n or n.endswith(".pyc") for n in names), "python sdist: no bytecode/cache files")
            pkg_info = tf.extractfile(prefix + "PKG-INFO").read().decode("utf-8")
            c.check("Name: qat-proof" in pkg_info and f"Version: {version}" in pkg_info, "python sdist: PKG-INFO name/version")


def validate_node(c: Checker, tarball: Path, version: str) -> None:
    expected = f"steadywrk-qat-{version}.tgz"
    c.check(tarball.is_file(), f"npm: tarball exists ({tarball.name})")
    c.check(tarball.name == expected, f"npm: tarball name is {expected}")
    if not tarball.is_file():
        return
    with tarfile.open(tarball, "r:gz") as tf:
        names = [m.name for m in tf.getmembers() if m.isfile()]
        c.check(all(n.startswith("package/") and safe_name(n) for n in names), "npm: all members under package/ with safe paths")
        required = {
            "package/package.json",
            "package/bin/qat-aegis.js",
            "package/lib/index.mjs",
            "package/lib/extras.mjs",
            "package/lib/qat-aegis.mjs",
            "package/lib/SYNC.json",
            "package/README.md",
            "package/LICENSE",
            "package/NOTICE",
        }
        missing = required - set(names)
        c.check(not missing, f"npm: required files present ({sorted(missing) if missing else 'all'})")
        allowed_prefixes = ("package/bin/", "package/lib/")
        allowed_exact = {"package/package.json", "package/README.md", "package/LICENSE", "package/NOTICE"}
        unexpected = [n for n in names if n not in allowed_exact and not n.startswith(allowed_prefixes)]
        c.check(not unexpected, f"npm: tarball contains only allowlisted files ({unexpected[:5]})")
        c.check(not any("node_modules" in n or n.startswith("package/test/") for n in names), "npm: no node_modules or tests in tarball")
        manifest = json.loads(tf.extractfile("package/package.json").read().decode("utf-8"))
        c.check(manifest.get("name") == "@steadywrk/qat", f"npm: package name {manifest.get('name')!r}")
        c.check(manifest.get("version") == version, f"npm: package version {manifest.get('version')!r}")
        c.check(not manifest.get("dependencies") and not manifest.get("devDependencies"), "npm: zero dependencies")
        c.check(manifest.get("bin", {}).get("qat-aegis") == "bin/qat-aegis.js", "npm: qat-aegis bin declared")
        c.check(manifest.get("private") is not True, "npm: not marked private")
        shebang = tf.extractfile("package/bin/qat-aegis.js").read(80)
        c.check(shebang.startswith(b"#!/usr/bin/env node\n"), "npm: bin starts with node shebang")
        c.check("qat-aegis" in manifest.get("license", "") or manifest.get("license") == "Apache-2.0", f"npm: license {manifest.get('license')!r}")


def validate_crate(c: Checker, crate_file: Path, version: str) -> None:
    c.check(crate_file.is_file(), f"crate: package exists ({crate_file.name})")
    if not crate_file.is_file():
        return
    c.check(crate_file.name == f"qat-verify-{version}.crate", f"crate: file name is qat-verify-{version}.crate")
    with tarfile.open(crate_file, "r:gz") as tf:
        names = [m.name for m in tf.getmembers() if m.isfile()]
        prefix = f"qat-verify-{version}/"
        c.check(all(n.startswith(prefix) and safe_name(n) for n in names), "crate: all members under qat-verify-<version>/ with safe paths")
        required = {
            prefix + "Cargo.toml",
            prefix + "Cargo.lock",
            prefix + "README.md",
            prefix + "LICENSE",
            prefix + "NOTICE",
            prefix + "src/lib.rs",
            prefix + "src/main.rs",
            prefix + "tests/cli.rs",
        }
        missing = required - set(names)
        c.check(not missing, f"crate: required files present ({sorted(missing) if missing else 'all'})")
        cargo = tomllib.loads(tf.extractfile(prefix + "Cargo.toml").read().decode("utf-8"))
        package = cargo.get("package", {})
        c.check(package.get("name") == "qat-verify", f"crate: package name {package.get('name')!r}")
        c.check(package.get("version") == version, f"crate: package version {package.get('version')!r}")
        c.check(not cargo.get("dependencies"), "crate: zero dependencies")
        c.check(package.get("license") == "Apache-2.0", f"crate: license {package.get('license')!r}")
        readme = tf.extractfile(prefix + "README.md").read().decode("utf-8").lower()
        c.check("not published" in readme, "crate: README states not published")
        c.check("does not re-implement verification" in readme or "not an independent verifier" in readme, "crate: README states it is a thin wrapper, not an independent verifier")


def validate_docker_context(c: Checker, context: Path, version: str, allow_non_linux: bool) -> None:
    c.check(context.is_dir(), f"docker: context directory exists ({context})")
    if not context.is_dir():
        return
    required = {
        "qat",
        "qat-aegis-smoke.sh",
        "LICENSE",
        "NOTICE",
        "context.json",
        "SHA256SUMS",
        "examples/allowed.aegis.json",
        "examples/blocked.aegis.json",
        "examples/allowed.qat-proof",
        "examples/blocked.qat-proof",
        "examples/tampered.aegis.json",
    }
    present = {p.relative_to(context).as_posix() for p in context.rglob("*") if p.is_file()}
    c.check(required <= present, f"docker: context contains required files ({sorted(required - present)})")
    if "context.json" in present:
        meta = json.loads((context / "context.json").read_text(encoding="utf-8"))
        c.check(meta.get("version") == version, f"docker: context version {meta.get('version')!r}")
        c.check(meta.get("linux_elf") is True or allow_non_linux, f"docker: context binary is ELF (linux_elf={meta.get('linux_elf')})")
    if (context / "qat").is_file():
        head = (context / "qat").read_bytes()[:4]
        c.check(head == b"\x7fELF" or allow_non_linux, "docker: qat is a Linux ELF binary")
    if (context / "SHA256SUMS").is_file():
        bad = []
        for line in (context / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            expected, rel = line.split("  ", 1)
            target = context / rel
            if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != expected:
                bad.append(rel)
        c.check(not bad, f"docker: SHA256SUMS verified ({bad[:3]})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    parser.add_argument("--python-dist", help="directory containing qat_proof-*.whl and .tar.gz")
    parser.add_argument("--npm-tarball", help="path to steadywrk-qat-<version>.tgz")
    parser.add_argument("--crate", help="path to qat-verify-<version>.crate")
    parser.add_argument("--docker-context", help="staged Docker context directory")
    parser.add_argument("--allow-non-linux-docker", action="store_true", help="local structural check only")
    args = parser.parse_args()
    if not any((args.python_dist, args.npm_tarball, args.crate, args.docker_context)):
        parser.error("pass at least one artifact selector")
    c = Checker()
    if args.python_dist:
        validate_python(c, Path(args.python_dist), args.version)
    if args.npm_tarball:
        validate_node(c, Path(args.npm_tarball), args.version)
    if args.crate:
        validate_crate(c, Path(args.crate), args.version)
    if args.docker_context:
        validate_docker_context(c, Path(args.docker_context), args.version, args.allow_non_linux_docker)
    print(f"\n{'OK' if not c.errors else 'FAILED'}: {len(c.passed)} checks passed, {len(c.errors)} failed")
    return 0 if not c.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
