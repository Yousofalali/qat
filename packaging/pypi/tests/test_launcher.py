"""Launcher tests against a local fake GitHub release."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from qat_proxy import cli  # noqa: E402


def workspace_version() -> str:
    cargo = Path(__file__).resolve().parents[3] / "Cargo.toml"
    for line in cargo.read_text(encoding="utf-8").splitlines():
        if line.startswith("version = "):
            return line.split("=", 1)[1].strip().strip('"')
    raise AssertionError("Cargo.toml has no workspace version")


class FakeRelease:
    def __init__(self, mismatch: bool = False, signature: bool = False) -> None:
        self.mismatch = mismatch
        self.signature = signature
        self.archive_name = f"qat-v{cli.__version__}-linux-x64.tar.gz"
        self.archive = self._build_archive()
        digest = hashlib.sha256(self.archive).hexdigest()
        if mismatch:
            digest = "0" * 64
        self.sums = f"{digest}  {self.archive_name}\n".encode("utf-8")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _build_archive(self) -> bytes:
        script = (
            "#!/bin/sh\n"
            'printf "%s\\n" "$@" > "$QAT_FAKE_LOG"\n'
            "exit 0\n"
        ).encode("utf-8")
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            info = tarfile.TarInfo("qat/qat")
            info.size = len(script)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(script))
        return buffer.getvalue()

    def _handler(self):
        release = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A003
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == f"/releases/tags/v{cli.__version__}":
                    assets = [
                        {
                            "name": release.archive_name,
                            "browser_download_url": f"{release.base}/assets/{release.archive_name}",
                        },
                        {
                            "name": "SHA256SUMS.txt",
                            "browser_download_url": f"{release.base}/assets/SHA256SUMS.txt",
                        },
                    ]
                    if release.signature:
                        assets.append(
                            {
                                "name": "SHA256SUMS.txt.sig",
                                "browser_download_url": f"{release.base}/assets/SHA256SUMS.txt.sig",
                            }
                        )
                    body = json.dumps(
                        {"tag_name": f"v{cli.__version__}", "assets": assets}
                    ).encode("utf-8")
                    self._send(200, body, "application/json")
                    return
                if self.path == f"/assets/{release.archive_name}":
                    self._send(200, release.archive, "application/octet-stream")
                    return
                if self.path == "/assets/SHA256SUMS.txt":
                    self._send(200, release.sums, "text/plain")
                    return
                self._send(404, b"missing", "text/plain")

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


class LauncherTests(unittest.TestCase):
    def test_platform_assets_match_published_release_targets(self) -> None:
        platforms = [
            ("win32", "AMD64", ("-windows-x64.zip", "zip"), 2**63),
            ("linux", "x86_64", ("-linux-x64.tar.gz", "tar.gz"), 2**63),
            ("linux", "aarch64", ("-linux-arm64.tar.gz", "tar.gz"), 2**63),
            ("darwin", "x86_64", ("-darwin-x64.tar.gz", "tar.gz"), 2**63),
            ("darwin", "arm64", ("-darwin-arm64.tar.gz", "tar.gz"), 2**63),
        ]
        for system, machine, expected, maxsize in platforms:
            with self.subTest(system=system, machine=machine):
                with patch.object(cli.sys, "platform", system):
                    with patch.object(cli.sys, "maxsize", maxsize):
                        with patch.object(cli.platform, "machine", return_value=machine):
                            self.assertEqual(cli._platform_asset(), expected)

        with patch.object(cli.sys, "platform", "win32"):
            with patch.object(cli.sys, "maxsize", 2**63):
                with patch.object(cli.platform, "machine", return_value="arm64"):
                    self.assertIsNone(cli._platform_asset())

    def test_versions_match_workspace(self) -> None:
        version = workspace_version()
        self.assertEqual(cli.__version__, version)
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{version}"', pyproject)
        npm = json.loads(
            (ROOT.parent / "npm" / "package.json").read_text(encoding="utf-8")
        )
        self.assertEqual(npm["version"], version)

    def test_fake_release_download_verifies_checksum_and_forwards_proof_out(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("fake linux tarball path is exercised on Linux")
        release = FakeRelease()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cache = Path(tmp) / "cache"
                log = Path(tmp) / "argv.txt"
                empty_bin = Path(tmp) / "empty-bin"
                empty_bin.mkdir()
                previous = {
                    key: os.environ.get(key)
                    for key in ("QAT_RELEASE_BASE", "QAT_CACHE_DIR", "QAT_FAKE_LOG", "PATH", "QAT_BIN")
                }
                os.environ["QAT_RELEASE_BASE"] = release.base
                os.environ["QAT_CACHE_DIR"] = str(cache)
                os.environ["QAT_FAKE_LOG"] = str(log)
                os.environ["PATH"] = str(empty_bin)
                os.environ.pop("QAT_BIN", None)
                try:
                    code = cli.main(
                        [
                            "--auto-scope",
                            "--proof-out",
                            "session.qat-proof",
                            "--",
                            "python",
                            "server.py",
                        ]
                    )
                finally:
                    for key, value in previous.items():
                        if value is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = value
                self.assertEqual(code, 0, "launcher should download the fake release")
                self.assertTrue(log.is_file(), "fake qat was not executed")
                forwarded = log.read_text(encoding="utf-8").splitlines()
                self.assertEqual(forwarded[0], "proxy")
                self.assertIn("--proof-out", forwarded)
                self.assertIn("session.qat-proof", forwarded)
                cached = cli.find_cached_binary(cache)
                self.assertIsNotNone(cached)
                self.assertTrue(Path(cached).stat().st_mode & stat.S_IXUSR)
                (cache / "current").write_text("v0.0.1\n", encoding="utf-8")
                self.assertIsNone(cli.find_cached_binary(cache))
                (cache / "current").write_text(f"v{cli.__version__}\n", encoding="utf-8")
                (cache / f"v{cli.__version__}.sha256-verified").unlink()
                self.assertIsNone(cli.find_cached_binary(cache))
        finally:
            release.close()

    def test_checksum_mismatch_refuses_to_run(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("fake linux tarball path is exercised on Linux")
        release = FakeRelease(mismatch=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.environ["QAT_RELEASE_BASE"] = release.base
                os.environ["QAT_CACHE_DIR"] = str(Path(tmp) / "cache")
                os.environ["PATH"] = str(Path(tmp) / "empty-bin")
                Path(os.environ["PATH"]).mkdir()
                os.environ.pop("QAT_BIN", None)
                with self.assertRaises(cli.ResolutionError) as raised:
                    cli.download_release(Path(os.environ["QAT_CACHE_DIR"]))
                self.assertIn("SHA-256 mismatch", str(raised.exception))
        finally:
            release.close()
            os.environ.pop("QAT_RELEASE_BASE", None)

    def test_signature_asset_is_refused_until_verification_lands(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("fake linux tarball path is exercised on Linux")
        release = FakeRelease(signature=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                os.environ["QAT_RELEASE_BASE"] = release.base
                with self.assertRaises(cli.ResolutionError) as raised:
                    cli.download_release(Path(tmp) / "cache")
                self.assertIn("does not yet verify a release signature", str(raised.exception))
        finally:
            release.close()
            os.environ.pop("QAT_RELEASE_BASE", None)


if __name__ == "__main__":
    unittest.main()
