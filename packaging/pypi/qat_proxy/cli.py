"""qat-proxy — zero-dependency launcher for the QAT release binary.

This module intentionally contains no QAT policy logic. It resolves an
existing ``qat`` binary (or downloads the official release asset), then runs
``qat proxy <args>`` with inherited stdio and returns the child's exit code.

Resolution order:

1. ``QAT_BIN`` environment variable (path to an existing qat / qat.exe)
2. ``qat`` / ``qat.exe`` on ``PATH``
3. a previously downloaded binary in the user cache directory
4. the latest official GitHub release asset for this platform
   (Windows x64 zip, Linux x64 tar.gz)

All diagnostics go to stderr so stdout stays reserved for ``qat proxy``'s
JSON-RPC stream.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional, Sequence

__version__ = "1.2.0"

REPO = "Yousofalali/qat"
API_LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_URL = f"https://github.com/{REPO}/releases"
USER_AGENT = f"qat-proxy/{__version__} (PyPI; +https://github.com/{REPO})"
SAFE_TAG = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_REDIRECTS = 10


class ResolutionError(RuntimeError):
    """Raised when no usable qat binary can be resolved or downloaded."""


def _help_text() -> str:
    return "\n".join(
        [
            f"qat-proxy {__version__} - thin launcher for the QAT release binary",
            "",
            "Usage:",
            "  uvx qat-proxy -- --mcp [QAT PROXY OPTIONS] -- <SERVER_CMD...>",
            "  qat-proxy [--] [QAT PROXY OPTIONS] -- <SERVER_CMD...>",
            "",
            "Runs `qat proxy` with the arguments you pass. It does not reimplement QAT:",
            "it finds an existing qat binary or downloads the official release asset.",
            "",
            "Wrapper options (recognised only as the first argument):",
            "  -h, --help      Show this help and exit",
            "  -V, --version   Print the wrapper version and exit",
            "  --              Forward everything after it to `qat proxy`",
            "",
            "To see qat proxy's own help:",
            "  qat-proxy -- --help",
            "  uvx qat-proxy -- -- --help",
            "",
            "Binary resolution order:",
            "  1. QAT_BIN environment variable (absolute path to qat / qat.exe)",
            "  2. qat / qat.exe on PATH",
            "  3. previously downloaded binary in the cache directory",
            "  4. latest GitHub release asset for the current platform",
            "     (Windows x64 zip, Linux x64 tar.gz; HTTPS download, stdlib extraction)",
            "",
            "Environment:",
            "  QAT_BIN        Path to an existing qat / qat.exe binary (takes priority)",
            "  QAT_CACHE_DIR  Override the download cache directory",
            r"                 (default: %LOCALAPPDATA%\qat-proxy on Windows,",
            "                  $XDG_CACHE_HOME/qat-proxy or ~/.cache/qat-proxy on Linux)",
            "",
            "Status: source package only - NOT published to PyPI yet.",
            f"Docs and releases: {RELEASES_URL}",
            "",
        ]
    )


def _print_hints() -> None:
    print(
        "\n".join(
            [
                "",
                "Could not find or download a QAT binary. Options:",
                "  - set QAT_BIN to the full path of an existing qat / qat.exe",
                "  - put qat / qat.exe on PATH",
                f"  - download a release manually from {RELEASES_URL}",
                "  - on Windows x64 and Linux x64 this wrapper can download the latest release itself;",
                "    check your network or proxy settings and retry",
                "",
            ]
        ),
        file=sys.stderr,
    )


def get_cache_dir() -> Path:
    """Return the qat-proxy download cache directory."""
    override = os.environ.get("QAT_CACHE_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "qat-proxy"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "qat-proxy"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "qat-proxy"


def _binary_name() -> str:
    return "qat.exe" if sys.platform == "win32" else "qat"


def find_qat_binary(root: Path) -> Optional[str]:
    """Find a qat binary inside an extracted release tree; None if absent."""
    if not root.is_dir():
        return None
    exe = _binary_name()
    for candidate in (root / "qat" / exe, root / "bin" / exe, root / exe):
        if candidate.is_file():
            return str(candidate)
    # Layout drift fallback.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".git"}]
        if exe in filenames:
            return str(Path(dirpath) / exe)
    return None


def find_cached_binary(cache_dir: Path) -> Optional[str]:
    """Return the cached qat binary recorded by the `current` pointer, if any."""
    try:
        tag = (cache_dir / "current").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not SAFE_TAG.match(tag):
        return None
    return find_qat_binary(cache_dir / tag)


def _platform_asset() -> Optional[tuple]:
    """Return (asset suffix, extraction kind) for this platform, or None."""
    machine = platform.machine().lower()
    if sys.platform == "win32" and machine in {"amd64", "x86_64"} and sys.maxsize > 2**32:
        return ("-windows-x64.zip", "zip")
    if sys.platform.startswith("linux") and machine in {"x86_64", "amd64"}:
        return ("-linux-x64.tar.gz", "tar.gz")
    return None


def _http_get(url: str, timeout: float = 60.0):
    """Open an HTTPS URL (urllib follows redirects); enforce HTTPS."""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json, application/octet-stream",
        },
    )
    response = urllib.request.urlopen(request, timeout=timeout)
    if not response.geturl().startswith("https://"):
        response.close()
        raise ResolutionError("refusing to use a non-HTTPS response URL")
    return response


def _safe_extract_tar(archive: Path, dest: Path) -> None:
    """Extract a .tar.gz, rejecting path traversal and out-of-tree links."""
    dest_root = dest.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf.getmembers():
            target = (dest_root / member.name).resolve()
            if os.path.commonpath([str(dest_root), str(target)]) != str(dest_root):
                raise ResolutionError(
                    f"refusing unsafe path in {archive.name}: {member.name}"
                )
            if member.issym() or member.islnk():
                if os.path.isabs(member.linkname):
                    raise ResolutionError(
                        f"refusing absolute link in {archive.name}: {member.name}"
                    )
                link_base = target.parent if member.issym() else dest_root
                link_target = (link_base / member.linkname).resolve()
                if os.path.commonpath([str(dest_root), str(link_target)]) != str(dest_root):
                    raise ResolutionError(
                        f"refusing out-of-tree link in {archive.name}: {member.name}"
                    )
        try:
            tf.extractall(dest_root, filter="data")  # Python 3.12+
        except TypeError:
            tf.extractall(dest_root)


def _ensure_executable(binary: str) -> None:
    if os.name == "posix":
        try:
            mode = os.stat(binary).st_mode
            os.chmod(binary, mode | 0o111)
        except OSError:
            # Best effort; the spawn below reports a clear error if it is not runnable.
            pass


def _write_current(cache_dir: Path, tag: str) -> None:
    (cache_dir / "current").write_text(tag + "\n", encoding="utf-8")


def download_latest(cache_dir: Path) -> str:
    """Download and cache the latest release asset for this platform."""
    asset_info = _platform_asset()
    if asset_info is None:
        raise ResolutionError(
            "no prebuilt QAT release asset exists for "
            f"{sys.platform}/{platform.machine() or 'unknown'}"
        )
    suffix, kind = asset_info

    print("[qat-proxy] Looking up the latest QAT release...", file=sys.stderr)
    try:
        with _http_get(API_LATEST) as response:
            release = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ResolutionError(f"could not query the latest GitHub release: {exc}") from exc

    tag = release.get("tag_name") if isinstance(release, dict) else None
    if not isinstance(tag, str) or not SAFE_TAG.match(tag):
        raise ResolutionError("GitHub API returned an unexpected release tag")

    assets = release.get("assets", [])
    asset = next(
        (
            item
            for item in assets
            if isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and item["name"].endswith(suffix)
            and isinstance(item.get("browser_download_url"), str)
        ),
        None,
    )
    if asset is None:
        raise ResolutionError(
            f"latest release {tag} has no {suffix} asset for "
            f"{sys.platform}/{platform.machine()}"
        )

    asset_name = asset["name"]
    if (
        not asset_name
        or "/" in asset_name
        or "\\" in asset_name
        or asset_name in {".", ".."}
    ):
        raise ResolutionError(f"GitHub API returned an unsafe asset name: {asset_name!r}")
    url = asset["browser_download_url"]
    if not url.startswith("https://"):
        raise ResolutionError("refusing to download a release asset over a non-HTTPS URL")

    cache_dir.mkdir(parents=True, exist_ok=True)
    dest_dir = cache_dir / tag
    existing = find_qat_binary(dest_dir)
    if existing:
        _write_current(cache_dir, tag)
        _ensure_executable(existing)
        return existing

    tmp_dir = Path(tempfile.mkdtemp(prefix=f".download-{tag}-", dir=str(cache_dir)))
    try:
        archive = tmp_dir / asset_name
        print(f"[qat-proxy] Downloading {asset_name} ({tag})...", file=sys.stderr)
        try:
            with _http_get(url, timeout=300.0) as response, open(archive, "wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
        except (urllib.error.URLError, OSError) as exc:
            raise ResolutionError(f"download failed: {exc}") from exc

        extract_dir = tmp_dir / "extract"
        extract_dir.mkdir()
        try:
            if kind == "zip":
                with zipfile.ZipFile(archive) as zf:
                    zf.extractall(extract_dir)
            else:
                _safe_extract_tar(archive, extract_dir)
        except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
            raise ResolutionError(f"could not extract {asset_name}: {exc}") from exc

        staged = find_qat_binary(extract_dir)
        if staged is None:
            raise ResolutionError(f"could not find a qat binary inside {asset_name}")

        if dest_dir.exists():
            shutil.rmtree(dest_dir, ignore_errors=True)
        extract_dir.rename(dest_dir)
        binary = find_qat_binary(dest_dir)
        if binary is None:
            raise ResolutionError("extracted release did not contain a qat binary")
        _ensure_executable(binary)
        _write_current(cache_dir, tag)
        print(f"[qat-proxy] Cached qat {tag} at {dest_dir}", file=sys.stderr)
        return binary
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def resolve_qat() -> str:
    """Resolve a qat binary: QAT_BIN -> PATH -> cache -> latest release."""
    env_bin = os.environ.get("QAT_BIN", "").strip()
    if env_bin:
        candidate = Path(os.path.expanduser(env_bin))
        if candidate.is_file():
            return str(candidate.resolve())
        raise ResolutionError(
            f'QAT_BIN is set to "{env_bin}" but no file exists at that path.'
        )

    found = shutil.which("qat")
    if found:
        return found

    cache_dir = get_cache_dir()
    cached = find_cached_binary(cache_dir)
    if cached:
        return cached

    return download_latest(cache_dir)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point for the `qat-proxy` console script and `python -m qat_proxy`."""
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if raw_args and raw_args[0] in ("--help", "-h"):
        sys.stdout.write(_help_text())
        return 0
    if raw_args and raw_args[0] in ("--version", "-V"):
        print(f"qat-proxy {__version__}")
        return 0

    # A leading `--` is the conventional separator; everything after it is
    # forwarded verbatim to `qat proxy`. (uvx may consume the first `--`
    # itself, so both `-- <args>` and `<args>` work.)
    args = raw_args[1:] if raw_args[:1] == ["--"] else raw_args

    try:
        qat = resolve_qat()
    except (ResolutionError, OSError) as exc:
        print(f"qat-proxy: {exc}", file=sys.stderr)
        _print_hints()
        return 1
    except Exception as exc:  # unexpected failure: report, do not dump a traceback
        print(f"qat-proxy: unexpected error: {exc}", file=sys.stderr)
        return 1

    try:
        proc = subprocess.run([qat, "proxy", *args])
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"qat-proxy: failed to launch {qat}: {exc}", file=sys.stderr)
        return 1
    return proc.returncode if proc.returncode is not None else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
