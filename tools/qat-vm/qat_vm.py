#!/usr/bin/env python3
"""qat-vm — run a real Alpine Linux guest in QEMU and emit a signed VM receipt.

Stdlib Python 3.12 only (Node >= 18 is used for Ed25519 signing/verification).
What `run --demo` does, for real:
  1. Resolves QEMU and a pinned Alpine virt ISO (URL + SHA-256), verifying the digest.
  2. Builds a 16 MiB FAT16 base data disk in Python, converts it to qcow2, and
     boots the live ISO read-only with a fresh qcow2 overlay backed by that base.
  3. Logs in as root over a TCP serial console, runs guest/netns_probe.sh
     (a fresh `unshare -n` network namespace: loopback TCP works, external
     TCP/DNS fail, interfaces are only lo), and appends a line to QATBASE.TXT.
  4. Discards the overlay, boots a second fresh overlay from the same untouched
     base, and proves the appended line is gone (overlay rollback).
  5. Writes a canonical-JSON receipt with a qat-vm.receipt/1 body, companion
     serial_summary.txt, and an Ed25519 signature (via sign.mjs).

It is a real local proof for one guest, not host-wide enforcement, not remote
attestation, and not a hardened security boundary. See README.md for limits.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
SCHEMA = "qat-vm.receipt/1"

SCRIPT_DIR = Path(__file__).resolve().parent
SIGN_MJS = SCRIPT_DIR / "sign.mjs"
GUEST_PROBE_PATH = SCRIPT_DIR / "guest" / "netns_probe.sh"

# Pinned by URL + SHA-256 (sha256sum printed at
# https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-virt-3.20.9-x86_64.iso.sha256).
ALPINE_IMAGE: dict[str, Any] = {
    "name": "Alpine Linux virt live ISO",
    "version": "3.20.9",
    "kernel": "6.6.121-0-virt",
    "file_name": "alpine-virt-3.20.9-x86_64.iso",
    "url": "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-virt-3.20.9-x86_64.iso",
    "checksum_url": "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-virt-3.20.9-x86_64.iso.sha256",
    "sha256": "0cc777ecd9220aca7fa8b91a8de73cd99ce2553329bf990abd19efd2c5c93508",
    "size_bytes": 63963136,
    "source_page": "https://alpinelinux.org/downloads/",
}

BASELINE_FILENAME = "QATBASE.TXT"
BASELINE_CONTENT = b"QAT_VM_BASELINE v1\nstate=original\nmutation=none\n"
MUTATION_LINE = "mutation=boot1-in-guest-overlay"
LOOPBACK_TOKEN = "QAT_NETNS_LOOPBACK_OK"

MAX_SERIAL_CAPTURE = 8 * 1024 * 1024  # in-memory parse buffer; raw log is streamed to disk
MAX_COMMAND_OUTPUT = 256 * 1024
MAX_SERIAL_SUMMARY_CHARS = 24000

QEMU_MEMORY_MB = 1024
QEMU_CPUS = 2

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

REQUIRED_TOP_LEVEL = [
    "schema",
    "run_id",
    "created_at",
    "status",
    "hypervisor",
    "guest_image",
    "cmdline",
    "network",
    "guest",
    "guest_probe",
    "snapshot",
    "isolation",
    "transcript",
    "transcript_sha256",
    "serial",
    "signature",
]


class QatVmError(RuntimeError):
    """A user-facing qat-vm failure."""


class QemuBootError(QatVmError):
    """A failed boot/login attempt; carries stderr context for the receipt."""

    def __init__(self, message: str, *, stderr_tail: str = "", last_output: str = ""):
        super().__init__(message)
        self.stderr_tail = stderr_tail
        self.last_output = last_output
        self.serial_bytes: int | None = None


def log(message: str) -> None:
    print(f"[qat-vm] {message}", file=sys.stderr, flush=True)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Small stdlib helpers
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    """Single canonical byte form signed by Ed25519.

    Sorted object keys, compact separators, UTF-8, no NaN/Infinity. The Node
    helper signs these exact bytes, so both languages never re-serialize JSON.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256_file(path: str | Path, expected_hex: str, label: str = "file") -> dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        raise QatVmError(f"{label} not found: {path}")
    expected = expected_hex.strip().lower()
    actual = sha256_file(path)
    if actual != expected:
        raise QatVmError(
            f"{label} SHA-256 mismatch: expected {expected}, got {actual} ({path})"
        )
    return {
        "path": str(path),
        "expected_sha256": expected,
        "actual_sha256": actual,
        "size_bytes": path.stat().st_size,
        "verified": True,
    }


def clean_console(text: str) -> str:
    text = ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    return text


def run_external(
    args: list[Any], *, cwd: str | Path | None = None, timeout: float = 120.0
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [str(a) for a in args],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise QatVmError(f"command timed out after {timeout}s: {args[0]}") from exc
    except OSError as exc:
        raise QatVmError(f"failed to execute {args[0]}: {exc}") from exc


# ---------------------------------------------------------------------------
# Guest probe output parser
# ---------------------------------------------------------------------------


def extract_probe_block(output: str) -> str:
    """Return only the key=value lines between the probe BEGIN/END markers."""
    lines = clean_console(output).splitlines()
    begin_idx: int | None = None
    end_idx: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "QAT_NETNS_PROBE_BEGIN" and begin_idx is None:
            begin_idx = idx
        elif stripped == "QAT_NETNS_PROBE_END" and begin_idx is not None:
            end_idx = idx
            break
    if begin_idx is None or end_idx is None:
        raise QatVmError("guest probe BEGIN/END markers not found in output")
    return "\n".join(lines[begin_idx : end_idx + 1])


def parse_probe_output(output: str) -> dict[str, Any]:
    """Parse deterministic key=value guest probe output into ints/strings + booleans."""
    block = extract_probe_block(output)
    lines = block.splitlines()
    if len(lines) < 2 or lines[0].strip() != "QAT_NETNS_PROBE_BEGIN" or lines[-1].strip() != "QAT_NETNS_PROBE_END":
        raise QatVmError("guest probe block is malformed")

    kv_str: dict[str, str] = {}
    kv_int: dict[str, int] = {}
    errors: list[str] = []
    for raw_line in lines[1:-1]:
        line = raw_line.strip()
        if not line:
            continue
        if "=" not in line:
            errors.append(f"line without '=': {line[:80]}")
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[a-z0-9_]+", key):
            errors.append(f"bad key: {key[:40]}")
            continue
        if key in kv_str:
            errors.append(f"duplicate key: {key}")
            continue
        kv_str[key] = value
        if re.fullmatch(r"-?\d+", value):
            kv_int[key] = int(value)

    def int_is(key: str, expected: int) -> bool:
        return key in kv_int and kv_int[key] == expected

    checks = {
        "markers_present": True,
        "probe_version_1": int_is("probe_version", 1),
        "probe_ok_1": int_is("probe_ok", 1),
        "probe_error_none": kv_str.get("probe_error") == "none",
        "netns_unshare_rc_0": int_is("netns_unshare_rc", 0),
        "netns_only_lo_1": int_is("netns_only_lo", 1),
        "netns_ifaces_lo": kv_str.get("netns_ifaces") == "lo",
        "netns_lo_up_1": int_is("netns_lo_up", 1),
        "netns_local_tcp_1": int_is("netns_local_tcp", 1),
        "loopback_payload_ok": kv_str.get("netns_loopback_payload") == LOOPBACK_TOKEN,
        "external_tcp_blocked": int_is("netns_external_tcp_1_1_1_1_443", 0),
        "external_dns_blocked": int_is("netns_external_dns_example_com", 0),
    }
    passed = all(checks.values()) and not errors
    parsed: dict[str, Any] = {}
    for key, value in kv_str.items():
        parsed[key] = kv_int[key] if key in kv_int else value
    return {
        "raw_output": block,
        "parsed": parsed,
        "checks": checks,
        "passed": passed,
        "errors": errors,
    }


def render_probe_fixture(**overrides: Any) -> str:
    """Render a deterministic fixture probe block (used by self-test/tests)."""
    kv: list[tuple[str, Any]] = [
        ("probe_version", 1),
        ("probe_ok", 1),
        ("probe_error", "none"),
        ("netns_impl", "unshare -n (busybox; ip link set lo up)"),
        ("netns_unshare_rc", 0),
        ("netns_ifaces", "lo"),
        ("netns_only_lo", 1),
        ("netns_lo_up", 1),
        ("netns_routes", "none"),
        ("netns_local_tcp", 1),
        ("netns_loopback_payload", LOOPBACK_TOKEN),
        ("netns_external_tcp_1_1_1_1_443", 0),
        ("netns_external_dns_example_com", 0),
        ("root_ifaces", "eth0,lo"),
        ("root_dhcp", "ok"),
        ("root_external_tcp_1_1_1_1_443", 1),
        ("root_external_dns_example_com", 1),
        ("root_comparison_available", 1),
        ("root_external_connectivity", 1),
    ]
    rendered: list[str] = []
    for key, value in kv:
        rendered.append(f"{key}={overrides[key] if key in overrides else value}")
    for key, value in overrides.items():
        if key not in dict(kv):
            rendered.append(f"{key}={value}")
    return "\n".join(["QAT_NETNS_PROBE_BEGIN", *rendered, "QAT_NETNS_PROBE_END"])


# ---------------------------------------------------------------------------
# FAT16 data disk built in pure Python (for the overlay rollback proof)
# ---------------------------------------------------------------------------


def build_fat16_image(files: dict[str, bytes], *, total_sectors: int = 32768) -> bytes:
    """Build a deterministic 16 MiB FAT16 image containing 8.3-named files.

    The guest mounts this through QEMU's virtio-blk device. It is converted to
    qcow2 to serve as the read-only backing file for fresh per-boot overlays.
    """
    bps = 512
    spc = 4
    reserved = 1
    nfats = 2
    root_entries = 512
    fat_sz = 32
    media = 0xF8
    root_secs = (root_entries * 32 + bps - 1) // bps
    data_start = reserved + nfats * fat_sz + root_secs
    data_clusters = (total_sectors - data_start) // spc
    fat_entries = fat_sz * bps // 2
    if data_clusters + 2 > fat_entries:
        raise QatVmError("FAT16 geometry does not fit the requested image size")
    if len(files) > root_entries:
        raise QatVmError("too many files for the FAT16 root directory")

    img = bytearray(total_sectors * bps)
    boot = bytearray(bps)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"QATVM   "
    struct.pack_into(
        "<HBHBHHBHHHII",
        boot,
        11,
        bps,
        spc,
        reserved,
        nfats,
        root_entries,
        total_sectors,
        media,
        fat_sz,
        63,
        16,
        0,
        0,
    )
    boot[36] = 0x80
    boot[37] = 0
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x51544154)  # deterministic volume id
    boot[43:54] = b"QATDATA    "
    boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xaa"
    img[0:bps] = boot

    fat = [0xFFF8, 0xFFFF] + [0xFFFF] * (fat_entries - 2)
    root_dir = bytearray()
    next_cluster = 2
    for raw_name, data in files.items():
        name = raw_name.upper()
        if "." not in name:
            raise QatVmError(f"FAT16 file name needs an extension: {raw_name}")
        base, ext = name.rsplit(".", 1)
        if not (1 <= len(base) <= 8 and 1 <= len(ext) <= 3):
            raise QatVmError(f"not an 8.3 FAT16 name: {raw_name}")
        name83 = (base.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")
        cluster_bytes = spc * bps
        n_clusters = (len(data) + cluster_bytes - 1) // cluster_bytes
        first = next_cluster if n_clusters else 0
        if next_cluster + n_clusters > data_clusters + 2:
            raise QatVmError("FAT16 image is full")
        for i in range(n_clusters):
            cluster = first + i
            fat[cluster] = 0xFFFF if i == n_clusters - 1 else cluster + 1
            offset = (data_start + (cluster - 2) * spc) * bps
            chunk = data[i * cluster_bytes : (i + 1) * cluster_bytes]
            img[offset : offset + len(chunk)] = chunk
        next_cluster += n_clusters

        entry = bytearray(32)
        entry[0:11] = name83
        entry[11] = 0x20  # archive
        struct.pack_into("<HHH", entry, 14, 0, 0x5C21, 0x5C21)  # fixed mtime/date
        struct.pack_into("<H", entry, 20, 0)  # first cluster high
        struct.pack_into("<HHH", entry, 22, 0, 0x5C21, first)
        struct.pack_into("<I", entry, 28, len(data))
        root_dir.extend(entry)

    fat_bytes = struct.pack("<" + "H" * len(fat), *fat)
    if len(fat_bytes) != fat_sz * bps:
        raise QatVmError("internal FAT16 sizing error")
    img[reserved * bps : (reserved + fat_sz) * bps] = fat_bytes
    img[(reserved + fat_sz) * bps : (reserved + 2 * fat_sz) * bps] = fat_bytes
    root_start = (reserved + nfats * fat_sz) * bps
    img[root_start : root_start + len(root_dir)] = root_dir
    return bytes(img)


def read_fat16_file(image: bytes, filename: str) -> bytes:
    """Tiny read-only FAT16 reader used to validate the pure-Python image in tests."""
    bps, spc, reserved, nfats = struct.unpack_from("<HBHB", image, 11)
    root_entries = struct.unpack_from("<H", image, 17)[0]
    fat_sz = struct.unpack_from("<H", image, 22)[0]
    root_secs = (root_entries * 32 + bps - 1) // bps
    root_start = (reserved + nfats * fat_sz) * bps
    data_start = (reserved + nfats * fat_sz + root_secs) * bps
    target = filename.upper()
    base, ext = target.rsplit(".", 1)
    target83 = (base.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")
    fat_start = reserved * bps

    for i in range(root_entries):
        off = root_start + i * 32
        entry = image[off : off + 32]
        if entry[0] == 0:
            break
        if entry[0:11] != target83:
            continue
        cluster = struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        out = bytearray()
        seen: set[int] = set()
        while cluster and cluster < 0xFFF8 and cluster not in seen:
            seen.add(cluster)
            off_c = data_start + (cluster - 2) * spc * bps
            out.extend(image[off_c : off_c + spc * bps])
            cluster = struct.unpack_from("<H", image, fat_start + cluster * 2)[0]
        return bytes(out[:size])
    raise QatVmError(f"{filename} not found in FAT16 image")


# ---------------------------------------------------------------------------
# Overlay rollback logic (pure evaluation, testable without QEMU)
# ---------------------------------------------------------------------------


def evaluate_rollback(
    *,
    base_sha_before: str,
    base_sha_boot1: str,
    base_sha_boot2: str,
    baseline_text: str,
    boot1_before: str,
    boot1_after: str,
    boot2_content: str,
    overlay1_sha_before: str,
    overlay1_sha_after: str,
    overlay1_check_ok: bool,
    overlay1_discarded: bool,
    overlay1_unmounted: bool,
    overlay2_check_ok: bool,
    overlay2_discarded: bool,
    overlay2_unmounted: bool,
    boot1_mounted: bool,
    boot2_mounted: bool,
    boot2_fresh_overlay: bool,
    boot2_backing_verified: bool,
    mutation_line: str = MUTATION_LINE,
) -> dict[str, Any]:
    """Decide whether the two-boot overlay rollback proof holds."""
    baseline = baseline_text.strip()
    before = boot1_before.strip()
    after = boot1_after.strip()
    second = boot2_content.strip()
    checks = {
        "mutation_line_expected": mutation_line == MUTATION_LINE,
        "base_unchanged_after_boot1": base_sha_boot1 == base_sha_before,
        "base_unchanged_after_boot2": base_sha_boot2 == base_sha_before,
        "boot1_mounted": bool(boot1_mounted),
        "boot1_clean_unmount": bool(overlay1_unmounted),
        "boot1_saw_original": before == baseline,
        "boot1_mutation_visible": baseline in after and mutation_line in after,
        "overlay1_changed_on_disk": overlay1_sha_after != overlay1_sha_before,
        "overlay1_check_ok": bool(overlay1_check_ok),
        "overlay1_discarded": bool(overlay1_discarded),
        "boot2_fresh_overlay": bool(boot2_fresh_overlay),
        "boot2_backing_verified": bool(boot2_backing_verified),
        "boot2_mounted": bool(boot2_mounted),
        "boot2_clean_unmount": bool(overlay2_unmounted),
        "boot2_matches_original": second == baseline,
        "boot2_mutation_absent": mutation_line not in second,
        "overlay2_check_ok": bool(overlay2_check_ok),
        "overlay2_discarded": bool(overlay2_discarded),
    }
    return {"verified": all(checks.values()), "checks": checks}


# ---------------------------------------------------------------------------
# QEMU / image / Node discovery
# ---------------------------------------------------------------------------


def default_cache_dir() -> Path:
    env = os.environ.get("QAT_VM_CACHE")
    if env:
        return Path(env).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "qat-vm"
    return Path.home() / ".cache" / "qat-vm"


def find_qemu(explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise QatVmError(f"--qemu not found: {path}")
        return path.resolve()
    candidates: list[Path] = []
    env = os.environ.get("QAT_QEMU_SYSTEM")
    if env:
        candidates.append(Path(env))
    for name in ("qemu-system-x86_64", "qemu-system-x86_64.exe"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    if os.name == "nt":
        roots = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "qemu",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "qemu",
            Path(r"C:\qemu"),
            Path(r"D:\qemu"),
        ]
    else:
        roots = [Path("/usr/bin"), Path("/usr/local/bin"), Path("/opt/homebrew/bin")]
    for root in roots:
        candidates.append(root / "qemu-system-x86_64.exe")
        candidates.append(root / "qemu-system-x86_64")
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise QatVmError(
        "QEMU (qemu-system-x86_64) not found. Install it with:\n"
        "  winget install --id SoftwareFreedomConservancy.QEMU -e "
        "--accept-package-agreements --accept-source-agreements\n"
        "then re-run, or pass --qemu PATH."
    )


def find_qemu_img(qemu_path: str | Path) -> Path:
    qemu_path = Path(qemu_path)
    env = os.environ.get("QAT_QEMU_IMG")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    candidates.extend([qemu_path.with_name("qemu-img.exe"), qemu_path.with_name("qemu-img")])
    for name in ("qemu-img", "qemu-img.exe"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise QatVmError(f"qemu-img not found next to {qemu_path} (or in PATH)")


def find_node() -> str:
    node = os.environ.get("QAT_NODE") or shutil.which("node") or shutil.which("node.exe")
    if not node:
        raise QatVmError(
            "Node.js not found. Ed25519 receipt signing/verification needs Node >= 18 (uses node:crypto only)."
        )
    return node


def get_tool_versions(qemu: Path, qemu_img: Path) -> dict[str, str]:
    qemu_res = run_external([qemu, "--version"], timeout=20)
    if qemu_res.returncode != 0:
        raise QatVmError(f"qemu --version failed: {qemu_res.stderr.strip()[:400]}")
    img_res = run_external([qemu_img, "--version"], timeout=20)
    qemu_lines = [line.strip() for line in qemu_res.stdout.splitlines() if line.strip()]
    img_lines = [line.strip() for line in img_res.stdout.splitlines() if line.strip()]
    return {
        "qemu_version": qemu_lines[0] if qemu_lines else "unknown",
        "qemu_version_full": " | ".join(qemu_lines[:3]),
        "qemu_img_version": img_lines[0] if img_lines else "unknown",
    }


def _download_to_part(url: str, part: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": f"qat-vm/{TOOL_VERSION} (+local VM proof)"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as fh:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
    except (urllib.error.URLError, OSError) as exc:
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        raise QatVmError(f"failed to download guest image from {url}: {exc}") from exc


def ensure_guest_image(
    cache_dir: Path, image_path: str | None = None, pinned: dict[str, Any] | None = None
) -> tuple[Path, dict[str, Any]]:
    pinned = pinned or ALPINE_IMAGE
    if image_path:
        path = Path(image_path).expanduser()
        if not path.is_file():
            raise QatVmError(f"guest image not found: {path}")
    else:
        path = Path(cache_dir) / "images" / pinned["file_name"]
        if not path.is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            part = path.with_suffix(path.suffix + ".part")
            part.unlink(missing_ok=True)
            log(f"downloading pinned guest image: {pinned['url']}")
            _download_to_part(pinned["url"], part)
            actual = sha256_file(part)
            if actual != pinned["sha256"]:
                part.unlink(missing_ok=True)
                raise QatVmError(
                    "downloaded guest image SHA-256 mismatch: "
                    f"expected {pinned['sha256']}, got {actual}; partial download removed"
                )
            os.replace(part, path)
    actual = sha256_file(path)
    if actual != pinned["sha256"]:
        raise QatVmError(
            f"guest image SHA-256 mismatch for {path}: expected {pinned['sha256']}, got {actual}; refusing to boot"
        )
    size = path.stat().st_size
    if pinned.get("size_bytes") and size != pinned["size_bytes"]:
        raise QatVmError(
            f"guest image size mismatch for {path}: expected {pinned['size_bytes']}, got {size}"
        )
    info = {
        "name": pinned["name"],
        "version": pinned["version"],
        "kernel": pinned.get("kernel", "unknown"),
        "file_name": pinned["file_name"],
        "url": pinned["url"],
        "checksum_url": pinned["checksum_url"],
        "pinned_sha256": pinned["sha256"],
        "observed_sha256": actual,
        "size_bytes": size,
        "sha256_verified": True,
        "provenance_note": (
            "SHA-256 is pinned in qat_vm.py and compared after download / before every boot. "
            "The ISO is fetched over HTTPS from dl-cdn.alpinelinux.org; the detached Alpine GPG "
            "signature (.asc) is NOT verified by this tool."
        ),
    }
    return path.resolve(), info


def qemu_img_info(qemu_img: Path, image_path: Path) -> dict[str, Any]:
    res = run_external([qemu_img, "info", "--output=json", image_path], cwd=image_path.parent, timeout=60)
    if res.returncode != 0:
        raise QatVmError(f"qemu-img info failed for {image_path}: {res.stderr.strip()[:600]}")
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise QatVmError(f"qemu-img info returned unparsable JSON: {exc}") from exc


def qemu_img_check(qemu_img: Path, image_path: Path) -> dict[str, Any]:
    res = run_external(
        [qemu_img, "check", "--output=json", image_path], cwd=image_path.parent, timeout=120
    )
    parsed: dict[str, Any] = {}
    check_errors: int | None = None
    ok = False
    detail = ""
    if res.stdout.strip():
        try:
            parsed = json.loads(res.stdout)
            check_errors = int(parsed.get("check-errors", 0))
            ok = res.returncode == 0 and check_errors == 0
            detail = json.dumps(parsed, sort_keys=True)
        except (json.JSONDecodeError, ValueError):
            parsed = {}
    if not parsed:
        # Older qemu-img fallback: plain text output, exit status is authoritative.
        res2 = run_external([qemu_img, "check", image_path], cwd=image_path.parent, timeout=120)
        ok = res2.returncode == 0
        detail = (res2.stdout + res2.stderr).strip()[:800]
        res = res2
    return {
        "ok": ok,
        "exit_code": res.returncode,
        "check_errors": check_errors,
        "corruptions": parsed.get("corruptions"),
        "leaks": parsed.get("leaks"),
        "detail": detail[:1000],
    }


def make_qcow2_overlay(qemu_img: Path, run_dir: Path, base_name: str, overlay_name: str) -> dict[str, Any]:
    run_dir = Path(run_dir)
    overlay = run_dir / overlay_name
    if overlay.exists():
        overlay.unlink()
    res = run_external(
        [qemu_img, "create", "-f", "qcow2", "-b", base_name, "-F", "qcow2", overlay_name],
        cwd=run_dir,
        timeout=60,
    )
    if res.returncode != 0 or not overlay.is_file():
        raise QatVmError(f"qemu-img create overlay failed: {res.stderr.strip()[:600]}")
    info = qemu_img_info(qemu_img, overlay)
    backing = info.get("backing-filename")
    backing_fmt = info.get("backing-filename-format")
    backing_ok = (
        isinstance(backing, str)
        and Path(backing.replace("\\", "/")).name == base_name
        and backing_fmt == "qcow2"
        and info.get("format") == "qcow2"
    )
    return {
        "path": overlay,
        "info": info,
        "backing_ok": backing_ok,
        "virtual_size": info.get("virtual-size"),
        "sha256_before": sha256_file(overlay),
    }


def keep_persistent_overlay(
    qemu_img: Path, base_path: Path, overlay_path: Path, persistent_dir: Path
) -> dict[str, Any]:
    """Copy base + a modified overlay into persistent_dir so the overlay stays runnable.

    Optional companion to the default ephemeral per-boot overlays: --keep-overlay
    preserves a copy of the mutated boot-1 overlay (and its base.qcow2 sibling, so
    the overlay's relative backing reference resolves). --rollback removes it.
    """
    persistent_dir = Path(persistent_dir)
    persistent_dir.mkdir(parents=True, exist_ok=True)
    dest_base = persistent_dir / "base.qcow2"
    dest_overlay = persistent_dir / "overlay.qcow2"
    shutil.copyfile(base_path, dest_base)
    shutil.copyfile(overlay_path, dest_overlay)
    info = qemu_img_info(qemu_img, dest_overlay)
    backing = info.get("backing-filename")
    backing_ok = (
        isinstance(backing, str)
        and Path(backing.replace("\\", "/")).name == "base.qcow2"
        and dest_base.is_file()
    )
    chk = qemu_img_check(qemu_img, dest_overlay)
    return {
        "kept": True,
        "dir": str(persistent_dir),
        "base_file": "base.qcow2",
        "overlay_file": "overlay.qcow2",
        "backing_ok": backing_ok,
        "overlay_sha256": sha256_file(dest_overlay),
        "base_sha256": sha256_file(dest_base),
        "qemu_img_check": chk,
    }


def remove_persistent_overlay(persistent_dir: Path) -> dict[str, Any]:
    """Delete an optional kept overlay before a fresh run (the --rollback flag)."""
    overlay = Path(persistent_dir) / "overlay.qcow2"
    result: dict[str, Any] = {"path": str(overlay), "existed": overlay.exists(), "removed": False}
    if overlay.exists():
        result["sha256_removed"] = sha256_file(overlay)
        overlay.unlink()
        result["removed"] = not overlay.exists()
    return result


def companion_summary_name(receipt_path: str | Path) -> str:
    """Companion serial summary filename: stable for receipt.json, unique for custom stems."""
    path = Path(receipt_path)
    return "serial_summary.txt" if path.name == "receipt.json" else f"{path.stem}.serial_summary.txt"


# ---------------------------------------------------------------------------
# Node Ed25519 helper / keys / signing
# ---------------------------------------------------------------------------


def run_sign_mjs(*args: Any, timeout: float = 30.0) -> dict[str, Any]:
    res = run_external([find_node(), SIGN_MJS, *args], cwd=SCRIPT_DIR, timeout=timeout)
    if res.returncode != 0:
        raise QatVmError(f"sign.mjs {args[0] if args else ''} failed (rc={res.returncode}): {res.stderr.strip()[:800]}")
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise QatVmError(f"sign.mjs returned non-JSON output: {res.stdout[:400]!r}") from exc
    if not isinstance(data, dict):
        raise QatVmError("sign.mjs returned a non-object JSON value")
    return data


def ensure_signing_key(key_dir: Path) -> dict[str, Any]:
    key_dir = Path(key_dir).expanduser().resolve()
    key_dir.mkdir(parents=True, exist_ok=True)
    private_path = key_dir / "qat-vm-signing-key.pem"
    public_path = key_dir / "qat-vm-public.pem"
    if not (private_path.is_file() and public_path.is_file()):
        info = run_sign_mjs("keygen", "--private", private_path, "--public", public_path)
    else:
        info = run_sign_mjs("info", "--public-key", public_path)
    return {
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "key_id": info["key_id"],
        "public_key_pem": info["public_key_pem"],
    }


def sign_unsigned_receipt(unsigned: dict[str, Any], key_info: dict[str, Any]) -> dict[str, Any]:
    payload = canonical_json_bytes(unsigned)
    payload_sha = sha256_bytes(payload)
    with tempfile.TemporaryDirectory(prefix="qat-vm-sign-") as td:
        payload_path = Path(td) / "payload.json"
        payload_path.write_bytes(payload)
        out = run_sign_mjs("sign", "--key", key_info["private_key_path"], "--input", payload_path)
    if out.get("payload_sha256") != payload_sha:
        raise QatVmError("sign.mjs reported a different payload sha256 than Python computed")
    if out.get("key_id") != key_info["key_id"]:
        raise QatVmError("sign.mjs key_id differs from the signing key info key_id")
    sig = {
        "alg": "Ed25519",
        "key_id": out["key_id"],
        "public_key_pem": out["public_key_pem"],
        "payload_sha256": payload_sha,
        "canonicalization": "python-json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')",
        "signature_b64": out["signature_b64"],
    }
    return {**unsigned, "signature": sig}


def _verify_receipt_signature(
    receipt: dict[str, Any], receipt_dir: Path, public_key_path: Path | None
) -> tuple[dict[str, dict[str, Any]], str, str | None]:
    """Return (checks, key_source, key_id). Never raises for a bad signature."""
    checks: dict[str, dict[str, Any]] = {}

    def setc(name: str, ok: bool, detail: str) -> None:
        checks[name] = {"ok": bool(ok), "detail": detail}

    sig = receipt.get("signature")
    if not isinstance(sig, dict):
        setc("signature_present", False, "signature object is missing")
        return checks, "missing", None
    setc("signature_present", True, "signature object present")

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    payload = canonical_json_bytes(unsigned)
    payload_sha = sha256_bytes(payload)
    setc("signature_alg", sig.get("alg") == "Ed25519", f"alg={sig.get('alg')!r}")
    setc(
        "signature_payload_sha256",
        sig.get("payload_sha256") == payload_sha,
        f"stored={sig.get('payload_sha256')} recomputed={payload_sha}",
    )

    embedded_pem = sig.get("public_key_pem")
    embedded_key_id = sig.get("key_id")
    signature_b64 = sig.get("signature_b64")
    if not (
        isinstance(embedded_pem, str)
        and embedded_pem.strip()
        and isinstance(embedded_key_id, str)
        and isinstance(signature_b64, str)
        and signature_b64
    ):
        setc("signature_valid", False, "signature fields missing or wrong type")
        return checks, "invalid", None

    key_source = "embedded-self-consistent"
    key_id: str | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="qat-vm-verify-") as td:
            td_path = Path(td)
            payload_file = td_path / "payload.json"
            payload_file.write_bytes(payload)
            embedded_file = td_path / "embedded-public.pem"
            embedded_file.write_text(embedded_pem, encoding="utf-8")
            embedded_info = run_sign_mjs("info", "--public-key", embedded_file)
            embedded_self_ok = embedded_info.get("key_id") == embedded_key_id
            setc(
                "signature_embedded_key_consistent",
                embedded_self_ok,
                f"embedded_key_id={embedded_info.get('key_id')} declared_key_id={embedded_key_id}",
            )

            candidate: Path | None = None
            if public_key_path is not None:
                candidate = Path(public_key_path)
                key_source = "explicit-public-key"
                if not candidate.is_file():
                    raise QatVmError(f"public key not found: {candidate}")
            elif (receipt_dir / "qat-vm-public.pem").is_file():
                candidate = receipt_dir / "qat-vm-public.pem"
                key_source = "adjacent-pinned"
            if candidate is None:
                key_file = embedded_file
            else:
                key_file = candidate
                pinned_info = run_sign_mjs("info", "--public-key", key_file)
                setc(
                    "signature_pinned_key_matches_embedded",
                    pinned_info.get("key_id") == embedded_key_id,
                    f"pinned_key_id={pinned_info.get('key_id')} embedded_key_id={embedded_key_id}",
                )

            key_info = run_sign_mjs("info", "--public-key", key_file)
            key_id = key_info.get("key_id")
            verify_out = run_sign_mjs(
                "verify",
                "--public-key",
                key_file,
                "--input",
                payload_file,
                "--signature",
                signature_b64,
            )
            valid = (
                verify_out.get("valid") is True
                and verify_out.get("key_id") == key_id
                and key_id == embedded_key_id
                and embedded_self_ok
            )
            setc(
                "signature_key_id_binding",
                key_id == embedded_key_id == verify_out.get("key_id"),
                f"key_file_key_id={key_id} embedded_key_id={embedded_key_id} verify_key_id={verify_out.get('key_id')}",
            )
            setc(
                "signature_valid",
                valid,
                f"ed25519_verify={verify_out.get('valid')} key_source={key_source} key_id={key_id}",
            )
    except Exception as exc:  # noqa: BLE001 - verification must report, not crash
        setc("signature_valid", False, f"error: {exc}")
    return checks, key_source, key_id


def verify_receipt(
    receipt_path: str | Path,
    *,
    public_key_path: str | Path | None = None,
    serial_log_path: str | Path | None = None,
    serial_log_boot2_path: str | Path | None = None,
    image_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify hashes, probe semantics, rollback consistency and the Ed25519 signature."""
    # Resolve caller-relative paths before passing any of them to sign.mjs, which
    # runs with cwd=tools/qat-vm. Without this, `verify tools/qat-vm/evidence/receipt.json`
    # would look for the adjacent public key under tools/qat-vm/tools/qat-vm/evidence/.
    receipt_path = Path(receipt_path).resolve()
    public_key_path = Path(public_key_path).resolve() if public_key_path else None
    serial_log_path = Path(serial_log_path).resolve() if serial_log_path else None
    serial_log_boot2_path = Path(serial_log_boot2_path).resolve() if serial_log_boot2_path else None
    image_path = Path(image_path).resolve() if image_path else None
    checks: dict[str, dict[str, Any]] = {}

    def setc(name: str, ok: bool | None, detail: str) -> None:
        checks[name] = {"ok": ok, "detail": detail}

    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        setc("load_receipt", False, f"cannot read/parse receipt: {exc}")
        return {
            "verified": False,
            "receipt": str(receipt_path),
            "checks": checks,
            "key_source": "none",
            "key_id": None,
        }
    if not isinstance(receipt, dict):
        setc("load_receipt", False, "receipt JSON root is not an object")
        return {
            "verified": False,
            "receipt": str(receipt_path),
            "checks": checks,
            "key_source": "none",
            "key_id": None,
        }
    setc("load_receipt", True, f"loaded {receipt_path.name}")

    setc("schema", receipt.get("schema") == SCHEMA, f"schema={receipt.get('schema')!r}")
    missing = [key for key in REQUIRED_TOP_LEVEL if key not in receipt]
    setc("required_fields", not missing, "all present" if not missing else f"missing: {missing}")
    setc("status_passed", receipt.get("status") == "passed", f"status={receipt.get('status')!r}")

    sig_checks, key_source, key_id = _verify_receipt_signature(
        receipt, receipt_path.parent, public_key_path
    )
    checks.update(sig_checks)

    # Transcript hash + embedded probe output hash.
    try:
        transcript = receipt["transcript"]
        actual = sha256_bytes(canonical_json_bytes(transcript))
        setc(
            "transcript_sha256",
            actual == receipt.get("transcript_sha256"),
            f"computed={actual} stored={receipt.get('transcript_sha256')}",
        )
    except Exception as exc:  # noqa: BLE001
        setc("transcript_sha256", False, f"error: {exc}")

    try:
        gp = receipt["guest_probe"]
        raw = gp["raw_output"]
        if not isinstance(raw, str):
            raise QatVmError("guest_probe.raw_output is not a string")
        actual = sha256_text(raw)
        setc(
            "probe_output_sha256",
            actual == gp.get("probe_output_sha256"),
            f"computed={actual} stored={gp.get('probe_output_sha256')}",
        )
        reparsed = parse_probe_output(raw)
        matches = (
            reparsed["parsed"] == gp.get("parsed")
            and reparsed["checks"] == gp.get("checks")
            and reparsed["passed"] is True
            and gp.get("passed") is True
            and not reparsed["errors"]
        )
        setc(
            "probe_parse_matches",
            matches,
            "stored parsed/checks/passed reproduce from raw_output"
            if matches
            else "re-parsed probe differs from receipt fields",
        )
        p = reparsed["parsed"]
        gate = (
            reparsed["passed"] is True
            and p.get("probe_ok") == 1
            and p.get("probe_error") == "none"
            and p.get("netns_only_lo") == 1
            and p.get("netns_ifaces") == "lo"
            and p.get("netns_lo_up") == 1
            and p.get("netns_local_tcp") == 1
            and p.get("netns_loopback_payload") == LOOPBACK_TOKEN
            and p.get("netns_external_tcp_1_1_1_1_443") == 0
            and p.get("netns_external_dns_example_com") == 0
        )
        setc(
            "probe_gate_passed",
            gate,
            "netns only lo, lo up, loopback TCP OK, external TCP+DNS blocked",
        )
    except Exception as exc:  # noqa: BLE001
        setc("probe_output_sha256", False, f"error: {exc}")
        setc("probe_parse_matches", False, f"error: {exc}")
        setc("probe_gate_passed", False, f"error: {exc}")

    # Rollback consistency, recomputed from the recorded per-boot evidence.
    try:
        snap = receipt["snapshot"]
        base = snap["base_disk"]
        boots = snap["boots"]
        if not isinstance(boots, list) or len(boots) != 2:
            raise QatVmError("snapshot.boots must contain exactly two boots")
        b1, b2 = boots[0], boots[1]
        baseline = base["baseline_content"]
        baseline_hash_ok = sha256_text(baseline) == base.get("baseline_content_sha256")
        ev = evaluate_rollback(
            base_sha_before=base["sha256"],
            base_sha_boot1=b1["base_sha256_after"],
            base_sha_boot2=b2["base_sha256_after"],
            baseline_text=baseline,
            boot1_before=b1["before"],
            boot1_after=b1["after"],
            boot2_content=b2["content"],
            overlay1_sha_before=b1["overlay_sha256_before"],
            overlay1_sha_after=b1["overlay_sha256_after"],
            overlay1_check_ok=(b1.get("qemu_img_check") or {}).get("ok") is True,
            overlay1_discarded=b1.get("overlay_discarded") is True,
            overlay1_unmounted=b1.get("unmounted") is True,
            overlay2_check_ok=(b2.get("qemu_img_check") or {}).get("ok") is True,
            overlay2_discarded=b2.get("overlay_discarded") is True,
            overlay2_unmounted=b2.get("unmounted") is True,
            boot1_mounted=b1.get("mounted") is True,
            boot2_mounted=b2.get("mounted") is True,
            boot2_fresh_overlay=b2.get("fresh_overlay") is True,
            boot2_backing_verified=b2.get("backing_verified") is True,
            mutation_line=b1.get("mutation_line", MUTATION_LINE),
        )
        distinct_overlays = (
            isinstance(b1.get("overlay_file"), str)
            and isinstance(b2.get("overlay_file"), str)
            and bool(b1["overlay_file"])
            and bool(b2["overlay_file"])
            and b1["overlay_file"] != b2["overlay_file"]
        )
        consistent = (
            baseline_hash_ok
            and ev["verified"]
            and snap.get("rollback_verified") is True
            and snap.get("checks") == ev["checks"]
            and distinct_overlays
            and b1.get("mutation_visible") is True
            and b2.get("mutation_present") is False
        )
        failed = [k for k, v in ev["checks"].items() if not v]
        detail = (
            "base unchanged, boot1 wrote overlay, overlay discarded, fresh boot2 saw original"
            if consistent
            else f"rollback inconsistent; failed={failed}, baseline_hash_ok={baseline_hash_ok}, distinct_overlays={distinct_overlays}"
        )
        setc("rollback_consistency", consistent, detail)
    except Exception as exc:  # noqa: BLE001
        setc("rollback_consistency", False, f"error: {exc}")

    # Companion serial summary (required: the receipt explicitly references it).
    try:
        serial = receipt["serial"]
        summary_file = serial["summary_file"]
        if not isinstance(summary_file, str) or not summary_file or Path(summary_file).name != summary_file:
            raise QatVmError("serial.summary_file must be a bare file name")
        summary_path = receipt_path.parent / summary_file
        if not summary_path.is_file():
            setc("serial_summary_sha256", False, f"companion file missing: {summary_path}")
        else:
            actual = sha256_file(summary_path)
            size = summary_path.stat().st_size
            ok = actual == serial.get("summary_sha256") and size == serial.get("summary_bytes")
            setc(
                "serial_summary_sha256",
                ok,
                f"computed={actual} stored={serial.get('summary_sha256')} bytes={size}",
            )
    except Exception as exc:  # noqa: BLE001
        setc("serial_summary_sha256", False, f"error: {exc}")

    # Optional full raw serial log re-hash.
    for boot_key, path_arg, flag_name in (
        ("boot1", serial_log_path, "--serial-log"),
        ("boot2", serial_log_boot2_path, "--serial-log-boot2"),
    ):
        check_name = f"serial_{boot_key}_raw_sha256"
        if not path_arg:
            setc(
                check_name,
                None,
                f"skipped: full raw serial log is not committed; pass {flag_name} PATH to re-hash",
            )
            continue
        try:
            p = Path(path_arg)
            if not p.is_file():
                setc(check_name, False, f"raw serial log missing: {p}")
                continue
            actual = sha256_file(p)
            stored = receipt["serial"][boot_key]
            ok = actual == stored.get("sha256") and p.stat().st_size == stored.get("bytes")
            setc(
                check_name,
                ok,
                f"computed={actual} stored={stored.get('sha256')} bytes={p.stat().st_size}",
            )
        except Exception as exc:  # noqa: BLE001
            setc(check_name, False, f"error: {exc}")

    # Optional guest image SHA-256 re-hash.
    try:
        img = receipt["guest_image"]
        target: Path | None = None
        source = ""
        if image_path:
            target = Path(image_path)
            source = "--image"
        else:
            default_target = default_cache_dir() / "images" / str(img.get("file_name", ""))
            if img.get("file_name") and default_target.is_file():
                target = default_target
                source = "default cache"
        if target is None:
            setc(
                "guest_image_sha256",
                None,
                "skipped: image not in default cache; pass --image PATH (or set QAT_VM_CACHE) to re-hash",
            )
        elif not target.is_file():
            setc("guest_image_sha256", False, f"image not found: {target}")
        else:
            actual = sha256_file(target)
            size = target.stat().st_size
            ok = (
                actual == img.get("pinned_sha256")
                and actual == img.get("observed_sha256")
                and size == img.get("size_bytes")
            )
            setc(
                "guest_image_sha256",
                ok,
                f"source={source} computed={actual} pinned={img.get('pinned_sha256')} bytes={size}",
            )
    except Exception as exc:  # noqa: BLE001
        setc("guest_image_sha256", False, f"error: {exc}")

    required_ok = {"signature_valid", "signature_payload_sha256", "signature_key_id_binding"}
    verified = (
        all(v["ok"] is not False for v in checks.values())
        and all(checks.get(name, {}).get("ok") is True for name in required_ok)
    )
    return {
        "verified": bool(verified),
        "receipt": str(receipt_path),
        "schema": receipt.get("schema"),
        "key_source": key_source,
        "key_id": key_id,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# QEMU serial session
# ---------------------------------------------------------------------------


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def accelerator_candidates(pref: str) -> list[dict[str, Any]]:
    whpx = [
        {
            "accelerator": "whpx",
            "variant": "whpx-default",
            "qemu_args": ["-accel", "whpx"],
        },
        {
            "accelerator": "whpx",
            "variant": "whpx-cpu-max",
            "qemu_args": ["-accel", "whpx", "-cpu", "max"],
        },
    ]
    tcg = [
        {
            "accelerator": "tcg",
            "variant": "tcg-thread-multi-cpu-max",
            "qemu_args": ["-accel", "tcg,thread=multi", "-cpu", "max"],
        },
        {
            "accelerator": "tcg",
            "variant": "tcg-thread-multi-qemu64",
            "qemu_args": ["-accel", "tcg,thread=multi", "-cpu", "qemu64"],
        },
    ]
    if pref == "whpx":
        return whpx
    if pref == "tcg":
        return tcg
    return whpx + tcg


class QemuSession:
    """One QEMU boot with a TCP serial console behind a marker-based command runner."""

    def __init__(
        self,
        *,
        qemu: Path,
        iso_path: Path,
        run_dir: Path,
        log_prefix: str,
        candidate: dict[str, Any],
        overlay_path: Path | None,
        snapshot: bool,
        boot_timeout: float,
        boot_index: int,
    ):
        self.qemu = Path(qemu)
        self.iso_path = Path(iso_path).resolve()
        self.run_dir = Path(run_dir)
        self.log_prefix = log_prefix
        self.candidate = candidate
        self.boot_index = boot_index
        logs_dir = self.run_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        self.serial_log_path = logs_dir / f"{log_prefix}-serial.log"
        self.stderr_path = logs_dir / f"{log_prefix}-stderr.log"

        self.port = pick_free_port()
        self.buffer = bytearray()
        self.buffer_truncated = False
        self.total_serial_bytes = 0
        self._serial_hasher = hashlib.sha256()
        self.serial_sha256: str | None = None
        self.serial_bytes: int | None = None
        self._eof = False
        self._closed = False
        self._cmd_n = 0
        self._nonce = secrets.token_hex(3)
        self.transcript: list[dict[str, Any]] = []
        self.proc: subprocess.Popen[bytes] | None = None
        self.sock: socket.socket | None = None
        self.qemu_returncode: int | None = None
        self.login_elapsed: float | None = None

        args: list[str] = [
            str(self.qemu),
            "-name",
            "qat-vm",
            "-machine",
            "q35",
            "-m",
            str(QEMU_MEMORY_MB),
            "-smp",
            str(QEMU_CPUS),
            *[str(a) for a in candidate["qemu_args"]],
            "-cdrom",
            str(self.iso_path),
            "-boot",
            "d",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            f"tcp:127.0.0.1:{self.port},server=on,wait=on",
            "-nic",
            "user,model=virtio-net-pci",
            "-no-reboot",
        ]
        if overlay_path is not None:
            args.extend(
                [
                    "-drive",
                    f"file={Path(overlay_path).resolve()},format=qcow2,if=virtio",
                ]
            )
        elif snapshot:
            args.append("-snapshot")
        self.cmdline = args

        self._serial_f = open(self.serial_log_path, "wb")
        self._stderr_f = open(self.stderr_path, "wb")
        try:
            self.proc = subprocess.Popen(
                args,
                cwd=str(self.run_dir),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=self._stderr_f,
            )
        except Exception as exc:  # noqa: BLE001
            self._serial_f.close()
            self._stderr_f.close()
            raise QemuBootError(f"qemu_spawn_failed: {exc}") from exc

        try:
            self._connect_serial()
            self._login(boot_timeout)
        except BaseException as exc:
            stderr_tail = self._stderr_tail_safe()
            serial_bytes = self.total_serial_bytes
            try:
                self.kill()
            except Exception:  # noqa: BLE001
                pass
            if isinstance(exc, QemuBootError):
                if not exc.stderr_tail:
                    exc.stderr_tail = stderr_tail
                exc.serial_bytes = serial_bytes
            raise

    # -- low-level serial IO ------------------------------------------------

    def _connect_serial(self) -> None:
        deadline = time.time() + 10.0
        last_error: Exception | None = None
        while time.time() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise QemuBootError(
                    f"qemu_exited_rc_{self.proc.returncode}_before_serial_connect",
                    stderr_tail=self._stderr_tail_safe(),
                )
            try:
                self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=0.5)
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                return
            except OSError as exc:
                last_error = exc
                time.sleep(0.05)
        raise QemuBootError(f"serial_connect_timeout: {last_error}", stderr_tail=self._stderr_tail_safe())

    def _pump(self, timeout: float) -> bool:
        if self.sock is None or self._eof:
            if timeout > 0:
                time.sleep(min(timeout, 0.05))
            return False
        self.sock.settimeout(max(0.01, timeout))
        try:
            chunk = self.sock.recv(65536)
        except socket.timeout:
            return False
        except OSError:
            self._eof = True
            return False
        if not chunk:
            self._eof = True
            return False
        self._serial_f.write(chunk)
        self._serial_f.flush()
        self._serial_hasher.update(chunk)
        self.total_serial_bytes += len(chunk)
        room = MAX_SERIAL_CAPTURE - len(self.buffer)
        if room > 0:
            self.buffer.extend(chunk[:room])
        if len(chunk) > room:
            self.buffer_truncated = True
        return True

    def send(self, data: bytes) -> None:
        if self.sock is None:
            raise QemuBootError("serial socket is not connected")
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise QemuBootError(f"serial_send_failed: {exc}") from exc

    def wait_for(
        self,
        pattern: bytes | re.Pattern[bytes],
        timeout: float,
        *,
        start: int = 0,
        label: str = "pattern",
    ) -> re.Match[bytes]:
        rx = pattern if isinstance(pattern, re.Pattern) else re.compile(pattern)
        deadline = time.time() + timeout
        while True:
            match = rx.search(self.buffer, start)
            if match:
                return match
            if self.proc is not None and self.proc.poll() is not None:
                # Drain whatever the socket still holds, then check once more.
                while self._pump(0.05):
                    pass
                match = rx.search(self.buffer, start)
                if match:
                    return match
                raise QemuBootError(
                    f"qemu_exited_rc_{self.proc.returncode}_waiting_for_{label}",
                    stderr_tail=self._stderr_tail_safe(),
                    last_output=self._tail_text(),
                )
            if self._eof:
                match = rx.search(self.buffer, start)
                if match:
                    return match
                raise QemuBootError(
                    f"serial_eof_waiting_for_{label}",
                    stderr_tail=self._stderr_tail_safe(),
                    last_output=self._tail_text(),
                )
            remaining = deadline - time.time()
            if remaining <= 0:
                raise QemuBootError(
                    f"timeout_{timeout:g}s_waiting_for_{label}",
                    stderr_tail=self._stderr_tail_safe(),
                    last_output=self._tail_text(),
                )
            self._pump(min(0.25, remaining))

    def _tail_text(self, limit: int = 800) -> str:
        text = clean_console(bytes(self.buffer[-limit * 2 :]).decode("utf-8", "replace"))
        return text[-limit:]

    def _stderr_tail_safe(self, limit: int = 1800) -> str:
        try:
            self._stderr_f.flush()
            text = self.stderr_path.read_text(encoding="utf-8", errors="replace")
            return text[-limit:]
        except Exception:  # noqa: BLE001
            return ""

    def stderr_tail(self, limit: int = 1800) -> str:
        return self._stderr_tail_safe(limit)

    # -- login / commands ----------------------------------------------------

    def _login(self, timeout: float) -> None:
        started = time.time()
        login_match = self.wait_for(rb"login:", timeout, label="login_prompt")
        self.send(b"root\n")
        try:
            self.wait_for(rb"localhost:~#", 15.0, start=login_match.end(), label="root_shell_prompt")
        except QemuBootError:
            self.wait_for(
                rb"(?:\r?\n)[^\r\n]{0,80}[#$] ",
                8.0,
                start=login_match.end(),
                label="root_shell_prompt_fallback",
            )
        setup = (
            b"stty -echo 2>/dev/null || true; export PS1='__QAT_SH__ ' PS2=''; "
            b"printf '\\n__QAT_READY__\\n'\n"
        )
        self.send(setup)
        self.wait_for(rb"(?:^|\r?\n)__QAT_READY__\r?\n", 12.0, label="shell_ready")
        self.login_elapsed = round(time.time() - started, 2)

    def run_command(
        self,
        cmd: str,
        *,
        timeout: float = 60.0,
        label: str | None = None,
        max_output: int = MAX_COMMAND_OUTPUT,
    ) -> tuple[int, str]:
        """Run one shell command and return (rc, clean stdout+stderr) via markers."""
        self._cmd_n += 1
        marker = f"QATX{self._nonce}{self._cmd_n:03d}"
        begin_line = f"__{marker}_BEGIN__"
        end_line = f"__{marker}_END__"
        start_len = len(self.buffer)
        packet = (
            f"printf '\\n{begin_line}\\n'; ( {cmd}\n); __qat_rc=$?; "
            f"printf '\\n{end_line} rc=%s\\n' \"$__qat_rc\"\n"
        )
        self.send(packet.encode("utf-8"))
        rx = re.compile(
            rb"(?:^|\r?\n)" + re.escape(end_line.encode("ascii")) + rb" rc=(\d+)\r?\n"
        )
        match = self.wait_for(rx, timeout, start=start_len, label=f"command_{label or self._cmd_n}")
        region = bytes(self.buffer[start_len : match.start()]).decode("utf-8", "replace")
        cleaned = clean_console(region)
        idx = cleaned.find(begin_line)
        if idx < 0:
            raise QatVmError(
                f"begin marker {begin_line} missing in output for command {label or cmd[:60]!r}"
            )
        output = cleaned[idx + len(begin_line) :].lstrip("\n")
        output = output.rstrip("\n")
        truncated = len(output) > max_output
        if truncated:
            output = output[:max_output]
        rc = int(match.group(1))
        self.transcript.append(
            {
                "boot": self.boot_index,
                "cmd": label if label is not None else cmd,
                "rc": rc,
                "output": output,
                "truncated": truncated,
            }
        )
        return rc, output

    def upload_file(self, local_path: Path, remote_path: str, *, timeout: float = 30.0) -> str:
        data = Path(local_path).read_bytes()
        digest = sha256_bytes(data)
        b64 = base64.b64encode(data).decode("ascii")
        lines = "\n".join(b64[i : i + 76] for i in range(0, len(b64), 76))
        eof_tag = "__QAT_UPLOAD_B64_EOF__"
        cmd = (
            f"base64 -d > {remote_path} <<'{eof_tag}'\n{lines}\n{eof_tag}\n"
            f"chmod +x {remote_path} && echo QAT_UPLOAD_OK"
        )
        rc, out = self.run_command(
            cmd,
            timeout=timeout,
            label=f"<upload {Path(local_path).name} -> {remote_path}>",
        )
        if rc != 0 or "QAT_UPLOAD_OK" not in out:
            raise QatVmError(f"guest script upload failed rc={rc}: {out[-400:]}")
        rc2, out2 = self.run_command(f"sha256sum {remote_path}", timeout=15.0)
        guest_digest = out2.strip().split()[0] if out2.strip() else ""
        if rc2 != 0 or guest_digest != digest:
            raise QatVmError(
                f"guest-side sha256 mismatch after upload: guest={guest_digest!r} host={digest}"
            )
        return digest

    # -- shutdown ------------------------------------------------------------

    def finish(self, poweroff_timeout: float = 8.0) -> None:
        if self._closed:
            return
        if self.proc is not None and self.proc.poll() is None and self.sock is not None:
            try:
                self.send(b"sync\npoweroff -f\n")
            except Exception:  # noqa: BLE001
                pass
            deadline = time.time() + poweroff_timeout
            while time.time() < deadline and self.proc.poll() is None:
                self._pump(0.1)
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    try:
                        self.proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
        self._close_files()
        self.qemu_returncode = self.proc.poll() if self.proc is not None else None

    def kill(self) -> None:
        if self._closed:
            return
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        self._close_files()
        self.qemu_returncode = self.proc.poll() if self.proc is not None else None

    def _close_files(self) -> None:
        if self._closed:
            return
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        for fh_name in ("_serial_f", "_stderr_f"):
            fh = getattr(self, fh_name, None)
            if fh is not None:
                try:
                    fh.flush()
                    fh.close()
                except Exception:  # noqa: BLE001
                    pass
        self.serial_sha256 = self._serial_hasher.hexdigest()
        self.serial_bytes = self.total_serial_bytes
        self._closed = True


def boot_with_fallback(
    *,
    qemu: Path,
    iso_path: Path,
    run_dir: Path,
    accel_pref: str,
    overlay_path: Path | None,
    snapshot: bool,
    boot_timeout: float,
    boot_index: int,
    log_prefix: str,
) -> tuple[QemuSession, list[dict[str, Any]], dict[str, Any]]:
    candidates = accelerator_candidates(accel_pref)
    attempts: list[dict[str, Any]] = []
    for idx, cand in enumerate(candidates, start=1):
        attempt_log_prefix = f"{log_prefix}-try{idx}-{cand['variant']}"
        started = time.time()
        try:
            sess = QemuSession(
                qemu=qemu,
                iso_path=iso_path,
                run_dir=run_dir,
                log_prefix=attempt_log_prefix,
                candidate=cand,
                overlay_path=overlay_path,
                snapshot=snapshot,
                boot_timeout=boot_timeout,
                boot_index=boot_index,
            )
            attempts.append(
                {
                    "attempt": idx,
                    "variant": cand["variant"],
                    "accelerator": cand["accelerator"],
                    "qemu_args": cand["qemu_args"],
                    "status": "ok",
                    "elapsed_seconds": round(time.time() - started, 2),
                    "serial_log": f"logs/{attempt_log_prefix}-serial.log",
                    "serial_bytes": sess.serial_bytes,
                    "stderr_tail": sess.stderr_tail(800),
                }
            )
            return sess, attempts, cand
        except Exception as exc:  # noqa: BLE001
            err_log = run_dir / "logs" / f"{attempt_log_prefix}-stderr.log"
            stderr_tail = getattr(exc, "stderr_tail", "") or ""
            if not stderr_tail and err_log.is_file():
                stderr_tail = err_log.read_text(encoding="utf-8", errors="replace")[-1800:]
            attempts.append(
                {
                    "attempt": idx,
                    "variant": cand["variant"],
                    "accelerator": cand["accelerator"],
                    "qemu_args": cand["qemu_args"],
                    "status": "failed",
                    "elapsed_seconds": round(time.time() - started, 2),
                    "serial_log": f"logs/{attempt_log_prefix}-serial.log",
                    "error": str(exc),
                    "stderr_tail": stderr_tail[-1800:],
                }
            )
            log(f"accelerator candidate {cand['variant']} failed: {exc}")
            continue
    summary = "; ".join(f"{a['variant']}={a.get('error', 'unknown')}" for a in attempts)
    raise QatVmError(f"all accelerator candidates failed: {summary}")


# ---------------------------------------------------------------------------
# Serial summary + real demo run
# ---------------------------------------------------------------------------


def build_serial_summary(
    run_id: str,
    s1: QemuSession,
    s2: QemuSession,
    cand1: dict[str, Any],
    cand2: dict[str, Any],
) -> str:
    def clip(raw: str) -> str:
        cleaned = clean_console(raw)
        if len(cleaned) > MAX_SERIAL_SUMMARY_CHARS:
            return (
                cleaned[:MAX_SERIAL_SUMMARY_CHARS]
                + f"\n... [summary clipped at {MAX_SERIAL_SUMMARY_CHARS} of {len(cleaned)} chars; full raw serial log stays in cache]\n"
            )
        return cleaned

    raw1 = s1.serial_log_path.read_text(encoding="utf-8", errors="replace")
    raw2 = s2.serial_log_path.read_text(encoding="utf-8", errors="replace")
    return "\n".join(
        [
            "QAT VM serial console summary",
            f"run_id: {run_id}",
            f"boot1: variant={cand1['variant']} accelerator={cand1['accelerator']} serial_sha256={s1.serial_sha256} bytes={s1.serial_bytes}",
            f"boot2: variant={cand2['variant']} accelerator={cand2['accelerator']} serial_sha256={s2.serial_sha256} bytes={s2.serial_bytes}",
            "--- boot 1 raw serial (bounded, ANSI/CRLF normalized) ---",
            clip(raw1),
            "--- boot 2 raw serial (bounded, ANSI/CRLF normalized) ---",
            clip(raw2),
            "",
        ]
    )


def run_demo(args: argparse.Namespace) -> dict[str, Any]:
    cache_dir = Path(args.cache_dir).expanduser().resolve() if args.cache_dir else default_cache_dir().resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)
    started_at = time.time()
    created_at = utc_now()
    run_id = "qatvm-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    run_dir = cache_dir / "runs" / run_id
    (run_dir / "logs").mkdir(parents=True, exist_ok=True)
    log(f"run_id={run_id}")
    log(f"run_dir={run_dir}")

    qemu = find_qemu(args.qemu)
    qemu_img = find_qemu_img(qemu)
    versions = get_tool_versions(qemu, qemu_img)
    log(f"QEMU: {versions['qemu_version']} -> {qemu}")
    log(f"qemu-img: {versions['qemu_img_version']} -> {qemu_img}")

    iso_path, image_info = ensure_guest_image(cache_dir, args.image)
    log(
        f"guest image: {iso_path.name} sha256={image_info['observed_sha256']} "
        f"({image_info['size_bytes']} bytes) verified"
    )

    key_dir = Path(args.key_dir).expanduser().resolve() if args.key_dir else cache_dir / "keys"
    key_info = ensure_signing_key(key_dir)
    log(f"signing key: key_id={key_info['key_id']} (private key stays outside git)")

    persistent_dir = cache_dir / "persistent"
    persistent_info: dict[str, Any] = {
        "keep_overlay_requested": bool(getattr(args, "keep_overlay", False)),
        "rollback_requested": bool(getattr(args, "rollback", False)),
    }
    if getattr(args, "rollback", False):
        persistent_info["rollback"] = remove_persistent_overlay(persistent_dir)
        log(
            "persistent overlay rollback: "
            f"existed={persistent_info['rollback']['existed']} removed={persistent_info['rollback']['removed']}"
        )

    # --- base disk: pure-Python FAT16 -> qcow2 backing file -----------------
    base_raw = run_dir / "base.raw"
    base_qcow2 = run_dir / "base.qcow2"
    base_raw_bytes = build_fat16_image({BASELINE_FILENAME: BASELINE_CONTENT})
    base_raw.write_bytes(base_raw_bytes)
    res = run_external(
        [qemu_img, "convert", "-f", "raw", "-O", "qcow2", "base.raw", "base.qcow2"],
        cwd=run_dir,
        timeout=60,
    )
    if res.returncode != 0 or not base_qcow2.is_file():
        raise QatVmError(f"qemu-img convert base.raw failed: {res.stderr.strip()[:600]}")
    base_sha_before = sha256_file(base_qcow2)
    base_info = qemu_img_info(qemu_img, base_qcow2)
    base_raw.unlink(missing_ok=True)
    baseline_text = BASELINE_CONTENT.decode("utf-8")
    log(f"base disk built: base.qcow2 sha256={base_sha_before} virtual_size={base_info.get('virtual-size')}")

    s1: QemuSession | None = None
    s2: QemuSession | None = None
    try:
        # ---------------- Boot 1: probe + mutation in overlay 1 ---------------
        ov1 = make_qcow2_overlay(qemu_img, run_dir, "base.qcow2", "overlay-boot1.qcow2")
        if not ov1["backing_ok"]:
            raise QatVmError(f"overlay 1 backing file verification failed: {ov1['info']}")
        log(f"boot 1: starting QEMU (accelerator preference: {args.accel})")
        s1, attempts1, cand1 = boot_with_fallback(
            qemu=qemu,
            iso_path=iso_path,
            run_dir=run_dir,
            accel_pref=args.accel,
            overlay_path=ov1["path"],
            snapshot=False,
            boot_timeout=args.boot_timeout,
            boot_index=1,
            log_prefix="boot1",
        )
        log(f"boot 1: root login OK via {cand1['variant']} ({cand1['accelerator']}), {s1.login_elapsed}s")

        rc, out = s1.run_command("uname -a", timeout=15)
        if rc != 0:
            raise QatVmError(f"uname -a failed in guest: {out}")
        guest_uname = out.strip()
        rc, alpine_release = s1.run_command("cat /etc/alpine-release", timeout=15)
        alpine_release = alpine_release.strip() if rc == 0 else "unknown"
        rc, dmesg_hint = s1.run_command(
            "dmesg | grep -i 'hypervisor detected' | head -n 1 || true", timeout=15
        )
        dmesg_hint = dmesg_hint.strip()
        rc, cpu_model = s1.run_command("grep -m1 'model name' /proc/cpuinfo || true", timeout=15)
        cpu_model = cpu_model.strip()
        log(f"guest kernel: {guest_uname}")
        log(f"guest hypervisor hint: {dmesg_hint or '(none reported)'}")

        probe_script_sha = sha256_file(GUEST_PROBE_PATH)
        guest_script_sha = s1.upload_file(GUEST_PROBE_PATH, "/tmp/qat_netns_probe.sh")
        if guest_script_sha != probe_script_sha:
            raise QatVmError("guest-side probe script sha256 does not match repository script")
        rc_probe, probe_stdout = s1.run_command("sh /tmp/qat_netns_probe.sh", timeout=60)
        probe = parse_probe_output(probe_stdout)
        log(
            "guest probe: "
            + ("PASS" if (rc_probe == 0 and probe["passed"]) else "FAIL")
            + f" (rc={rc_probe}, error={probe['parsed'].get('probe_error')}, "
            f"ifaces={probe['parsed'].get('netns_ifaces')}, "
            f"local_tcp={probe['parsed'].get('netns_local_tcp')}, "
            f"ext_tcp={probe['parsed'].get('netns_external_tcp_1_1_1_1_443')}, "
            f"ext_dns={probe['parsed'].get('netns_external_dns_example_com')})"
        )
        if rc_probe != 0 or not probe["passed"]:
            raise QatVmError(
                f"guest netns probe did not pass (rc={rc_probe}, errors={probe['errors']}):\n{probe['raw_output']}"
            )

        rc_mount1, mount1_out = s1.run_command(
            "mkdir -p /mnt/qatdata && mount -t vfat /dev/vda /mnt/qatdata && echo MOUNT_OK",
            timeout=20,
        )
        boot1_mounted = rc_mount1 == 0 and "MOUNT_OK" in mount1_out
        rc_before1, boot1_before = s1.run_command("cat /mnt/qatdata/QATBASE.TXT", timeout=15)
        rc_mut1, boot1_after = s1.run_command(
            f"printf '%s\\n' '{MUTATION_LINE}' >> /mnt/qatdata/QATBASE.TXT && sync && "
            "echo MUTATE_OK && cat /mnt/qatdata/QATBASE.TXT",
            timeout=20,
        )
        rc_umount1, umount1_out = s1.run_command(
            "sync; umount /mnt/qatdata && sync && echo UMOUNT_OK", timeout=20
        )
        boot1_unmounted = rc_umount1 == 0 and "UMOUNT_OK" in umount1_out
        log(
            "boot 1 overlay write: "
            + ("visible" if MUTATION_LINE in boot1_after else "NOT visible")
            + f" (mounted={boot1_mounted}, clean_unmount={boot1_unmounted})"
        )
        s1.finish()
        serial1 = {"sha256": s1.serial_sha256, "bytes": s1.serial_bytes}

        ov1_sha_after = sha256_file(ov1["path"])
        base_sha_boot1 = sha256_file(base_qcow2)
        ov1_check = qemu_img_check(qemu_img, ov1["path"])
        if getattr(args, "keep_overlay", False):
            persistent_info["kept"] = keep_persistent_overlay(
                qemu_img, base_qcow2, ov1["path"], persistent_dir
            )
            persistent_info["enabled"] = True
            log(
                "persistent overlay kept: "
                f"{persistent_dir / 'overlay.qcow2'} "
                f"(backing_ok={persistent_info['kept']['backing_ok']}, "
                f"check_ok={persistent_info['kept']['qemu_img_check']['ok']})"
            )
        else:
            persistent_info["enabled"] = False
        ov1["path"].unlink()
        ov1_discarded = not ov1["path"].exists()
        log(
            f"boot 1 overlay discarded={ov1_discarded} check_ok={ov1_check['ok']} "
            f"base_unchanged={base_sha_boot1 == base_sha_before}"
        )

        # ---------------- Boot 2: fresh overlay, prove rollback ----------------
        ov2 = make_qcow2_overlay(qemu_img, run_dir, "base.qcow2", "overlay-boot2.qcow2")
        if not ov2["backing_ok"]:
            raise QatVmError(f"overlay 2 backing file verification failed: {ov2['info']}")
        log("boot 2: starting fresh overlay from the untouched base")
        s2, attempts2, cand2 = boot_with_fallback(
            qemu=qemu,
            iso_path=iso_path,
            run_dir=run_dir,
            accel_pref=args.accel,
            overlay_path=ov2["path"],
            snapshot=False,
            boot_timeout=args.boot_timeout,
            boot_index=2,
            log_prefix="boot2",
        )
        log(f"boot 2: root login OK via {cand2['variant']} ({cand2['accelerator']}), {s2.login_elapsed}s")
        rc, guest_uname2 = s2.run_command("uname -a", timeout=15)
        guest_uname2 = guest_uname2.strip() if rc == 0 else "unknown"
        rc, dmesg_hint2 = s2.run_command(
            "dmesg | grep -i 'hypervisor detected' | head -n 1 || true", timeout=15
        )
        dmesg_hint2 = dmesg_hint2.strip()
        rc_mount2, mount2_out = s2.run_command(
            "mkdir -p /mnt/qatdata && mount -t vfat /dev/vda /mnt/qatdata && echo MOUNT_OK",
            timeout=20,
        )
        boot2_mounted = rc_mount2 == 0 and "MOUNT_OK" in mount2_out
        rc_read2, boot2_content = s2.run_command("cat /mnt/qatdata/QATBASE.TXT", timeout=15)
        rc_umount2, umount2_out = s2.run_command(
            "sync; umount /mnt/qatdata && sync && echo UMOUNT_OK", timeout=20
        )
        boot2_unmounted = rc_umount2 == 0 and "UMOUNT_OK" in umount2_out
        s2.finish()
        serial2 = {"sha256": s2.serial_sha256, "bytes": s2.serial_bytes}

        ov2_sha_after = sha256_file(ov2["path"])
        base_sha_boot2 = sha256_file(base_qcow2)
        ov2_check = qemu_img_check(qemu_img, ov2["path"])
        ov2["path"].unlink()
        ov2_discarded = not ov2["path"].exists()

        rollback = evaluate_rollback(
            base_sha_before=base_sha_before,
            base_sha_boot1=base_sha_boot1,
            base_sha_boot2=base_sha_boot2,
            baseline_text=baseline_text,
            boot1_before=boot1_before if rc_before1 == 0 else f"<cat failed rc={rc_before1}>",
            boot1_after=boot1_after if rc_mut1 == 0 else f"<append failed rc={rc_mut1}>",
            boot2_content=boot2_content if rc_read2 == 0 else f"<cat failed rc={rc_read2}>",
            overlay1_sha_before=ov1["sha256_before"],
            overlay1_sha_after=ov1_sha_after,
            overlay1_check_ok=ov1_check["ok"],
            overlay1_discarded=ov1_discarded,
            overlay1_unmounted=boot1_unmounted,
            overlay2_check_ok=ov2_check["ok"],
            overlay2_discarded=ov2_discarded,
            overlay2_unmounted=boot2_unmounted,
            boot1_mounted=boot1_mounted,
            boot2_mounted=boot2_mounted,
            boot2_fresh_overlay=True,
            boot2_backing_verified=bool(ov2["backing_ok"]),
            mutation_line=MUTATION_LINE,
        )
        log(
            "overlay rollback proof: "
            + ("PASS" if rollback["verified"] else "FAIL")
            + f" (boot2_saw_original={rollback['checks']['boot2_matches_original']}, "
            f"overlay1_changed={rollback['checks']['overlay1_changed_on_disk']}, "
            f"overlays_discarded={ov1_discarded and ov2_discarded})"
        )
        if not rollback["verified"]:
            failed = [k for k, v in rollback["checks"].items() if not v]
            raise QatVmError(f"overlay rollback proof failed: {failed}")

        # ---------------- Assemble receipt -------------------------------------
        receipt_path = (
            Path(args.receipt_out).expanduser().resolve()
            if args.receipt_out
            else (run_dir / "receipt.json")
        )
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        # Keep receipt.json's companion name stable (serial_summary.txt); a custom
        # receipt file name gets its own companion so two receipts can share a dir.
        summary_name = companion_summary_name(receipt_path)
        summary_text = build_serial_summary(run_id, s1, s2, cand1, cand2)
        summary_path = receipt_path.parent / summary_name
        summary_bytes = summary_text.encode("utf-8")
        summary_path.write_bytes(summary_bytes)
        summary_sha = sha256_bytes(summary_bytes)

        transcript = list(s1.transcript) + list(s2.transcript)
        transcript_sha = sha256_bytes(canonical_json_bytes(transcript))
        probe_output_sha = sha256_text(probe["raw_output"])

        snapshot = {
            "mode": "explicit qcow2 overlay per boot; base qcow2 never attached writable; ISO attached read-only",
            "qemu_snapshot_flag": False,
            "iso_attached_readonly": True,
            "base_disk": {
                "file": "base.qcow2",
                "format": "qcow2",
                "virtual_size_bytes": base_info.get("virtual-size"),
                "sha256": base_sha_before,
                "baseline_file": BASELINE_FILENAME,
                "baseline_content": baseline_text,
                "baseline_content_sha256": sha256_text(baseline_text),
                "fat16_raw_sha256": sha256_bytes(base_raw_bytes),
                "fat16_bytes_readback_ok": read_fat16_file(base_raw_bytes, BASELINE_FILENAME) == BASELINE_CONTENT,
            },
            "boots": [
                {
                    "boot": 1,
                    "cmdline": s1.cmdline,
                    "overlay_file": "overlay-boot1.qcow2",
                    "fresh_overlay": True,
                    "backing_file": "base.qcow2",
                    "backing_verified": True,
                    "overlay_sha256_before": ov1["sha256_before"],
                    "overlay_sha256_after": ov1_sha_after,
                    "overlay_changed": ov1_sha_after != ov1["sha256_before"],
                    "mutation_line": MUTATION_LINE,
                    "mounted": boot1_mounted,
                    "unmounted": boot1_unmounted,
                    "before": boot1_before if rc_before1 == 0 else "",
                    "after": boot1_after if rc_mut1 == 0 else "",
                    "mutation_visible": MUTATION_LINE in boot1_after,
                    "base_sha256_after": base_sha_boot1,
                    "qemu_img_check": ov1_check,
                    "overlay_discarded": ov1_discarded,
                    "overlay_sha256_after_discard": sha256_file(ov1["path"]) if ov1["path"].exists() else None,
                },
                {
                    "boot": 2,
                    "cmdline": s2.cmdline,
                    "overlay_file": "overlay-boot2.qcow2",
                    "fresh_overlay": True,
                    "backing_file": "base.qcow2",
                    "backing_verified": bool(ov2["backing_ok"]),
                    "overlay_sha256_before": ov2["sha256_before"],
                    "overlay_sha256_after": ov2_sha_after,
                    "mounted": boot2_mounted,
                    "unmounted": boot2_unmounted,
                    "content": boot2_content if rc_read2 == 0 else "",
                    "mutation_present": MUTATION_LINE in boot2_content,
                    "base_sha256_after": base_sha_boot2,
                    "qemu_img_check": ov2_check,
                    "overlay_discarded": ov2_discarded,
                },
            ],
            "rollback_verified": rollback["verified"],
            "checks": rollback["checks"],
            "persistent_overlay": persistent_info,
            "explanation": (
                "Boot 1 mounted overlay-boot1.qcow2 (backed by base.qcow2), appended a line to "
                "QATBASE.TXT, synced, unmounted, and exited. The overlay digest changed while the base "
                "digest stayed identical; the overlay was then deleted. Boot 2 created a new empty overlay "
                "from the same base and read QATBASE.TXT: original content only, mutation absent. "
                "This is VM disk-state rollback by overlay discard, not a host filesystem snapshot."
            ),
        }

        isolation_notes = [
            "Commands run by qat-vm execute inside the QEMU guest only. This receipt does not show host-wide enforcement and does not place host tools in a VM.",
            "Guest networking is QEMU user-mode (SLIRP) with no hostfwd and no host filesystem shares (no 9p, virtiofs, or SMB). SLIRP NATs outbound guest traffic and blocks unsolicited inbound; it is not a tap/bridge firewall.",
            "The netns probe uses Linux unshare -n inside the guest. The guest root namespace still reaches the internet through SLIRP, as the root_external_* comparison lines show.",
            "The live ISO is attached read-only; there is no writable root disk. The only writable block device is an ephemeral qcow2 overlay that is deleted after each boot.",
            "QEMU is a virtualization boundary, not a hardened security boundary against a malicious guest; the QEMU build, host kernel, and Windows hypervisor remain trusted.",
            "The receipt is signed with a local Ed25519 key. Verifying with the receipt's embedded key is self-consistent; pinning the public key out of band (evidence/qat-vm-public.pem) gives stronger tamper evidence.",
            "No hardware/remote attestation, reproducible-build proof, or Alpine GPG signature-chain verification is included. Guest image integrity is a pinned SHA-256 over an HTTPS download.",
        ]

        unsigned = {
            "schema": SCHEMA,
            "tool_version": TOOL_VERSION,
            "run_id": run_id,
            "created_at": created_at,
            "status": "passed",
            "host": {
                "os": platform.platform(),
                "machine": platform.machine(),
                "python": platform.python_version(),
                "node": run_external([find_node(), "--version"], timeout=15).stdout.strip() or "unknown",
            },
            "hypervisor": {
                "name": "QEMU",
                **versions,
                "qemu_path": str(qemu),
                "qemu_img_path": str(qemu_img),
                "requested_accelerator": args.accel,
                "accelerator_used_boot1": cand1["accelerator"],
                "variant_used_boot1": cand1["variant"],
                "accel_qemu_args_boot1": cand1["qemu_args"],
                "boot1_attempts": attempts1,
                "accelerator_used_boot2": cand2["accelerator"],
                "variant_used_boot2": cand2["variant"],
                "boot2_attempts": attempts2,
                "guest_dmesg_hypervisor_boot1": dmesg_hint,
                "guest_dmesg_hypervisor_boot2": dmesg_hint2,
                "guest_cpu_model": cpu_model,
                "acceleration_note": (
                    "Accelerator is chosen explicitly with QEMU -accel (WHPX first on Windows, TCG fallback). "
                    "The guest dmesg hypervisor line is corroborating evidence: WHPX guests report Microsoft Hyper-V; "
                    "TCG is pure software emulation. QEMU stderr tails for every attempt are included in attempts[]."
                ),
            },
            "guest_image": image_info,
            "cmdline": s1.cmdline,
            "boot": {
                "machine": "q35",
                "memory_mb": QEMU_MEMORY_MB,
                "cpus": QEMU_CPUS,
                "display": "none",
                "monitor": "none",
                "serial": "tcp:127.0.0.1:<ephemeral>,server=on,wait=on (marker-based command runner)",
                "iso_readonly": True,
                "writable_root_disk": False,
            },
            "network": {
                "mode": "user (QEMU SLIRP)",
                "model": "virtio-net-pci",
                "hostfwd": [],
                "host_filesystem_shares": False,
                "guest_root_dhcp": probe["parsed"].get("root_dhcp"),
                "guest_root_ifaces": probe["parsed"].get("root_ifaces"),
                "guest_root_external_tcp_1_1_1_1_443": probe["parsed"].get("root_external_tcp_1_1_1_1_443"),
                "guest_root_external_dns_example_com": probe["parsed"].get("root_external_dns_example_com"),
            },
            "guest": {
                "uname": guest_uname,
                "uname_boot2": guest_uname2,
                "alpine_release": alpine_release,
                "dmesg_hypervisor": dmesg_hint,
                "cpu_model": cpu_model,
                "login_user": "root",
                "login_method": "Alpine live ISO serial login prompt (no password on live ISO)",
            },
            "guest_probe": {
                "script": "guest/netns_probe.sh",
                "script_sha256": probe_script_sha,
                "guest_side_script_sha256": guest_script_sha,
                "rc": rc_probe,
                "raw_output": probe["raw_output"],
                "probe_output_sha256": probe_output_sha,
                "parsed": probe["parsed"],
                "checks": probe["checks"],
                "passed": probe["passed"],
            },
            "snapshot": snapshot,
            "isolation": {
                "host_filesystem_shares": False,
                "hostfwd": [],
                "iso_attached_readonly": True,
                "writable_root_disk": False,
                "ephemeral_overlay_per_boot": True,
                "overlays_discarded_after_use": True,
                "guest_netns_impl": "busybox unshare -n (fresh Linux network namespace inside guest)",
                "host_wide_enforcement": False,
                "attestation": "none",
                "notes": isolation_notes,
            },
            "transcript": transcript,
            "transcript_sha256": transcript_sha,
            "serial": {
                "boot1": {
                    "sha256": serial1["sha256"],
                    "bytes": serial1["bytes"],
                    "cache_log": f"logs/{s1.serial_log_path.name}",
                },
                "boot2": {
                    "sha256": serial2["sha256"],
                    "bytes": serial2["bytes"],
                    "cache_log": f"logs/{s2.serial_log_path.name}",
                },
                "summary_file": summary_name,
                "summary_sha256": summary_sha,
                "summary_bytes": len(summary_bytes),
                "note": "Companion serial_summary.txt is committed with the receipt and re-hashed by verify. Full raw serial logs stay in the cache run directory (not committed); pass --serial-log / --serial-log-boot2 to re-hash them.",
            },
            "timing": {"total_seconds": round(time.time() - started_at, 2)},
        }

        receipt = sign_unsigned_receipt(unsigned, key_info)
        receipt_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        # Publish the public key next to the receipt (and optional explicit path) so
        # verification can pin it instead of trusting only the embedded copy.
        public_out = (
            Path(args.public_key_out).expanduser().resolve()
            if args.public_key_out
            else receipt_path.parent / "qat-vm-public.pem"
        )
        public_out.parent.mkdir(parents=True, exist_ok=True)
        public_out.write_text(key_info["public_key_pem"], encoding="utf-8")
        if public_out != Path(key_info["public_key_path"]).resolve():
            # Keep the cache public key in sync too (same key content).
            Path(key_info["public_key_path"]).write_text(key_info["public_key_pem"], encoding="utf-8")

        summary = {
            "status": "passed",
            "run_id": run_id,
            "accelerator_used": cand1["accelerator"],
            "variant_used": cand1["variant"],
            "receipt": str(receipt_path),
            "serial_summary": str(summary_path),
            "public_key": str(public_out),
            "key_id": key_info["key_id"],
            "probe_passed": probe["passed"],
            "rollback_verified": rollback["verified"],
            "total_seconds": round(time.time() - started_at, 2),
        }
        log(f"receipt written: {receipt_path}")
        log(f"VERIFIED RUN COMPLETE in {summary['total_seconds']}s")
        return summary
    finally:
        for sess in (s1, s2):
            if sess is not None and not sess._closed:
                try:
                    sess.finish(poweroff_timeout=4.0)
                except Exception:  # noqa: BLE001
                    try:
                        sess.kill()
                    except Exception:  # noqa: BLE001
                        pass


# ---------------------------------------------------------------------------
# Fixture receipt (for --self-test and unit tests) + self-test
# ---------------------------------------------------------------------------


def make_fixture_receipt_unsigned(summary_text: str = "QAT VM serial console summary (fixture)\n") -> dict[str, Any]:
    """Schema-complete fixture receipt body for self-test/unit tests (never used for real runs)."""
    probe_raw = render_probe_fixture()
    probe = parse_probe_output(probe_raw)
    baseline = BASELINE_CONTENT.decode("utf-8")
    boot1_after = baseline + MUTATION_LINE + "\n"
    base_sha = "a" * 64
    ov1_before = "b" * 64
    ov1_after = "c" * 64
    ov2_before = "d" * 64
    ov2_after = "d" * 64
    rollback = evaluate_rollback(
        base_sha_before=base_sha,
        base_sha_boot1=base_sha,
        base_sha_boot2=base_sha,
        baseline_text=baseline,
        boot1_before=baseline,
        boot1_after=boot1_after,
        boot2_content=baseline,
        overlay1_sha_before=ov1_before,
        overlay1_sha_after=ov1_after,
        overlay1_check_ok=True,
        overlay1_discarded=True,
        overlay1_unmounted=True,
        overlay2_check_ok=True,
        overlay2_discarded=True,
        overlay2_unmounted=True,
        boot1_mounted=True,
        boot2_mounted=True,
        boot2_fresh_overlay=True,
        boot2_backing_verified=True,
        mutation_line=MUTATION_LINE,
    )
    transcript = [
        {
            "boot": 1,
            "cmd": "uname -a",
            "rc": 0,
            "output": "Linux localhost 6.6.121-0-virt #1-Alpine SMP PREEMPT_DYNAMIC x86_64 Linux",
            "truncated": False,
        },
        {
            "boot": 1,
            "cmd": "sh /tmp/qat_netns_probe.sh",
            "rc": 0,
            "output": probe_raw,
            "truncated": False,
        },
    ]
    summary_bytes = summary_text.encode("utf-8")
    snapshot = {
        "mode": "fixture explicit qcow2 overlay per boot",
        "qemu_snapshot_flag": False,
        "iso_attached_readonly": True,
        "base_disk": {
            "file": "base.qcow2",
            "format": "qcow2",
            "virtual_size_bytes": 16777216,
            "sha256": base_sha,
            "baseline_file": BASELINE_FILENAME,
            "baseline_content": baseline,
            "baseline_content_sha256": sha256_text(baseline),
        },
        "boots": [
            {
                "boot": 1,
                "overlay_file": "overlay-boot1.qcow2",
                "fresh_overlay": True,
                "backing_file": "base.qcow2",
                "backing_verified": True,
                "overlay_sha256_before": ov1_before,
                "overlay_sha256_after": ov1_after,
                "overlay_changed": True,
                "mutation_line": MUTATION_LINE,
                "mounted": True,
                "unmounted": True,
                "before": baseline,
                "after": boot1_after,
                "mutation_visible": True,
                "base_sha256_after": base_sha,
                "qemu_img_check": {"ok": True},
                "overlay_discarded": True,
            },
            {
                "boot": 2,
                "overlay_file": "overlay-boot2.qcow2",
                "fresh_overlay": True,
                "backing_file": "base.qcow2",
                "backing_verified": True,
                "overlay_sha256_before": ov2_before,
                "overlay_sha256_after": ov2_after,
                "mounted": True,
                "unmounted": True,
                "content": baseline,
                "mutation_present": False,
                "base_sha256_after": base_sha,
                "qemu_img_check": {"ok": True},
                "overlay_discarded": True,
            },
        ],
        "rollback_verified": rollback["verified"],
        "checks": rollback["checks"],
    }
    return {
        "schema": SCHEMA,
        "tool_version": TOOL_VERSION,
        "run_id": "qatvm-fixture",
        "created_at": "2026-01-01T00:00:00Z",
        "status": "passed",
        "host": {"os": "fixture", "machine": "fixture", "python": platform.python_version()},
        "hypervisor": {
            "name": "QEMU",
            "qemu_version": "fixture",
            "accelerator_used_boot1": "fixture",
            "variant_used_boot1": "fixture",
        },
        "guest_image": {
            "name": ALPINE_IMAGE["name"],
            "version": ALPINE_IMAGE["version"],
            "file_name": ALPINE_IMAGE["file_name"],
            "url": ALPINE_IMAGE["url"],
            "pinned_sha256": ALPINE_IMAGE["sha256"],
            "observed_sha256": ALPINE_IMAGE["sha256"],
            "size_bytes": ALPINE_IMAGE["size_bytes"],
            "sha256_verified": True,
        },
        "cmdline": ["qemu-system-x86_64", "-accel", "whpx", "-display", "none", "-monitor", "none"],
        "network": {"mode": "user (QEMU SLIRP)", "hostfwd": [], "host_filesystem_shares": False},
        "guest": {"uname": "Linux localhost 6.6.121-0-virt #1-Alpine SMP x86_64 Linux", "alpine_release": "3.20.9"},
        "guest_probe": {
            "script": "guest/netns_probe.sh",
            "script_sha256": "e" * 64,
            "guest_side_script_sha256": "e" * 64,
            "rc": 0,
            "raw_output": probe["raw_output"],
            "probe_output_sha256": sha256_text(probe["raw_output"]),
            "parsed": probe["parsed"],
            "checks": probe["checks"],
            "passed": probe["passed"],
        },
        "snapshot": snapshot,
        "isolation": {"host_filesystem_shares": False, "host_wide_enforcement": False, "attestation": "none"},
        "transcript": transcript,
        "transcript_sha256": sha256_bytes(canonical_json_bytes(transcript)),
        "serial": {
            "boot1": {"sha256": "1" * 64, "bytes": 1234},
            "boot2": {"sha256": "2" * 64, "bytes": 1234},
            "summary_file": "serial_summary.txt",
            "summary_sha256": sha256_bytes(summary_bytes),
            "summary_bytes": len(summary_bytes),
        },
    }


def write_fixture_bundle(out_dir: Path, key_info: dict[str, Any], summary_text: str = "QAT VM serial console summary (fixture)\n") -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "serial_summary.txt").write_bytes(summary_text.encode("utf-8"))
    unsigned = make_fixture_receipt_unsigned(summary_text)
    receipt = sign_unsigned_receipt(unsigned, key_info)
    receipt_path = out_dir / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "qat-vm-public.pem").write_text(key_info["public_key_pem"], encoding="utf-8")
    return receipt_path


def _selftest_checks() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))

    # 1. canonical JSON determinism / key order
    a = canonical_json_bytes({"b": 1, "a": [True, "é", None]})
    b = canonical_json_bytes({"a": [True, "é", None], "b": 1})
    record(
        "canonical_json_stable",
        a == b == b'{"a":[true,"\xc3\xa9",null],"b":1}',
        a.decode("utf-8"),
    )

    # 2. probe parser positive + negative cases
    good = parse_probe_output(render_probe_fixture())
    record("probe_parser_accepts_passing_fixture", good["passed"] and all(good["checks"].values()), str(good["parsed"].get("netns_ifaces")))
    ns_escape = parse_probe_output(render_probe_fixture(netns_external_tcp_1_1_1_1_443=1, probe_ok=0, probe_error="external_tcp_unexpectedly_succeeded"))
    record("probe_parser_rejects_external_tcp_success", not ns_escape["passed"], "gate false")
    extra_iface = parse_probe_output(render_probe_fixture(netns_ifaces="eth0,lo", netns_only_lo=0, probe_ok=0, probe_error="unexpected_interfaces_in_netns"))
    record("probe_parser_rejects_extra_interface", not extra_iface["passed"], "only lo required")
    try:
        parse_probe_output("garbage\nno markers")
        record("probe_parser_rejects_missing_markers", False, "did not raise")
    except QatVmError:
        record("probe_parser_rejects_missing_markers", True, "raised QatVmError")

    # 3. FAT16 image determinism + readback
    img_a = build_fat16_image({BASELINE_FILENAME: BASELINE_CONTENT})
    img_b = build_fat16_image({BASELINE_FILENAME: BASELINE_CONTENT})
    record("fat16_image_deterministic", img_a == img_b and len(img_a) == 16 * 1024 * 1024, f"{len(img_a)} bytes")
    record(
        "fat16_boot_signature_and_readback",
        img_a[510:512] == b"\x55\xaa" and read_fat16_file(img_a, BASELINE_FILENAME) == BASELINE_CONTENT,
        "QATBASE.TXT round-trip",
    )

    # 4. rollback logic positive/negative
    base = {
        "base_sha_before": "a" * 64,
        "base_sha_boot1": "a" * 64,
        "base_sha_boot2": "a" * 64,
        "baseline_text": BASELINE_CONTENT.decode(),
        "boot1_before": BASELINE_CONTENT.decode(),
        "boot1_after": BASELINE_CONTENT.decode() + MUTATION_LINE + "\n",
        "boot2_content": BASELINE_CONTENT.decode(),
        "overlay1_sha_before": "b" * 64,
        "overlay1_sha_after": "c" * 64,
        "overlay1_check_ok": True,
        "overlay1_discarded": True,
        "overlay1_unmounted": True,
        "overlay2_check_ok": True,
        "overlay2_discarded": True,
        "overlay2_unmounted": True,
        "boot1_mounted": True,
        "boot2_mounted": True,
        "boot2_fresh_overlay": True,
        "boot2_backing_verified": True,
    }
    record("rollback_logic_accepts_valid", evaluate_rollback(**base)["verified"], "valid fixture")
    record("rollback_logic_rejects_mutation_leak", not evaluate_rollback(**{**base, "boot2_content": base["boot1_after"]})["verified"], "mutation in boot2")
    record("rollback_logic_rejects_base_change", not evaluate_rollback(**{**base, "base_sha_boot2": "f" * 64})["verified"], "base digest changed")
    record("rollback_logic_rejects_kept_overlay", not evaluate_rollback(**{**base, "overlay1_discarded": False})["verified"], "overlay kept")

    # 5. SHA-256 verification
    with tempfile.TemporaryDirectory(prefix="qat-vm-selftest-") as td:
        td_path = Path(td)
        sample = td_path / "sample.bin"
        sample.write_bytes(b"qat-vm sha256 self-test\n")
        digest = sha256_bytes(sample.read_bytes())
        record("sha256_file_accepts_correct_digest", verify_sha256_file(sample, digest, "sample")["verified"], digest[:16])
        try:
            verify_sha256_file(sample, "0" * 64, "sample")
            record("sha256_file_rejects_wrong_digest", False, "did not raise")
        except QatVmError:
            record("sha256_file_rejects_wrong_digest", True, "QatVmError raised")

        # 6. Ed25519 signing, verification, tamper detection.
        keys = ensure_signing_key(td_path / "keys")
        bundle = td_path / "bundle"
        receipt_path = write_fixture_bundle(bundle, keys)
        ok_result = verify_receipt(receipt_path)
        record(
            "receipt_verify_passes",
            ok_result["verified"] and ok_result["key_source"] == "adjacent-pinned",
            f"key_source={ok_result['key_source']}",
        )

        # JSON formatting/key reorder is not a semantic change -> still verifies.
        obj = json.loads(receipt_path.read_text(encoding="utf-8"))
        reordered = {k: obj[k] for k in reversed(list(obj.keys()))}
        receipt_path.write_text(json.dumps(reordered, indent=2), encoding="utf-8")
        record("receipt_verify_key_order_independent", verify_receipt(receipt_path)["verified"], "reordered pretty JSON")

        def tamper_case(name: str, mutate: Any, replace_summary: bool = False) -> None:
            tdir = td_path / f"tamper-{name}"
            rp = write_fixture_bundle(tdir, keys)
            data = json.loads(rp.read_text(encoding="utf-8"))
            mutate(data)
            rp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if replace_summary:
                (tdir / "serial_summary.txt").write_text("tampered summary\n", encoding="utf-8")
            res = verify_receipt(rp)
            record(f"tamper_{name}_rejected", not res["verified"], "rejected" if not res["verified"] else "ACCEPTED (bug)")

        tamper_case("probe_bool", lambda d: d["guest_probe"]["parsed"].__setitem__("netns_only_lo", 0))
        tamper_case("probe_raw", lambda d: d["guest_probe"].__setitem__("raw_output", d["guest_probe"]["raw_output"].replace("netns_local_tcp=1", "netns_local_tcp=0")))
        tamper_case("transcript", lambda d: d["transcript"][0].__setitem__("output", "tampered output"))
        tamper_case("cmdline", lambda d: d["cmdline"].append("-hostfwd"))
        tamper_case("signature", lambda d: d["signature"].__setitem__("signature_b64", "A" * 86 + "=="))
        tamper_case("serial_summary", lambda d: None, replace_summary=True)
        tamper_case("rollback", lambda d: d["snapshot"]["boots"][1].__setitem__("content", BASELINE_CONTENT.decode() + MUTATION_LINE + "\n"))

        # Missing companion summary must fail.
        tdir = td_path / "tamper-missing-summary"
        rp = write_fixture_bundle(tdir, keys)
        (tdir / "serial_summary.txt").unlink()
        record("tamper_missing_summary_rejected", not verify_receipt(rp)["verified"], "missing companion")

        # A different pinned public key must fail even with an intact self-consistent receipt.
        other_keys = ensure_signing_key(td_path / "other-keys")
        tdir = td_path / "tamper-wrong-pin"
        rp = write_fixture_bundle(tdir, keys)
        (tdir / "qat-vm-public.pem").write_text(other_keys["public_key_pem"], encoding="utf-8")
        record("tamper_wrong_pinned_key_rejected", not verify_receipt(rp)["verified"], "pinned key mismatch")

        # Embedded-key verification of a bundle without the sibling public key is
        # self-consistent and explicitly reported as such.
        tdir = td_path / "embedded-only"
        rp = write_fixture_bundle(tdir, keys)
        (tdir / "qat-vm-public.pem").unlink()
        emb = verify_receipt(rp)
        record(
            "embedded_key_verify_self_consistent",
            emb["verified"] and emb["key_source"] == "embedded-self-consistent",
            f"key_source={emb['key_source']}",
        )

    return results


def self_test_cli() -> int:
    try:
        results = _selftest_checks()
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL self-test crashed: {exc}", file=sys.stderr)
        return 1
    failed = 0
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail and not ok else ""))
        if not ok:
            failed += 1
    print(f"SELF-TEST: {len(results) - failed}/{len(results)} passed")
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# Doctor + CLI
# ---------------------------------------------------------------------------


def run_doctor(args: argparse.Namespace) -> int:
    cache_dir = Path(args.cache_dir).expanduser().resolve() if args.cache_dir else default_cache_dir().resolve()
    info: dict[str, Any] = {"cache_dir": str(cache_dir)}
    try:
        qemu = find_qemu(args.qemu)
        qemu_img = find_qemu_img(qemu)
        info["qemu"] = str(qemu)
        info["qemu_img"] = str(qemu_img)
        info.update(get_tool_versions(qemu, qemu_img))
    except QatVmError as exc:
        info["qemu_error"] = str(exc)
    try:
        node = find_node()
        info["node"] = node
        info["node_version"] = run_external([node, "--version"], timeout=15).stdout.strip()
    except QatVmError as exc:
        info["node_error"] = str(exc)
    try:
        iso_path, image_info = ensure_guest_image(cache_dir, args.image)
        info["guest_image"] = {"path": str(iso_path), **image_info}
    except QatVmError as exc:
        info["guest_image_error"] = str(exc)
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0 if "qemu_error" not in info and "node_error" not in info and "guest_image_error" not in info else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qat_vm.py",
        description="Run a real Alpine Linux guest in QEMU with a network-namespace probe, overlay rollback proof and signed receipt.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="boot QEMU, run guest probe, prove overlay rollback, sign receipt")
    run.add_argument("--demo", action="store_true", help="run the full demo (the only implemented run mode)")
    run.add_argument("--qemu", help="path to qemu-system-x86_64(.exe); default: PATH / env / standard locations")
    run.add_argument("--cache-dir", help="cache dir for image, keys, run logs (default: %%LOCALAPPDATA%%/qat-vm or ~/.cache/qat-vm)")
    run.add_argument("--image", help="path to an already-downloaded Alpine virt ISO (digest is still verified)")
    run.add_argument("--accel", choices=["auto", "whpx", "tcg"], default="auto", help="accelerator preference (auto tries WHPX then TCG)")
    run.add_argument("--boot-timeout", type=float, default=90.0, help="seconds allowed per candidate boot to reach the shell")
    run.add_argument("--receipt-out", help="where to write receipt.json (companion serial_summary.txt/public key go beside it)")
    run.add_argument("--key-dir", help="signing key directory (default: <cache-dir>/keys); private key is never committed")
    run.add_argument("--public-key-out", help="extra path to publish the public key PEM (default: next to receipt)")
    run.add_argument(
        "--self-test",
        action="store_true",
        help="run the built-in tamper self-test instead of booting (same as top-level --self-test)",
    )
    run.add_argument(
        "--keep-overlay",
        action="store_true",
        help="after boot 1, keep a runnable copy of the mutated overlay at <cache>/persistent/overlay.qcow2",
    )
    run.add_argument(
        "--rollback",
        action="store_true",
        help="before booting, delete <cache>/persistent/overlay.qcow2 (fresh boot then shows the original baseline)",
    )

    verify = sub.add_parser("verify", help="recheck receipt SHA-256 bindings, probe/rollback semantics and Ed25519 signature")
    verify.add_argument("receipt", help="path to receipt.json")
    verify.add_argument("--public-key", help="pin an explicit Ed25519 public PEM (default: adjacent qat-vm-public.pem, else embedded)")
    verify.add_argument("--serial-log", help="optional full raw boot-1 serial log to re-hash")
    verify.add_argument("--serial-log-boot2", help="optional full raw boot-2 serial log to re-hash")
    verify.add_argument("--image", help="optional Alpine ISO path to re-hash (default: try default cache)")
    verify.add_argument("--json", action="store_true", dest="json_out", help="print machine-readable JSON result only")

    sub.add_parser("selftest", help="run built-in canonical/parser/FAT16/signature/tamper self-test (no QEMU boot)")
    sub.add_parser("self-test", help=argparse.SUPPRESS)

    doctor = sub.add_parser("doctor", help="check QEMU, qemu-img, Node and pinned guest image without booting")
    doctor.add_argument("--qemu", help="path to qemu-system-x86_64(.exe)")
    doctor.add_argument("--cache-dir", help="cache dir")
    doctor.add_argument("--image", help="path to Alpine ISO (optional)")

    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--self-test"]:
        return self_test_cli()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if args.self_test:
            return self_test_cli()
        if not args.demo:
            log("note: run currently has one mode (--demo); continuing with the full demo")
        try:
            summary = run_demo(args)
        except QatVmError as exc:
            print(f"qat-vm: ERROR: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if args.command == "verify":
        try:
            result = verify_receipt(
                args.receipt,
                public_key_path=args.public_key,
                serial_log_path=args.serial_log,
                serial_log_boot2_path=args.serial_log_boot2,
                image_path=args.image,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"qat-vm verify: ERROR: {exc}", file=sys.stderr)
            return 2
        if args.json_out:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            for name, check in result["checks"].items():
                ok = check["ok"]
                tag = "PASS" if ok is True else ("SKIP" if ok is None else "FAIL")
                print(f"{tag} {name}: {check['detail']}")
            print(
                f"RESULT: {'VERIFIED' if result['verified'] else 'NOT VERIFIED'} "
                f"(key_source={result.get('key_source')}, key_id={result.get('key_id')})"
            )
        return 0 if result["verified"] else 1

    if args.command in ("selftest", "self-test"):
        return self_test_cli()

    if args.command == "doctor":
        return run_doctor(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
