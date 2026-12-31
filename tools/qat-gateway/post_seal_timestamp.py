#!/usr/bin/env python3
"""Optional post-seal RFC 3161 timestamp capture for a signed QAT proof.

The signed bundle/proof is never modified. This bridge:

1. builds a deterministic Merkle checkpoint from a sealed ``.qat-proof``;
2. builds a DER RFC 3161 TimeStampReq;
3. optionally POSTs it to a caller-supplied TSA URL;
4. stores the raw TSA response and verifies it offline with caller-pinned roots;
5. writes an explicit timestamp status file:
   ``anchored: true`` only after real token verification, otherwise
   ``anchored: false`` with a stated reason.

Without ``--tsa-url`` it performs only the offline request-building step and
records ``anchored: false`` / ``reason: "no_tsa_url"``. Network failures also
stay honestly unanchored. This does not make unanchored proofs invalid, and it
does not add revocation, general RFC 5280 validation, or a transparency witness.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def run_qat(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def post_tsa(url: str, body: bytes, timeout: float) -> tuple[int, bytes, str | None]:
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/timestamp-query", "Accept": "*/*"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.read(), None
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read()
        except Exception:
            payload = b""
        return int(exc.code), payload, f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, b"", f"network_error: {type(exc).__name__}"


def _parse_json(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--qat-bin", default="qat", help="QAT executable")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--proof", type=Path, help="Signed Sijill .qat-proof to checkpoint")
    source.add_argument("--checkpoint", type=Path, help="Existing qat-anchor checkpoint JSON")
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--tsa-url", help="HTTP(S) RFC 3161 endpoint; omit for offline request-only mode")
    p.add_argument("--tsa-root", action="append", default=[], type=Path, help="Pinned TSA cert (repeatable)")
    p.add_argument("--nonce", help="Unsigned decimal nonce (default: Unix epoch milliseconds)")
    p.add_argument("--policy", help="Optional requested TSA policy OID")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--verify-now", help="Optional Unix seconds override for offline verification")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    status_path = out_dir / "timestamp-status.json"
    status: dict[str, Any] = {
        "schema": "qat-gateway.post-seal-timestamp/1",
        "status": "experimental-prototype",
        "source": "signed-qat-proof" if args.proof else "qat-anchor-checkpoint",
        "tsa_url": args.tsa_url,
        "anchored": False,
        "verified": False,
        "reason": None,
        "note": "Optional post-seal timestamp; the signed proof/bundle is not modified. Unanchored remains valid-but-unanchored.",
    }
    checkpoint_path = out_dir / "checkpoint.json"
    if args.proof:
        cp = run_qat(
            [
                args.qat_bin,
                "anchor",
                "checkpoint",
                "--input",
                str(args.proof),
                "--out",
                str(checkpoint_path),
            ]
        )
        if cp.returncode != 0:
            status.update({"reason": "checkpoint_failed", "detail": (cp.stderr or cp.stdout).strip()})
            status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(status, indent=2, sort_keys=True))
            return 1
        status["checkpoint"] = str(checkpoint_path)
    else:
        checkpoint_path = args.checkpoint
        status["checkpoint"] = str(checkpoint_path)
        if not checkpoint_path.is_file():
            status.update({"reason": "checkpoint_missing"})
            status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(status, indent=2, sort_keys=True))
            return 1

    nonce = args.nonce or str(int(time.time() * 1000))
    request_path = out_dir / "request.tsq"
    req_cmd = [
        args.qat_bin,
        "anchor",
        "request",
        "--input",
        str(checkpoint_path),
        "--out",
        str(request_path),
        "--nonce",
        nonce,
        "--cert-req",
    ]
    if args.policy:
        req_cmd += ["--policy", args.policy]
    req = run_qat(req_cmd)
    if req.returncode != 0:
        status.update({"reason": "timestamp_request_failed", "detail": (req.stderr or req.stdout).strip()})
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 1
    status.update(
        {
            "request": str(request_path),
            "request_sha256": _parse_json(req.stdout).get("request_sha256")
            if _parse_json(req.stdout)
            else None,
            "nonce": nonce,
        }
    )

    if not args.tsa_url:
        status["reason"] = "no_tsa_url"
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 0
    if not args.tsa_url.lower().startswith(("http://", "https://")):
        status["reason"] = "invalid_tsa_url"
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 2

    http_status, body, error = post_tsa(args.tsa_url, request_path.read_bytes(), args.timeout)
    response_path = out_dir / "response.tsr"
    if body:
        response_path.write_bytes(body)
    status["http_status"] = http_status
    status["response"] = str(response_path)
    if error or not (200 <= http_status < 300) or not body:
        status["reason"] = "tsa_request_failed"
        status["error"] = error or f"HTTP {http_status}"
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 1

    if not args.tsa_root:
        status["reason"] = "tsa_root_not_pinned"
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 2
    verify_cmd = [
        args.qat_bin,
        "anchor",
        "verify-timestamp",
        "--token",
        str(response_path),
        "--checkpoint",
        str(checkpoint_path),
        "--nonce",
        nonce,
    ]
    for root in args.tsa_root:
        verify_cmd += ["--tsa-root", str(root)]
    if args.verify_now:
        verify_cmd += ["--now", args.verify_now]
    verify = run_qat(verify_cmd)
    verified = _parse_json(verify.stdout)
    if verify.returncode == 0 and verified and verified.get("verified") is True:
        status.update({"anchored": True, "verified": True, "reason": None})
        status["timestamp"] = verified.get("timestamp")
    else:
        status.update(
            {
                "anchored": False,
                "verified": False,
                "reason": "timestamp_verification_failed",
                "detail": (verify.stderr or verify.stdout).strip(),
            }
        )
        status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(status, indent=2, sort_keys=True))
        return 1
    status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
