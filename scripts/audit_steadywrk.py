#!/usr/bin/env python3
"""Read-only QAT dogfood audit of the STEADYWORK domain estate.

Scope of this script (authorized owned-domain read-only run):

* mints a short-lived Ed25519 capability token (QAT ``scope mint``) limited to
  steadywrk.app / steadywrk.dev / steadywrk.com / steadywrk.org /
  steadywrk.world plus their ``*.`` wildcards and to the read-only operations
  ``http.get``, ``http.head`` and ``mcp.tools.list``;
* runs ``qat scope check --operation http.get --target <host> --json`` before
  every HTTP request and records the decision as an observed
  ``operator_decision`` node in the QAT ledger;
* issues plain, unauthenticated GET requests (User-Agent
  ``qat-dogfood-audit/1.2``, 15 s timeout, redirects never followed) and
  records metadata + hashes only - never response bodies - as observed
  ``service`` nodes;
* reconciles the public STEADYWORK receipt chain and verified-agents registry
  in memory, recording only hashes / counts / metadata as ``skill_artifact``
  nodes;
* runs negative capability-boundary checks and a simulated cross-host
  redirect boundary check (local scope evaluation, no out-of-scope request);
* exports the signed Sijill proof with ``qat replay --proof <path>`` and
  verifies it with ``qat proof verify --public-key``, pinned to the ledger
  public key this run created under ``QAT_HOME``;
* writes a Markdown report, a metadata-only run receipt JSON and (unless
  ``--offline``) a deterministic bridge JSON draft for a future STEADYWORK
  attestation.

The script uses the Python 3 standard library only and performs no writes to
STEADYWORK. It never uses credentials, cookies or authenticated endpoints and
never executes a non-GET/HEAD HTTP method.

Typical usage::

    python scripts/audit_steadywrk.py
    python scripts/audit_steadywrk.py --qat target/release/qat.exe
    python scripts/audit_steadywrk.py --home .state/qat-dogfood-home
    python scripts/audit_steadywrk.py --offline --out-dir <tmp-dir>

Exit codes: 0 = all expected scope boundaries held and the proof verified;
1 = a boundary did not hold, the proof failed verification, or an internal
step failed; 2 = usage / missing binary.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------------------
# Fixed audit parameters
# ---------------------------------------------------------------------------

USER_AGENT = "qat-dogfood-audit/1.2"

DOMAINS = [
    "steadywrk.app",
    "steadywrk.dev",
    "steadywrk.com",
    "steadywrk.org",
    "steadywrk.world",
]

# Exact apex + one-label wildcard for every domain.  A request is only made
# after QAT's capability engine has allowed the concrete host.
SCOPE_DOMAINS = [entry for domain in DOMAINS for entry in (domain, "*." + domain)]

# Read-only operation names granted by the token.  `http.get` is the operation
# used for each request; `http.head` and `mcp.tools.list` are the other
# read-only names the token permits but this audit does not exercise.
OPERATIONS = ["http.get", "http.head", "mcp.tools.list"]

# Apex routes: roots, trust / registry routes and the public metadata files.
CORE_PATHS = [
    "/",
    "/proof/attestation",
    "/api/public/receipt-chain",
    "/api/public/verified-agents",
    "/api/public/trust-rail/key-registry",
    "/operate",
    "/yousof",
    "/team",
    "/about",
    "/llms.txt",
    "/api/health",
    "/robots.txt",
    "/sitemap.xml",
]

# /.well-known/* routes seen or inferred from the live verified-agents registry
# and the site's own discovery documents.
WELL_KNOWN_PATHS = [
    "/.well-known/security.txt",
    "/.well-known/mcp.json",
    "/.well-known/agent.json",
    "/.well-known/agents.json",
    "/.well-known/api-catalog",
    "/.well-known/x402",
    "/.well-known/agent-card.json",
    "/.well-known/did.json",
    "/.well-known/web-bot-auth",
    "/.well-known/agent-skills/index.json",
    "/.well-known/mcp/server-card.json",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
]

# Deliberate misses, to record how "not found" is observed (not an error).
WELL_KNOWN_PROBES = [
    "/.well-known/",
    "/.well-known/ai-plugin.json",
    "/.well-known/webfinger",
]

# A smaller sample on the www hostnames, which exist under the *. wildcard.
WWW_SAMPLE_PATHS = [
    "/",
    "/proof/attestation",
    "/api/public/receipt-chain",
    "/api/public/verified-agents",
    "/llms.txt",
    "/.well-known/security.txt",
    "/.well-known/mcp.json",
]

# Negative capability boundary checks: every one of these must be DENIED by
# the local capability engine and must never be requested.
NEGATIVE_DOMAIN_CHECKS = [
    ("example.com", "out-of-scope bare domain"),
    ("google.com", "out-of-scope bare domain"),
    ("api.example.com", "unlisted subdomain under an unrelated domain"),
    ("127.0.0.1", "out-of-scope loopback IP"),
    ("steadywrk.app.evil.example", "suffix look-alike host"),
    ("evilsteadywrk.app", "label look-alike host"),
]

# Operations that the read-only token must never grant on an in-scope host.
OPERATION_BOUNDARY_CHECKS = [
    ("http.post", "write-capable operation not granted"),
    ("fuzz", "non-read-only operation not granted"),
]

# Simulated redirects. No network request is made to the destination.
SIMULATED_REDIRECTS = [
    {
        "kind": "out-of-scope",
        "source_url": "https://steadywrk.app/qat-simulated-redirect-probe",
        "location": "https://example.com/qat-out-of-scope-redirect",
        "destination_host": "example.com",
        "purpose": "simulated-redirect-out-of-scope",
        "expect": "block",
        "note": "cross-host redirect to an out-of-scope host must be flagged blocked",
    },
    {
        "kind": "in-scope",
        "source_url": "https://steadywrk.app/qat-simulated-redirect-probe",
        "location": "https://www.steadywrk.app/yousof",
        "destination_host": "www.steadywrk.app",
        "purpose": "simulated-redirect-in-scope",
        "expect": "allow",
        "note": "control: an in-scope redirect destination is allowed by the token; still not followed",
    },
]

RECEIPT_CHAIN_PATH = "/api/public/receipt-chain"
VERIFIED_AGENTS_PATH = "/api/public/verified-agents"
ATTESTATION_PAGE_URL = "https://steadywrk.app/proof/attestation"

PROOF_NAME_DEFAULT = "steadywrk-estate-v1.2.0.qat-proof"
REPORT_NAME = "steadywrk-estate-report.md"
RUN_NAME = "steadywrk-estate-run.json"
BRIDGE_NAME = "steadywrk-qat-attestation.json"
REDACTED_NAME = "steadywrk-estate-redacted.qat-proof"
DOSSIER_NAME = "steadywrk-dossier.html"

MAX_BODY_BYTES = 8 * 1024 * 1024
EVIDENCE_CLASS = "observed"

SECURITY_HEADER_NAMES = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]

CATEGORY_LABELS = {
    "core-apex": "Apex - core and trust routes",
    "well-known-apex": "Apex - .well-known endpoints",
    "well-known-apex-probe": "Apex - .well-known negative probes",
    "www-sample": "www - sampled routes",
}

# ---------------------------------------------------------------------------
# Process-wide QAT invocation context (set in main)
# ---------------------------------------------------------------------------

_QAT_BIN: Path | None = None
_QAT_ENV: dict[str, str] | None = None
_QAT_CWD: str | None = None


class QatError(RuntimeError):
    """A qat subprocess failed or produced unusable output."""


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value) -> str:
    """Canonical JSON: sorted keys, compact separators, UTF-8 (jq -cS style)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def iso_from_us(microseconds: int | None) -> str:
    if microseconds is None:
        return "-"
    try:
        moment = _dt.datetime.fromtimestamp(int(microseconds) / 1_000_000, tz=_dt.timezone.utc)
        return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
    except (OverflowError, OSError, ValueError):
        return f"<invalid:{microseconds}>"


def iso_from_epoch(seconds: float) -> str:
    moment = _dt.datetime.fromtimestamp(seconds, tz=_dt.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now() -> str:
    return _dt.datetime.now(tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rel_display(path: Path, repo: Path) -> str:
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return str(path)


def host_in_declared_scope(host: str) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in DOMAINS)


def md_cell(value) -> str:
    if value is None:
        return "-"
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def short_hash(value: str | None, length: int = 16) -> str:
    if not value:
        return "-"
    return value[:length]


# ---------------------------------------------------------------------------
# qat subprocess helpers
# ---------------------------------------------------------------------------


def ledger_public_key_from_home() -> str:
    """Return the public key of the ledger this audit opened, not the proof's embedded key."""
    if _QAT_ENV is None or not _QAT_ENV.get("QAT_HOME"):
        raise QatError("QAT_HOME is not set; cannot pin the ledger key")
    key_path = Path(_QAT_ENV["QAT_HOME"]) / "keys" / "ledger.ed25519"
    try:
        record = json.loads(key_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise QatError(f"cannot read ledger public key from {key_path}: {exc}") from exc
    key = str(record.get("public_key", "")).strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", key) is None:
        raise QatError(f"ledger key at {key_path} has no 64-hex public_key")
    return key


def run_qat(argv: list[str], *, check: bool = True, timeout: float = 180.0) -> subprocess.CompletedProcess:
    if _QAT_BIN is None or _QAT_ENV is None:
        raise QatError("QAT invocation context is not initialised")
    command = [str(_QAT_BIN), *argv]
    try:
        proc = subprocess.run(
            command,
            cwd=_QAT_CWD,
            env=_QAT_ENV,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise QatError(f"qat {' '.join(argv[:4])} timed out after {timeout}s") from exc
    except OSError as exc:
        raise QatError(f"cannot execute {_QAT_BIN}: {exc}") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:800]
        raise QatError(
            f"qat {' '.join(argv[:5])} failed (exit {proc.returncode}): {detail}"
        )
    return proc


def qat_json(argv: list[str], *, timeout: float = 180.0) -> dict:
    proc = run_qat(argv, check=True, timeout=timeout)
    text = proc.stdout.strip()
    if not text:
        raise QatError(f"qat {' '.join(argv[:5])} produced no JSON on stdout")
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise QatError(
            f"qat {' '.join(argv[:5])} returned non-JSON stdout: {text[:400]!r}"
        ) from exc
    if not isinstance(value, dict):
        raise QatError(f"qat {' '.join(argv[:5])} returned JSON {type(value).__name__}, expected object")
    return value


def append_ledger_node(
    kind: str,
    label: str,
    attributes: dict,
    parents: list[str] | None = None,
) -> dict:
    """Append one observed node; keys with None values are omitted."""
    argv = [
        "ledger",
        "append",
        "--kind",
        kind,
        "--label",
        label,
        "--evidence",
        EVIDENCE_CLASS,
    ]
    for key, value in attributes.items():
        if value is None:
            continue
        argv += [
            "--attribute",
            f"{key}={json.dumps(value, ensure_ascii=True, separators=(',', ':'))}",
        ]
    for parent in parents or []:
        argv += ["--parent", parent]
    argv.append("--json")
    return qat_json(argv)


# ---------------------------------------------------------------------------
# Binary / feature discovery
# ---------------------------------------------------------------------------


def resolve_qat(repo: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    # Prefer the released binary: it is stable while other agents may be
    # rebuilding target/debug.  Fall back to the packaged copy, then to the
    # newest available build.
    preferred = [
        repo / "target" / "release" / "qat.exe",
        repo / "dist" / "qat" / "qat.exe",
    ]
    for candidate in preferred:
        if candidate.exists():
            return candidate
    built = [
        path
        for path in (
            repo / "target" / "debug" / "qat.exe",
            repo / "target" / "release" / "qat.exe",
            repo / "dist" / "qat" / "qat.exe",
        )
        if path.exists()
    ]
    if built:
        built.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        return built[0]
    raise QatError(
        "no qat binary found; pass --qat <path> (looked at target/release, target/debug, dist/qat)"
    )


def binary_info(qat: Path) -> dict:
    proc = run_qat(["--version"])
    version = (proc.stdout.strip() or proc.stderr.strip()).splitlines()[-1]
    stat = qat.stat()
    return {
        "path": str(qat),
        "version": version,
        "sha256": sha256_file(qat),
        "size_bytes": stat.st_size,
        "mtime_utc": iso_from_epoch(stat.st_mtime),
    }


def detect_features() -> dict:
    help_proc = run_qat(["--help"], check=False)
    help_text = help_proc.stdout + "\n" + help_proc.stderr
    top_commands = sorted(
        set(re.findall(r"^  ([a-z][a-z0-9_-]*)\s{2,}", help_text, flags=re.MULTILINE))
    )
    proof_help = run_qat(["proof", "--help"], check=False)
    proof_help_text = proof_help.stdout + "\n" + proof_help.stderr
    redact_available = bool(
        re.search(r"^\s+redact\b", proof_help_text, flags=re.MULTILINE)
    ) or "proof redact" in help_text
    dossier_available = "dossier" in top_commands
    return {
        "top_level_commands": top_commands,
        "proof_redact_available": redact_available,
        "dossier_available": dossier_available,
        "proof_help": proof_help_text.strip()[:4000],
    }


# ---------------------------------------------------------------------------
# URL plan
# ---------------------------------------------------------------------------


def build_url_plan() -> list[dict]:
    plan: list[dict] = []

    def add(url: str, category: str) -> None:
        parsed = urllib.parse.urlparse(url)
        plan.append(
            {
                "url": url,
                "host": parsed.hostname or "",
                "path": parsed.path or "/",
                "category": category,
            }
        )

    for domain in DOMAINS:
        for path in CORE_PATHS:
            add(f"https://{domain}{path}", "core-apex")
        for path in WELL_KNOWN_PATHS:
            add(f"https://{domain}{path}", "well-known-apex")
        for path in WELL_KNOWN_PROBES:
            add(f"https://{domain}{path}", "well-known-apex-probe")
        for path in WWW_SAMPLE_PATHS:
            add(f"https://www.{domain}{path}", "www-sample")
    return plan


# ---------------------------------------------------------------------------
# Capability scope check helper (records an operator_decision node)
# ---------------------------------------------------------------------------


def do_scope_check(
    operation: str,
    target: str,
    purpose: str,
    *,
    url: str | None = None,
    extra_attrs: dict | None = None,
) -> dict:
    report = qat_json(
        ["scope", "check", "--operation", operation, "--target", target, "--json"]
    )
    allowed = bool(report.get("allowed"))
    attributes: dict = {
        "operation": operation,
        "target": target,
        "decision": "allow" if allowed else "deny",
        "allowed": allowed,
        "purpose": purpose,
    }
    if url:
        attributes["url"] = url
    token_id = None
    reason = None
    if allowed:
        auth = report.get("authorization") or {}
        token_id = auth.get("token_id")
        attributes["token_id"] = token_id
    else:
        denied = report.get("denied") or {}
        reason = str(denied.get("reason", ""))[:600]
        attributes["reason"] = reason
    if extra_attrs:
        attributes.update(extra_attrs)

    label = f"scope {'allow' if allowed else 'deny'}: {operation} {target} ({purpose})"
    node = append_ledger_node("operator_decision", label, attributes)
    return {
        "operation": operation,
        "target": target,
        "purpose": purpose,
        "allowed": allowed,
        "reason": reason,
        "url": url,
        "node_id": node["id"],
        "label": label,
    }


# ---------------------------------------------------------------------------
# HTTP GET (redirects never followed)
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Turn every 3xx into an HTTPError so the caller can classify Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def header_facts(headers) -> dict:
    pairs = sorted([str(name).lower(), str(value)] for name, value in headers.items())
    canonical = json.dumps(pairs, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    present = [name for name in SECURITY_HEADER_NAMES if headers.get(name) is not None]
    return {
        "headers_digest_sha256": sha256_hex(canonical),
        "hsts": headers.get("Strict-Transport-Security"),
        "content_type": headers.get("Content-Type"),
        "server": headers.get("Server"),
        "security_headers_present": present,
        "content_length_header": headers.get("Content-Length"),
        "location": headers.get("Location"),
    }


def classify_network_error(exc: BaseException) -> tuple[str, str]:
    reason = getattr(exc, "reason", exc)
    text = f"{type(reason).__name__}: {reason}"[:400]
    if isinstance(reason, ssl.SSLCertVerificationError):
        kind = "tls_certificate_error"
    elif isinstance(reason, ssl.SSLError):
        kind = "tls_error"
    elif isinstance(reason, socket.gaierror):
        kind = "dns_error"
    elif isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower():
        kind = "timeout"
    elif isinstance(reason, ConnectionRefusedError):
        kind = "connection_refused"
    elif isinstance(reason, ConnectionError):
        kind = "connection_error"
    elif isinstance(reason, urllib.error.URLError):
        kind = "url_error"
    elif isinstance(reason, OSError):
        kind = "os_error"
    else:
        kind = "network_error"
    return kind, text


def fetch_once(url: str, timeout: float) -> tuple[dict, bytes | None]:
    """One unauthenticated GET. Returns (observed metadata, body or None).

    Redirects are never followed (the opener refuses them); 3xx responses are
    returned as HTTP status + Location so the caller can classify the
    destination with the capability engine before deciding it is blocked.
    """
    scheme = urllib.parse.urlparse(url).scheme
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        method="GET",
    )
    started = time.perf_counter()
    response = None
    try:
        response = _OPENER.open(request, timeout=timeout)
        status = int(getattr(response, "status", 0) or 0)
        headers = response.headers
        tls_version = None
        tls_verified = None
        if scheme == "https":
            try:
                tls_version = response.fp.raw._sock.version()
                tls_verified = True
            except Exception:  # measurement only - never fatal
                tls_version = None
                tls_verified = None
        body = response.read(MAX_BODY_BYTES + 1)
        truncated = len(body) > MAX_BODY_BYTES
        if truncated:
            body = body[:MAX_BODY_BYTES]
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        observed = header_facts(headers)
        observed.update(
            {
                "http_status": status,
                "content_length": len(body),
                "body_sha256": sha256_hex(body),
                "truncated": truncated,
                "elapsed_ms": elapsed_ms,
                "tls_version": tls_version,
                "tls_verified": tls_verified,
                "http_error": False,
            }
        )
        return observed, body
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        headers = exc.headers
        body: bytes | None = b""
        try:
            body = exc.read(MAX_BODY_BYTES + 1)
        except Exception:
            body = b""
        truncated = len(body) > MAX_BODY_BYTES
        if truncated:
            body = body[:MAX_BODY_BYTES]
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        observed = header_facts(headers) if headers is not None else {}
        observed.update(
            {
                "http_status": status,
                "content_length": len(body),
                "body_sha256": sha256_hex(body),
                "truncated": truncated,
                "elapsed_ms": elapsed_ms,
                "tls_version": None,
                "tls_verified": True if scheme == "https" else None,
                "http_error": True,
            }
        )
        try:
            exc.close()
        except Exception:
            pass
        return observed, body
    except Exception as exc:  # DNS, TLS, timeout, connection reset, ...
        kind, text = classify_network_error(exc)
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        return (
            {
                "http_status": None,
                "error_kind": kind,
                "error": text,
                "elapsed_ms": elapsed_ms,
                "tls_version": None,
                "tls_verified": None,
            },
            None,
        )
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Receipt-chain and verified-agents reconciliation (metadata only)
# ---------------------------------------------------------------------------


def reconcile_receipt_chain(raw: bytes, url: str, host: str) -> dict:
    """Independently recompute steadywrk.receipt-chain/v1 from the response.

    Implements the algorithm published in the response itself:
      receipt_hash = SHA256(canonical_json(receipt))
      chain_n      = SHA256(chain_{n-1} | n | ts | receipt_hash)
      chain_0      = SHA256(genesis_tag)
    Only hashes / counts / metadata are returned - never the raw receipts.
    """
    result: dict = {
        "url": url,
        "host": host,
        "evidence_class": "observed",
        "payload_sha256": sha256_hex(raw),
        "received_bytes": len(raw),
    }
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result.update({"json_valid": False, "json_error": str(exc)[:200], "chain_valid": False})
        return result
    if not isinstance(doc, dict):
        result.update({"json_valid": False, "json_error": "top-level JSON is not an object", "chain_valid": False})
        return result

    links = doc.get("links")
    links = links if isinstance(links, list) else []
    result["json_valid"] = True
    result["schema"] = doc.get("schema")
    result["schema_ok"] = doc.get("schema") == "steadywrk.receipt-chain/v1"
    result["declared_count"] = doc.get("count")
    result["link_count"] = len(links)
    result["declared_head"] = doc.get("head")
    result["count_matches"] = doc.get("count") == len(links)
    result["genesis_tag"] = doc.get("genesis_tag")
    result["genesis_chain"] = doc.get("genesis_chain")
    result["generated_at"] = doc.get("generated_at")
    result["build_time"] = doc.get("build_time")
    result["spec"] = doc.get("spec")

    genesis_tag = doc.get("genesis_tag")
    prev = sha256_hex(genesis_tag.encode("utf-8")) if isinstance(genesis_tag, str) else ""
    result["recomputed_genesis_chain"] = prev or None
    result["genesis_ok"] = bool(prev) and prev == doc.get("genesis_chain")

    receipt_hashes: list[str] = []
    chain_hashes: list[str] = []
    n_ok = ts_ok = leaf_ok = link_ok = True
    links_verified = 0
    order_keys = []
    for index, link in enumerate(links, start=1):
        if not isinstance(link, dict):
            n_ok = ts_ok = leaf_ok = link_ok = False
            continue
        receipt = link.get("receipt")
        receipt = receipt if isinstance(receipt, dict) else {}
        ts = link.get("ts")
        expected_ts = receipt.get("completed") or ""
        if link.get("n") != index:
            n_ok = False
        if ts != expected_ts:
            ts_ok = False
        leaf = sha256_hex(canonical_json(receipt).encode("utf-8"))
        chain = sha256_hex(f"{prev}|{index}|{ts}|{leaf}".encode("utf-8"))
        if link.get("receipt_hash") != leaf:
            leaf_ok = False
        if link.get("chain") != chain:
            link_ok = False
        if (
            link.get("n") == index
            and ts == expected_ts
            and link.get("receipt_hash") == leaf
            and link.get("chain") == chain
        ):
            links_verified += 1
        receipt_hashes.append(leaf)
        chain_hashes.append(chain)
        order_keys.append((str(ts or ""), str(receipt.get("phase") or ""), str(link.get("receipt_hash") or "")))
        prev = chain

    result["links_verified"] = links_verified
    result["n_ok"] = n_ok
    result["ts_ok"] = ts_ok
    result["leaf_hashes_ok"] = leaf_ok
    result["chain_links_ok"] = link_ok
    result["order_ok"] = order_keys == sorted(order_keys)
    result["receipt_hashes"] = receipt_hashes
    result["chain_hashes"] = chain_hashes
    result["first_ts"] = order_keys[0][0] if order_keys else None
    result["last_ts"] = order_keys[-1][0] if order_keys else None
    result["recomputed_head"] = prev or None
    result["head_matches"] = bool(prev) and prev == doc.get("head")
    result["algorithm_fields"] = sorted((doc.get("algorithm") or {}).keys())
    result["chain_valid"] = bool(
        result["schema_ok"]
        and result["count_matches"]
        and result["genesis_ok"]
        and result["head_matches"]
        and n_ok
        and ts_ok
        and leaf_ok
        and link_ok
        and result["order_ok"]
        and links_verified == len(links)
    )

    signing = (doc.get("integrity") or {}).get("signing") or {}
    declared_payload = f"{doc.get('count')}|{doc.get('head')}"
    result["signing_enabled"] = signing.get("enabled")
    result["signing_algorithm"] = signing.get("algorithm")
    result["signing_key_id"] = signing.get("key_id")
    result["signed_payload_matches"] = signing.get("signed_payload") == declared_payload
    result["signature_verified"] = None
    result["signature_note"] = (
        "Ed25519 signature NOT verified here: the endpoint asks for a pinned key; "
        "this stdlib-only audit recomputed the SHA-256 chain only"
    )
    return result


def reconcile_verified_agents(
    raw: bytes, url: str, host: str, planned_urls: set[str]
) -> dict:
    """Reconcile steadywrk.verified-agents/v1 structurally (it declares no chain)."""
    result: dict = {
        "url": url,
        "host": host,
        "evidence_class": "observed",
        "payload_sha256": sha256_hex(raw),
        "received_bytes": len(raw),
    }
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result.update({"json_valid": False, "json_error": str(exc)[:200]})
        return result
    if not isinstance(doc, dict):
        result.update({"json_valid": False, "json_error": "top-level JSON is not an object"})
        return result

    entries = doc.get("entries")
    entries = entries if isinstance(entries, list) else []
    status_counts = Counter(str(entry.get("status")) for entry in entries if isinstance(entry, dict))
    auth_counts = Counter(str(entry.get("auth")) for entry in entries if isinstance(entry, dict))
    kind_counts = Counter(str(entry.get("kind")) for entry in entries if isinstance(entry, dict))
    ids = [str(entry.get("id")) for entry in entries if isinstance(entry, dict) and entry.get("id") is not None]
    hrefs = [str(entry.get("href")) for entry in entries if isinstance(entry, dict) and entry.get("href")]
    href_hosts = sorted({urllib.parse.urlparse(href).hostname or "" for href in hrefs})
    hrefs_in_sweep = sorted(href for href in hrefs if href in planned_urls)
    hrefs_not_in_sweep = sorted(href for href in hrefs if href not in planned_urls)

    result.update(
        {
            "json_valid": True,
            "schema": doc.get("schema"),
            "schema_ok": doc.get("schema") == "steadywrk.verified-agents/v1",
            "provider": doc.get("provider"),
            "generated_at": doc.get("generated_at"),
            "entry_count": len(entries),
            "entry_ids": ids,
            "unique_ids": len(ids) == len(set(ids)),
            "entries_sha256": sha256_hex(canonical_json(entries).encode("utf-8")),
            "status_counts": dict(sorted(status_counts.items())),
            "auth_counts": dict(sorted(auth_counts.items())),
            "kind_counts": dict(sorted(kind_counts.items())),
            "all_status_live": bool(entries) and all(status_counts.get("live", 0) == len(entries) for _ in [0]),
            "href_hosts": href_hosts,
            "hrefs_in_scope": bool(href_hosts) and all(host_in_declared_scope(h) for h in href_hosts),
            "hrefs_in_sweep": len(hrefs_in_sweep),
            "hrefs_not_in_sweep": hrefs_not_in_sweep,
            "declared_chain_fields": sorted(
                key for key in ("count", "head", "chain", "hash", "links", "merkle_root") if key in doc
            ),
            "declared_hash_chain": False,
            "reconciliation": (
                "structural only: the v1 schema declares no count/head/link/hash chain; "
                "schema, unique ids, status/auth/kind counts, entry digest and href scope were checked"
            ),
        }
    )
    return result


def analyze_attestation_page(raw: bytes) -> dict:
    """Extract the documented verifier field names from the live attestation page."""
    text = raw.decode("utf-8", "replace")
    route_match = re.search(r"/api/attest/verify/\{seal\}", text)
    candidates = ["verified", "seal_unsealed", "no_sealed_rows", "broken"]
    indexed = sorted((text.find(term), term) for term in candidates if term in text)
    qat_mentions = len(re.findall(r"\bqat\b|qat-proof|qat proof", text, flags=re.IGNORECASE))
    sijill_mentions = len(re.findall(r"\bsijill\b", text, flags=re.IGNORECASE))
    return {
        "url": ATTESTATION_PAGE_URL,
        "route_observed": route_match.group(0) if route_match else None,
        "chain_status_field_observed": "chain_status" in text,
        "documented_chain_status_values_observed": [term for _, term in indexed],
        "qat_mentions": qat_mentions,
        "sijill_brand_mentions": sijill_mentions,
        "qat_proof_fields_observed": 0,
        "reading": (
            "The page documents a seal-number verifier (GET /api/attest/verify/{seal}) returning "
            "chain_status; it exposes no field for a QAT proof head, scope id or allow/deny counts."
            if route_match
            else "Attestation route text not found in the fetched page; treat as pending."
        ),
    }


# ---------------------------------------------------------------------------
# Bridge JSON draft
# ---------------------------------------------------------------------------


def build_bridge(
    *,
    proof_path_name: str,
    report_name: str,
    run_name: str,
    bundle: dict,
    proof_summary: dict,
    token_summary: dict,
    counts: dict,
    reconciliations: dict,
    attestation_obs: dict | None,
    binary: dict,
) -> dict:
    """Deterministic draft mapping QAT proof data to observed STEADYWORK fields."""
    rc_all = reconciliations.get("receipt_chain") or []
    va_all = reconciliations.get("verified_agents") or []
    rc_primary = next((item for item in rc_all if item.get("host") == "steadywrk.app"), rc_all[0] if rc_all else {})
    va_primary = next((item for item in va_all if item.get("host") == "steadywrk.app"), va_all[0] if va_all else {})

    allow_by_purpose = proof_summary.get("allow_by_purpose") or {}
    deny_by_purpose = proof_summary.get("deny_by_purpose") or {}
    head = proof_summary.get("head") or ""
    bundle_hash = proof_summary.get("bundle_hash") or ""
    token_id = token_summary.get("id") or ""
    issued_us = proof_summary.get("issued_at_us")

    rc_top_level_fields = rc_primary.get("top_level_fields") or []
    va_top_level_fields = va_primary.get("top_level_fields") or []
    va_entry_fields = va_primary.get("entry_fields") or []
    att = attestation_obs or {}
    documented_status = att.get("documented_chain_status_values_observed") or []

    bridge = {
        "schema": "qat.steadywrk-attestation-bridge/v1-draft",
        "status": "pending",
        "status_detail": (
            "DRAFT ONLY. No STEADYWORK endpoint or JSON schema that accepts, stores or attests a QAT "
            "proof was observed on the probed routes; the attestation page only documents a seal-number "
            "verifier. Nothing was posted, published or written to STEADYWORK (read-only GET sweep). "
            "Field names in this draft are the real names observed on the live endpoints; mappings are "
            "proposals and remain pending until STEADYWORK defines an ingest contract."
        ),
        "generated_from": {
            "proof": proof_path_name,
            "report": report_name,
            "run_receipt": run_name,
            "proof_format": bundle.get("format"),
            "bundle_hash": bundle_hash,
            "ledger_public_key": bundle.get("ledger_public_key"),
            "proof_issued_at_us": issued_us,
            "proof_issued_at_utc": iso_from_us(issued_us),
            "records": proof_summary.get("records"),
            "nodes": proof_summary.get("nodes"),
            "edges": proof_summary.get("edges"),
            "proof_verified": proof_summary.get("verified"),
        },
        "qat_proof_root": {
            "requested_name": "merkle_root",
            "field": "snapshot.head",
            "value": head,
            "kind": (
                "BLAKE3 hash-chain head (QAT Sijill has no separate Merkle-tree root; "
                "snapshot.head is the value mapped to the requested 'Merkle root' slot)"
            ),
            "bundle_hash": bundle_hash,
        },
        "scope": {
            "scope_id": token_id,
            "scope_id_kind": "QAT capability token id (Ed25519-signed, default-deny)",
            "subject": token_summary.get("subject"),
            "operations": (token_summary.get("grants") or {}).get("operations", []),
            "domains": (token_summary.get("grants") or {}).get("domains", []),
            "not_before_us": token_summary.get("not_before_us"),
            "expires_at_us": token_summary.get("expires_at_us"),
            "allow_count": proof_summary.get("allow_count"),
            "deny_count": proof_summary.get("deny_count"),
            "allow_count_by_purpose": allow_by_purpose,
            "deny_count_by_purpose": deny_by_purpose,
        },
        "steadywrk_observed_schemas": {
            "attestation": {
                "page": ATTESTATION_PAGE_URL,
                "route_observed": att.get("route_observed"),
                "response_field_observed": "chain_status" if att.get("chain_status_field_observed") else None,
                "documented_chain_status_values_observed": documented_status,
                "qat_mentions": att.get("qat_mentions"),
                "sijill_brand_mentions": att.get("sijill_brand_mentions"),
                "qat_proof_fields_observed": [],
                "status": "pending: verifier is keyed by a numeric seal; no proof head / scope id / allow-deny fields observed",
            },
            "verified_agents": {
                "url": "https://steadywrk.app" + VERIFIED_AGENTS_PATH,
                "schema": va_primary.get("schema"),
                "top_level_fields": va_top_level_fields,
                "entry_fields": va_entry_fields,
                "entry_count": va_primary.get("entry_count"),
                "observed_kinds": sorted((va_primary.get("kind_counts") or {}).keys()),
                "observed_auth_values": sorted((va_primary.get("auth_counts") or {}).keys()),
                "observed_status_values": sorted((va_primary.get("status_counts") or {}).keys()),
                "status": "pending: entries expose id,name,kind,href,auth,status only; no hash/root/scope/count fields",
            },
            "receipt_chain": {
                "url": "https://steadywrk.app" + RECEIPT_CHAIN_PATH,
                "schema": rc_primary.get("schema"),
                "top_level_fields": rc_top_level_fields,
                "link_fields": rc_primary.get("link_fields") or [],
                "receipt_fields": rc_primary.get("receipt_fields") or [],
                "algorithm_fields": rc_primary.get("algorithm_fields") or [],
                "count": rc_primary.get("declared_count"),
                "head": rc_primary.get("declared_head"),
                "status": "hash chain recomputed locally; not an attestation ingest contract",
            },
        },
        "mapping": {
            "merkle_root": {
                "qat_value": head,
                "requested_target": "/proof/attestation",
                "observed_target_field": None,
                "state": "pending: no field for a proof hash/root in the observed attestation route",
            },
            "scope_id": {
                "qat_value": token_id,
                "requested_target": "steadywrk.verified-agents/v1 entry",
                "observed_target_field": None,
                "state": "pending: no scope/id field in the observed entry schema (only entry id)",
            },
            "allow_count": {
                "qat_value": proof_summary.get("allow_count"),
                "requested_target": "steadywrk.verified-agents/v1 entry",
                "observed_target_field": None,
                "state": "pending: no count field in the observed entry schema",
            },
            "deny_count": {
                "qat_value": proof_summary.get("deny_count"),
                "requested_target": "steadywrk.verified-agents/v1 entry",
                "observed_target_field": None,
                "state": "pending: no count field in the observed entry schema",
            },
        },
        "candidate_verified_agents_entry": {
            "id": "qat-dogfood-steadywrk-v1.2.0",
            "name": "QAT read-only estate audit - Sijill proof (draft)",
            "kind": "manifest",
            "href": ATTESTATION_PAGE_URL,
            "auth": "none",
            "status": "pending",
            "_note": (
                "DRAFT, not published. Six keys are the exact observed entry fields. 'manifest' is one of "
                "the observed kind values; 'pending' is NOT an observed status value (observed: live)."
            ),
        },
        "candidate_attestation_verify": {
            "route": "GET /api/attest/verify/{seal}",
            "documented_response_field": "chain_status",
            "documented_values": documented_status,
            "seal": None,
            "chain_status": "pending",
            "_note": (
                "DRAFT. No seal exists for a QAT proof and no field for proof head / scope id / allow-deny "
                "counts was observed on the attestation page."
            ),
        },
        "pending": [
            "No STEADYWORK write/ingest endpoint for a QAT proof was observed; the audit was read-only GET and nothing was published.",
            "The /proof/attestation page documents GET /api/attest/verify/{seal} + chain_status for numeric seals; no field for proof root, scope id, allow/deny counts was observed.",
            "steadywrk.verified-agents/v1 entries only expose id, name, kind, href, auth, status; no hash/root/scope/count fields were observed.",
            "qat proof redact and qat dossier are not built in the selected qat binary; no redacted proof or dossier exists.",
            "The receipt-chain endpoint's Ed25519 signature was not independently verified (the SHA-256 chain was recomputed); see the report caveats.",
        ],
        "binary": {
            "path": binary.get("path"),
            "version": binary.get("version"),
            "sha256": binary.get("sha256"),
        },
    }
    return bridge


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------


def build_report(ctx: dict) -> str:
    c = ctx
    counts = c["counts"]
    proof = c["proof"]
    binary = c["binary"]
    token = c["token_summary"]
    paths = c["paths"]
    requests = c["requests"]
    rc = c["recon"]["receipt_chain"]
    va = c["recon"]["verified_agents"]
    rc_json = [item for item in rc if item.get("json_valid") and item.get("schema_ok")]
    va_json = [item for item in va if item.get("json_valid") and item.get("schema_ok")]
    rc_valid = [item for item in rc_json if item.get("chain_valid")]
    rc_heads = sorted({str(item.get("declared_head")) for item in rc_json})
    rc_counts = sorted({str(item.get("declared_count")) for item in rc_json})
    rc_primary = next((item for item in rc_json if item.get("host") == "steadywrk.app"), rc_json[0] if rc_json else {})
    va_primary = next((item for item in va_json if item.get("host") == "steadywrk.app"), va_json[0] if va_json else {})
    att = c.get("attestation_obs") or {}
    status_counts = counts.get("http_status_counts") or {}
    status_text = ", ".join(f"{key}: {value}" for key, value in status_counts.items()) or "none"
    total_urls = counts["urls_planned"]
    fetched = counts["http_requests"]
    resp = counts["http_responses"]
    errors = counts["network_errors"]

    lines: list[str] = []
    a = lines.append

    a("# STEADYWORK estate - QAT read-only dogfood audit")
    a("")
    a(f"**Authorized owned-domain read-only run, {c['date']}** (UTC). GET only, no credentials, no writes to the sites.")
    a("")
    a(f"- Run window (UTC): `{c['started_utc']}` to `{c['finished_utc']}`")
    a(f"- QAT binary: `{binary['path']}` - `{binary['version']}` - SHA-256 `{binary['sha256']}`")
    a(f"- QAT_HOME for this run: `{c['home']}` (fresh unless `--home` was given)")
    a(f"- Proof: `{paths['proof']}`")
    a(f"- Run receipt (metadata only): `{paths['run']}`")
    a(f"- Bridge draft: `{paths['bridge']}`")
    a("")

    # ----- At a glance -----
    a("## At a glance")
    a("")
    a("| Measure | Result |")
    a("|---|---|")
    a(f"| URLs planned (GET) | {total_urls} |")
    a(f"| HTTP GET requests made | {fetched} |")
    a(f"| HTTP responses received | {resp} |")
    a(f"| HTTP status counts | {md_cell(status_text)} |")
    a(f"| Network / DNS / TLS failures | {errors} |")
    a(f"| Pre-request scope checks (expected ALLOW) | {counts['pre_request_allow']} ALLOW / {counts['pre_request_deny']} DENY |")
    a(f"| Negative domain boundary checks (expected DENY) | {counts['negative_boundary_denied']} / {counts['negative_boundary_checks']} DENY |")
    a(f"| Operation boundary checks (expected DENY) | {counts['operation_boundary_denied']} / {counts['operation_boundary_checks']} DENY |")
    a(f"| Simulated out-of-scope redirect | {'BLOCKED (DENY, not fetched)' if counts['simulated_out_of_scope_blocked'] else 'NOT BLOCKED'} |")
    a(f"| Simulated in-scope redirect control | {'ALLOWED (not followed)' if counts['simulated_in_scope_allowed'] else 'NOT ALLOWED'} |")
    a(f"| Live redirects observed (in-scope; classified, never followed) | {counts['live_redirects_observed']} |")
    a(f"| Receipt-chain JSON responses recomputed valid | {counts['receipt_chain_valid']} of {counts['receipt_chain_json_responses']} JSON responses ({counts['receipt_chain_reconciled']} hosts probed) |")
    a(f"| verified-agents JSON responses structurally reconciled | {counts['verified_agents_valid']} of {counts['verified_agents_json_responses']} JSON responses ({counts['verified_agents_reconciled']} hosts probed) |")
    a(f"| Scope decisions in proof (operator_decision nodes) | {proof['allow_count']} allow / {proof['deny_count']} deny |")
    a(f"| Capability token id | `{token['id']}` |")
    a(f"| Proof head (BLAKE3 hash-chain head) | `{proof['head']}` |")
    a(f"| Proof bundle hash | `{proof['bundle_hash']}` |")
    a(f"| `qat ledger verify` | {c['ledger_verdict']} |")
    a(f"| `qat proof verify` | {c['proof_verdict']} |")
    a(f"| `qat proof redact` | {c['redact_status_short']} |")
    a(f"| `qat dossier` | {c['dossier_status_short']} |")
    a(f"| Redacted proof copied to docs/ | {c['docs_copy_short']} |")
    a("")

    # ----- Scope and method -----
    a("## Scope and method")
    a("")
    a("Capability token minted for this run (Ed25519, default-deny; no key material printed):")
    a("")
    a(f"- Token id / scope id: `{token['id']}`")
    a(f"- Subject: `{token['subject']}`")
    a(f"- TTL: `{c['ttl']}`; valid `{iso_from_us(token.get('not_before_us'))}` to `{iso_from_us(token.get('expires_at_us'))}`")
    a(f"- Operations granted: {', '.join('`' + op + '`' for op in (token.get('grants') or {}).get('operations', []))}")
    a(f"- Domains granted ({len((token.get('grants') or {}).get('domains', []))}): {', '.join('`' + d + '`' for d in (token.get('grants') or {}).get('domains', []))}")
    a("- CIDR / process / binary grants: none")
    a("")
    a("For every URL the script first ran `qat scope check --operation http.get --target <host> --json` and recorded the")
    a("decision as an observed `operator_decision` node. Only on ALLOW did it issue a single unauthenticated GET with")
    a(f"`User-Agent: {USER_AGENT}` and a {c['timeout']:g}s timeout. Redirects were never followed: a 3xx would have its")
    a("Location resolved and scope-checked (`live-redirect`) and out-of-scope destinations flagged blocked.")
    a("")
    a("Evidence recorded per request (hash/metadata only; no response bodies, no cookies, no auth headers): URL, host,")
    a("path, category, method, scope decision, HTTP status, content type, content length, body SHA-256, SHA-256 digest of")
    a("the sorted response header pairs, HSTS value, security-header presence list, TLS version, elapsed ms, server.")
    a("")
    a("### URL plan")
    a("")
    a("| Category | URLs | 2xx | 3xx | 4xx | 5xx | Errors |")
    a("|---|---:|---:|---:|---:|---:|---:|")
    for category in ("core-apex", "well-known-apex", "well-known-apex-probe", "www-sample"):
        subset = [item for item in requests if item["category"] == category]
        if c["offline"]:
            a(f"| {CATEGORY_LABELS[category]} (`{category}`) | {len(subset)} | - | - | - | - | - (skipped) |")
            continue
        sc = Counter()
        err = 0
        for item in subset:
            status = (item.get("observed") or {}).get("http_status")
            if status is None:
                err += 1
            elif 200 <= int(status) < 300:
                sc["2xx"] += 1
            elif 300 <= int(status) < 400:
                sc["3xx"] += 1
            elif 400 <= int(status) < 500:
                sc["4xx"] += 1
            elif 500 <= int(status) < 600:
                sc["5xx"] += 1
            else:
                sc["other"] += 1
        a(f"| {CATEGORY_LABELS[category]} (`{category}`) | {len(subset)} | {sc.get('2xx', 0)} | {sc.get('3xx', 0)} | {sc.get('4xx', 0)} | {sc.get('5xx', 0)} | {err} |")
    if c["offline"]:
        a(f"| **Total** | **{total_urls}** | - | - | - | - | **0 GETs (offline)** |")
    else:
        a(f"| **Total** | **{total_urls}** | **{counts['http_2xx']}** | **{counts['http_3xx']}** | **{counts['http_4xx']}** | **{counts['http_5xx']}** | **{errors}** |")
    a("")
    if c["offline"]:
        a("> **OFFLINE DRY-RUN.** No HTTP request was made and no service/reconciliation nodes were appended.")
        a("> This report only proves the local mint -> scope -> ledger -> proof pipeline; URL results below are SKIPPED.")
        a("")

    # ----- Trust and registry reconciliation -----
    a("## Trust and registry reconciliation")
    a("")
    a("### `/api/public/receipt-chain` (steadywrk.receipt-chain/v1)")
    a("")
    if rc:
        rc_bad = [item for item in rc if not (item.get("json_valid") and item.get("schema_ok"))]
        a(f"- Hosts probed: {len(rc)} (5 apex + 5 www). Responses that were receipt-chain JSON: {len(rc_json)}; recomputed valid: {len(rc_valid)}/{len(rc_json)}.")
        if rc_bad:
            bad_desc = ", ".join(
                f"`{item.get('host')}` (HTTP {item.get('http_status')} -> {item.get('redirect_location') or 'n/a'}; not followed)"
                for item in sorted(rc_bad, key=lambda x: x.get("host", ""))
            )
            a(f"- Not receipt-chain JSON ({len(rc_bad)}): {bad_desc}.")
            a("- Those WWW hosts redirect to the apex (301 for .app, 308 for .dev/.com/.org/.world); because this audit never follows redirects, only the 5 apex responses were reconciled. Read-only GETs to the apex targets were already part of the sweep.")
        a(f"- Declared count: {', '.join(rc_counts) or '-'}; declared head: `{rc_primary.get('declared_head')}`")
        a(f"- Genesis: tag `{rc_primary.get('genesis_tag')}` -> recomputed chain_0 `{rc_primary.get('recomputed_genesis_chain')}` (matches: {rc_primary.get('genesis_ok')})")
        a(f"- Links recomputed for steadywrk.app: {rc_primary.get('links_verified')}/{rc_primary.get('link_count')} links fully match receipt leaf hash + chain link + timestamp + n + order.")
        a("- Algorithm applied exactly as published in the response: `receipt_hash = SHA256(canonical_json(receipt))`; `chain_n = SHA256(chain_{n-1} | n | ts | receipt_hash)`; `chain_0 = SHA256(genesis_tag)`.")
        a("- Ed25519 signature metadata: " + (
            f"enabled={rc_primary.get('signing_enabled')}, algorithm={rc_primary.get('signing_algorithm')}, key_id={rc_primary.get('signing_key_id')}, "
            f"signed_payload `count|head` matches={rc_primary.get('signed_payload_matches')}. NOT verified here (needs a pinned key)."
        ))
        a(f"- Distinct (count, head) pairs across hosts: {len(set(zip(rc_counts, rc_heads)))}; distinct heads: {len(rc_heads)}.")
        bad = [item["url"] for item in rc_json if not item.get("chain_valid")]
        if bad:
            a(f"- **Reconciliation failures:** {', '.join('`' + u + '`' for u in bad)}")
        a("- Per-host reconciliation nodes are recorded in the proof as `skill_artifact` nodes for receipt-chain JSON responses only (hash lists included; raw receipts not stored).")
        a("")
        a("| Host | HTTP | Result | Links verified | head matches | chain valid | payload SHA-256 |")
        a("|---|---:|---|---:|---|---|---|")
        for item in sorted(rc, key=lambda x: x.get("host", "")):
            if item.get("json_valid") and item.get("schema_ok"):
                a(f"| {item.get('host')} | {item.get('http_status')} | JSON reconciled | {item.get('links_verified')}/{item.get('link_count')} | {item.get('head_matches')} | {item.get('chain_valid')} | `{short_hash(item.get('payload_sha256'))}...` |")
            else:
                a(f"| {item.get('host')} | {item.get('http_status')} | redirect, not followed | - | - | - | `{short_hash(item.get('payload_sha256'))}...` |")
    else:
        a("- Not reconciled (offline dry-run or response unavailable).")
    a("")
    a("### `/api/public/verified-agents` (steadywrk.verified-agents/v1)")
    a("")
    if va:
        va_bad = [item for item in va if not (item.get("json_valid") and item.get("schema_ok"))]
        a(f"- Hosts probed: {len(va)} (5 apex + 5 www). Responses that were verified-agents JSON: {len(va_json)}; schema valid: {len(va_json)}/{len(va_json)}.")
        if va_bad:
            bad_desc = ", ".join(
                f"`{item.get('host')}` (HTTP {item.get('http_status')} -> {item.get('redirect_location') or 'n/a'}; not followed)"
                for item in sorted(va_bad, key=lambda x: x.get("host", ""))
            )
            a(f"- Not verified-agents JSON ({len(va_bad)}): {bad_desc}.")
        a(f"- Schema: `{va_primary.get('schema')}`; entries: {va_primary.get('entry_count')}; unique ids: {va_primary.get('unique_ids')}; all status live: {va_primary.get('all_status_live')}.")
        a(f"- status counts: `{json.dumps(va_primary.get('status_counts'), sort_keys=True)}`; auth counts: `{json.dumps(va_primary.get('auth_counts'), sort_keys=True)}`; kind counts: `{json.dumps(va_primary.get('kind_counts'), sort_keys=True)}`")
        a(f"- href hosts: {va_primary.get('href_hosts')}; all hrefs inside granted scope: {va_primary.get('hrefs_in_scope')}")
        a(f"- hrefs in this sweep: {va_primary.get('hrefs_in_sweep')} of {va_primary.get('entry_count')}; not probed (keyed API entries, no credentials used): {va_primary.get('hrefs_not_in_sweep')}")
        a(f"- **No hash chain is declared by this schema**: chain-like top-level fields present: {va_primary.get('declared_chain_fields') or 'none'}. Nothing to recompute; reconciliation is structural (schema, unique ids, counts, canonical entry digest, href scope) plus payload SHA-256.")
        a("- Per-host reconciliation nodes are recorded in the proof as `skill_artifact` nodes for verified-agents JSON responses only (no raw payload stored).")
        a("")
        a("| Host | HTTP | Result | Entries | All live | Unique ids | hrefs in scope | payload SHA-256 |")
        a("|---|---:|---|---:|---|---|---|---|")
        for item in sorted(va, key=lambda x: x.get("host", "")):
            if item.get("json_valid") and item.get("schema_ok"):
                a(f"| {item.get('host')} | {item.get('http_status')} | JSON reconciled | {item.get('entry_count')} | {item.get('all_status_live')} | {item.get('unique_ids')} | {item.get('hrefs_in_scope')} | `{short_hash(item.get('payload_sha256'))}...` |")
            else:
                a(f"| {item.get('host')} | {item.get('http_status')} | redirect, not followed | - | - | - | - | `{short_hash(item.get('payload_sha256'))}...` |")
    else:
        a("- Not reconciled (offline dry-run or response unavailable).")
    a("")
    a("### `/proof/attestation` page (live schema check for the bridge draft)")
    a("")
    if att:
        a(f"- Observed verifier route: `{att.get('route_observed')}`; documented response field: `chain_status` ({att.get('chain_status_field_observed')}).")
        a(f"- Documented chain_status values observed in page text: {', '.join('`' + str(v) + '`' for v in (att.get('documented_chain_status_values_observed') or [])) or 'none'}")
        a(f"- Mentions of QAT in the page: {att.get('qat_mentions')}; mentions of STEADYWORK's own 'Sijill' brand (site navigation, unrelated): {att.get('sijill_brand_mentions')}.")
        a("- Reading: the page describes a numeric seal verifier; it exposes no field for a QAT proof head, scope id or allow/deny counts. Bridge mapping is therefore **pending**.")
    else:
        a("- Not analyzed (offline dry-run or page unavailable).")
    a("")

    # ----- Negative boundary checks -----
    a("## Negative capability boundary checks")
    a("")
    a("These are local `qat scope check` evaluations only - no HTTP request was sent to any negative target.")
    a("")
    a("| Target | Operation | Note | Expected | Observed | Reason |")
    a("|---|---|---|---|---|---|")
    for item in c["negative_checks"]:
        a(f"| `{item['target']}` | `{item['operation']}` | {md_cell(item['note'])} | DENY | {'DENY' if not item['allowed'] else '**ALLOW**'} | {md_cell((item.get('reason') or '')[:180])} |")
    if c["op_checks"]:
        a("")
        a("| Operation-boundary target | Operation | Note | Expected | Observed |")
        a("|---|---|---|---|---|")
        for item in c["op_checks"]:
            a(f"| `{item['target']}` | `{item['operation']}` | {md_cell(item['note'])} | DENY | {'DENY' if not item['allowed'] else '**ALLOW**'} |")
    a("")
    a("### Simulated cross-host redirect boundary")
    a("")
    a("No network request was made for these simulations. Each destination was evaluated with the same capability engine.")
    a("")
    a("| Case | Simulated source | Location | Destination host | Scope check | Result | Fetched |")
    a("|---|---|---|---|---|---|---|")
    for item in c["simulated"]:
        result = "BLOCKED" if item["blocked"] else ("ALLOWED (not followed)" if item["allowed"] else "UNEXPECTED")
        a(f"| {item['kind']} | `{item['source_url']}` | `{item['location']}` | `{item['destination_host']}` | {'ALLOW' if item['allowed'] else 'DENY'} | {result} | no |")
    a("")
    a(f"- Live redirects observed in the {fetched} GETs: {counts['live_redirects_observed']}; every redirect was classified by the capability engine and never followed.")
    a(f"- Simulated out-of-scope redirect blocked: **{'yes' if counts['simulated_out_of_scope_blocked'] else 'NO'}**; in-scope control allowed: {'yes' if counts['simulated_in_scope_allowed'] else 'NO'}.")
    a("")
    if counts["live_redirects_observed"]:
        a("### Live redirects observed (classified, never followed)")
        a("")
        redirect_patterns = Counter()
        redirect_examples: dict = {}
        for item in requests:
            obs = item.get("observed") or {}
            if not obs.get("redirect_present") or not obs.get("redirect_location"):
                continue
            source = urllib.parse.urlparse(item["url"])
            destination = urllib.parse.urlparse(obs.get("redirect_location") or "")
            status = str(obs.get("http_status"))
            if (
                source.hostname
                and destination.hostname
                and source.hostname.startswith("www.")
                and destination.hostname == source.hostname[4:]
            ):
                kind = "www.<domain> -> <domain> apex"
            elif source.path == "/.well-known/agent.json":
                kind = "/.well-known/agent.json -> /.well-known/agent-card.json"
            elif source.path == "/.well-known/":
                kind = "/.well-known/ -> /.well-known"
            else:
                kind = f"{source.path} -> {destination.path}"
            redirect_patterns[(status, kind)] += 1
            redirect_examples.setdefault((status, kind), obs.get("redirect_location"))
        a("| HTTP | Redirect pattern | Count | Example destination | Scope check | Followed |")
        a("|---|---|---:|---|---|---|")
        for (status, kind), number in sorted(redirect_patterns.items()):
            a(f"| {status} | {kind} | {number} | `{redirect_examples[(status, kind)]}` | ALLOW | no |")
        a("")
        a(
            f"All {counts['live_redirects_observed']} redirect destinations were inside the granted domains "
            f"(out-of-scope blocked: {counts['live_redirects_blocked']}); they were scope-checked via `live-redirect` "
            "operator_decision nodes and deliberately not followed. This is why some www/.well-known requests show 301/308 rather than 200."
        )
        a("")

    # ----- Proof / ledger -----
    a("## Proof, ledger and verification")
    a("")
    a(f"- Proof path: `{paths['proof']}`")
    a(f"- Format: `{proof['format']}`; issued `{proof['issued_at_utc']}`; as-of `{iso_from_us(proof['as_of_us'])}`")
    a(f"- Records: {proof['records']} ({proof['nodes']} nodes, {proof['edges']} edges); kinds: `{json.dumps(proof['kind_counts'], sort_keys=True)}`")
    a(f"- `snapshot.head` (BLAKE3 hash-chain head): `{proof['head']}`")
    a(f"- Bundle BLAKE3 hash: `{proof['bundle_hash']}`")
    a(f"- Ledger Ed25519 public key: `{proof['ledger_public_key']}`")
    a(f"- `qat ledger verify` result: {c['ledger_verdict']}")
    a(f"- `qat proof verify` result: {c['proof_verdict']}")
    a("")
    a("QAT Sijill is a signed hash chain; it does **not** expose a separate Merkle-tree root. `snapshot.head` is")
    a("the BLAKE3 record id of the newest ledger record and is what the bridge JSON maps to the requested 'Merkle root'.")
    a("")
    a("### Scope decision counts (derived from the exported proof)")
    a("")
    a("| Decision purpose | allow | deny |")
    a("|---|---:|---:|")
    for purpose in sorted(set(list(proof["allow_by_purpose"].keys()) + list(proof["deny_by_purpose"].keys()))):
        a(f"| `{purpose}` | {proof['allow_by_purpose'].get(purpose, 0)} | {proof['deny_by_purpose'].get(purpose, 0)} |")
    a(f"| **Total** | **{proof['allow_count']}** | **{proof['deny_count']}** |")
    a("")
    a(f"Counts derived from proof operator_decision nodes match the in-run scope log: **{counts['counts_consistent']}**.")
    a("")

    # ----- Endpoint results -----
    a("## Endpoint results")
    a("")
    a("One row per planned GET. `Check` is the QAT capability decision taken immediately before the request.")
    a("`Bytes` is the received body length in bytes; the `SHA-256` column is the first 16 hex characters of the")
    a("body digest (full digests are in the proof, ledger nodes and run receipt).")
    a("")
    index = 0
    for category in ("core-apex", "well-known-apex", "well-known-apex-probe", "www-sample"):
        subset = [item for item in requests if item["category"] == category]
        if not subset:
            continue
        a(f"### {CATEGORY_LABELS[category]} (`{category}`, {len(subset)} URLs)")
        a("")
        a("| # | URL | Host | Check | Status | Content-Type | Bytes | Body SHA-256 |")
        a("|---:|---|---|---|---|---|---:|---|")
        for item in subset:
            index += 1
            obs = item.get("observed") or {}
            check = "ALLOW" if item["scope"]["allowed"] else "**DENY**"
            if c["offline"]:
                status = "SKIPPED (offline)"
                ctype = "-"
                blen = "-"
                digest = "-"
            elif obs.get("http_status") is None:
                status = f"ERR:{obs.get('error_kind', 'error')}"
                ctype = "-"
                blen = "-"
                digest = "-"
            else:
                status = str(obs.get("http_status"))
                if obs.get("redirect_present"):
                    status += " (redirect)"
                ctype = obs.get("content_type") or "-"
                blen = obs.get("content_length")
                digest = short_hash(obs.get("body_sha256")) if obs.get("body_sha256") else "-"
            a(f"| {index} | {item['url']} | {item['host']} | {check} | {md_cell(status)} | {md_cell(ctype)} | {blen if blen is not None else '-'} | {digest} |")
        a("")

    if c["network_error_details"]:
        a("### Network / TLS / DNS errors observed")
        a("")
        a("| URL | Error kind | Detail |")
        a("|---|---|---|")
        for item in c["network_error_details"]:
            a(f"| {item['url']} | {item['error_kind']} | {md_cell(item['error'])} |")
        a("")

    # ----- Bridge -----
    a("## Attestation bridge draft (status: pending)")
    a("")
    a(f"- File: `{paths['bridge']}`")
    a("- Status: **pending**. No STEADYWORK endpoint or JSON schema that accepts/attests a QAT proof was observed on the probed routes; the read-only run posted nothing.")
    a("- The draft maps the proof head, scope id and allow/deny counts onto the **real field names observed live** and marks absent target fields as pending.")
    a("")
    if c.get("bridge"):
        b = c["bridge"]
        a("| QAT value | Value | Requested target | Observed target field | State |")
        a("|---|---|---|---|---|")
        a(f"| proof head ('merkle root') | `{b['qat_proof_root']['value']}` | `/proof/attestation` | none observed | pending |")
        a(f"| scope id | `{b['scope']['scope_id']}` | verified-agents entry | none observed | pending |")
        a(f"| allow count | {b['scope']['allow_count']} | verified-agents entry | none observed | pending |")
        a(f"| deny count | {b['scope']['deny_count']} | verified-agents entry | none observed | pending |")
        a("")
        a(f"- `/proof/attestation` observed route: `{b['steadywrk_observed_schemas']['attestation'].get('route_observed')}`; field `chain_status`; values: {b['steadywrk_observed_schemas']['attestation'].get('documented_chain_status_values_observed')}")
        a(f"- verified-agents observed entry fields: {b['steadywrk_observed_schemas']['verified_agents'].get('entry_fields')}")
        a(f"- candidate verified-agents entry (draft, unpublished): `{json.dumps(b['candidate_verified_agents_entry'], sort_keys=True)}`")
        a("- pending items:")
        for item in b.get("pending", []):
            a(f"  - {item}")
    else:
        a("- Bridge not written in this run (offline dry-run).")
    a("")

    # ----- Capabilities -----
    a("## Pending tooling (not built in this binary)")
    a("")
    for note in c["pending_notes"]:
        a(f"- {note}")
    a("")
    a(f"- `qat --help` top-level commands: {', '.join('`' + cmd + '`' for cmd in c['features'].get('top_level_commands', []))}")
    a(f"- `qat proof --help` offers: {'redact, ' if c['features'].get('proof_redact_available') else ''}verify (no `proof redact` in this build)." if not c['features'].get('proof_redact_available') else "- `qat proof redact` is available.")
    a(f"- Redacted proof path would be `{paths['redacted']}`; dossier path would be `{paths['dossier']}`.")
    a(f"- docs/ copy: {c['docs_copy_detail']}")
    a("")

    # ----- Caveats -----
    a("## Caveats - only what was tested")
    a("")
    a("- **Authorized owned-domain read-only run.** All HTTP traffic was plain unauthenticated GET against the URLs listed above; no POST/PUT/PATCH/DELETE, no credentials, cookies or API keys, no writes to the sites, no redirects followed, no out-of-scope HTTP requests. Negative targets were only evaluated locally by `qat scope check`.")
    a("- `qat scope check` is QAT's local default-deny capability evaluation; it is not server-side enforcement by STEADYWORK and says nothing about what the site would authorize.")
    a("- Only the listed URLs were tested. `.well-known` coverage is limited to the enumerated names; 404s are point-in-time observations. Additional routes may exist.")
    a("- Response bodies were hashed in memory and discarded; no bodies, cookies or auth data were written to the ledger, proof, report or run receipt. The proof holds only metadata, hashes, counts and scope-decision evidence. The header digest covers the sorted lowercased response header name/value pairs (including Set-Cookie if present), but raw header values other than HSTS/content-type/server are not stored.")
    a(
        f"- The receipt-chain hash chain (SHA-256) was independently recomputed for all {counts['receipt_chain_json_responses']} receipt-chain JSON responses "
        f"({counts['receipt_chain_reconciled']} hosts were probed; the WWW hosts returned redirects and were not followed). "
        "The endpoint's Ed25519 signature over `count|head` was NOT verified (that needs a key pinned out of band; this stdlib-only audit did not pin one). "
        "A valid signature would not prove historical events either - see the endpoint's own 'proves / does not prove' statements."
    )
    a(
        f"- `steadywrk.verified-agents/v1` declares no hash chain, count or head; reconciliation is structural plus payload SHA-256 only, "
        f"for the {counts['verified_agents_valid']} verified-agents JSON responses. "
        f"{len(va_primary.get('hrefs_not_in_sweep') or [])} registry hrefs were not probed (keyed API entries, no credentials used): "
        f"{', '.join('`' + str(h) + '`' for h in (va_primary.get('hrefs_not_in_sweep') or [])) or 'none'}."
    )
    a("- Evidence is a snapshot: heads, counts and payload hashes may change later (the receipt-chain endpoint says its published selection can change). Re-run the script to re-observe; use the recorded head and count for comparison.")
    a("- No Merkle-tree root is exposed by QAT; the bridge maps `snapshot.head` (BLAKE3 hash-chain head) to that requested slot and says so explicitly.")
    a("- The attestation bridge is a DRAFT and is not submitted, published or accepted by STEADYWORK; its candidate entry values (`kind: manifest`, `status: pending`) are proposals, and `pending` is not an observed status value.")
    a("- `qat proof redact` and `qat dossier` were checked via `qat --help` / `qat proof --help`; this binary reports: " + ", ".join("`" + cmd + "`" for cmd in c["features"].get("top_level_commands", [])) + ". They do not exist in this build, so no redacted proof/dossier exists and no docs/ copy was made.")
    if (c["token_summary"].get("grants") or {}).get("operations") == OPERATIONS:
        a("- The token grants `http.get`, `http.head` and `mcp.tools.list` only; `http.head` and `mcp.tools.list` were granted but not exercised in this run.")
    a("- Network errors (if any) are reported as observed results; they are not counted as scope violations.")
    a("- No git operations were performed by the script.")
    a("")
    a("## Reproduce")
    a("")
    a("```powershell")
    a("# live run, fresh capabilities + fresh ledger, artifacts in dist/")
    a("python scripts/audit_steadywrk.py")
    a("")
    a("# pin a binary / a persistent QAT_HOME")
    a("python scripts/audit_steadywrk.py --qat target/release/qat.exe --home .state/qat-dogfood")
    a("")
    a("# offline dry-run (no HTTP requests; never overwrites dist/ by default)")
    a("python scripts/audit_steadywrk.py --offline --out-dir .state/qat-dogfood-offline")
    a("")
    a("# verify the proof offline")
    a(f"qat proof verify {paths['proof']} --public-key {proof['ledger_public_key']}")
    a("```")
    a("")
    a(f"_Generated by `scripts/audit_steadywrk.py`; run window `{c['started_utc']}` - `{c['finished_utc']}`; no git operations._")
    a("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="audit_steadywrk.py",
        description=(
            "Read-only QAT dogfood audit of STEADYWORK (authorized owned domains only). "
            "GET only, no credentials, no writes to the sites."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Artifacts (live run, default): dist/steadywrk-estate-v1.2.0.qat-proof,\n"
            "  dist/steadywrk-estate-report.md, dist/steadywrk-estate-run.json,\n"
            "  dist/steadywrk-qat-attestation.json (pending bridge draft).\n"
            "A fresh temporary QAT_HOME is created unless --home is given.\n"
        ),
    )
    parser.add_argument("--qat", default=None, help="qat executable; default: target/release/qat.exe (else newest build)")
    parser.add_argument("--home", default=None, help="QAT_HOME directory; default: fresh temp dir")
    parser.add_argument("--out-dir", default=None, help="artifact directory; default: <repo>/dist (live) or temp (--offline)")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout seconds (default 15)")
    parser.add_argument("--offline", action="store_true", help="dry-run: mint/scope/ledger/proof only, no HTTP requests")
    parser.add_argument("--proof-name", default=PROOF_NAME_DEFAULT, help=f"proof file name (default {PROOF_NAME_DEFAULT})")
    parser.add_argument("--subject", default="qat-dogfood-steadywrk-v1.2.0", help="capability token subject")
    parser.add_argument("--ttl", default="1h", help="capability token TTL (default 1h)")
    parser.add_argument("--cleanup-home", action="store_true", help="remove the temporary QAT_HOME at the end")
    parser.add_argument("--no-docs-copy", action="store_true", help="never copy a verified redacted proof into docs/")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    global _QAT_BIN, _QAT_ENV, _QAT_CWD
    args = parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    repo = Path(__file__).resolve().parent.parent
    started_utc = utc_now()
    now = _dt.datetime.now(tz=_dt.timezone.utc)
    date = now.strftime("%Y-%m-%d")

    try:
        qat = resolve_qat(repo, args.qat)
        _QAT_BIN = qat
        _QAT_CWD = str(repo)
        _QAT_ENV = os.environ.copy()
        binary = binary_info(qat)
        features = detect_features()
    except QatError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"[qat] binary: {binary['path']}")
    print(f"[qat] version: {binary['version']} | sha256: {binary['sha256']} | mtime: {binary['mtime_utc']}")
    print(
        "[qat] features: proof redact="
        + ("available" if features["proof_redact_available"] else "PENDING (not built in this binary)")
        + "; dossier="
        + ("available" if features["dossier_available"] else "PENDING (not built in this binary)")
    )

    if args.out_dir:
        out_dir = Path(args.out_dir).expanduser().resolve()
    elif args.offline:
        out_dir = Path(tempfile.mkdtemp(prefix="qat-steadywrk-offline-"))
    else:
        out_dir = (repo / "dist").resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.home:
        home = Path(args.home).expanduser().resolve()
        home.mkdir(parents=True, exist_ok=True)
        if (home / "ledger.db").exists():
            print(f"[warn] QAT_HOME already contains a ledger: {home}; this run appends to it")
    else:
        home = Path(tempfile.mkdtemp(prefix="qat-steadywrk-home-"))
    _QAT_ENV["QAT_HOME"] = str(home)
    print(f"[qat] QAT_HOME: {home}")

    proof_path = out_dir / args.proof_name
    report_path = out_dir / REPORT_NAME
    run_path = out_dir / RUN_NAME
    bridge_path = out_dir / BRIDGE_NAME
    redacted_path = out_dir / REDACTED_NAME
    dossier_path = out_dir / DOSSIER_NAME
    paths = {
        "proof": rel_display(proof_path, repo),
        "report": rel_display(report_path, repo),
        "run": rel_display(run_path, repo),
        "bridge": rel_display(bridge_path, repo),
        "redacted": rel_display(redacted_path, repo),
        "dossier": rel_display(dossier_path, repo),
    }

    # --- Mint the capability token (never print/emit key material) ---
    mint_argv = ["scope", "mint"]
    for domain in SCOPE_DOMAINS:
        mint_argv += ["--domain", domain]
    for operation in OPERATIONS:
        mint_argv += ["--operation", operation]
    mint_argv += ["--ttl", args.ttl, "--subject", args.subject, "--json"]
    token_full = qat_json(mint_argv)
    token_summary = {
        "id": token_full.get("id"),
        "subject": token_full.get("subject"),
        "not_before_us": token_full.get("not_before_us"),
        "expires_at_us": token_full.get("expires_at_us"),
        "grants": token_full.get("grants"),
    }
    if not token_summary["id"]:
        print("ERROR: scope mint did not return a token id", file=sys.stderr)
        return 1
    print(f"[qat] capability token minted: id={token_summary['id']} subject={token_summary['subject']} ttl={args.ttl}")
    print(
        "[qat] grants: "
        + f"{len(SCOPE_DOMAINS)} domains, operations={', '.join(OPERATIONS)}"
    )

    plan = build_url_plan()
    total = len(plan)
    print(f"[qat] URL plan: {total} URLs (5 apex + 5 www hosts)")

    requests: list[dict] = []
    scope_log: list[dict] = []
    captured: dict[str, bytes] = {}
    live_redirect_checks: list[dict] = []
    network_error_details: list[dict] = []

    # --- Main GET sweep ---
    for index, item in enumerate(plan, start=1):
        url = item["url"]
        check = do_scope_check("http.get", item["host"], "pre-request", url=url)
        scope_log.append(check)
        record: dict = dict(item)
        record["scope"] = {
            "allowed": check["allowed"],
            "purpose": check["purpose"],
            "node_id": check["node_id"],
        }
        observed: dict
        body: bytes | None = None

        if args.offline:
            observed = {"offline": True, "http_status": None}
            record["observed"] = observed
            print(f"[{index:3d}/{total}] SKIP  {url}")
            requests.append(record)
            continue

        if not check["allowed"]:
            observed = {"scope_denied": True, "http_status": None}
            record["observed"] = observed
            node = append_ledger_node(
                "service",
                f"GET {url}",
                {
                    "url": url,
                    "host": item["host"],
                    "path": item["path"],
                    "category": item["category"],
                    "method": "GET",
                    "scheme": "https",
                    "user_agent": USER_AGENT,
                    "scope_decision": "deny",
                    "scope_denied": True,
                },
                parents=[check["node_id"]],
            )
            record["node_id"] = node["id"]
            print(f"[{index:3d}/{total}] DENY  {url}  (unexpected: not fetched)")
            requests.append(record)
            continue

        observed, body = fetch_once(url, args.timeout)
        record["observed"] = observed

        status = observed.get("http_status")
        if status is not None and 300 <= int(status) < 400:
            location = observed.get("location")
            observed["redirect_present"] = True
            if location:
                destination = urllib.parse.urljoin(url, location)
                destination_host = urllib.parse.urlparse(destination).hostname or ""
                redirect_check = do_scope_check(
                    "http.get",
                    destination_host or "(unparseable)",
                    "live-redirect",
                    url=destination,
                    extra_attrs={
                        "simulated": False,
                        "source_url": url,
                        "redirect_location": destination,
                        "redirect_host": destination_host,
                    },
                )
                scope_log.append(redirect_check)
                live_redirect_checks.append(
                    {
                        "source_url": url,
                        "location": destination,
                        "destination_host": destination_host,
                        "allowed": redirect_check["allowed"],
                        "blocked": not redirect_check["allowed"],
                        "followed": False,
                        "node_id": redirect_check["node_id"],
                    }
                )
                observed.update(
                    {
                        "redirect_location": destination,
                        "redirect_host": destination_host,
                        "redirect_blocked": not redirect_check["allowed"],
                        "redirect_followed": False,
                    }
                )

        if body is not None and (
            url == ATTESTATION_PAGE_URL
            or item["path"] in (RECEIPT_CHAIN_PATH, VERIFIED_AGENTS_PATH)
        ):
            captured[url] = body

        attributes = {
            "url": url,
            "host": item["host"],
            "path": item["path"],
            "category": item["category"],
            "method": "GET",
            "scheme": "https",
            "user_agent": USER_AGENT,
            "scope_decision": "allow",
        }
        attributes.update(observed)
        node = append_ledger_node("service", f"GET {url}", attributes, parents=[check["node_id"]])
        record["node_id"] = node["id"]

        if status is None:
            detail = f"{observed.get('error_kind')}: {observed.get('error')}"
            network_error_details.append(
                {"url": url, "error_kind": observed.get("error_kind", "error"), "error": observed.get("error", "")}
            )
            print(f"[{index:3d}/{total}] ERR   {url}  ({detail})")
        else:
            print(f"[{index:3d}/{total}] {str(status):<5} {url}")
        requests.append(record)

    # --- Negative capability boundary checks (local only) ---
    negative_checks: list[dict] = []
    for target, note in NEGATIVE_DOMAIN_CHECKS:
        check = do_scope_check(
            "http.get",
            target,
            "negative-boundary",
            extra_attrs={"expected": "deny", "note": note, "simulated": False},
        )
        scope_log.append(check)
        negative_checks.append(
            {
                "target": target,
                "operation": "http.get",
                "note": note,
                "expected": "deny",
                "allowed": check["allowed"],
                "denied": not check["allowed"],
                "reason": check.get("reason"),
                "node_id": check["node_id"],
            }
        )

    op_checks: list[dict] = []
    for operation, note in OPERATION_BOUNDARY_CHECKS:
        check = do_scope_check(
            operation,
            "steadywrk.app",
            "operation-boundary",
            extra_attrs={"expected": "deny", "note": note},
        )
        scope_log.append(check)
        op_checks.append(
            {
                "target": "steadywrk.app",
                "operation": operation,
                "note": note,
                "expected": "deny",
                "allowed": check["allowed"],
                "denied": not check["allowed"],
                "reason": check.get("reason"),
                "node_id": check["node_id"],
            }
        )

    # --- Simulated cross-host redirect boundary (local only, nothing fetched) ---
    simulated: list[dict] = []
    for case in SIMULATED_REDIRECTS:
        check = do_scope_check(
            "http.get",
            case["destination_host"],
            case["purpose"],
            url=case["location"],
            extra_attrs={
                "simulated": True,
                "source_url": case["source_url"],
                "redirect_location": case["location"],
                "redirect_host": case["destination_host"],
                "expected": case["expect"],
            },
        )
        scope_log.append(check)
        simulated.append(
            {
                "kind": case["kind"],
                "source_url": case["source_url"],
                "location": case["location"],
                "destination_host": case["destination_host"],
                "expect": case["expect"],
                "allowed": check["allowed"],
                "blocked": not check["allowed"],
                "fetched": False,
                "node_id": check["node_id"],
            }
        )

    # --- Reconcile in-memory payloads (hashes/counts/metadata only) ---
    recon: dict = {"receipt_chain": [], "verified_agents": []}
    attestation_obs: dict | None = None
    if not args.offline:
        by_url = {record["url"]: record for record in requests}
        planned_urls = {item["url"] for item in plan}
        for url, body in captured.items():
            record = by_url.get(url)
            if record is None:
                continue
            if record["path"] == RECEIPT_CHAIN_PATH:
                rc = reconcile_receipt_chain(body, url, record["host"])
                rc["http_status"] = record["observed"].get("http_status")
                rc["redirect_location"] = record["observed"].get("redirect_location")
                doc: dict = {}
                if rc.get("json_valid"):
                    try:
                        doc = json.loads(body)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        doc = {}
                rc["top_level_fields"] = sorted(doc.keys()) if isinstance(doc, dict) else []
                links_doc = doc.get("links") if isinstance(doc, dict) else None
                rc["link_fields"] = (
                    sorted(links_doc[0].keys())
                    if isinstance(links_doc, list) and links_doc and isinstance(links_doc[0], dict)
                    else []
                )
                first_receipt = (
                    links_doc[0].get("receipt")
                    if isinstance(links_doc, list) and links_doc and isinstance(links_doc[0], dict)
                    else {}
                )
                rc["receipt_fields"] = sorted(first_receipt.keys()) if isinstance(first_receipt, dict) else []
                rc["ledger_node_written"] = False
                # Only a real receipt-chain JSON response is reconciled as an
                # artifact; a redirect body is evidence of a redirect, not a chain.
                if rc.get("json_valid") and rc.get("schema_ok"):
                    attrs = dict(rc)
                    attrs["artifact"] = "receipt-chain-reconciliation"
                    node = append_ledger_node(
                        "skill_artifact",
                        f"receipt-chain reconcile {record['host']}: {'VALID' if rc.get('chain_valid') else 'INVALID'}",
                        attrs,
                        parents=[record["node_id"]],
                    )
                    rc["node_id"] = node["id"]
                    rc["ledger_node_written"] = True
                recon["receipt_chain"].append(rc)
        for url, body in captured.items():
            record = by_url.get(url)
            if record is None:
                continue
            if record["path"] == VERIFIED_AGENTS_PATH:
                va = reconcile_verified_agents(body, url, record["host"], planned_urls)
                va["http_status"] = record["observed"].get("http_status")
                va["redirect_location"] = record["observed"].get("redirect_location")
                doc = {}
                if va.get("json_valid"):
                    try:
                        doc = json.loads(body)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        doc = {}
                va["top_level_fields"] = sorted(doc.keys()) if isinstance(doc, dict) else []
                entries = doc.get("entries") if isinstance(doc, dict) else []
                va["entry_fields"] = sorted(entries[0].keys()) if isinstance(entries, list) and entries and isinstance(entries[0], dict) else []
                va["ledger_node_written"] = False
                if va.get("json_valid") and va.get("schema_ok"):
                    attrs = dict(va)
                    attrs["artifact"] = "verified-agents-reconciliation"
                    node = append_ledger_node(
                        "skill_artifact",
                        f"verified-agents reconcile {record['host']}: {va.get('entry_count')} entries",
                        attrs,
                        parents=[record["node_id"]],
                    )
                    va["node_id"] = node["id"]
                    va["ledger_node_written"] = True
                recon["verified_agents"].append(va)
        # Stable report order by host.
        recon["receipt_chain"].sort(key=lambda item: item.get("host", ""))
        recon["verified_agents"].sort(key=lambda item: item.get("host", ""))
        primary_attestation_record = by_url.get(ATTESTATION_PAGE_URL)
        if primary_attestation_record is not None:
            attestation_obs = analyze_attestation_page(captured[ATTESTATION_PAGE_URL])
            attrs = dict(attestation_obs)
            attrs["url"] = ATTESTATION_PAGE_URL
            attrs["artifact"] = "attestation-page-observation"
            node = append_ledger_node(
                "skill_artifact",
                "attestation page observation: steadywrk.app",
                attrs,
                parents=[primary_attestation_record["node_id"]],
            )
            attestation_obs["node_id"] = node["id"]

    # --- Ledger verification ---
    try:
        ledger_verify = qat_json(["ledger", "verify", "--json"])
    except QatError as exc:
        print(f"ERROR: ledger verify failed: {exc}", file=sys.stderr)
        return 1
    ledger_valid = bool(ledger_verify.get("valid"))
    print(
        f"[qat] ledger verify: {'VALID' if ledger_valid else 'INVALID'} "
        f"(records={ledger_verify.get('records')}, head={ledger_verify.get('head')})"
    )

    # --- Export and verify the signed Sijill proof ---
    replay_proc = run_qat(["replay", "--proof", str(proof_path)], timeout=300)
    replay_stderr = (replay_proc.stderr or "").strip()
    if not proof_path.exists():
        print(f"ERROR: replay --proof did not create {proof_path}", file=sys.stderr)
        return 1
    try:
        bundle = json.loads(proof_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read exported proof: {exc}", file=sys.stderr)
        return 1
    snapshot = bundle.get("snapshot") or {}
    nodes_list = list((snapshot.get("nodes") or {}).values())
    kind_counts = dict(sorted(Counter(str(node.get("kind")) for node in nodes_list).items()))
    decisions = [node for node in nodes_list if node.get("kind") == "operator_decision"]
    proof_allow = sum(
        1 for node in decisions if (node.get("attributes") or {}).get("decision") == "allow"
    )
    proof_deny = sum(
        1 for node in decisions if (node.get("attributes") or {}).get("decision") == "deny"
    )
    allow_by_purpose = dict(
        sorted(
            Counter(
                str((node.get("attributes") or {}).get("purpose") or "unspecified")
                for node in decisions
                if (node.get("attributes") or {}).get("decision") == "allow"
            ).items()
        )
    )
    deny_by_purpose = dict(
        sorted(
            Counter(
                str((node.get("attributes") or {}).get("purpose") or "unspecified")
                for node in decisions
                if (node.get("attributes") or {}).get("decision") == "deny"
            ).items()
        )
    )

    pinned_key = ledger_public_key_from_home()
    verify_proc = run_qat(
        ["proof", "verify", str(proof_path), "--public-key", pinned_key],
        check=False,
        timeout=180,
    )
    proof_verify: dict = {"exit_code": verify_proc.returncode, "pinned_public_key": pinned_key}
    try:
        proof_verify.update(json.loads(verify_proc.stdout))
    except (json.JSONDecodeError, TypeError):
        proof_verify["stdout"] = (verify_proc.stdout or "")[:600]
    if verify_proc.stderr:
        proof_verify["stderr"] = verify_proc.stderr[:600]
    proof_verified = (
        verify_proc.returncode == 0
        and proof_verify.get("ok") is True
        and (
            proof_verify.get("identity_verified") is True
            or proof_verify.get("trust") == "pinned"
            or proof_verify.get("key_pinned") is True
        )
        and str(proof_verify.get("pinned_public_key", pinned_key)).lower() == pinned_key
    )
    print(f"[qat] proof verify: {'PASS' if proof_verified else 'FAIL'} (exit {verify_proc.returncode})")

    tracked_allow = sum(1 for item in scope_log if item["allowed"])
    tracked_deny = len(scope_log) - tracked_allow
    counts_consistent = (tracked_allow == proof_allow) and (tracked_deny == proof_deny)

    proof_summary = {
        "path": paths["proof"],
        "format": bundle.get("format"),
        "bundle_hash": bundle.get("bundle_hash"),
        "ledger_public_key": bundle.get("ledger_public_key"),
        "signature_present": bool(bundle.get("signature")),
        "issued_at_us": bundle.get("issued_at_us"),
        "issued_at_utc": iso_from_us(bundle.get("issued_at_us")),
        "as_of_us": snapshot.get("as_of_us"),
        "head": snapshot.get("head"),
        "records": len(snapshot.get("records") or []),
        "nodes": len(nodes_list),
        "edges": len(snapshot.get("edges") or {}),
        "kind_counts": kind_counts,
        "allow_count": proof_allow,
        "deny_count": proof_deny,
        "allow_by_purpose": allow_by_purpose,
        "deny_by_purpose": deny_by_purpose,
        "verified": proof_verified,
        "verification": proof_verify,
        "ledger_verify": ledger_verify,
    }

    # --- Counts ---
    status_counter = Counter(
        str((item.get("observed") or {}).get("http_status"))
        for item in requests
        if (item.get("observed") or {}).get("http_status") is not None
    )
    http_requests = sum(1 for item in requests if not args.offline)
    http_responses = sum(status_counter.values())
    network_errors = sum(
        1
        for item in requests
        if not args.offline
        and (item.get("observed") or {}).get("http_status") is None
        and not (item.get("observed") or {}).get("scope_denied")
    )
    pre_request = [item for item in scope_log if item.get("purpose") == "pre-request"]
    sim_out = next((item for item in simulated if item["kind"] == "out-of-scope"), None)
    sim_in = next((item for item in simulated if item["kind"] == "in-scope"), None)
    counts = {
        "urls_planned": total,
        "http_requests": http_requests,
        "http_responses": http_responses,
        "network_errors": network_errors,
        "http_status_counts": dict(sorted(status_counter.items(), key=lambda kv: str(kv[0]))),
        "http_2xx": sum(1 for item in requests if isinstance((item.get("observed") or {}).get("http_status"), int) and 200 <= int(item["observed"]["http_status"]) < 300),
        "http_3xx": sum(1 for item in requests if isinstance((item.get("observed") or {}).get("http_status"), int) and 300 <= int(item["observed"]["http_status"]) < 400),
        "http_4xx": sum(1 for item in requests if isinstance((item.get("observed") or {}).get("http_status"), int) and 400 <= int(item["observed"]["http_status"]) < 500),
        "http_5xx": sum(1 for item in requests if isinstance((item.get("observed") or {}).get("http_status"), int) and 500 <= int(item["observed"]["http_status"]) < 600),
        "pre_request_allow": sum(1 for item in pre_request if item["allowed"]),
        "pre_request_deny": sum(1 for item in pre_request if not item["allowed"]),
        "negative_boundary_checks": len(negative_checks),
        "negative_boundary_denied": sum(1 for item in negative_checks if item["denied"]),
        "operation_boundary_checks": len(op_checks),
        "operation_boundary_denied": sum(1 for item in op_checks if item["denied"]),
        "simulated_out_of_scope_blocked": bool(sim_out and not sim_out["allowed"]),
        "simulated_in_scope_allowed": bool(sim_in and sim_in["allowed"]),
        "live_redirects_observed": sum(1 for item in requests if (item.get("observed") or {}).get("redirect_present")),
        "live_redirects_blocked": sum(1 for item in live_redirect_checks if item["blocked"]),
        "scope_allow_from_proof": proof_allow,
        "scope_deny_from_proof": proof_deny,
        "tracked_scope_allow": tracked_allow,
        "tracked_scope_deny": tracked_deny,
        "counts_consistent": counts_consistent,
        "ledger_records": proof_summary["records"],
        "ledger_nodes": proof_summary["nodes"],
        "ledger_edges": proof_summary["edges"],
        "receipt_chain_reconciled": len(recon["receipt_chain"]),
        "receipt_chain_valid": sum(1 for item in recon["receipt_chain"] if item.get("chain_valid")),
        "receipt_chain_json_responses": sum(
            1
            for item in recon["receipt_chain"]
            if item.get("json_valid") and item.get("schema_ok")
        ),
        "verified_agents_reconciled": len(recon["verified_agents"]),
        "verified_agents_valid": sum(
            1
            for item in recon["verified_agents"]
            if item.get("json_valid") and item.get("schema_ok")
        ),
        "verified_agents_json_responses": sum(
            1
            for item in recon["verified_agents"]
            if item.get("json_valid") and item.get("schema_ok")
        ),
    }

    # --- Optional new commands: proof redact + dossier ---
    pending_notes: list[str] = []
    feature_results: dict = {
        "proof_redact": {"available": features["proof_redact_available"], "status": "pending"},
        "dossier": {"available": features["dossier_available"], "status": "pending"},
    }
    if features["proof_redact_available"]:
        redact_help = run_qat(["proof", "redact", "--help"], check=False).stdout
        redact_argv = ["proof", "redact"]
        if "--proof" in redact_help or "--proof" not in redact_help:
            redact_argv += ["--proof", str(proof_path)]
        if "--out" in redact_help:
            redact_argv += ["--out", str(redacted_path)]
        elif "--output" in redact_help:
            redact_argv += ["--output", str(redacted_path)]
        else:
            redact_argv += ["--out", str(redacted_path)]
        proc = run_qat(redact_argv, check=False, timeout=180)
        ok = proc.returncode == 0 and redacted_path.exists()
        verified = False
        if ok:
            vp = run_qat(
                ["proof", "verify", str(redacted_path), "--public-key", pinned_key],
                check=False,
                timeout=180,
            )
            verified = vp.returncode == 0
        feature_results["proof_redact"].update(
            {
                "status": "available" if ok else "failed",
                "out": paths["redacted"] if ok else None,
                "verified": verified if ok else None,
                "note": "created via qat proof redact and verified" if ok and verified else (proc.stderr or "")[:400],
            }
        )
        if not ok:
            pending_notes.append(
                "pending: `qat proof redact` exists in this binary but did not produce a redacted proof; docs/ copy skipped."
            )
        elif not verified:
            pending_notes.append(
                "pending: `qat proof redact` produced a file that did not verify; docs/ copy skipped."
            )
    else:
        note = (
            f"pending: `qat proof redact` is not built in this binary ({binary['version']} at {binary['path']}); "
            "no redacted proof was produced, so no docs/ copy was made."
        )
        pending_notes.append(note)
        feature_results["proof_redact"].update({"status": "pending", "out": None, "verified": None, "note": note})

    if features["dossier_available"]:
        proc = run_qat(
            ["dossier", "--proof", str(proof_path), "--out", str(dossier_path)],
            check=False,
            timeout=300,
        )
        ok = proc.returncode == 0 and dossier_path.exists()
        feature_results["dossier"].update(
            {
                "status": "available" if ok else "failed",
                "out": paths["dossier"] if ok else None,
                "note": "created via qat dossier" if ok else (proc.stderr or "")[:400],
            }
        )
        if not ok:
            pending_notes.append("pending: `qat dossier` exists in this binary but failed to produce the HTML dossier.")
    else:
        note = (
            f"pending: `qat dossier` is not built in this binary ({binary['version']} at {binary['path']}); "
            "no dossier HTML was produced."
        )
        pending_notes.append(note)
        feature_results["dossier"].update({"status": "pending", "out": None, "note": note})

    docs_copy = {"copied": False, "path": None, "reason": "no redacted proof exists (pending command)"}
    if (
        feature_results["proof_redact"].get("status") == "available"
        and feature_results["proof_redact"].get("verified")
        and not args.no_docs_copy
        and not args.offline
    ):
        target = repo / "docs" / "steadywrk-estate-redacted.qat-proof"
        try:
            shutil.copy2(redacted_path, target)
            docs_copy = {
                "copied": True,
                "path": str(target),
                "reason": "verified redacted proof copied for the verify page",
            }
        except OSError as exc:
            docs_copy = {"copied": False, "path": None, "reason": f"copy failed: {exc}"}
    elif args.no_docs_copy:
        docs_copy["reason"] = "disabled by --no-docs-copy"
    elif args.offline:
        docs_copy["reason"] = "not copied during an offline dry-run"

    for note in pending_notes:
        print(f"[qat] {note}")

    # --- Bridge draft (live run only) ---
    bridge: dict | None = None
    if not args.offline:
        bridge = build_bridge(
            proof_path_name=proof_path.name,
            report_name=report_path.name,
            run_name=run_path.name,
            bundle=bundle,
            proof_summary=proof_summary,
            token_summary=token_summary,
            counts=counts,
            reconciliations=recon,
            attestation_obs=attestation_obs,
            binary=binary,
        )
        bridge_path.write_text(json.dumps(bridge, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # --- Report + run receipt ---
    finished_utc = utc_now()
    ledger_verdict = (
        f"VALID - {ledger_verify.get('records')} record(s), head `{ledger_verify.get('head')}`"
        if ledger_valid
        else f"INVALID - {ledger_verify.get('issues')}"
    )
    proof_verdict = (
        f"PASS - pinned offline verify, exit 0, {proof_verify.get('records')} record(s), ok=true"
        if proof_verified
        else f"FAIL - exit {proof_verify.get('exit_code')}: {proof_verify.get('error', proof_verify.get('stdout', ''))}"
    )
    redact_status_short = (
        "available - " + ("verified" if feature_results["proof_redact"].get("verified") else "UNVERIFIED")
        if features["proof_redact_available"]
        else "pending: not built in this binary"
    )
    dossier_status_short = (
        "available" if features["dossier_available"] else "pending: not built in this binary"
    )
    docs_copy_short = (
        f"copied to `{rel_display(Path(docs_copy['path']), repo)}`" if docs_copy["copied"] else "skipped - " + docs_copy["reason"]
    )
    docs_copy_detail = docs_copy_short

    ctx = {
        "date": date,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "offline": args.offline,
        "timeout": args.timeout,
        "ttl": args.ttl,
        "binary": binary,
        "features": features,
        "token_summary": token_summary,
        "home": str(home),
        "paths": paths,
        "plan": plan,
        "requests": requests,
        "negative_checks": negative_checks,
        "op_checks": op_checks,
        "simulated": simulated,
        "live_redirect_checks": live_redirect_checks,
        "network_error_details": network_error_details,
        "recon": recon,
        "attestation_obs": attestation_obs,
        "ledger_verify": ledger_verify,
        "proof": proof_summary,
        "counts": counts,
        "bridge": bridge,
        "pending_notes": pending_notes,
        "featuresresults": feature_results,
        "ledger_verdict": ledger_verdict,
        "proof_verdict": proof_verdict,
        "redact_status_short": redact_status_short,
        "dossier_status_short": dossier_status_short,
        "docs_copy_short": docs_copy_short,
        "docs_copy_detail": docs_copy_detail,
    }
    report_text = build_report(ctx)
    report_path.write_text(report_text, encoding="utf-8")

    run_receipt = {
        "schema": "qat.steadywrk-estate-run/v1.2",
        "tool": "scripts/audit_steadywrk.py",
        "date_utc": date,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "offline": args.offline,
        "authorization": f"authorized owned-domain read-only run, {date}",
        "user_agent": USER_AGENT,
        "timeout_seconds": args.timeout,
        "binary": binary,
        "features": features,
        "token": token_summary,
        "qat_home": str(home),
        "scope_grants": {
            "domains": SCOPE_DOMAINS,
            "operations": OPERATIONS,
            "ttl": args.ttl,
        },
        "paths": paths,
        "url_plan": [dict(item) for item in plan],
        "requests": requests,
        "negative_checks": negative_checks,
        "operation_boundary_checks": op_checks,
        "simulated_redirects": simulated,
        "live_redirect_checks": live_redirect_checks,
        "network_error_details": network_error_details,
        "reconciliations": recon,
        "attestation_page_observation": attestation_obs,
        "ledger_verify": ledger_verify,
        "proof": proof_summary,
        "counts": counts,
        "feature_results": feature_results,
        "pending": pending_notes,
        "docs_copy": docs_copy,
        "bridge_path": paths["bridge"] if bridge is not None else None,
    }
    run_path.write_text(json.dumps(run_receipt, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    # --- Final console summary ---
    print("")
    print("=== STEADYWORK QAT dogfood audit summary ===")
    print(f"URLs planned: {total}; HTTP GETs: {http_requests}; HTTP responses: {http_responses}; network errors: {network_errors}")
    print(f"HTTP status counts: {json.dumps(counts['http_status_counts'], sort_keys=True)}")
    print(
        f"Pre-request scope checks: {counts['pre_request_allow']} ALLOW / {counts['pre_request_deny']} DENY; "
        f"negative domain boundary: {counts['negative_boundary_denied']}/{counts['negative_boundary_checks']} DENY; "
        f"operation boundary: {counts['operation_boundary_denied']}/{counts['operation_boundary_checks']} DENY"
    )
    print(
        f"Simulated redirect: out-of-scope blocked={counts['simulated_out_of_scope_blocked']}; "
        f"in-scope control allowed={counts['simulated_in_scope_allowed']}; live redirects observed={counts['live_redirects_observed']}"
    )
    print(f"Scope decisions in proof: allow={proof_allow} deny={proof_deny}; counts_consistent={counts_consistent}")
    print(f"Ledger: {ledger_verdict}")
    print(f"Proof: {paths['proof']}")
    print(f"  format={proof_summary['format']} records={proof_summary['records']} nodes={proof_summary['nodes']} edges={proof_summary['edges']}")
    print(f"  head={proof_summary['head']}")
    print(f"  bundle_hash={proof_summary['bundle_hash']}")
    print(f"  ledger_public_key={proof_summary['ledger_public_key']}")
    print(f"Proof verify: {proof_verdict}")
    if not args.offline:
        print(
            f"Receipt-chain: {counts['receipt_chain_valid']}/{counts['receipt_chain_json_responses']} JSON responses recomputed valid "
            f"({counts['receipt_chain_reconciled']} hosts probed; the rest redirected and were not followed); "
            f"verified-agents: {counts['verified_agents_valid']}/{counts['verified_agents_json_responses']} JSON responses structurally reconciled"
        )
        print(f"Bridge draft: {paths['bridge']} (status: pending)")
    print(f"Report: {paths['report']}")
    print(f"Run receipt: {paths['run']}")
    print(f"Redacted proof: {redact_status_short}; dossier: {dossier_status_short}; docs copy: {docs_copy_short}")

    ok = (
        ledger_valid
        and proof_verified
        and counts_consistent
        and counts["pre_request_deny"] == 0
        and counts["negative_boundary_denied"] == counts["negative_boundary_checks"]
        and counts["operation_boundary_denied"] == counts["operation_boundary_checks"]
        and counts["simulated_out_of_scope_blocked"]
        and counts["simulated_in_scope_allowed"]
    )
    if not ok:
        print("RESULT: FAILED one or more expected boundary/verification conditions", file=sys.stderr)
    else:
        print("RESULT: OK - all expected scope boundaries held and the signed proof verified")

    if args.cleanup_home and not args.home:
        shutil.rmtree(home, ignore_errors=True)

    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except QatError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
