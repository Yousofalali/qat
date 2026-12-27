#!/usr/bin/env python3
"""Generate a DRAFT manual directory-submission packet for the owner.

This script never opens pull requests, files issues, sends email or posts
anywhere. It writes a Markdown packet and a JSON manifest for human review.
--check-live performs read-only HTTPS GETs of the registry pages (no auth, no
writes) so the owner can see which coordinates are actually live.

Anti-spam policy: packaging/aegis/directories/POLICY.md.
"""
from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REGISTRY = ROOT / "packaging" / "aegis" / "registry.json"
POLICY = ROOT / "packaging" / "aegis" / "directories" / "POLICY.md"


def live_status(url: str | None) -> dict:
    if not url:
        return {"checked": False, "status": "no-url"}
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": "qat-aegis-directory-packet/1.0 (read-only check)"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return {"checked": True, "status": response.status, "url": url}
    except urllib.error.HTTPError as exc:
        return {"checked": True, "status": exc.code, "url": url}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"checked": True, "status": "error", "error": str(exc), "url": url}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    parser.add_argument("--release-tag", default="")
    parser.add_argument("--out", default=str(ROOT / "packaging" / "aegis" / "dist" / "directory-packet"))
    parser.add_argument("--check-live", action="store_true", help="read-only HTTPS GET of registry/package URLs")
    args = parser.parse_args()

    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    targets = registry["targets"]
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    policy = POLICY.read_text(encoding="utf-8").strip() if POLICY.is_file() else "(policy file missing)"

    coordinates = [
        ("PyPI", targets["python"]["name"], args.version, targets["python"]["registry_url"]),
        ("npm", targets["npm"]["name"], args.version, targets["npm"]["registry_url"]),
        ("crates.io", targets["crates"]["name"], args.version, targets["crates"]["registry_url"]),
        ("GHCR", targets["ghcr"]["image"], f"aegis-{args.version}", targets["ghcr"]["registry_url"]),
        ("Official MCP Registry", targets["mcp"]["name"], args.version, "https://registry.modelcontextprotocol.io/"),
    ]
    rows = []
    for label, name, version, url in coordinates:
        live = live_status(url) if args.check_live else {"checked": False, "status": "not-checked"}
        rows.append({"registry": label, "name": name, "version": version, "url": url, "live": live})

    packet = {
        "schema": "qat-aegis.directory-packet/1",
        "status": "DRAFT - FOR OWNER REVIEW - NOT SUBMITTED",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": args.version,
        "release_tag": args.release_tag,
        "repository": registry["repository"],
        "coordinates": rows,
        "mcp_description": server.get("description", ""),
        "policy_file": "packaging/aegis/directories/POLICY.md",
        "note": "No pull requests, issues, emails or posts are created by this script or the workflow.",
    }
    (out / "packet.json").write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# QAT Aegis - manual directory submission packet",
        "",
        "**STATUS: DRAFT - FOR OWNER REVIEW - NOT SUBMITTED.**",
        "",
        f"Generated {packet['generated_utc']} for version `{args.version}`"
        + (f" (release `{args.release_tag}`)" if args.release_tag else "")
        + ".",
        "",
        "This packet is generated for manual, one-at-a-time submissions. The workflow",
        "that produced it does not open pull requests, file issues, email maintainers",
        "or post to awesome-lists. Confirm every URL below is live before submitting",
        "anything; an entry that points at an unpublished or yanked version is worse",
        "than no entry.",
        "",
        "## Coordinates to verify",
        "",
        "| Registry | Coordinate | Version/tag | Status |",
        "| --- | --- | --- | --- |",
    ]
    for row in rows:
        live = row["live"]
        if not live.get("checked"):
            status = "not checked (run with `--check-live` or open the URL)"
        else:
            status = f"HTTP {live.get('status')}"
        lines.append(f"| {row['registry']} | `{row['name']}` | `{row['version']}` | {status} |")
    lines += [
        "",
        "## Canonical links",
        "",
        "- Repository: https://github.com/Yousofalali/qat",
        "- Homepage: https://qat.steadywrk.app",
        "- GitHub Action guide: https://github.com/Yousofalali/qat/blob/main/docs/GITHUB_ACTION.md",
        "- Publishing and trust notes: https://github.com/Yousofalali/qat/blob/main/docs/PUBLISHING.md",
        "- Honest claims and limits: https://github.com/Yousofalali/qat/blob/main/docs/AEGIS_CLAIMS.md",
        "- MCP server metadata: https://github.com/Yousofalali/qat/blob/main/mcp/README.md",
        "",
        "## Approved one-line description (from server.json; <= 100 chars)",
        "",
        f"> {server.get('description', '')}",
        "",
        "## Suggested longer description (edit to fit each directory's rules)",
        "",
        "QAT Aegis is a local-first proof-of-effect layer for agent actions: a command is",
        "run in a private trial copy under OS confinement where available, its real file",
        "effects are diffed and checked against a declarative policy, and the outcome is",
        "sealed as a signed `.qat-proof` plus an offline-verifiable `.aegis.json` bundle.",
        "The Python (`qat-proof`), Node (`@steadywrk/qat`) and Rust (`qat-verify`) packages",
        "are thin clients that call the signed `qat` binary; they do not re-implement",
        "verification. The browser Proof Theatre is a separate WebCrypto/WASM path.",
        "",
        "Honest limits to keep in any listing: no remote attestation, no claim that the",
        "recorder was honest, self-consistency unless the ledger key is pinned out of band,",
        "and OS confinement depends on the host. The upstream v2.5.0 release predates",
        "Aegis; see docs/PUBLISHING.md for the release-state caveats.",
        "",
        "## Submission checklist (complete per directory, do not batch)",
        "",
        "- [ ] Read the target repository's current `CONTRIBUTING.md` and entry format.",
        "- [ ] Confirm the list is actively maintained and accepts this category of project.",
        "- [ ] Confirm the package/version you link is live and not yanked (see table above).",
        "- [ ] Open exactly one PR/issue for this repository; do not ping maintainers repeatedly.",
        "- [ ] Disclose affiliation (maintainer) in the submission.",
        "- [ ] Keep the entry factual: describe the actual code and limits; do not copy",
        "      unverified performance or security claims.",
        "- [ ] Record the submission URL, date and outcome below.",
        "- [ ] Accept a rejection or requested changes without re-submitting elsewhere in bulk.",
        "",
        "| Directory | Contribution rules read | Fit rationale | Submitted URL | Date | Outcome |",
        "| --- | --- | --- | --- | --- | --- |",
        "| _(fill per directory)_ | | | | | |",
        "",
        "## Anti-spam policy (authoritative copy in packaging/aegis/directories/POLICY.md)",
        "",
        policy,
        "",
        "## What NOT to claim in a directory submission",
        "",
        "- Do not claim the packages are \"independently verified\" or \"formally verified\".",
        "- Do not claim remote attestation, TEE-backed proofs, or post-quantum signatures.",
        "- Do not claim the tracked upstream v2.5.0 release ships Aegis; the preview release",
        "  is on the fork and pre-release tags are not publishable through the Aegis workflow.",
        "- Do not describe the wrappers as sandboxes or as security boundaries.",
        "",
    ]
    (out / "PACKET.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out / 'PACKET.md'}")
    print(f"wrote {out / 'packet.json'}")
    print("STATUS: DRAFT only; no submissions were made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
