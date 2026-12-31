#!/usr/bin/env python3
"""Free maintenance bot checks for the public QAT tree.

Stdlib only. Fails on version drift, broken front-door links, sitemap problems
or invalid machine-readable status. Run locally with:

    python scripts/repo_sentinel.py
"""

from __future__ import annotations

import json
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ERRORS: list[str] = []
CHECKS = 0


def check(condition: bool, message: str) -> None:
    global CHECKS
    CHECKS += 1
    if not condition:
        ERRORS.append(message)


def main() -> int:
    cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version = "([^"]+)"', cargo)
    if not m:
        print("FAIL: no workspace version in Cargo.toml", file=sys.stderr)
        return 1
    version = m.group(1)

    # Version and release truth must agree across the front door.
    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    status = json.loads((ROOT / "docs" / "status.json").read_text(encoding="utf-8"))
    check(f"version: {version}" in citation, f"CITATION.cff version != {version}")
    check(f"## [{version}]" in changelog, f"CHANGELOG.md missing ## [{version}]")
    check(f"v{version}" in readme, f"README.md does not mention v{version}")
    check((ROOT / "docs" / "releases" / f"v{version}.md").exists(), f"missing docs/releases/v{version}.md")
    check(status.get("release", {}).get("latest_tagged_release") == f"v{version}", "status.json latest_tagged_release drifted")
    check(status.get("project", {}).get("software_doi_version") == "2.4.0", "status.json DOI version must stay 2.4.0 until a new deposit exists")

    # Sitemap must parse, stay on the canonical host and contain no duplicates.
    sitemap_path = ROOT / "docs" / "sitemap.xml"
    tree = ET.parse(sitemap_path)
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [el.text or "" for el in tree.findall(".//sm:loc", ns)]
    check(len(locs) >= 35, f"sitemap unexpectedly small ({len(locs)} URLs)")
    check(len(locs) == len(set(locs)), "sitemap contains duplicate URLs")
    bad = [u for u in locs if not u.startswith("https://yousofalali.github.io/qat/")]
    check(not bad, f"sitemap URLs outside canonical host: {bad[:3]}")
    for required in ("FRONTIER_SIGNALS_2027.md", "papers/qat-ati-2027.html"):
        check(any(u.endswith(required) for u in locs), f"sitemap missing {required}")

    # Machine-readable manifests must parse.
    for rel in ("docs/status.json", "standards/conformance/vectors/manifest.json", "server.json"):
        try:
            json.loads((ROOT / rel).read_text(encoding="utf-8"))
            check(True, f"{rel} invalid JSON")
        except Exception as exc:  # noqa: BLE001
            check(False, f"{rel} invalid JSON: {exc}")

    # Front-door relative links must resolve inside the tree.
    front_docs = [
        "README.md",
        "ROADMAP.md",
        "ADOPTION.md",
        "SPONSORS.md",
        "docs/FRONTIER_SIGNALS_2027.md",
        "docs/WHY_QAT.md",
        "docs/WAG_PASSPORT_CHALLENGE.md",
        "docs/ENTERPRISE.md",
        "docs/PUBLISHING.md",
        "docs/specs/README.md",
        "AGENTS.md",
    ]
    link_re = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    for rel in front_docs:
        path = ROOT / rel
        check(path.exists(), f"missing front-door document {rel}")
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for raw in link_re.findall(text):
            target = raw.strip("<>")
            if target.startswith(("#", "http://", "https://", "mailto:", "tel:")):
                continue
            target = urllib.parse.unquote(target.split("#", 1)[0])
            if not target:
                continue
            resolved = (path.parent / target).resolve()
            try:
                resolved.relative_to(ROOT.resolve())
            except ValueError:
                check(False, f"{rel}: link escapes repo: {raw}")
                continue
            check(resolved.exists(), f"{rel}: broken relative link: {raw}")

    # Sponsorship surface must stay live.
    check((ROOT / ".github" / "FUNDING.yml").exists(), "missing .github/FUNDING.yml")
    check((ROOT / "SPONSORS.md").exists(), "missing SPONSORS.md")
    funding = (ROOT / ".github" / "FUNDING.yml").read_text(encoding="utf-8")
    check("SPONSORS.md" in funding or "steadywrk.app/contact" in funding, "FUNDING.yml lost sponsorship target")

    if ERRORS:
        print(f"repo sentinel: {len(ERRORS)} failure(s) across {CHECKS} checks", file=sys.stderr)
        for err in ERRORS:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"repo sentinel: PASS ({CHECKS} checks, version {version}, {len(locs)} sitemap URLs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
