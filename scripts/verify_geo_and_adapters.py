#!/usr/bin/env python3
"""Validate GEO files, JSON-LD blocks, OPSEC on new surfaces, and adapter tests."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPSEC = [
    "Aqaba",
    "AQABA",
    "29.532",
    "35.006",
    "35.007",
    "RTX",
    "Blackwell",
    "CUDA",
    "i5-14400F",
    "32GB RAM",
    "llama-server",
    "Ollama",
    "Opensky",
]
NEW_SURFACES = [
    "llms.txt",
    "llms-full.txt",
    "docs/llms.txt",
    "docs/llms-full.txt",
    "docs/robots.txt",
    "docs/sitemap.xml",
    "docs/ADAPTERS.md",
    "docs/verify.html",
    "docs/assets/qat-schema.jsonld",
    "CITATION.cff",
    ".well-known/agent.json",
    ".well-known/mcp.json",
    "docs/.well-known/agent.json",
    "docs/.well-known/mcp.json",
    "examples/adapters/README.md",
]


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    raise SystemExit(1)


def main() -> int:
    required = [
        ROOT / "llms.txt",
        ROOT / "llms-full.txt",
        ROOT / "docs" / "llms.txt",
        ROOT / "docs" / "llms-full.txt",
        ROOT / "docs" / "robots.txt",
        ROOT / "docs" / "sitemap.xml",
        ROOT / "examples" / "adapters" / "python" / "mcp_proxy.py",
        ROOT / "examples" / "adapters" / "typescript" / "mcp-proxy.ts",
        ROOT / "examples" / "adapters" / "github-actions" / "action.yml",
        ROOT / "examples" / "adapters" / "sample-chain.json",
    ]
    for path in required:
        if not path.is_file():
            fail(f"missing {path.relative_to(ROOT)}")

    for rel in NEW_SURFACES:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for needle in OPSEC:
            if needle in text:
                fail(f"{rel} contains OPSEC token {needle}")
        if "Almalkawi" in text or "Melkawi" in text:
            fail(f"{rel} uses a forbidden public-name spelling")
        if "Yousof Al-Ali Al-Malkawi" not in text and rel.endswith((".txt", ".cff", ".json", ".md")):
            if rel not in {"docs/robots.txt", "docs/sitemap.xml"}:
                fail(f"{rel} is missing the exact public name")

    json.loads((ROOT / ".well-known" / "agent.json").read_text(encoding="utf-8"))
    json.loads((ROOT / ".well-known" / "mcp.json").read_text(encoding="utf-8"))
    json.loads((ROOT / "docs" / "assets" / "qat-schema.jsonld").read_text(encoding="utf-8"))
    json.loads((ROOT / "examples" / "adapters" / "sample-chain.json").read_text(encoding="utf-8"))
    ET.parse(ROOT / "docs" / "sitemap.xml")

    robots = (ROOT / "docs" / "robots.txt").read_text(encoding="utf-8")
    for bot in ("GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "Bingbot"):
        if bot not in robots:
            fail(f"robots.txt does not welcome {bot}")

    html_files = sorted((ROOT / "docs").glob("*.html"))
    if len(html_files) < 7:
        fail("expected docs/*.html pages")
    for path in html_files:
        text = path.read_text(encoding="utf-8")
        blocks = re.findall(
            r'<script type="application/ld\+json">\s*(.*?)\s*</script>',
            text,
            flags=re.DOTALL,
        )
        if not blocks:
            fail(f"{path.name} has no JSON-LD")
        types: set[str] = set()
        for block in blocks:
            data = json.loads(block)
            graph = data.get("@graph", [data])
            for node in graph:
                node_type = node.get("@type")
                if isinstance(node_type, list):
                    types.update(node_type)
                elif node_type:
                    types.add(node_type)
        for needed in ("SoftwareSourceCode", "TechArticle", "FAQPage"):
            if needed not in types:
                fail(f"{path.name} JSON-LD missing {needed}")
        print(f"JSON-LD OK {path.name}: {sorted(types)}")

    py = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "adapters" / "tests" / "test_adapters.py")],
        cwd=ROOT,
        check=False,
    )
    if py.returncode != 0:
        fail("python adapter tests failed")
    js = subprocess.run(
        ["node", str(ROOT / "examples" / "adapters" / "tests" / "test_receipts.mjs")],
        cwd=ROOT,
        check=False,
    )
    if js.returncode != 0:
        fail("javascript adapter tests failed")

    print("GEO + adapter verification PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
