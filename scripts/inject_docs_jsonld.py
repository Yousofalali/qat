#!/usr/bin/env python3
"""Insert canonical links and JSON-LD into docs/*.html if missing."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SCHEMA = json.loads((DOCS / "assets" / "qat-schema.jsonld").read_text(encoding="utf-8"))

PAGES = {
    "index.html": "https://qat.steadywrk.app/",
    "verify.html": "https://qat.steadywrk.app/verify.html",
    "arena.html": "https://qat.steadywrk.app/arena.html",
    "enterprise.html": "https://qat.steadywrk.app/enterprise.html",
    "alliance.html": "https://qat.steadywrk.app/alliance.html",
    "leaderboard.html": "https://qat.steadywrk.app/leaderboard.html",
    "report-2026.html": "https://qat.steadywrk.app/report-2026.html",
}


def block_for(page: str, canonical: str) -> str:
    graph = json.loads(json.dumps(SCHEMA))
    article = {
        "@type": "TechArticle",
        "@id": canonical + "#techarticle",
        "headline": page,
        "url": canonical,
        "author": {"@id": "https://yousof.steadywrk.app/#person"},
        "about": {"@id": "https://qat.steadywrk.app/#software"},
        "isPartOf": {"@id": "https://qat.steadywrk.app/#article"},
    }
    graph["@graph"].append(article)
    payload = json.dumps(graph, indent=2, ensure_ascii=False)
    return (
        f'<link rel="canonical" href="{canonical}" />\n'
        f'<meta property="og:url" content="{canonical}" />\n'
        f'<script type="application/ld+json">\n{payload}\n</script>\n'
    )


def main() -> None:
    for name, canonical in PAGES.items():
        path = DOCS / name
        text = path.read_text(encoding="utf-8")
        if 'application/ld+json' in text and "qat.steadywrk.app/#software" in text:
            print(f"skip {name}: JSON-LD already present")
            continue
        if 'rel="canonical"' in text:
            # Keep an existing canonical tag, still add JSON-LD and og:url if needed.
            insertion = ""
            if 'property="og:url"' not in text:
                insertion += f'<meta property="og:url" content="{canonical}" />\n'
            graph = json.loads(json.dumps(SCHEMA))
            payload = json.dumps(graph, indent=2, ensure_ascii=False)
            insertion += f'<script type="application/ld+json">\n{payload}\n</script>\n'
            text = text.replace("</head>", insertion + "</head>", 1)
        else:
            text = text.replace("</head>", block_for(name, canonical) + "</head>", 1)
        path.write_text(text, encoding="utf-8")
        print(f"updated {name}")


if __name__ == "__main__":
    main()
