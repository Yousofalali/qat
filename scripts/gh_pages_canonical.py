#!/usr/bin/env python3
"""Point the legacy GitHub Pages copy (docs/) at the canonical site.

https://yousofalali.github.io/qat/ is served from main:/docs (legacy Pages).
The canonical site is https://qat.steadywrk.app/.  This stdlib-only script:

1. rewrites every text file under docs/ so no URL refers to the github.io host;
2. on every HTML page (except bare fragments such as hreflang-snippet.html)
   normalises <link rel="canonical"> and <meta property="og:url"> to the
   canonical site URL (extensionless, the same URLs the canonical site uses);
3. injects a tiny host-guarded redirect so visitors landing on github.io are
   sent to the matching page on qat.steadywrk.app.  The guard checks
   location.hostname, so the same files served from qat.steadywrk.app never
   redirect (no loop).

Run from the repo root:  python scripts/gh_pages_canonical.py
The script is idempotent and needs no third-party packages.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
CANONICAL = "https://qat.steadywrk.app"
LEGACY_PREFIXES = (
    "https://yousofalali.github.io/qat",
    "http://yousofalali.github.io/qat",
    "yousofalali.github.io/qat",
)
LEGACY_HOST = "yousofalali.github.io"
REDIRECT_MARKER = 'data-qat-host-redirect="1"'
REDIRECT_SNIPPET = (
    f'<script {REDIRECT_MARKER}>'
    "(function(){if(location.hostname==='yousofalali.github.io'){"
    "location.replace('https://qat.steadywrk.app'+"
    "location.pathname.replace(/^\\/qat(?=\\/|$)/,'')+location.search+location.hash);"
    "}})();</script>"
)
# Files that are bare HTML fragments, not navigable pages.
FRAGMENT_HTML = {"i18n/hreflang-snippet.html"}
TEXT_SUFFIXES = {
    ".html", ".htm", ".md", ".txt", ".xml", ".json", ".jsonld", ".bib",
    ".js", ".css", ".svg", ".webmanifest", ".yaml", ".yml", ".cff", ".toml",
}


def is_text(path: Path) -> bool:
    if path.suffix.lower() in {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif",
                              ".ico", ".wasm", ".woff", ".woff2", ".ttf", ".zip",
                              ".gz", ".mp4", ".webm"}:
        return False
    if path.suffix.lower() in TEXT_SUFFIXES:
        return True
    return False


def canonical_for(rel: str) -> str | None:
    """Canonical URL for a docs-relative HTML path (extensionless on the canonical site)."""
    if rel in FRAGMENT_HTML or not rel.endswith(".html"):
        return None
    if rel == "index.html":
        return CANONICAL + "/"
    if rel.startswith("i18n/"):
        # The canonical site folds every legacy /i18n/* URL to the site root.
        return CANONICAL + "/"
    return CANONICAL + "/" + rel[: -len(".html")]


def rewrite_urls(text: str) -> str:
    for prefix in LEGACY_PREFIXES:
        text = text.replace(prefix, CANONICAL)
    return text


def strip_snippet(text: str) -> str:
    text = re.sub(
        r'<script ' + re.escape(REDIRECT_MARKER) + r">.*?</script>", "", text, flags=re.S
    )
    return re.sub(r"(<head\b[^>]*>)\n+", r"\1", text, flags=re.I)


def process_html(rel: str, text: str) -> str:
    canon = canonical_for(rel)
    if canon is None:
        return rewrite_urls(text)
    text = strip_snippet(text)
    # Normalise existing canonical / og:url (already rewritten to CANONICAL + path.html).
    text = re.sub(
        r'(<link\s+rel="canonical"\s+href=")[^"]*(")',
        lambda m: m.group(1) + canon + m.group(2),
        text,
    )
    text = re.sub(
        r'(<meta\s+property="og:url"\s+content=")[^"]*(")',
        lambda m: m.group(1) + canon + m.group(2),
        text,
    )
    extra = ""
    if 'rel="canonical"' not in text:
        extra += f'<link rel="canonical" href="{canon}" />\n'
    if 'property="og:url"' not in text:
        extra += f'<meta property="og:url" content="{canon}" />\n'
    if extra:
        m = re.search(r"</head>", text, flags=re.I)
        if m:
            text = text[: m.start()] + extra + text[m.start():]
        else:
            text = extra + text
    # Host-guarded redirect, inserted right after the opening <head> tag.
    m = re.search(r"<head\b[^>]*>", text, flags=re.I)
    if m:
        text = text[: m.end()] + "\n" + REDIRECT_SNIPPET + "\n" + text[m.end():]
    else:
        text = REDIRECT_SNIPPET + "\n" + text
    return rewrite_urls(text)


def main() -> int:
    changed = []
    for path in sorted(DOCS.rglob("*")):
        if not path.is_file() or not is_text(path):
            continue
        rel = path.relative_to(DOCS).as_posix()
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() in {".html", ".htm"}:
            new = process_html(rel, raw)
        else:
            new = rewrite_urls(raw)
        if new != raw:
            path.write_text(new, encoding="utf-8", newline="")
            changed.append(rel)
    # Optional: other tracked text files that still link the legacy host.
    for arg in sys.argv[1:]:
        p = Path(arg)
        if not p.is_file():
            continue
        raw = p.read_text(encoding="utf-8")
        new = rewrite_urls(raw)
        if new != raw:
            p.write_text(new, encoding="utf-8", newline="")
            changed.append(str(p))
    legacy_left = [
        str(p.relative_to(ROOT))
        for p in DOCS.rglob("*")
        if p.is_file() and is_text(p)
        and (LEGACY_HOST + "/qat") in p.read_text(encoding="utf-8")
    ]
    print(f"changed {len(changed)} files; legacy-host text files left in docs: {len(legacy_left)}")
    for item in changed:
        print("  " + item)
    if legacy_left:
        for item in legacy_left:
            print("  LEFT: " + item)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
