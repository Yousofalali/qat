#!/usr/bin/env python3
"""Submit the public QAT canonical-site sitemap URLs to IndexNow after deployment."""

from __future__ import annotations

import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
HOST = "qat.steadywrk.app"
SITE_BASE = f"https://{HOST}/"
SITEMAP = ROOT / "docs" / "sitemap.xml"
KEY_FILE = ROOT / "docs" / "indexnow-key.txt"
KEY_LOCATION = SITE_BASE + KEY_FILE.name
ENDPOINT = "https://api.indexnow.org/indexnow"


def payload() -> dict[str, object]:
    key = KEY_FILE.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{8,128}", key):
        raise ValueError("IndexNow verification key must be 8-128 alphanumeric or dash characters")

    root = ET.parse(SITEMAP).getroot()
    urls = [item.text or "" for item in root.findall("{*}url/{*}loc")]
    if not urls:
        raise ValueError("sitemap contains no URLs")
    for url in urls:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != HOST or not parsed.path.startswith("/"):
            raise ValueError(f"sitemap URL is outside the QAT canonical host: {url}")

    return {
        "host": HOST,
        "key": key,
        "keyLocation": KEY_LOCATION,
        "urlList": urls,
    }


def main() -> int:
    data = payload()
    if "--dry-run" in sys.argv[1:]:
        print(f"IndexNow payload valid: {len(data['urlList'])} URLs for {SITE_BASE}")
        return 0

    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        if response.status not in {200, 202}:
            raise RuntimeError(f"IndexNow rejected the sitemap submission: HTTP {response.status}")
        if response.status == 202:
            print("IndexNow accepted the request; ownership verification may still be pending")
        else:
            print(f"IndexNow received {len(data['urlList'])} QAT Pages URLs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
