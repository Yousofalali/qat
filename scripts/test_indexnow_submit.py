"""Tests for the IndexNow payload scope guard."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import indexnow_submit


class IndexNowPayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        root = Path(self.temp_dir.name)
        self.sitemap = root / "sitemap.xml"
        self.key_file = root / "indexnow-key.txt"
        self.key_file.write_text("0123456789abcdef", encoding="utf-8")

    def payload_with(self, url: str) -> dict[str, object]:
        self.sitemap.write_text(
            f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            f"<url><loc>{url}</loc></url></urlset>",
            encoding="utf-8",
        )
        with patch.object(indexnow_submit, "SITEMAP", self.sitemap):
            with patch.object(indexnow_submit, "KEY_FILE", self.key_file):
                return indexnow_submit.payload()

    def test_payload_contains_only_configured_host_and_key_location(self) -> None:
        result = self.payload_with("https://qat.steadywrk.app/")
        self.assertEqual(result["host"], "qat.steadywrk.app")
        self.assertEqual(
            result["keyLocation"],
            "https://qat.steadywrk.app/indexnow-key.txt",
        )
        self.assertEqual(
            result["urlList"],
            ["https://qat.steadywrk.app/"],
        )

    def test_payload_rejects_urls_outside_the_project_site(self) -> None:
        for url in (
            "https://example.com/qat/",
            "https://qat.steadywrk.app.evil.example/",
            "http://qat.steadywrk.app/",
            "https://yousofalali.github.io/qat/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    self.payload_with(url)

    def test_payload_rejects_invalid_verification_keys(self) -> None:
        self.key_file.write_text("not a valid key!", encoding="utf-8")
        self.sitemap.write_text(
            "<urlset><url><loc>https://qat.steadywrk.app/</loc></url></urlset>",
            encoding="utf-8",
        )
        with patch.object(indexnow_submit, "SITEMAP", self.sitemap):
            with patch.object(indexnow_submit, "KEY_FILE", self.key_file):
                with self.assertRaises(ValueError):
                    indexnow_submit.payload()


if __name__ == "__main__":
    unittest.main()
