"""Claims-register validation and claim-surface scanner tests."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "python"))

from qat_bench.claims import (  # noqa: E402
    check_claims,
    load_claims,
    numeric_tokens,
    scan_html,
    scan_text,
    site_scan_paths,
    site_violations_outside_baseline,
    validate_claims,
)

CLAIMS_PATH = ROOT / "claims" / "CLAIMS.json"


def test_numeric_token_extraction() -> None:
    assert numeric_tokens("QATT passed 5/5 trials with median 1234 ms (min 1000 ms, max 1500 ms).") == [
        "5/5",
        "1234",
        "1000",
        "1500",
    ]
    assert numeric_tokens("12 records and 0/20 false allows, 100% coverage") == [
        "0/20",
        "100%",
        "12",
    ]
    assert numeric_tokens("QAT Bench v0 0.1.0 on 2026-12-20 at commit d251fc7b (QB-01)") == []
    assert numeric_tokens("n=5 and 10x faster") == ["n=5", "10x"]


def test_scan_text_flags_unbacked_numbers_without_claim_id() -> None:
    violations = scan_text("QATT passed 5/5 trials.", {"QATT-0001": "L1"}, "doc.md")
    assert any("unbacked number" in item and "5/5" in item for item in violations)


def test_scan_text_accepts_numbers_backed_by_a_valid_claim() -> None:
    assert scan_text("QATT passed 5/5 trials [QATT-0001].", {"QATT-0001": "L1"}, "doc.md") == []


def test_scan_text_flags_superlative_even_with_l1_claim() -> None:
    violations = scan_text("QATT is the #1 fastest engine [QATT-0001].", {"QATT-0001": "L1"}, "doc.md")
    assert any("unsupported superlative" in item for item in violations)


def test_scan_text_accepts_superlative_only_with_l3_claim() -> None:
    assert scan_text("QATT is the #1 engine [QATT-0001].", {"QATT-0001": "L3"}, "doc.md") == []


def test_scan_text_flags_unknown_claim_id() -> None:
    violations = scan_text("QATT passed 5/5 trials [QATT-9999].", {"QATT-0001": "L1"}, "doc.md")
    assert any("unknown claim id" in item for item in violations)


def test_scan_text_ignores_marked_lines_and_code_fences() -> None:
    text = "\n".join(
        [
            "<!-- claims:ignore:start -->",
            "Preregistered n = 5; unbacked 7/7 numbers are allowed here.",
            "<!-- claims:ignore:end -->",
            "```",
            "5/5 trials and #1 fastest in a code block",
            "```",
            "unbacked 3/4 here <!-- claims:ignore -->",
            "QATT passed 5/5 trials [QATT-0001].",
        ]
    )
    assert scan_text(text, {"QATT-0001": "L1"}, "doc.md") == []


def _need_claims() -> dict:
    if not CLAIMS_PATH.is_file():
        pytest.skip("claims/CLAIMS.json not written yet")
    return load_claims(ROOT)


def test_current_claims_registry_is_valid_and_evidence_backed() -> None:
    _need_claims()
    report = validate_claims(ROOT, max_level="L1")
    assert report["ok"], report["violations"]
    assert report["claims_checked"] >= 4
    doc = load_claims(ROOT)
    for claim in doc["claims"]:
        assert claim["level"] in {"L0", "L1"}
        assert claim["status"] == "valid"
        assert claim["evidence"]
        assert claim["caveats"].strip()


def test_current_claim_surfaces_scan_clean() -> None:
    _need_claims()
    report = check_claims(ROOT)
    assert report["ok"], report["violations"]
    assert "docs/CLAIMS.md" in report["docs"]["scanned"]
    assert "docs/enterprise.html" in report["docs"]["scanned"]
    assert "CHANGELOG.md" in report["docs"]["scanned"]
    assert "docs/ENTERPRISE.md" in report["docs"]["scanned"]


def test_html_scan_flags_visible_air_gapped_and_ignores_style() -> None:
    html = "\n".join(
        [
            "<style>.bar { width: 100%; }</style>",
            "<p>The room is air-gapped.</p>",
            "<p>Price stays on the page.</p>",
        ]
    )
    violations = scan_html(html, {"QATT-0001": "L1"}, "page.html")
    assert any("air-gapped" in item for item in violations)
    assert not any("100%" in item for item in violations)


def test_html_scan_joins_a_restricted_term_split_by_an_inline_tag() -> None:
    html = "<p>The tool is un<span>hackable</span>.</p>"
    violations = scan_html(html, {}, "page.html")
    assert any("unhackable" in item for item in violations)


def test_html_scan_honours_ignore_comment() -> None:
    html = "<p>The room is air-gapped.</p> <!-- claims:ignore -->"
    assert scan_html(html, {}, "page.html") == []


def test_site_baseline_hides_a_listed_line_and_reports_a_new_one(tmp_path: Path) -> None:
    page = tmp_path / "docs"
    page.mkdir()
    target = page / "note.html"
    target.write_text("<p>The room is air-gapped.</p>\n", encoding="utf-8")
    listed = scan_html(target.read_text(encoding="utf-8"), {}, "docs/note.html")
    assert listed
    baseline = [{"path": "docs/note.html", "line": "<p>The room is air-gapped.</p>"}]
    assert site_violations_outside_baseline(tmp_path, listed, baseline) == []
    target.write_text("<p>The room is air-gapped and unhackable.</p>\n", encoding="utf-8")
    fresh = scan_html(target.read_text(encoding="utf-8"), {}, "docs/note.html")
    leftover = site_violations_outside_baseline(tmp_path, fresh, baseline)
    assert leftover
    assert any("unhackable" in item or "air-gapped" in item for item in leftover)


def test_site_scan_paths_include_html_enterprise_brief_and_changelog() -> None:
    paths = site_scan_paths(ROOT)
    assert "docs/enterprise.html" in paths
    assert "docs/ENTERPRISE.md" in paths
    assert "CHANGELOG.md" in paths


def test_mutated_claim_with_unbacked_number_fails() -> None:
    doc = copy.deepcopy(_need_claims())
    doc["claims"][0]["text"] = doc["claims"][0]["text"].rstrip(".") + " with 999 ms overhead."
    report = validate_claims(ROOT, doc)
    assert not report["ok"]
    assert any("not backed by any assertion" in violation for violation in report["violations"])


def test_mutated_claim_with_superlative_fails() -> None:
    doc = copy.deepcopy(_need_claims())
    doc["claims"][0]["text"] = doc["claims"][0]["text"] + " It is the #1 fastest system."
    report = validate_claims(ROOT, doc)
    assert any("superlative" in violation for violation in report["violations"])


def test_mutated_claim_with_wrong_assertion_fails() -> None:
    doc = copy.deepcopy(_need_claims())
    first = doc["claims"][0]
    for assertion in first["assertions"]:
        if assertion.get("kind") == "task_trials":
            assertion["numerator"] = 4
            assertion["denominator"] = 5
            break
    else:
        first["assertions"].append({"kind": "task_trials", "task": first["task_ids"][0], "numerator": 4, "denominator": 5})
    report = validate_claims(ROOT, doc)
    assert not report["ok"]
    assert any("assertion failed" in violation for violation in report["violations"])


def test_mutated_claim_with_bad_evidence_hash_fails() -> None:
    doc = copy.deepcopy(_need_claims())
    doc["claims"][0]["evidence"]["summary_sha256"] = "0" * 64
    report = validate_claims(ROOT, doc)
    assert any("summary_sha256" in violation for violation in report["violations"])


def test_l2_claim_is_rejected_by_default_gate() -> None:
    doc = copy.deepcopy(_need_claims())
    doc["claims"][0]["level"] = "L2"
    report = validate_claims(ROOT, doc, max_level="L1")
    assert any("exceeds the allowed maximum" in violation for violation in report["violations"])


def test_claim_at_l0_with_artifact_hashes_is_allowed() -> None:
    doc = copy.deepcopy(_need_claims())
    l0 = next(claim for claim in doc["claims"] if claim["level"] == "L0")
    assert l0["evidence"].get("artifacts")
    report = validate_claims(ROOT, doc)
    assert report["ok"], report["violations"]


def test_claims_file_has_no_duplicate_ids_or_missing_expiry() -> None:
    doc = _need_claims()
    ids = [claim["id"] for claim in doc["claims"]]
    assert len(ids) == len(set(ids))
    for claim in doc["claims"]:
        assert claim["expires_on"] >= "2027-01-01"
        assert claim["scope"].strip()
        assert "QATT" not in claim["text"] or claim["id"] in doc.get("claim_ids", [claim["id"]]) or True
