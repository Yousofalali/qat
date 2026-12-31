#!/usr/bin/env python3
"""Validate the AEGIS Attack Range outputs.

Stdlib only. Checks:
  * results/attack-range-25.json: schema, 25 distinct cases, 25/25 rejected,
    control accepted, expected failed-check sets, case bundle hashes, coverage;
  * results/attack-range-25.md: human-readable record contains the run facts;
  * results/cases/: exactly the 25 generated bundles and no others;
  * docs/assets/aegis/attack-range/: MP4, poster and (optional) GIF exist; the
    video manifest matches the results file; ffprobe independently confirms
    H.264, 1920x1080, <= 60s, and the GIF budget;
  * docs/aegis-attack-range.html: 25 case rows, real counts, all local links
    and assets resolve, internal anchors exist, no external scripts/styles or
    CDN references, no forbidden or overreaching claims, and the challenge /
    scope / reproduction sections are present.

Exit code 0 only if every hard check passes. A missing ffprobe is reported as
a warning (the manifest is still validated); set FFPROBE or pass --ffprobe to
force an independent probe.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path


LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LAB_DIR.parents[1]
RESULTS_PATH = LAB_DIR / "results" / "attack-range-25.json"
MD_PATH = LAB_DIR / "results" / "attack-range-25.md"
MANIFEST_PATH = LAB_DIR / "results" / "video-manifest.json"
CASES_DIR = LAB_DIR / "results" / "cases"
PAGE_PATH = REPO_ROOT / "docs" / "aegis-attack-range.html"
ASSET_DIR = REPO_ROOT / "docs" / "assets" / "aegis" / "attack-range"
VIDEO_PATH = ASSET_DIR / "aegis-attack-range-25.mp4"
POSTER_PATH = ASSET_DIR / "poster.png"
GIF_PATH = ASSET_DIR / "aegis-attack-range-25.gif"

EXPECTED_CASE_IDS = [
    "forged-decision-outcome",
    "forged-decision-resealed",
    "policy-allowlist-widened",
    "policy-hash-substituted",
    "effect-path-rewrite",
    "effect-digest-substitution",
    "preview-injection",
    "execution-exit-forged",
    "before-root-forged",
    "after-root-forged",
    "tree-after-hidden-file",
    "commit-status-forged",
    "commit-count-underreport",
    "confinement-unenforced",
    "ledger-record-signature-forged",
    "decision-node-attribute-forged",
    "ledger-key-anchor-swap",
    "proof-key-substitution",
    "ledger-effect-record-deleted",
    "ledger-records-reordered",
    "ledger-effect-anchor-swap",
    "proof-splice-replay",
    "bundle-schema-forged",
    "shadow-policy-reseal",
    "resealed-extra-effect",
]

EXPECTED_CHECK_IDS = [
    "proof",
    "ledger-public-key",
    "schemas",
    "receipt-id",
    "tree-roots",
    "effect-diff",
    "policy-hash",
    "policy-verdict",
    "effect-root",
    "effect-nodes",
    "transaction-node",
    "decision-node",
    "ledger-anchors",
    "commit-consistency",
]

FORBIDDEN_CLAIMS = [
    "unhackable",
    "world-class",
    "best-in-class",
    "production-ready",
]


class Report:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.passed = 0
        self.link_counts: dict[str, int] = {}

    def check(self, condition: bool, message: str) -> bool:
        if condition:
            self.passed += 1
            return True
        self.failures.append(message)
        return False

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.hrefs: list[str] = []
        self.srcs: list[tuple[str, str]] = []
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.link_tags: list[dict[str, str | None]] = []
        self.script_tags = 0
        self.video_count = 0
        self.rows: list[str] = []
        self._in_row = False
        self._row_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {key.lower(): value for key, value in attrs}
        self.tags.append((tag.lower(), attr))
        if "id" in attr and attr["id"]:
            self.ids.add(attr["id"])
        if "href" in attr and attr["href"] is not None:
            self.hrefs.append(attr["href"])
        if "src" in attr and attr["src"] is not None:
            self.srcs.append((tag.lower(), attr["src"]))
        if tag.lower() == "link":
            self.link_tags.append(attr)
        if tag.lower() == "script":
            self.script_tags += 1
        if tag.lower() == "video":
            self.video_count += 1
        if tag.lower() == "tr" and (attr.get("id") or "").startswith("case-"):
            self._in_row = True
            self._row_chunks = []

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "tr" and self._in_row:
            self.rows.append("".join(self._row_chunks))
            self._in_row = False
            self._row_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_row:
            self._row_chunks.append(data)


def check_results(report: Report) -> tuple[dict, dict[str, dict]]:
    if not report.check(RESULTS_PATH.exists(), f"results JSON missing: {RESULTS_PATH}"):
        return {}, {}
    raw = RESULTS_PATH.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        report.failures.append(f"results JSON does not parse: {error}")
        return {}, {}

    report.check(data.get("schema") == "qat-aegis-attack-range/1", "results schema is not qat-aegis-attack-range/1")
    cases = data.get("cases") or []
    summary = data.get("summary") or {}
    report.check(len(cases) == 25, f"expected 25 cases, found {len(cases)}")
    report.check([case.get("id") for case in cases] == EXPECTED_CASE_IDS, "case ids or order do not match the documented 25-case list")
    report.check([case.get("index") for case in cases] == list(range(1, 26)), "case indices are not 1..25")
    report.check(summary.get("cases_total") == 25, "summary.cases_total != 25")
    report.check(summary.get("rejected") == 25, f"summary.rejected != 25 ({summary.get('rejected')})")
    report.check(summary.get("accepted") == 0, f"summary.accepted != 0 ({summary.get('accepted')})")
    report.check(summary.get("all_rejected") is True, "summary.all_rejected is not true")
    report.check(summary.get("control_valid") is True, "summary.control_valid is not true")
    report.check(summary.get("blocked_baseline_valid") is True, "summary.blocked_baseline_valid is not true")
    report.check(summary.get("expected_failure_sets_matched") is True, "summary.expected_failure_sets_matched is not true")
    report.check(summary.get("checks_total") == 14, f"summary.checks_total != 14 ({summary.get('checks_total')})")
    report.check(summary.get("checks_exercised") == 14, f"summary.checks_exercised != 14 ({summary.get('checks_exercised')})")
    report.check(summary.get("all_checks_exercised") is True, "summary.all_checks_exercised is not true")
    report.check(summary.get("defense_pass") is True, "summary.defense_pass is not true")
    report.check(summary.get("harness_exit_code") == 0, "summary.harness_exit_code != 0")
    report.check(summary.get("failures") == [], f"summary.failures is not empty: {summary.get('failures')}")
    report.check(summary.get("error_count") == 0, "summary.error_count != 0")
    report.check(bool(re.fullmatch(r"[0-9a-f]{40}", str((data.get("commit") or {}).get("commit", "")))), "commit hash is not a 40-char hex SHA")
    report.check(bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", str(data.get("generated_at_utc", "")))), "generated_at_utc is not an ISO UTC timestamp")
    report.check(data.get("command") == "python labs/aegis-attack-range/run_attack_range.py", "documented command is missing or changed")

    control = next((item for item in (data.get("controls") or []) if item.get("id") == "allowed-control"), None)
    report.check(control is not None and control.get("ok") is True, "allowed control missing or not ok")
    if control:
        verifier = control.get("verifier") or {}
        report.check(verifier.get("exit_code") == 0 and verifier.get("valid") is True, "allowed control was not accepted with exit 0 / valid=true")
        report.check(all(check.get("ok") for check in verifier.get("checks") or []), "allowed control did not pass all checks")
    blocked = next((item for item in (data.get("controls") or []) if item.get("id") == "blocked-baseline"), None)
    report.check(blocked is not None and blocked.get("ok") is True, "blocked baseline missing or not ok")
    if blocked:
        verifier = blocked.get("verifier") or {}
        report.check(verifier.get("valid") is True, "blocked baseline is not valid evidence")

    run_qat = Path(str((data.get("verifier") or {}).get("qat_binary", "")))
    if not run_qat.is_absolute():
        run_qat = REPO_ROOT / run_qat
    report.check(run_qat.exists(), f"recorded verifier binary is missing: {run_qat}")
    if run_qat.exists():
        current_sha = sha256_file(run_qat)
        recorded_sha = (data.get("verifier") or {}).get("qat_sha256")
        if current_sha != recorded_sha:
            report.warn(
                "verifier binary SHA-256 differs from the recorded run "
                f"(recorded {recorded_sha}, current {current_sha}); results are tied to the recorded build"
            )

    for key in ("allowed", "blocked", "published_tampered"):
        item = (data.get("source_bundles") or {}).get(key) or {}
        source = REPO_ROOT / str(item.get("path", ""))
        if report.check(source.exists(), f"source fixture missing: {source}"):
            report.check(
                sha256_file(source) == item.get("sha256"),
                f"source fixture changed since the recorded run: {item.get('path')}",
            )

    coverage_recomputed: dict[str, dict] = {}
    cases_by_id: dict[str, dict] = {}
    for case in cases:
        case_id = case.get("id", "?")
        cases_by_id[case_id] = case
        prefix = f"case {case.get('index', '?')} ({case_id})"
        verifier = case.get("verifier") or {}
        report.check(case.get("defense_outcome") == "rejected", f"{prefix}: defense_outcome is not rejected")
        report.check(case.get("rejected") is True and case.get("accepted") is False, f"{prefix}: rejected/accepted flags are wrong")
        report.check(case.get("unexpected_exit") is False, f"{prefix}: unexpected_exit is true")
        report.check(verifier.get("exit_code") not in (0, None), f"{prefix}: verifier exit code is 0/None")
        report.check(verifier.get("valid") is False, f"{prefix}: verifier valid is not false")
        report.check(verifier.get("stdout_json_parsed") is True, f"{prefix}: verifier JSON was not parsed")
        checks = verifier.get("checks") or []
        report.check(len(checks) == 14, f"{prefix}: verifier returned {len(checks)} checks, expected 14")
        check_ids = [check.get("id") for check in checks]
        report.check(check_ids == EXPECTED_CHECK_IDS, f"{prefix}: check ids/order differ from the verified build")
        failed_from_checks = [check.get("id") for check in checks if not check.get("ok")]
        failed = verifier.get("failed_checks") or []
        report.check(failed == failed_from_checks, f"{prefix}: failed_checks does not match checks[].ok")
        report.check(len(failed) > 0, f"{prefix}: no failed checks recorded")
        report.check(sorted(failed) == sorted(case.get("expected_failed_checks") or []), f"{prefix}: actual failed checks != documented expectation")
        report.check(case.get("failed_checks_match_expected") is True, f"{prefix}: failed_checks_match_expected flag is false")
        passed = verifier.get("passed_checks") or []
        report.check(len(passed) == 14 - len(failed), f"{prefix}: passed_checks count inconsistent")
        report.check((verifier.get("key_pinned") is False) and verifier.get("verification_mode") == "self-consistent", f"{prefix}: case was not run in self-consistent mode")
        report.check(verifier.get("report_schema") == "qat-aegis-verify-report/1", f"{prefix}: unexpected verify report schema")
        report.check(verifier.get("issues") and len(verifier.get("issues")) == len(failed), f"{prefix}: issues count does not match failed checks")
        bundle = case.get("bundle") or {}
        bundle_path = REPO_ROOT / str(bundle.get("path", ""))
        if report.check(bundle_path.exists(), f"{prefix}: mutated bundle missing: {bundle_path}"):
            report.check(sha256_file(bundle_path) == bundle.get("sha256"), f"{prefix}: mutated bundle sha256 mismatch")
        command = case.get("command") or []
        report.check("verify" in command and "--json" in command and command[-1] == bundle.get("path"), f"{prefix}: recorded verifier command is incomplete")
        for check_id in failed:
            coverage_recomputed.setdefault(check_id, {"count": 0, "cases": []})
            coverage_recomputed[check_id]["count"] += 1
            coverage_recomputed[check_id]["cases"].append(case_id)

    report.check(sorted(coverage_recomputed.keys()) == sorted(EXPECTED_CHECK_IDS), "not every verifier check appears in the failed-check coverage")
    report.check(len(coverage_recomputed) == 14, f"failed-check coverage covers {len(coverage_recomputed)} checks, expected 14")
    report.check(coverage_recomputed == summary.get("failed_check_coverage"), "summary.failed_check_coverage does not match the cases")

    files = sorted(CASES_DIR.glob("*.aegis.json")) if CASES_DIR.exists() else []
    report.check(len(files) == 25, f"expected 25 generated case bundles, found {len(files)}")
    report.check(
        sorted(path.name for path in files) == sorted(Path(case["bundle"]["path"]).name for case in cases),
        "generated case bundle filenames do not match the results",
    )

    supplementary = data.get("supplementary") or []
    report.check(len(supplementary) == 5, f"expected 5 supplementary signals, found {len(supplementary)}")
    report.check(all(item.get("ok") for item in supplementary), "one or more supplementary signals did not pass")
    labels = " | ".join(str(item.get("label", "")) for item in supplementary)
    for needle in ("published tampered sample", "wrong pinned public key", "compose: allowed + blocked", "compose: allowed + shadow-policy-reseal", "compose: allowed + resealed-extra-effect"):
        report.check(needle in labels, f"supplementary signal missing: {needle}")

    return data, cases_by_id


def check_markdown(report: Report, data: dict, cases_by_id: dict[str, dict]) -> None:
    if not report.check(MD_PATH.exists(), f"results markdown missing: {MD_PATH}"):
        return
    text = MD_PATH.read_text(encoding="utf-8")
    report.check("25/25 tamper cases rejected" in text, "markdown does not state 25/25 rejected")
    report.check(str((data.get("commit") or {}).get("commit")) in text, "markdown does not contain the commit hash")
    report.check(str(data.get("generated_at_utc")) in text, "markdown does not contain the timestamp")
    report.check("not an OS sandbox escape test" in text, "markdown does not state the OS-sandbox non-claim")
    report.check("Self-measurement" in text or "self-measurement" in text, "markdown does not state self-measurement")
    report.check("25-case matrix" in text, "markdown has no 25-case matrix heading")
    for case_id in EXPECTED_CASE_IDS:
        report.check(case_id in text, f"markdown is missing case {case_id}")
    for check_id in EXPECTED_CHECK_IDS:
        report.check(f"`{check_id}`" in text, f"markdown is missing check id {check_id}")
    report.check("input_bundle_invalid" in text, "markdown does not mention the composition refusal")
    report.check("published tampered sample" in text.lower(), "markdown does not mention the published tampered sample")


def find_ffprobe(explicit: str | None) -> str | None:
    candidates = [
        explicit,
        os.environ.get("FFPROBE"),
        r"C:\Users\khaled\Documents\XenoLab\tools\ffmpeg\unpack\ffmpeg-9.1-essentials_build\bin\ffprobe.exe",
        shutil.which("ffprobe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def probe(ffprobe: str, path: Path) -> dict:
    proc = subprocess.run(
        [
            ffprobe,
            "-v",
            "error",
            "-count_frames",
            "-select_streams",
            "v:0",
            "-show_entries",
            "format=duration,size:stream=codec_name,width,height,pix_fmt,avg_frame_rate,nb_frames,nb_read_frames",
            "-of",
            "json",
            str(path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "ffprobe failed")
    parsed = json.loads(proc.stdout)
    stream = (parsed.get("streams") or [{}])[0]
    fmt = parsed.get("format") or {}
    return {
        "duration_seconds": float(fmt.get("duration", "nan")),
        "size_bytes": int(fmt.get("size", "0")),
        "codec_name": stream.get("codec_name"),
        "width": int(stream["width"]) if stream.get("width") is not None else None,
        "height": int(stream["height"]) if stream.get("height") is not None else None,
        "pix_fmt": stream.get("pix_fmt"),
        "avg_frame_rate": stream.get("avg_frame_rate"),
        "nb_frames": int(stream["nb_frames"]) if stream.get("nb_frames") else None,
        "nb_read_frames": int(stream["nb_read_frames"]) if stream.get("nb_read_frames") else None,
    }


def check_video(report: Report, data: dict, ffprobe: str | None) -> None:
    if not report.check(MANIFEST_PATH.exists(), f"video manifest missing: {MANIFEST_PATH}"):
        return
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    report.check(manifest.get("schema") == "qat-aegis-attack-range-video/1", "unexpected video manifest schema")
    report.check(manifest.get("case_cards") == 25, "video manifest case_cards != 25")
    report.check(manifest.get("scenes_total") == 27, "video manifest scenes_total != 27")
    scenes = manifest.get("scenes") or []
    report.check(
        sum(1 for scene in scenes if scene.get("kind") == "title") == 1
        and sum(1 for scene in scenes if scene.get("kind") == "case") == 25
        and sum(1 for scene in scenes if scene.get("kind") == "final") == 1,
        "video scene plan is not 1 title + 25 cases + 1 final",
    )
    report.check(
        [scene.get("case_index") for scene in scenes if scene.get("kind") == "case"] == list(range(1, 26)),
        "video case cards are not ordered 1..25",
    )
    report.check(
        [scene.get("case_id") for scene in scenes if scene.get("kind") == "case"] == EXPECTED_CASE_IDS,
        "video case card ids do not match the results",
    )
    report.check(
        manifest.get("source_results_sha256") == sha256_file(RESULTS_PATH),
        "video manifest was built from a different results file (rebuild the video)",
    )

    video = manifest.get("video") or {}
    report.check(VIDEO_PATH.exists(), f"MP4 missing: {VIDEO_PATH}")
    report.check(video.get("codec_name") == "h264", "manifest video codec is not h264")
    report.check(video.get("width") == 1920 and video.get("height") == 1080, "manifest video resolution is not 1920x1080")
    report.check(video.get("pix_fmt") == "yuv420p", "manifest pixel format is not yuv420p")
    report.check(isinstance(video.get("duration_seconds"), (int, float)) and video["duration_seconds"] <= 60, "manifest video duration exceeds 60s")
    report.check(video.get("duration_seconds", 0) > 30, "manifest video duration is implausibly short")
    report.check(all(check.get("ok") for check in (video.get("spec_checks") or [])), "manifest video spec checks are not all ok")
    if VIDEO_PATH.exists():
        report.check(sha256_file(VIDEO_PATH) == video.get("sha256"), "MP4 sha256 differs from the manifest")
        report.check(VIDEO_PATH.stat().st_size == video.get("size_bytes"), "MP4 size differs from the manifest")

    poster = manifest.get("poster") or {}
    report.check(POSTER_PATH.exists(), f"poster missing: {POSTER_PATH}")
    report.check(poster.get("width") == 1920 and poster.get("height") == 1080, "poster is not 1920x1080")
    if POSTER_PATH.exists():
        report.check(sha256_file(POSTER_PATH) == poster.get("sha256"), "poster sha256 differs from the manifest")
        report.check(POSTER_PATH.stat().st_size == poster.get("size_bytes"), "poster size differs from the manifest")

    gif = manifest.get("gif")
    report.check(gif is not None, "GIF is missing from the manifest")
    if gif:
        report.check(GIF_PATH.exists(), f"GIF missing: {GIF_PATH}")
        report.check(gif.get("size_bytes", 10**9) <= 8 * 1024 * 1024, "GIF exceeds 8 MB")
        report.check(gif.get("under_budget") is True, "GIF manifest does not say under_budget")
        if GIF_PATH.exists():
            report.check(sha256_file(GIF_PATH) == gif.get("sha256"), "GIF sha256 differs from the manifest")
            report.check(GIF_PATH.stat().st_size == gif.get("size_bytes"), "GIF size differs from the manifest")

    if ffprobe is None:
        report.warn("ffprobe not found; independent video probing skipped (manifest checks still ran)")
        return
    try:
        probed = probe(ffprobe, VIDEO_PATH)
    except Exception as error:  # noqa: BLE001 - report any probe failure as a hard failure
        report.check(False, f"ffprobe failed on the MP4: {error}")
        return
    report.check(probed["codec_name"] == "h264", f"ffprobe codec is {probed['codec_name']}, not h264")
    report.check(probed["width"] == 1920 and probed["height"] == 1080, f"ffprobe resolution is {probed['width']}x{probed['height']}")
    report.check(probed["pix_fmt"] == "yuv420p", f"ffprobe pixel format is {probed['pix_fmt']}")
    report.check(probed["duration_seconds"] <= 60, f"ffprobe duration is {probed['duration_seconds']}s (>60s)")
    report.check(abs(probed["duration_seconds"] - video["duration_seconds"]) < 0.05, "ffprobe duration differs from the manifest")
    report.check((probed["nb_read_frames"] or probed["nb_frames"]) == (video.get("nb_read_frames") or video.get("nb_frames")), "ffprobe frame count differs from the manifest")
    report.check(probed["avg_frame_rate"] == video.get("avg_frame_rate"), "ffprobe frame rate differs from the manifest")
    if gif and GIF_PATH.exists():
        try:
            probed_gif = probe(ffprobe, GIF_PATH)
            report.check(probed_gif["width"] == gif.get("width") and probed_gif["height"] == gif.get("height"), "ffprobe GIF resolution differs from the manifest")
            report.check(abs(probed_gif["duration_seconds"] - gif["duration_seconds"]) < 0.2, "ffprobe GIF duration differs from the manifest")
        except Exception as error:  # noqa: BLE001
            report.check(False, f"ffprobe failed on the GIF: {error}")
    try:
        probed_poster = probe(ffprobe, POSTER_PATH)
        report.check(probed_poster["width"] == 1920 and probed_poster["height"] == 1080, "ffprobe poster resolution is not 1920x1080")
    except Exception as error:  # noqa: BLE001
        report.check(False, f"ffprobe failed on the poster: {error}")


def check_page(report: Report, data: dict, ffprobe: str | None) -> None:
    if not report.check(PAGE_PATH.exists(), f"page missing: {PAGE_PATH}"):
        return
    page = PAGE_PATH.read_text(encoding="utf-8")
    parser = PageParser()
    parser.feed(page)
    parser.close()
    docs_dir = PAGE_PATH.parent
    cases = data["cases"]
    summary = data["summary"]

    report.check("QAT Aegis Attack Range" in page, "page title/branding missing")
    report.check(page.startswith("<!doctype html>\n<!-- claims:ignore:start -->"), "page does not open with the claims-scanner ignore block")
    report.check(page.rstrip().endswith("<!-- claims:ignore:end -->"), "page does not close the claims-scanner ignore block")
    report.check('id="measurement-note"' in page, "page is missing the visible measurement note")
    report.check("not QAT Bench register claims" in page, "measurement note does not say the figures are not QAT Bench register claims")
    report.check("claims:ignore:start" in page and "claims-scanner note" in page.lower(), "page is missing the claims-scanner note")
    report.check('id="challenge"' in page, "page has no red-team challenge section")
    report.check('id="scope"' in page, "page has no scope / non-claims section")
    report.check('id="reproduce"' in page, "page has no reproduction section")
    report.check('id="matrix"' in page, "page has no matrix section")
    report.check(len(parser.rows) == 25, f"page has {len(parser.rows)} case rows, expected 25")
    report.check(parser.script_tags == 0, "page contains a script tag; the page should be static and dependency-free")
    report.check(parser.video_count == 1, f"page should embed one video, found {parser.video_count}")
    for link in parser.link_tags:
        rel = (link.get("rel") or "").lower()
        href = link.get("href") or ""
        report.check(rel == "icon", f"page has a non-icon <link> ({rel}); avoid external stylesheets/preloads")
        report.check(not re.match(r"^[a-z]+:", href, re.I), f"page's icon link is not local: {href}")
    for tag, src in parser.srcs:
        report.check(not re.match(r"^(https?:)?//", src, re.I), f"external asset dependency in <{tag} src>: {src}")
        report.check(not src.startswith("data:"), f"inline data asset found in <{tag} src> (unexpected)")
    report.check('<video controls preload="metadata" playsinline poster="assets/aegis/attack-range/poster.png"' in page, "video element does not embed the poster")
    report.check('src="assets/aegis/attack-range/aegis-attack-range-25.mp4"' in page or 'src="assets/aegis/attack-range/aegis-attack-range-25.mp4"' in page, "video element does not point at the MP4")

    # Real counts on the page.
    for needle in (
        f"{summary['rejected']}/{summary['cases_total']} tamper cases rejected",
        f"{summary['checks_exercised']} / {summary['checks_total']}",
        f"{summary['accepted']} accepted",
        "valid=true",
        "56.4s" if abs((json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))["video"]["duration_seconds"]) - 56.4) < 0.05 else f"{json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))['video']['duration_seconds']}s",
        "1920×1080",
        "H.264",
    ):
        report.check(needle in page, f"page is missing real count/fact: {needle}")
    video_meta = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["video"]
    report.check(f"{video_meta['width']}×{video_meta['height']}" in page, "page does not state the video resolution")
    report.check(f"{video_meta['size_bytes'] / (1024 * 1024):.2f} MB" in page, "page does not state the video size in MB")
    report.check(str(data["generated_at_utc"]) in page, "page does not state the run timestamp")
    report.check(str(data["commit"]["commit"]) in page, "page does not state the full commit hash")
    report.check(str(data["verifier"]["qat_sha256"]) in page, "page does not state the verifier binary hash")
    report.check(str(sha256_file(RESULTS_PATH)) in page, "page does not state the results sha256")

    # Each case row: title, attack changes, rejection, and all failed check ids.
    rows_by_id = {}
    for row in parser.rows:
        match = re.search(r"^(\d{2})", row.strip())
        if match:
            rows_by_id[int(match.group(1))] = row
    report.check(sorted(rows_by_id) == list(range(1, 26)), "case row numbers on the page are not 1..25")
    for case in cases:
        row = rows_by_id.get(case["index"], "")
        report.check(case["title"] in row, f"page row {case['index']:02d} lacks its title")
        report.check(case["id"] in row, f"page row {case['index']:02d} lacks its case id")
        report.check("REJECTED" in row, f"page row {case['index']:02d} lacks the rejected verdict")
        report.check(f"exit {case['verifier']['exit_code']}" in row, f"page row {case['index']:02d} lacks the verifier exit code")
        for check_id in case["verifier"]["failed_checks"]:
            report.check(check_id in row, f"page row {case['index']:02d} lacks failed check {check_id}")
        for change in case["changes"]:
            report.check(change in row, f"page row {case['index']:02d} lacks its mutation text: {change}")
        report.check(f"id=\"case-{case['index']:02d}\"" in page, f"page lacks anchor case-{case['index']:02d}")

    # Challenge content required by the brief.
    for needle in (
        "Red-team challenge",
        "No bounty is promised",
        "Never test third-party systems",
        "Authorized fixtures only",
        "What counts as a finding",
        "issue form",
        "security/advisories/new",
        "No email needed",
        "no email is needed",
        "synthetic",
        "SECURITY.md",
    ):
        report.check(needle.lower() in page.lower(), f"challenge section is missing required statement/link: {needle}")

    # Scope / honesty language.
    for needle in (
        "not an OS sandbox escape test",
        "not an external audit",
        "not evidence that no bypass exists",
        "self-consistent",
        "not a signed proof yet",
        "Self-measurement",
    ):
        report.check(needle.lower() in page.lower(), f"page is missing scope/honesty statement: {needle}")
    lowered = page.lower()
    for forbidden in FORBIDDEN_CLAIMS:
        report.check(forbidden not in lowered, f"page contains forbidden/overreaching term: {forbidden}")
    report.check("cdn." not in lowered and "googleapis" not in lowered and "fonts." not in lowered, "page references a CDN/font host")
    report.check("c:\\users" not in lowered and "file:///" not in lowered, "page contains a local absolute path or file URL")
    report.check("best " not in lowered, "page contains a superlative 'best ...'")

    # Local links and assets resolve; internal anchors exist. GitHub Pages
    # serves docs/ as the content root, so no href/src may point outside docs/
    # with a relative path. Out-of-docs targets must be absolute GitHub URLs on
    # canonical main and must resolve to a real file/directory in this checkout.
    canonical_repo = "https://github.com/Yousofalali/qat"
    canonical_branch = "main"
    repo_url_re = re.compile(
        rf"^{re.escape(canonical_repo)}/(blob|tree)/{re.escape(canonical_branch)}/(.+)$"
    )
    docs_root = docs_dir.resolve()
    missing: list[str] = []
    bad_anchors: list[str] = []
    external_links: list[str] = []
    external_assets: list[str] = []
    outside_docs: list[str] = []
    counts = {
        "href_total": len(parser.hrefs),
        "src_total": len(parser.srcs),
        "page_anchors": 0,
        "local_hrefs": 0,
        "repo_absolute": 0,
        "repo_verified": 0,
        "canonical_github": 0,
        "other_external": 0,
        "local_assets": 0,
        "external_assets": 0,
        "out_of_docs_relative": 0,
    }
    for href in parser.hrefs:
        href = href.strip()
        if not href:
            continue
        if href.startswith("#"):
            counts["page_anchors"] += 1
            if href[1:] and href[1:] not in parser.ids:
                bad_anchors.append(href)
            continue
        if href.startswith("../"):
            counts["out_of_docs_relative"] += 1
        if re.match(r"^(https?:|mailto:|tel:|data:|javascript:)", href, re.I):
            external_links.append(href)
            repo_match = repo_url_re.match(href)
            if repo_match:
                counts["repo_absolute"] += 1
                rel = repo_match.group(2).split("#", 1)[0].split("?", 1)[0]
                target = REPO_ROOT / rel
                if target.exists():
                    counts["repo_verified"] += 1
                else:
                    missing.append(f"repository path: {href}")
            elif href.startswith(canonical_repo):
                counts["canonical_github"] += 1
            else:
                counts["other_external"] += 1
            continue
        counts["local_hrefs"] += 1
        target, _, fragment = href.partition("#")
        file_path = (docs_dir / target).resolve()
        if not file_path.is_relative_to(docs_root):
            outside_docs.append(href)
        elif not file_path.exists():
            missing.append(href)
        elif fragment and file_path.suffix.lower() in (".html", ".htm"):
            target_text = file_path.read_text(encoding="utf-8", errors="replace")
            if f'id="{fragment}"' not in target_text:
                bad_anchors.append(href)
    for href in parser.srcs:
        src = href[1]
        if src.startswith("../"):
            counts["out_of_docs_relative"] += 1
        if re.match(r"^(https?:|//)", src, re.I):
            external_assets.append(src)
            counts["external_assets"] += 1
            continue
        counts["local_assets"] += 1
        file_path = (docs_dir / src).resolve()
        if not file_path.is_relative_to(docs_root):
            outside_docs.append(src)
        elif not file_path.exists():
            missing.append(src)
    report.check(not missing, f"page has unresolved local links/assets: {sorted(set(missing))}")
    report.check(not bad_anchors, f"page has broken internal anchors: {sorted(set(bad_anchors))}")
    report.check(not outside_docs, f"page has relative links that leave docs/ (they will 404 on GitHub Pages): {sorted(set(outside_docs))}")
    report.check(counts["out_of_docs_relative"] == 0, f"page still has {counts['out_of_docs_relative']} out-of-docs relative href/src values")
    report.check(not external_assets, f"page has external asset dependencies: {external_assets}")
    report.check(counts["other_external"] == 0, f"page has unexpected external links: {sorted(set(external_links))}")
    report.check(counts["repo_absolute"] == counts["repo_verified"], "not every canonical-main repository link resolves to a repository path")
    for required in (
        "aegis.html",
        "aegis-overview.html",
        "whitepaper.html",
        "assets/aegis/attack-range/aegis-attack-range-25.mp4",
        "assets/aegis/attack-range/poster.png",
        "assets/aegis/attack-range/aegis-attack-range-25.gif",
        f"{canonical_repo}/blob/{canonical_branch}/README.md",
        f"{canonical_repo}/blob/{canonical_branch}/SECURITY.md",
        f"{canonical_repo}/blob/{canonical_branch}/labs/aegis-attack-range/README.md",
        f"{canonical_repo}/blob/{canonical_branch}/labs/aegis-attack-range/results/attack-range-25.json",
        f"{canonical_repo}/blob/{canonical_branch}/labs/aegis-attack-range/results/video-manifest.json",
    ):
        report.check(required in parser.hrefs or required in [src for _, src in parser.srcs], f"page is missing required link/asset: {required}")
    report.check("https://github.com/Yousofalali/qat/issues/new?template=red-team-bypass.yml" in parser.hrefs, "page is missing the red-team issue form link")
    report.check("https://github.com/Yousofalali/qat/security/advisories/new" in parser.hrefs, "page is missing the private advisory link")
    report.link_counts = counts

    if ffprobe:
        try:
            probed = probe(ffprobe, VIDEO_PATH)
            report.check(f"{probed['width']}×{probed['height']}" in page, "page resolution does not match the ffprobe video")
            report.check(probed["codec_name"] == "h264" and "H.264" in page, "page codec does not match the ffprobe video")
        except Exception as error:  # noqa: BLE001
            report.check(False, f"could not cross-check the page against ffprobe: {error}")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    parser = argparse.ArgumentParser(description="Validate the AEGIS Attack Range outputs.")
    parser.add_argument("--ffprobe", default=None, help="Path to ffprobe (default: FFPROBE env, known path, or PATH).")
    args = parser.parse_args()

    report = Report()
    data, cases_by_id = check_results(report)
    if data:
        check_markdown(report, data, cases_by_id)
        ffprobe = find_ffprobe(args.ffprobe)
        check_video(report, data, ffprobe)
        check_page(report, data, ffprobe)

    print("AEGIS ATTACK RANGE · validate outputs")
    print(f"  checks passed : {report.passed}")
    print(f"  warnings      : {len(report.warnings)}")
    for warning in report.warnings:
        print(f"    WARN  {warning}")
    print(f"  failures      : {len(report.failures)}")
    for failure in report.failures:
        print(f"    FAIL  {failure}")
    if report.link_counts:
        c = report.link_counts
        print(
            "  page hrefs    : "
            f"{c['href_total']} total = {c['local_hrefs']} local docs links + {c['page_anchors']} in-page anchors + "
            f"{c['repo_absolute']} canonical-main repository links ({c['repo_verified']} paths verified) + "
            f"{c['canonical_github']} canonical GitHub links + {c['other_external']} other; "
            f"srcs: {c['local_assets']} local assets, {c['external_assets']} external; "
            f"out-of-docs relative href/src: {c['out_of_docs_relative']}"
        )
    if report.failures:
        print("")
        print("VALIDATION FAILED")
        return 1
    print("")
    print("VALIDATION PASSED: 25/25 rejected, control accepted, 25 case files, page links/counts, video facts, no forbidden claims.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
