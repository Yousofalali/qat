#!/usr/bin/env python3
"""Build docs/aegis-attack-range.html from the real attack-range results.

Stdlib only. The page is a standalone, no-CDN, dark ink/gold/cyan companion to
docs/aegis-overview.html and docs/whitepaper.html. Every number and every case
row on the page is read from:

  labs/aegis-attack-range/results/attack-range-25.json
  labs/aegis-attack-range/results/video-manifest.json

The prose is authored here; the counts, matrix, coverage, video facts, run
record and hashes are generated. If the results are not a passing 25/25 run,
or if the video manifest does not match the results file, the builder refuses
to write a page.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import sys
from pathlib import Path


SCHEMA = "qat-aegis-attack-range/1"
LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LAB_DIR.parents[1]
RESULTS_PATH = LAB_DIR / "results" / "attack-range-25.json"
MANIFEST_PATH = LAB_DIR / "results" / "video-manifest.json"
OUT_PATH = REPO_ROOT / "docs" / "aegis-attack-range.html"


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mb(size_bytes: float) -> str:
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def num(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".rstrip("0").rstrip(".")


def case_anchor(case: dict) -> str:
    return f"case-{case['index']:02d}"


def render_matrix(cases: list[dict]) -> str:
    groups = [
        ("A", "Receipt, policy, effect & execution forgeries", 1, 8),
        ("B", "Trees, roots, commit & confinement", 9, 14),
        ("C", "Ledger, signatures, keys & anchors", 15, 22),
        ("D", "Schema, full reseal & composition", 23, 25),
    ]
    chunks: list[str] = []
    for letter, label, start, end in groups:
        chunks.append(
            f'<tr class="group"><td colspan="5"><span>{letter} · {e(label)} — cases '
            f"{start:02d}–{end:02d}</span></td></tr>"
        )
        for case in cases:
            if not start <= case["index"] <= end:
                continue
            verifier = case["verifier"]
            failed = verifier["failed_checks"]
            passed = len(verifier.get("passed_checks") or [])
            total = len(verifier.get("checks") or [])
            changes = "".join(f"<li>{e(change)}</li>" for change in case["changes"])
            chips = "".join(f'<span class="checkchip">{e(check)}</span>' for check in failed)
            bundle_name = Path(case["bundle"]["path"]).name
            chunks.append(
                f"""<tr id="{case_anchor(case)}">
  <td class="cnum">{case["index"]:02d}</td>
  <td>
    <div class="case-name">{e(case["title"])}</div>
    <div class="case-meta"><code>{e(case["id"])}</code><br />{e(case["layer"])} · from <code>{e(case["source"])}</code></div>
  </td>
  <td>
    <p class="attack-text">{e(case["attack"])}</p>
    <ul class="changes">{changes}</ul>
    <div class="source">mutated copy: <code>{e(bundle_name)}</code></div>
  </td>
  <td>
    <span class="status-pill rejected">REJECTED</span>
    <div class="vmeta">exit {e(verifier["exit_code"])} · valid={e(str(verifier["valid"]).lower())}<br />{len(failed)} of {total} checks failed<br />{passed} passed</div>
  </td>
  <td><div class="checkchips">{chips}</div></td>
</tr>"""
            )
    return "\n".join(chunks)


def render_coverage(results: dict) -> str:
    cases = results["cases"]
    by_id = {case["id"]: case for case in cases}
    coverage = results["summary"]["failed_check_coverage"]
    rows: list[str] = []
    for check_id, item in coverage.items():
        count = item["count"]
        width = round(100 * count / len(cases))
        links = " ".join(
            f'<a class="caselink" href="#{case_anchor(by_id[case_id])}" title="{e(case_id)}">'
            f'{by_id[case_id]["index"]:02d}</a>'
            for case_id in item["cases"]
        )
        rows.append(
            f"""<tr>
  <td class="check"><code>{e(check_id)}</code></td>
  <td><div class="cov-count">{count}</div><div class="cov-bar"><i style="width:{width}%"></i></div></td>
  <td>{links}</td>
</tr>"""
        )
    return "\n".join(rows)


def render_supplementary(items: list[dict]) -> str:
    rows: list[str] = []
    for item in items:
        outcome = "PASS" if item.get("ok") else "FAIL"
        rows.append(
            f"""<tr>
  <td><b>{e(item["label"])}</b></td>
  <td><code class="cmd">{e(item["command"])}</code></td>
  <td><div>{e(item["observed"])}</div><div class="tiny">expected: {e(item["expected"])}</div></td>
  <td><span class="status-pill{"" if item.get("ok") else " bad"}">{outcome}</span></td>
</tr>"""
        )
    return "\n".join(rows)


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    cases: list[dict] = results["cases"]
    summary = results["summary"]
    supplementary = results["supplementary"]

    if results.get("schema") != SCHEMA:
        raise SystemExit(f"unexpected results schema: {results.get('schema')!r}")
    if len(cases) != 25 or summary.get("cases_total") != 25:
        raise SystemExit("refusing to build page: results are not a 25-case run")
    if summary.get("rejected") != 25 or summary.get("accepted") != 0:
        raise SystemExit("refusing to build page: results are not 25/25 rejected with 0 accepted")
    if summary.get("control_valid") is not True:
        raise SystemExit("refusing to build page: the allowed control was not accepted")
    if not summary.get("all_checks_exercised"):
        raise SystemExit("refusing to build page: not all verifier checks were exercised")
    if not any(case["verifier"].get("valid") is False for case in cases):
        raise SystemExit("refusing to build page: cases do not carry verifier valid=false")

    results_sha = sha256_file(RESULTS_PATH)
    if manifest.get("source_results_sha256") != results_sha:
        raise SystemExit(
            "refusing to build page: video-manifest.json was built from a different results file; "
            "rebuild the video first"
        )
    if manifest.get("case_cards") != 25 or manifest.get("scenes_total") != 27:
        raise SystemExit("refusing to build page: unexpected video scene counts")

    video = manifest["video"]
    poster = manifest["poster"]
    gif = manifest.get("gif")
    if video.get("codec_name") != "h264" or video.get("width") != 1920 or video.get("height") != 1080:
        raise SystemExit("refusing to build page: video is not H.264 1920x1080")
    if video.get("duration_seconds", 999) > 60:
        raise SystemExit("refusing to build page: video exceeds 60 seconds")
    if gif and gif.get("size_bytes", 0) > 8 * 1024 * 1024:
        raise SystemExit("refusing to build page: GIF exceeds the 8 MB budget")
    for asset in (video["path"], poster["path"], gif["path"] if gif else None):
        if asset and not (REPO_ROOT / asset).exists():
            raise SystemExit(f"refusing to build page: asset missing: {asset}")

    rejected = summary["rejected"]
    total = summary["cases_total"]
    accepted = summary["accepted"]
    checks_exercised = summary["checks_exercised"]
    checks_total = summary["checks_total"]
    one_check = [case for case in cases if len(case["verifier"]["failed_checks"]) == 1]
    one_check_count = len(one_check)
    supplementary_ok = sum(1 for item in supplementary if item.get("ok"))
    supplementary_total = len(supplementary)
    compose_items = [item for item in supplementary if str(item.get("label", "")).startswith("compose:")]
    verify_items = [item for item in supplementary if not str(item.get("label", "")).startswith("compose:")]
    compose_refusals = len(
        [
            item
            for item in compose_items
            if item.get("ok") and "allowed + blocked" not in str(item.get("label", ""))
        ]
    )
    commit = results["commit"]["commit"]
    commit_short = commit[:12] if commit != "unknown" else "unknown"
    branch = results["commit"].get("branch") or "unknown"
    generated = results["generated_at_utc"]
    generated_date = generated[:10]
    qat_binary = results["verifier"]["qat_binary"]
    qat_sha = results["verifier"]["qat_sha256"]
    environment = results["environment"]
    video_duration = num(video["duration_seconds"])
    video_fps = (video.get("avg_frame_rate") or "30/1").split("/")[0]
    video_frames = video.get("nb_read_frames") or video.get("nb_frames")
    gif_duration = num(gif["duration_seconds"]) if gif else "—"
    gif_size = mb(gif["size_bytes"]) if gif else "—"
    gif_size_bytes = gif["size_bytes"] if gif else 0
    case_grid = "".join(
        f'<span><i></i>{case["index"]:02d}</span>' for case in cases
    )
    matrix_rows = render_matrix(cases)
    coverage_rows = render_coverage(results)
    compose_rows = render_supplementary(compose_items)
    verify_rows = render_supplementary(verify_items)
    one_check_links = ", ".join(
        f'<a href="#{case_anchor(case)}">{case["index"]:02d}</a> <code>{e(case["id"])}</code>'
        for case in one_check
    )

    fork_repo = "https://github.com/gptdiamondsridge-gif/qat"
    fork_branch = "feat/aegis-omega"
    branch_url = f"{fork_repo}/tree/{fork_branch}/labs/aegis-attack-range"
    issue_form = "https://github.com/Yousofalali/qat/issues/new?template=red-team-bypass.yml"
    pulls_url = "https://github.com/Yousofalali/qat/pulls"
    advisory_url = "https://github.com/Yousofalali/qat/security/advisories/new"
    security_url = f"{fork_repo}/blob/{fork_branch}/SECURITY.md"
    hall_url = f"{fork_repo}/blob/{fork_branch}/docs/HALL_OF_PROOF.md"
    docs_base = "https://gptdiamondsridge-gif.github.io/qat"

    CSS = r"""
:root{
  --bg:#04090e;--bg2:#07131b;--panel:rgba(10,25,34,.74);--line:rgba(120,170,180,.18);
  --gold:#e9c178;--cyan:#74d9d2;--ink:#f0ebde;--muted:#a9b9bf;--faint:#738890;
  --red:#f08f7c;--green:#8ff0bf;
  --display:Georgia,"Times New Roman",serif;--sans:"Segoe UI",system-ui,-apple-system,sans-serif;
  --mono:Consolas,"Cascadia Mono",ui-monospace,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;color:var(--ink);background:
  radial-gradient(1100px 620px at 82% -8%,rgba(116,217,210,.13),transparent 62%),
  radial-gradient(900px 520px at 8% 18%,rgba(233,193,120,.08),transparent 64%),var(--bg);
  font:16px/1.68 var(--sans);-webkit-font-smoothing:antialiased}
a{color:var(--cyan);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:1180px;margin:0 auto;padding:0 24px}
.mono{font-family:var(--mono)}
code{font-family:var(--mono);font-size:.9em}
.kicker{font:11px/1.4 var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--gold)}
header{position:sticky;top:0;z-index:20;backdrop-filter:blur(14px);background:rgba(4,9,14,.86);border-bottom:1px solid var(--line)}
.bar{display:flex;align-items:center;justify-content:space-between;gap:20px;min-height:68px}
.brand{display:flex;align-items:center;gap:12px;color:var(--ink);text-decoration:none;flex:none}
.brand img{width:32px;height:32px;border-radius:8px;display:block}
.brand b{font:700 21px/1 var(--display);letter-spacing:.06em;display:block}
.brand span{color:var(--faint);font:9px/1.3 var(--mono);letter-spacing:.15em;text-transform:uppercase;display:block;margin-top:4px}
nav{display:flex;flex-wrap:wrap;align-items:center;gap:6px 15px;font:12px/1.4 var(--mono);letter-spacing:.04em}
nav a{color:var(--muted)}
nav a:hover{color:var(--ink);text-decoration:none}
.cta{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 15px;border-radius:999px;border:1px solid rgba(116,217,210,.42);color:var(--ink);font:12px/1 var(--mono);letter-spacing:.04em;background:rgba(116,217,210,.08)}
.cta:hover{border-color:rgba(233,193,120,.65);text-decoration:none}
.cta.ghost{border-color:var(--line);background:transparent}
.cta.gold{border-color:rgba(233,193,120,.5);background:rgba(233,193,120,.08);color:#f7e7c8}
.hero{padding:62px 0 34px;display:grid;grid-template-columns:1.13fr .87fr;gap:44px;align-items:center}
.hero h1{font:400 clamp(40px,5.1vw,68px)/1.02 var(--display);letter-spacing:-.025em;margin:18px 0 20px;color:#fff7ec}
.hero h1 em{color:var(--cyan);font-style:italic}
.hero .lede{font-size:18px;line-height:1.66;color:var(--muted);max-width:670px;margin:0}
.hero .lede strong{color:var(--ink);font-weight:500}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:26px}
.chips{display:flex;flex-wrap:wrap;gap:8px;list-style:none;margin:22px 0 0;padding:0}
.chips li{padding:8px 12px;border-radius:999px;border:1px solid var(--line);font:11px/1 var(--mono);letter-spacing:.05em;color:var(--muted);background:rgba(7,19,27,.5)}
.chips li.ok{color:#b9f7d9;border-color:rgba(127,227,176,.38);background:rgba(127,227,176,.07)}
.chips li.gold{color:var(--gold);border-color:rgba(233,193,120,.32)}
.scorecard{border:1px solid var(--line);border-radius:26px;padding:30px 34px 28px;background:
  radial-gradient(620px 360px at 82% 0%,rgba(127,227,176,.14),transparent 64%),rgba(8,22,28,.78);
  box-shadow:0 34px 80px rgba(0,0,0,.35);position:relative;overflow:hidden}
.scorecard .big{font:400 132px/.9 var(--display);letter-spacing:-.04em;margin:10px 0 4px;color:#f4f0e4}
.scorecard .big i{font-style:normal;color:var(--gold);font-size:90px;padding:0 6px;vertical-align:10px}
.scorecard .big b{color:var(--green);font-weight:400}
.scorecard .cap{font:italic 22px/1.25 var(--display);color:var(--cyan);margin-bottom:16px}
.scorecard .rows{border-top:1px solid var(--line)}
.scorecard .rows>div{display:flex;justify-content:space-between;gap:16px;padding:10px 0;border-bottom:1px solid rgba(120,170,180,.09);font:12px/1.45 var(--mono)}
.scorecard .rows span{color:var(--faint);letter-spacing:.04em}
.scorecard .rows b{color:var(--ink);font-weight:500;text-align:right}
.casegrid{display:grid;grid-template-columns:repeat(5,1fr);gap:6px;margin-top:18px}
.casegrid span{display:flex;align-items:center;justify-content:center;gap:5px;height:28px;border:1px solid rgba(127,227,176,.24);border-radius:6px;background:rgba(127,227,176,.05);color:#a9f5cc;font:10px/1 var(--mono)}
.casegrid i{width:4px;height:4px;border-radius:50%;background:var(--green);box-shadow:0 0 6px rgba(127,227,176,.6)}
.proofbar{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;border:1px solid var(--line);border-radius:18px;overflow:hidden;background:var(--line);margin:6px 0 0}
.proofbar>div{padding:20px 22px;background:rgba(7,19,27,.86)}
.proofbar b{display:block;font:400 34px/1 var(--display);color:var(--ink)}
.proofbar span{display:block;margin-top:8px;font-size:13px;line-height:1.52;color:var(--muted)}
section{padding:52px 0;border-top:1px solid var(--line);scroll-margin-top:78px}
.sec-head{display:grid;grid-template-columns:1.05fr .95fr;gap:40px;align-items:end;margin-bottom:26px}
.sec-head h2{font:400 clamp(30px,3.5vw,46px)/1.08 var(--display);letter-spacing:-.02em;margin:10px 0 0}
.sec-head p{margin:0;color:var(--muted);font-size:15.5px;line-height:1.68}
.sec-head p a{white-space:nowrap}
.card{border:1px solid var(--line);border-radius:18px;padding:22px 24px;background:linear-gradient(180deg,rgba(10,25,34,.78),rgba(7,19,27,.58))}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.card h3{font:400 24px/1.2 var(--display);margin:8px 0 10px;color:#fff7ec}
.card p{margin:0;color:var(--muted);font-size:14.5px;line-height:1.66}
.card .n{font:10px/1.3 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--gold)}
.callout{border-left:2px solid var(--gold);padding:6px 0 6px 20px;margin:22px 0 0;color:var(--muted);font:italic 19px/1.55 var(--display)}
.callout strong{color:var(--ink);font-style:normal;font-weight:400}
.note{font:12px/1.62 var(--mono);color:var(--faint);letter-spacing:.01em}
.video-card{border:1px solid var(--line);border-radius:22px;overflow:hidden;background:#02070b;box-shadow:0 30px 80px rgba(0,0,0,.4)}
.video-card video{display:block;width:100%;height:auto;aspect-ratio:16/9;background:#02070b}
.video-meta{display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;justify-content:space-between;padding:14px 18px;border-top:1px solid var(--line);background:rgba(7,19,27,.8);font:12px/1.5 var(--mono);color:var(--muted)}
.video-meta a{margin-left:14px}
.deliverables{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:16px}
.dl{border:1px solid var(--line);border-radius:16px;padding:16px 18px;background:rgba(7,19,27,.6);display:flex;flex-direction:column;gap:8px;min-width:0}
.dl b{font:400 21px/1.2 var(--display);color:var(--ink)}
.dl span{font:11px/1.55 var(--mono);color:var(--muted);letter-spacing:.02em}
.dl a{font:11px/1.4 var(--mono)}
.dl img{display:block;width:100%;height:auto;border-radius:10px;border:1px solid var(--line);margin-top:2px}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:18px;background:rgba(7,19,27,.52)}
table.matrix{width:100%;border-collapse:collapse;min-width:1060px}
table.matrix th{position:sticky;top:0;background:rgba(7,19,27,.97);z-index:1;text-align:left;font:10px/1.4 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--faint);padding:14px;border-bottom:1px solid var(--line)}
table.matrix td{padding:14px;vertical-align:top;border-bottom:1px solid rgba(120,170,180,.1);font-size:13.5px;line-height:1.55}
table.matrix tr:target{background:rgba(233,193,120,.055);box-shadow:inset 2px 0 0 var(--gold)}
table.matrix tr.group td{background:rgba(10,25,34,.82);padding:10px 14px;border-top:1px solid var(--line)}
table.matrix tr.group span{font:10px/1.4 var(--mono);letter-spacing:.15em;text-transform:uppercase;color:var(--gold)}
.cnum{font:400 24px/1 var(--display);color:var(--faint);white-space:nowrap}
.case-name{font:400 18px/1.2 var(--display);color:#fff7ec;margin-bottom:6px}
.case-meta{font:10.5px/1.65 var(--mono);color:var(--faint);letter-spacing:.02em}
.case-meta code{color:var(--muted)}
.attack-text{margin:0;color:#dfe6e3}
.changes{margin:8px 0 0;padding:0;list-style:none}
.changes li{position:relative;padding-left:14px;font:11.5px/1.5 var(--mono);color:var(--muted);overflow-wrap:anywhere}
.changes li::before{content:"—";position:absolute;left:0;color:var(--red)}
.source{margin-top:7px;font:10.5px/1.5 var(--mono);color:var(--faint)}
.status-pill{display:inline-block;padding:5px 9px;border-radius:999px;border:1px solid rgba(127,227,176,.45);background:rgba(127,227,176,.09);color:#b9f7d9;font:10px/1 var(--mono);letter-spacing:.11em}
.status-pill.bad{color:#ffc2b4;border-color:rgba(240,143,124,.5);background:rgba(240,143,124,.09)}
.vmeta{margin-top:7px;font:10.5px/1.56 var(--mono);color:var(--faint)}
.checkchips{display:flex;flex-wrap:wrap;gap:6px}
.checkchip{padding:4px 8px;border:1px solid rgba(127,227,176,.3);border-radius:999px;background:rgba(127,227,176,.055);color:#bfeede;font:10.5px/1.15 var(--mono);white-space:nowrap}
.cov-table{width:100%;border-collapse:collapse}
.cov-table th{text-align:left;font:10px/1.4 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--faint);padding:12px 14px;border-bottom:1px solid var(--line)}
.cov-table td{padding:11px 14px;border-bottom:1px solid rgba(120,170,180,.1);vertical-align:middle}
.cov-table tr:last-child td{border-bottom:0}
.cov-table td.check{font:12px/1.4 var(--mono);color:#dbe8ea;white-space:nowrap}
.cov-count{font:400 27px/1 var(--display);color:var(--ink)}
.cov-bar{height:4px;border-radius:2px;background:rgba(120,170,180,.14);margin-top:6px;overflow:hidden;min-width:80px;max-width:170px}
.cov-bar i{display:block;height:100%;background:linear-gradient(90deg,var(--cyan),var(--green));border-radius:2px}
.caselink{display:inline-block;min-width:25px;text-align:center;padding:2px 5px;margin:1px 2px 1px 0;border:1px solid var(--line);border-radius:6px;font:10.5px/1.3 var(--mono);color:var(--muted);background:rgba(4,9,14,.4)}
.caselink:hover{color:var(--ink);border-color:rgba(116,217,210,.5);text-decoration:none}
.callout-block{border:1px solid rgba(233,193,120,.32);border-radius:18px;padding:22px 24px;background:rgba(233,193,120,.05);margin-top:18px}
.callout-block h3{font:400 25px/1.2 var(--display);margin:0 0 8px;color:var(--gold)}
.callout-block p{margin:0;color:var(--muted);font-size:14.5px;line-height:1.68}
.callout-block p + p{margin-top:10px}
.sup-table{width:100%;border-collapse:collapse;min-width:920px}
.sup-table th{text-align:left;font:10px/1.4 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--faint);padding:12px 14px;border-bottom:1px solid var(--line)}
.sup-table td{padding:12px 14px;border-bottom:1px solid rgba(120,170,180,.1);vertical-align:top;font-size:13px;line-height:1.55;color:var(--muted)}
.sup-table tr:last-child td{border-bottom:0}
.sup-table td:first-child{color:var(--ink)}
.sup-table code.cmd{font:10.5px/1.6 var(--mono);color:var(--muted);overflow-wrap:anywhere;word-break:break-word}
.tiny{font:10.5px/1.55 var(--mono);color:var(--faint);margin-top:5px;overflow-wrap:anywhere}
.subhead{display:flex;align-items:baseline;justify-content:space-between;gap:20px;margin:22px 0 10px}
.subhead h3{font:400 23px/1.2 var(--display);margin:0;color:#fff7ec}
.subhead span{font:10px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--faint)}
.steps{display:grid;gap:20px;margin-top:6px}
.step{display:grid;grid-template-columns:38px 1fr;gap:14px}
.step .n{width:32px;height:32px;border-radius:50%;border:1px solid rgba(233,193,120,.4);display:flex;align-items:center;justify-content:center;font:12px/1 var(--mono);color:var(--gold);background:rgba(233,193,120,.06)}
.step h3{font:400 23px/1.2 var(--display);margin:2px 0 6px;color:#fff7ec}
.step p{margin:0 0 8px;color:var(--muted);font-size:14.5px;line-height:1.65}
.code{border:1px solid var(--line);border-radius:14px;background:#02070b;padding:15px 18px;overflow-x:auto;font:12.5px/1.72 var(--mono);color:#dbe8ea;white-space:pre;margin:8px 0 0}
.code .c{color:var(--faint)}
.record{width:100%;border-collapse:collapse;margin-top:4px}
.record th{text-align:left;width:210px;font:10px/1.5 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--faint);padding:10px 14px 10px 0;border-bottom:1px solid rgba(120,170,180,.1);vertical-align:top;font-weight:400}
.record td{padding:10px 0;border-bottom:1px solid rgba(120,170,180,.1);font:12px/1.65 var(--mono);color:var(--muted);overflow-wrap:anywhere}
.record td code{color:#dbe8ea}
.record tr:last-child th,.record tr:last-child td{border-bottom:0}
.challenge-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.challenge-grid .card.wide{grid-column:1/-1}
.challenge-grid .card h3{font-size:25px}
.bullets{margin:8px 0 0;padding-left:18px;color:var(--muted);font-size:14.5px;line-height:1.66}
.bullets li{margin:6px 0}
.bullets strong{color:var(--ink);font-weight:500}
.bullets code{font-size:.86em;color:#dbe8ea}
.scope-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px 26px}
.scope-item{border-left:2px solid var(--line);padding:4px 0 4px 16px}
.scope-item h3{font:400 20px/1.25 var(--display);margin:0 0 6px;color:#fff7ec}
.scope-item p{margin:0;color:var(--muted);font-size:14px;line-height:1.66}
.cta-band{display:flex;align-items:center;justify-content:space-between;gap:24px;border:1px solid var(--line);border-radius:22px;padding:26px 30px;margin:6px 0 0;background:
  radial-gradient(700px 300px at 85% 0%,rgba(233,193,120,.1),transparent 65%),rgba(8,22,28,.72)}
.cta-band h2{font:400 32px/1.12 var(--display);margin:0 0 8px}
.cta-band p{margin:0;color:var(--muted);font-size:14.5px}
.cta-band .actions{margin:0;flex:none}
footer{border-top:1px solid var(--line);padding:34px 0 46px;color:var(--faint);font:12px/1.8 var(--mono)}
.foot-grid{display:flex;justify-content:space-between;gap:26px;flex-wrap:wrap}
footer a{color:var(--muted)}
.skip{position:absolute;left:-9999px;top:0;background:var(--gold);color:#04090e;padding:10px 14px;z-index:100}
.skip:focus{left:12px;top:12px}
@media(max-width:980px){
  .hero,.sec-head,.grid2,.grid3,.challenge-grid,.scope-grid,.deliverables{grid-template-columns:1fr}
  .proofbar{grid-template-columns:1fr 1fr}
  .hero{padding-top:42px}
  .bar{flex-wrap:wrap;padding:12px 0}
  nav{order:3;width:100%}
  .cta-band{flex-direction:column;align-items:flex-start}
  .scorecard .big{font-size:108px}
  .record th{width:150px}
}
@media(max-width:560px){
  .proofbar{grid-template-columns:1fr}
  .wrap{padding:0 18px}
  .hero .lede{font-size:17px}
  .record th{display:block;width:auto;padding-bottom:0;border-bottom:0}
  .record td{display:block;padding-top:2px}
}
"""

    HTML = f"""<!doctype html>
<!-- claims:ignore:start -->
<!--
  Claims-scanner note — NOT QAT Bench register claims.

  Every figure on this page (25/25, 14/14, 56.4s, 1920×1080, 29s, 25 cases, 6 single-check
  catches, and the rest) is a self-measurement read from the linked results JSON and video
  manifest under labs/aegis-attack-range/. This page is not part of the QAT Bench claim
  register and makes no QAT Bench score claim. The page is wrapped in claims:ignore markers
  so the site claims scanner does not treat those measured figures as benchmark claims.
  Verify with:  python -m qat_bench claims check
-->
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>QAT Aegis Attack Range — 25/25 tamper cases rejected (local verifier, self-measurement)</title>
<meta name="description" content="A reproducible adversarial lab for the QAT Aegis evidence bundle: 25 distinct tamper, forgery and replay cases against the real local verifier, 25 rejected, control accepted. Split-screen proof video, full case matrix, composition findings and a bounded red-team challenge." />
<meta name="color-scheme" content="dark" />
<meta name="theme-color" content="#04090e" />
<meta property="og:type" content="article" />
<meta property="og:site_name" content="QAT" />
<meta property="og:title" content="QAT Aegis Attack Range — 25/25 tamper cases rejected" />
<meta property="og:description" content="25 ways to lie to a receipt. 25 times the local verifier said no. A reproducible evidence-layer tamper range, a split-screen proof video and a bounded red-team challenge." />
<meta property="og:image" content="{docs_base}/assets/aegis/attack-range/poster.png" />
<meta property="og:image:width" content="1920" />
<meta property="og:image:height" content="1080" />
<meta property="og:image:alt" content="QAT Aegis Attack Range poster: 25 ways to lie to a receipt, 25 tamper cases rejected." />
<meta property="og:url" content="{docs_base}/aegis-attack-range.html" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="QAT Aegis Attack Range — 25/25 tamper cases rejected" />
<meta name="twitter:description" content="A reproducible evidence-layer tamper range, split-screen proof video and bounded red-team challenge. Self-measurement, not an external audit." />
<meta name="twitter:image" content="{docs_base}/assets/aegis/attack-range/poster.png" />
<link rel="icon" href="assets/brand/favicon-32.png" type="image/png" />
<style>{CSS}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header>
  <div class="wrap bar">
    <a class="brand" href="index.html" aria-label="QAT home">
      <img src="assets/brand/logo-mark-512.png" alt="" />
      <span><b>QAT</b><span>AEGIS · ATTACK RANGE</span></span>
    </a>
    <nav aria-label="Primary">
      <a href="#thesis">Thesis</a>
      <a href="#proof">Video</a>
      <a href="#matrix">25-case matrix</a>
      <a href="#defense">What held</a>
      <a href="#compose">Composition</a>
      <a href="#challenge">Red-team challenge</a>
      <a href="#reproduce">Reproduce</a>
      <a href="#scope">Scope</a>
    </nav>
    <a class="cta" href="#challenge">Try to add case 26 ↗</a>
  </div>
</header>

<main id="main">
  <div class="wrap">
    <section class="hero" aria-labelledby="hero-title" style="border-top:0;padding-top:58px">
      <div>
        <p class="kicker">QAT AEGIS · ATTACK RANGE 01 · SELF-MEASUREMENT ON THE EVIDENCE LAYER</p>
        <h1 id="hero-title">25 ways to lie to a receipt.<br /><em>25 times the verifier said no.</em></h1>
        <p class="lede">We copied two signed Aegis bundles, forged <strong>25 distinct attacks</strong> on the copies, and ran the real <code>qat aegis verify --json</code> on every one. The local verifier <strong>rejected all 25</strong>. The unmutated allowed control still verifies. This page is the run record, the split-screen video, the full matrix, the composition checks, and an open invitation to try to add case 26.</p>
        <div class="actions">
          <a class="cta gold" href="#proof">Watch the {e(video_duration)}s proof ↓</a>
          <a class="cta" href="../labs/aegis-attack-range/results/attack-range-25.json">Raw results JSON ↗</a>
          <a class="cta ghost" href="#reproduce">Reproduce it</a>
          <a class="cta ghost" href="#challenge">Red-team challenge</a>
        </div>
        <ul class="chips" aria-label="Real result at a glance">
          <li class="ok">{rejected}/{total} tamper cases rejected</li>
          <li class="ok">control accepted · valid=true</li>
          <li class="gold">{accepted} accepted</li>
          <li>{checks_exercised} / {checks_total} verifier checks exercised</li>
          <li>{one_check_count} caught by a single check</li>
          <li>self-measurement only</li>
        </ul>
      </div>
      <aside class="scorecard" aria-label="Run scorecard">
        <p class="kicker" style="margin:0">LOCAL VERIFIER · REAL RUN · SELF-CONSISTENT MODE</p>
        <div class="big">{rejected}<i>/</i><b>{total}</b></div>
        <div class="cap">tamper cases rejected</div>
        <div class="rows">
          <div><span>Control · unmutated allowed bundle</span><b>valid=true · exit 0</b></div>
          <div><span>Tamper cases accepted</span><b>{accepted}</b></div>
          <div><span>Checks failed at least once</span><b>{checks_exercised} / {checks_total}</b></div>
          <div><span>Caught by exactly one check</span><b>{one_check_count} cases</b></div>
          <div><span>Supplementary signals</span><b>{supplementary_ok} / {supplementary_total} passed</b></div>
        </div>
        <div class="casegrid" aria-hidden="true">{case_grid}</div>
      </aside>
    </section>

    <div class="proofbar" aria-label="At a glance">
      <div><b>{total}</b><span>distinct tamper, forgery and replay cases built from copies of signed example bundles.</span></div>
      <div><b>{rejected}/{total}</b><span>rejected by the real verifier. The harness exits 0 only if the control verifies and every case is rejected.</span></div>
      <div><b>{checks_exercised}/{checks_total}</b><span>verifier checks failed by at least one case; {one_check_count} cases were caught by exactly one check.</span></div>
      <div><b>{accepted}</b><span>tamper cases accepted. No accepted case appears in the results or the video.</span></div>
    </div>
    <p class="note" id="measurement-note" style="margin-top:12px">Measurement note: every figure on this page — {rejected}/{total}, {checks_exercised}/{checks_total}, {e(video_duration)}s, {e(video["width"])}×{e(video["height"])}, {total} cases and the rest — is read from the linked <a href="../labs/aegis-attack-range/results/attack-range-25.json">results JSON</a> and <a href="../labs/aegis-attack-range/results/video-manifest.json">video manifest</a>. These are self-measurement figures from this recorded run, <strong>not QAT Bench register claims</strong>.</p>

    <section id="thesis" aria-labelledby="thesis-title">
      <div class="sec-head">
        <div><p class="kicker">01 · Thesis</p><h2 id="thesis-title">The evidence is only as good as the verifier's refusal.</h2></div>
        <p>An effect receipt is a claim about what changed. It becomes evidence only when a stranger can alter it and watch verification fail closed. This range is our own attempt to falsify Aegis's evidence claims: not by testing the happy path again, but by making {total} coherent forgeries across the receipt, policy, effects, trees, roots, commit state, confinement flag, signed ledger, key anchors, proof and composition inputs — then running the real local verifier on each one.</p>
      </div>
      <div class="grid2">
        <div class="card">
          <span class="n">WHAT WAS ACTUALLY RUN</span>
          <h3>Copies, a real binary, and its real JSON report.</h3>
          <p>Each case starts from a fresh copy of <code>examples/aegis-demo/allowed.aegis.json</code> or <code>blocked.aegis.json</code>. The stdlib-only harness writes the mutated bundle to <code>results/cases/</code>, invokes <code>target/debug/qat.exe aegis verify --json &lt;bundle&gt;</code>, and records the exit code, <code>valid</code> flag, failed check ids and per-check details exactly as returned. The unmutated allowed control must verify before any rejection counts. The harness also asserts that each case fails the checks its label documents.</p>
        </div>
        <div class="card">
          <span class="n">WHAT THE RUN SAYS</span>
          <h3>{rejected} of {total} rejected. Control accepted. {accepted} accepted.</h3>
          <p>All {total} tamper cases were rejected with verifier exit code 1 and <code>valid=false</code>; all {checks_total} verifier checks failed at least once. The allowed control verified with <code>valid=true</code> and exit 0. The blocked baseline also verifies as evidence while faithfully recording a <code>block</code> verdict — the verifier checks integrity, not whether an action was desirable. Five supplementary signals passed, including the published tampered sample, a wrong pinned key and composition refusing forged inputs.</p>
        </div>
      </div>
      <p class="callout"><strong>Read this first:</strong> this tests the evidence layer, not every OS sandbox escape. It is self-measurement on one local build by the project that wrote the verifier — not an external audit, not a certification, and not evidence that no bypass exists.</p>
    </section>

    <section id="proof" aria-labelledby="proof-title">
      <div class="sec-head">
        <div><p class="kicker">02 · Split-screen proof video</p><h2 id="proof-title">Left: the lie. Right: the refusal.</h2></div>
        <p>One title card, exactly {total} case cards and a final score. Every card is generated from <code>results/attack-range-25.json</code>: the left half is the attack mutation; the right half is the verifier's actual exit code, <code>valid</code> flag and failed check ids. Nothing on screen was typed by hand. The video is a recording of one run, not a formal proof.</p>
      </div>
      <div class="video-card">
        <video controls preload="metadata" playsinline poster="assets/aegis/attack-range/poster.png" width="1920" height="1080" aria-label="Split-screen proof video: 25 attack cards on the left and real verifier rejections on the right.">
          <source src="assets/aegis/attack-range/aegis-attack-range-25.mp4" type="video/mp4" />
          Your browser cannot play the embedded MP4. <a href="assets/aegis/attack-range/aegis-attack-range-25.mp4">Open the video file</a> or <a href="assets/aegis/attack-range/aegis-attack-range-25.gif">view the GIF</a>.
        </video>
        <div class="video-meta">
          <span>MP4 · H.264 · {e(video["width"])}×{e(video["height"])} · {e(video_fps)} fps · {e(video_duration)}s · {mb(video["size_bytes"])} · {e(video_frames)} frames · 27 scenes (1 title + {total} case cards + 1 final)</span>
          <span><a href="assets/aegis/attack-range/aegis-attack-range-25.mp4">Open MP4</a><a href="../labs/aegis-attack-range/results/video-manifest.json">Video manifest</a><a href="../labs/aegis-attack-range/build_video.mjs">Rebuild script</a></span>
        </div>
      </div>
      <div class="deliverables">
        <div class="dl">
          <b>Split-screen video</b>
          <span>H.264 · 1920×1080 · 30 fps · {e(video_duration)}s · {mb(video["size_bytes"])}. One card per case; left = attack, right = real rejection and failed checks.</span>
          <a href="assets/aegis/attack-range/aegis-attack-range-25.mp4">Open aegis-attack-range-25.mp4 ↗</a>
        </div>
        <div class="dl">
          <b>Poster frame</b>
          <span>PNG · {e(poster["width"])}×{e(poster["height"])} · {mb(poster["size_bytes"])}. Built from the same results JSON after the MP4 was measured.</span>
          <a href="assets/aegis/attack-range/poster.png"><img src="assets/aegis/attack-range/poster.png" alt="Attack range poster: 25 ways to lie to a receipt, 25 tamper cases rejected, control accepted." loading="lazy" width="1920" height="1080" /></a>
          <a href="assets/aegis/attack-range/poster.png">Open poster.png ↗</a>
        </div>
        <div class="dl">
          <b>Animated GIF</b>
          <span>{e(gif["width"]) if gif else "—"}×{e(gif["height"]) if gif else "—"} · {e(gif["fps"]) if gif else "—"} fps · {e(gif_duration)}s · {e(gif_size)}. Kept under the 8 MB budget ({e(gif_size_bytes)} bytes).</span>
          <a href="assets/aegis/attack-range/aegis-attack-range-25.gif">Open aegis-attack-range-25.gif ↗</a>
        </div>
      </div>
      <p class="note" style="margin-top:14px">Rejection on each card means the real verifier returned exit 1 and <code>valid=false</code>; the failed check ids are read from <code>checks[].ok == false</code> in its JSON report. The video builder refuses to render unless the results file shows {rejected}/{total} rejected, {accepted} accepted and a valid control.</p>
    </section>

    <section id="matrix" aria-labelledby="matrix-title">
      <div class="sec-head">
        <div><p class="kicker">03 · The 25-case matrix</p><h2 id="matrix-title">One coherent lie per case. Zero accepted.</h2></div>
        <p>The matrix below is generated from <a href="../labs/aegis-attack-range/results/attack-range-25.json">the raw results JSON</a>. Groups run from forged claims to forged proofs; the last two rebuild every recomputable commitment. “Failed checks” are the ids the verifier itself returned as <code>ok:false</code>.</p>
      </div>
      <div class="table-wrap">
        <table class="matrix" aria-label="25 adversarial cases and the verifier checks they failed">
          <thead><tr><th>#</th><th>Case</th><th>Attack mutation (adversary)</th><th>Verifier (real JSON report)</th><th>Failed checks (ok:false)</th></tr></thead>
          <tbody>
{matrix_rows}
          </tbody>
        </table>
      </div>
      <p class="note" style="margin-top:14px">All 25 runs used self-consistent mode (no <code>--public-key</code> pin). Each rejected case produced verifier exit code 1 and <code>valid=false</code>; the harness exit code was 0 because the control was accepted and the {rejected}/{total} rejection condition held. The harness also asserts every failed-check set against the documented expectation. Full commands and per-check details are in the <a href="../labs/aegis-attack-range/results/attack-range-25.json">results JSON</a> and the <a href="../labs/aegis-attack-range/results/attack-range-25.md">results markdown</a>.</p>
    </section>

    <section id="defense" aria-labelledby="defense-title">
      <div class="sec-head">
        <div><p class="kicker">04 · What held</p><h2 id="defense-title">Fourteen checks. Every one carried weight.</h2></div>
        <p>The verifier exposes {checks_total} checks. Across the {total} rejected cases, every check failed at least once. Counts below are the number of cases that failed each check, not the number of times the check ran. The numbered links open the case rows above. Six cases were caught by exactly one check — the thinnest margins in the run.</p>
      </div>
      <div class="table-wrap">
        <table class="cov-table" aria-label="Verifier check coverage">
          <thead><tr><th>Check id</th><th>Cases failed</th><th>Cases (linked to the matrix)</th></tr></thead>
          <tbody>
{coverage_rows}
          </tbody>
        </table>
      </div>
      <div class="callout-block">
        <h3>Recomputable hashes are not signatures.</h3>
        <p>Cases <a href="#case-24">24</a> and <a href="#case-25">25</a> rebuild <code>receipt.id</code>, <code>policy_hash</code>, tree roots, the effect root, commit counts and the post root so that every recomputable commitment agrees. Eleven of fourteen checks still pass. The signed effect, transaction and decision nodes reject both bundles because they were signed over the original receipt. <a href="#case-02">Case 02</a> makes the same point in miniature: it recomputes <code>receipt.id</code> and passes <code>receipt-id</code>, but the signed transaction still embeds the original blocked receipt. The Ed25519 ledger records and bundle signature are the root of trust; the recomputable commitments are how a reviewer follows the story.</p>
        <p>The thinnest catches show each layer mattering on its own: <code>ledger-key-anchor-swap</code> was caught only by <code>ledger-public-key</code>; <code>proof-splice-replay</code> only by <code>ledger-anchors</code>; a flipped record signature and a reordered replay log only by <code>proof</code>; <code>bundle-schema-forged</code> only by <code>schemas</code>.</p>
      </div>
      <div class="callout-block">
        <h3>Self-consistent is not identity.</h3>
        <p>The {total}-case denominator runs in self-consistent mode: the verifier uses the key embedded in the proof. That proves internal consistency, not whose key signed. One supplementary check re-verifies the unmutated allowed bundle with a wrong <code>--public-key</code> pin and is rejected by <code>proof</code> with <code>verification_mode: pinned</code>. Key distribution, hardware attestation and trusted time are outside this range.</p>
      </div>
      <p class="note" style="margin-top:14px">Exact single-check catches: {one_check_links}.</p>
    </section>

    <section id="compose" aria-labelledby="compose-title">
      <div class="sec-head">
        <div><p class="kicker">05 · Composition path</p><h2 id="compose-title">A forged receipt does not get counted.</h2></div>
        <p><code>qat aegis compose</code> verifies each input, aggregates only verified and committed transactions, and applies one policy to the union. We added three composition checks, recorded separately from the {total}-case count: the default control and two attempts to smuggle a forged committed transaction into the aggregate.</p>
      </div>
      <div class="subhead"><h3>Composition attempts ({len(compose_items)} real runs)</h3><span>not part of the 25-case denominator</span></div>
      <div class="table-wrap">
        <table class="sup-table" aria-label="Composition checks">
          <thead><tr><th>Signal</th><th>Command</th><th>Observed / expected</th><th>Result</th></tr></thead>
          <tbody>
{compose_rows}
          </tbody>
        </table>
      </div>
      <p class="note" style="margin-top:12px">In both forgery attempts the forged input is listed but not counted: the aggregate stays at one counted transaction, two effects and 78 bytes from the valid allowed bundle, and the composition verdict is <code>block</code> with <code>input_bundle_invalid</code>. Exit code 2 is the documented compose block exit. The composition report is a deterministic report, not a signed proof yet (<a href="COMPOSITION.md">docs/COMPOSITION.md</a>); compose verifies inputs in self-consistent mode. These rows test input refusal and counting, not every composition-policy combination.</p>

      <div class="subhead"><h3>Verify-side corroboration ({len(verify_items)} real runs)</h3><span>also recorded separately</span></div>
      <div class="table-wrap">
        <table class="sup-table" aria-label="Verify-side supplementary checks">
          <thead><tr><th>Signal</th><th>Command</th><th>Observed / expected</th><th>Result</th></tr></thead>
          <tbody>
{verify_rows}
          </tbody>
        </table>
      </div>
      <p class="note" style="margin-top:12px">The published tampered sample and the wrong-pin check are not part of the 25 mutated cases; they are independent real invocations recorded in <code>supplementary</code>. All {supplementary_ok} of {supplementary_total} supplementary signals passed. The video's final card reports the same five.</p>
    </section>

    <section id="challenge" aria-labelledby="challenge-title">
      <div class="sec-head">
        <div><p class="kicker">06 · Red-team challenge</p><h2 id="challenge-title">Try to make the verifier say yes to something false.</h2></div>
        <p>The recorded run rejected {rejected}/{total} local tamper cases. That is one reproducible result on one build, not a bounty, an SLA, or a claim that no bypass exists. If you can make the local verifier accept a bundle it should reject — or make compose count an invalid input — submit the smallest reproducible case. Public tests and live findings have different channels; both are described below.</p>
      </div>
      <div class="challenge-grid">
        <div class="card">
          <span class="n">STEP 1 · REPRODUCE FIRST</span>
          <h3>Run the recorded range before writing a new case.</h3>
          <ul class="bullets">
            <li>Use the repository revision recorded in the results (<code>{e(commit_short)}</code>, branch <code>{e(branch)}</code>). If you are on a later revision, rebuild and re-run: the result is tied to the verifier binary's SHA-256.</li>
            <li>Build the real verifier: <code>cargo build -p qat-cli --locked</code>.</li>
            <li>Run <code>python labs/aegis-attack-range/run_attack_range.py</code> from the repo root. Expect {rejected}/{total} rejected, control valid and harness exit 0.</li>
            <li>Compare your <code>results/attack-range-25.json</code> with the recorded one: case bundle SHA-256s, failed check ids, verifier binary SHA-256 and commit.</li>
            <li>Watch the video or read the <a href="../labs/aegis-attack-range/results/attack-range-25.md">results markdown</a> for the one-line-per-case story first. <a href="../labs/aegis-attack-range/README.md">Lab README</a> · <a href="../labs/aegis-attack-range/run_attack_range.py">harness</a> · <a href="../labs/aegis-attack-range/build_video.mjs">video builder</a>.</li>
          </ul>
        </div>
        <div class="card">
          <span class="n">STEP 2 · WHAT COUNTS AS A FINDING</span>
          <h3>Reproduction beats a story.</h3>
          <ul class="bullets">
            <li><strong>A verifier bypass:</strong> a mutated or synthetic bundle for which the local <code>qat aegis verify --json</code> returns <code>valid=true</code> and exit 0 while violating a documented check invariant. Include the bundle (or a deterministic recipe starting from repo fixtures), the exact command, the commit and binary SHA-256, and expected vs observed output.</li>
            <li><strong>A composition error:</strong> a <code>qat aegis compose</code> report that counts an invalid or uncommitted transaction, includes its effects, or returns a verdict that contradicts its own inputs.</li>
            <li><strong>A claim mismatch:</strong> a documented public claim contradicted by a reproducible log — with the command, output and file paths.</li>
            <li><strong>A new rejected attack:</strong> a new attack class that the verifier correctly rejects is a valid new range case and can be proposed for the matrix or <a href="{hall_url}">Hall of Proof</a>. It is not a vulnerability, but it is useful.</li>
            <li><strong>Not enough:</strong> a hypothetical without a repro; a case that needs a stolen key or compromised host outside the documented threat model; an OS sandbox, kernel or third-party target; a payload with real secrets, credentials, personal data or malware.</li>
          </ul>
        </div>
        <div class="card">
          <span class="n">STEP 3 · HOW TO SUBMIT</span>
          <h3>GitHub issue or PR. No email needed.</h3>
          <ul class="bullets">
            <li><strong>New public adversarial test / range case:</strong> open the <a href="{issue_form}">red-team bypass issue form</a> or send a <a href="{pulls_url}">pull request</a>. The form asks for the mutation, expected blocked result and run command; synthetic fixtures only. After merge, rejected tests can be credited in the <a href="{hall_url}">Hall of Proof</a>.</li>
            <li><strong>Live verification bypass</strong> (the verifier or compose accepts what it should reject): <strong>do not open a public issue with exploit details.</strong> Use <a href="{advisory_url}">GitHub private vulnerability reporting</a>, as described in <a href="{security_url}">SECURITY.md</a>. There is no security email address.</li>
            <li><strong>Public issue/PR rule:</strong> no live exploit details, secrets, keys, personal data or third-party data. Describe the class of bug, the invariant and the test you want. Live findings stay private until coordinated disclosure.</li>
            <li><strong>What to include:</strong> component and commit/binary hash; environment; the mutated bundle or minimal recipe; exact command; expected vs observed report; whether you want credit; whether you plan to open the PR.</li>
            <li><strong>No bounty is promised.</strong> There is no payment, bug bounty, SLA or acknowledgement deadline. Public tests may be credited after merge; live reports follow SECURITY.md.</li>
          </ul>
        </div>
        <div class="card">
          <span class="n">SAFE HARBOUR · AUTHORIZED FIXTURES</span>
          <h3>Test QAT and your own synthetic copies. Never a third party.</h3>
          <ul class="bullets">
            <li><strong>Authorized fixtures only.</strong> Use bundles you create from this repository's synthetic fixtures (or copies of <code>results/cases/</code>) — or systems you own or have explicit written permission to test.</li>
            <li><strong>Never test third-party systems, accounts, services or data.</strong> No real credentials, secrets, keys, personal data, live malware, or third-party targets in public or private submissions.</li>
            <li><strong>Do not modify the committed example bundles</strong> under <code>examples/aegis-demo/</code> or <code>docs/wasm/</code>. Mutate copies in your own folder.</li>
            <li><strong>Stay on the evidence layer.</strong> No OS sandbox escape, kernel or host exploitation, network attack, supply-chain attack, social engineering, spam or denial of service.</li>
            <li><strong>Good faith, disclosed responsibly.</strong> QAT's <a href="{security_url}">SECURITY.md</a> says it will not pursue legal action against good-faith research that targets only QAT code and systems you own or may test, stays in scope, does not access or exfiltrate others' data or systems, does not attack third-party services or the supply chain, gives a chance to fix before public disclosure, and follows applicable law. That is a statement of intent, not a contract or a waiver of third-party rights, and not legal advice.</li>
          </ul>
        </div>
        <div class="card wide">
          <span class="n">BOUNDARIES OF THIS CHALLENGE</span>
          <h3>A bounded invitation, not an open bounty or a proof of unbreakability.</h3>
          <ul class="bullets">
            <li><strong>In scope:</strong> the local <code>qat aegis verify</code> evidence checks and <code>qat aegis compose</code> input handling, using synthetic bundles and the {total} case classes on this page.</li>
            <li><strong>Out of scope:</strong> OS sandbox / AppContainer / Job Object escapes, kernel bugs, network or supply-chain attacks, denial of service, third-party services, social engineering, physical access, and real credentials or data.</li>
            <li><strong>Two channels:</strong> public tests that should be rejected go to the <a href="{issue_form}">issue form</a> or a PR; live findings go to <a href="{advisory_url}">private GitHub reporting</a>. Do not put live exploit details in a public issue.</li>
            <li><strong>No compensation or SLA:</strong> no bounty, payment, certification or response-time guarantee is offered. No competitor or third-party product is being evaluated here.</li>
            <li><strong>Watch the {e(video_duration)}s video</strong> (<a href="#proof">embedded above</a>, <a href="assets/aegis/attack-range/aegis-attack-range-25.mp4">MP4</a>) for the one-card-per-case view, then see the <a href="#scope">scope and non-claims</a>. If you can add case 26, the reproduction above is the starting line.</li>
          </ul>
        </div>
      </div>
    </section>

    <section id="reproduce" aria-labelledby="reproduce-title">
      <div class="sec-head">
        <div><p class="kicker">07 · Reproduce</p><h2 id="reproduce-title">Two commands and a JSON file.</h2></div>
        <p>The harness needs only the Python standard library and the real <code>qat</code> binary. The optional video rebuild needs Node, Playwright's Chromium and ffmpeg/ffprobe. Every artifact on this page is written by a script in <a href="../labs/aegis-attack-range/README.md">labs/aegis-attack-range/</a>.</p>
      </div>
      <p class="note">GitHub Pages serves <code>docs/</code> as the site root, so links to lab files, the repository README and <code>SECURITY.md</code> point to the <code>feat/aegis-omega</code> branch on GitHub. Docs-internal links and every video, poster and GIF asset stay relative and local under <code>docs/</code>.</p>
      <div class="steps">
        <div class="step">
          <div class="n">1</div>
          <div>
            <h3>Build the real verifier</h3>
            <p>From the repository root. The harness looks for <code>target/debug/qat.exe</code>, then <code>target/release/qat.exe</code>, or accepts <code>--qat &lt;path&gt;</code> / <code>QAT_BIN</code>.</p>
            <pre class="code">cargo build -p qat-cli --locked</pre>
          </div>
        </div>
        <div class="step">
          <div class="n">2</div>
          <div>
            <h3>Run the 25-case range</h3>
            <p>Writes the mutated copies to <code>results/cases/</code>, the JSON and markdown results, and prints one line per case. It exits 0 only when the control is accepted, all {total} cases are rejected and every failed-check set matches its documented expectation.</p>
            <pre class="code">python labs/aegis-attack-range/run_attack_range.py</pre>
            <p>Expected tail: <code>PASS: control accepted; 25/25 tamper cases rejected by the real verifier; harness exit 0.</code> If any case is accepted, the harness prints <code>ATTACK RANGE FAILURE</code> with the accepted case ids and exits 1.</p>
          </div>
        </div>
        <div class="step">
          <div class="n">3</div>
          <div>
            <h3>Rebuild the video, poster and GIF (optional)</h3>
            <p>Reads the results JSON, renders title + {total} case cards + final score with HTML/Playwright, encodes H.264 and a GIF with ffmpeg, measures both with ffprobe, and refuses to render unless the results show {rejected}/{total} rejected and a valid control. Set <code>PLAYWRIGHT_MODULE</code> to your <code>playwright-core</code> package; <code>--ffmpeg</code> and <code>--ffprobe</code> override the tool paths.</p>
            <pre class="code">node labs/aegis-attack-range/build_video.mjs</pre>
            <p>Writes <code>docs/assets/aegis/attack-range/aegis-attack-range-25.mp4</code>, <code>poster.png</code>, the GIF (kept only if ≤ 8 MB), and <code>results/video-manifest.json</code>. The builder fails if the MP4 is not H.264, 1920×1080, yuv420p or within 60 seconds.</p>
          </div>
        </div>
        <div class="step">
          <div class="n">4</div>
          <div>
            <h3>Validate results, page links and video facts</h3>
            <p>Checks the result schema, 25/25 rejection counts, every case file hash, the video manifest and ffprobe facts, and every local link and asset on this page.</p>
            <pre class="code">python labs/aegis-attack-range/validate_outputs.py</pre>
          </div>
        </div>
      </div>

      <div class="subhead"><h3>Recorded run</h3><span>the page is generated from these files</span></div>
      <table class="record" aria-label="Recorded run metadata">
        <tbody>
          <tr><th>Run command</th><td><code>{e(results["command"])}</code></td></tr>
          <tr><th>Commit</th><td><code>{e(commit)}</code> · branch <code>{e(branch)}</code> (read from <code>.git/HEAD</code>; no git command was run)</td></tr>
          <tr><th>Run timestamp (UTC)</th><td><code>{e(generated)}</code></td></tr>
          <tr><th>Verifier</th><td><code>{e(qat_binary)}</code> · sha256 <code>{e(qat_sha)}</code></td></tr>
          <tr><th>Host / Python</th><td><code>{e(environment["platform"])}</code> · Python <code>{e(environment["python"])}</code></td></tr>
          <tr><th>Results</th><td><a href="../labs/aegis-attack-range/results/attack-range-25.json"><code>labs/aegis-attack-range/results/attack-range-25.json</code></a> · sha256 <code>{e(results_sha)}</code> · <a href="../labs/aegis-attack-range/results/attack-range-25.md">markdown</a></td></tr>
          <tr><th>Video</th><td><a href="assets/aegis/attack-range/aegis-attack-range-25.mp4"><code>docs/assets/aegis/attack-range/aegis-attack-range-25.mp4</code></a> · H.264 · {e(video["width"])}×{e(video["height"])} · {e(video_duration)}s · {mb(video["size_bytes"])} · sha256 <code>{e(video["sha256"])}</code></td></tr>
          <tr><th>Poster / GIF</th><td><a href="assets/aegis/attack-range/poster.png"><code>poster.png</code></a> sha256 <code>{e(poster["sha256"])}</code> · <a href="assets/aegis/attack-range/aegis-attack-range-25.gif"><code>aegis-attack-range-25.gif</code></a> {e(gif_duration)}s · {e(gif_size)} · sha256 <code>{e(gif["sha256"]) if gif else "—"}</code></td></tr>
          <tr><th>Manifest</th><td><a href="../labs/aegis-attack-range/results/video-manifest.json"><code>labs/aegis-attack-range/results/video-manifest.json</code></a> · built <code>{e(manifest["built_at_utc"])}</code> · source_results_sha256 <code>{e(manifest["source_results_sha256"])}</code></td></tr>
        </tbody>
      </table>
      <p class="note" style="margin-top:14px">Files: <a href="../labs/aegis-attack-range/run_attack_range.py">run_attack_range.py</a> · <a href="../labs/aegis-attack-range/build_video.mjs">build_video.mjs</a> · <a href="../labs/aegis-attack-range/build_page.py">build_page.py</a> · <a href="../labs/aegis-attack-range/validate_outputs.py">validate_outputs.py</a> · <a href="../labs/aegis-attack-range/results/cases/">results/cases/ (25 mutated bundles)</a> · <a href="../labs/aegis-attack-range/results/attack-range-25.json">results JSON</a> · <a href="../labs/aegis-attack-range/results/attack-range-25.md">results markdown</a> · <a href="../labs/aegis-attack-range/README.md">lab README</a></p>
    </section>

    <section id="scope" aria-labelledby="scope-title">
      <div class="sec-head">
        <div><p class="kicker">08 · Scope &amp; non-claims</p><h2 id="scope-title">What this page does not prove.</h2></div>
        <p>The claims on this page are deliberately narrow: <strong>{rejected}/{total} tamper cases were rejected by the local verifier in the recorded run, while the unmutated allowed control was accepted.</strong> Everything below says what that result does not cover.</p>
      </div>
      <div class="scope-grid">
        <div class="scope-item">
          <h3>Evidence layer only.</h3>
          <p>These cases tamper with signed bundle copies: receipt, policy, effects, trees, roots, commit state, confinement flag, ledger proof, key anchors, bundle/proof and composition inputs. This is <strong>not an OS sandbox escape test</strong>, not a test of AppContainer, Job Object or kernel confinement, not a process-execution or network test, not prompt injection, and not a dependency or supply-chain audit.</p>
        </div>
        <div class="scope-item">
          <h3>Self-measurement, not an external audit.</h3>
          <p>The same project wrote the verifier, the mutations and the harness. The run used one Windows 11 x64 host, one <code>qat.exe</code> build, one set of example bundles and one recorded execution. No independent reviewer, certification or penetration test was involved. Read it as a reproducible starting point for your own review, not as a third-party attestation.</p>
        </div>
        <div class="scope-item">
          <h3>{total} is a sample, not proof of safety.</h3>
          <p>The claim is “{rejected}/{total} tamper cases rejected by the local verifier”. It is not a claim that no bypass exists, that the preview is ready for production, or that all attacks are covered. The absence of an accepted case in this range is not evidence of absence. A different verifier version, platform, key or bundle set may behave differently.</p>
        </div>
        <div class="scope-item">
          <h3>Mutated fixtures only.</h3>
          <p>All {total} bundles are JSON evidence fixtures under <code>results/cases/</code>. No host command was run by the range, no workspace file was written, and no malware or real secret is involved. The committed example bundles under <code>examples/aegis-demo/</code> and <code>docs/wasm/</code> were not modified. The synthetic extra-file case uses opaque digest fields: the offline verifier checks manifest, effect and root consistency and never opens workspace bytes.</p>
        </div>
        <div class="scope-item">
          <h3>Self-consistent verification mode.</h3>
          <p>The {total} runs do not pin a public key; <code>verify</code> reports <code>verification_mode: self-consistent</code>. Internal consistency does not establish whose key signed a bundle. One supplementary check pins a wrong key and is rejected. Key identity distribution, hardware attestation and trusted time are out of scope.</p>
        </div>
        <div class="scope-item">
          <h3>Preview text is a signed display hint.</h3>
          <p>Case 07 shows that a forged preview is detected: previews are covered by the receipt id, effect root and signed nodes. They cannot be re-derived from tree hashes. A validly signed but misleading preview is therefore a signer-trust question, not something this range can settle.</p>
        </div>
        <div class="scope-item">
          <h3>Composition is a report, not a signed proof.</h3>
          <p>Per <a href="COMPOSITION.md">docs/COMPOSITION.md</a>, <code>qat aegis compose</code> emits a deterministic report and verifies inputs in self-consistent mode. Three supplementary checks cover input refusal and counting; the full composition-policy matrix and a signed composition proof are not claimed here.</p>
        </div>
        <div class="scope-item">
          <h3>No bounty, competitor claim or production claim.</h3>
          <p>The <a href="#challenge">red-team challenge</a> is an open research invitation with no payment, SLA or certification. No third-party product or competitor is evaluated. Nothing here says the Aegis preview is ready for production; see <a href="AEGIS_CLAIMS.md">AEGIS_CLAIMS.md</a> and <a href="../SECURITY.md">SECURITY.md</a> for the project's stated limits and disclosure policy.</p>
        </div>
      </div>
      <div class="cta-band" style="margin-top:26px">
        <div>
          <p class="kicker" style="margin:0 0 8px">ADD CASE 26</p>
          <h2>Watch the run. Then try to break the evidence.</h2>
          <p>Reproduce the range, read the matrix, then submit a synthetic case through GitHub. Live bypass findings go through private reporting. No email is needed; no bounty is promised.</p>
        </div>
        <div class="actions">
          <a class="cta gold" href="{issue_form}">Red-team issue form ↗</a>
          <a class="cta ghost" href="{advisory_url}">Private vulnerability report ↗</a>
          <a class="cta ghost" href="../labs/aegis-attack-range/results/attack-range-25.json">Raw results ↗</a>
        </div>
      </div>
    </section>
  </div>
</main>

<footer>
  <div class="wrap foot-grid">
    <div>QAT · قَطّ — intent is a claim. Effect is evidence.<br />Built in Aqaba, Jordan · STEADYWORK</div>
    <div>
      <a href="../README.md">Repo README</a> ·
      <a href="aegis.html">Proof Theatre</a> ·
      <a href="aegis-overview.html">Aegis overview</a> ·
      <a href="whitepaper.html">White paper</a> ·
      <a href="AEGIS_CLAIMS.md">Claim ledger</a> ·
      <a href="../labs/aegis-attack-range/README.md">Attack range lab</a> ·
      <a href="../labs/aegis-attack-range/results/attack-range-25.md">Run record</a> ·
      <a href="../SECURITY.md">Security</a> ·
      <a href="{branch_url}">GitHub</a>
    </div>
  </div>
</footer>
</body>
</html>
<!-- claims:ignore:end -->
"""

    # GitHub Pages serves docs/ as its content root. Any link that leaves docs/
    # must be an absolute GitHub URL on the branch where this lab lives, or it
    # would 404 on the live site. Docs-internal links and assets stay relative.
    def rewrite_out_of_docs(document: str) -> str:
        def replace(match: re.Match[str]) -> str:
            attribute, target = match.group(1), match.group(2)
            if not target.startswith("../"):
                return match.group(0)
            relative = target[3:]
            kind = "tree" if relative.endswith("/") else "blob"
            return f'{attribute}="{fork_repo}/{kind}/{fork_branch}/{relative}"'

        return re.sub(r'(href|src)="(\.\./[^"]*)"', replace, document)

    HTML = rewrite_out_of_docs(HTML)
    if re.search(r'(?:href|src)="\.\./', HTML):
        raise SystemExit("refusing to write page: an out-of-docs relative link survived")
    OUT_PATH.write_text(HTML, encoding="utf-8", newline="\n")
    print(f"built {OUT_PATH.relative_to(REPO_ROOT).as_posix()}")
    print(
        f"  cases={total} rejected={rejected} accepted={accepted} control={summary['control_valid']} "
        f"checks={checks_exercised}/{checks_total} supplementary={supplementary_ok}/{supplementary_total}"
    )
    print(f"  video={video['path']} {video_duration}s {mb(video['size_bytes'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
