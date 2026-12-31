#!/usr/bin/env python3
"""Build the QAT papers library (HTML + PDF) from the repository's own Markdown.

This script does not invent content. It renders existing QAT papers, working
papers, technical reports and research memos into self-contained HTML and PDF
files published under docs/papers/. The papers index (docs/papers.html) and the
verification dossier (docs/accreditation.html) are maintained by hand.

PDFs are produced by Playwright Chromium via scripts/papers-pdf.cjs. If that
module is unavailable, the script still writes the HTML renderings and reports
the PDFs it could not produce (no failure is hidden).
"""
from __future__ import annotations

import html
import importlib.util
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "papers"
RENDERER = ROOT / "scripts" / "render-whitepaper.py"
REPO_URL = "https://github.com/Yousofalali/qat/blob/main/"

PAPERS = [
    {
        "slug": "qat-ati-2027",
        "kind": "Technical report",
        "title": "QAT ATI: Binding Authority, Kernel Confinement, Attestation and Zero-Knowledge Predicates to Agent Effect Receipts",
        "short": "ATI 2027 technical report",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "28 December 2026",
        "status": "Technical report / preprint v1.0 · research preview · not peer reviewed · not externally audited · no paper DOI or arXiv ID",
        "source": "docs/paper/qat-ati-2027.md",
        "base": "docs/paper/",
        "summary": "Architecture and verified evidence for signed kernel confinement fields, real Linux Landlock/seccomp/BPF-LSM runs, pinned-key EAT/CWT attestation binding, real Bulletproofs zero-knowledge passport predicates, a QEMU microVM/network-namespace/overlay proof layer, and an independent reproduction kit.",
    },
    {
        "slug": "qat-flight-recorder-2026",
        "kind": "Working paper",
        "title": "QAT: Offline-Verifiable Receipts for Autonomous Agent Actions",
        "short": "Flight Recorder paper",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "20 December 2026",
        "status": "Draft v0.1 · not peer reviewed · not submitted · no paper DOI or arXiv ID",
        "source": "docs/paper/qat-flight-recorder-2026.md",
        "base": "docs/paper/",
        "summary": "A paper draft describing QAT's signed scopes, deterministic T0 decision core, Ed25519-signed BLAKE3/SHA-256 chain and parent DAG, and offline-verifiable .qat-proof bundles, with single-host measurements and stated trust boundaries.",
    },
    {
        "slug": "qat-aegis-whitepaper",
        "kind": "White paper",
        "title": "QAT Aegis — The Evidence Layer for the Agent Economy",
        "short": "Aegis white paper",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "White paper v1.0 · research preview · not an audit, production boundary or standard",
        "source": "docs/WHITEPAPER.md",
        "base": "docs/",
        "summary": "The Aegis thesis: effect transactions, browser verification, signed human finality, multi-agent composition, AI red-team claim receipts, and an explicit roadmap of what is still proposal.",
    },
    {
        "slug": "draft-almalkawi-qat-sijill-01",
        "kind": "Individual draft",
        "title": "Sijill Proof Wire Format — qat-sijill/1 and Proposed qat-sijill/2 Suites",
        "short": "Sijill draft-01",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Personal draft · not an IETF submission · not adopted by any working group · no IETF consensus or IANA action",
        "source": "docs/specs/draft-almalkawi-qat-sijill-01.md",
        "base": "docs/specs/",
        "summary": "The implemented qat-sijill/1 wire format (Ed25519, BLAKE3-256, SHA-256, canonical JSON), plus clearly labelled proposed qat-sijill/2 post-quantum suites, WAG/Agent Passport binding profile, retention attestation and adversarial test vectors.",
    },
    {
        "slug": "qat-frontier-stack",
        "kind": "Technical report",
        "title": "QAT Frontier Stack — architecture and gap register",
        "short": "Frontier Stack",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Working design agenda · implementation status labelled per item · not a claim of certification or standards status",
        "source": "docs/FRONTIER_STACK.md",
        "base": "docs/",
        "summary": "A capability-by-capability register separating what is implemented and tested from prototypes, proposals and blocked work across authorization binding, causal chains, taint, DPoP, TEE/zkVM, post-quantum signatures and retention.",
    },
    {
        "slug": "qat-battlefield-triage",
        "kind": "Research summary",
        "title": "The Battlefield — what shipped, what is preview, and what is still missing",
        "short": "Battlefield triage",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Public research summary · third-party status as of the access date · public-source triage, not hands-on evaluation",
        "source": "docs/BATTLEFIELD.md",
        "base": "docs/",
        "summary": "A sourced summary of late-2026/2027 agent identity, gateway, runtime-control, audit and receipt activity at large vendors and standards bodies, and where an offline recomputable effect receipt fits without claiming vendor products are insecure.",
    },
    {
        "slug": "qat-wag-passport-challenge",
        "kind": "Position paper",
        "title": "The “WAG + Passport = Half a System” Challenge",
        "short": "WAG + Passport challenge",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Draft challenge · not posted · no issues, PRs or messages sent · QAT self-score: C1 partial",
        "source": "docs/launch/WAG_PASSPORT_CHALLENGE.md",
        "base": "docs/launch/",
        "summary": "A public invitation to compare call-time authorization with post-execution evidence: what WAG and Agent Passport are, what an offline receipt of observed effects must add, and an explicit scoring rubric where QAT's own C1 is partial.",
    },
    {
        "slug": "qat-untouchable-2027",
        "kind": "Strategy paper",
        "title": "The “Untouchable” 2027 Upgrade — structurally hard to displace, not unhackable",
        "short": "Untouchable 2027",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Owner-facing synthesis and 2027 plan · not an announcement, commitment, customer, audit or certification",
        "source": "docs/launch/UNTOUCHABLE_2027.md",
        "base": "docs/launch/",
        "summary": "A strategy synthesis for making evidence structurally hard to displace: open verifiers, signed authorization binding, independent implementation, and falsifiers that would show the thesis is wrong.",
    },
    {
        "slug": "qat-bigcorp-battlefield-research",
        "kind": "Research memo",
        "title": "The big-corp agent-evidence battlefield (late 2026 / 2027 triage)",
        "short": "Big-corp battlefield memo",
        "author": "Yousof Almalkawi · STEADYWORK, Aqaba, Jordan",
        "date": "27 December 2026",
        "status": "Sourced research memo · 88 sources · public-source triage, not a hands-on evaluation, benchmark or procurement review",
        "source": "research/14-bigcorp-battlefield.md",
        "base": "research/",
        "summary": "The long-form public-source memo behind the battlefield summary: vendor-by-vendor and standards-by-standards status labels (GA, beta, preview, announced, draft, unproven) with source links and explicit unknowns.",
    },
]

DISCLAIMER = (
    "This paper is published for public review as a QAT working paper on GitHub Pages. "
    "Unless its own status line says otherwise, it is not peer reviewed, not an audit, "
    "and not a standard. The Zenodo DOI 10.5281/zenodo.25463794 archives the QAT v2.4.0 "
    "software, not this paper."
)


def load_renderer():
    spec = importlib.util.spec_from_file_location("qat_render_whitepaper", RENDERER)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {RENDERER}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rewrite_links(fragment: str, base: str) -> str:
    """Turn relative Markdown links in rendered HTML into absolute GitHub URLs.

    ``target`` already includes ``base`` (relative paths are resolved against
    it), so the URL prefix is the repository root, not the base directory.
    """
    base_url = REPO_URL

    def repl(match: re.Match[str]) -> str:
        href = match.group(1)
        unescaped = html.unescape(href)
        if not unescaped or unescaped.startswith(("#", "mailto:", "data:")):
            return match.group(0)
        parts = urlsplit(unescaped)
        if parts.scheme:
            return match.group(0)
        target = posixpath.normpath(posixpath.join(base, parts.path)) if parts.path else ""
        if target.startswith(".."):
            target = parts.path.lstrip("./")
        url = base_url + target
        if parts.query:
            url += "?" + parts.query
        if parts.fragment:
            url += "#" + parts.fragment
        return f'href="{html.escape(url, quote=True)}"'

    return re.sub(r'href="([^"]+)"', repl, fragment)


def rewrite_images(fragment: str, base: str) -> str:
    """Resolve relative image sources to raw GitHub URLs."""

    def repl(match: re.Match[str]) -> str:
        src = html.unescape(match.group(1))
        if not src or src.startswith(("http://", "https://", "data:")):
            return match.group(0)
        target = posixpath.normpath(posixpath.join(base, src))
        url = "https://raw.githubusercontent.com/Yousofalali/qat/main/" + target
        return f'src="{html.escape(url, quote=True)}"'

    return re.sub(r'src="([^"]+)"', repl, fragment)


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title} — QAT papers</title>
<meta name="description" content="{summary}" />
<meta name="color-scheme" content="dark light" />
<meta name="theme-color" content="#04090e" />
<link rel="icon" href="../assets/brand/favicon-32.png" type="image/png" />
<style>
:root {{ --bg:#04090e; --panel:rgba(10,25,34,.78); --line:rgba(120,170,180,.18); --gold:#e9c178; --cyan:#74d9d2; --ink:#f0ebde; --muted:#a9b9bf; --faint:#738890; --display:Georgia,"Times New Roman",serif; --sans:"Segoe UI",system-ui,-apple-system,sans-serif; --mono:Consolas,"Cascadia Mono",ui-monospace,monospace; }}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; }}
body {{ margin:0; color:var(--ink); background:radial-gradient(1100px 600px at 85% -5%, rgba(116,217,210,.11), transparent 60%), var(--bg); font:17px/1.75 var(--display); -webkit-font-smoothing:antialiased; }}
a {{ color:var(--cyan); text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.wrap {{ max-width:940px; margin:0 auto; padding:0 24px; }}
header.top {{ border-bottom:1px solid var(--line); background:rgba(4,9,14,.88); backdrop-filter:blur(12px); position:sticky; top:0; z-index:20; }}
.bar {{ min-height:60px; display:flex; align-items:center; justify-content:space-between; gap:16px; }}
.brand {{ display:flex; align-items:center; gap:10px; color:var(--ink); }}
.brand img {{ width:26px; height:26px; }}
.brand b {{ font:700 18px/1 Georgia,serif; letter-spacing:.05em; }}
.brand small {{ color:var(--faint); font:10px/1.3 var(--mono); letter-spacing:.13em; text-transform:uppercase; }}
nav.top {{ display:flex; gap:16px; font:12px/1.4 var(--mono); letter-spacing:.05em; }}
nav.top a {{ color:var(--muted); }}
nav.top a:hover {{ color:var(--ink); }}
.cover {{ padding:54px 0 26px; border-bottom:1px solid var(--line); }}
.kicker {{ font:11px/1.5 var(--mono); letter-spacing:.18em; text-transform:uppercase; color:var(--gold); margin:0 0 14px; }}
h1 {{ font:400 clamp(34px,4.6vw,58px)/1.06 var(--display); letter-spacing:-.02em; margin:0 0 18px; }}
.meta {{ color:var(--muted); font:13px/1.7 var(--mono); margin:0 0 8px; }}
.status {{ display:inline-block; margin:10px 0 4px; padding:6px 10px; border:1px solid rgba(233,193,120,.35); border-radius:999px; color:var(--gold); font:11px/1.4 var(--mono); }}
.actions {{ display:flex; flex-wrap:wrap; gap:10px; margin-top:18px; }}
.cta {{ display:inline-flex; padding:9px 14px; border-radius:999px; border:1px solid var(--line); color:var(--ink); font:12px/1 var(--mono); }}
.cta:hover {{ border-color:rgba(116,217,210,.6); text-decoration:none; }}
main {{ padding:32px 0 70px; }}
main h2 {{ font:400 clamp(26px,3.2vw,38px)/1.15 var(--display); margin:46px 0 14px; letter-spacing:-.01em; }}
main h2:first-child {{ margin-top:0; }}
main h3 {{ font:400 23px/1.25 var(--display); margin:30px 0 10px; color:#e8e5da; }}
main h4 {{ font:700 18px/1.3 var(--sans); margin:24px 0 8px; color:var(--gold); }}
main p {{ margin:0 0 15px; color:#d9dedc; }}
main strong {{ color:var(--ink); }}
main ul, main ol {{ margin:0 0 18px; padding-left:24px; color:#d9dedc; }}
main li {{ margin:5px 0; }}
main li::marker {{ color:var(--gold); }}
main code {{ font:12.5px/1.5 var(--mono); background:rgba(116,217,210,.08); border:1px solid rgba(116,217,210,.16); border-radius:5px; padding:2px 5px; color:#c6f2ee; word-break:break-word; }}
main pre {{ background:#02070b; border:1px solid var(--line); border-radius:12px; padding:16px; overflow:auto; margin:20px 0; }}
main pre code {{ background:none; border:0; padding:0; color:#cfe8e5; font-size:11.5px; line-height:1.55; }}
main blockquote {{ margin:20px 0; padding:6px 0 6px 20px; border-left:2px solid var(--gold); color:#ece4d3; font-style:italic; }}
main blockquote p {{ margin:0; }}
main hr {{ border:0; border-top:1px solid var(--line); margin:36px 0; }}
.table-wrap {{ overflow-x:auto; margin:20px 0 24px; border:1px solid var(--line); border-radius:10px; }}
table {{ border-collapse:collapse; width:100%; font:12.5px/1.5 var(--sans); }}
th {{ text-align:left; background:rgba(11,27,37,.95); color:var(--gold); padding:9px 11px; font:10.5px/1.4 var(--mono); letter-spacing:.06em; text-transform:uppercase; border-bottom:1px solid var(--line); vertical-align:top; }}
td {{ padding:9px 11px; border-bottom:1px solid var(--line); color:#c7d2d5; vertical-align:top; }}
tr:last-child td {{ border-bottom:0; }}
.note {{ margin:26px 0 0; padding:14px 16px; border:1px solid var(--line); border-radius:10px; color:var(--muted); font:13px/1.6 var(--sans); }}
footer {{ border-top:1px solid var(--line); padding:24px 0 40px; color:var(--faint); font:12.5px/1.7 var(--sans); }}
footer a {{ color:var(--muted); }}
@media (max-width:680px) {{ body {{ font-size:16px; }} .wrap {{ padding:0 16px; }} nav.top {{ display:none; }} }}
@page {{ size:A4; margin:19mm 17mm 21mm; }}
@media print {{
  body {{ background:#fff; color:#111; font-size:10.5pt; line-height:1.55; }}
  header.top, nav.top, footer .no-print {{ display:none; }}
  .wrap {{ max-width:none; padding:0; }}
  .cover {{ padding:0 0 14px; border-bottom:1px solid #ccc; }}
  .kicker {{ color:#7a5a16; }}
  .status {{ color:#5a430f; border-color:#b99a55; }}
  h1 {{ font-size:24pt; }}
  .meta {{ color:#333; font-size:8.5pt; }}
  .actions {{ display:none; }}
  main {{ padding:18px 0 0; }}
  main h2 {{ font-size:17pt; margin:22px 0 8px; break-after:avoid; }}
  main h3 {{ font-size:13pt; margin:16px 0 6px; break-after:avoid; }}
  main h4 {{ font-size:11pt; break-after:avoid; }}
  main p, main li {{ color:#111; }}
  main a {{ color:#111; text-decoration:underline; }}
  main code, main pre, th, td {{ background:#f4f4f4; color:#111; border-color:#bbb; }}
  main code {{ font-size:8.5pt; }}
  main pre {{ font-size:8pt; break-inside:avoid; }}
  table {{ font-size:8.5pt; }}
  th {{ background:#eee; color:#222; }}
  td {{ color:#222; }}
  .table-wrap {{ break-inside:auto; }}
  tr {{ break-inside:avoid; }}
  main blockquote {{ color:#222; border-color:#b99a55; }}
  .note {{ color:#333; border-color:#bbb; }}
  footer {{ border-color:#ccc; color:#444; padding-top:12px; }}
  footer .no-print {{ display:none; }}
}}
</style>
</head>
<body>
<header class="top">
  <div class="wrap bar">
    <a class="brand" href="../papers.html"><img src="../assets/brand/qat-mark-512.png" alt="" /><span><b>QAT</b> <small>Papers · {kind}</small></span></a>
    <nav class="top" aria-label="Primary">
      <a href="../papers.html">All papers</a>
      <a href="../accreditation.html">Verification register</a>
      <a href="../aegis.html">Proof Theatre</a>
      <a href="../AEGIS_CLAIMS.md">Claims</a>
    </nav>
  </div>
</header>
<div class="wrap">
  <section class="cover">
    <p class="kicker">QAT PAPERS · {kind} · AQABA, JORDAN</p>
    <h1>{title}</h1>
    <p class="meta">{author}<br />{date} · <span>Source:</span> <a href="{source_url}">{source_path}</a></p>
    <p class="status">{status}</p>
    <div class="actions">
      <a class="cta" href="{slug}.pdf">PDF ↗</a>
      <a class="cta" href="../papers.html">All papers ↗</a>
      <a class="cta" href="../accreditation.html">Verification register ↗</a>
    </div>
  </section>
  <main>
{content}
    <p class="note"><strong>Publication status.</strong> {disclaimer} Citation metadata and BibTeX are in <a href="CITATIONS.bib">CITATIONS.bib</a>; the papers index is <a href="../papers.html">docs/papers.html</a>. Repository: <a href="https://github.com/Yousofalali/qat">github.com/Yousofalali/qat</a>. Live site: <a href="https://yousofalali.github.io/qat/">yousofalali.github.io/qat/</a>.</p>
  </main>
</div>
<footer>
  <div class="wrap">
    <div class="no-print">QAT · قَطّ — Intent is a claim. Effect is evidence. · Built in Aqaba, Jordan · STEADYWORK</div>
    <div><a href="../papers.html">Papers</a> · <a href="../accreditation.html">Accreditation &amp; verification</a> · <a href="../AEGIS_CLAIMS.md">Claim ledger</a> · <a href="../COMMAND_RECONCILIATION.md">Command reconciliation</a> · <a href="https://doi.org/10.5281/zenodo.25463794">Software DOI</a></div>
  </div>
</footer>
</body>
</html>
"""


def build_html(renderer, paper: dict) -> tuple[Path, Path]:
    source_path = ROOT / paper["source"]
    if not source_path.is_file():
        raise SystemExit(f"missing source: {paper['source']}")
    markdown = source_path.read_text(encoding="utf-8")
    title, content, toc = renderer.convert(markdown)
    if title.strip() and len(title.strip()) > 8 and title.strip().lower() not in paper["title"].lower():
        # The source's H1 is authoritative; use it if it differs from the manifest.
        paper = dict(paper)
        paper["title"] = title.strip()
    content = rewrite_links(content, paper["base"])
    content = rewrite_images(content, paper["base"])
    html_path = OUT / f"{paper['slug']}.html"
    source_url = REPO_URL + paper["source"]
    page = PAGE.format(
        title=html.escape(paper["title"]),
        summary=html.escape(paper["summary"], quote=True),
        kind=html.escape(paper["kind"]),
        author=html.escape(paper["author"]),
        date=html.escape(paper["date"]),
        status=html.escape(paper["status"]),
        source_url=html.escape(source_url, quote=True),
        source_path=html.escape(paper["source"]),
        slug=paper["slug"],
        content=content,
        disclaimer=html.escape(DISCLAIMER),
    )
    html_path.write_text(page, encoding="utf-8")
    return html_path, OUT / f"{paper['slug']}.pdf"


def write_bib() -> None:
    lines = [
        "% QAT papers and working papers — citation metadata.",
        "% The only DOI below is the Zenodo archive of QAT v2.4.0 software.",
        "% The papers themselves have no DOI, arXiv ID or peer review unless a future record says otherwise.",
        "",
        "@misc{qatsoftware2026,",
        "  author = {{Al-Malkawi}, Yousof and {QAT Project Contributors}},",
        "  title = {QAT (قَطّ): The Open Agent Flight Recorder},",
        "  year = {2026},",
        "  version = {2.4.0},",
        "  publisher = {Zenodo},",
        "  doi = {10.5281/zenodo.25463794},",
        "  url = {https://doi.org/10.5281/zenodo.25463794},",
        "  note = {Software release archive; version DOI. Concept DOI: 10.5281/zenodo.25463793.}",
        "}",
        "",
        "@misc{qatflightrecorder2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {QAT: Offline-Verifiable Receipts for Autonomous Agent Actions},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT working paper draft v0.1},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-flight-recorder-2026.html},",
        "  note = {Not peer reviewed; not submitted to arXiv or Zenodo; no paper DOI exists. The author maintains QAT.}",
        "}",
        "",
        "@misc{qatati2027,",
        "  author = {Almalkawi, Yousof},",
        "  title = {QAT ATI: Binding Authority, Kernel Confinement, Attestation and Zero-Knowledge Predicates to Agent Effect Receipts},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT technical report / preprint v1.0},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-ati-2027.html},",
        "  note = {Research preview; not peer reviewed, externally audited, or a standard; no paper DOI or arXiv ID.},",
        "}",
        "",
        "@misc{qataegiswhitepaper2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {QAT Aegis — The Evidence Layer for the Agent Economy},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {White paper v1.0, research preview},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-aegis-whitepaper.html},",
        "  note = {Research preview; not an audit, production boundary or standard.}",
        "}",
        "",
        "@misc{qatsijilldraft01,",
        "  author = {Almalkawi, Yousof},",
        "  title = {Sijill Proof Wire Format — qat-sijill/1 and Proposed qat-sijill/2 Suites},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {Individual draft draft-almalkawi-qat-sijill-01},",
        "  url = {https://yousofalali.github.io/qat/papers/draft-almalkawi-qat-sijill-01.html},",
        "  note = {Not an IETF submission, not adopted by any working group, no IETF consensus or IANA action. Only qat-sijill/1 is implemented.}",
        "}",
        "",
        "@misc{qatfrontierstack2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {QAT Frontier Stack — architecture and gap register},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT technical report},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-frontier-stack.html},",
        "  note = {Working design agenda; implementation status is labelled per item.}",
        "}",
        "",
        "@misc{qatbattlefield2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {The Battlefield — what shipped, what is preview, and what is still missing},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT public research summary},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-battlefield-triage.html},",
        "  note = {Public-source triage; third-party status as of the access date; not hands-on evaluation.}",
        "}",
        "",
        "@misc{qatbigcorp2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {The big-corp agent-evidence battlefield (late 2026 / 2027 triage)},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT research memo},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-bigcorp-battlefield-research.html},",
        "  note = {Sourced research memo; not a hands-on evaluation, benchmark or procurement review.}",
        "}",
        "",
        "@misc{qatwagchallenge2026,",
        "  author = {Almalkawi, Yousof},",
        "  title = {The “WAG + Passport = Half a System” Challenge},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT position paper draft},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-wag-passport-challenge.html},",
        "  note = {Not posted; no vendor contacted; QAT self-score C1 partial.}",
        "}",
        "",
        "@misc{qatuntouchable2027,",
        "  author = {Almalkawi, Yousof},",
        "  title = {The “Untouchable” 2027 Upgrade — structurally hard to displace, not unhackable},",
        "  year = {2026},",
        "  month = dec,",
        "  howpublished = {QAT strategy paper},",
        "  url = {https://yousofalali.github.io/qat/papers/qat-untouchable-2027.html},",
        "  note = {Owner-facing synthesis; not an announcement, commitment, customer, audit or certification.}",
        "}",
        "",
    ]
    (OUT / "CITATIONS.bib").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    renderer = load_renderer()
    html_files = []
    manifest = []
    for paper in PAPERS:
        html_path, pdf_path = build_html(renderer, paper)
        html_files.append(html_path)
        manifest.append(
            {
                "html": html_path.as_posix(),
                "pdf": pdf_path.as_posix(),
                "short": paper["short"],
            }
        )
        print(f"html  {html_path.relative_to(ROOT)} ({html_path.stat().st_size} bytes)")
    write_bib()
    print(f"bib   {(OUT / 'CITATIONS.bib').relative_to(ROOT)}")

    manifest_path = OUT / ".pdf-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    node_script = ROOT / "scripts" / "papers-pdf.cjs"
    module = os.environ.get("PLAYWRIGHT_MODULE")
    if not node_script.is_file():
        print("PDF   skipped: scripts/papers-pdf.cjs missing")
        return 2
    if not module:
        default = r"C:\Users\khaled\Documents\deepseek-harness\default-workspace\work\node_modules\playwright-core"
        if Path(default).exists():
            module = default
            os.environ["PLAYWRIGHT_MODULE"] = module
    if not module:
        print("PDF   skipped: PLAYWRIGHT_MODULE not set and no default module found")
        return 2
    result = subprocess.run(
        ["node", str(node_script), str(manifest_path)],
        cwd=str(ROOT),
        env=os.environ.copy(),
        check=False,
    )
    if result.returncode != 0:
        print(f"PDF   node exited {result.returncode}")
        return result.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
