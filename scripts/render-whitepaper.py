#!/usr/bin/env python3
"""Render docs/WHITEPAPER.md to a branded, dependency-free docs/whitepaper.html."""
from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "WHITEPAPER.md"
DST = ROOT / "docs" / "whitepaper.html"


def slug(text: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return value or "section"


def inline(text: str) -> str:
    replacements: list[str] = []

    def link(match: re.Match[str]) -> str:
        label = match.group(1)
        url = match.group(2)
        inner = inline_no_links(label)
        replacements.append(
            f'<a href="{html.escape(url, quote=True)}">{inner}</a>'
        )
        return f"\x00{len(replacements) - 1}\x00"

    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", link, text)
    rendered = inline_no_links(text)
    for index, replacement in enumerate(replacements):
        rendered = rendered.replace(f"\x00{index}\x00", replacement)
    return rendered


def inline_no_links(text: str) -> str:
    pieces = re.split(r"(`[^`]*`)", text)
    out: list[str] = []
    for piece in pieces:
        if piece.startswith("`") and piece.endswith("`") and len(piece) >= 2:
            out.append("<code>" + html.escape(piece[1:-1], quote=False) + "</code>")
            continue
        value = html.escape(piece, quote=False)
        value = re.sub(r"&lt;(https?://[^&\s]+)&gt;", r'<a href="\1">\1</a>', value)
        value = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", value)
        value = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", value)
        out.append(value)
    return "".join(out)


def is_table_start(lines: list[str], i: int) -> bool:
    if i + 1 >= len(lines):
        return False
    if not lines[i].lstrip().startswith("|"):
        return False
    sep = lines[i + 1].strip()
    return bool(re.fullmatch(r"\|?[\s:|-]+\|?", sep)) and "-" in sep


def render_table(lines: list[str], i: int) -> tuple[str, int]:
    rows: list[list[str]] = []

    def cells(line: str) -> list[str]:
        stripped = line.strip()
        if stripped.startswith("|"):
            stripped = stripped[1:]
        if stripped.endswith("|"):
            stripped = stripped[:-1]
        return [c.strip() for c in stripped.split("|")]

    rows.append(cells(lines[i]))
    i += 2
    while i < len(lines) and lines[i].lstrip().startswith("|"):
        rows.append(cells(lines[i]))
        i += 1
    head = rows[0]
    body = rows[1:]
    out = ['<div class="table-wrap"><table><thead><tr>']
    out += [f"<th>{inline(c)}</th>" for c in head]
    out.append("</tr></thead><tbody>")
    for row in body:
        out.append("<tr>")
        out += [f"<td>{inline(c)}</td>" for c in row]
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "".join(out), i


def convert(md: str) -> tuple[str, str, list[tuple[int, str, str]]]:
    lines = md.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    used: dict[str, int] = {}
    title = "QAT Aegis"
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("<!--"):
            out.append(stripped)
            i += 1
            continue
        if stripped.startswith("```"):
            code: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
            continue
        heading = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1))
            text = heading.group(2).strip()
            if level == 1:
                title = text
            else:
                base = slug(text)
                count = used.get(base, 0)
                used[base] = count + 1
                anchor = base if count == 0 else f"{base}-{count}"
                out.append(f'<h{level} id="{anchor}">{inline(text)}</h{level}>')
                if level <= 3:
                    toc.append((level, anchor, text))
            i += 1
            continue
        if stripped in ("---", "***"):
            out.append("<hr />")
            i += 1
            continue
        if is_table_start(lines, i):
            table_html, i = render_table(lines, i)
            out.append(table_html)
            continue
        if stripped.startswith(">"):
            parts: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                parts.append(lines[i].strip()[1:].strip())
                i += 1
            out.append("<blockquote><p>" + inline(" ".join(parts)) + "</p></blockquote>")
            continue
        if re.match(r"^[-*]\s+", stripped):
            items: list[str] = []
            while i < len(lines) and re.match(r"^[-*]\s+", lines[i].strip()):
                items.append(re.sub(r"^[-*]\s+", "", lines[i].strip()))
                i += 1
            out.append("<ul>" + "".join(f"<li>{inline(item)}</li>" for item in items) + "</ul>")
            continue
        if re.match(r"^\d+\.\s+", stripped):
            items = []
            while i < len(lines) and re.match(r"^\d+\.\s+", lines[i].strip()):
                items.append(re.sub(r"^\d+\.\s+", "", lines[i].strip()))
                i += 1
            out.append("<ol>" + "".join(f"<li>{inline(item)}</li>" for item in items) + "</ol>")
            continue
        parts = [stripped]
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith("#")
                or nxt.startswith("```")
                or nxt.startswith(">")
                or nxt.startswith("<!--")
                or nxt in ("---", "***")
                or is_table_start(lines, i)
                or re.match(r"^[-*]\s+", nxt)
                or re.match(r"^\d+\.\s+", nxt)
            ):
                break
            parts.append(nxt)
            i += 1
        out.append("<p>" + inline(" ".join(parts)) + "</p>")
    return title, "\n".join(out), toc


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title} — QAT white paper</title>
<meta name="description" content="The evidence layer for the agent economy: effect transactions, browser verification, signed human finality, multi-agent composition, AI red-team claim receipts and what is still roadmap." />
<meta name="color-scheme" content="dark" />
<meta name="theme-color" content="#04090e" />
<meta property="og:type" content="article" />
<meta property="og:title" content="{title}" />
<meta property="og:description" content="The 100× thesis: from vendor assertions to recomputable evidence for machine actions, safety claims and human exceptions." />
<meta property="og:image" content="https://gptdiamondsridge-gif.github.io/qat/assets/aegis/social-preview-1280x640.png" />
<meta property="og:image:width" content="1280" />
<meta property="og:image:height" content="640" />
<meta property="og:url" content="https://gptdiamondsridge-gif.github.io/qat/whitepaper.html" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="{title}" />
<meta name="twitter:description" content="Intent is a claim. Effect is evidence. A white paper on proof-of-effect, finality, composition and AI red-team claim receipts." />
<meta name="twitter:image" content="https://gptdiamondsridge-gif.github.io/qat/assets/aegis/social-preview-1280x640.png" />
<script type="application/ld+json">
{{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "{title}",
  "datePublished": "2026-12-27",
  "author": {{ "@type": "Person", "name": "Yousof Almalkawi", "affiliation": {{ "@type": "Organization", "name": "STEADYWORK" }} }},
  "publisher": {{ "@type": "Organization", "name": "STEADYWORK", "url": "https://steadywrk.app/" }},
  "image": "https://gptdiamondsridge-gif.github.io/qat/assets/aegis/social-preview-1280x640.png",
  "mainEntityOfPage": "https://gptdiamondsridge-gif.github.io/qat/whitepaper.html"
}}
</script>
<link rel="icon" href="assets/brand/favicon-32.png" type="image/png" />
<style>
:root {{ --bg:#04090e; --bg2:#07131b; --panel:rgba(10,25,34,.78); --line:rgba(120,170,180,.18); --gold:#e9c178; --cyan:#74d9d2; --ink:#f0ebde; --muted:#a9b9bf; --faint:#738890; --display:Georgia,"Times New Roman",serif; --sans:"Segoe UI",system-ui,-apple-system,sans-serif; --mono:Consolas,"Cascadia Mono",ui-monospace,monospace; }}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; }}
body {{ margin:0; color:var(--ink); background:radial-gradient(1100px 600px at 85% -5%, rgba(116,217,210,.11), transparent 60%), var(--bg); font:17px/1.78 var(--display); -webkit-font-smoothing:antialiased; }}
a {{ color:var(--cyan); text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.wrap {{ max-width:1240px; margin:0 auto; padding:0 24px; }}
header.top {{ border-bottom:1px solid var(--line); background:rgba(4,9,14,.88); backdrop-filter:blur(12px); position:sticky; top:0; z-index:20; }}
.bar {{ min-height:64px; display:flex; align-items:center; justify-content:space-between; gap:18px; }}
.brand {{ display:flex; align-items:center; gap:10px; color:var(--ink); }}
.brand img {{ width:28px; height:28px; }}
.brand b {{ font:700 19px/1 Georgia,serif; letter-spacing:.05em; }}
.brand small {{ color:var(--faint); font:10px/1.3 var(--mono); letter-spacing:.13em; text-transform:uppercase; }}
nav.top {{ display:flex; gap:18px; font:12px/1.4 var(--mono); letter-spacing:.05em; }}
nav.top a {{ color:var(--muted); }}
nav.top a:hover {{ color:var(--ink); }}
.cover {{ padding:70px 0 34px; border-bottom:1px solid var(--line); }}
.cover .kicker {{ font:11px/1.5 var(--mono); letter-spacing:.18em; text-transform:uppercase; color:var(--gold); }}
.cover h1 {{ font:400 clamp(40px,5.4vw,72px)/1.02 var(--display); letter-spacing:-.02em; margin:18px 0 20px; max-width:1000px; }}
.cover .sub {{ font:italic 25px/1.35 var(--display); color:var(--cyan); margin:0 0 28px; }}
.cover .meta {{ color:var(--muted); font:13px/1.7 var(--mono); }}
.cover .actions {{ display:flex; flex-wrap:wrap; gap:10px; margin-top:24px; }}
.cta {{ display:inline-flex; padding:11px 16px; border-radius:999px; border:1px solid var(--line); color:var(--ink); font:12px/1 var(--mono); }}
.cta:hover {{ border-color:rgba(116,217,210,.6); text-decoration:none; }}
.cta.gold {{ background:linear-gradient(180deg,#f1d08d,#d9ad62); color:#1a140a; border-color:rgba(255,255,255,.18); }}
.layout {{ display:grid; grid-template-columns:250px minmax(0,1fr); gap:46px; padding:42px 0 80px; }}
aside.toc {{ position:sticky; top:86px; align-self:start; max-height:calc(100vh - 110px); overflow:auto; font-family:var(--sans); }}
aside.toc h2 {{ font:11px/1.4 var(--mono); letter-spacing:.15em; text-transform:uppercase; color:var(--gold); margin:0 0 12px; }}
aside.toc a {{ display:block; color:var(--muted); padding:4px 0; font-size:13px; line-height:1.45; }}
aside.toc a:hover {{ color:var(--ink); }}
aside.toc .l3 {{ padding-left:14px; font-size:12px; color:var(--faint); }}
main {{ min-width:0; }}
main h2 {{ font:400 clamp(30px,3.6vw,44px)/1.12 var(--display); margin:56px 0 16px; letter-spacing:-.015em; }}
main h2:first-child {{ margin-top:0; }}
main h3 {{ font:400 26px/1.25 var(--display); margin:36px 0 12px; color:#e8e5da; }}
main p {{ margin:0 0 16px; color:#d9dedc; }}
main strong {{ color:var(--ink); }}
main ul, main ol {{ margin:0 0 20px; padding-left:24px; color:#d9dedc; }}
main li {{ margin:6px 0; }}
main li::marker {{ color:var(--gold); }}
main code {{ font:13px/1.5 var(--mono); background:rgba(116,217,210,.08); border:1px solid rgba(116,217,210,.16); border-radius:5px; padding:2px 5px; color:#c6f2ee; }}
main pre {{ background:#02070b; border:1px solid var(--line); border-radius:12px; padding:20px; overflow:auto; margin:22px 0; }}
main pre code {{ background:none; border:0; padding:0; color:#cfe8e5; font-size:12.5px; line-height:1.6; }}
main blockquote {{ margin:22px 0; padding:6px 0 6px 22px; border-left:2px solid var(--gold); color:#ece4d3; font-style:italic; }}
main blockquote p {{ margin:0; }}
main hr {{ border:0; border-top:1px solid var(--line); margin:42px 0; }}
main h2 + p, main h3 + p {{ color:#cbd5d7; }}
.table-wrap {{ overflow-x:auto; margin:22px 0 26px; border:1px solid var(--line); border-radius:12px; }}
table {{ border-collapse:collapse; width:100%; font:13.5px/1.55 var(--sans); }}
th {{ text-align:left; background:rgba(11,27,37,.95); color:var(--gold); padding:11px 13px; font:11px/1.4 var(--mono); letter-spacing:.08em; text-transform:uppercase; border-bottom:1px solid var(--line); vertical-align:top; }}
td {{ padding:11px 13px; border-bottom:1px solid var(--line); color:#c7d2d5; vertical-align:top; }}
tr:last-child td {{ border-bottom:0; }}
td strong {{ color:var(--ink); }}
footer {{ border-top:1px solid var(--line); padding:28px 0 46px; color:var(--faint); font:13px/1.7 var(--sans); }}
footer a {{ color:var(--muted); }}
.foot {{ display:flex; flex-wrap:wrap; justify-content:space-between; gap:18px; }}
@media (max-width:980px) {{
  .layout {{ grid-template-columns:1fr; gap:26px; padding-top:28px; }}
  aside.toc {{ position:static; max-height:none; border:1px solid var(--line); border-radius:12px; padding:16px 18px; background:var(--panel); }}
  nav.top {{ display:none; }}
}}
@media (max-width:640px) {{
  body {{ font-size:16px; }}
  .wrap {{ padding:0 16px; }}
  .cover {{ padding-top:42px; }}
  .cover .sub {{ font-size:20px; }}
}}
@media print {{
  body {{ background:#fff; color:#111; font-size:11pt; }}
  header.top, aside.toc, .cover .actions, footer {{ display:none; }}
  .wrap {{ max-width:none; padding:0; }}
  .layout {{ display:block; padding:0; }}
  main a {{ color:#111; text-decoration:underline; }}
  main code, main pre, th, td {{ background:#f4f4f4; color:#111; border-color:#bbb; }}
  main p, main li, td {{ color:#111; }}
}}
</style>
</head>
<body>
<header class="top">
  <div class="wrap bar">
    <a class="brand" href="aegis-overview.html"><img src="assets/brand/qat-mark-512.png" alt="" /><span><b>QAT</b> <small>AEGIS · WHITE PAPER</small></span></a>
    <nav class="top" aria-label="Primary">
      <a href="aegis-overview.html">Overview</a>
      <a href="https://gptdiamondsridge-gif.github.io/qat/aegis.html">Proof Theatre</a>
      <a href="AEGIS_CLAIMS.md">Claim ledger</a>
      <a href="https://github.com/Yousofalali/qat/pull/83">PR #83</a>
    </nav>
  </div>
</header>
<div class="wrap">
  <section class="cover">
    <p class="kicker">QAT AEGIS · WHITE PAPER v1.0 · PREVIEW · AQABA, JORDAN</p>
    <h1>{title}</h1>
    <p class="sub">Intent is a claim. Effect is evidence.</p>
    <p class="meta">27 December 2026 · Yousof Almalkawi · STEADYWORK<br />This is a working preview and research agenda, not an audit, production boundary or standard. Every claim is bounded by <a href="AEGIS_CLAIMS.md">the claim ledger</a>.</p>
    <div class="actions">
      <a class="cta gold" href="https://gptdiamondsridge-gif.github.io/qat/aegis.html">Open the Proof Theatre ↗</a>
      <a class="cta" href="https://github.com/Yousofalali/qat/pull/83">Review PR #83 ↗</a>
      <a class="cta" href="AEGIS_CLAIMS.md">Claim ledger ↗</a>
      <a class="cta" href="COMMAND_RECONCILIATION.md">Command reconciliation ↗</a>
    </div>
  </section>
  <div class="layout">
    <aside class="toc" aria-label="Contents">
      <h2>Contents</h2>
      {toc}
    </aside>
    <main>
{content}
    </main>
  </div>
</div>
<footer>
  <div class="wrap foot">
    <div>QAT · قَطّ — intent is a claim. Effect is evidence.<br />Built in Aqaba, Jordan · STEADYWORK</div>
    <div><a href="AEGIS_CLAIMS.md">Claims</a> · <a href="EMAIL_FEEDBACK.md">Email feedback</a> · <a href="WHY_QAT.md">Frontier agenda</a> · <a href="COMMAND_RECONCILIATION.md">Reconciliation</a> · <a href="https://steadywrk.app/yousof">Contact</a></div>
  </div>
</footer>
</body>
</html>
"""


def main() -> None:
    markdown = SRC.read_text(encoding="utf-8")
    title, content, toc = convert(markdown)
    toc_html = "\n".join(
        f'<a class="l{level}" href="#{anchor}">{html.escape(text)}</a>'
        for level, anchor, text in toc
    )
    page = TEMPLATE.format(title=html.escape(title), content=content, toc=toc_html)
    DST.write_text(page, encoding="utf-8")
    print(f"wrote {DST} ({DST.stat().st_size} bytes, {len(toc)} TOC entries)")


if __name__ == "__main__":
    main()
