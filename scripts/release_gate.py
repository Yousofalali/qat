#!/usr/bin/env python3
"""QAT v1.1.0 release gate — read-only readiness check.

Uses only the public GitHub API via the local `gh` CLI (already-authenticated
operator session) plus an unauthenticated fetch of the public profile page.
It reads no secrets, writes nothing, and never posts/tags/releases.

Checks
  1. QAT CI + Release workflow runs on the target commit (default 34f0283).
  2. Whether tag / release v1.1.0 already exists.
  3. steadywrk PR #2317 merged (1423ea57); production deployment status;
     whether https://steadywrk.app/yousof shows the QAT repo link.
  4. qat-brain presence in the local public clone.

Exit code 0 only when everything is green (ready to tag/release).
`--wait N` polls up to N times (default interval 20 s).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

# Windows consoles default to cp1252; the checklist uses a few unicode glyphs.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

QAT_REPO = "Yousofalali/qat"
SW_REPO = "Yousofalali/steadywrk"
DEFAULT_COMMIT = "auto"  # current public main; pass --commit <sha> to pin one
SW_MERGE_SHA = "1423ea57"
SW_PR = 2317
PROFILE_URL = "https://steadywrk.app/yousof"
QAT_LINK = "github.com/Yousofalali/qat"
DEFAULT_PUBLIC_DIR = r"C:\Users\example\Desktop\QATT\qat-public"
TARGET_TAG = "v1.1.0"


def run(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found on PATH"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s: {' '.join(cmd)}"


def gh_json(args: list[str], timeout: int = 60):
    """Run `gh ... --json ... --jq .` style via raw JSON output; return parsed or None."""
    code, out, err = run(["gh", *args], timeout=timeout)
    if code != 0:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def gh_raw(args: list[str], timeout: int = 60):
    code, out, _ = run(["gh", *args], timeout=timeout)
    return out if code == 0 else None


def status_word(status: str, conclusion: str | None) -> str:
    if status == "completed":
        return "OK" if conclusion == "success" else f"FAIL ({conclusion or 'no conclusion'})"
    return status.upper()


def check_qat_runs(commit: str) -> dict:
    """CI + Release run status on the target commit."""
    res = {"commit": commit, "ci": None, "release": None, "runs": []}
    # `gh run list --commit` only matches full SHAs reliably; list recent runs and
    # filter by prefix so short and full SHAs both work.
    allruns = gh_json(["run", "list", "--repo", QAT_REPO, "--limit", "40",
                       "--json", "databaseId,name,status,conclusion,headSha,event,createdAt"])
    if allruns is None:
        res["error"] = "gh run list failed (not authenticated? gh missing?)"
        return res
    data = [r for r in allruns if (r.get("headSha") or "").startswith(commit)]
    res["runs"] = data
    for r in data:
        n = (r.get("name") or "").lower()
        if n == "ci" and res["ci"] is None:
            res["ci"] = r
        if n == "release" and res["release"] is None:
            res["release"] = r
    return res


def check_tag() -> dict:
    """Does tag/release v1.1.0 exist yet?"""
    tag = gh_raw(["api", f"repos/{QAT_REPO}/git/ref/tags/{TARGET_TAG}"])
    rel = gh_json(["release", "view", TARGET_TAG, "--repo", QAT_REPO,
                   "--json", "tagName,name,url,publishedAt,isDraft,assets"])
    return {"tag_exists": bool(tag and tag.strip()), "release": rel}


def check_steadywrk() -> dict:
    pr = gh_json(["pr", "view", str(SW_PR), "--repo", SW_REPO,
                  "--json", "state,mergedAt,mergeCommit,url"])
    res = {"pr": pr, "commit_status": None, "deployments": [], "profile_has_qat": None}
    if pr and pr.get("mergeCommit"):
        sha = (pr["mergeCommit"] or {}).get("oid")
        if sha:
            st = gh_json(["api", f"repos/{SW_REPO}/commits/{sha}/status"])
            res["commit_status"] = {"sha": sha, "state": (st or {}).get("state"),
                                    "statuses": [{k: x.get(k) for k in ("context", "state")}
                                                 for x in ((st or {}).get("statuses") or [])]}
            deps = gh_json(["api", f"repos/{SW_REPO}/deployments?sha={sha}&per_page=30"])
            for d in deps or []:
                if "production" not in (d.get("environment") or ""):
                    continue
                sid = d.get("id")
                sts = gh_json(["api", f"repos/{SW_REPO}/deployments/{sid}/statuses"]) or []
                cur = sts[0] if sts else {}
                res["deployments"].append({"id": sid, "environment": d.get("environment"),
                                           "state": cur.get("state"),
                                           "created_at": d.get("created_at")})
    try:
        req = urllib.request.Request(PROFILE_URL + "?release_gate=" + str(int(time.time())),
                                     headers={"User-Agent": "qat-release-gate/1.0"})
        html = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
        res["profile_has_qat"] = QAT_LINK in html
    except Exception as exc:  # network hiccup: unknown, not failure of product
        res["profile_error"] = str(exc)
    return res


def check_public_clone(public_dir: str) -> dict:
    p = Path(public_dir)
    out = {"dir": str(p), "exists": p.exists(), "brain": (p / "crates" / "qat-brain").exists(),
           "head": None}
    if p.exists():
        code, so, _ = run(["git", "-C", str(p), "rev-parse", "--short", "HEAD"], timeout=20)
        out["head"] = so.strip() if code == 0 else None
    return out


def resolve_head() -> str:
    """Current public main sha (short)."""
    ref = gh_json(["api", f"repos/{QAT_REPO}/git/ref/heads/main"])
    sha = ((ref or {}).get("object") or {}).get("sha") or ""
    return sha[:7] or "unknown"


def build_report(commit: str, public_dir: str) -> dict:
    q = check_qat_runs(commit)
    t = check_tag()
    s = check_steadywrk()
    c = check_public_clone(public_dir)

    checks = {
        "qat_ci_green": bool(q.get("ci") and q["ci"].get("status") == "completed"
                             and q["ci"].get("conclusion") == "success"),
        "qat_release_workflow_green": bool(q.get("release") and q["release"].get("status") == "completed"
                                           and q["release"].get("conclusion") == "success"),
        "qat_ci_any": bool(q.get("ci")),
        "qat_release_any": bool(q.get("release")),
        "tag_v1_1_0_exists": t["tag_exists"],
        "release_v1_1_0_exists": bool(t.get("release")),
        "steadwrk_pr_merged": bool(s.get("pr") and s["pr"].get("state") == "MERGED"),
        "steadwrk_deploy_success": any(d.get("state") == "success" for d in s.get("deployments", [])),
        "profile_shows_qat": s.get("profile_has_qat") is True,
        "public_clone_has_qat_brain": bool(c.get("brain")),
    }
    ready = (checks["qat_ci_green"] and checks["qat_release_workflow_green"]
             and checks["steadwrk_pr_merged"] and checks["steadwrk_deploy_success"]
             and checks["profile_shows_qat"])
    return {"generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "commit": commit, "checks": checks, "ready": ready,
            "qat_runs": q, "tag": t, "steadywrk": s, "public_clone": c}


def render(rep: dict) -> str:
    c = rep["checks"]
    q = rep["qat_runs"]
    s = rep["steadywrk"]
    lines = []
    lines.append("QAT v1.1.0 RELEASE GATE — read-only")
    lines.append(f"generated: {rep['generated_utc']}   commit: {rep['commit']}")
    lines.append("")
    lines.append("QAT workflow runs on commit:")
    for key, label in (("ci", "CI"), ("release", "Release")):
        r = q.get(key)
        if not r:
            lines.append(f"  [ ] {label:<8} — no run found for this commit")
        else:
            st = status_word(r.get("status", ""), r.get("conclusion"))
            mark = "OK " if st == "OK" else ("..." if r.get("status") != "completed" else "FAIL")
            lines.append(f"  [{mark}] {label:<8} — {r.get('status')} / {r.get('conclusion') or '—'}  id={r.get('databaseId')}")
    lines.append("")
    lines.append("steadywrk / yousof:")
    pr = s.get("pr") or {}
    lines.append(f"  [{'OK ' if pr.get('state') == 'MERGED' else '.. '}] PR #{SW_PR}: {pr.get('state') or 'unknown'}  mergedAt={pr.get('mergedAt')}")
    if s.get("commit_status"):
        cs = s["commit_status"]
        lines.append(f"  [{('OK ' if cs['state'] == 'success' else '.. ')}] commit {cs['sha'][:8]} combined status: {cs['state']}")
    for d in s.get("deployments", []):
        lines.append(f"  [{'OK ' if d.get('state') == 'success' else '.. '}] deployment {d.get('environment')} → {d.get('state')}  ({d.get('created_at')})")
    if s.get("profile_has_qat") is True:
        lines.append(f"  [OK ] {PROFILE_URL} contains {QAT_LINK}")
    elif s.get("profile_has_qat") is False:
        lines.append(f"  [.. ] {PROFILE_URL} does NOT yet contain {QAT_LINK}")
    else:
        lines.append(f"  [?? ] profile fetch: {s.get('profile_error')}")
    lines.append("")
    lines.append("qat-brain in public clone: " + ("YES" if c.get("public_clone_has_qat_brain") else "no")
                 + f"  ({rep['public_clone']['dir']}, head={rep['public_clone'].get('head')})")
    lines.append("tag v1.1.0 exists: " + str(c["tag_v1_1_0_exists"])
             + " | v1.1.0 release exists: " + str(c["release_v1_1_0_exists"]))
    lines.append("")
    if rep["ready"]:
        lines.append("GATE: READY — all green. Suggested next commands (run in the public clone):")
        lines.append("  git tag -a v1.1.0 -m \"QAT v1.1.0 — qat-brain T0\"")
        lines.append("  git push origin v1.1.0")
        lines.append("  gh release create v1.1.0 --repo Yousofalali/qat --title \"QAT v1.1.0 — qat-brain T0\" --notes-file <notes.md>")
    else:
        lines.append("GATE: NOT READY — wait for [] / .. items, then re-run: python scripts/release_gate.py")
        lines.append("When green, the script prints the exact tag/release commands.")
    lines.append("")
    lines.append("(read-only: this script never tags, releases, merges, or writes any remote state)")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="QAT v1.1.0 read-only release gate")
    ap.add_argument("--commit", default=DEFAULT_COMMIT, help="QAT commit to check (default 34f0283)")
    ap.add_argument("--public-dir", default=DEFAULT_PUBLIC_DIR)
    ap.add_argument("--json", action="store_true", help="emit machine JSON instead of the checklist")
    ap.add_argument("--wait", type=int, default=0, help="poll up to N times (default 0 = once)")
    ap.add_argument("--interval", type=int, default=20, help="seconds between polls (default 20)")
    args = ap.parse_args()
    if args.commit == "auto":
        args.commit = resolve_head()

    rep = build_report(args.commit, args.public_dir)
    tries = 0
    while not rep["ready"] and tries < args.wait:
        tries += 1
        print(render(rep), flush=True)
        print(f"-- not ready; sleeping {args.interval}s ({tries}/{args.wait}) --", flush=True)
        time.sleep(args.interval)
        rep = build_report(args.commit, args.public_dir)

    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(render(rep))
    return 0 if rep["ready"] else 1


if __name__ == "__main__":
    sys.exit(main())
