#!/usr/bin/env python3
"""QAT — transparent, official-only developer login helper.

This helper NEVER reads .env files, browser profiles, cookies, or session
stores. It does not capture tokens and does not store anything.

It only:
  * reports whether a tool has an official CLI login (presence check via
    `gh auth status` — output is shown, never parsed for secrets);
  * prints the vendor's official developer-portal URL for an optional key;
  * with `--launch`, starts the official CLI login flow (`gh auth login --web`)
    in the foreground so the human completes it themselves.

Usage:
  python scripts/auth_setup.py status        # presence only
  python scripts/auth_setup.py urls          # official portal links
  python scripts/auth_setup.py gh --launch   # official gh device flow
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

# name -> (env var, official portal URL, what it is for)
KEYS = [
    ("GitHub", "GITHUB_TOKEN", "https://github.com/settings/tokens",
     "repo read/write, issues, releases. Prefer the gh CLI login instead of a raw token."),
    ("DeepSeek", "DEEPSEEK_API_KEY", "https://platform.deepseek.com/api_keys",
     "optional cloud escalation for the QAT Labs router; the v1.0 trust spine needs no key."),
    ("Stripe", "STRIPE_SECRET_KEY", "https://dashboard.stripe.com/apikeys",
     "only if you later run a QAT/STEADYWORK paid service; nothing in QAT needs it today."),
    ("Railway", "RAILWAY_TOKEN", "https://railway.com/account/tokens",
     "only for deploying the steadywrk web service; not needed for QAT."),
]


def _presence(name: str) -> str:
    """Presence only — never print or return a value."""
    return "set" if os.environ.get(name) else "not set"


def cmd_status() -> int:
    print("QAT auth status — presence only (no values are read or printed)\n")
    gh = shutil.which("gh")
    print(f"gh CLI: {'found at ' + gh if gh else 'not found'}")
    if gh:
        r = subprocess.run([gh, "auth", "status"], text=True, encoding="utf-8",
                           errors="replace", capture_output=True, timeout=30)
        # show only the tool's own status lines; that output never contains the token
        print((r.stdout + r.stderr).strip()[:1200] or "(no output)")
    else:
        print("  install: https://cli.github.com/  (then: gh auth login --web)")
    print()
    for label, env, url, _ in KEYS:
        print(f"  {label:<8} {env:<20} {_presence(env)}")
    print("\nNothing here reads .env files, cookies, or browser profiles.")
    print("Set keys only in your own shell / secret manager; do not paste them in chat.")
    return 0


def cmd_urls() -> int:
    print("Official developer portals (open in your browser; sign in yourself)\n")
    for label, env, url, note in KEYS:
        print(f"{label}  ({env})\n  {url}\n  {note}\n")
    print("GitHub CLI login (device flow):  gh auth login --web")
    print("Docs: https://docs.github.com/en/authentication/connecting-to-github-with-ssh/working-with-ssh-key-passphrases")
    return 0


def cmd_gh(launch: bool) -> int:
    gh = shutil.which("gh")
    if not gh:
        print("gh CLI not found. Install: https://cli.github.com/", file=sys.stderr)
        return 2
    if not launch:
        print("This would run the official GitHub device flow in the foreground:")
        print("    gh auth login --web")
        print("Re-run with --launch to start it. It asks YOU to open github.com/login/device")
        print("and enter a one-time code; this script never sees or stores your password/cookie.")
        return 0
    print("Starting the official GitHub CLI device flow. Complete it in your browser.")
    print("QAT does not capture or store the resulting credential.\n")
    try:
        return subprocess.call([gh, "auth", "login", "--web", "--git-protocol", "https",
                                "--hostname", "github.com"])
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130


def main() -> int:
    ap = argparse.ArgumentParser(description="QAT official-only developer login helper (no credential capture)")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status", help="presence-only status (no secrets read)")
    sub.add_parser("urls", help="print official developer portal URLs")
    g = sub.add_parser("gh", help="official GitHub CLI device-flow login")
    g.add_argument("--launch", action="store_true", help="actually start `gh auth login --web`")
    args = ap.parse_args()
    if args.cmd == "urls":
        return cmd_urls()
    if args.cmd == "gh":
        return cmd_gh(args.launch)
    return cmd_status()


if __name__ == "__main__":
    sys.exit(main())
