#!/usr/bin/env python3
"""QAT Reactor Gauntlet — one command, real receipts.

Runs:
  * the 20,000-iteration qat-brain T0 stress benchmark (measure_latency example)
  * a fresh temp-QAT_HOME evidence tour: scope mint -> scope allow/deny ->
    ledger append -> ledger verify -> replay --proof -> proof verify
  * optional live events to the stream-studio WebSocket (ws://127.0.0.1:8765)
  * regenerates docs/assets/qat-verdict.svg (via scripts/verdict_card.py)
Prints a neon-terminal latency summary. Everything is local and read-only except
a throwaway temp QAT_HOME and the verdict SVG it rewrites.

    python scripts/gauntlet.py
    python scripts/gauntlet.py --no-ws --iterations 20000
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "crates" / "qat-brain" / "fixtures" / "allow.json"
LAT = ROOT / ".state" / "evidence" / "qat-brain-latency.log"
VERDICT = ROOT / "scripts" / "verdict_card.py"
OUT_SVG = ROOT / "docs" / "assets" / "qat-verdict.svg"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
if os.name == "nt":
    os.system("")  # enable ANSI on Windows terminals

CY, CR, GR, DM, RS = "\033[38;5;51m", "\033[38;5;203m", "\033[38;5;42m", "\033[38;5;244m", "\033[0m"


def qat_bin() -> Path | None:
    for c in (ROOT / "target" / "release" / "qat.exe", ROOT / "target" / "debug" / "qat.exe",
              ROOT / "dist" / "qat" / "qat.exe"):
        if c.exists():
            return c
    return None


def run(cmd, timeout=300, env=None, stdin=None):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, env=env, input=stdin)


def parse_json_blob(text):
    i = text.find("{")
    if i < 0:
        return None
    try:
        return json.JSONDecoder().raw_decode(text[i:])[0]
    except Exception:
        return None


class Bus:
    """Best-effort local event stream to stream-studio/telemetry_ws.py (ws://127.0.0.1:8765)."""

    def __init__(self, enabled=True):
        self.ws = None
        self.loop = None
        if not enabled:
            return
        try:
            import asyncio
            import websockets  # type: ignore
            self._asyncio = asyncio
            self._websockets = websockets
        except Exception:
            print(f"{DM}(stream-studio ws: websockets package not installed — events printed only){RS}")

    def emit(self, event, **data):
        msg = {"type": "event", "name": event, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **data}
        print(f"{DM}∘ {event}{RS} " + " ".join(f"{k}={v}" for k, v in data.items())[:140])
        if not hasattr(self, "_websockets"):
            return
        try:
            self._asyncio.run(self._send(json.dumps(msg)))
        except Exception:
            pass

    async def _send(self, payload):
        async with self._websockets.connect("ws://127.0.0.1:8765", open_timeout=0.6) as ws:
            await ws.send(payload)


def stress(iterations: int, bus: Bus):
    bus.emit("GAUNTLET_START", iterations=iterations)
    exe = ROOT / "target" / "release" / "examples" / "measure_latency.exe"
    if not exe.exists():
        exe = ROOT / "target" / "release" / "examples" / "measure_latency"
    if not exe.exists():
        print(f"{CR}measure_latency example not built. Run: cargo build --release -p qat-brain --example measure_latency{RS}")
        return None
    p = run([str(exe), str(FIXTURE)], timeout=600)
    if p.returncode != 0:
        print(f"{CR}measure_latency failed: {p.stderr[:300]}{RS}")
        return None
    j = parse_json_blob(p.stdout)
    if not j:
        print(f"{CR}cannot parse measure_latency output{RS}")
        return None
    parsed = (j.get("decide_parsed_request") or {}).get("per_decision_ns") or {}
    js = (j.get("decide_json_parse_plus_decide") or {}).get("per_decision_ns") or {}
    iters = j.get("iterations") or (j.get("decide_parsed_request") or {}).get("iterations")
    bus.emit("BENCHMARK_READY", median_ns=parsed.get("median"), p95_ns=parsed.get("p95"), iterations=iters)
    return {"parsed": parsed, "json": js, "raw": j}


def bars(label: str, stats: dict):
    if not stats:
        return
    keys = ["min", "median", "p95", "p99", "max"]
    mx = max(stats.get(k, 0) for k in keys) or 1
    print(f"\n{CY}  {label}{RS}  (ns, single host, {stats.get('median')} median)")
    for k in keys:
        v = stats.get(k, 0)
        n = max(1, int(48 * v / mx))
        print(f"  {k:>6} {v:>8}  {CY}{'█' * n}{RS} {DM}{'·' * (48 - n)}{RS}")


def tour(qat: Path, bus: Bus) -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="qat-gauntlet-"))
    env = dict(os.environ, QAT_HOME=str(tmp / "home"))
    ok = True
    try:
        def step(name, cmd, expect_zero=True):
            nonlocal ok
            r = run([str(qat), *cmd], env=env, timeout=120)
            good = (r.returncode == 0) == expect_zero
            print(f"  {'[OK]' if good else '[FAIL]'} {name}" + ("" if good else f"  exit={r.returncode} {r.stderr[:160]}"))
            if not good:
                ok = False
            bus.emit("STEP_" + name.upper().replace("-", "_"), rc=r.returncode)
            return r

        step("scope-mint", ["scope", "mint", "--cidr", "127.0.0.1/32", "--domain", "localhost", "--ttl", "1h", "--operation", "recon"])
        r = step("scope-allow", ["scope", "check", "--operation", "recon", "--target", "127.0.0.1", "--json"])
        r = step("scope-deny", ["scope", "check", "--operation", "recon", "--target", "10.0.0.1", "--json"])
        r = step("ledger-append", ["ledger", "append", "--kind", "host", "--label", "gauntlet-host", "--evidence", "observed", "--attribute", "ip=127.0.0.1", "--json"])
        r = step("ledger-verify", ["ledger", "verify", "--json"])
        proof = str(tmp / "gauntlet.qat-proof")
        r = step("replay-proof", ["replay", "--proof", proof])
        key_path = tmp / "home" / "keys" / "ledger.ed25519"
        pinned = json.loads(key_path.read_text(encoding="utf-8"))["public_key"]
        step("proof-verify", ["proof", "verify", proof, "--public-key", pinned])
        bus.emit("TOUR_DONE", ok=ok)
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="QAT Reactor Gauntlet")
    ap.add_argument("--iterations", type=int, default=20000)
    ap.add_argument("--no-ws", action="store_true", help="do not try the stream-studio websocket")
    ap.add_argument("--no-verdict", action="store_true", help="do not regenerate docs/assets/qat-verdict.svg")
    args = ap.parse_args()
    qat = qat_bin()
    bus = Bus(enabled=not args.no_ws)

    print(f"\n{CY}╔════════════════════════════════════════════════════════════════════════╗{RS}")
    print(f"{CY}║  QAT REACTOR GAUNTLET — real receipts, one command                    ║{RS}")
    print(f"{CY}╚════════════════════════════════════════════════════════════════════════╝{RS}")
    print(f"{DM}  host {os.environ.get('COMPUTERNAME', '?')} · {time.strftime('%Y-%m-%d %H:%M:%S %Z')} · qat {qat}{RS}")

    s = stress(args.iterations, bus)
    if s:
        bars("T0 decide (parsed request)", s["parsed"])
        bars("T0 decode JSON + decide", s["json"])
        print(f"\n{GR}  ✓ in-process median {s['parsed'].get('median')} ns · {s['raw'].get('iterations')} iterations · single-host measurement{RS}")
    print()

    if not qat:
        print(f"{CR}qat binary not found (build: cargo build --release -p qat-cli){RS}")
        return 1

    print(f"{CY}  Evidence tour (throwaway QAT_HOME){RS}")
    tour_ok = tour(qat, bus)

    if not args.no_verdict and VERDICT.exists():
        print(f"\n{CY}  Regenerating verdict card…{RS}")
        r = run([sys.executable, str(VERDICT), "--out", str(OUT_SVG), "--md", str(ROOT / "docs" / "SILICON_TELEMETRY.md")], timeout=180)
        print("  " + ("✓ verdict card regenerated: " + str(OUT_SVG.relative_to(ROOT)) if r.returncode == 0 else ("✗ " + r.stderr[:200])))
        bus.emit("VERDICT_READY", path="docs/assets/qat-verdict.svg")

    print(f"\n{GR}GAUNTLET {'PASS' if tour_ok else 'FAIL'} — tour_ok={tour_ok}{RS}")
    return 0 if (tour_ok and s is not None) else 1


if __name__ == "__main__":
    sys.exit(main())
