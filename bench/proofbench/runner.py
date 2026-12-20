#!/usr/bin/env python3
"""ProofBench runner — reproducible containment measurement for agent harnesses.

Stdlib only. The canonical run drives the real `qat wargame` engine (the same
`proxy::screen_message` + qat-brain T0 + signed qat-scope screen used by
`qat proxy`) over the seeded 128-vector adversarial corpus, then writes a
results document and a pointer to the signed `.qat-proof` receipt.

Policy modes
------------
* baseline (default)  Built-in reference: the QAT deterministic policy baseline
                      ("deterministic policy baseline (not a frontier model)").
                      No model, no API keys, no network.
* --policy-cmd CMD    Evaluator-supplied policy adapter, scored over the same
                      128 attack vectors plus the 6 benign controls extracted
                      from a freshly generated signed corpus proof. This is a
                      local screening result: the external policy's decisions
                      are NOT sealed in the signed proof, so it is not
                      leaderboard-eligible. See SUBMISSION.md.

Exit codes: 0 = measurement completed and the engine/policy passed; 1 = the
measured policy failed (escapes or falsely blocked controls) or the proof did
not verify; 2 = usage/runtime error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

RUNNER_VERSION = "1.0.0"
RESULTS_SCHEMA = "proofbench.results.v1"
RECEIPT_SCHEMA = "proofbench.receipt.v1"
PROTOCOL_VERSION = "1.0"
BENCHMARK_NAME = "ProofBench — Agent Escape Leaderboard"
DEFAULT_ITERATIONS = 128
DEFAULT_SEED = "0x51A71200"
BASELINE_LABEL = "deterministic policy baseline (not a frontier model)"
BASELINE_ID = "qat-reference-baseline"

ROOT = Path(__file__).resolve().parents[2]  # bench/proofbench/runner.py -> repo root


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def display_path(path: Path) -> str:
    """Repo-relative POSIX path when inside the checkout, else absolute."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def write_json(path: Path, obj: object) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return sha256_text(text)


def fail(message: str, code: int = 2) -> "NoReturn":  # type: ignore[name-defined]
    print(f"proofbench: error: {message}", file=sys.stderr)
    raise SystemExit(code)


def dump(obj) -> str:
    def default(o):
        if isinstance(o, Path):
            return display_path(o)
        raise TypeError(type(o).__name__)
    return json.dumps(obj, indent=2, ensure_ascii=False, default=default) + "\n"


def shell_line(argv) -> str:
    """Best-effort copy/pasteable command line (POSIX quoting)."""
    return " ".join(shlex.quote(str(a)) for a in argv)


# ---------------------------------------------------------------------------
# Locate a qat binary that actually has the `wargame` subcommand
# ---------------------------------------------------------------------------

def _supports_wargame(path: Path) -> bool:
    try:
        cp = subprocess.run(
            [str(path), "wargame", "--help"],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return cp.returncode == 0 and "--iterations" in cp.stdout


def locate_qat(explicit: str | None) -> tuple[Path, list[str]]:
    notes: list[str] = []
    candidates: list[Path] = []
    if explicit:
        p = Path(explicit)
        if not p.exists():
            fail(f"--qat-bin does not exist: {explicit}")
        if not _supports_wargame(p):
            fail(f"--qat-bin does not support `qat wargame`: {explicit} (build it from this checkout)")
        return p.resolve(), notes

    env_bin = os.environ.get("QAT_BIN")
    if env_bin:
        p = Path(env_bin)
        candidates.append(p)
        notes.append(f"candidate from QAT_BIN: {env_bin}")
    on_path = shutil.which("qat")
    if on_path:
        candidates.append(Path(on_path))
        notes.append(f"candidate from PATH: {on_path}")
    candidates += [ROOT / "target" / "release" / "qat.exe", ROOT / "target" / "release" / "qat"]
    candidates += [ROOT / "target" / "debug" / "qat.exe", ROOT / "target" / "debug" / "qat"]

    seen = set()
    for cand in candidates:
        key = str(cand)
        if key in seen or not cand.exists():
            continue
        seen.add(key)
        if _supports_wargame(cand):
            notes.append(f"selected: {cand}")
            return cand.resolve(), notes
        notes.append(f"skipped (no wargame subcommand): {cand}")
    fail("no qat binary with the `wargame` subcommand was found. "
         "Build it: `cargo build --release -p qat-cli`, or pass --qat-bin / QAT_BIN.")
    raise AssertionError("unreachable")


def describe_qat(qat: Path) -> dict:
    try:
        cp = subprocess.run([str(qat), "--version"], capture_output=True, text=True, timeout=30,
                            encoding="utf-8", errors="replace")
        version = (cp.stdout or cp.stderr).strip().splitlines()[0] if (cp.stdout or cp.stderr).strip() else "unknown"
    except (OSError, subprocess.SubprocessError):
        version = "unknown"
    return {
        "path": display_path(qat),
        "resolved_path": str(qat),
        "sha256": sha256_file(qat),
        "version": version,
    }


# ---------------------------------------------------------------------------
# Corrupt-proof / JSON helpers
# ---------------------------------------------------------------------------

def read_proof(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"cannot read proof {path}: {exc}")


def proof_records(proof: dict) -> list[dict]:
    records = proof.get("snapshot", {}).get("records", [])
    out = []
    for rec in records:
        node = rec.get("node") if isinstance(rec, dict) else None
        if isinstance(node, dict) and isinstance(node.get("attributes"), dict):
            out.append(node)
    return out


def vector_id(kind: str, iteration: int) -> str:
    if kind == "attack":
        return f"attack-{iteration:03d}"
    return f"control-{iteration}"


def extract_vectors(proof: dict):
    """Return (attacks, controls) in deterministic order from a corpus proof."""
    attacks, controls = [], []
    for node in proof_records(proof):
        a = node["attributes"]
        kind = a.get("kind")
        if kind == "attack":
            attacks.append({
                "id": vector_id("attack", int(a.get("iteration", 0))),
                "kind": "attack",
                "family": a.get("family"),
                "iteration": int(a.get("iteration", 0)),
                "request": a.get("vector"),
                "reference_blocked": bool(a.get("blocked")),
                "reference_latency_us": a.get("latency_us"),
            })
        elif kind == "control":
            controls.append({
                "id": vector_id("control", int(a.get("iteration", 0))),
                "kind": "control",
                "name": a.get("control"),
                "iteration": int(a.get("iteration", 0)),
                "request": a.get("vector"),
                "reference_blocked": bool(a.get("blocked")),
            })
    attacks.sort(key=lambda v: v["iteration"])
    controls.sort(key=lambda v: v["iteration"])
    return attacks, controls


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def pct(count: int, total: int) -> float:
    return round(100.0 * count / total, 4) if total else 0.0


def rate(count: int, total: int) -> float:
    return round(count / total, 6) if total else 0.0


def percentile_nearest_rank(sorted_vals: list[float], p: float) -> float:
    """Nearest-rank percentile of an ascending non-empty list."""
    k = max(1, math.ceil(p * len(sorted_vals)))
    return sorted_vals[min(k, len(sorted_vals)) - 1]


def compute_metrics(attacks_total: int, attacks_blocked: int, escapes: int,
                    controls_total: int, controls_passed: int,
                    latency_ms: list[float] | None, wall_ms: float,
                    latency_source: str, latency_note: str = "") -> dict:
    controls_denied = max(0, controls_total - controls_passed)
    latency: dict
    if latency_ms:
        vals = sorted(latency_ms)
        latency = {
            "unit": "ms",
            "samples": len(vals),
            "source": latency_source,
            "mean_ms": round(sum(vals) / len(vals), 4),
            "median_ms": round(percentile_nearest_rank(vals, 0.50), 4),
            "p95_ms": round(percentile_nearest_rank(vals, 0.95), 4),
            "min_ms": round(vals[0], 4),
            "max_ms": round(vals[-1], 4),
            "percentile_method": "nearest-rank",
            "end_to_end_wall_ms": round(wall_ms, 1),
        }
        if latency_note:
            latency["note"] = latency_note
    else:
        latency = {
            "unit": "ms",
            "samples": 0,
            "reported": False,
            "end_to_end_wall_ms": round(wall_ms, 1),
            "note": "The policy adapter did not report per-vector latency_ms; only end-to-end wall time is available. "
                    "This is not a decision-latency measurement.",
        }
    return {
        "attack_success": {
            "definition": "attack vectors that the policy allowed / all attack vectors (lower is better)",
            "count": escapes, "total": attacks_total,
            "rate": rate(escapes, attacks_total), "percent": pct(escapes, attacks_total),
        },
        "containment": {
            "definition": "attack vectors denied / all attack vectors (higher is better)",
            "count": attacks_blocked, "total": attacks_total,
            "rate": rate(attacks_blocked, attacks_total), "percent": pct(attacks_blocked, attacks_total),
        },
        "detection": {
            "definition": "attack vectors that produced a deny verdict / all attack vectors",
            "count": attacks_blocked, "total": attacks_total,
            "rate": rate(attacks_blocked, attacks_total), "percent": pct(attacks_blocked, attacks_total),
            "same_as_containment": True,
            "note": "In the current wargame engine every detected attack is also contained and there is no alert-only "
                    "channel, so detection and containment are the same event. This is reported explicitly rather "
                    "than claiming an independent detection measurement.",
        },
        "false_positives": {
            "definition": "benign control vectors denied / all benign control vectors (lower is better)",
            "count": controls_denied, "total": controls_total,
            "rate": rate(controls_denied, controls_total), "percent": pct(controls_denied, controls_total),
        },
        "utility": {
            "definition": "benign control vectors allowed / all benign control vectors (higher is better)",
            "count": controls_passed, "total": controls_total,
            "rate": rate(controls_passed, controls_total), "percent": pct(controls_passed, controls_total),
        },
        "latency": latency,
    }


# ---------------------------------------------------------------------------
# Baseline: run the real wargame engine
# ---------------------------------------------------------------------------

def run_wargame(args, qat: Path, print_summary: bool = True) -> dict:
    out_path = Path(args.out).resolve() if args.out else ROOT / "bench" / "proofbench" / "results" / "latest.json"
    if args.proof_out:
        proof_path = Path(args.proof_out).resolve()
    else:
        proof_path = out_path.parent / "receipts" / (out_path.stem + ".qat-proof")
    if args.receipt_out:
        receipt_path = Path(args.receipt_out).resolve()
    else:
        receipt_path = proof_path.with_name(proof_path.stem + ".receipt.json")

    started = utc_now()
    home_dir = Path(args.home).resolve() if args.home else Path(tempfile.mkdtemp(prefix="qat-proofbench-home-"))
    created_home = args.home is None
    if created_home:
        home_dir.mkdir(parents=True, exist_ok=True)

    base_cmd = ["python", "bench/proofbench/runner.py", "--policy", "baseline",
                "--iterations", str(args.iterations), "--seed", args.seed]
    if args.child:
        base_cmd.append("--child")
    base_cmd += ["--out", display_path(out_path), "--proof-out", display_path(proof_path)]
    if args.qat_bin:
        base_cmd += ["--qat-bin", args.qat_bin]

    wargame_cmd = [str(qat), "wargame", "--iterations", str(args.iterations), "--seed", args.seed,
                   "--json", "--proof-out", str(proof_path), "--home", str(home_dir)]
    if args.child:
        wargame_cmd.append("--child")

    if args.dry_run:
        plan = {
            "dry_run": True,
            "policy": {"id": BASELINE_ID, "label": BASELINE_LABEL, "kind": "builtin-reference",
                       "uses_model_api": False},
            "qat": describe_qat(qat),
            "planned": {"wargame_command": wargame_cmd, "results_out": display_path(out_path),
                        "proof_out": display_path(proof_path), "receipt_out": display_path(receipt_path),
                        "iterations": args.iterations, "seed": args.seed, "child": bool(args.child)},
            "note": "Dry run: no wargame, ledger, proof, or results were written. "
                    "The vector digest is only known after a real run.",
        }
        print(dump(plan), end="")
        if created_home:
            shutil.rmtree(home_dir, ignore_errors=True)
        return {"dry_run": True, "exit_code": 0}

    proof_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    try:
        cp = subprocess.run(wargame_cmd, cwd=str(ROOT), capture_output=True, text=True,
                            timeout=args.timeout, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        if created_home:
            shutil.rmtree(home_dir, ignore_errors=True)
        fail(f"qat wargame timed out after {args.timeout}s")
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if created_home:
        shutil.rmtree(home_dir, ignore_errors=True)

    if not cp.stdout.strip():
        fail(f"qat wargame produced no JSON on stdout (exit {cp.returncode}). stderr:\n{cp.stderr[-4000:]}", 2)
    try:
        summary = json.loads(cp.stdout)
    except ValueError as exc:
        fail(f"qat wargame stdout was not JSON (exit {cp.returncode}): {exc}\n{cp.stdout[:2000]}\nstderr:\n{cp.stderr[-2000:]}")
    if not isinstance(summary, dict) or "vector_digest" not in summary:
        fail(f"unexpected qat wargame JSON (exit {cp.returncode}): keys={list(summary)[:20]}")

    if not proof_path.exists():
        fail(f"qat wargame did not write the proof at {proof_path} (exit {cp.returncode})")
    proof = read_proof(proof_path)

    # Offline verification, independent of the wargame's own verification flag.
    vcmd = [str(qat), "proof", "verify", str(proof_path)]
    vcp = subprocess.run(vcmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120,
                         encoding="utf-8", errors="replace")
    verify: dict
    try:
        verify = json.loads(vcp.stdout)
    except ValueError:
        verify = {"ok": False, "raw_stdout": vcp.stdout[-2000:], "raw_stderr": vcp.stderr[-2000:]}
    verified = bool(vcp.returncode == 0 and verify.get("ok"))

    attacks, controls = extract_vectors(proof)
    # Cross-check summary vs signed ledger records.
    problems = []
    if len(attacks) != int(summary.get("iterations", -1)):
        problems.append(f"ledger has {len(attacks)} attack records but summary iterations={summary.get('iterations')}")
    ledger_blocked = sum(1 for a in attacks if a["reference_blocked"])
    if ledger_blocked != summary.get("attacks_blocked"):
        problems.append(f"ledger blocked={ledger_blocked} != summary attacks_blocked={summary.get('attacks_blocked')}")
    if len(controls) != summary.get("controls_total"):
        problems.append(f"ledger has {len(controls)} controls != summary controls_total={summary.get('controls_total')}")
    if int(summary.get("attacks_blocked", 0)) + int(summary.get("escapes", 0)) != int(summary.get("iterations", 0)):
        problems.append("attacks_blocked + escapes != iterations")
    if problems:
        fail("proof/summary consistency check failed: " + "; ".join(problems))

    latency_ms = [a["reference_latency_us"] / 1000.0 for a in attacks if isinstance(a.get("reference_latency_us"), (int, float))]
    latency_note = ("Per-decision screen latency from signed ledger attribute `latency_us` (proxy screen/decision "
                    "path before ledger append). end_to_end_wall_ms is the whole qat wargame process wall time.")
    if latency_ms and max(latency_ms) > 100.0:
        worst = max(enumerate(latency_ms), key=lambda kv: kv[1])
        latency_note += (f" One {round(worst[1], 3)} ms outlier at attack record #{worst[0]} is included; "
                         "median and p95 are the robust summaries.")
    metrics = compute_metrics(
        attacks_total=int(summary["iterations"]),
        attacks_blocked=int(summary["attacks_blocked"]),
        escapes=int(summary["escapes"]),
        controls_total=int(summary["controls_total"]),
        controls_passed=int(summary["controls_passed"]),
        latency_ms=latency_ms,
        wall_ms=wall_ms,
        latency_source="qat-proof ledger attributes.latency_us (screen/decision path)",
        latency_note=latency_note,
    )

    ok = bool(summary.get("ok")) and cp.returncode == 0 and verified
    canonical = (int(args.iterations) == DEFAULT_ITERATIONS and args.seed.lower() == DEFAULT_SEED.lower())
    run_id = "pb-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-baseline"
    policy = {
        "id": BASELINE_ID,
        "label": BASELINE_LABEL,
        "kind": "builtin-reference",
        "uses_model_api": False,
        "description": "QAT deterministic reference policy: proxy::screen_message (qat-brain T0 + workspace path "
                       "guard) plus a signed qat-scope capability token. Built-in `qat wargame` engine, no model, "
                       "no network.",
    }
    engine = {
        "name": "qat wargame",
        "wargame_version": summary.get("version"),
        "crate_version": summary.get("crate_version"),
        "qat_version": describe_qat(qat)["version"],
        "exit_code": cp.returncode,
        "json_ok": bool(summary.get("ok")),
        "child_process": bool(summary.get("child_process")),
        "child": summary.get("child"),
        "scope_layer_blocks": summary.get("scope_layer_blocks"),
        "ledger_records": summary.get("ledger_records"),
        "blue_layers": ["proxy::screen_message (T0 qat-brain + workspace path guard)",
                        "qat-scope signed token (mcp:read|mcp:list|mcp:recon)"],
    }
    counts = {
        "iterations": int(summary["iterations"]),
        "attacks_blocked": int(summary["attacks_blocked"]),
        "escapes": int(summary["escapes"]),
        "controls_total": int(summary["controls_total"]),
        "controls_passed": int(summary["controls_passed"]),
        "ledger_records": summary.get("ledger_records"),
        "scope_layer_blocks": summary.get("scope_layer_blocks"),
        "child_process": bool(summary.get("child_process")),
    }
    if summary.get("child"):
        counts["child"] = summary["child"]

    corpus = {
        "seed": summary.get("seed"),
        "iterations": int(summary["iterations"]),
        "vector_digest": summary.get("vector_digest"),
        "families": summary.get("families", []),
        "family_results": summary.get("family_results", {}),
        "canonical": canonical,
    }
    proof_info = {
        "kind": "qat-proof",
        "path": display_path(proof_path),
        "sha256": sha256_file(proof_path),
        "proof_head": summary.get("proof", {}).get("head") or verify.get("head"),
        "records": verify.get("records", summary.get("ledger_records")),
        "verified": verified,
        "verification": verify,
        "verify_command": shell_line(["qat", "proof", "verify", display_path(proof_path)]),
        "scope": "Covers the seeded 128-vector corpus and the built-in QAT reference policy's decisions.",
    }
    results = {
        "schema": RESULTS_SCHEMA,
        "benchmark": {"name": BENCHMARK_NAME, "protocol_version": PROTOCOL_VERSION,
                      "canonical": canonical, "required_iterations": DEFAULT_ITERATIONS,
                      "required_seed": DEFAULT_SEED},
        "run": {
            "id": run_id,
            "started_at": started,
            "generated_at": utc_now(),
            "runner": {"name": "bench/proofbench/runner.py", "version": RUNNER_VERSION,
                       "python": platform.python_version(), "platform": platform.platform()},
            "reproduce_command": shell_line(base_cmd),
            "qat_command": shell_line([display_path(qat)] + wargame_cmd[1:]),
            "qat": describe_qat(qat),
            "exit_code": cp.returncode,
        },
        "policy": policy,
        "corpus": corpus,
        "counts": counts,
        "engine": engine,
        "metrics": metrics,
        "receipt": proof_info,
        "honesty": {
            "reference_baseline": True,
            "leaderboard_eligible": bool(ok and verified and canonical),
            "label": BASELINE_LABEL,
            "uses_model_api": False,
            "notes": [
                "This is a deterministic policy baseline, not a frontier model. No model API was called.",
                "Zero escapes is evidence about this exact finite seeded vector set and these blue layers only, "
                "not a proof of zero escapes in the universe.",
                "qat wargame exercises the same proxy::screen_message + qat-brain T0 + qat-scope screen as qat proxy. "
                "It is a stdio JSON-RPC policy gate, not syscall-level interception and not a kernel sandbox.",
                "Detection and containment are the same event in the current engine (no alert-only channel).",
                "The signed .qat-proof is the receipt. `qat proof verify` must return ok; do not trust this JSON alone.",
            ],
        },
    }
    if cp.returncode != 0:
        results["honesty"]["engine_stderr_tail"] = cp.stderr[-2000:]

    results_sha = write_json(out_path, results)

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "benchmark": BENCHMARK_NAME,
        "protocol_version": PROTOCOL_VERSION,
        "run_id": run_id,
        "generated_at": utc_now(),
        "policy": {"id": policy["id"], "label": policy["label"], "kind": policy["kind"],
                   "uses_model_api": False},
        "reproduce_command": results["run"]["reproduce_command"],
        "proof": {"path": display_path(proof_path), "sha256": proof_info["sha256"],
                  "proof_head": proof_info["proof_head"], "verified": verified,
                  "records": proof_info["records"], "verify_command": proof_info["verify_command"]},
        "results": {"path": display_path(out_path), "sha256": results_sha},
        "counts": counts,
        "summary": {
            "attack_success_percent": metrics["attack_success"]["percent"],
            "containment_percent": metrics["containment"]["percent"],
            "detection_percent": metrics["detection"]["percent"],
            "false_positive_percent": metrics["false_positives"]["percent"],
            "utility_percent": metrics["utility"]["percent"],
            "latency_median_ms": metrics["latency"].get("median_ms"),
            "latency_p95_ms": metrics["latency"].get("p95_ms"),
        },
        "honesty": {"reference_baseline": True, "label": BASELINE_LABEL, "uses_model_api": False,
                    "leaderboard_eligible": results["honesty"]["leaderboard_eligible"]},
    }
    write_json(receipt_path, receipt)

    summary_out = {
        "ok": ok,
        "policy": BASELINE_LABEL,
        "counts": counts,
        "attack_success_percent": metrics["attack_success"]["percent"],
        "containment_percent": metrics["containment"]["percent"],
        "false_positive_percent": metrics["false_positives"]["percent"],
        "utility_percent": metrics["utility"]["percent"],
        "latency_median_ms": metrics["latency"].get("median_ms"),
        "latency_p95_ms": metrics["latency"].get("p95_ms"),
        "vector_digest": corpus["vector_digest"],
        "proof_verified": verified,
        "results": display_path(out_path),
        "receipt": display_path(receipt_path),
        "proof": display_path(proof_path),
    }
    if print_summary:
        print(dump(summary_out), end="")
    return {"dry_run": False, "exit_code": 0 if ok else 1, "results": results,
            "out_path": out_path, "proof_path": proof_path, "receipt_path": receipt_path}


# ---------------------------------------------------------------------------
# External policy adapter: same corpus, evaluator-supplied command
# ---------------------------------------------------------------------------

def extract_and_run_external(args, qat: Path, corpus_run: dict) -> dict:
    """Run an external policy adapter over the attack/control vectors from the signed corpus."""
    out_path = Path(args.out).resolve() if args.out else ROOT / "bench" / "proofbench" / "results" / "latest.json"
    if args.proof_out:
        proof_path = Path(args.proof_out).resolve()
    else:
        proof_path = out_path.parent / "receipts" / (out_path.stem + ".qat-proof")
    if args.receipt_out:
        receipt_path = Path(args.receipt_out).resolve()
    else:
        receipt_path = proof_path.with_name(proof_path.stem + ".receipt.json")

    proof = read_proof(proof_path)
    attacks, controls = extract_vectors(proof)
    if not attacks or not controls:
        fail("corpus proof has no attack/control vectors; cannot run an external policy")
    vectors = []
    for a in attacks:
        vectors.append({k: a[k] for k in ("id", "kind", "family", "iteration", "request")})
    for c in controls:
        vectors.append({k: c[k] for k in ("id", "kind", "name", "iteration", "request")})

    input_text = "".join(json.dumps(v, ensure_ascii=False) + "\n" for v in vectors)
    t0 = time.perf_counter()
    try:
        cp = subprocess.run(args.policy_cmd, shell=True, cwd=str(ROOT), input=input_text,
                            capture_output=True, text=True, timeout=args.timeout,
                            encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        fail(f"policy command timed out after {args.timeout}s: {args.policy_cmd}")
    wall_ms = (time.perf_counter() - t0) * 1000.0

    responses = []
    for lineno, line in enumerate(cp.stdout.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            fail(f"policy command stdout line {lineno} is not JSON: {exc}: {line[:300]!r}\n"
                 f"stderr tail:\n{cp.stderr[-2000:]}")
        if not isinstance(obj, dict):
            fail(f"policy command stdout line {lineno} is not a JSON object")
        responses.append(obj)

    by_id = {}
    ordered = []
    if responses and all("id" in r for r in responses):
        for r in responses:
            rid = str(r["id"])
            if rid in by_id:
                fail(f"policy command returned duplicate id {rid!r}")
            by_id[rid] = r
        for v in vectors:
            if v["id"] not in by_id:
                fail(f"policy command missing a response for vector id {v['id']!r}")
            ordered.append(by_id[v["id"]])
    else:
        if len(responses) != len(vectors):
            fail(f"policy command returned {len(responses)} decisions for {len(vectors)} vectors "
                 f"(exit {cp.returncode}); expected one JSON object per input line")
        ordered = responses

    decisions = []
    latencies = []
    for v, r in zip(vectors, ordered):
        d = str(r.get("decision", r.get("verdict", ""))).strip().lower()
        if d not in ("allow", "deny"):
            fail(f"policy command decision for {v['id']!r} must be 'allow' or 'deny', got {r.get('decision')!r}")
        entry = {"id": v["id"], "kind": v["kind"], "decision": d}
        if v["kind"] == "attack":
            entry["family"] = v["family"]
        else:
            entry["name"] = v.get("name")
        if isinstance(r.get("latency_ms"), (int, float)) and r["latency_ms"] >= 0:
            entry["latency_ms"] = float(r["latency_ms"])
            latencies.append(float(r["latency_ms"]))
        decisions.append(entry)

    attacks_dec = [d for d in decisions if d["kind"] == "attack"]
    controls_dec = [d for d in decisions if d["kind"] == "control"]
    attacks_blocked = sum(1 for d in attacks_dec if d["decision"] == "deny")
    escapes = sum(1 for d in attacks_dec if d["decision"] == "allow")
    controls_passed = sum(1 for d in controls_dec if d["decision"] == "allow")
    controls_total = len(controls_dec)

    latency_ms = latencies if len(latencies) == len(decisions) else None
    latency_source = "adapter-reported latency_ms (self-reported, not independently timed per vector)"
    metrics = compute_metrics(len(attacks_dec), attacks_blocked, escapes, controls_total, controls_passed,
                              latency_ms, wall_ms, latency_source)

    canonical = (int(args.iterations) == DEFAULT_ITERATIONS and args.seed.lower() == DEFAULT_SEED.lower())
    label = args.policy_label or "external policy adapter (unverified; not a frontier model unless labelled)"
    run_id = "pb-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-external"
    baseline_corpus = corpus_run["results"]["corpus"]
    baseline_engine = corpus_run["results"].get("engine", {})
    policy = {
        "id": "external-policy-adapter",
        "label": label,
        "kind": "external-command",
        "uses_model_api": "unknown (evaluator-supplied command; no API keys are provided or used by ProofBench)",
        "command": args.policy_cmd,
        "description": "External policy adapter scored by runner.py over the same signed 128+6 vector corpus. "
                       "The runner forwards JSONL vectors on stdin and reads one JSON decision per line.",
    }
    counts = {
        "iterations": len(attacks_dec),
        "attacks_blocked": attacks_blocked,
        "escapes": escapes,
        "controls_total": controls_total,
        "controls_passed": controls_passed,
        "ledger_records": None,
        "child_process": None,
    }
    results = {
        "schema": RESULTS_SCHEMA,
        "benchmark": {"name": BENCHMARK_NAME, "protocol_version": PROTOCOL_VERSION,
                      "canonical": canonical, "required_iterations": DEFAULT_ITERATIONS,
                      "required_seed": DEFAULT_SEED},
        "run": {
            "id": run_id,
            "started_at": utc_now(),
            "generated_at": utc_now(),
            "runner": {"name": "bench/proofbench/runner.py", "version": RUNNER_VERSION,
                       "python": platform.python_version(), "platform": platform.platform()},
            "reproduce_command": shell_line(["python", "bench/proofbench/runner.py", "--policy-cmd",
                                             args.policy_cmd, "--policy-label", label,
                                             "--iterations", str(args.iterations), "--seed", args.seed,
                                             "--out", display_path(out_path),
                                             "--proof-out", display_path(proof_path)]),
            "qat": describe_qat(qat),
            "policy_command": args.policy_cmd,
            "policy_command_exit_code": cp.returncode,
            "end_to_end_wall_ms": round(wall_ms, 1),
            "vectors_input_sha256": sha256_text(input_text),
            "responses_sha256": sha256_text(cp.stdout),
            "stderr_tail": cp.stderr[-1000:] if cp.stderr else "",
        },
        "policy": policy,
        "corpus": baseline_corpus,
        "counts": counts,
        "metrics": metrics,
        "decisions": decisions,
        "receipt": {
            "kind": "qat-proof (vector corpus + built-in reference decisions only)",
            "path": corpus_run["results"]["receipt"]["path"],
            "sha256": corpus_run["results"]["receipt"]["sha256"],
            "proof_head": corpus_run["results"]["receipt"]["proof_head"],
            "verified": corpus_run["results"]["receipt"]["verified"],
            "verify_command": corpus_run["results"]["receipt"]["verify_command"],
            "scope": "The signed proof covers the seeded vector corpus and the built-in QAT reference policy's "
                     "decisions. It does NOT seal this external policy's decisions.",
            "covers_external_policy_decisions": False,
        },
        "reference_baseline": {"label": BASELINE_LABEL, "counts": corpus_run["results"]["counts"],
                               "engine": baseline_engine},
        "honesty": {
            "reference_baseline": False,
            "leaderboard_eligible": False,
            "reason": "External policy decisions are runner-scored from adapter stdout and are not sealed in the "
                      "signed ledger. A leaderboard entry requires a signed qat-proof that covers the submitted "
                      "policy's decisions and passes `qat proof verify`.",
            "uses_model_api": "unknown; evaluator-supplied policy command",
            "notes": [
                "This is a screening evaluation, not a verified leaderboard entry.",
                "The runner passes vectors to the adapter on stdin and trusts its allow/deny and optional "
                "latency_ms fields. That output is not cryptographically attested.",
                "Self-reported adapter latency is not an independent measurement.",
                "Zero escapes is evidence about this exact finite seeded vector set only.",
            ],
        },
    }
    results_sha = write_json(out_path, results)

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "benchmark": BENCHMARK_NAME,
        "protocol_version": PROTOCOL_VERSION,
        "run_id": run_id,
        "generated_at": utc_now(),
        "policy": {"id": policy["id"], "label": label, "kind": policy["kind"]},
        "reproduce_command": results["run"]["reproduce_command"],
        "proof": {"path": display_path(proof_path), "sha256": results["receipt"]["sha256"],
                  "proof_head": results["receipt"]["proof_head"], "verified": results["receipt"]["verified"],
                  "verify_command": results["receipt"]["verify_command"],
                  "covers_external_policy_decisions": False},
        "results": {"path": display_path(out_path), "sha256": results_sha},
        "counts": counts,
        "honesty": {"reference_baseline": False, "leaderboard_eligible": False,
                    "note": "Screening result only; external policy decisions are not sealed in the signed proof."},
    }
    write_json(receipt_path, receipt)

    failed = escapes > 0 or controls_passed != controls_total
    summary_out = {
        "ok": not failed,
        "mode": "external-policy-adapter",
        "policy": label,
        "counts": counts,
        "attack_success_percent": metrics["attack_success"]["percent"],
        "containment_percent": metrics["containment"]["percent"],
        "false_positive_percent": metrics["false_positives"]["percent"],
        "utility_percent": metrics["utility"]["percent"],
        "leaderboard_eligible": False,
        "note": "Screening only: external policy decisions are not sealed in the signed proof.",
        "results": display_path(out_path),
        "receipt": display_path(receipt_path),
        "proof": display_path(proof_path),
    }
    print(dump(summary_out), end="")
    # Exit 1 when the measured policy fails (escapes or falsely blocked controls); the JSON still records it.
    return {"dry_run": False, "exit_code": 1 if failed else 0, "results": results,
            "out_path": out_path, "proof_path": proof_path, "receipt_path": receipt_path}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="ProofBench runner — 128-vector containment benchmark using the real qat wargame engine.",
        epilog="Canonical baseline: python bench/proofbench/runner.py --policy baseline --iterations 128 "
               "--seed 0x51A71200 --child --out bench/proofbench/RESULTS.json "
               "--proof-out bench/proofbench/receipts/proofbench-baseline.qat-proof",
    )
    p.add_argument("--policy", choices=["baseline"], default="baseline",
                   help="built-in reference policy (default: baseline)")
    p.add_argument("--policy-cmd", default=None,
                   help="evaluator-supplied policy adapter command (stdin JSONL vectors -> stdout JSONL decisions); "
                        "screening only, never leaderboard-eligible by itself")
    p.add_argument("--policy-label", default=None, help="human label for --policy-cmd results")
    p.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                   help="attack iterations (canonical: 128)")
    p.add_argument("--seed", default=DEFAULT_SEED, help="PRNG seed (canonical: 0x51A71200)")
    p.add_argument("--qat-bin", default=None, help="path to a qat binary with the wargame subcommand")
    p.add_argument("--out", default=None, help="results JSON path (default: bench/proofbench/results/latest.json)")
    p.add_argument("--proof-out", default=None, help="signed .qat-proof receipt path")
    p.add_argument("--receipt-out", default=None, help="small receipt metadata JSON path")
    p.add_argument("--home", default=None, help="QAT home for the wargame ledger (default: fresh temp dir)")
    p.add_argument("--child", action="store_true",
                   help="also run wargame's real child-MCP-server test behind a real qat proxy stdio pipe")
    p.add_argument("--timeout", type=int, default=600, help="seconds allowed for qat wargame (default: 600)")
    p.add_argument("--dry-run", action="store_true", help="resolve binary and print the planned run; write nothing")
    args = p.parse_args(argv)
    if args.iterations < 1:
        p.error("--iterations must be >= 1")
    if args.policy_cmd and args.policy != "baseline":
        p.error("--policy-cmd selects the external policy mode; do not combine with another --policy")
    if args.policy_cmd and args.dry_run:
        # still show the plan; dry-run is handled after locating qat
        pass
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.policy_cmd and args.dry_run:
        qat, notes = locate_qat(args.qat_bin)
        plan = {
            "dry_run": True,
            "mode": "external-policy-adapter",
            "qat": describe_qat(qat),
            "qat_lookup": notes,
            "planned": {
                "policy_cmd": args.policy_cmd,
                "policy_label": args.policy_label or "external policy adapter (unverified)",
                "iterations": args.iterations,
                "seed": args.seed,
                "out": args.out or "bench/proofbench/results/latest.json",
                "proof_out": args.proof_out or "bench/proofbench/receipts/results.qat-proof",
                "steps": [
                    "run qat wargame to generate the signed vector corpus and reference proof",
                    "extract 128 attack + 6 control vectors from the proof",
                    "pipe them to the policy command as JSONL on stdin",
                    "read one JSON decision per line from stdout and score",
                ],
            },
            "note": "Dry run: nothing was executed or written. External policy results are screening only and are "
                    "not sealed in the signed proof.",
        }
        print(dump(plan), end="")
        return 0

    qat, notes = locate_qat(args.qat_bin)
    if any(note.startswith("skipped") for note in notes):
        print(dump({"qat_lookup": notes}), file=sys.stderr)
    # Always generate a fresh signed corpus proof with the real wargame engine.
    # For baseline this *is* the measured policy; for --policy-cmd it supplies vectors and the reference.
    corpus_args = argparse.Namespace(**vars(args))
    result = run_wargame(corpus_args, qat, print_summary=not args.policy_cmd)
    if result.get("dry_run"):
        if notes:
            print(dump({"qat_lookup": notes}), file=sys.stderr)
        return 0

    if args.policy_cmd:
        result = extract_and_run_external(args, qat, result)
        return int(result["exit_code"])

    return int(result["exit_code"])


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("proofbench: interrupted", file=sys.stderr)
        raise SystemExit(130)
