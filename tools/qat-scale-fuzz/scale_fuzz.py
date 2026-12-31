#!/usr/bin/env python3
"""Scale benchmarks + deterministic fuzz seed harness for the experimental QAT tools.

Two evidence producers in one stdlib-only script:

  bench  - wall-clock throughput of `policy_mutation.evaluate` and
           `coverage.verify_run_coverage` at increasing N (10k / 100k /
           100k / 1M coverage), single process, deterministic inputs.
  fuzz   - seeded mutation testing of the parsers/verifiers added in the
           v3.1-dev second wave (strict JSON, JWS decode, DPoP body-bound
           verifier, WAG validator, delegation verifier, policy mutation
           reporter, coverage verifier). A crash is ANY exception outside the
           declared rejection type for that target; the report is `valid:false`
           if any crash is observed.

These numbers are for the Python prototype tools, not the Rust QAT core, and
are not a comparative benchmark against other projects.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import random
import string
import sys
import time
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

sys.path.insert(0, str(REPO_ROOT / "tools" / "qat-policy-mutation"))
sys.path.insert(0, str(REPO_ROOT / "tools" / "qat-coverage"))
sys.path.insert(0, str(REPO_ROOT / "tools" / "qat-authority"))

import coverage as cov  # noqa: E402
import policy_mutation as pm  # noqa: E402
from qat_authority import p256  # noqa: E402
from qat_authority.delegation import (  # noqa: E402
    build_child_token,
    build_root_token,
    verify_delegation_chain,
)
from qat_authority.dpop_body import (  # noqa: E402
    DpopReplayCache,
    PROFILE as DPOP_PROFILE,
    body_sha256_b64u,
    jsonrpc_request_digest,
    verify_dpop_request,
)
from qat_authority.errors import AuthorityError  # noqa: E402
from qat_authority.jcs import loads_strict  # noqa: E402
from qat_authority.jose import decode_jws, jwk_from_keypair, sign_jws  # noqa: E402
from qat_authority.wag import WAG_TYP, validate_wag_assertion  # noqa: E402


def _env() -> dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }


# --------------------------------------------------------------------------- #
# Benchmarks
# --------------------------------------------------------------------------- #

def bench_policy_evaluate(sizes: list[int]) -> list[dict[str, Any]]:
    policy = pm.normalize_policy(copy.deepcopy(pm.DEFAULT_POLICY))
    tx = {
        "effects": [{"kind": "modified", "path": "src/lib.rs", "bytes_changed": 57}],
        "execution": {"exit_code": 0, "timed_out": False},
    }
    results = []
    # warm-up (not timed)
    for _ in range(100):
        pm.evaluate(policy, tx, case_insensitive=True)
    for n in sizes:
        start = time.perf_counter()
        outcome = "allow"
        for _ in range(n):
            decision = pm.evaluate(policy, tx, case_insensitive=True)
            outcome = decision["outcome"]
        elapsed = time.perf_counter() - start
        results.append({
            "name": "policy_mutation.evaluate",
            "n": n,
            "seconds": round(elapsed, 4),
            "operations_per_s": round(n / elapsed, 1),
            "us_per_operation": round(elapsed / n * 1_000_000, 3),
            "sink": outcome,
        })
    return results


def bench_coverage(sizes: list[int]) -> list[dict[str, Any]]:
    results = []
    for n in sizes:
        gate_log = [{"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}"} for i in range(1, n + 1)]
        terminals = [{"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}", "outcome": "done"} for i in range(1, n + 1)]
        declaration = {"run_id": f"bench-{n}", "claimed_complete": True, "surfaces_observed": ["files"], "surfaces_unobserved": [], "declared_count": n}
        start = time.perf_counter()
        report = cov.verify_run_coverage(gate_log=gate_log, terminals=terminals, coverage=declaration)
        elapsed = time.perf_counter() - start
        if not report.get("valid") or not report.get("claimed_complete_accepted"):
            raise RuntimeError(f"coverage benchmark n={n} did not verify: {report.get('issues')}")
        results.append({
            "name": "coverage.verify_run_coverage",
            "n": n,
            "seconds": round(elapsed, 4),
            "operations_per_s": round(n / elapsed, 1),
            "us_per_operation": round(elapsed / n * 1_000_000, 3),
            "notes": "intent + terminal records each (2N records)",
        })
    return results


def run_bench(policy_sizes: list[int], coverage_sizes: list[int]) -> dict[str, Any]:
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    benchmarks = bench_policy_evaluate(policy_sizes) + bench_coverage(coverage_sizes)
    report = {
        "schema": "qat-scale-evidence/1",
        "started_at_utc": started,
        "environment": _env(),
        "benchmarks": benchmarks,
        "notes": [
            "Single process, Python prototype implementations (not the Rust QAT core).",
            "Timings are wall clock around the measured loop; warm-up excluded for policy evaluation.",
            "Not a comparative performance claim against any other project.",
        ],
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return report


# --------------------------------------------------------------------------- #
# Fuzz harness
# --------------------------------------------------------------------------- #

NOW = 1_800_000_000
B64_ALPHABET = string.ascii_letters + string.digits + "-_"
JUNK_VALUES = [None, True, False, 0, -1, 7, 10**30, "", "x", "x" * 300, "https://evil.example/x", [], [1], ["a"], {}, {"a": 1}]


def _det_key(label: str) -> p256.KeyPair:
    scalar = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (p256.N - 1) + 1
    return p256.KeyPair.from_private_scalar(scalar)


def _mutate_token(rng: random.Random, token: str) -> str:
    mode = rng.randrange(7)
    if not token:
        return rng.choice("abc.AA-_")
    if mode == 0:
        i = rng.randrange(len(token))
        return token[:i] + rng.choice("A.#=_-! ") + token[i + 1:]
    if mode == 1:
        return token[: rng.randrange(len(token) + 1)]
    if mode == 2:
        segs = token.split(".")
        segs[rng.randrange(len(segs))] = ""
        return ".".join(segs)
    if mode == 3:
        return token + "." + "".join(rng.choice(B64_ALPHABET) for _ in range(rng.randrange(0, 12)))
    if mode == 4:
        segs = token.split(".")
        segs[rng.randrange(len(segs))] = "".join(rng.choice(B64_ALPHABET) for _ in range(rng.randrange(0, 80)))
        return ".".join(segs)
    if mode == 5:
        segs = token.split(".")
        if len(segs) >= 2:
            i, j = rng.sample(range(len(segs)), 2)
            segs[i], segs[j] = segs[j], segs[i]
        return ".".join(segs)
    return token + "=" * rng.randrange(1, 4)


def _mutate_text(rng: random.Random, text: str) -> str:
    mode = rng.randrange(6)
    if mode == 0 and text:
        i = rng.randrange(len(text))
        return text[:i] + rng.choice('{}[],:"\\ 0123456789.eE+-nanNaNtruefalse\x00\xc3') + text[i + 1:]
    if mode == 1:
        return text[: rng.randrange(len(text) + 1)]
    if mode == 2:
        i = rng.randrange(len(text) + 1)
        return text[:i] + rng.choice(['"a":1,', '{"a":1,}', "[", "]", "null", "1e999", "-0.0", '"\\ud800"']) + text[i:]
    if mode == 3 and text:
        i = rng.randrange(len(text))
        return text[:i] + text[i] * rng.randrange(1, 4) + text[i + 1:]
    if mode == 4:
        return text + text[: rng.randrange(len(text) + 1)]
    return "".join(rng.choice('{}[],:"\\ 01-+.eEtruefalsn\x00\xff') for _ in range(rng.randrange(0, 24)))


def _rand_value(rng: random.Random) -> Any:
    if rng.randrange(40) == 0:
        return rng.uniform(-1.5, 1.5)
    return copy.deepcopy(rng.choice(JUNK_VALUES))


class FuzzContext:
    def __init__(self) -> None:
        self.dpop_key = _det_key("scale-fuzz-dpop")
        self.other = _det_key("scale-fuzz-other")
        self.wag_issuer = _det_key("scale-fuzz-wag-issuer")
        self.root_issuer = _det_key("scale-fuzz-root")
        self.agent_a = _det_key("scale-fuzz-agent-a")
        self.agent_b = _det_key("scale-fuzz-agent-b")
        self.agent_c = _det_key("scale-fuzz-agent-c")
        self.dpop_body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}'
        self.dpop_request = loads_strict(self.dpop_body)
        self.dpop_url = "https://mcp.example/rpc"
        self.access_token = "fuzz-access-token"
        self.dpop_proof = self._make_dpop()
        self.issuer = "https://as.example.com"
        self.aud = "https://mcp.example.com/rpc"
        self.wag_kid = "fuzz-kid-1"
        self.wag_payload = {
            "iss": self.issuer, "sub": "agent:fuzz", "aud": self.aud, "iat": NOW - 5, "exp": NOW + 300,
            "jti": "fuzz-wag-jti-0001", "scope": "files:read docs:write", "nickname": "fuzz",
        }
        self.wag_token = sign_jws({"alg": "ES256", "typ": WAG_TYP, "kid": self.wag_kid}, self.wag_payload, self.wag_issuer)
        self.root_token = build_root_token(
            issuer_key=self.root_issuer, issuer_kid="fuzz-root-1", holder_key=self.agent_a, iss=self.issuer,
            sub="agent:a", aud=self.aud, iat=NOW - 30, exp=NOW + 3600, jti="fuzz-root-jti-0001",
            scope="files:read:* tools:call", del_max_depth=3, constraints={"max_amount": 100, "one_of_region": ["us", "eu"]},
        )
        self.child1 = build_child_token(
            parent_token=self.root_token, parent_holder_key=self.agent_a, child_holder_key=self.agent_b,
            iss="agent:a", sub="agent:b", aud=self.aud, iat=NOW - 20, exp=NOW + 1800, jti="fuzz-child1-jti-0001",
            scope="files:read:docs/*", del_max_depth=2, constraints={"max_amount": 50, "one_of_region": ["eu"]},
        )
        self.child2 = build_child_token(
            parent_token=self.child1, parent_holder_key=self.agent_b, child_holder_key=self.agent_c,
            iss="agent:b", sub="agent:c", aud=self.aud, iat=NOW - 10, exp=NOW + 600, jti="fuzz-child2-jti-0001",
            scope="files:read:docs/a.txt", del_max_depth=2, constraints={"max_amount": 10, "one_of_region": ["eu"]},
        )

    def _make_dpop(self) -> str:
        payload = {
            "qat_profile": DPOP_PROFILE, "jti": "fuzz-dpop-jti-0001", "htm": "POST", "htu": self.dpop_url, "iat": NOW,
            "body_sha256": body_sha256_b64u(self.dpop_body),
            "ath": __import__("base64").urlsafe_b64encode(hashlib.sha256(self.access_token.encode()).digest()).rstrip(b"=").decode(),
            "jsonrpc_sha256": jsonrpc_request_digest(self.dpop_request),
        }
        return sign_jws({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_from_keypair(self.dpop_key)}, payload, self.dpop_key)

    def verify_dpop(self, proof: str) -> Any:
        return verify_dpop_request(
            proof, method="POST", url=self.dpop_url, raw_body=self.dpop_body, now=NOW,
            replay_cache=DpopReplayCache(), access_token=self.access_token, jsonrpc_request=self.dpop_request,
        )

    def verify_wag(self, token: str) -> Any:
        return validate_wag_assertion(
            token, issuer_jwks={self.wag_kid: jwk_from_keypair(self.wag_issuer)}, issuer=self.issuer,
            audience=self.aud, replay_cache=DpopReplayCache(), now=NOW,
        )

    def verify_chain(self, tokens: Any) -> Any:
        return verify_delegation_chain(tokens, root_jwks={"fuzz-root-1": jwk_from_keypair(self.root_issuer)}, now=NOW)


def _fuzz_sample(rng: random.Random, target: str, ctx: FuzzContext) -> None:
    """Run one sample; returns None. Unexpected exceptions propagate to the harness."""
    if target == "jcs_strict":
        seeds = ['{"a":1,"b":[true,null,"x"]}', '{"scope":"files:read","aud":["https://mcp.example.com/rpc"]}', '{}', '[]', '{"a":{"b":{"c":123}}}']
        text = _mutate_text(rng, rng.choice(seeds))
        loads_strict(text)
        return

    if target == "jws_decode":
        base = rng.choice([ctx.dpop_proof, ctx.wag_token, ctx.root_token, ctx.child1])
        decode_jws(_mutate_token(rng, base))
        return

    if target == "dpop_verify":
        if rng.randrange(2) == 0:
            ctx.verify_dpop(_mutate_token(rng, ctx.dpop_proof))
            return
        parts = decode_jws(ctx.dpop_proof)
        header, payload = copy.deepcopy(parts.header), copy.deepcopy(parts.payload)
        field = rng.choice(list(payload.keys()) + ["nonce"])
        payload[field] = _rand_value(rng)
        if rng.randrange(5) == 0:
            header[rng.choice(["typ", "alg"])] = _rand_value(rng)
        try:
            proof = sign_jws(header, payload, ctx.dpop_key)
        except (ValueError, TypeError):
            return
        ctx.verify_dpop(proof)
        return

    if target == "wag_validate":
        if rng.randrange(2) == 0:
            ctx.verify_wag(_mutate_token(rng, ctx.wag_token))
            return
        parts = decode_jws(ctx.wag_token)
        header, payload = copy.deepcopy(parts.header), copy.deepcopy(parts.payload)
        payload[rng.choice(list(payload.keys()))] = _rand_value(rng)
        if rng.randrange(5) == 0:
            header[rng.choice(["typ", "alg", "kid"])] = _rand_value(rng)
        try:
            token = sign_jws(header, payload, ctx.wag_issuer)
        except (ValueError, TypeError):
            return
        ctx.verify_wag(token)
        return

    if target == "delegation_verify":
        tokens = [ctx.root_token, ctx.child1, ctx.child2]
        if rng.randrange(2) == 0:
            idx = rng.randrange(3)
            tokens[idx] = _mutate_token(rng, tokens[idx])
            if rng.randrange(6) == 0:
                del tokens[rng.randrange(len(tokens))]
            ctx.verify_chain(tokens)
            return
        idx = rng.randrange(3)
        parts = decode_jws(tokens[idx])
        payload = copy.deepcopy(parts.payload)
        field = rng.choice(list(payload.keys()) + ["constraints", "par_hash"])
        payload[field] = _rand_value(rng)
        key = [ctx.root_issuer, ctx.agent_a, ctx.agent_b][idx]
        header = {"alg": "ES256", "typ": "at+jwt"}
        if idx == 0:
            header["kid"] = "fuzz-root-1"
        try:
            tokens[idx] = sign_jws(header, payload, key)
        except (ValueError, TypeError):
            return
        ctx.verify_chain(tokens)
        return

    if target == "policy_mutation":
        policy = copy.deepcopy(pm.DEFAULT_POLICY)
        for _ in range(rng.randrange(1, 4)):
            policy[rng.choice(list(policy.keys()))] = _rand_value(rng)
        tx = {"effects": [{"kind": "modified", "path": "src/a.rs", "bytes_changed": 10}], "execution": {"exit_code": 0, "timed_out": False}}
        if rng.randrange(2) == 0:
            effects = tx["effects"]
            field = rng.choice(["kind", "path", "bytes_changed"])
            effects[0][field] = _rand_value(rng)
            if rng.randrange(4) == 0:
                effects.append(_rand_value(rng))
        else:
            field = rng.choice(["exit_code", "timed_out"])
            tx["execution"][field] = _rand_value(rng)
        pm.generate_mutation_report(policy, [tx], case_insensitive=True)
        return

    if target == "coverage_verify":
        n = 4
        gate_log = [{"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}"} for i in range(1, n + 1)]
        terminals = [{"seq": i, "intent_id": f"intent-{i}", "action_id": f"act-{i}", "outcome": "done"} for i in range(1, n + 1)]
        declaration: dict[str, Any] = {"run_id": "fuzz", "claimed_complete": True, "surfaces_observed": ["files"], "surfaces_unobserved": [], "declared_count": n}
        targets: list[dict[str, Any]] | None = [{"action_id": f"act-{i}"} for i in range(1, n + 1)]
        choice = rng.randrange(4)
        if choice == 0:
            entry = rng.choice(gate_log)
            entry[rng.choice(["seq", "intent_id", "action_id"])] = _rand_value(rng)
            if rng.randrange(4) == 0:
                gate_log.append(_rand_value(rng))
        elif choice == 1:
            entry = rng.choice(terminals)
            entry[rng.choice(["seq", "intent_id", "action_id", "outcome", "reconciled_as"])] = _rand_value(rng)
            if rng.randrange(4) == 0:
                terminals.append(_rand_value(rng))
        elif choice == 2:
            declaration[rng.choice(["claimed_complete", "surfaces_observed", "surfaces_unobserved", "declared_count", "run_id"])] = _rand_value(rng)
        else:
            if rng.randrange(3) == 0:
                targets = None
            else:
                targets = [_rand_value(rng)] + targets if rng.randrange(2) == 0 else []
        cov.verify_run_coverage(gate_log=gate_log, terminals=terminals, coverage=declaration, target_records=targets)
        return

    raise AssertionError(f"unknown target {target}")


FUZZ_TARGETS = {
    "jcs_strict": (ValueError, RecursionError),
    "jws_decode": (AuthorityError,),
    "dpop_verify": (AuthorityError, ValueError, TypeError),
    "wag_validate": (AuthorityError, ValueError, TypeError),
    "delegation_verify": (AuthorityError, ValueError, TypeError),
    "policy_mutation": (ValueError,),
    "coverage_verify": (),
}


def run_fuzz(seed: int, samples: int, max_seconds_per_target: float | None = None) -> dict[str, Any]:
    ctx = FuzzContext()
    targets_out = []
    total = 0
    total_crashes = 0
    for t_index, (target, allowed) in enumerate(FUZZ_TARGETS.items()):
        rng = random.Random(seed * 1000 + t_index)
        accepted = rejected = 0
        crashes: list[dict[str, Any]] = []
        started = time.perf_counter()
        executed = 0
        for i in range(samples):
            if max_seconds_per_target is not None and (time.perf_counter() - started) > max_seconds_per_target:
                break
            executed += 1
            try:
                _fuzz_sample(rng, target, ctx)
                accepted += 1
            except allowed:  # type: ignore[misc]
                rejected += 1
            except Exception as exc:  # noqa: BLE001
                if len(crashes) < 5:
                    crashes.append({"sample_index": i, "error_type": type(exc).__name__, "error": str(exc)[:300]})
        elapsed = time.perf_counter() - started
        total += executed
        total_crashes += len(crashes)
        targets_out.append({
            "target": target,
            "samples": executed,
            "accepted": accepted,
            "rejected": rejected,
            "crashes": len(crashes),
            "crash_examples": crashes,
            "seconds": round(elapsed, 3),
            "samples_per_s": round(executed / elapsed, 1) if elapsed > 0 else None,
            "allowed_rejections": [cls.__name__ for cls in allowed],
        })
    report = {
        "schema": "qat-fuzz-report/1",
        "base_seed": seed,
        "environment": _env(),
        "targets": targets_out,
        "total_samples": total,
        "total_crashes": total_crashes,
        "valid": total_crashes == 0,
        "notes": [
            "Seeded deterministic mutation harness (Python random.Random per target).",
            "A rejection is expected validation behavior; a crash is any exception outside the target's declared rejection types.",
            "Two-mode fuzz for token targets: raw character mutation and structured JSON-field mutation re-signed with a valid key to reach semantic validators.",
            "Not coverage-guided and not a substitute for cargo-fuzz on Rust parsers.",
        ],
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return report


def _parse_sizes(text: str) -> list[int]:
    return [int(part) for part in text.split(",") if part.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QAT scale benchmark + deterministic fuzz harness")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("bench")
    p.add_argument("--out", required=True)
    p.add_argument("--policy-sizes", default="10000,100000")
    p.add_argument("--coverage-sizes", default="10000,100000,1000000")
    p = sub.add_parser("fuzz")
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=20261228)
    p.add_argument("--samples", type=int, default=1000)
    p.add_argument("--max-seconds-per-target", type=float, default=60.0)
    args = parser.parse_args(argv)
    if args.command == "bench":
        report = run_bench(_parse_sizes(args.policy_sizes), _parse_sizes(args.coverage_sizes))
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"schema": report["schema"], "benchmarks": [{k: b[k] for k in ("name", "n", "seconds", "operations_per_s")} for b in report["benchmarks"]], "report_digest": report["report_digest"]}, indent=2))
        return 0
    report = run_fuzz(args.seed, args.samples, args.max_seconds_per_target)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": report["schema"], "valid": report["valid"], "total_samples": report["total_samples"], "total_crashes": report["total_crashes"], "targets": [{k: t[k] for k in ("target", "samples", "accepted", "rejected", "crashes", "seconds")} for t in report["targets"]], "report_digest": report["report_digest"]}, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
