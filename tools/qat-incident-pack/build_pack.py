#!/usr/bin/env python3
"""Build a self-verifying QAT Incident Pack from repository fixtures.

Output directory layout:
  README.md
  cover.json
  manifest.json                      (sha256 + size of every other file except verification-report.json)
  evidence/aegis-allowed.json        (Aegis bundle fixture, real recorded receipt)
  evidence/aegis-blocked.json        (same policy, blocked negative fixture)
  evidence/policy-mutation-report.json
  evidence/coverage-report.json
  evidence/tpm-attestation.json      (real TPM 2.0 hardware-resident signature over aegis-allowed.json)
  inputs/coverage-gate-log.json      (synthetic run fixture for qat-run-coverage/1)
  inputs/coverage-terminals.json
  inputs/coverage-target-records.json
  inputs/coverage-declaration.json
  verify/verify_pack.py              (offline verifier, stdlib only)
  verify/policy_mutation.py
  verify/coverage.py
  verification-report.json           (written by the verifier after manifest creation)

The pack is a demonstration of recomputable evidence packaging on demo data,
not a real incident, audit report, legal or insurance opinion.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT_DEFAULT = HERE.parents[1]


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _case_insensitive_for_receipt(receipt: dict[str, Any]) -> bool:
    backend = receipt.get("confinement", {}).get("backend", "")
    return isinstance(backend, str) and "windows" in backend.lower()


README_TEMPLATE = """# QAT Incident Pack — one mediated action, recomputable offline

**Pack id:** `{pack_id}`  
**Generated:** `{generated_at}`  
**Status:** experimental demonstration pack built from repository fixtures — not a real customer incident, not an audit, legal or insurance report.

## What this pack answers

For one mediated local file transaction (the Aegis demo bundle), what did the
boundary record, and can a reviewer recompute that record offline without
trusting a dashboard summary?

## Verify offline (Python 3.11+, standard library only)

```powershell
python verify/verify_pack.py .
```

Exit code 0 means every check passed; any failure prints the JSON report with
the failed check ids. `verification-report.json` in this directory is the
report produced when the pack was built.

## Contents

| Path | What it is |
|---|---|
| `cover.json` | Scope statement, declared surfaces observed/unobserved, honest limits |
| `manifest.json` | SHA-256 and byte size of every file in the pack (except `verification-report.json`) |
| `evidence/aegis-allowed.json` | Aegis bundle fixture (real recorded receipt: policy, effects, decision, proof) |
| `evidence/aegis-blocked.json` | Same policy, blocked negative fixture |
| `evidence/policy-mutation-report.json` | Policy-adequacy mutation report over the two bundled transactions |
| `evidence/coverage-report.json` | Run-coverage report over the bundled coverage inputs |
| `evidence/tpm-attestation.json` | Real TPM 2.0 hardware-resident RSA signature over the bytes of `aegis-allowed.json` |
| `inputs/coverage-*.json` | Synthetic 3-intent run fixture (declared complete: 2 done, 1 refused; target records for the 2 done) |
| `verify/` | Offline verifier and the two verifier modules it calls |

## What `verify_pack.py` checks

1. `manifest.json`: every listed file exists with matching SHA-256/size; no
   unlisted file exists in the pack.
2. `cover.json`: schema, timestamp, declared incident scope and honest limits.
3. Aegis bundles: records schema; **recomputes** `policy_hash`
   (`qat-aegis/policy/v1` domain hash), the policy decision `(outcome, reasons,
   per-effect allowed/reasons)` using the recorded confinement backend's case
   semantics, and `effect_root` (`qat-aegis/effects/v1`); all must equal the
   recorded receipt fields.
4. Policy mutation report: recomputes its `report_digest`; **regenerates** the
   whole mutation report from the bundled policy + two transactions and
   requires the same digest and consistent summary counts.
5. Coverage report: recomputes its digest and **re-runs** `qat-run-coverage/1`
   over the bundled inputs; requires the same digest, `valid: true` and
   `claimed_complete_accepted: true`.
6. TPM sidecar: parses the embedded child RSA-2048 public key, recomputes
   modulus SHA-256, verifies RSA PKCS#1 v1.5 SHA-256 over the exact bytes of
   `evidence/aegis-allowed.json`, checks input digest/size and the host's
   honest-limits label.

## What it does NOT prove

- The command was not re-executed; the sandbox did not run during verification.
- The receipt is a repository demo fixture, not a production incident.
- The TPM sidecar is **hardware-resident signing only**: no TPM quote/PCR
  freshness, no AK credential, no vendor endorsement-chain validation, no
  remote attestation. Anyone with access to the same TPM user context could
  request a signature under that key.
- The coverage inputs are **synthetic** demonstration records, not derived from
  the Aegis demo run.
- Sijill proof/signature, ledger consistency, witness cosignatures and external
  timestamps are **not** verified here.
- Policy mutation survivors show which policy boundaries the two demo
  transactions do not constrain; they are not bugs.
- Not legal, audit, insurance or compliance advice. No customer or personal
  data is included.

## Trust anchor

The pack's integrity anchor is the `manifest.json` SHA-256 (the verifier
reports it as `pack_digest`). Publish or pin that digest out-of-band; a manifest
rewritten together with tampered files will only be caught by the recomputation
checks (decisions, effect root, mutation regeneration, coverage re-run, RSA
signature), not by hashing alone.
"""


def build_pack(
    out_dir: str | Path,
    repo_root: str | Path | None = None,
    *,
    generated_at: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    repo = Path(repo_root or REPO_ROOT_DEFAULT).resolve()
    out = Path(out_dir).resolve()
    if out.exists() and any(out.iterdir()) and not force:
        raise FileExistsError(f"output directory is not empty: {out} (pass --force to overwrite)")

    # locate repo sources
    src_allowed = repo / "examples" / "aegis-demo" / "allowed.aegis.json"
    src_blocked = repo / "examples" / "aegis-demo" / "blocked.aegis.json"
    src_tpm = repo / "tools" / "qat-tpm" / "fixtures" / "attestation-allowed.aegis.json"
    src_pm = repo / "tools" / "qat-policy-mutation" / "policy_mutation.py"
    src_cov = repo / "tools" / "qat-coverage" / "coverage.py"
    src_verify = repo / "tools" / "qat-incident-pack" / "verify_pack.py"
    for required in (src_allowed, src_blocked, src_tpm, src_pm, src_cov, src_verify):
        if not required.is_file():
            raise FileNotFoundError(f"required source missing: {required}")

    # import the two verifier modules from the repo tool directories
    sys.path.insert(0, str(src_pm.parent))
    sys.path.insert(0, str(src_cov.parent))
    import coverage as cov  # noqa: E402
    import policy_mutation as pm  # noqa: E402

    generated_at = generated_at or _now_iso()
    pack_id = "qat-incident-pack-demo-2026-12-28"

    if out.exists() and force:
        shutil.rmtree(out)
    (out / "evidence").mkdir(parents=True, exist_ok=True)
    (out / "inputs").mkdir(parents=True, exist_ok=True)
    (out / "verify").mkdir(parents=True, exist_ok=True)

    # ---- evidence: Aegis bundles ---------------------------------------- #
    allowed_bytes = src_allowed.read_bytes()
    blocked_bytes = src_blocked.read_bytes()
    (out / "evidence" / "aegis-allowed.json").write_bytes(allowed_bytes)
    (out / "evidence" / "aegis-blocked.json").write_bytes(blocked_bytes)
    allowed_bundle = json.loads(allowed_bytes)
    blocked_bundle = json.loads(blocked_bytes)
    receipt = allowed_bundle["receipt"]
    policy = pm.normalize_policy(receipt["policy"])
    case_insensitive = _case_insensitive_for_receipt(receipt)

    # ---- evidence: policy mutation report -------------------------------- #
    transactions = [pm.normalize_transaction(allowed_bundle), pm.normalize_transaction(blocked_bundle)]
    mutation_report = pm.generate_mutation_report(policy, transactions, case_insensitive=case_insensitive)
    _write_json(out / "evidence" / "policy-mutation-report.json", mutation_report)

    # ---- inputs + evidence: coverage run fixture ------------------------- #
    gate_log = [
        {"seq": 1, "intent_id": "intent-1-docs-new", "action_id": "act-01-create-docs-new", "ts_us": 1798332605000001},
        {"seq": 2, "intent_id": "intent-2-src-lib", "action_id": "act-02-modify-src-lib", "ts_us": 1798332605000002},
        {"seq": 3, "intent_id": "intent-3-refused-publish", "action_id": "act-03-refused-deploy", "ts_us": 1798332605000003},
    ]
    terminals = [
        {"seq": 1, "intent_id": "intent-1-docs-new", "action_id": "act-01-create-docs-new", "outcome": "done", "echo": "effect recorded in evidence/aegis-allowed.json"},
        {"seq": 2, "intent_id": "intent-2-src-lib", "action_id": "act-02-modify-src-lib", "outcome": "done", "echo": "effect recorded in evidence/aegis-allowed.json"},
        {"seq": 3, "intent_id": "intent-3-refused-publish", "action_id": "act-03-refused-deploy", "outcome": "refused", "reason": "write_not_allowed"},
    ]
    target_records = [
        {"action_id": "act-01-create-docs-new", "target_tx_id": "demo-target-tx-1", "note": "synthetic fixture record (not a signed provider audit log)"},
        {"action_id": "act-02-modify-src-lib", "target_tx_id": "demo-target-tx-2", "note": "synthetic fixture record (not a signed provider audit log)"},
    ]
    declaration = {
        "run_id": "incident-pack-demo-run",
        "claimed_complete": True,
        "surfaces_observed": ["files"],
        "surfaces_unobserved": [],
        "declared_count": 3,
        "note": "synthetic coverage fixture demonstrating qat-run-coverage/1; not derived from an Aegis execution",
    }
    _write_json(out / "inputs" / "coverage-gate-log.json", gate_log)
    _write_json(out / "inputs" / "coverage-terminals.json", terminals)
    _write_json(out / "inputs" / "coverage-target-records.json", target_records)
    _write_json(out / "inputs" / "coverage-declaration.json", declaration)
    coverage_report = cov.verify_run_coverage(gate_log=gate_log, terminals=terminals, target_records=target_records, coverage=declaration)
    if not coverage_report.get("valid"):
        raise RuntimeError("bundled coverage fixture did not verify: " + json.dumps(coverage_report.get("issues")))
    _write_json(out / "evidence" / "coverage-report.json", coverage_report)

    # ---- evidence: TPM hardware-signature sidecar ------------------------ #
    tpm_bytes = src_tpm.read_bytes()
    tpm_attestation = json.loads(tpm_bytes)
    if tpm_attestation.get("input_sha256") != _sha256_bytes(allowed_bytes):
        raise ValueError("TPM fixture does not attest the allowed bundle bytes in this tree")
    (out / "evidence" / "tpm-attestation.json").write_bytes(tpm_bytes)

    # ---- verifier copies ------------------------------------------------- #
    shutil.copy2(src_verify, out / "verify" / "verify_pack.py")
    shutil.copy2(src_pm, out / "verify" / "policy_mutation.py")
    shutil.copy2(src_cov, out / "verify" / "coverage.py")

    # ---- cover + README -------------------------------------------------- #
    cover = {
        "schema": "qat-incident-pack.cover/1",
        "pack_id": pack_id,
        "title": "QAT Incident Pack — one mediated file transaction, recomputable offline",
        "generated_at": generated_at,
        "assembled_by": "tools/qat-incident-pack/build_pack.py",
        "status": "experimental demonstration pack built from repository fixtures; not a real customer incident, audit report, legal or insurance evidence",
        "incident_scope": {
            "mediated_action": "Aegis demo transaction on the trial workspace (evidence/aegis-allowed.json) plus the same policy's blocked negative (evidence/aegis-blocked.json)",
            "surfaces_observed": [
                "regular-file effects in the trial workspace copy (created/modified files)",
                "command exit code and timeout flag",
                "policy decision over observed effects",
            ],
            "surfaces_unobserved": [
                "network egress",
                "child-process syscalls inside confinement",
                "remote side effects",
                "mutations outside the snapshot roots",
                "clock trustworthiness",
            ],
            "coverage_fixture": "inputs/coverage-*.json are synthetic records demonstrating qat-run-coverage/1; they are not derived from an Aegis execution",
            "case_insensitive_globs": case_insensitive,
        },
        "contents": {
            "evidence/aegis-allowed.json": "Aegis bundle fixture with recorded receipt (policy, effects, decision, proof)",
            "evidence/aegis-blocked.json": "Aegis bundle fixture for the blocked negative transaction",
            "evidence/policy-mutation-report.json": "qat-aegis.policy-mutation-report/1 over both bundled transactions",
            "evidence/coverage-report.json": "qat-run-coverage.report/1 over inputs/coverage-*.json",
            "evidence/tpm-attestation.json": "qat-tpm.hardware-signature/1: TPM-resident RSA-2048 signature over aegis-allowed.json bytes",
            "inputs/coverage-gate-log.json": "synthetic pre-dispatch intent WAL (3 intents)",
            "inputs/coverage-terminals.json": "synthetic terminals: 2 done, 1 refused",
            "inputs/coverage-target-records.json": "synthetic target-side audit records for the 2 done actions",
            "inputs/coverage-declaration.json": "coverage declaration: claimed_complete, surfaces_observed [files], no unobserved surfaces",
            "verify/": "offline verifier and the policy-mutation and coverage modules it calls",
        },
        "honest_limits": [
            "The Aegis bundles are repository demo fixtures, not a production incident.",
            "The TPM sidecar is hardware-resident RSA signing (real TPM 2.0 via Windows TBS) over the allowed bundle bytes; it is not a TPM quote/PCR attestation and no vendor endorsement chain or revocation check is performed here.",
            "Coverage inputs are synthetic fixture records demonstrating the verifier; they do not assert that the Aegis demo run captured every action.",
            "The policy mutation report measures how far the two demo transactions constrain the policy; surviving mutants are expected and not bugs.",
            "Sijill proof/signature, ledger consistency, external timestamp/witness and receipt authenticity are NOT verified by verify_pack.py.",
            "No customer data, personal data or secrets are included. Not legal, audit, insurance or compliance advice.",
        ],
    }
    _write_json(out / "cover.json", cover)
    (out / "README.md").write_text(README_TEMPLATE.format(pack_id=pack_id, generated_at=generated_at), encoding="utf-8")

    # ---- manifest -------------------------------------------------------- #
    files = []
    for path in sorted(out.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(out).as_posix()
        if rel in ("manifest.json", "verification-report.json"):
            continue
        files.append({"path": rel, "sha256": _sha256_file(path), "bytes": path.stat().st_size})
    manifest = {
        "schema": "qat-incident-pack.manifest/1",
        "pack_id": pack_id,
        "generated_at": generated_at,
        "files": files,
        "file_count": len(files),
        "note": "verification-report.json is produced after the manifest and is intentionally not listed.",
    }
    _write_json(out / "manifest.json", manifest)
    manifest_sha = "sha256:" + _sha256_file(out / "manifest.json")

    # ---- run the copied offline verifier ---------------------------------- #
    proc = subprocess.run(
        [sys.executable, "-B", str(out / "verify" / "verify_pack.py"), str(out)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"copied verifier did not return JSON (exit {proc.returncode}): {proc.stderr[:500]}") from exc
    (out / "verification-report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    if proc.returncode != 0 or not report.get("valid"):
        raise RuntimeError(f"pack self-verification failed: {report.get('failed_checks')} {report.get('issues')}")

    return {
        "ok": True,
        "pack_dir": str(out),
        "manifest_sha256": manifest_sha,
        "pack_digest": report.get("pack_digest"),
        "verification_report_path": str(out / "verification-report.json"),
        "checks": f"{report.get('checks_passed')}/{report.get('checks_total')}",
        "verification_report_digest": report.get("report_digest"),
        "policy_hash": pm.policy_hash(policy),
        "mutation_report_digest": mutation_report.get("report_digest"),
        "mutation_score": mutation_report["summary"]["decision_mutation_score"],
        "coverage_report_digest": coverage_report.get("report_digest"),
        "tpm_child_modulus_sha256": tpm_attestation.get("child_modulus_sha256"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a self-verifying QAT Incident Pack (demo fixtures)")
    parser.add_argument("--out", required=True, help="output directory for the pack")
    parser.add_argument("--generated-at", help="ISO timestamp for deterministic builds")
    parser.add_argument("--repo-root", help="QAT repository root (default: inferred)")
    parser.add_argument("--force", action="store_true", help="overwrite a non-empty output directory")
    args = parser.parse_args(argv)
    result = build_pack(args.out, args.repo_root, generated_at=args.generated_at, force=args.force)
    print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
