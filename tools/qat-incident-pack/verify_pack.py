#!/usr/bin/env python3
"""Offline verifier for a QAT Incident Pack. Stdlib only.

Run from inside a pack:  python verify/verify_pack.py .

It checks (all offline):
  * manifest: every listed file exists with matching SHA-256/size and no
    unlisted files were dropped into manifest-covered directories;
  * cover: declared pack scope and honest-limits fields exist;
  * Aegis bundles: recomputed policy hash, decision (outcome + reasons, using
    the recorded confinement backend's case semantics) and effect root match
    the recorded receipt;
  * policy mutation report: self-digest, policy digest, and full deterministic
    regeneration on the two bundled transactions match the stored report;
  * coverage report: self-digest and full re-verification of the bundled inputs
    match the stored report (valid + claimed_complete accepted);
  * TPM hardware-signature sidecar: RSA PKCS#1 v1.5 SHA-256 signature over the
    allowed bundle bytes verifies under the embedded child public key, input
    digest matches, and the honest-limits label is present.

It does not re-execute the sandboxed command, does not verify the TPM
endorsement chain or a TPM quote, does not verify the Sijill proof/signature,
and is not a legal, audit or insurance opinion.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import coverage as cov  # noqa: E402
import policy_mutation as pm  # noqa: E402

SCHEMA_VERIFY = "qat-incident-pack.verify-report/1"
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    tag = data[offset]
    first = data[offset + 1]
    if first < 0x80:
        length = first
        start = offset + 2
    else:
        count = first & 0x7F
        length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
        start = offset + 2 + count
    end = start + length
    if end > len(data):
        raise ValueError("DER element overruns buffer")
    return tag, start, end


def _parse_rsa_spki_pem(pem: str) -> tuple[int, int]:
    lines = [line.strip() for line in pem.strip().splitlines() if "-----" not in line]
    der = base64.b64decode("".join(lines))
    tag, start, _ = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("SPKI outer sequence expected")
    tag, _, end = _tlv(der, start)
    if tag != 0x30:
        raise ValueError("SPKI algorithm sequence expected")
    tag, bs_start, _ = _tlv(der, end)
    if tag != 0x03 or der[bs_start] != 0x00:
        raise ValueError("SPKI bit string expected")
    tag, seq_start, _ = _tlv(der, bs_start + 1)
    if tag != 0x30:
        raise ValueError("RSAPublicKey sequence expected")
    tag, n_start, n_end = _tlv(der, seq_start)
    if tag != 0x02:
        raise ValueError("modulus integer expected")
    tag, e_start, e_end = _tlv(der, n_end)
    if tag != 0x02:
        raise ValueError("exponent integer expected")
    return int.from_bytes(der[n_start:n_end], "big"), int.from_bytes(der[e_start:e_end], "big")


def verify_rsa_pkcs1v15_sha256(pem: str, message: bytes, signature: bytes) -> tuple[bool, int]:
    n, e = _parse_rsa_spki_pem(pem)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False, k
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False, k
    em = pow(s, e, n).to_bytes(k, "big")
    digest = hashlib.sha256(message).digest()
    tail = SHA256_DIGEST_INFO_PREFIX + digest
    pad_len = k - len(tail) - 3
    if pad_len < 8:
        return False, k
    expected = b"\x00\x01" + b"\xff" * pad_len + b"\x00" + tail
    return em == expected, k


def _case_insensitive_for_receipt(receipt: dict[str, Any]) -> bool:
    backend = receipt.get("confinement", {}).get("backend", "")
    return isinstance(backend, str) and "windows" in backend.lower()


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #

def verify_pack(pack_dir: str | Path) -> dict[str, Any]:
    root = Path(pack_dir).resolve()
    checks: list[dict[str, Any]] = []
    issues: list[str] = []

    def check(check_id: str, ok: bool, detail: str) -> bool:
        checks.append({"id": check_id, "ok": bool(ok), "detail": detail})
        if not ok:
            issues.append(f"{check_id}: {detail}")
        return bool(ok)

    def load(rel: str) -> Any | None:
        path = root / rel
        try:
            return _read_json(path)
        except Exception as exc:  # noqa: BLE001
            check(f"json.{rel}", False, f"cannot parse {rel}: {exc}")
            return None

    # ---- manifest -------------------------------------------------------- #
    manifest_path = root / "manifest.json"
    manifest = None
    pack_digest = None
    try:
        manifest = _read_json(manifest_path)
        pack_digest = "sha256:" + _sha256_file(manifest_path)
    except Exception as exc:  # noqa: BLE001
        check("manifest.readable", False, f"cannot read manifest.json: {exc}")
    listed: set[str] = set()
    if isinstance(manifest, dict):
        ok_schema = manifest.get("schema") == "qat-incident-pack.manifest/1"
        check("manifest.schema", ok_schema, f"schema={manifest.get('schema')!r}")
        files = manifest.get("files")
        mismatches: list[str] = []
        if not isinstance(files, list) or not files:
            check("manifest.files_hashed", False, "manifest.files must be a non-empty list")
        else:
            for entry in files:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    mismatches.append("malformed manifest entry")
                    continue
                rel = entry["path"]
                pure = Path(rel)
                if pure.is_absolute() or ".." in pure.parts:
                    mismatches.append(f"unsafe path {rel!r}")
                    continue
                listed.add(rel)
                target = root / rel
                if not target.is_file():
                    mismatches.append(f"missing {rel}")
                    continue
                actual_sha = _sha256_file(target)
                actual_size = target.stat().st_size
                if actual_sha != entry.get("sha256"):
                    mismatches.append(f"sha256 mismatch {rel}")
                if actual_size != entry.get("bytes"):
                    mismatches.append(f"size mismatch {rel}")
            check("manifest.files_hashed", not mismatches, "all listed files match sha256/size" if not mismatches else "; ".join(mismatches[:8]))
            unexpected: list[str] = []
            if root.is_dir():
                for path in sorted(root.rglob("*")):
                    if not path.is_file():
                        continue
                    if "__pycache__" in path.parts or path.suffix == ".pyc":
                        continue
                    rel = path.relative_to(root).as_posix()
                    if rel in ("manifest.json", "verification-report.json"):
                        continue
                    if rel not in listed:
                        unexpected.append(rel)
            check("manifest.no_unexpected_files", not unexpected, "no unlisted files" if not unexpected else "unlisted files: " + ", ".join(unexpected[:8]))
    else:
        check("manifest.schema", False, f"manifest.json must be a JSON object (got {type(manifest).__name__})")

    # ---- cover ----------------------------------------------------------- #
    cover = load("cover.json")
    if isinstance(cover, dict):
        cover_ok = (
            isinstance(cover, dict)
            and cover.get("schema") == "qat-incident-pack.cover/1"
            and isinstance(cover.get("generated_at"), str)
            and bool(cover.get("generated_at"))
            and isinstance(cover.get("incident_scope"), dict)
            and bool(cover.get("incident_scope"))
            and isinstance(cover.get("honest_limits"), list)
            and len(cover.get("honest_limits", [])) > 0
        )
        check("cover.schema_and_scope", cover_ok, "cover.json has schema, generated_at, incident_scope and honest_limits" if cover_ok else "cover.json missing required fields")
    else:
        check("cover.schema_and_scope", False, "cover.json missing or not a JSON object")

    # ---- Aegis bundles --------------------------------------------------- #
    bundle_data: dict[str, dict[str, Any]] = {}
    for label, rel in (("allowed", "evidence/aegis-allowed.json"), ("blocked", "evidence/aegis-blocked.json")):
        bundle = load(rel)
        if not isinstance(bundle, dict) or not isinstance(bundle.get("receipt"), dict):
            check(f"aegis.{label}.shape", False, f"{rel} must be an object with a receipt object")
            continue
        bundle_data[label] = bundle
        receipt = bundle["receipt"]
        check(
            f"aegis.{label}.schema",
            bundle.get("schema") == "qat-aegis.bundle/1" and receipt.get("schema") == "qat-aegis.receipt/1",
            f"bundle={bundle.get('schema')!r} receipt={receipt.get('schema')!r}",
        )
        policy = pm.normalize_policy(receipt.get("policy", {}))
        try:
            recomputed_hash = pm.policy_hash(policy)
            check(f"aegis.{label}.policy_hash", recomputed_hash == receipt.get("policy_hash"), f"recorded={receipt.get('policy_hash')!r} recomputed={recomputed_hash}")
        except Exception as exc:  # noqa: BLE001
            check(f"aegis.{label}.policy_hash", False, f"policy hash error: {exc}")
        try:
            transaction = pm.normalize_transaction(bundle)
            decision = pm.evaluate(policy, transaction, case_insensitive=_case_insensitive_for_receipt(receipt))
            recorded = receipt.get("decision", {})
            same = decision["outcome"] == recorded.get("outcome") and decision["reasons"] == recorded.get("reasons")
            check(
                f"aegis.{label}.decision",
                same,
                f"recorded={recorded.get('outcome')!r}/{recorded.get('reasons')!r} recomputed={decision['outcome']!r}/{decision['reasons']!r}",
            )
            recorded_effects = receipt.get("effects")
            verdicts_ok = isinstance(recorded_effects, list) and len(recorded_effects) == len(decision["effects"])
            verdict_detail = ""
            if verdicts_ok:
                for index, (rec_effect, comp_effect) in enumerate(zip(recorded_effects, decision["effects"])):
                    rec_allowed = rec_effect.get("allowed") if isinstance(rec_effect, dict) else None
                    rec_reasons = rec_effect.get("reasons") if isinstance(rec_effect, dict) else None
                    if rec_allowed is not comp_effect["allowed"] or rec_reasons != comp_effect["reasons"]:
                        verdicts_ok = False
                        verdict_detail = (
                            f"effect[{index}] recorded={rec_allowed!r}/{rec_reasons!r} "
                            f"recomputed={comp_effect['allowed']!r}/{comp_effect['reasons']!r}"
                        )
                        break
            else:
                verdict_detail = "recorded effects array missing or length differs from recomputed effects"
            check(
                f"aegis.{label}.effect_verdicts",
                verdicts_ok,
                "per-effect allowed/reasons match the recomputed policy verdicts" if verdicts_ok else verdict_detail,
            )
            effect_root = hashlib.sha256(("qat-aegis/effects/v1\n" + pm.canonical_json(receipt.get("effects"))).encode("utf-8")).hexdigest()
            check(f"aegis.{label}.effect_root", effect_root == receipt.get("effect_root"), f"recorded={receipt.get('effect_root')!r} recomputed={effect_root}")
        except Exception as exc:  # noqa: BLE001
            check(f"aegis.{label}.decision", False, f"decision recomputation error: {exc}")

    # ---- policy mutation report ------------------------------------------ #
    mut = load("evidence/policy-mutation-report.json")
    if isinstance(mut, dict):
        stored_digest = mut.get("report_digest")
        body = dict(mut)
        body.pop("report_digest", None)
        try:
            recomputed_digest = "sha256:" + hashlib.sha256(pm.canonical_json(body, allow_floats=True).encode("utf-8")).hexdigest()
            check("mutation.report_digest", stored_digest == recomputed_digest, f"stored={stored_digest!r} recomputed={recomputed_digest}")
        except Exception as exc:  # noqa: BLE001
            check("mutation.report_digest", False, f"digest error: {exc}")
        if "allowed" in bundle_data and "blocked" in bundle_data:
            try:
                receipt_a = bundle_data["allowed"]["receipt"]
                policy = pm.normalize_policy(receipt_a["policy"])
                txs = [pm.normalize_transaction(bundle_data["allowed"]), pm.normalize_transaction(bundle_data["blocked"])]
                fresh = pm.generate_mutation_report(policy, txs, case_insensitive=_case_insensitive_for_receipt(receipt_a))
                same = fresh.get("report_digest") == stored_digest and mut.get("policy", {}).get("digest") == fresh["policy"]["digest"]
                s = mut.get("summary", {})
                counts_ok = (
                    s.get("mutants_total") == s.get("mutants_valid", -1) + s.get("mutants_invalid", -1)
                    and s.get("decision_relevant_valid") == s.get("decision_relevant_killed", -1) + s.get("decision_relevant_survived", -1)
                    and s.get("mutants_total") == len(mut.get("mutants", []))
                )
                check("mutation.recomputed", same and counts_ok, f"stored={stored_digest!r} fresh={fresh.get('report_digest')!r} counts_ok={counts_ok}")
            except Exception as exc:  # noqa: BLE001
                check("mutation.recomputed", False, f"regeneration error: {exc}")
    else:
        check("mutation.report_digest", False, "evidence/policy-mutation-report.json missing or not a JSON object")

    # ---- coverage report -------------------------------------------------- #
    cov_report = load("evidence/coverage-report.json")
    if isinstance(cov_report, dict):
        stored = cov_report.get("report_digest")
        body = dict(cov_report)
        body.pop("report_digest", None)
        try:
            recomputed = "sha256:" + hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()
            check("coverage.report_digest", stored == recomputed, f"stored={stored!r} recomputed={recomputed}")
        except Exception as exc:  # noqa: BLE001
            check("coverage.report_digest", False, f"digest error: {exc}")
        try:
            gate_log = load("inputs/coverage-gate-log.json")
            terminals = load("inputs/coverage-terminals.json")
            targets = load("inputs/coverage-target-records.json")
            declaration = load("inputs/coverage-declaration.json")
            fresh = cov.verify_run_coverage(gate_log=gate_log, terminals=terminals, target_records=targets, coverage=declaration)
            same = fresh.get("report_digest") == stored
            check("coverage.recomputed", same and fresh.get("valid") is True and fresh.get("claimed_complete_accepted") is True, f"stored={stored!r} fresh={fresh.get('report_digest')!r} valid={fresh.get('valid')} accepted={fresh.get('claimed_complete_accepted')}")
        except Exception as exc:  # noqa: BLE001
            check("coverage.recomputed", False, f"coverage recomputation error: {exc}")
    else:
        check("coverage.report_digest", False, "evidence/coverage-report.json missing or not a JSON object")

    # ---- TPM hardware-signature sidecar ----------------------------------- #
    att = load("evidence/tpm-attestation.json")
    allowed_path = root / "evidence" / "aegis-allowed.json"
    if isinstance(att, dict) and allowed_path.is_file():
        allowed_bytes = allowed_path.read_bytes()
        schema_ok = att.get("schema") == "qat-tpm.hardware-signature/1" and isinstance(att.get("limits"), str) and "no tpm quote" in att.get("limits", "").lower()
        check("tpm.schema_and_limits", schema_ok, f"schema={att.get('schema')!r}; honest limits label={'present' if schema_ok else 'missing'}")
        digest_ok = att.get("input_sha256") == hashlib.sha256(allowed_bytes).hexdigest() and att.get("input_bytes") == len(allowed_bytes)
        check("tpm.input_digest", digest_ok, f"attestation input_sha256={att.get('input_sha256')!r} file sha256={hashlib.sha256(allowed_bytes).hexdigest()}")
        try:
            sig = base64.b64decode(att.get("signature_b64", ""), validate=True)
            ok, _k = verify_rsa_pkcs1v15_sha256(att.get("child_public_pem", ""), allowed_bytes, sig)
            modulus_ok = None
            try:
                n, _e = _parse_rsa_spki_pem(att.get("child_public_pem", ""))
                modulus_ok = hashlib.sha256(n.to_bytes(256, "big")).hexdigest() == att.get("child_modulus_sha256")
            except Exception:  # noqa: BLE001
                modulus_ok = False
            check("tpm.signature", ok and bool(modulus_ok), f"rsa_pkcs1v15_sha256_verify={ok} modulus_binding={modulus_ok}")
        except Exception as exc:  # noqa: BLE001
            check("tpm.signature", False, f"TPM sidecar verification error: {exc}")
    else:
        check("tpm.schema_and_limits", False, "evidence/tpm-attestation.json missing or not a JSON object (or allowed bundle missing)")

    passed = sum(1 for item in checks if item["ok"])
    failed = [item["id"] for item in checks if not item["ok"]]
    report: dict[str, Any] = {
        "schema": SCHEMA_VERIFY,
        "valid": bool(checks) and not failed,
        "pack_digest": pack_digest,
        "checks_total": len(checks),
        "checks_passed": passed,
        "failed_checks": failed,
        "checks": checks,
        "issues": issues,
        "note": (
            "Offline verification of pack-internal consistency and recomputability. Not a re-execution of the command, "
            "not a TPM quote or endorsement-chain validation, not Sijill proof verification, not an audit, legal or insurance opinion."
        ),
    }
    report["report_digest"] = "sha256:" + hashlib.sha256(_canon(report).encode("utf-8")).hexdigest()
    return report


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    target = args[0] if args else "."
    report = verify_pack(target)
    print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
