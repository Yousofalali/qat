#!/usr/bin/env python3
"""Finalize evidence-backed documentation after a successful evidence build.

Reads docs/release-evidence/aegis-preview/MANIFEST.json and writes the real
commit, source-tree digest, manifest SHA-256, signing key, receipt IDs and gate
counts into docs/accreditation.html, docs/status.json, docs/feed.xml and
docs/RELEASE_EVIDENCE.md. Refuses to touch anything unless the signed gate
reports PASS.
"""
from __future__ import annotations

import base64
import json
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV = ROOT / "docs" / "release-evidence" / "aegis-preview"
MANIFEST_PATH = EV / "MANIFEST.json"
FRAGMENT_PATH = ROOT / "changes" / "unreleased" / "aegis.json"
KEYS_DIR = ROOT / "verify" / "keys"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def key_id_from_pem(path: Path) -> str | None:
    """Return the evidence key id for a PEM public key, or None if unreadable."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    body = "".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    try:
        der = base64.b64decode(body, validate=True)
    except Exception:
        return None
    return "ed25519-" + hashlib.sha256(der).hexdigest()[:16]


def find_anchor_file(key_id: str) -> str | None:
    """Resolve a pinned key file name from verify/keys for an anchored manifest."""
    if not KEYS_DIR.is_dir():
        return None
    for path in sorted(KEYS_DIR.glob("*.pub")):
        if key_id_from_pem(path) == key_id:
            return path.name
    return None


def main() -> int:
    manifest = read_json(MANIFEST_PATH)
    gate = manifest["gate"]
    if gate["status"] != "pass":
        print("REFUSING: evidence gate is not PASS")
        print(json.dumps(gate, indent=2))
        return 1
    counts = gate["counts"]
    if counts["checksPassed"] != counts["checks"] or counts["unverified"] != 0:
        print("REFUSING: gate counts are not clean")
        print(json.dumps(counts, indent=2))
        return 1

    manifest_sha = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
    head_full = manifest["git"]["commit"]
    head_short = head_full[:7]
    release_version = manifest.get("release", {}).get("version", "aegis-preview")
    release_date = manifest.get("release", {}).get("date", "2026-12-26")
    release_headline = manifest.get("release", {}).get(
        "headline", "Aegis preview evidence (local demo, not a release)."
    )
    branch = manifest["git"]["branch"]
    dirty = manifest["git"]["dirty"]
    source_sha = manifest["sourceTree"]["digest"]
    source_files = manifest["sourceTree"]["fileCount"]
    signing = manifest["signing"]
    key_id = signing["keyId"]
    key_origin = signing.get("origin", "unknown")
    manifest_anchored = signing.get("anchored") is True
    anchor_ref = signing.get("anchoredBy") or signing.get("anchorFile")
    anchor_file = None
    if anchor_ref:
        candidate = Path(str(anchor_ref)).name
        if key_id_from_pem(KEYS_DIR / candidate) == key_id:
            anchor_file = candidate
    if anchor_file is None:
        anchor_file = find_anchor_file(key_id)
    if manifest_anchored and not anchor_file:
        print(
            "REFUSING: MANIFEST.json records an anchored signing key "
            f"({key_id}) but no matching *.pub was found in verify/keys",
            file=sys.stderr,
        )
        return 1
    anchored = bool(manifest_anchored and anchor_file)
    if not manifest_anchored and anchor_file:
        print(
            f"NOTE: {key_id} matches verify/keys/{anchor_file}, but MANIFEST.json recorded "
            "anchored=false; rendering the manifest's ephemeral state.",
            file=sys.stderr,
        )
    generated = manifest["generatedAt"]
    os_name = manifest["environment"].get("os", "Windows")
    node_version = manifest["environment"].get("node", "unknown")
    tools = {t["name"]: t.get("version") or "" for t in manifest["environment"].get("tools", [])}

    checks = {c["id"]: c for c in manifest["checks"]}
    receipt_ids: dict[str, str] = {}
    for cid in checks:
        receipt = read_json(EV / "receipts" / f"{cid}.json")
        receipt_ids[cid] = receipt["predicate"]["receipt_id"]

    fragment = read_json(FRAGMENT_PATH)
    claim_text = {c["id"]: c["text"] for c in fragment["claims"]}
    claim_order = [c["id"] for c in manifest["claims"]]

    # --- accreditation.html placeholders -----------------------------------
    acc_path = ROOT / "docs" / "accreditation.html"
    acc = acc_path.read_text(encoding="utf-8")
    replacements = {
        "__HEAD_SHORT__": head_short,
        "__HEAD_FULL__": head_full,
        "__SOURCE_TREE_SHA__": source_sha,
        "__MANIFEST_SHA__": manifest_sha,
        "__KEY_ID__": key_id,
        "__RECEIPT_IDS__": ", ".join(receipt_ids.values()),
        "__EVIDENCE_BUILT_AT__": generated,
        # Values from the previous finalized build (so re-running is idempotent
        # without needing to reset the page to placeholders first).
        "6d08704": head_short,
        "9a2922f19ffa1f7167d41e023bcce262e71bad9ab4086d1224c348fb8e85456f": manifest_sha,
        "ed25519-23465e471ec4acdb": key_id,
        "2026-12-27T04:24:53.791Z": generated,
        "f1c3a78": head_short,
        "d07ecb6795e822d7aeaa9d0846ceadacf7b74e1070e66a3a63cebeac2439450c": manifest_sha,
        "ed25519-a8018f36fd3d1bbd": key_id,
        "2026-12-27T04:44:27.266Z": generated,
    }
    for key, value in replacements.items():
        acc = acc.replace(key, value)
    # Keep the accreditation register truthful across rebuilds without
    # requiring a new hard-coded replacement pair for every run.
    acc = re.sub(
        r"Evidence bundle: \d+ signed checks, \d+ claims",
        f"Evidence bundle: {counts['checks']} signed checks, {counts['claims']} claims",
        acc,
    )
    acc = re.sub(
        r"evidence-\d+%20signed%20checks%20%C2%B7%20\d+%20claims",
        f"evidence-{counts['checks']}%20signed%20checks%20%C2%B7%20{counts['claims']}%20claims",
        acc,
    )
    acc = re.sub(
        r"\d+ checks and \d+ claims in a self-contained Ed25519-signed Release Evidence Bundle; "
        r"manifest SHA-256 <code>[0-9a-f]{64}</code>; ledger key <code>ed25519-[0-9a-f]+</code>",
        f"{counts['checks']} checks and {counts['claims']} claims in a self-contained Ed25519-signed "
        f"Release Evidence Bundle; manifest SHA-256 <code>{manifest_sha}</code>; "
        f"ledger key <code>{key_id}</code>",
        acc,
    )
    acc = re.sub(
        r"Build date of the evidence bundle: [0-9T:.Z-]+ \(UTC\)",
        f"Build date of the evidence bundle: {generated} (UTC)",
        acc,
    )
    acc = re.sub(r"(commit <code>)[0-9a-f]{7,40}(</code>)", rf"\g<1>{head_short}\g<2>", acc, count=1)
    acc_path.write_text(acc, encoding="utf-8")

    # --- status.json --------------------------------------------------------
    status_path = ROOT / "docs" / "status.json"
    status = read_json(status_path)
    status["updated_at_utc"] = generated
    status["release"]["commit"] = head_full
    status["release"]["source_tree_sha256"] = source_sha
    ev = status["verification"]["evidence_bundle"]
    ev["checks"] = counts["checks"]
    ev["claims"] = counts["claims"]
    ev["manifest_sha256"] = manifest_sha
    ev["key_id"] = key_id
    ev["anchored"] = anchored
    if anchored:
        ev["anchored_by"] = anchor_file
    else:
        ev.pop("anchored_by", None)
    ev["receipt_ids"] = [receipt_ids[cid] for cid in checks]
    ev["gate"] = gate["status"].upper()
    stage = str(status["release"].get("stage", ""))
    if stage:
        status["release"]["stage"] = re.sub(
            r"evidence bundle pending (?:anchored )?rebuild",
            f"evidence bundle {'anchored' if anchored else 'rebuilt'}",
            stage,
        )
    status_path.write_text(json.dumps(status, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # --- feed.xml timestamps ------------------------------------------------
    feed_path = ROOT / "docs" / "feed.xml"
    feed = feed_path.read_text(encoding="utf-8")
    feed = re.sub(r"<updated>[^<]+</updated>", f"<updated>{generated}</updated>", feed)
    feed_path.write_text(feed, encoding="utf-8")

    # --- RELEASE_EVIDENCE.md ------------------------------------------------
    tests = checks["aegis.tests"]["result"]
    allowed = checks["aegis.bundle.allowed"]["result"]
    proof_allowed = checks["aegis.proof.allowed"]["result"]
    blocked = checks["aegis.bundle.blocked"]["result"]
    proof_blocked = checks["aegis.proof.blocked"]["result"]
    bound = checks["aegis.bundle.bound"]["result"]
    sandbox = checks["sandbox.tests"]["result"]

    rows = [
        (
            "aegis.tests",
            "`cargo test -p qat-aegis --locked`",
            receipt_ids["aegis.tests"],
            f"exit 0; **{tests['tests_run']} tests, {tests['passed']} passed, {tests['failed']} failed, {tests['ignored']} ignored** "
            f"({tests['suites']} suites; Windows: 22 unit + 15 integration + 11 composition)",
        ),
        (
            "aegis.bundle.allowed",
            "`qat aegis verify --json examples/aegis-demo/allowed.aegis.json`",
            receipt_ids["aegis.bundle.allowed"],
            f"VALID; {allowed['checkCount']} checks passed, {allowed['failed']} failed; {allowed['outcome']} / {allowed['commitState']}; "
            f"{allowed['written']} written, {allowed['deleted']} deleted; {allowed['effectsRecomputed']} effects; proof {allowed['proofRecords']} records; "
            f"{allowed['verificationMode']} (no key pin)",
        ),
        (
            "aegis.proof.allowed",
            "`qat proof verify examples/aegis-demo/allowed.qat-proof`",
            receipt_ids["aegis.proof.allowed"],
            f"`ok: true`; {proof_allowed['records']} records; ledger key {'pinned' if proof_allowed['keyPinned'] else 'not pinned'}",
        ),
        (
            "aegis.bundle.blocked",
            "`qat aegis verify --json examples/aegis-demo/blocked.aegis.json`",
            receipt_ids["aegis.bundle.blocked"],
            f"VALID; {blocked['checkCount']} checks passed, {blocked['failed']} failed; {blocked['outcome']} ({', '.join(blocked.get('policyReasons') or [])}) / {blocked['commitState']}; "
            f"{blocked['written']} written, {blocked['deleted']} deleted; {blocked['effectsRecomputed']} effect; proof {blocked['proofRecords']} records; {blocked['verificationMode']}",
        ),
        (
            "aegis.proof.blocked",
            "`qat proof verify examples/aegis-demo/blocked.qat-proof`",
            receipt_ids["aegis.proof.blocked"],
            f"`ok: true`; {proof_blocked['records']} records; ledger key {'pinned' if proof_blocked['keyPinned'] else 'not pinned'}",
        ),
        (
            "aegis.bundle.bound",
            "`qat aegis verify --json --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest <digest> docs/wasm/sample-bound.aegis.json`",
            receipt_ids["aegis.bundle.bound"],
            f"VALID; {bound['checkCount']} checks passed, {bound['failed']} failed, {bound['issues']} issues; {bound['outcome']} / {bound['commitState']}; "
            f"receipt {bound['receiptId'][:12]}…; binding matches expected kind and digest; {bound['verificationMode']} (no key pin)",
        ),
        (
            "sandbox.tests",
            "`cargo test -p qat-sandbox --locked`",
            receipt_ids["sandbox.tests"],
            f"exit 0; **{sandbox['tests_run']} tests, {sandbox['passed']} passed, {sandbox['failed']} failed, {sandbox['ignored']} ignored** "
            f"({sandbox['suites']} suites; Windows AppContainer/Job Object confinement and kernel memory-ceiling test)",
        ),
    ]
    row_text = "\n".join(
        f"| `{cid}` | {cmd} | `{rid}` | {detail} |" for cid, cmd, rid, detail in rows
    )
    manifest_claims = {c["id"]: c for c in manifest["claims"]}
    claims_text = "\n".join(
        f"{index}. **{cid}** — {claim_text.get(cid, manifest_claims.get(cid, {}).get('title', ''))}"
        for index, cid in enumerate(claim_order, start=1)
    )

    if anchored:
        signing_row = (
            f"| Signing key | `{key_id}`, origin **`{key_origin}`**, "
            f"**anchored — pinned in `verify/keys/{anchor_file}`** |"
        )
        anchor_check = (
            f"`--require-anchored` PASSES because the signing key is pinned in "
            f"`verify/keys/{anchor_file}`."
        )
        key_trust_bullet = (
            f"- **Pinned release evidence key.** The bundle was signed with `{key_id}`, pinned in "
            f"`verify/keys/{anchor_file}`. That proves the bytes were signed by the key this repository "
            "pins; it does **not** prove the signer's external identity, that the host was uncompromised, "
            "or that the checks are sufficient, and it is not an independent audit. Custody of the seed is "
            "local and outside the repository, so rotation must be transparent: publish a new pinned `.pub` "
            "and rebuild the bundle."
        )
    else:
        signing_row = f"| Signing key | `{key_id}`, origin **`{key_origin}`**, **not anchored** |"
        anchor_check = "`--require-anchored` exits 2 because the demo key is not pinned in `verify/keys/`."
        key_trust_bullet = (
            "- **Ephemeral demo key.** The signing key is generated for this run and is not pinned in `verify/keys/`.\n"
            "  The bundle proves internal consistency, not who produced it. Set `QAT_EVIDENCE_SIGNING_KEY` and pin\n"
            "  its public key in `verify/keys/` for anchored evidence."
        )

    page = f"""# Aegis preview — release evidence

**Status: local self-measurement evidence; not an audit or supply-chain attestation.** This page summarizes the signed
[`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) bundle produced by the
proof-carrying evidence prototype in [`tools/evidence/`](../tools/evidence/README.md) for the clean-tree rebuild on
top of QAT v2.7.0 with merged PR #84, PR #85 and PR #86. Its rendered changelog is **not** merged into the root `CHANGELOG.md`, and the bundle is not
an independent audit or policy attestation.

| | |
|---|---|
| Bundle | [`docs/release-evidence/aegis-preview/`](release-evidence/aegis-preview/README.md) — self-contained; {counts['checks']} signed receipts, raw output, input copies, manifest and changelog |
| Release label / date | `{release_version}` / `{release_date}` (UTC) |
| Manifest headline | {release_headline} |
| Generated (UTC) | `{generated}` |
| Git | `{head_full}` on `{branch}`, {'**clean**' if dirty is False else '**dirty**'} |
| Source tree | {source_files} files, LF-normalised digest `sha256:{source_sha}` |
| MANIFEST.json SHA-256 | `{manifest_sha}` |
{signing_row}
| Gate | **PASS** — profile `release`; {counts['checksPassed']}/{counts['checks']} checks passed; {counts['verified']}/{counts['claims']} claims verified; {counts['unverified']} unverified; {counts['waived']} waived |
| Host | Windows 11 x64 (`{os_name}`), Node `{node_version}`, cargo/rustc `{tools.get('cargo', '')}` / `{tools.get('rustc', '')}`, qat `{tools.get('qat', '')}` |

## What ran

All {counts['checks']} checks executed on this host and their exact stdout/stderr bytes are in the bundle's
`raw/` directory. Receipts are in-toto `Statement` wrappers with detached Ed25519 signatures.

| Check | Command | Receipt | Re-derived result |
|---|---|---|---|
{row_text}

The four demo artifacts are tracked in [`examples/aegis-demo/`](../examples/aegis-demo/) so the checks
run from a clean clone. They are historical fixtures from the pre-remediation demo; they still verify
under the current, stricter verifier (which rejects unconfined transactions and incomplete rollbacks).
A newly generated `qat aegis demo` uses a fresh in-memory ledger per transaction, so its blocked proof
contains 3 records rather than the historical 7. The bound sample is tracked at
[`docs/wasm/sample-bound.aegis.json`](wasm/sample-bound.aegis.json); it was generated with `--preview`
(no workspace commit), so its commit state is `DryRun`.

Claims verified by the gate:

{claims_text}

## Verify it yourself

From the repository root (Node ≥ 22, built-in crypto, no dependencies, no network):

```powershell
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --check-source
node tools/evidence/bin/evidence.mjs verify docs/release-evidence/aegis-preview --json
node tools/evidence/bin/evidence.mjs render docs/release-evidence/aegis-preview
```

Expected: exit 0, gate PASS, {counts['checks']}/{counts['checks']} checks and {counts['claims']}/{counts['claims']} claims; `--check-source` confirms the current source
snapshot matches the recorded source-tree digest. {anchor_check}

Verify the Aegis artifacts directly:

```powershell
target/debug/qat.exe aegis verify examples/aegis-demo/allowed.aegis.json
target/debug/qat.exe aegis verify examples/aegis-demo/blocked.aegis.json
target/debug/qat.exe proof verify examples/aegis-demo/allowed.qat-proof
target/debug/qat.exe aegis verify --json --require-auth-binding \\
  --expect-auth-kind wag-token --expect-auth-digest <hex> docs/wasm/sample-bound.aegis.json
```

## Honest trust limits

{key_trust_bullet}
- **No independent reproduction (L2).** One Windows host ran each check once. No external party,
  CI-protected environment, Sigstore/GitHub attestation, transparency log or SLSA level is claimed.
- **Self-tests only.** `aegis.tests` is the `qat-aegis` crate's own suite on a debug profile, and
  `sandbox.tests` is the `qat-sandbox` crate's own suite (including the Windows confinement tests). The proof
  and bundle checks run the local `qat` binary. Passing tests are not a proof of security.
- **Windows memory ceiling is a self-test.** The `sandbox.tests` check runs a confined child under a
  128 MiB Job Object limit: an 8 MiB allocation succeeds and a 512 MiB allocation does not. It demonstrates
  the kernel limit path on this host; it is not a CPU/disk/GPU quota, a sandbox-escape test, or a claim
  about non-Windows backends. AppContainer tests require that capability on the host.
- **Authorization binding is a hash commitment only.** The strict check proves the signed binding
  matches the expected kind and digest. It does not validate token/passport signatures, issuer,
  audience, expiry, revocation or proof of possession; it is not a mandatory control or the full
  proposed `qat-authorization-binding/1` / receipt-v2 profile.
- **The demo artifacts predate the remediation.** They are valid historical fixtures, not a statement
  that the pre-remediation tree was safe. The red-team report and
  [remediation status](../research/08-aegis-redteam-remediation.md) are the authoritative record of
  what broke and what changed.
- **Lens not part of this gate.** The browser Lens has a separate 40-check suite (including headless
  Chromium and Rust/JS differential); its results are not folded into this evidence bundle.
- **No release.** This bundle is not a GitHub Release asset, not a signed binary distribution, and not
  a root changelog entry.

## Reproduce

```powershell
# qat-aegis suite
cargo test -p qat-aegis --locked

# qat-sandbox suite (Windows confinement + kernel memory ceiling)
cargo test -p qat-sandbox --locked

# rebuild this bundle (ephemeral key unless QAT_EVIDENCE_SIGNING_KEY is set)
node tools/evidence/bin/evidence.mjs build `
  --manifest verify/checks/aegis-preview.json `
  --policy verify/policy.json `
  --fragments changes/unreleased `
  --waivers verify/waivers.json `
  --out docs/release-evidence/aegis-preview --force
```

The claims and assertions live in [`changes/unreleased/aegis.json`](../changes/unreleased/aegis.json);
the {counts['checks']} check definitions live in [`verify/checks/aegis-preview.json`](../verify/checks/aegis-preview.json);
the gate policy is [`verify/policy.json`](../verify/policy.json).
"""
    (ROOT / "docs" / "RELEASE_EVIDENCE.md").write_text(page, encoding="utf-8")

    anchor_note = f" anchored_by=verify/keys/{anchor_file}" if anchored else " anchored=false"
    print(f"finalized: commit={head_short} manifest={manifest_sha[:12]} key={key_id}{anchor_note} receipts={list(receipt_ids.values())}")
    print(f"checks={counts['checks']} passed={counts['checksPassed']} claims={counts['claims']} verified={counts['verified']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
