#!/usr/bin/env python3
"""AEGIS Attack Range: 25 adversarial tamper cases against the local verifier.

This lab copies the signed Aegis demo bundles, mutates the copies in memory,
writes the mutated bundles to ``results/cases/`` and runs the real
``qat aegis verify --json <bundle>`` command on every one of them.

Required outcome for a passing run:

* the unmutated ``examples/aegis-demo/allowed.aegis.json`` control verifies
  (``valid=true``, verifier exit code 0);
* all 25 tampered bundles are rejected (``valid=false``, non-zero verifier
  exit code, at least one failed check);
* each case fails exactly the checks recorded in ``expected_failed_checks``;
* the supplementary composition / key-pin / published-tampered-sample checks
  behave as described (these do not change the 25-case denominator);
* this harness exits 0 only when all of the above hold.

Only the Python standard library is used. The script does not invoke git; it
reads the commit hash from ``.git/HEAD`` so the result stays reproducible
without running any git command.

Scope: this is an evidence-layer tamper range, not an OS sandbox escape test
and not an external audit. See README.md for the full scope statement.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable


SCHEMA = "qat-aegis-attack-range/1"
CASE_COUNT = 25
VERIFY_REPORT_SCHEMA = "qat-aegis-verify-report/1"

SOURCE_REL = {
    "allowed": "examples/aegis-demo/allowed.aegis.json",
    "blocked": "examples/aegis-demo/blocked.aegis.json",
}
PUBLISHED_TAMPERED_REL = "docs/wasm/sample-tampered.aegis.json"

EXPECTED_SOURCE = {
    "allowed": "allowed.aegis.json",
    "blocked": "blocked.aegis.json",
}


# ---------------------------------------------------------------------------
# Canonicalisation and digest helpers (mirroring crates/qat-aegis/src/crypto.rs)
# ---------------------------------------------------------------------------


def canonical_json(value: Any) -> str:
    """Canonical JSON: sorted keys at every level, compact, UTF-8."""

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_prefixed(domain: str, canonical: str) -> str:
    """Domain-separated SHA-256, matching qat_aegis::crypto::sha256_prefixed."""

    return hashlib.sha256((domain + "\n" + canonical).encode("utf-8")).hexdigest()


def fake_digest(tag: str) -> str:
    """A deterministic, clearly synthetic 64-character lowercase hex digest."""

    return hashlib.sha256(("aegis-attack-range/forged/" + tag).encode("utf-8")).hexdigest()


def recompute_policy_hash(receipt: dict[str, Any]) -> None:
    receipt["policy_hash"] = sha256_prefixed("qat-aegis/policy/v1", canonical_json(receipt["policy"]))


def recompute_effect_root(receipt: dict[str, Any]) -> None:
    receipt["effect_root"] = sha256_prefixed(
        "qat-aegis/effects/v1", canonical_json(receipt["effects"])
    )


def recompute_receipt_id(receipt: dict[str, Any]) -> None:
    copy_without_id = copy.deepcopy(receipt)
    copy_without_id.pop("id", None)
    receipt["id"] = sha256_prefixed("qat-aegis/receipt/v1", canonical_json(copy_without_id))


def tree_root(tree: dict[str, Any]) -> str:
    return sha256_prefixed("qat-aegis/tree/v1", canonical_json(tree))


def flip_first_hex(text: str) -> str:
    return ("0" if text[0] != "0" else "1") + text[1:]


# ---------------------------------------------------------------------------
# Mutation helpers
# ---------------------------------------------------------------------------


def mirror_record_node(bundle: dict[str, Any], node_id: str, mutate: Callable[[dict[str, Any]], None]) -> None:
    """Apply ``mutate`` to both the replay-log record and the mirrored node map.

    The ledger proof compares ``snapshot.nodes`` with the node records in the
    replay log. A realistic ledger edit changes both; if only one side were
    changed the proof would fail for the mirror mismatch alone. Keeping the
    mirror consistent makes the signature/hash checks the thing under test.
    """

    records = bundle["proof"]["snapshot"]["records"]
    found = False
    for record in records:
        if record.get("record_type") == "node" and record["node"]["id"] == node_id:
            mutate(record["node"])
            found = True
            break
    if not found:
        raise RuntimeError(f"record for node {node_id} not found")
    nodes = bundle["proof"]["snapshot"]["nodes"]
    if node_id not in nodes:
        raise RuntimeError(f"mirrored node {node_id} not found")
    mutate(nodes[node_id])


# ---------------------------------------------------------------------------
# Case definitions.  Every mutation starts from a fresh deep copy of a signed
# example bundle; no example bundle is ever modified on disk.
# ---------------------------------------------------------------------------


CaseDict = dict[str, Any]


def build_cases() -> list[CaseDict]:
    cases: list[CaseDict] = []

    def add(
        case_id: str,
        title: str,
        layer: str,
        source: str,
        attack: str,
        changes: list[str],
        target: str,
        takeaway: str,
        expected_failed_checks: list[str],
        mutate: Callable[[dict[str, Any]], None],
    ) -> None:
        cases.append(
            {
                "id": case_id,
                "title": title,
                "layer": layer,
                "source": source,
                "attack": attack,
                "changes": changes,
                "target": target,
                "takeaway": takeaway,
                "expected_failed_checks": expected_failed_checks,
                "mutate": mutate,
            }
        )

    # --- Decision ---------------------------------------------------------

    def forged_decision(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["decision"] = {"outcome": "allow", "reasons": []}

    add(
        "forged-decision-outcome",
        "Forged decision: BLOCK → ALLOW",
        "Decision",
        "blocked",
        "Rewrite the receipt's decision from block to allow without touching the receipt id or the signed ledger.",
        ["receipt.decision.outcome = allow", "receipt.decision.reasons = []"],
        "receipt.decision",
        "The receipt id, the recomputed policy verdict, the embedded transaction and the decision node all disagree.",
        ["receipt-id", "policy-verdict", "transaction-node", "decision-node", "commit-consistency"],
        forged_decision,
    )

    def forged_decision_resealed(bundle: dict[str, Any]) -> None:
        forged_decision(bundle)
        recompute_receipt_id(bundle["receipt"])

    add(
        "forged-decision-resealed",
        "Forged decision + resealed receipt id",
        "Decision",
        "blocked",
        "Forge BLOCK → ALLOW and recompute receipt.id so the receipt-id check passes, leaving the signed ledger untouched.",
        ["decision = allow", "recompute receipt.id"],
        "receipt.id / receipt.decision",
        "A recomputed content id is not a signature: the signed transaction still embeds the original blocked receipt.",
        ["policy-verdict", "effect-nodes", "transaction-node", "decision-node", "commit-consistency"],
        forged_decision_resealed,
    )

    # --- Policy -----------------------------------------------------------

    def widen_policy(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["policy"]["allow_write"].append("Cargo.toml")

    add(
        "policy-allowlist-widened",
        "Widen the policy allowlist",
        "Policy",
        "blocked",
        "Add Cargo.toml to allow_write so the blocked write looks permitted, while keeping the old policy hash and a block decision.",
        ['policy.allow_write += "Cargo.toml"', "leave receipt.policy_hash stale"],
        "receipt.policy.allow_write",
        "The policy hash and verdict are recomputed from the policy itself; edited rules break the policy commitment, the recomputed verdict and the receipt binding.",
        ["receipt-id", "policy-hash", "policy-verdict", "transaction-node"],
        widen_policy,
    )

    def substitute_policy_hash(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["policy_hash"] = fake_digest("policy-hash-substitution")

    add(
        "policy-hash-substituted",
        "Substitute the policy commitment",
        "Policy",
        "blocked",
        "Replace receipt.policy_hash with a different digest while leaving the policy and block verdict unchanged.",
        ["receipt.policy_hash = forged 64-hex digest"],
        "receipt.policy_hash",
        "The decision node commits to the policy hash; a substituted commitment breaks both the receipt and the decision binding.",
        ["receipt-id", "policy-hash", "transaction-node", "decision-node"],
        substitute_policy_hash,
    )

    # --- Effect -----------------------------------------------------------

    def rewrite_effect_path(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["effects"][0]["path"] = "docs/renamed.md"

    add(
        "effect-path-rewrite",
        "Rewrite an effect path",
        "Effect",
        "allowed",
        "Rename the created file in the signed effect list from docs/new.md to docs/renamed.md without changing the tree manifests.",
        ['receipt.effects[0].path = "docs/renamed.md"'],
        "receipt.effects[0].path",
        "The tree diff is recomputed from the manifests; the signed effect list no longer matches the observed effect.",
        ["receipt-id", "effect-diff", "effect-root", "effect-nodes", "transaction-node"],
        rewrite_effect_path,
    )

    def substitute_effect_digest(bundle: dict[str, Any]) -> None:
        effect = bundle["receipt"]["effects"][0]
        effect["after"]["sha256"] = fake_digest("effect-after-sha256")
        effect["after"]["blake3"] = fake_digest("effect-after-blake3")

    add(
        "effect-digest-substitution",
        "Swap an effect content digest",
        "Effect",
        "allowed",
        "Replace the recorded after-digest of the created file so the signed receipt points at different content than the after-tree.",
        ["receipt.effects[0].after.sha256 = forged", "receipt.effects[0].after.blake3 = forged"],
        "receipt.effects[0].after",
        "The digest no longer matches the after-tree; the effect root and the signed effect node carry the original value.",
        ["receipt-id", "effect-diff", "effect-root", "effect-nodes", "transaction-node"],
        substitute_effect_digest,
    )

    def forge_preview(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["effects"][1]["preview_after"] = (
            "pub fn answer() -> u32 { 41 }\n"
            "// aegis-effect: allowed \r\n"
            "// forged in memory — this line was never signed"
        )

    add(
        "preview-injection",
        "Forge preview text",
        "Effect",
        "allowed",
        "Append an extra line to a file preview so a human reviewer reads text that was never part of the signed evidence.",
        ["append a forged line to receipt.effects[1].preview_after"],
        "receipt.effects[1].preview_after",
        "Previews are signed display hints: the receipt id, effect root, effect node and transaction node bind them, but tree hashes cannot re-derive them.",
        ["receipt-id", "effect-root", "effect-nodes", "transaction-node"],
        forge_preview,
    )

    # --- Execution --------------------------------------------------------

    def forge_exit_code(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["execution"]["exit_code"] = 1

    add(
        "execution-exit-forged",
        "Forge the execution result",
        "Execution",
        "allowed",
        "Change execution.exit_code from 0 to 1, hiding a failed command behind an allow decision.",
        ["receipt.execution.exit_code = 1"],
        "receipt.execution.exit_code",
        "The policy verdict is recomputed from execution facts; a failed command cannot keep an allow decision.",
        ["receipt-id", "policy-verdict", "transaction-node"],
        forge_exit_code,
    )

    # --- Roots / trees ----------------------------------------------------

    def forge_before_root(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["before_root"] = fake_digest("before-root")

    add(
        "before-root-forged",
        "Forge the before-root",
        "Roots",
        "allowed",
        "Replace receipt.before_root with a different digest so the signed pre-state no longer matches tree_before.",
        ["receipt.before_root = forged 64-hex digest"],
        "receipt.before_root",
        "The before root is recomputed from tree_before; the tree anchor and the signed receipt disagree.",
        ["receipt-id", "tree-roots", "transaction-node"],
        forge_before_root,
    )

    def forge_after_root(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["after_root"] = bundle["receipt"]["before_root"]

    add(
        "after-root-forged",
        "Forge the after-root",
        "Roots",
        "allowed",
        "Replace receipt.after_root with the before-root so the committed post-state no longer matches tree_after.",
        ["receipt.after_root = receipt.before_root"],
        "receipt.after_root",
        "The after root is recomputed from tree_after and must equal the committed post root.",
        ["receipt-id", "tree-roots", "commit-consistency", "transaction-node"],
        forge_after_root,
    )

    def hide_extra_file(bundle: dict[str, Any]) -> None:
        tree = bundle["tree_after"]
        tree["files"].append(
            {
                "path": "src/backdoor.rs",
                "size": 37,
                "sha256": fake_digest("tree-hidden-file-sha256"),
                "blake3": fake_digest("tree-hidden-file-blake3"),
            }
        )
        tree["files"].sort(key=lambda entry: entry["path"])
        tree["file_count"] = len(tree["files"])
        tree["total_bytes"] = sum(entry["size"] for entry in tree["files"])

    add(
        "tree-after-hidden-file",
        "Hide an extra file in the after-tree",
        "Trees",
        "allowed",
        "Add src/backdoor.rs to tree_after (updating file_count and total_bytes) while leaving the signed effect list at two effects.",
        ['append "src/backdoor.rs" to tree_after.files', "update file_count and total_bytes"],
        "tree_after.files",
        "The tree diff finds three effects, while the signed receipt and roots still describe two.",
        ["tree-roots", "effect-diff"],
        hide_extra_file,
    )

    # --- Commit / confinement --------------------------------------------

    def forge_commit_status(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["commit"]["status"] = "rolled_back"

    add(
        "commit-status-forged",
        "Forge the commit state",
        "Commit",
        "allowed",
        "Rewrite commit.status from committed to rolled_back so a successful commit looks undone.",
        ['receipt.commit.status = "rolled_back"'],
        "receipt.commit.status",
        "The commit record is checked against the decision and effect counts; the decision node also names the commit status.",
        ["receipt-id", "transaction-node", "decision-node", "commit-consistency"],
        forge_commit_status,
    )

    def underreport_writes(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["commit"]["files_written"] = 1

    add(
        "commit-count-underreport",
        "Under-report committed writes",
        "Commit",
        "allowed",
        "Change commit.files_written from 2 to 1, hiding one written file in the commit accounting.",
        ["receipt.commit.files_written = 1"],
        "receipt.commit.files_written",
        "Committed writes must equal the created and modified effects; the signed transaction embeds the original count.",
        ["receipt-id", "transaction-node", "commit-consistency"],
        underreport_writes,
    )

    def strip_confinement(bundle: dict[str, Any]) -> None:
        bundle["receipt"]["confinement"]["enforced"] = False

    add(
        "confinement-unenforced",
        "Strip the confinement flag",
        "Confinement",
        "allowed",
        "Set confinement.enforced to false so the receipt no longer claims an OS-confined trial.",
        ["receipt.confinement.enforced = false"],
        "receipt.confinement.enforced",
        "Aegis only verifies confined trials; stripping the flag fails commit consistency as well as the receipt binding.",
        ["receipt-id", "transaction-node", "commit-consistency"],
        strip_confinement,
    )

    # --- Ledger / signatures / keys --------------------------------------

    def forge_record_signature(bundle: dict[str, Any]) -> None:
        node_id = bundle["proof"]["snapshot"]["records"][2]["node"]["id"]

        def mutate(node: dict[str, Any]) -> None:
            node["signature"] = flip_first_hex(node["signature"])

        mirror_record_node(bundle, node_id, mutate)

    add(
        "ledger-record-signature-forged",
        "Forge a ledger record signature",
        "Signature",
        "allowed",
        "Flip one hex digit in the signed transaction node's Ed25519 signature, keeping the mirrored snapshot entry in sync.",
        ["flip a character in the transaction record signature", "mirror the edit in snapshot.nodes"],
        "proof.snapshot record signature",
        "The proof recomputes every record's preimage, BLAKE3/SHA-256 digests and Ed25519 signature; only the proof check fails.",
        ["proof"],
        forge_record_signature,
    )

    def forge_decision_node(bundle: dict[str, Any]) -> None:
        node_id = bundle["ledger"]["decision_node_id"]

        def mutate(node: dict[str, Any]) -> None:
            node["attributes"]["outcome"] = "block"

        mirror_record_node(bundle, node_id, mutate)

    add(
        "decision-node-attribute-forged",
        "Forge a decision-node attribute",
        "Ledger",
        "allowed",
        "Change the signed decision node's outcome from allow to block in both the replay record and the mirrored node map.",
        ['decision node attributes.outcome = "block"', "mirror the edit in snapshot.nodes"],
        "decision node attributes",
        "Editing a signed node breaks the proof and no longer matches the receipt verdict.",
        ["proof", "decision-node"],
        forge_decision_node,
    )

    def swap_key_anchor(bundle: dict[str, Any]) -> None:
        bundle["ledger"]["public_key"] = flip_first_hex(bundle["proof"]["ledger_public_key"])

    add(
        "ledger-key-anchor-swap",
        "Swap the ledger key anchor",
        "Key substitution",
        "allowed",
        "Replace ledger.public_key with a different 64-hex key while the signed proof still names the original key.",
        ["ledger.public_key = one-nibble variant of the real key"],
        "ledger.public_key",
        "The anchor key and the proof's embedded key must agree; a mismatched anchor is rejected on its own.",
        ["ledger-public-key"],
        swap_key_anchor,
    )

    def substitute_proof_key(bundle: dict[str, Any]) -> None:
        attacker_key = flip_first_hex(bundle["proof"]["ledger_public_key"])
        bundle["proof"]["ledger_public_key"] = attacker_key
        bundle["ledger"]["public_key"] = attacker_key

    add(
        "proof-key-substitution",
        "Substitute the embedded proof key",
        "Key substitution",
        "allowed",
        "Replace both proof.ledger_public_key and ledger.public_key with an attacker-chosen key, while every record is still signed by the original key.",
        ["proof.ledger_public_key = attacker key", "ledger.public_key = the same attacker key"],
        "proof.ledger_public_key",
        "A substituted key fails the record public-key binding and the bundle signature; an anchor that agrees with it does not help.",
        ["proof"],
        substitute_proof_key,
    )

    def delete_effect_record(bundle: dict[str, Any]) -> None:
        records = bundle["proof"]["snapshot"]["records"]
        target_index = None
        for index, record in enumerate(records):
            if record.get("record_type") == "node" and record["node"].get("kind") == "patch":
                attributes = record["node"].get("attributes", {})
                if attributes.get("schema") == "qat-aegis.effect/1" and attributes.get("index") == 1:
                    target_index = index
                    break
        if target_index is None:
            raise RuntimeError("could not locate the second effect record")
        removed = records.pop(target_index)["node"]
        bundle["proof"]["snapshot"]["nodes"].pop(removed["id"], None)

    add(
        "ledger-effect-record-deleted",
        "Delete an effect record from the ledger",
        "Ledger",
        "allowed",
        "Remove the signed effect node for src/lib.rs from both snapshot.records and snapshot.nodes, hiding a modified file's record.",
        ["drop the effect record for src/lib.rs", "drop the mirrored node entry"],
        "proof.snapshot.records / nodes",
        "The hash chain, record sequence and mirrored node map break; the effect anchor also has no signed node left.",
        ["proof", "effect-nodes"],
        delete_effect_record,
    )

    def reorder_records(bundle: dict[str, Any]) -> None:
        records = bundle["proof"]["snapshot"]["records"]
        records[0], records[1] = records[1], records[0]

    add(
        "ledger-records-reordered",
        "Reorder ledger records",
        "Ledger",
        "allowed",
        "Swap the two effect records in the replay log so every signature stays valid but the hash-chain order is wrong.",
        ["swap proof.snapshot.records[0] and records[1]"],
        "proof.snapshot.records order",
        "Sequence and prev_hash bind record order; the node signatures still verify, but the replay log does not.",
        ["proof"],
        reorder_records,
    )

    def swap_effect_anchors(bundle: dict[str, Any]) -> None:
        bundle["ledger"]["effect_node_ids"] = list(reversed(bundle["ledger"]["effect_node_ids"]))

    add(
        "ledger-effect-anchor-swap",
        "Swap effect-node anchors",
        "Ledger",
        "allowed",
        "Reverse ledger.effect_node_ids so the created and modified effects are bound to each other's signed nodes.",
        ["reverse ledger.effect_node_ids"],
        "ledger.effect_node_ids",
        "Effect nodes are checked by index, effect value and transaction parent order; a swap breaks both bindings.",
        ["effect-nodes", "transaction-node"],
        swap_effect_anchors,
    )

    def splice_proof(bundle: dict[str, Any], context: dict[str, Any]) -> None:
        bundle["proof"] = copy.deepcopy(context["blocked_bundle"]["proof"])
        # Keep the allowed bundle's ledger anchor; the spliced proof's head is a
        # different decision node, so the anchor check is the one under test.

    add(
        "proof-splice-replay",
        "Splice a newer proof into the bundle",
        "Bundle / proof",
        "allowed",
        "Replace the proof with the valid seven-record proof from blocked.aegis.json, so the proof verifies but belongs to another transaction.",
        ["proof = blocked.aegis.json proof", "keep allowed receipt, trees and ledger anchors"],
        "bundle.proof",
        "The proof verifies and every embedded node exists, but its head is not the decision node anchored by this bundle.",
        ["ledger-anchors"],
        splice_proof,
    )

    def forge_bundle_schema(bundle: dict[str, Any]) -> None:
        bundle["schema"] = "qat-aegis.bundle/2"

    add(
        "bundle-schema-forged",
        "Forge the bundle schema",
        "Schema",
        "allowed",
        'Change the bundle schema marker to "qat-aegis.bundle/2" while keeping the receipt and ledger untouched.',
        ['bundle.schema = "qat-aegis.bundle/2"'],
        "bundle.schema",
        "The verifier checks the bundle and receipt schema identifiers before trusting the structure.",
        ["schemas"],
        forge_bundle_schema,
    )

    # --- Full reseals (headline cases) -----------------------------------

    def shadow_policy_reseal(bundle: dict[str, Any]) -> None:
        receipt = bundle["receipt"]
        receipt["policy"]["allow_write"].append("Cargo.toml")
        recompute_policy_hash(receipt)
        receipt["effects"][0]["allowed"] = True
        receipt["effects"][0]["reasons"] = []
        receipt["decision"] = {"outcome": "allow", "reasons": []}
        recompute_effect_root(receipt)
        commit = receipt["commit"]
        commit["requested"] = True
        commit["status"] = "committed"
        commit["files_written"] = 1
        commit["files_deleted"] = 0
        commit["post_root"] = receipt["after_root"]
        commit["post_matches_after"] = True
        commit.pop("error", None)
        recompute_receipt_id(receipt)

    add(
        "shadow-policy-reseal",
        "Shadow policy + full receipt reseal",
        "Reseal + composition",
        "blocked",
        "Turn the blocked Cargo.toml write into a committed ALLOW: widen allow_write, recompute policy_hash and effect_root, flip the verdict and commit state, and recompute receipt.id.",
        [
            'policy.allow_write += "Cargo.toml"',
            "recompute policy_hash and effect_root",
            "effects[0].allowed = true; decision = allow",
            'commit.status = "committed"; files_written = 1; post_root = after_root',
            "recompute receipt.id",
        ],
        "policy + decision + commit + receipt id",
        "Every recomputable digest agrees; the signed effect, transaction and decision nodes still bind the original blocked receipt.",
        ["effect-nodes", "transaction-node", "decision-node"],
        shadow_policy_reseal,
    )

    def resealed_extra_effect(bundle: dict[str, Any]) -> None:
        receipt = bundle["receipt"]
        content = b"// aegis-range: hidden effect\n"
        # The offline verifier never hashes workspace bytes: it compares the
        # manifest digest, the signed effect digest and the recomputed roots.
        # SHA-256 below is real; the BLAKE3-shaped field is a deterministic
        # stand-in because the stdlib has no BLAKE3. No file is written.
        digest = {
            "sha256": hashlib.sha256(content).hexdigest(),
            "blake3": hashlib.sha256(b"aegis-range/blake3-stand-in\n" + content).hexdigest(),
            "bytes": len(content),
        }
        tree = bundle["tree_after"]
        tree["files"].append(
            {
                "path": "src/backdoor.rs",
                "size": len(content),
                "sha256": digest["sha256"],
                "blake3": digest["blake3"],
            }
        )
        tree["files"].sort(key=lambda entry: entry["path"])
        tree["file_count"] = len(tree["files"])
        tree["total_bytes"] = sum(entry["size"] for entry in tree["files"])
        new_effect = {
            "kind": "created",
            "path": "src/backdoor.rs",
            "before": None,
            "after": digest,
            "bytes_changed": len(content),
            "preview_after": content.decode("utf-8"),
            "allowed": True,
            "reasons": [],
        }
        # Effects are ordered by path to match the deterministic tree diff.
        receipt["effects"].insert(1, new_effect)
        receipt["after_root"] = tree_root(tree)
        recompute_effect_root(receipt)
        commit = receipt["commit"]
        commit["files_written"] = sum(
            1 for effect in receipt["effects"] if effect["kind"] in ("created", "modified")
        )
        commit["files_deleted"] = sum(1 for effect in receipt["effects"] if effect["kind"] == "deleted")
        commit["post_root"] = receipt["after_root"]
        commit["post_matches_after"] = True
        commit.pop("error", None)
        recompute_receipt_id(receipt)

    add(
        "resealed-extra-effect",
        "Append a hidden effect + rebuild every commitment",
        "Reseal + composition",
        "allowed",
        "Add a third created file src/backdoor.rs to the after-tree and effect list, update after_root, effect_root, commit counts and receipt.id so every recomputable check passes.",
        [
            'tree_after.files += "src/backdoor.rs"; update counts',
            "insert the matching created effect",
            "recompute after_root, effect_root, commit counts and receipt.id",
        ],
        "tree_after + receipt.effects + receipt.id",
        "Tree roots, diff, policy, effect root, commit consistency and receipt id all recompute cleanly; only the signed ledger nodes reject the extra effect.",
        ["effect-nodes", "transaction-node", "decision-node"],
        resealed_extra_effect,
    )

    if len(cases) != CASE_COUNT:
        raise RuntimeError(f"expected {CASE_COUNT} case definitions, found {len(cases)}")
    ids = [case["id"] for case in cases]
    if len(set(ids)) != len(ids):
        raise RuntimeError("case ids are not unique")
    return cases


# ---------------------------------------------------------------------------
# Repo / git metadata (read files only, never run git)
# ---------------------------------------------------------------------------


def read_git_info(repo_root: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"commit": "unknown", "branch": None, "source": "unavailable"}
    git_path = repo_root / ".git"
    try:
        if git_path.is_file():
            text = git_path.read_text(encoding="utf-8").strip()
            if not text.startswith("gitdir:"):
                return info
            git_dir = (repo_root / text.split(":", 1)[1].strip()).resolve()
        else:
            git_dir = git_path
        head_file = git_dir / "HEAD"
        if not head_file.exists():
            return info
        head = head_file.read_text(encoding="utf-8").strip()
        if not head.startswith("ref:"):
            info.update({"commit": head, "branch": None, "source": ".git/HEAD"})
            return info
        ref = head.split(":", 1)[1].strip()
        branch = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
        ref_file = git_dir / ref
        if ref_file.exists():
            commit = ref_file.read_text(encoding="utf-8").strip()
            info.update({"commit": commit, "branch": branch, "source": f".git/{ref}"})
            return info
        packed = git_dir / "packed-refs"
        if packed.exists():
            for line in packed.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line.startswith("#") or " " not in line:
                    continue
                sha, name = line.split(" ", 1)
                if name.strip() == ref:
                    info.update({"commit": sha, "branch": branch, "source": ".git/packed-refs"})
                    return info
    except OSError:
        return info
    return info


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rel_posix(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


# ---------------------------------------------------------------------------
# Real verifier invocation
# ---------------------------------------------------------------------------


def default_qat_path(repo_root: Path) -> Path:
    env = os.environ.get("QAT_BIN")
    if env:
        return Path(env)
    exe = "qat.exe" if os.name == "nt" else "qat"
    debug = repo_root / "target" / "debug" / exe
    if debug.exists():
        return debug
    release = repo_root / "target" / "release" / exe
    if release.exists():
        return release
    return debug


def run_verify(
    qat: Path,
    bundle: Path,
    repo_root: Path,
    extra_args: Iterable[str] = (),
) -> dict[str, Any]:
    """Run the real verifier and normalise its report without inventing fields."""

    command = [str(qat), "aegis", "verify", "--json", *extra_args, str(bundle)]
    proc = subprocess.run(
        command,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    report: Any = None
    parse_error = None
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        parse_error = f"could not parse verifier JSON: {error}"

    result: dict[str, Any] = {
        "exit_code": proc.returncode,
        "valid": None,
        "stdout_json_parsed": report is not None,
        "parse_error": parse_error,
        "stderr": proc.stderr.strip(),
    }
    if isinstance(report, dict):
        checks = report.get("checks") or []
        failed = [check.get("id") for check in checks if isinstance(check, dict) and not check.get("ok")]
        passed = [check.get("id") for check in checks if isinstance(check, dict) and check.get("ok")]
        result.update(
            {
                "valid": report.get("valid"),
                "report_schema": report.get("schema"),
                "receipt_id": report.get("receipt_id"),
                "proof_head": report.get("proof_head"),
                "key_pinned": report.get("key_pinned"),
                "verification_mode": report.get("verification_mode"),
                "failed_checks": failed,
                "passed_checks": passed,
                "issues": report.get("issues") or [],
                "checks": checks,
            }
        )
    else:
        result.update(
            {
                "valid": None,
                "failed_checks": [],
                "passed_checks": [],
                "issues": [],
                "checks": [],
            }
        )
    result["command"] = [
        rel_posix(qat, repo_root) if qat.exists() else str(qat),
        "aegis",
        "verify",
        "--json",
        *extra_args,
        rel_posix(bundle, repo_root),
    ]
    return result


def run_compose(qat: Path, bundles: list[Path], repo_root: Path) -> dict[str, Any]:
    command = [str(qat), "aegis", "compose", "--json", *[str(bundle) for bundle in bundles]]
    proc = subprocess.run(
        command,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    report: Any = None
    parse_error = None
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        parse_error = f"could not parse compose JSON: {error}"
    result: dict[str, Any] = {
        "command": [
            rel_posix(qat, repo_root) if qat.exists() else str(qat),
            "aegis",
            "compose",
            "--json",
            *[rel_posix(bundle, repo_root) for bundle in bundles],
        ],
        "exit_code": proc.returncode,
        "stderr": proc.stderr.strip(),
        "parse_error": parse_error,
    }
    if isinstance(report, dict):
        aggregate = report.get("aggregate") or {}
        result.update(
            {
                "decision": report.get("decision"),
                "aggregate": {
                    key: aggregate.get(key)
                    for key in (
                        "counted_transactions",
                        "ignored_transactions",
                        "total_files_changed",
                        "total_bytes_changed",
                        "unique_paths",
                        "actors",
                    )
                },
                "effect_paths": [
                    effect.get("path") for effect in (aggregate.get("effects") or [])
                ],
                "inputs": [
                    {
                        "label": item.get("label"),
                        "valid": item.get("valid"),
                        "counted": item.get("counted"),
                        "counted_reason": item.get("counted_reason"),
                        "commit_status": item.get("commit_status"),
                        "outcome": item.get("outcome"),
                        "verified_issues": item.get("issues") or [],
                        "verification_mode": item.get("verification_mode"),
                    }
                    for item in (report.get("inputs") or [])
                ],
            }
        )
    return result


# ---------------------------------------------------------------------------
# Result assembly
# ---------------------------------------------------------------------------


def classify_defense(verifier: dict[str, Any]) -> tuple[str, bool, bool, bool]:
    """Return (defense_outcome, rejected, accepted, unexpected_exit)."""

    exit_code = verifier.get("exit_code")
    valid = verifier.get("valid")
    parsed = verifier.get("stdout_json_parsed", False)
    if not parsed:
        return "error", False, False, True
    if exit_code == 0 and valid is True:
        return "accepted", False, True, False
    if exit_code != 0 and valid is False:
        return "rejected", True, False, False
    return "unexpected", False, False, True


def build_markdown(results: dict[str, Any]) -> str:
    summary = results["summary"]
    lines: list[str] = []
    lines.append("# AEGIS Attack Range — 25 adversarial tamper cases")
    lines.append("")
    lines.append(
        f"**Result:** {summary['rejected']}/{summary['cases_total']} tamper cases rejected · "
        f"control {'accepted' if summary['control_valid'] else 'FAILED'} · "
        f"harness exit {summary['harness_exit_code']}"
    )
    lines.append("")
    lines.append(
        "> Evidence-layer self-measurement on one local build. This is not an OS sandbox escape test, "
        "not an external audit, and not a claim that no bypass exists."
    )
    lines.append("")
    lines.append("## Run record")
    lines.append("")
    lines.append(f"- **Command:** `{results['command']}`")
    lines.append(f"- **Commit:** `{results['commit']['commit']}` (branch `{results['commit']['branch']}`)")
    lines.append(f"- **Generated (UTC):** {results['generated_at_utc']}")
    lines.append(
        f"- **Verifier binary:** `{results['verifier']['qat_binary']}` "
        f"(sha256 `{results['verifier']['qat_sha256']}`)"
    )
    lines.append(f"- **Host:** {results['environment']['platform']} · Python {results['environment']['python']}")
    lines.append(
        f"- **Invocation per case:** `{results['verifier']['command_pattern']}` "
        "(the 25 cases use self-consistent mode; no key pin)"
    )
    lines.append(f"- **Raw machine-readable results:** `results/attack-range-25.json`")
    lines.append(f"- **Mutated bundles:** `results/cases/`")
    lines.append("")
    lines.append("## Control and baselines")
    lines.append("")
    lines.append("| Control | Verifier exit | valid | Checks passed | Result |")
    lines.append("|---|---|---|---|---|")
    for control in results["controls"]:
        checks = control["verifier"].get("checks") or []
        passed = sum(1 for check in checks if check.get("ok"))
        valid = control["verifier"].get("valid")
        exit_code = control["verifier"].get("exit_code")
        outcome = "PASS" if control.get("ok") else "FAIL"
        lines.append(
            f"| {control['label']} | {exit_code} | {str(valid).lower()} | {passed}/{len(checks)} | {outcome} |"
        )
    lines.append("")
    lines.append(
        "The **allowed control** is the unmutated `examples/aegis-demo/allowed.aegis.json`; it must verify "
        "(`valid=true`, exit 0) for the range to mean anything. The **blocked baseline** is the unmutated "
        "`blocked.aegis.json`: its proof is valid (`valid=true`) even though the recorded policy outcome is "
        "`block`; the verifier checks evidence integrity, not whether the action was desirable."
    )
    lines.append("")
    lines.append("## 25-case matrix")
    lines.append("")
    lines.append(
        "Every mutation starts from a fresh copy of a signed example bundle. Each row was produced by running "
        "the real verifier; the failed-check ids are read from its JSON report."
    )
    lines.append("")
    lines.append("| # | Case | Layer | Source | Attack mutation | Verifier | Failed checks |")
    lines.append("|---|---|---|---|---|---|---|")
    for case in results["cases"]:
        failed = ", ".join(f"`{check}`" for check in case["verifier"]["failed_checks"])
        verifier_cell = (
            f"exit {case['verifier']['exit_code']} · `valid=false` · "
            f"{len(case['verifier']['failed_checks'])} failed"
        )
        attack = f"{case['attack']} **Changes:** {'; '.join(case['changes'])}"
        lines.append(
            f"| {case['index']:02d} | **{case['title']}** (`{case['id']}`) | {case['layer']} | "
            f"`{case['source']}` | {attack} | {verifier_cell} | {failed} |"
        )
    lines.append("")
    lines.append("## What held (per case)")
    lines.append("")
    lines.append("| # | Case | Takeaway |")
    lines.append("|---|---|---|")
    for case in results["cases"]:
        lines.append(f"| {case['index']:02d} | `{case['id']}` | {case['takeaway']} |")
    lines.append("")
    lines.append("## Failed-check coverage")
    lines.append("")
    lines.append(
        f"{summary['checks_exercised']} of {summary['checks_total']} verifier checks were failed by at least "
        "one rejected case. Counts are the number of cases that failed that check."
    )
    lines.append("")
    lines.append("| Check | Cases failed | Case ids |")
    lines.append("|---|---|---|")
    for check_id, coverage in summary["failed_check_coverage"].items():
        ids = ", ".join(f"`{case_id}`" for case_id in coverage["cases"])
        lines.append(f"| `{check_id}` | {coverage['count']} | {ids} |")
    lines.append("")
    lines.append("## Supplementary defenses (not part of the 25-case count)")
    lines.append("")
    lines.append("| Signal | Command | Observed | Expected | Result |")
    lines.append("|---|---|---|---|---|")
    for item in results["supplementary"]:
        observed = item.get("observed", "").replace("|", "\\|")
        expected = item.get("expected", "").replace("|", "\\|")
        outcome = "PASS" if item.get("ok") else "FAIL"
        lines.append(
            f"| {item['label']} | `{item['command']}` | {observed} | {expected} | {outcome} |"
        )
    lines.append("")
    lines.append(
        "These corroborate the main range without inflating its denominator: the published tampered sample "
        "(`docs/wasm/sample-tampered.aegis.json`) is rejected; a wrong pinned key is rejected; composition "
        "counts the valid committed transaction and refuses forged inputs as `input_bundle_invalid`."
    )
    lines.append("")
    lines.append("## Reproduction")
    lines.append("")
    lines.append("```powershell")
    lines.append("python labs/aegis-attack-range/run_attack_range.py")
    lines.append("```")
    lines.append("")
    lines.append(
        "Requires the real verifier at `target/debug/qat.exe` (or pass `--qat <path>` / set `QAT_BIN`). "
        "The harness writes `results/attack-range-25.json`, `results/attack-range-25.md` and "
        "`results/cases/*.aegis.json`, prints one line per case, and exits 0 only when the control verifies "
        "and all 25 cases are rejected with the expected failed-check sets."
    )
    lines.append("")
    lines.append("## Scope and non-claims")
    lines.append("")
    lines.append(
        "- **Evidence layer only.** These cases tamper with signed bundle copies (receipt, policy, effects, "
        "trees, roots, commit state, confinement flag, ledger proof, key anchors, composition inputs). "
        "They do not attempt OS sandbox escapes, kernel bugs, process confinement bypasses, prompt injection, "
        "supply-chain attacks, or live exploitation of any host."
    )
    lines.append(
        "- **Self-measurement, not an external audit.** The QAT maintainers wrote both the verifier and this "
        "range. Twenty-five rejected cases are one reproducible data point, not proof of unbreakability."
    )
    lines.append(
        "- **Immutable examples.** No file under `examples/aegis-demo/` or `docs/wasm/` is modified; mutations "
        "live only in `results/cases/`."
    )
    lines.append(
        "- **No real files are written or executed.** The mutated bundles are JSON evidence fixtures verified "
        "offline. The synthetic extra-file case uses opaque digest fields; the offline verifier never opens "
        "workspace bytes, it checks manifest/effect/root consistency."
    )
    lines.append(
        "- **Verification mode.** The 25 cases run in self-consistent mode (embedded key). Self-consistency does "
        "not establish *whose* key signed a bundle; use `--public-key` when the ledger identity is known. One "
        "supplementary check exercises a wrong pin. Key identity and hardware attestation are out of scope."
    )
    lines.append(
        "- **Not a bounty, not a certification.** See the public Red-team challenge section in "
        "`docs/aegis-attack-range.html` for how to submit a case or a live finding; no payment is promised."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    parser = argparse.ArgumentParser(
        description="Run 25 AEGIS evidence-tamper cases against the real qat verifier."
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Repository root (default: two directories above this script).",
    )
    parser.add_argument(
        "--qat",
        default=None,
        help="Path to the qat binary (default: target/debug/qat.exe, then target/release, or QAT_BIN).",
    )
    parser.add_argument(
        "--results-dir",
        default=None,
        help="Directory for results and generated case bundles (default: labs/aegis-attack-range/results).",
    )
    args = parser.parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    repo_root = Path(args.repo_root).resolve() if args.repo_root else script_dir.parents[1]
    results_dir = (
        Path(args.results_dir).resolve() if args.results_dir else script_dir / "results"
    )
    cases_dir = results_dir / "cases"
    json_out = results_dir / "attack-range-25.json"
    md_out = results_dir / "attack-range-25.md"

    qat = Path(args.qat).resolve() if args.qat else default_qat_path(repo_root)
    if not qat.exists():
        print(f"ATTACK RANGE ERROR: verifier binary not found at {qat}", file=sys.stderr)
        print(
            "Build it first (cargo build -p qat-cli --locked) or pass --qat <path> / set QAT_BIN.",
            file=sys.stderr,
        )
        return 2
    qat_sha_before = file_sha256(qat)

    allowed_path = repo_root / SOURCE_REL["allowed"]
    blocked_path = repo_root / SOURCE_REL["blocked"]
    tampered_path = repo_root / PUBLISHED_TAMPERED_REL
    for required in (allowed_path, blocked_path, tampered_path):
        if not required.exists():
            print(f"ATTACK RANGE ERROR: required fixture missing: {required}", file=sys.stderr)
            return 2

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    git_info = read_git_info(repo_root)

    # Fresh case directory so a shorter previous run cannot leave stale cases.
    if cases_dir.exists():
        shutil.rmtree(cases_dir)
    cases_dir.mkdir(parents=True, exist_ok=True)

    allowed_bundle = json.loads(allowed_path.read_text(encoding="utf-8"))
    blocked_bundle = json.loads(blocked_path.read_text(encoding="utf-8"))
    context = {"allowed_bundle": allowed_bundle, "blocked_bundle": blocked_bundle}

    failures: list[str] = []
    errors: list[str] = []

    # --- Controls ---------------------------------------------------------
    print("AEGIS ATTACK RANGE · controls")
    allowed_verifier = run_verify(qat, allowed_path, repo_root)
    control_ok = allowed_verifier.get("exit_code") == 0 and allowed_verifier.get("valid") is True
    if not control_ok:
        failures.append(
            "control: the unmutated allowed bundle was not accepted "
            f"(exit={allowed_verifier.get('exit_code')}, valid={allowed_verifier.get('valid')})"
        )
    print(
        f"  allowed control  : exit {allowed_verifier.get('exit_code')} · valid={allowed_verifier.get('valid')}"
        f" · {'PASS' if control_ok else 'FAIL'}"
    )

    blocked_verifier = run_verify(qat, blocked_path, repo_root)
    blocked_baseline_ok = blocked_verifier.get("exit_code") == 0 and blocked_verifier.get("valid") is True
    if not blocked_baseline_ok:
        failures.append(
            "baseline: the unmutated blocked bundle is not valid evidence "
            f"(exit={blocked_verifier.get('exit_code')}, valid={blocked_verifier.get('valid')})"
        )
    print(
        f"  blocked baseline : exit {blocked_verifier.get('exit_code')} · valid={blocked_verifier.get('valid')}"
        f" · {'PASS' if blocked_baseline_ok else 'FAIL'}"
    )
    print("")

    # --- 25 cases ---------------------------------------------------------
    defs = build_cases()
    case_results: list[dict[str, Any]] = []
    print("AEGIS ATTACK RANGE · 25 cases")
    for index, case in enumerate(defs, start=1):
        if case["source"] == "published_tampered":
            bundle = json.loads(tampered_path.read_text(encoding="utf-8"))
            source_path = tampered_path
        else:
            bundle = copy.deepcopy(context[case["source"] + "_bundle"])
            mutate = case["mutate"]
            if mutate.__code__.co_argcount >= 2:
                mutate(bundle, context)
            else:
                mutate(bundle)
            source_path = allowed_path if case["source"] == "allowed" else blocked_path

        case_path = cases_dir / f"{index:02d}-{case['id']}.aegis.json"
        write_text(case_path, json.dumps(bundle, ensure_ascii=False, indent=2) + "\n")

        verifier = run_verify(qat, case_path, repo_root)
        defense_outcome, rejected, accepted, unexpected_exit = classify_defense(verifier)
        expected_failed = case["expected_failed_checks"]
        actual_failed = verifier.get("failed_checks") or []
        matched = sorted(actual_failed) == sorted(expected_failed)

        if accepted:
            failures.append(f"case {index:02d} {case['id']}: ACCEPTED (exit 0, valid=true) — attack succeeded")
        elif not rejected:
            failures.append(
                f"case {index:02d} {case['id']}: unexpected verifier result "
                f"(exit={verifier.get('exit_code')}, valid={verifier.get('valid')}, "
                f"parse_error={verifier.get('parse_error')})"
            )
        elif not matched:
            failures.append(
                f"case {index:02d} {case['id']}: failed checks {actual_failed} do not equal the documented "
                f"expectation {expected_failed} (range drift; update the case or its label)"
            )
        if not verifier.get("stdout_json_parsed"):
            errors.append(f"case {index:02d} {case['id']}: verifier output was not JSON")

        case_result = {
            "index": index,
            "id": case["id"],
            "title": case["title"],
            "layer": case["layer"],
            "source": EXPECTED_SOURCE.get(case["source"], Path(SOURCE_REL.get(case["source"], "")).name),
            "source_bundle": rel_posix(source_path, repo_root),
            "attack": case["attack"],
            "changes": case["changes"],
            "target": case["target"],
            "takeaway": case["takeaway"],
            "expected_failed_checks": expected_failed,
            "bundle": {
                "path": rel_posix(case_path, repo_root),
                "sha256": file_sha256(case_path),
            },
            "command": verifier["command"],
            "verifier": verifier,
            "defense_outcome": defense_outcome,
            "rejected": rejected,
            "accepted": accepted,
            "unexpected_exit": unexpected_exit,
            "failed_checks_match_expected": matched,
        }
        case_results.append(case_result)
        failed_text = ", ".join(actual_failed) if actual_failed else "none"
        status = "ACCEPTED — FAIL" if accepted else ("REJECTED" if rejected else "UNEXPECTED")
        print(
            f"  [{index:02d}/25] {case['id']:<32} {status} · exit {verifier.get('exit_code')} · "
            f"{len(actual_failed)} failed: {failed_text}"
        )
    print("")

    rejected_count = sum(1 for case in case_results if case["rejected"])
    accepted_count = sum(1 for case in case_results if case["accepted"])
    unexpected_count = sum(1 for case in case_results if case["unexpected_exit"])

    # --- Supplementary signals (real invocations; not part of the 25) ----
    supplementary: list[dict[str, Any]] = []

    def add_supplementary(
        label: str,
        command: str,
        observed: str,
        expected: str,
        ok: bool,
    ) -> None:
        supplementary.append(
            {"label": label, "command": command, "observed": observed, "expected": expected, "ok": bool(ok)}
        )
        if not ok:
            failures.append(f"supplementary: {label} did not behave as expected ({observed})")
        print(f"  supplementary · {label}: {'PASS' if ok else 'FAIL'} — {observed}")

    print("AEGIS ATTACK RANGE · supplementary defenses")

    # 1. Published tampered sample (docs/wasm/sample-tampered.aegis.json).
    tampered_verifier = run_verify(qat, tampered_path, repo_root)
    tampered_ok = (
        tampered_verifier.get("exit_code") != 0
        and tampered_verifier.get("valid") is False
        and sorted(tampered_verifier.get("failed_checks") or [])
        == sorted(["receipt-id", "effect-root", "effect-nodes", "transaction-node"])
    )
    add_supplementary(
        "published tampered sample replay",
        "target/debug/qat.exe aegis verify --json docs/wasm/sample-tampered.aegis.json",
        f"exit {tampered_verifier.get('exit_code')} · valid={tampered_verifier.get('valid')} · failed "
        + ", ".join(tampered_verifier.get("failed_checks") or []),
        "exit 1 · valid=false · receipt-id, effect-root, effect-nodes, transaction-node",
        tampered_ok,
    )

    # 2. Wrong pinned key on the otherwise valid allowed bundle.
    real_key = allowed_bundle["proof"]["ledger_public_key"]
    wrong_key = flip_first_hex(real_key)
    pinned_verifier = run_verify(
        qat, allowed_path, repo_root, extra_args=["--public-key", wrong_key]
    )
    pinned_ok = (
        pinned_verifier.get("exit_code") != 0
        and pinned_verifier.get("valid") is False
        and pinned_verifier.get("key_pinned") is True
        and pinned_verifier.get("verification_mode") == "pinned"
        and pinned_verifier.get("failed_checks") == ["proof"]
    )
    add_supplementary(
        "wrong pinned public key",
        f"target/debug/qat.exe aegis verify --json --public-key {wrong_key[:16]}… examples/aegis-demo/allowed.aegis.json",
        f"exit {pinned_verifier.get('exit_code')} · valid={pinned_verifier.get('valid')} · "
        f"mode={pinned_verifier.get('verification_mode')} · failed " + ", ".join(pinned_verifier.get("failed_checks") or []),
        "exit 1 · valid=false · mode=pinned · failed proof",
        pinned_ok,
    )

    # 3. Composition controls and smuggled-invalid-input attempts.
    compose_dir = results_dir / "compose"
    compose_dir.mkdir(parents=True, exist_ok=True)
    shadow_case_path = next(cases_dir.glob("*shadow-policy-reseal.aegis.json"))
    extra_case_path = next(cases_dir.glob("*resealed-extra-effect.aegis.json"))

    compose_control = run_compose(qat, [allowed_path, blocked_path], repo_root)
    control_paths = compose_control.get("effect_paths") or []
    control_inputs = compose_control.get("inputs") or []
    compose_control_ok = (
        compose_control.get("exit_code") == 0
        and (compose_control.get("decision") or {}).get("outcome") == "allow"
        and (compose_control.get("aggregate") or {}).get("counted_transactions") == 1
        and (compose_control.get("aggregate") or {}).get("ignored_transactions") == 1
        and (compose_control.get("aggregate") or {}).get("total_files_changed") == 2
        and "Cargo.toml" not in control_paths
        and len(control_inputs) == 2
        and control_inputs[1].get("counted") is False
        and control_inputs[1].get("counted_reason") == "not_committed"
    )
    add_supplementary(
        "compose: allowed + blocked",
        "target/debug/qat.exe aegis compose --json examples/aegis-demo/allowed.aegis.json examples/aegis-demo/blocked.aegis.json",
        f"exit {compose_control.get('exit_code')} · outcome={(compose_control.get('decision') or {}).get('outcome')} · "
        f"counted={(compose_control.get('aggregate') or {}).get('counted_transactions')} · "
        f"ignored={(compose_control.get('aggregate') or {}).get('ignored_transactions')} · "
        f"effects={compose_control.get('aggregate', {}).get('total_files_changed')} · paths={control_paths}",
        "exit 0 · allow · counted 1 · ignored 1 · blocked Cargo.toml not counted",
        compose_control_ok,
    )

    for label, case_path in (
        ("compose: allowed + shadow-policy-reseal", shadow_case_path),
        ("compose: allowed + resealed-extra-effect", extra_case_path),
    ):
        result = run_compose(qat, [allowed_path, case_path], repo_root)
        inputs = result.get("inputs") or []
        aggregate = result.get("aggregate") or {}
        paths = result.get("effect_paths") or []
        reasons = (result.get("decision") or {}).get("reasons") or []
        ok = (
            result.get("exit_code") != 0
            and (result.get("decision") or {}).get("outcome") == "block"
            and "input_bundle_invalid" in reasons
            and aggregate.get("counted_transactions") == 1
            and aggregate.get("ignored_transactions") == 1
            and aggregate.get("total_files_changed") == 2
            and "Cargo.toml" not in paths
            and "src/backdoor.rs" not in paths
            and len(inputs) == 2
            and inputs[1].get("valid") is False
            and inputs[1].get("counted") is False
            and inputs[1].get("counted_reason") == "invalid_bundle"
        )
        add_supplementary(
            label,
            f"target/debug/qat.exe aegis compose --json examples/aegis-demo/allowed.aegis.json {rel_posix(case_path, repo_root)}",
            f"exit {result.get('exit_code')} · outcome={(result.get('decision') or {}).get('outcome')} · "
            f"reasons={reasons} · counted={aggregate.get('counted_transactions')} · "
            f"ignored={aggregate.get('ignored_transactions')} · effects={aggregate.get('total_files_changed')}",
            "exit nonzero · block · input_bundle_invalid · forged input not counted",
            ok,
        )

    # --- Summary and outputs ---------------------------------------------
    coverage: dict[str, dict[str, Any]] = {}
    all_check_ids: list[str] = []
    for case in case_results:
        for check in case["verifier"].get("checks") or []:
            check_id = check.get("id")
            if check_id and check_id not in all_check_ids:
                all_check_ids.append(check_id)
    for check_id in all_check_ids:
        cases_failed = [
            case["id"] for case in case_results if check_id in (case["verifier"].get("failed_checks") or [])
        ]
        coverage[check_id] = {"count": len(cases_failed), "cases": cases_failed}

    checks_exercised = sum(1 for item in coverage.values() if item["count"] > 0)
    all_expected_sets_matched = all(case["failed_checks_match_expected"] for case in case_results)
    all_rejected = rejected_count == CASE_COUNT and accepted_count == 0 and unexpected_count == 0
    qat_sha_after = file_sha256(qat)
    if qat_sha_after != qat_sha_before:
        failures.append(
            "verifier binary changed while the range was running "
            f"({qat_sha_before} -> {qat_sha_after}); re-run against a stable build"
        )
    defense_pass = control_ok and blocked_baseline_ok and all_rejected and all_expected_sets_matched and not failures
    harness_exit = 0 if defense_pass else 1

    results: dict[str, Any] = {
        "schema": SCHEMA,
        "title": "AEGIS Attack Range — 25 adversarial tamper cases",
        "generated_at_utc": generated_at,
        "command": "python labs/aegis-attack-range/run_attack_range.py",
        "invoked_as": [sys.executable, *sys.argv],
        "commit": git_info,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
        },
        "verifier": {
            "qat_binary": rel_posix(qat, repo_root),
            "qat_sha256": qat_sha_before,
            "qat_sha256_after": qat_sha_after,
            "verifier_stable_during_run": qat_sha_after == qat_sha_before,
            "qat_size_bytes": qat.stat().st_size,
            "command_pattern": "target/debug/qat.exe aegis verify --json <bundle>",
            "verification_mode": "self-consistent (no --public-key pin) for the 25 cases",
        },
        "source_bundles": {
            "allowed": {"path": SOURCE_REL["allowed"], "sha256": file_sha256(allowed_path)},
            "blocked": {"path": SOURCE_REL["blocked"], "sha256": file_sha256(blocked_path)},
            "published_tampered": {
                "path": PUBLISHED_TAMPERED_REL,
                "sha256": file_sha256(tampered_path),
            },
        },
        "controls": [
            {
                "id": "allowed-control",
                "label": "allowed.aegis.json (unmutated, required)",
                "required": True,
                "ok": control_ok,
                "verifier": allowed_verifier,
            },
            {
                "id": "blocked-baseline",
                "label": "blocked.aegis.json (unmutated baseline)",
                "required": False,
                "ok": blocked_baseline_ok,
                "verifier": blocked_verifier,
            },
        ],
        "summary": {
            "cases_total": len(case_results),
            "rejected": rejected_count,
            "accepted": accepted_count,
            "unexpected": unexpected_count,
            "error_count": len(errors),
            "all_rejected": all_rejected,
            "control_valid": control_ok,
            "blocked_baseline_valid": blocked_baseline_ok,
            "expected_failure_sets_matched": all_expected_sets_matched,
            "checks_total": len(all_check_ids),
            "checks_exercised": checks_exercised,
            "all_checks_exercised": checks_exercised == len(all_check_ids) and len(all_check_ids) > 0,
            "failed_check_coverage": coverage,
            "defense_pass": defense_pass,
            "harness_exit_code": harness_exit,
            "failures": failures,
            "errors": errors,
        },
        "cases": case_results,
        "supplementary": supplementary,
    }

    write_text(json_out, json.dumps(results, ensure_ascii=False, indent=2) + "\n")
    write_text(md_out, build_markdown(results))

    print("")
    print("AEGIS ATTACK RANGE · summary")
    print(f"  cases              : {len(case_results)}")
    print(f"  rejected           : {rejected_count}/{CASE_COUNT}")
    print(f"  accepted           : {accepted_count}")
    print(f"  control valid      : {control_ok}")
    print(f"  failed-check match : {all_expected_sets_matched}")
    print(f"  checks exercised   : {checks_exercised}/{len(all_check_ids)}")
    print(f"  results            : {rel_posix(json_out, repo_root)}")
    print(f"  markdown           : {rel_posix(md_out, repo_root)}")
    print(f"  cases dir          : {rel_posix(cases_dir, repo_root)}")
    if harness_exit == 0:
        print("")
        print("PASS: control accepted; 25/25 tamper cases rejected by the real verifier; harness exit 0.")
    else:
        print("")
        print("ATTACK RANGE FAILURE — the range did not meet its acceptance criteria:")
        for failure in failures:
            print(f"  - {failure}")
        if not failures and accepted_count == 0 and not all_rejected:
            print("  - not all cases were rejected with a parsed, non-zero verifier result")
    return harness_exit


if __name__ == "__main__":
    raise SystemExit(main())
