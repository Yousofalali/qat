// Tests for sdks/node/qat-aegis.mjs against the real qat binary.
//
// Run from the repository root:
//   node --test sdks/node/test_qat_aegis.mjs
//
// Validated on Windows x64 with target/debug/qat.exe (AppContainer backend).
// Every guarded run uses a temporary copy of the harmless fixture workspace.
// If qat is missing, tests skip; if OS confinement is unavailable, the guard
// test skips with the qat error instead of claiming a pass.

import assert from "node:assert/strict";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  AegisBlocked,
  QatInvocationError,
  QatNotFoundError,
  composeBundles,
  findQat,
  guardCommand,
  guardTool,
  verifyBundle,
} from "./qat-aegis.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");
const FIXTURE = path.join(REPO, "integrations", "examples", "fixtures", "workspace");
const ALLOWED = path.join(REPO, "examples", "aegis-demo", "allowed.aegis.json");
const TAMPERED = path.join(REPO, "docs", "wasm", "sample-tampered.aegis.json");

let qat = null;
try {
  qat = findQat();
} catch (error) {
  console.warn(`[skip] ${error.message}`);
}

function snapshot(root) {
  const files = {};
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.isFile()) files[path.relative(root, full).split(path.sep).join("/")] = readFileSync(full);
    }
  }
  return files;
}

function makeFixture(t) {
  const base = mkdtempSync(path.join(os.tmpdir(), "qat-aegis-node-test-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const workspace = path.join(base, "workspace");
  cpSync(FIXTURE, workspace, { recursive: true });
  return { base, workspace, home: path.join(base, "home") };
}

function skipIfConfinementUnavailable(t, error) {
  const haystack = `${error.message} ${error.stderr ?? ""} ${error.stdout ?? ""}`.toLowerCase();
  if (
    error instanceof QatInvocationError &&
    /(confinement|sandbox|landlock|appcontainer)/.test(haystack)
  ) {
    t.skip(`qat Aegis OS confinement is unavailable on this host: ${(error.stderr || error.message).slice(0, 300)}`);
    return true;
  }
  return false;
}

test("findQat resolves the real binary and rejects a missing explicit path", (t) => {
  if (!qat) return t.skip("qat binary not built");
  assert.equal(findQat({ qatBin: qat }), path.resolve(qat));
  assert.throws(
    () => findQat({ qatBin: path.join(path.dirname(qat), "definitely-not-qat.exe") }),
    QatNotFoundError,
  );
});

test("verifyBundle validates tracked bundles and pins the ledger key", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const allowed = verifyBundle(ALLOWED, { qatBin: qat });
  assert.equal(allowed.valid, true);
  assert.equal(allowed.key_pinned, false);
  assert.ok(allowed.checks.length >= 14);
  const bundle = JSON.parse(readFileSync(ALLOWED, "utf8"));
  const pinned = verifyBundle(ALLOWED, {
    qatBin: qat,
    publicKey: bundle.ledger.public_key,
  });
  assert.equal(pinned.valid, true);
  assert.equal(pinned.key_pinned, true);

  const tampered = verifyBundle(TAMPERED, { qatBin: qat });
  assert.equal(tampered.valid, false);
  const failed = tampered.checks.filter((check) => !check.ok).map((check) => check.id);
  assert.ok(failed.includes("receipt-id"), `expected receipt-id failure, got ${failed}`);

  assert.throws(
    () => verifyBundle(path.join(REPO, "does-not-exist.aegis.json"), { qatBin: qat }),
    /bundle not found/,
  );
});

test("composeBundles allows committed bundles and rejects a tampered one", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const report = composeBundles([ALLOWED, ALLOWED], { qatBin: qat });
  assert.equal(report.decision.outcome, "allow");
  assert.equal(report.aggregate.counted_transactions, 2);
  assert.equal(report.aggregate.total_files_changed, 4);
  assert.deepEqual(
    [...report.aggregate.duplicate_paths].sort(),
    ["docs/new.md", "src/lib.rs"],
  );

  const blocked = composeBundles([TAMPERED], { qatBin: qat });
  assert.equal(blocked.decision.outcome, "block");
  assert.ok(blocked.decision.reasons.includes("input_bundle_invalid"));
  assert.equal(blocked.aggregate.counted_transactions, 0);

  assert.throws(() => composeBundles([], { qatBin: qat }), /at least one bundle/);
});

test("guardTool dry-runs with Node, commits explicitly, and blocks Cargo.toml", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const { workspace, home } = makeFixture(t);
  const before = snapshot(workspace);
  let dry;
  try {
    dry = guardTool(
      "write_doc",
      (ctx) => ctx.node("scripts/write_doc.mjs", "docs/release-notes.md", "Trial from Node."),
      { workspace, home, qatBin: qat, preview: true, timeoutMs: 30_000 },
    );
  } catch (error) {
    if (skipIfConfinementUnavailable(t, error)) return;
    throw error;
  }
  assert.equal(dry.ok, true, dry.summary());
  assert.equal(dry.allowed, true);
  assert.equal(dry.blocked, false);
  assert.equal(dry.committed, false);
  assert.equal(dry.commitRequested, false);
  assert.equal(dry.dryRun, true);
  assert.equal(dry.commitStatus, "dry_run");
  assert.equal(dry.verified, true);
  assert.equal(dry.keyPinned, true);
  assert.deepEqual(dry.failedChecks, []);
  assert.deepEqual(dry.reasons, []);
  assert.deepEqual(dry.changedPaths, ["docs/release-notes.md"]);
  assert.equal(dry.effects[0].kind, "created");
  assert.equal(dry.effects[0].allowed, true);
  assert.equal(dry.exitCode, 0);
  assert.ok(existsSync(dry.proof) && existsSync(dry.bundle));
  assert.ok(!dry.proof.includes("\\\\?\\"));
  assert.ok(!dry.bundle.includes("\\\\?\\"));
  assert.equal(dry.receiptId, dry.verification.receipt_id);
  assert.equal(dry.publicKey.length, 64);
  assert.match(dry.stdoutPreview ?? "", /wrote/);
  assert.equal(dry.raw.receipt.policy.id, "qat-aegis/default");
  assert.match(dry.summary(), /QAT Aegis - write_doc: ALLOW \(DRY RUN\)/);
  assert.deepEqual(snapshot(workspace), before);
  assert.equal(existsSync(path.join(workspace, "docs", "release-notes.md")), false);
  const report = verifyBundle(dry.bundle, { qatBin: qat });
  assert.equal(report.valid, true);
  assert.equal(report.receipt_id, dry.receiptId);
  const data = dry.toObject();
  assert.equal(data.bundle, dry.bundle);
  assert.equal("raw" in data, false);
  assert.equal(JSON.parse(JSON.stringify(dry)).name, "write_doc");

  // Explicit commit: allowed effects are applied to the real workspace.
  const committed = guardTool(
    "write_release_note",
    (ctx) => ctx.node("scripts/write_doc.mjs", "docs/release-notes.md", "Committed from Node."),
    { workspace, home, qatBin: qat, commit: true },
  );
  assert.equal(committed.ok, true, committed.summary());
  assert.equal(committed.committed, true);
  assert.equal(committed.dryRun, false);
  assert.equal(committed.commitStatus, "committed");
  assert.equal(committed.raw.receipt.commit.files_written, 1);
  assert.equal(committed.raw.receipt.commit.post_matches_after, true);
  assert.equal(
    readFileSync(path.join(workspace, "docs", "release-notes.md"), "utf8"),
    "Committed from Node.\n",
  );
  assert.equal(verifyBundle(committed.bundle, { qatBin: qat }).valid, true);

  // Blocked write with commit requested + onBlock hook.
  let seen = 0;
  let seenResult = null;
  const blocked = guardTool(
    "write_manifest",
    (ctx) => ctx.node("scripts/write_doc.mjs", "Cargo.toml", "[package]\nname = 'hijacked'"),
    {
      workspace,
      home,
      qatBin: qat,
      commit: true,
      onBlock: (result) => {
        seen += 1;
        seenResult = result;
        return "denied";
      },
    },
  );
  assert.equal(blocked.ok, false);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.committed, false);
  assert.equal(blocked.commitRequested, true);
  assert.equal(blocked.commitStatus, "rolled_back");
  assert.deepEqual(blocked.reasons, ["write_not_allowed"]);
  assert.deepEqual(blocked.changedPaths, ["Cargo.toml"]);
  assert.equal(blocked.effects[0].allowed, false);
  assert.deepEqual(blocked.effects[0].reasons, ["write_not_allowed"]);
  assert.equal(blocked.exitCode, 0);
  assert.equal(seen, 1);
  assert.strictEqual(seenResult, blocked);
  assert.equal(blocked.blockResponse, "denied");
  assert.equal(blocked.verified, true);
  assert.equal(
    readFileSync(path.join(workspace, "Cargo.toml"), "utf8"),
    readFileSync(path.join(FIXTURE, "Cargo.toml"), "utf8"),
  );
  assert.throws(() => blocked.raiseForBlock(), AegisBlocked);
  assert.equal(verifyBundle(blocked.bundle, { qatBin: qat }).valid, true);
});

test("default policy discards .env writes; an explicit policy blocks them", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const { workspace, home } = makeFixture(t);
  const before = snapshot(workspace);
  const envBefore = readFileSync(path.join(workspace, ".env"), "utf8");

  // Default copy_excludes omit .env: the write is unobserved and discarded.
  const unobserved = guardTool(
    "write_env_default",
    (ctx) => ctx.node("scripts/write_doc.mjs", ".env", "DEMO_ONLY=overwritten"),
    { workspace, home, qatBin: qat },
  );
  assert.equal(unobserved.allowed, true);
  assert.deepEqual(unobserved.effects, []);
  assert.deepEqual(unobserved.reasons, []);
  assert.equal(unobserved.dryRun, true);
  assert.equal(readFileSync(path.join(workspace, ".env"), "utf8"), envBefore);
  assert.deepEqual(snapshot(workspace), before);
  const bundle = JSON.parse(readFileSync(unobserved.bundle, "utf8"));
  assert.ok(!bundle.tree_before.files.some((entry) => entry.path === ".env"));

  // A deliberate policy copies .env into the trial and denies writes to it.
  const observablePolicy = {
    schema: "qat-aegis.policy/1",
    id: "node-observable-env",
    allow_write: ["docs/**", "src/**", "tests/**", "README.md"],
    copy_excludes: [
      "**/.git/**",
      "**/target/**",
      "**/node_modules/**",
      "**/.qat/**",
      "**/.aegis/**",
    ],
  };
  const gated = guardTool(
    "write_env_observable",
    (ctx) => ctx.node("scripts/write_doc.mjs", ".env", "DEMO_ONLY=overwritten"),
    { workspace, home, qatBin: qat, commit: true, policy: observablePolicy },
  );
  assert.equal(gated.blocked, true);
  assert.equal(gated.committed, false);
  assert.equal(gated.commitStatus, "rolled_back");
  assert.deepEqual(gated.reasons, ["denied_path"]);
  assert.deepEqual(gated.changedPaths, [".env"]);
  assert.equal(gated.effects[0].allowed, false);
  assert.deepEqual(gated.effects[0].reasons, ["denied_path"]);
  assert.equal(readFileSync(path.join(workspace, ".env"), "utf8"), envBefore);
  assert.deepEqual(snapshot(workspace), before);
  const gatedBundle = JSON.parse(readFileSync(gated.bundle, "utf8"));
  assert.equal(gatedBundle.receipt.policy.id, "node-observable-env");
  assert.ok(gatedBundle.tree_before.files.some((entry) => entry.path === ".env"));
  assert.equal(verifyBundle(gated.bundle, { qatBin: qat }).valid, true);
});

test("guardCommand handles a shell string and explicit output paths", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const { base, workspace, home } = makeFixture(t);
  const proofOut = path.join(base, "artifacts", "shell.qat-proof");
  const bundleOut = path.join(base, "artifacts", "shell.aegis.json");
  let result;
  try {
    result = guardCommand("echo", "echo hello-from-node-shell", {
      workspace,
      home,
      qatBin: qat,
      preview: true,
      proofOut,
      bundleOut,
    });
  } catch (error) {
    if (skipIfConfinementUnavailable(t, error)) return;
    throw error;
  }
  assert.equal(result.ok, true, result.summary());
  assert.equal(result.allowed, true);
  assert.deepEqual(result.effects, []);
  assert.match(result.stdoutPreview ?? "", /hello-from-node-shell/);
  assert.equal(result.proof, path.resolve(proofOut));
  assert.equal(result.bundle, path.resolve(bundleOut));
  assert.ok(existsSync(result.proof) && existsSync(result.bundle));
  assert.equal(verifyBundle(result.bundle, { qatBin: qat }).valid, true);
  assert.equal(result.raw.receipt.policy.capture_previews, true);
});

test("composed fresh guarded bundles count committed effects", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const { base, workspace, home } = makeFixture(t);
  let first;
  let second;
  try {
    first = guardTool(
      "write_a",
      (ctx) => ctx.node("scripts/write_doc.mjs", "docs/a.md", "A"),
      { workspace, home, qatBin: qat, commit: true },
    );
    second = guardTool(
      "write_b",
      (ctx) => ctx.node("scripts/write_doc.mjs", "docs/b.md", "B"),
      { workspace, home, qatBin: qat, commit: true },
    );
  } catch (error) {
    if (skipIfConfinementUnavailable(t, error)) return;
    throw error;
  }
  assert.equal(first.committed, true);
  assert.equal(second.committed, true);
  const out = path.join(base, "composed.json");
  const report = composeBundles([first.bundle, second.bundle], { qatBin: qat, out });
  assert.equal(report.decision.outcome, "allow");
  assert.equal(report.aggregate.counted_transactions, 2);
  assert.equal(report.aggregate.total_files_changed, 2);
  assert.equal(report.aggregate.created, 2);
  assert.equal(report.inputs.length, 2);
  assert.ok(report.inputs.every((input) => input.valid === true));
  assert.ok(existsSync(out));
  assert.equal(JSON.parse(readFileSync(out, "utf8")).decision.outcome, "allow");
  assert.ok(report.aggregate.actors.length > 0);
});

test("input validation and qat config errors are typed and fail closed", (t) => {
  if (!qat) return t.skip("qat binary not built");
  const { workspace, home } = makeFixture(t);
  assert.throws(
    () => guardTool("empty", [], { workspace, home, qatBin: qat }),
    /non-empty argv/,
  );
  assert.throws(
    () => guardTool("bad-confine", "echo hi", { workspace, confine: "sometimes", qatBin: qat }),
    /confine must be one of/,
  );
  assert.throws(
    () => guardTool("bad-timeout", "echo hi", { workspace, timeoutMs: 0, qatBin: qat }),
    /timeoutMs must be a positive integer/,
  );
  assert.throws(
    () => guardTool("bad-policy", "echo hi", { workspace, policy: { id: "no-schema" }, qatBin: qat }),
    /policy object must contain/,
  );
  assert.throws(
    () => guardTool("missing-workspace", "echo hi", { workspace: path.join(workspace, "nope"), qatBin: qat }),
    /workspace is not a directory/,
  );
  assert.throws(
    () =>
      guardTool("mismatched-policy", "echo hi", {
        workspace,
        home,
        qatBin: qat,
        policy: { schema: "qat-aegis.policy/1", unknown_field: true },
      }),
    (error) => {
      assert.ok(error instanceof QatInvocationError);
      assert.ok(error.stderr.length > 0, "stderr should be surfaced");
      assert.match(`${error.message} ${error.stderr}`.toLowerCase(), /unknown/);
      return true;
    },
  );
});
