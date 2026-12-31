// Tests for the @steadywrk/qat distribution package.
//
// Run from the repository root:
//   QAT_BIN=<path-to-qat> node --test packaging/aegis/node/test/
//
// Integration tests skip when no qat binary is found, unless
// QAT_REQUIRE_INTEGRATION=1 (CI sets it). The demo test is gated on
// QAT_TEST_DEMO=1 because its blocked transaction needs OS confinement;
// releases verify the demo through scripts/verify-release.ps1 separately.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as qat from "../lib/index.mjs";

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(PKG_ROOT, "..", "..", "..");
const BIN = path.join(PKG_ROOT, "bin", "qat-aegis.js");
const pkg = JSON.parse(readFileSync(path.join(PKG_ROOT, "package.json"), "utf8"));
const ALLOWED = path.join(REPO_ROOT, "examples", "aegis-demo", "allowed.aegis.json");
const BLOCKED = path.join(REPO_ROOT, "examples", "aegis-demo", "blocked.aegis.json");
const TAMPERED = path.join(REPO_ROOT, "docs", "wasm", "sample-tampered.aegis.json");
const ALLOWED_PROOF = path.join(REPO_ROOT, "examples", "aegis-demo", "allowed.qat-proof");
const ZERO_KEY = "0".repeat(64);

let QAT = null;
let QAT_ERROR = null;
try {
  QAT = qat.findQat();
} catch (error) {
  QAT_ERROR = error;
  if (process.env.QAT_REQUIRE_INTEGRATION === "1") throw error;
}

function qatEnv(overrides = {}) {
  return { ...process.env, ...(QAT ? { QAT_BIN: QAT } : {}), ...overrides };
}

function cli(...args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    env: qatEnv(),
    timeout: 240_000,
    windowsHide: true,
  });
}

function needsQat(t) {
  if (!QAT) {
    t.skip(`qat binary not found: ${QAT_ERROR?.message}`);
    return true;
  }
  return false;
}

test("package surface: zero dependencies, bin, exports, metadata", () => {
  assert.equal(pkg.name, "@steadywrk/qat");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "Apache-2.0");
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.bin["qat-aegis"], "bin/qat-aegis.js");
  assert.ok(pkg.files.includes("lib/"));
  assert.ok(existsSync(BIN));
  assert.ok(existsSync(path.join(PKG_ROOT, "lib", "qat-aegis.mjs")));
  assert.ok(existsSync(path.join(PKG_ROOT, "README.md")));
  assert.ok(existsSync(path.join(PKG_ROOT, "LICENSE")));
  for (const name of [
    "findQat",
    "guardTool",
    "guardCommand",
    "verifyBundle",
    "composeBundles",
    "shellCommand",
    "nodeCommand",
    "verifyProof",
    "runDemo",
    "doctor",
    "QatAegisError",
    "QatNotFoundError",
    "QatInvocationError",
    "AegisBlocked",
    "GuardResult",
  ]) {
    assert.ok(name in qat, `missing export ${name}`);
  }
});

test("--version and --help", () => {
  const version = cli("--version");
  assert.equal(version.status, 0, version.stderr);
  assert.equal(version.stdout.trim(), `qat-aegis ${pkg.version}`);
  const help = cli("--help");
  assert.equal(help.status, 0, help.stderr);
  for (const command of ["verify", "compose", "proof", "demo", "doctor"]) {
    assert.match(help.stdout, new RegExp(`\\b${command}\\b`));
  }
});

test("findQat honours an explicit env and rejects a missing QAT_BIN", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "qat-aegis-test-"));
  try {
    const fake = path.join(tmp, process.platform === "win32" ? "qat.exe" : "qat");
    writeFileSync(fake, "not a real binary");
    assert.equal(qat.findQat({ env: { QAT_BIN: fake } }), path.resolve(fake));
    assert.throws(
      () => qat.findQat({ env: { QAT_BIN: path.join(tmp, "missing") } }),
      qat.QatNotFoundError,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI fails closed when QAT_BIN points to a missing file", () => {
  const proc = spawnSync(process.execPath, [BIN, "verify", ALLOWED], {
    encoding: "utf8",
    env: { ...process.env, QAT_BIN: path.join(os.tmpdir(), "qat-aegis-missing-binary") },
    timeout: 60_000,
    windowsHide: true,
  });
  assert.equal(proc.status, 1);
  assert.match(proc.stderr, /QAT_BIN|missing qat binary/);
});

test("vendored SDK snapshot matches sdks/node (source checkout only)", (t) => {
  const syncPath = path.join(PKG_ROOT, "lib", "SYNC.json");
  const source = path.join(REPO_ROOT, "sdks", "node", "qat-aegis.mjs");
  if (!existsSync(source)) {
    t.skip("sdks/node source not present in this environment");
    return;
  }
  const sync = JSON.parse(readFileSync(syncPath, "utf8"));
  const vendored = readFileSync(path.join(PKG_ROOT, "lib", "qat-aegis.mjs"));
  // Strip exactly header_lines generated header lines.
  let offset = 0;
  for (let i = 0; i < sync.header_lines; i += 1) offset = vendored.indexOf("\n", offset) + 1;
  assert.deepEqual(vendored.subarray(offset), readFileSync(source));
  assert.equal(sync.vendored_body_sha256, sync.source_sha256);
  assert.ok(vendored.length > offset);
});

test("verify: allowed and blocked bundles are valid; tampered fails", (t) => {
  if (needsQat(t)) return;
  assert.equal(qat.verifyBundle(ALLOWED).valid, true);
  assert.equal(qat.verifyBundle(BLOCKED).valid, true);
  const tampered = qat.verifyBundle(TAMPERED);
  assert.equal(tampered.valid, false);
  const failed = tampered.checks.filter((check) => !check.ok).map((check) => check.id);
  assert.ok(failed.includes("receipt-id"));
});

test("CLI verify exit codes and --report-out", (t) => {
  if (needsQat(t)) return;
  const allowed = cli("verify", ALLOWED);
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.equal(JSON.parse(allowed.stdout).valid, true);
  const tampered = cli("verify", TAMPERED);
  assert.equal(tampered.status, 1, tampered.stderr);
  assert.equal(JSON.parse(tampered.stdout).valid, false);
  const tmp = mkdtempSync(path.join(os.tmpdir(), "qat-aegis-report-"));
  try {
    const out = path.join(tmp, "nested", "report.json");
    const withReport = cli("verify", ALLOWED, "--report-out", out);
    assert.equal(withReport.status, 0, withReport.stderr);
    assert.deepEqual(JSON.parse(readFileSync(out, "utf8")), JSON.parse(withReport.stdout));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("compose: allow and block via API and CLI", (t) => {
  if (needsQat(t)) return;
  const allowed = qat.composeBundles([ALLOWED, ALLOWED]);
  assert.equal(allowed.decision.outcome, "allow");
  assert.equal(allowed.aggregate.counted_transactions, 2);
  const blocked = qat.composeBundles([TAMPERED]);
  assert.equal(blocked.decision.outcome, "block");
  assert.ok(blocked.decision.reasons.includes("input_bundle_invalid"));
  const cliAllowed = cli("compose", ALLOWED, ALLOWED);
  assert.equal(cliAllowed.status, 0, cliAllowed.stderr);
  assert.equal(JSON.parse(cliAllowed.stdout).decision.outcome, "allow");
  const cliBlocked = cli("compose", TAMPERED);
  assert.equal(cliBlocked.status, 2, cliBlocked.stderr);
  assert.equal(JSON.parse(cliBlocked.stdout).decision.outcome, "block");
});

test("proof: accepted, wrong key, CLI exit codes", (t) => {
  if (needsQat(t)) return;
  assert.equal(qat.verifyProof(ALLOWED_PROOF).ok, true);
  const rejected = qat.verifyProof(ALLOWED_PROOF, { publicKey: ZERO_KEY });
  assert.equal(rejected.ok, false);
  assert.match(rejected.error, /pinned public key/);
  const ok = cli("proof", ALLOWED_PROOF);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).ok, true);
  const bad = cli("proof", ALLOWED_PROOF, "--public-key", ZERO_KEY);
  assert.equal(bad.status, 1, bad.stderr);
  assert.equal(JSON.parse(bad.stdout).ok, false);
});

test("doctor reports a usable qat binary", (t) => {
  if (needsQat(t)) return;
  const proc = cli("doctor");
  assert.equal(proc.status, 0, proc.stderr);
  const report = JSON.parse(proc.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.aegisSupported, true);
  assert.match(report.version, /^qat /);
});

test("demo writes a verified bundle pair (QAT_TEST_DEMO=1)", (t) => {
  if (needsQat(t)) return;
  if (process.env.QAT_TEST_DEMO !== "1") {
    t.skip("set QAT_TEST_DEMO=1 to run the OS-confinement-dependent demo");
    return;
  }
  const tmp = mkdtempSync(path.join(os.tmpdir(), "qat-aegis-demo-"));
  try {
    const out = path.join(tmp, "demo-out");
    const proc = cli("demo", "--out", out);
    assert.equal(proc.status, 0, proc.stderr);
    const report = JSON.parse(proc.stdout);
    assert.equal(report.ok, true);
    assert.ok(existsSync(path.join(out, "allowed.aegis.json")));
    assert.ok(existsSync(path.join(out, "blocked.aegis.json")));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
