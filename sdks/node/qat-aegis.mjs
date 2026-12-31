// QAT Aegis Node client (zero-dependency ESM, synchronous).
//
// This is a thin convenience layer over the signed `qat` binary. It does not
// reimplement policy, sandboxing, signing or proof verification: `qat` does
// that. It is process-level interception for actions you route through
// guardTool/guardCommand, not syscall interception.
//
// Status: preview; not published to npm. Package metadata lives in
// package.json ("private": true); see README.md.
//
// Tested on Windows x64 against target/debug/qat.exe. The module is
// synchronous by design (child_process.spawnSync) so it can be called from
// plain tool functions; see README.md for the event-loop tradeoff.

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const POLICY_SCHEMA = "qat-aegis.policy/1";
const CONFINE_CHOICES = new Set(["required", "auto", "off"]);
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(MODULE_DIR, "..", "..");

export class QatAegisError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = this.constructor.name;
    Object.assign(this, details);
  }
}

export class QatNotFoundError extends QatAegisError {}

export class QatInvocationError extends QatAegisError {
  constructor(message, { argv = [], exitCode = null, stdout = "", stderr = "" } = {}) {
    super(message, { argv, exitCode, stdout, stderr });
  }
}

export class AegisBlocked extends Error {
  constructor(result) {
    const reasons = result.reasons.join(", ") || "blocked";
    super(`QAT Aegis blocked ${result.name}: ${reasons}`);
    this.name = "AegisBlocked";
    this.result = result;
  }
}

function short(text, limit = 4000) {
  const value = String(text ?? "").trim();
  return value.length <= limit ? value : `${value.slice(0, limit)}\n...[truncated]`;
}

function normalizePath(value) {
  let text = String(value);
  if (text.startsWith("\\\\?\\UNC\\")) text = `\\\\${text.slice(8)}`;
  else if (text.startsWith("\\\\?\\")) text = text.slice(4);
  return text;
}

function absPath(value) {
  return path.resolve(String(value));
}

function isWithin(child, parent) {
  const relative = path.relative(parent, child);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

/** Locate the qat binary. Order: qatBin -> QAT_BIN -> repo target -> PATH. */
export function findQat({ qatBin, env = process.env } = {}) {
  const check = (candidate, source) => {
    const resolved = absPath(candidate);
    if (existsSync(resolved) && statSync(resolved).isFile()) return resolved;
    throw new QatNotFoundError(`${source} points to a missing qat binary: ${candidate}`);
  };
  if (qatBin !== undefined && qatBin !== null) return check(qatBin, "qatBin");
  if (env.QAT_BIN) return check(env.QAT_BIN, "QAT_BIN");
  const suffix = process.platform === "win32" ? ".exe" : "";
  for (const profile of ["debug", "release"]) {
    const candidate = path.join(REPO_ROOT, "target", profile, `qat${suffix}`);
    if (existsSync(candidate)) return candidate;
  }
  const pathEnv = env.PATH ?? env.Path ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    for (const name of [`qat${suffix}`, "qat"]) {
      const candidate = path.join(dir, name);
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
  }
  throw new QatNotFoundError(
    "qat binary not found; build it with `cargo build -p qat-cli --bin qat`, " +
      "put `qat` on PATH, or set QAT_BIN / pass qatBin",
  );
}

/** Platform shell argv for a command string (cmd.exe /C or /bin/sh -c). */
export function shellCommand(command) {
  if (typeof command !== "string" || !command.trim()) {
    throw new TypeError("shell command must be a non-empty string");
  }
  return process.platform === "win32"
    ? ["cmd.exe", "/C", command]
    : ["/bin/sh", "-c", command];
}

/**
 * Node argv that can run a workspace-relative script inside the qat trial.
 *
 * `--preserve-symlinks-main` is required under the Windows AppContainer:
 * without it Node's main-module resolution calls lstat("C:\\") and exits EPERM.
 */
export function nodeCommand(script, ...args) {
  if (typeof script !== "string" || !script) {
    throw new TypeError("script must be a non-empty workspace-relative path");
  }
  if (path.isAbsolute(script) || /^[A-Za-z]:/.test(script)) {
    throw new TypeError(
      "script must be workspace-relative so the trial copy contains it; " +
        `got ${JSON.stringify(script)}`,
    );
  }
  return [
    process.execPath,
    "--preserve-symlinks-main",
    script,
    ...args.map((arg) => String(arg)),
  ];
}

function makeContext({ name, workspace, commit }) {
  return Object.freeze({
    name,
    workspace,
    commit,
    shell: (script) => shellCommand(script),
    node: (script, ...args) => {
      const exe = absPath(process.execPath);
      if (isWithin(exe, workspace)) {
        throw new QatAegisError(
          `Node interpreter ${exe} is inside the workspace ${workspace}; qat refuses ` +
            "a target program inside the workspace. Use a Node binary outside the workspace.",
        );
      }
      return nodeCommand(script, ...args);
    },
    argv: (...args) => args.map((arg) => String(arg)),
  });
}

function validateArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new TypeError("action command must be a non-empty argv array");
  }
  const items = [];
  for (const item of argv) {
    if (typeof item !== "string") {
      throw new TypeError(
        `action argv entries must be strings, got ${typeof item}`,
      );
    }
    if (!item) throw new TypeError("action argv entries must not be empty");
    items.push(item);
  }
  return items;
}

function resolveAction(action, ctx, depth = 0) {
  if (depth > 4) {
    throw new TypeError("action builder returned nested callables too deeply");
  }
  if (typeof action === "function") {
    const produced = action(ctx);
    if (produced && typeof produced.then === "function") {
      throw new TypeError(
        "action builder returned a Promise; the guard is synchronous. " +
          "Call it from a worker thread when an async framework needs it.",
      );
    }
    return resolveAction(produced, ctx, depth + 1);
  }
  if (typeof action === "string") return shellCommand(action);
  if (Array.isArray(action)) return validateArgv(action);
  if (action && typeof action === "object" && Array.isArray(action.argv)) {
    return validateArgv(action.argv);
  }
  throw new TypeError(
    "fn must be a callable action builder, an argv array, a {argv} object, or a shell string; " +
      `got ${action === null ? "null" : typeof action}`,
  );
}

function runQat(argv, timeoutMs) {
  const result = spawnSync(argv[0], argv.slice(1), {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
  });
  if (result.error) {
    if (result.error.code === "ETIMEDOUT") {
      throw new QatInvocationError(
        `qat did not finish within ${Math.round(timeoutMs / 1000)}s (the qat child timeout is enforced separately)`,
        { argv, stdout: short(result.stdout), stderr: short(result.stderr) },
      );
    }
    throw new QatNotFoundError(`could not start qat at ${JSON.stringify(argv[0])}: ${result.error.message}`);
  }
  return result;
}

function parseJson(stdout, { argv, exitCode, stderr }) {
  let payload = null;
  try {
    payload = JSON.parse(stdout);
  } catch {
    const start = stdout.indexOf("{");
    if (start >= 0) {
      try {
        payload = JSON.parse(stdout.slice(start));
      } catch {
        payload = null;
      }
    }
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new QatInvocationError(
      `qat exited ${exitCode} without JSON on stdout`,
      { argv, exitCode, stdout: short(stdout), stderr: short(stderr) },
    );
  }
  return payload;
}

function withPolicyFile(policy, run) {
  if (policy === undefined || policy === null) return run(null);
  if (typeof policy === "string" || policy instanceof URL) {
    const resolved = absPath(policy instanceof URL ? fileURLToPath(policy) : policy);
    if (!existsSync(resolved) || !statSync(resolved).isFile()) {
      throw new QatAegisError(`policy file not found: ${resolved}`);
    }
    return run(resolved);
  }
  if (typeof policy === "object" && !Array.isArray(policy)) {
    if (policy.schema !== POLICY_SCHEMA) {
      throw new TypeError(
        `policy object must contain "schema": ${JSON.stringify(POLICY_SCHEMA)} (or pass a policy file path)`,
      );
    }
    const dir = mkdtempSync(path.join(os.tmpdir(), "qat-aegis-policy-"));
    try {
      const file = path.join(dir, "policy.json");
      writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`, "utf8");
      return run(file);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  throw new TypeError("policy must be null/undefined, an object, or a file path");
}

function buildResult(payload, { name, workspace, command }) {
  const receipt = payload.receipt;
  const decision = receipt?.decision;
  const commit = receipt?.commit;
  const verification = payload.verification ?? {};
  if (!receipt || !decision || !commit || !payload.proof || !payload.bundle) {
    throw new QatAegisError(
      "qat returned JSON without the expected Aegis fields; " +
        `top-level keys: ${Object.keys(payload).slice(0, 12).join(", ")}`,
    );
  }
  const proof = normalizePath(payload.proof);
  const bundle = normalizePath(payload.bundle);
  for (const [label, file] of [["proof", proof], ["bundle", bundle]]) {
    if (!existsSync(file) || !statSync(file).isFile()) {
      throw new QatAegisError(`qat reported a ${label} path that does not exist: ${file}`);
    }
  }
  const outcome = String(decision.outcome ?? "");
  const status = String(commit.status ?? "");
  return new GuardResult({
    name,
    ok: Boolean(payload.ok),
    allowed: outcome === "allow",
    blocked: outcome === "block",
    committed: status === "committed",
    dryRun: status === "dry_run",
    commitRequested: Boolean(commit.requested),
    commitStatus: status,
    decision: { ...decision },
    reasons: (decision.reasons ?? []).map(String),
    effects: [...(receipt.effects ?? [])],
    proof,
    bundle,
    receiptId: receipt.id ?? null,
    publicKey: payload.public_key ?? receipt.public_key ?? null,
    verified: Boolean(verification.valid),
    keyPinned: Boolean(verification.key_pinned),
    verification: { ...verification },
    confinement: { ...(receipt.confinement ?? {}) },
    execution: { ...(receipt.execution ?? {}) },
    workspace,
    command: [...command],
    raw: payload,
    blockResponse: null,
  });
}

/** Normalised outcome of one guarded qat Aegis transaction. */
export class GuardResult {
  constructor(fields) {
    Object.assign(this, fields);
  }

  get failedChecks() {
    return (this.verification.checks ?? [])
      .filter((check) => !check.ok)
      .map((check) => String(check.id));
  }

  get changedPaths() {
    return this.effects.map((effect) => String(effect.path));
  }

  get deniedEffects() {
    return this.effects.filter((effect) => !effect.allowed);
  }

  get exitCode() {
    return this.execution.exit_code ?? null;
  }

  get stdoutPreview() {
    return this.execution.stdout_preview ?? null;
  }

  get stderrPreview() {
    return this.execution.stderr_preview ?? null;
  }

  raiseForBlock() {
    if (this.blocked) throw new AegisBlocked(this);
    return this;
  }

  summary() {
    const status = this.committed
      ? "COMMITTED"
      : this.commitStatus.replaceAll("_", " ").toUpperCase();
    const effects =
      this.effects
        .map(
          (effect) =>
            `${effect.kind} ${effect.path}` +
            (effect.allowed
              ? ""
              : ` [denied: ${(effect.reasons ?? []).join(",")}]`),
        )
        .join(", ") || "none";
    const lines = [
      `QAT Aegis - ${this.name}: ${String(this.decision.outcome ?? "?").toUpperCase()} (${status})`,
    ];
    if (this.reasons.length) lines.push(`  reasons: ${this.reasons.join(", ")}`);
    lines.push(`  effects: ${effects}`);
    lines.push(`  proof:   ${this.proof}`);
    lines.push(`  bundle:  ${this.bundle}`);
    lines.push(
      `  verified under the bundle ledger key: ${this.verified ? "yes" : "NO"}`,
    );
    return lines.join("\n");
  }

  toObject({ includeRaw = false } = {}) {
    const execution = {};
    for (const key of [
      "exit_code",
      "timed_out",
      "duration_ms",
      "stdout_bytes",
      "stderr_bytes",
      "stdout_preview",
      "stderr_preview",
    ]) {
      if (key in this.execution) execution[key] = this.execution[key];
    }
    const data = {
      name: this.name,
      ok: this.ok,
      allowed: this.allowed,
      blocked: this.blocked,
      committed: this.committed,
      dryRun: this.dryRun,
      commitRequested: this.commitRequested,
      commitStatus: this.commitStatus,
      decision: this.decision,
      reasons: this.reasons,
      effects: this.effects,
      proof: this.proof,
      bundle: this.bundle,
      receiptId: this.receiptId,
      publicKey: this.publicKey,
      verified: this.verified,
      keyPinned: this.keyPinned,
      failedChecks: this.failedChecks,
      confinement: {
        backend: this.confinement.backend ?? null,
        enforced: this.confinement.enforced ?? null,
        denial_reporting: this.confinement.denial_reporting ?? null,
      },
      execution,
      workspace: this.workspace,
      command: [...this.command],
      blockResponse: this.blockResponse,
    };
    if (includeRaw) data.raw = this.raw;
    return data;
  }

  toJSON() {
    return this.toObject();
  }
}

/**
 * Run one action through `qat aegis run` and return its verified outcome.
 *
 * `fn` is a trial action builder: it runs in your process and must only return
 * the command to run (argv array, {argv} object, or shell string). qat executes
 * that command in its confined trial copy. The default is a dry run: the real
 * workspace is untouched unless `commit: true` is passed and the policy allows
 * the effects.
 */
export function guardTool(name, fn, options = {}) {
  if (typeof name !== "string" || !name.trim()) {
    throw new TypeError("name must be a non-empty string");
  }
  if (!options || typeof options !== "object") {
    throw new TypeError("options must be an object");
  }
  const workspace = absPath(options.workspace ?? "");
  if (!options.workspace || !existsSync(workspace) || !statSync(workspace).isDirectory()) {
    throw new QatAegisError(`workspace is not a directory: ${workspace}`);
  }
  const commit = options.commit ?? false;
  if (typeof commit !== "boolean") throw new TypeError("commit must be a boolean");
  const confine = options.confine ?? "required";
  if (!CONFINE_CHOICES.has(confine)) {
    throw new TypeError(
      `confine must be one of "required", "auto", "off"; got ${JSON.stringify(confine)}`,
    );
  }
  const timeoutMs = options.timeoutMs ?? 30_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError("timeoutMs must be a positive integer");
  }
  const processTimeoutMs =
    options.processTimeoutMs ?? Math.max(60_000, timeoutMs + 60_000);
  if (typeof processTimeoutMs !== "number" || processTimeoutMs <= 0) {
    throw new TypeError("processTimeoutMs must be positive");
  }
  const preview = options.preview === true;
  const raiseOnBlock = options.raiseOnBlock === true;
  const qat = findQat({ qatBin: options.qatBin });
  const ctx = makeContext({ name, workspace, commit });
  const command = resolveAction(fn, ctx);

  const result = withPolicyFile(options.policy, (policyPath) => {
    const argv = [
      qat,
      "aegis",
      "run",
      "--workspace",
      workspace,
      "--confine",
      confine,
      "--timeout-ms",
      String(timeoutMs),
      "--json",
    ];
    if (policyPath) argv.push("--policy", policyPath);
    if (commit) argv.push("--commit");
    if (options.home !== undefined && options.home !== null) {
      argv.push("--home", absPath(options.home));
    }
    if (options.proofOut !== undefined && options.proofOut !== null) {
      argv.push("--proof-out", absPath(options.proofOut));
    }
    if (options.bundleOut !== undefined && options.bundleOut !== null) {
      argv.push("--bundle-out", absPath(options.bundleOut));
    }
    if (options.actor !== undefined && options.actor !== null) {
      argv.push("--actor", String(options.actor));
    }
    if (preview) argv.push("--preview");
    argv.push("--", ...command);
    const proc = runQat(argv, processTimeoutMs);
    const exitCode = proc.status;
    if (exitCode !== 0 && exitCode !== 2) {
      throw new QatInvocationError(
        `qat aegis run failed with exit ${exitCode ?? proc.signal ?? "null"}: ` +
          (short(proc.stderr, 800) || short(proc.stdout, 800) || "no output"),
        {
          argv,
          exitCode,
          stdout: short(proc.stdout),
          stderr: short(proc.stderr),
        },
      );
    }
    const payload = parseJson(proc.stdout, { argv, exitCode, stderr: proc.stderr });
    return buildResult(payload, { name, workspace, command });
  });

  if (result.blocked && typeof options.onBlock === "function") {
    result.blockResponse = options.onBlock(result);
  }
  if (result.blocked && raiseOnBlock) throw new AegisBlocked(result);
  return result;
}

/** Convenience wrapper when the action is already a command, argv, or builder. */
export function guardCommand(name, command, options = {}) {
  return guardTool(name, command, options);
}

/**
 * Verify an `.aegis.json` bundle offline with `qat aegis verify --json`.
 *
 * Returns the report for valid (exit 0) and invalid (exit 1) bundles so callers
 * can inspect named failing checks. Without `publicKey` this is self-consistency,
 * not identity pinning.
 */
export function verifyBundle(bundle, { publicKey, qatBin, timeoutMs = 120_000 } = {}) {
  const qat = findQat({ qatBin });
  const file = absPath(bundle);
  if (!existsSync(file) || !statSync(file).isFile()) {
    throw new QatAegisError(`bundle not found: ${file}`);
  }
  const argv = [qat, "aegis", "verify", "--json"];
  if (publicKey) argv.push("--public-key", String(publicKey));
  argv.push(file);
  const proc = runQat(argv, timeoutMs);
  if (proc.status !== 0 && proc.status !== 1) {
    throw new QatInvocationError(
      `qat aegis verify failed with exit ${proc.status ?? proc.signal ?? "null"}: ${short(proc.stderr, 800)}`,
      {
        argv,
        exitCode: proc.status,
        stdout: short(proc.stdout),
        stderr: short(proc.stderr),
      },
    );
  }
  return parseJson(proc.stdout, { argv, exitCode: proc.status, stderr: proc.stderr });
}

/**
 * Compose committed bundles with `qat aegis compose --json`.
 *
 * Returns the composition report for allow (exit 0) and block (exit 2). The
 * report is post-hoc analysis, not a signed proof; it embeds each input bundle
 * and its verification report.
 */
export function composeBundles(
  bundles,
  { policy, out, qatBin, timeoutMs = 120_000 } = {},
) {
  if (!Array.isArray(bundles) || bundles.length === 0) {
    throw new TypeError("at least one bundle is required");
  }
  const qat = findQat({ qatBin });
  const argv = [qat, "aegis", "compose", "--json"];
  if (policy !== undefined && policy !== null) {
    const policyPath = absPath(policy);
    if (!existsSync(policyPath) || !statSync(policyPath).isFile()) {
      throw new QatAegisError(`composition policy not found: ${policyPath}`);
    }
    argv.push("--policy", policyPath);
  }
  if (out !== undefined && out !== null) argv.push("--out", absPath(out));
  for (const bundle of bundles) {
    const file = absPath(bundle);
    if (!existsSync(file) || !statSync(file).isFile()) {
      throw new QatAegisError(`bundle not found: ${file}`);
    }
    argv.push(file);
  }
  const proc = runQat(argv, timeoutMs);
  if (proc.status !== 0 && proc.status !== 2) {
    throw new QatInvocationError(
      `qat aegis compose failed with exit ${proc.status ?? proc.signal ?? "null"}: ${short(proc.stderr, 800)}`,
      {
        argv,
        exitCode: proc.status,
        stdout: short(proc.stdout),
        stderr: short(proc.stderr),
      },
    );
  }
  const report = parseJson(proc.stdout, {
    argv,
    exitCode: proc.status,
    stderr: proc.stderr,
  });
  if (!report.decision || !report.aggregate) {
    throw new QatAegisError(
      "qat compose returned JSON without decision/aggregate fields",
    );
  }
  return report;
}
