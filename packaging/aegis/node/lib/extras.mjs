// Packaging-only helpers layered on the unchanged QAT Aegis Node SDK.
// These delegate to the signed qat binary and do not re-implement verification.

import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import path from "node:path";

import {
  findQat,
  QatAegisError,
  QatInvocationError,
  QatNotFoundError,
} from "./qat-aegis.mjs";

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
      `qat exited ${exitCode} without a JSON object on stdout`,
      { argv, exitCode, stdout: String(stdout ?? "").slice(0, 4000), stderr: String(stderr ?? "").slice(0, 4000) },
    );
  }
  return payload;
}

function spawnQat(argv, timeoutMs) {
  const result = spawnSync(argv[0], argv.slice(1), {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
  });
  if (result.error) {
    if (result.error.code === "ETIMEDOUT") {
      throw new QatInvocationError(
        `qat did not finish within ${Math.round(timeoutMs / 1000)}s`,
        { argv },
      );
    }
    throw new QatNotFoundError(
      `could not start qat at ${JSON.stringify(argv[0])}: ${result.error.message}`,
    );
  }
  return result;
}

function requireFile(file, label) {
  const resolved = path.resolve(String(file));
  if (!existsSync(resolved) || !statSync(resolved).isFile()) {
    throw new QatAegisError(`${label} not found: ${resolved}`);
  }
  return resolved;
}

/**
 * Verify a signed `.qat-proof` file offline (`qat proof verify`).
 *
 * Returns the JSON report for an accepted (exit 0) or rejected (exit 1) proof;
 * an `ok: false` report carries an `error` field. Other failures throw.
 */
export function verifyProof(proof, { publicKey, qatBin, timeoutMs = 120_000 } = {}) {
  const qat = findQat({ qatBin });
  const file = requireFile(proof, "proof");
  const argv = [qat, "proof", "verify", file];
  if (publicKey) argv.push("--public-key", String(publicKey));
  const proc = spawnQat(argv, timeoutMs);
  if (proc.status !== 0 && proc.status !== 1) {
    throw new QatInvocationError(
      `qat proof verify failed with exit ${proc.status ?? proc.signal ?? "null"}: ${String(proc.stderr ?? "").slice(0, 800)}`,
      { argv, exitCode: proc.status, stdout: proc.stdout, stderr: proc.stderr },
    );
  }
  return parseJson(proc.stdout, { argv, exitCode: proc.status, stderr: proc.stderr });
}

/**
 * Run the zero-setup two-transaction demo (`qat aegis demo --json`).
 * Writes only into `out` (or a new directory chosen by qat).
 */
export function runDemo({ out, qatBin, timeoutMs = 600_000 } = {}) {
  const qat = findQat({ qatBin });
  const argv = [qat, "aegis", "demo", "--json"];
  if (out !== undefined && out !== null) argv.push("--out", path.resolve(String(out)));
  const proc = spawnQat(argv, timeoutMs);
  if (proc.status !== 0) {
    throw new QatInvocationError(
      `qat aegis demo failed with exit ${proc.status ?? proc.signal ?? "null"}: ${String(proc.stderr ?? "").slice(0, 800)}`,
      { argv, exitCode: proc.status, stdout: proc.stdout, stderr: proc.stderr },
    );
  }
  return parseJson(proc.stdout, { argv, exitCode: proc.status, stderr: proc.stderr });
}

/** Check that the resolved qat binary runs and exposes the aegis subcommand. */
export function doctor({ qatBin } = {}) {
  let qat;
  try {
    qat = findQat({ qatBin });
  } catch (error) {
    return { ok: false, qatBin: null, error: error.message };
  }
  const run = (argv) =>
    spawnSync(qat, argv, {
      encoding: "utf8",
      timeout: 30_000,
      maxBuffer: 8 * 1024 * 1024,
      windowsHide: true,
    });
  const version = run(["--version"]);
  const help = run(["aegis", "--help"]);
  const versionOk = version.status === 0;
  const aegisSupported =
    help.status === 0 &&
    `${help.stdout ?? ""}${help.stderr ?? ""}`.toLowerCase().includes("aegis");
  return {
    qatBin: qat,
    version: String(version.stdout ?? "").trim() || String(version.stderr ?? "").trim(),
    versionOk,
    aegisSupported,
    aegisHelpExit: help.status,
    ok: versionOk && aegisSupported,
  };
}

