#!/usr/bin/env node
// @steadywrk/qat CLI. Thin wrapper around the vendored QAT Aegis Node SDK,
// which itself delegates to the signed qat binary. Reports are JSON on stdout.
//
// Exit codes: 0 valid/allow/success; 1 invalid or error; 2 compose blocked
// (also used for CLI usage errors).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import {
  composeBundles,
  doctor,
  runDemo,
  verifyBundle,
  verifyProof,
} from "../lib/index.mjs";

const pkg = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
);
const NAME = "qat-aegis";
const USAGE = `Usage: ${NAME} <command> [options]

Commands:
  verify <bundle> [--public-key HEX] [--report-out FILE] [--qat-bin PATH] [--timeout-ms N]
      Verify an .aegis.json bundle offline. Exit 0 only when valid === true.
  compose <bundle>... [--policy FILE] [--out FILE] [--report-out FILE] [--qat-bin PATH] [--timeout-ms N]
      Compose committed bundles. Exit 0 allow, 2 block.
  proof <file.qat-proof> [--public-key HEX] [--report-out FILE] [--qat-bin PATH] [--timeout-ms N]
      Verify a signed .qat-proof file offline. Exit 0 only when ok === true.
  demo [--out DIR] [--qat-bin PATH] [--timeout-ms N]
      Run the zero-setup Aegis demo (needs OS confinement for the blocked case).
  doctor [--qat-bin PATH]
      Check that the qat binary runs and exposes the aegis subcommand.

Global:
  -h, --help       Show this help
  -V, --version    Print ${NAME} <version>

Binary resolution: --qat-bin / QAT_BIN -> target/{debug,release} in this source
package -> qat on PATH. The npm package never downloads or bundles a binary.
All commands print JSON; --json is accepted and is the default.`;

class UsageError extends Error {}

function parseArgs(args, valueOptions, flagOptions) {
  const values = {};
  const flags = new Set();
  const positionals = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--") {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (arg === "-h" || arg === "--help") {
      flags.add("help");
      continue;
    }
    if (arg.startsWith("--")) {
      const body = arg.slice(2);
      const eq = body.indexOf("=");
      const name = eq >= 0 ? body.slice(0, eq) : body;
      const inline = eq >= 0 ? body.slice(eq + 1) : undefined;
      if (flagOptions.has(name)) {
        flags.add(name);
        continue;
      }
      if (valueOptions.has(name)) {
        if (inline !== undefined) {
          values[name] = inline;
        } else {
          if (i + 1 >= args.length) throw new UsageError(`--${name} requires a value`);
          values[name] = args[i + 1];
          i += 1;
        }
        continue;
      }
      if (name === "json" || name === "help") {
        flags.add(name);
        continue;
      }
      throw new UsageError(`unknown option --${name}`);
    }
    positionals.push(arg);
  }
  return { values, flags, positionals };
}

function emit(report) {
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

function writeReport(report, target) {
  if (!target) return;
  const resolved = path.resolve(target);
  mkdirSync(path.dirname(resolved), { recursive: true });
  writeFileSync(resolved, `${JSON.stringify(report, null, 2)}\n`, "utf8");
}

function timeoutValue(values) {
  if (values["timeout-ms"] === undefined) return undefined;
  const parsed = Number(values["timeout-ms"]);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new UsageError("--timeout-ms must be a positive integer");
  }
  return parsed;
}

function run(argv) {
  const [command, ...rest] = argv;
  if (!command || command === "help" || command === "--help" || command === "-h") {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (command === "--version" || command === "-V" || command === "version") {
    process.stdout.write(`${NAME} ${pkg.version}\n`);
    return 0;
  }
  switch (command) {
    case "verify": {
      const { values, flags, positionals } = parseArgs(
        rest,
        new Set(["public-key", "report-out", "qat-bin", "timeout-ms"]),
        new Set(["json"]),
      );
      if (flags.has("help")) {
        process.stdout.write(`${USAGE}\n`);
        return 0;
      }
      if (positionals.length !== 1) throw new UsageError("verify requires exactly one bundle path");
      const report = verifyBundle(positionals[0], {
        publicKey: values["public-key"],
        qatBin: values["qat-bin"],
        timeoutMs: timeoutValue(values),
      });
      emit(report);
      writeReport(report, values["report-out"]);
      return report.valid === true ? 0 : 1;
    }
    case "compose": {
      const { values, flags, positionals } = parseArgs(
        rest,
        new Set(["policy", "out", "report-out", "qat-bin", "timeout-ms"]),
        new Set(["json"]),
      );
      if (flags.has("help")) {
        process.stdout.write(`${USAGE}\n`);
        return 0;
      }
      if (positionals.length === 0) throw new UsageError("compose requires at least one bundle path");
      const report = composeBundles(positionals, {
        policy: values.policy,
        out: values.out,
        qatBin: values["qat-bin"],
        timeoutMs: timeoutValue(values),
      });
      emit(report);
      writeReport(report, values["report-out"]);
      const outcome = report.decision?.outcome;
      if (outcome === "allow") return 0;
      if (outcome === "block") return 2;
      return 1;
    }
    case "proof": {
      const { values, flags, positionals } = parseArgs(
        rest,
        new Set(["public-key", "report-out", "qat-bin", "timeout-ms"]),
        new Set(["json"]),
      );
      if (flags.has("help")) {
        process.stdout.write(`${USAGE}\n`);
        return 0;
      }
      if (positionals.length !== 1) throw new UsageError("proof requires exactly one .qat-proof path");
      const report = verifyProof(positionals[0], {
        publicKey: values["public-key"],
        qatBin: values["qat-bin"],
        timeoutMs: timeoutValue(values),
      });
      emit(report);
      writeReport(report, values["report-out"]);
      return report.ok === true ? 0 : 1;
    }
    case "demo": {
      const { values, flags, positionals } = parseArgs(
        rest,
        new Set(["out", "qat-bin", "timeout-ms"]),
        new Set(["json"]),
      );
      if (flags.has("help")) {
        process.stdout.write(`${USAGE}\n`);
        return 0;
      }
      if (positionals.length !== 0) throw new UsageError("demo takes no positional arguments");
      const report = runDemo({
        out: values.out,
        qatBin: values["qat-bin"],
        timeoutMs: timeoutValue(values),
      });
      emit(report);
      return 0;
    }
    case "doctor": {
      const { values, flags, positionals } = parseArgs(
        rest,
        new Set(["qat-bin"]),
        new Set(["json"]),
      );
      if (flags.has("help")) {
        process.stdout.write(`${USAGE}\n`);
        return 0;
      }
      if (positionals.length !== 0) throw new UsageError("doctor takes no positional arguments");
      const report = doctor({ qatBin: values["qat-bin"] });
      emit(report);
      return report.ok === true ? 0 : 1;
    }
    default:
      throw new UsageError(`unknown command: ${command}`);
  }
}

try {
  process.exitCode = run(process.argv.slice(2));
} catch (error) {
  if (error instanceof UsageError) {
    process.stderr.write(`${NAME}: ${error.message}\n\n${USAGE}\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write(`${NAME}: ${error.message}\n`);
    process.exitCode = 1;
  }
}
