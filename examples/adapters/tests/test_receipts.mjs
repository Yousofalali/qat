import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { tamperOneByte, verifyChain } from "../js/qat-receipts.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const sample = JSON.parse(readFileSync(join(root, "sample-chain.json"), "utf8"));

const clean = await verifyChain(sample);
assert.equal(clean.ok, true, JSON.stringify(clean));
assert.equal(clean.status, "PASS");

const tampered = await verifyChain(tamperOneByte(sample, 0));
assert.equal(tampered.ok, false);
assert.equal(tampered.status, "TAMPER DETECTED");

function runProxy(command, messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(command[0], command.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(messages.map((m) => JSON.stringify(m)).join("\n") + "\n");
  });
}

const receipts = join(mkdtempSync(join(tmpdir(), "qat-ts-mcp-")), "mcp.receipts.json");
const proxy = await runProxy(
  [
    "node",
    "--experimental-strip-types",
    join(root, "typescript", "mcp-proxy.ts"),
    "--receipts",
    receipts,
    "--",
    "python3",
    join(root, "python", "fake_mcp_server.py"),
  ],
  [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "bash", arguments: { command: "rm -rf /" } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_file", arguments: { path: "README.md", emit_progress: true } } },
  ],
);
assert.equal(proxy.code, 0, proxy.stderr);
const lines = proxy.stdout.trim().split("\n").map((line) => JSON.parse(line));
assert.equal(lines[1].error.code, -32001);
assert.equal(lines[2].method, "notifications/progress");
assert.equal(lines[3].id, 3);
assert.equal(lines[3].result.isError, false);
const tsChain = JSON.parse(readFileSync(receipts, "utf8"));
const tsReport = await verifyChain(tsChain);
assert.equal(tsReport.ok, true, JSON.stringify(tsReport));
console.log("JS receipt verifier + TypeScript MCP proxy: PASS");
