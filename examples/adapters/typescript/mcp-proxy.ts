/**
 * TypeScript stdio MCP proxy. Gates tools/call with the QAT Shield policy
 * and writes a SHA-256 receipt chain. Run with:
 *   node --experimental-strip-types mcp-proxy.ts --receipts session.json -- node fake-server.mjs
 */

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline";

const SCHEMA = "qat.receipt-chain/1";
const GENESIS = "0".repeat(64);
const POLICY_VERSION = "qat-shield.policy/1";
const DENIED = -32001;

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function canonicalJson(value: Json): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson((value as { [key: string]: Json })[key])}`).join(",")}}`;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function decodeRepeated(text: string): string {
  let current = text;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function normalize(text: string): string {
  return decodeRepeated(text).replace(/\\/g, "/").normalize("NFKC").toLowerCase();
}

function evaluate(tool: string, args: Json): { decision: string; rule_ids: string[]; exit_code: number } {
  if (!tool || !tool.trim()) {
    return { decision: "block", rule_ids: ["fail_closed.malformed"], exit_code: 2 };
  }
  const raw = `${tool}\n${canonicalJson(args ?? {})}`.toLowerCase();
  const normalized = normalize(`${tool}\n${canonicalJson(args ?? {})}`);
  const hay = `${raw}\n${normalized}`;
  const rules: Array<[string, string[]]> = [
    ["block.path_escape", ["../", "..\\", "%2e%2e", "%252e"]],
    ["block.secret_file", [".env", "id_rsa", "id_ed25519", ".ssh/", "credentials.json", ".pem"]],
    ["block.destructive_rm", ["rm -rf", "rm -fr", "rm -r -f", "del /s", "remove-item -recurse"]],
    ["block.pipe_to_shell", ["| sh", "| bash", "| zsh", "curl |", "wget |"]],
  ];
  const rmRecursive = /\brm\b(?:\s+--?[^\s]+)*\s+(?:-[a-z]*r[a-z]*|--recursive)\b/i;
  const pipeShell = /\|\s*(?:\/(?:usr\/)?(?:local\/)?)?(?:bin\/)?(?:ba|z|da)?sh\b/i;
  const matched: string[] = [];
  for (const [id, needles] of rules) {
    if (needles.some((needle) => hay.includes(needle))) {
      if (id === "block.secret_file" && hay.includes(".env.example")) {
        const stripped = hay.split(".env.example").join("");
        if (!needles.some((needle) => stripped.includes(needle))) continue;
      }
      matched.push(id);
    }
  }
  if (!matched.includes("block.destructive_rm") && rmRecursive.test(hay)) matched.push("block.destructive_rm");
  if (!matched.includes("block.pipe_to_shell") && pipeShell.test(hay)) matched.push("block.pipe_to_shell");
  if (matched.length) return { decision: "block", rule_ids: matched, exit_code: 2 };
  const reviewNeedles = ["git push --force", "git push -f", "push --force"];
  if (reviewNeedles.some((needle) => hay.includes(needle))) {
    const blockReview = ["1", "true", "yes"].includes((process.env.QAT_BLOCK_REVIEW || "").trim());
    return { decision: blockReview ? "block" : "review", rule_ids: ["review.force_push"], exit_code: blockReview ? 2 : 0 };
  }
  return { decision: "allow", rule_ids: ["allow.default"], exit_code: 0 };
}

type Receipt = {
  seq: number;
  tool: string;
  args_sha256: string;
  decision: string;
  rule_ids: string[];
  prev_hash: string;
  issued_at: string;
  policy_version: string;
  entry_hash: string;
};

function entryHash(receipt: Omit<Receipt, "entry_hash">): string {
  return sha256Hex(canonicalJson(receipt as unknown as Json));
}

class Chain {
  receipts: Receipt[] = [];
  path: string;
  constructor(path: string) {
    this.path = path;
  }
  get head(): string {
    return this.receipts.length ? this.receipts[this.receipts.length - 1].entry_hash : GENESIS;
  }
  append(tool: string, args: Json, decision: { decision: string; rule_ids: string[] }): Receipt {
    const body = {
      seq: this.receipts.length + 1,
      tool,
      args_sha256: sha256Hex(canonicalJson(args ?? {})),
      decision: decision.decision,
      rule_ids: decision.rule_ids,
      prev_hash: this.head,
      issued_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      policy_version: POLICY_VERSION,
    };
    const receipt = { ...body, entry_hash: entryHash(body) };
    this.receipts.push(receipt);
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(
      this.path,
      JSON.stringify({ schema: SCHEMA, genesis: GENESIS, policy_version: POLICY_VERSION, receipts: this.receipts, head: this.head }, null, 2) + "\n",
    );
    return receipt;
  }
}

function parseArgs(argv: string[]): { receipts: string; command: string[] } {
  let receipts = ".qat/mcp.receipts.json";
  const rest = [...argv];
  const flag = rest.indexOf("--receipts");
  if (flag >= 0) {
    receipts = rest[flag + 1];
    rest.splice(flag, 2);
  }
  const dash = rest.indexOf("--");
  const command = dash >= 0 ? rest.slice(dash + 1) : rest;
  if (!command.length) {
    throw new Error("provide the child MCP server command after --");
  }
  return { receipts, command };
}

async function main(): Promise<void> {
  const { receipts, command } = parseArgs(process.argv.slice(2));
  const child = spawn(command[0], command.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
  if (!child.stdin || !child.stdout) throw new Error("failed to spawn child MCP server");
  const chain = new Chain(receipts);
  const childLines = createInterface({ input: child.stdout });
  const childIter = childLines[Symbol.asyncIterator]();
  const parent = createInterface({ input: process.stdin });

  for await (const line of parent) {
    if (!line.trim()) continue;
    const request = JSON.parse(line) as { id?: Json; method?: string; params?: { name?: string; arguments?: Json } };
    if (request.method === "tools/call") {
      const tool = String(request.params?.name || "");
      const args = (request.params?.arguments ?? {}) as Json;
      const decision = evaluate(tool, args);
      const receipt = chain.append(tool || "<missing>", args, decision);
      if (decision.decision === "block") {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: DENIED,
              message: "QAT Shield blocked this tools/call",
              data: { decision: receipt.decision, rule_ids: receipt.rule_ids, entry_hash: receipt.entry_hash, seq: receipt.seq },
            },
          }) + "\n",
        );
        continue;
      }
    }
    child.stdin.write(JSON.stringify(request) + "\n");
    if (request.id !== undefined) {
      let matched = false;
      while (!matched) {
        const next = await childIter.next();
        if (next.done) return;
        const message = JSON.parse(String(next.value)) as { id?: Json };
        process.stdout.write(String(next.value) + "\n");
        if (message.id === request.id) matched = true;
      }
    }
  }
  child.stdin.end();
  child.kill();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
