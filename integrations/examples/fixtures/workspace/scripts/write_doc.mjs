// Sample Node tool: write a text file relative to the current (trial) directory.
//
// Inside a qat trial use:
//   node --preserve-symlinks-main scripts/write_doc.mjs docs/release-notes.md "text"
//
// The --preserve-symlinks-main flag is required on Windows AppContainer: without
// it Node's main-module realpath calls lstat("C:\\") and fails with EPERM.
// qat_aegis_guard's ctx.node() and sdks/node's ctx.node() add it for you.
//
// Relative paths resolve against the disposable trial copy. qat observes the
// real file effects and applies the policy.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";

const [, , target, text] = process.argv;
if (!target || text === undefined) {
  console.error("usage: write_doc.mjs TARGET TEXT");
  process.exit(64);
}
if (isAbsolute(target)) {
  console.error("TARGET must be relative to the trial workspace");
  process.exit(64);
}
const body = text.endsWith("\n") ? text : `${text}\n`;
mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, body, "utf8");
console.log(JSON.stringify({ wrote: target, bytes: Buffer.byteLength(body) }));
