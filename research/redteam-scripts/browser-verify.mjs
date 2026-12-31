// Run the browser verifier core + real WASM ledger verifier in Node.
// Usage: node browser-verify.mjs BUNDLE [pinnedPublicKey]
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
const require = createRequire(import.meta.url);
const A = require('../../docs/aegis.js');
const wasmBytes = readFileSync(new URL('../../docs/wasm/qat_verify.wasm', import.meta.url));
globalThis.QatVerifyWasm = require('../../docs/wasm/verify_shim.js');
const bundle = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const pin = process.argv[3] || undefined;
const run = await globalThis.QatVerifyWasm.run(wasmBytes, JSON.stringify(bundle.proof));
const report = await A.verifyBundle(bundle, { wasm: run, expectedPublicKey: pin });
console.log('browser valid:', report.valid, 'mode:', report.mode);
console.log('wasm proof:', report.wasm && report.wasm.ok, 'records:', report.wasm && report.wasm.records);
for (const c of report.checks) if (!c.ok) console.log('FAIL', c.id, '-', c.detail);
