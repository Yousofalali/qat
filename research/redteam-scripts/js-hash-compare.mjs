// Node repro: docs/aegis.js canonical hashing vs a Rust-valid Aegis bundle whose
// policy contains u64 limits above 2^53.  Usage: node js-hash-compare.mjs BUNDLE
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
const require = createRequire(import.meta.url);
const A = require('../../docs/aegis.js');
const bundle = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const limit = bundle.receipt.policy.max_bytes_changed;
console.log('bundle policy.max_bytes_changed after JSON.parse:', limit);
console.log('exact Rust integer was: 9007199254740993 (lost:', String(limit) !== '9007199254740993', ')');
console.log('Rust receipt.policy_hash :', bundle.receipt.policy_hash);
console.log('JS   policyHash()        :', await A.policyHash(bundle.receipt.policy));
console.log('Rust receipt.id          :', bundle.receipt.id);
console.log('JS   receiptId()         :', await A.receiptId(bundle.receipt));
console.log('Rust before_root         :', bundle.receipt.before_root);
console.log('JS   treeRoot(before)    :', await A.treeRoot(bundle.tree_before));
console.log('Rust effect_root         :', bundle.receipt.effect_root);
console.log('JS   effectRoot()        :', await A.effectRoot(bundle.receipt.effects));
const ev = A.evaluateEffects(bundle.receipt.policy, bundle.receipt.effects, bundle.receipt.execution, { caseInsensitive: /windows/i.test(bundle.receipt.confinement.backend) });
console.log('JS verdict:', JSON.stringify(ev.decision), 'Rust verdict:', JSON.stringify(bundle.receipt.decision));
