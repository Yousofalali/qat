import { verifyEscrow } from './escrow.mjs';
import { buildFixtures } from './escrow-fixtures.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { strictParse } from '../lib/harden.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rows = buildFixtures();
const expected = JSON.parse(fs.readFileSync(path.join(ROOT, 'cases', 'escrow-expected.json'), 'utf8'));
console.log('QAT ESCROW PROFILE v0.1 — fixture replay');
for (const [file, want] of Object.entries(expected)) {
  const c = strictParse(fs.readFileSync(path.join(ROOT, 'cases', file), 'utf8'));
  const got = verifyEscrow(c);
  console.log((got.verdict === want ? 'PASS' : 'FAIL').padEnd(5), file.padEnd(38), 'want=' + want.padEnd(22), 'got=' + got.verdict.padEnd(22), 'final=' + got.final_state);
}
