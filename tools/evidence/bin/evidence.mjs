#!/usr/bin/env node
// QAT evidence engine CLI. See tools/evidence/README.md for the full contract.
import { main } from '../src/cli.mjs';

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    const code = Number.isInteger(error?.exitCode) ? error.exitCode : 3;
    process.stderr.write(`evidence: ${error?.message ?? String(error)}\n`);
    if (process.env.QAT_EVIDENCE_DEBUG === '1' && error?.stack) process.stderr.write(`${error.stack}\n`);
    process.exitCode = code;
  },
);
