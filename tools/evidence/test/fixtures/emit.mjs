// Tiny deterministic check programs used by the evidence-engine test fixtures.
const mode = process.argv[2];

if (mode === 'json') {
  process.stdout.write(
    `${JSON.stringify({
      ok: true,
      passed: 3,
      failed: 0,
      tests: 3,
      signingKeyVisible: Boolean(process.env.QAT_EVIDENCE_SIGNING_KEY),
    })}\n`,
  );
} else if (mode === 'cargo-test') {
  process.stdout.write(
    [
      'running 2 tests',
      'test a ... ok',
      'test b ... ok',
      '',
      'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s',
      '',
      'running 1 test',
      'test c ... ok',
      '',
      'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s',
      '',
    ].join('\n'),
  );
} else if (mode === 'extra') {
  process.stdout.write('{"ok":true,"extra":true}\n');
} else if (mode === 'nonzero') {
  process.stdout.write('{"ok":false,"passed":0,"failed":1}\n');
  process.stderr.write('fixture failure\n');
  process.exitCode = 3;
} else if (mode === 'malformed') {
  process.stdout.write('this is not JSON\n');
} else {
  process.stderr.write(`unknown emit mode ${mode}\n`);
  process.exitCode = 2;
}
