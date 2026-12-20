#!/usr/bin/env node
/*
 * Headless smoke test for the compiled qat_verify.wasm through the exact
 * browser path: the shared WASI preview1 shim (docs/wasm/wasi_shim.js) that
 * docs/verify.html also uses. No browser, no network.
 *
 *   node crates/qat-verify-wasm/scripts/headless_smoke.cjs
 *
 * It runs real `.qat-proof` documents (release-CLI clean vector, the
 * `.state/smoke/final` proof, QAT Bench v0 300-record clean/tampered proofs)
 * plus in-memory tamper cases (label, sha256, signature, prev_hash, parent
 * DAG, bundle signature, mirror-only, ledger key) and malformed input. The
 * assertions check exit code, the six-key stdin/stdout contract
 * ({ok, records, head, verified, errors, first_invalid}), the per-record
 * flags/diagnostics (`record_reports`) and the failed bundle-level checks.
 * A JSON summary is written to
 * `.state/evidence/verify-wasm-headless-summary.json`.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..', '..', '..');
require(path.join(ROOT, 'docs', 'wasm', 'wasi_shim.js'));
const runner = globalThis.QatBrainWasm;
assert.ok(runner && typeof runner.run === 'function', 'shared wasi_shim.js did not expose QatBrainWasm.run');

const WASM_PATH = path.join(ROOT, 'docs', 'wasm', 'qat_verify.wasm');
const wasm = fs.readFileSync(WASM_PATH);
const wasmSha = crypto.createHash('sha256').update(wasm).digest('hex');

const FIXTURES = path.join(ROOT, 'crates', 'qat-verify-wasm', 'tests', 'fixtures');
const BENCH = path.join(
  ROOT,
  'bench', 'results', 'qat-bench-v0', '20261220T143619Z__54e4851c__qatt__n5', 'artifacts'
);

function load(file) {
  return fs.readFileSync(file, 'utf8');
}

function failedCheckIds(report) {
  return (report.checks || []).filter((check) => !check.ok).map((check) => check.id);
}

function tamper(text, edit) {
  const value = JSON.parse(text);
  edit(value);
  return JSON.stringify(value);
}

function flipHex(text) {
  assert.equal(typeof text, 'string');
  assert.ok(text.length > 0);
  return (text.startsWith('0') ? '1' : '0') + text.slice(1);
}

function recordIds(value) {
  return value.snapshot.records.map((record) =>
    record.record_type === 'node' ? record.node.id : record.edge.id
  );
}

const results = [];
let failed = 0;

function proofPin(text) {
  try {
    const key = JSON.parse(text).ledger_public_key;
    return typeof key === 'string' && /^[0-9a-f]{64}$/.test(key) ? key : '';
  } catch (_error) {
    return '';
  }
}

async function runCase(name, text, check, options) {
  let result;
  let report;
  try {
    const pin = options && Object.prototype.hasOwnProperty.call(options, 'publicKey')
      ? options.publicKey
      : proofPin(text);
    result = await runner.run(wasm, text, pin ? { publicKey: pin } : undefined);
    report = JSON.parse(String(result.stdout || '').trim());
    check(report, result);
  } catch (error) {
    failed += 1;
    console.error(`[FAIL] ${name}: ${error.message}`);
    if (report) {
      console.error(
        `       exit=${result.exitCode} verdict=${report.verdict} error=${String(report.error).slice(0, 300)}`
      );
    }
    return;
  }
  const rows = report.record_reports || [];
  const row = {
    name,
    exitCode: result.exitCode,
    ms: Number(result.ms.toFixed(2)),
    verdict: report.verdict,
    ok: report.ok,
    verified: report.verified,
    records: report.records,
    recordRows: rows.length,
    head: report.head,
    flagged: report.flagged_records,
    failedChecks: failedCheckIds(report),
    recordFlags: rows
      .filter((record) => record.flags.length > 0)
      .map((record) => ({ position: record.position, flags: record.flags })),
    firstInvalid: report.first_invalid,
    firstIssue: report.errors[0] || report.error || null,
  };
  results.push(row);
  console.log(`[ok] ${name}`);
  console.log(
    `     exit=${row.exitCode} verdict=${row.verdict} records=${row.records} ` +
      `flagged=${JSON.stringify(row.flagged)} failed=${JSON.stringify(row.failedChecks)} ms=${row.ms}`
  );
  if (row.recordFlags.length) {
    console.log(
      '     tamper flags: ' +
        row.recordFlags.map((entry) => `#${entry.position}:${entry.flags.join('+')}`).join(' ')
    );
  }
  if (row.firstIssue) console.log(`     issue[0]: ${row.firstIssue}`);
}

function expectValid(report, result, records, nodeCount, edgeCount) {
  assert.equal(result.exitCode, 0);
  assert.equal(result.stderr, '');
  assert.equal(report.ok, true);
  assert.equal(report.verified, true);
  assert.equal(report.self_consistent, true);
  assert.equal(report.identity_verified, true);
  assert.equal(report.trust, 'pinned');
  assert.equal(report.verdict, 'valid');
  assert.equal(report.error, null);
  assert.equal(report.first_invalid, null);
  assert.deepEqual(report.errors, []);
  assert.deepEqual(report.issues, []);
  assert.deepEqual(report.flagged_records, []);
  assert.deepEqual(failedCheckIds(report), []);
  assert.equal(report.records, records);
  assert.equal(report.record_reports.length, records);
  assert.equal(report.checks.length, 8);
  assert.ok(report.checks.every((check) => check.ok));
  assert.equal(report.head, report.snapshot.head);
  assert.ok(
    report.record_reports.every(
      (record) =>
        record.status === 'ok' &&
        record.flags.length === 0 &&
        record.issues.length === 0 &&
        record.computed_blake3 === record.id &&
        record.computed_sha256 === record.sha256
    )
  );
  if (nodeCount !== undefined) {
    assert.equal(report.snapshot.node_count, nodeCount);
    assert.equal(report.snapshot.edge_count, edgeCount);
  }
}

function expectInvalid(report, result, expected) {
  assert.equal(result.exitCode, 1);
  assert.equal(report.ok, false);
  assert.equal(report.verified, false);
  assert.equal(report.verdict, 'invalid');
  assert.ok(report.error.startsWith('sijill proof verification failed: '));
  assert.equal(report.error, 'sijill proof verification failed: ' + report.issues.join('; '));
  assert.deepEqual(report.errors, report.issues);
  assert.deepEqual(failedCheckIds(report), expected.failedChecks);
  assert.deepEqual(report.flagged_records, expected.flagged);
  assert.equal(report.record_reports.length, report.records);
  assert.equal(report.issues.length, expected.issueCount);
  assert.ok(report.first_invalid && typeof report.first_invalid === 'object');
  if (expected.flagged.length > 0) {
    assert.equal(report.first_invalid.position, expected.flagged[0]);
    assert.equal(report.first_invalid.reason, report.issues[0]);
    assert.equal(report.first_invalid.record_type, report.record_reports[expected.flagged[0] - 1].record_type);
    assert.equal(report.first_invalid.id, report.record_reports[expected.flagged[0] - 1].id);
  } else {
    assert.equal(report.first_invalid.position, null);
    assert.equal(report.first_invalid.reason, report.error);
  }
  if (expected.recordFlags) {
    for (const [position, flags] of Object.entries(expected.recordFlags)) {
      const record = report.record_reports[Number(position) - 1];
      assert.equal(record.status, 'flagged');
      assert.deepEqual(record.flags, flags);
    }
  }
}

function expectCodecError(report, result) {
  assert.equal(result.exitCode, 1);
  assert.equal(report.ok, false);
  assert.equal(report.verified, false);
  assert.equal(report.verdict, 'error');
  assert.equal(report.records, 0);
  assert.deepEqual(report.record_reports, []);
  assert.deepEqual(report.checks, []);
  assert.equal(report.head, '');
  assert.ok(report.error.startsWith('record codec error: cannot parse sijill proof JSON:'));
  assert.deepEqual(report.errors, [report.error]);
  assert.equal(report.first_invalid.position, null);
  assert.equal(report.first_invalid.reason, report.error);
}

async function main() {
  console.log('QAT client-side .qat-proof verifier — headless wasm smoke (shared wasi_shim.js path)');
  console.log(`node ${process.version}`);
  console.log(`wasm ${path.relative(ROOT, WASM_PATH)} (${wasm.length} bytes, sha256 ${wasmSha})`);
  console.log('');

  const cleanPath = path.join(FIXTURES, 'clean-vector.qat-proof');
  const clean = load(cleanPath);
  const cleanValue = JSON.parse(clean);
  const ids = recordIds(cleanValue);

  await runCase('clean vector without a pin is self-consistent only', clean, (report, result) => {
    assert.equal(result.exitCode, 2);
    assert.equal(report.ok, false);
    assert.equal(report.verified, false);
    assert.equal(report.self_consistent, true);
    assert.equal(report.identity_verified, false);
    assert.equal(report.trust, 'unpinned');
    assert.equal(report.verdict, 'unpinned');
    assert.equal(report.records, 10);
    assert.equal(report.error, null);
    assert.deepEqual(report.errors, []);
    assert.equal(report.first_invalid, null);
  }, { publicKey: '' });

  await runCase('clean vector pinned to a different key reports the mismatch', clean, (report, result) => {
    assert.equal(result.exitCode, 1);
    assert.equal(report.ok, false);
    assert.equal(report.verified, false);
    assert.equal(report.self_consistent, true);
    assert.equal(report.identity_verified, false);
    assert.equal(report.trust, 'mismatch');
    assert.equal(report.verdict, 'invalid');
    assert.deepEqual(report.issues, []);
    assert.match(String(report.error), /pinned public key/);
    assert.deepEqual(report.errors, [report.error]);
    assert.equal(report.first_invalid.position, null);
    assert.equal(report.first_invalid.reason, report.error);
  }, { publicKey: '11'.repeat(32) });

  await runCase('clean vector (release CLI, 10 records: 6 nodes + 4 edges)', clean, (report, result) => {
    expectValid(report, result, 10, 6, 4);
    assert.equal(report.snapshot.head, cleanValue.snapshot.head);
    assert.equal(report.ledger_public_key, cleanValue.ledger_public_key);
    assert.equal(report.record_reports[2].node_kind, 'binary');
    assert.equal(report.record_reports[2].parents.length, 1);
    assert.equal(report.record_reports[6].record_type, 'edge');
    assert.equal(report.record_reports[6].relation, 'runs_on');
  });

  const smokePath = path.join(FIXTURES, 'smoke-05-proof.qat-proof');
  await runCase('smoke final proof (checked-in copy of .state/smoke/final/05-proof.qat-proof)', load(smokePath), (report, result) => {
    expectValid(report, result, 1, 1, 0);
    assert.equal(report.snapshot.head, '62f6898c9e9740cac1bf3710361c1c2b9120cad25663d4740f3924dc5f5b1887');
  });

  const localSmoke = path.join(ROOT, '.state', 'smoke', 'final', '05-proof.qat-proof');
  if (fs.existsSync(localSmoke)) {
    const localText = load(localSmoke);
    assert.equal(localText, load(smokePath), 'local smoke proof differs from checked-in fixture copy');
    await runCase('.state/smoke/final/05-proof.qat-proof (live local artifact)', localText, (report, result) => {
      expectValid(report, result, 1, 1, 0);
    });
  } else {
    console.log('[skip] .state/smoke/final/05-proof.qat-proof not present (gitignored); checked-in copy was tested');
  }

  const benchCleanPath = path.join(BENCH, 'QB-01', 'trial-01', 'clean-proof.qat-proof');
  if (fs.existsSync(benchCleanPath)) {
    const benchClean = load(benchCleanPath);
    await runCase('QAT Bench v0 QB-01 clean proof (300 records: 250 nodes + 50 edges)', benchClean, (report, result) => {
      expectValid(report, result, 300, 250, 50);
      assert.equal(report.bundle_hash, report.computed_bundle_hash);
    });

    const benchTampered = load(path.join(BENCH, 'QB-01', 'trial-01', 'tampered-proof.qat-proof'));
    await runCase('QAT Bench v0 QB-01 tampered proof (3 mirror-only edits)', benchTampered, (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [],
        issueCount: 3,
      });
      assert.equal(report.records, 300);
      assert.ok(report.record_reports.every((record) => record.status === 'ok'));
      assert.equal(report.issues[0], 'snapshot.nodes does not exactly mirror the node records in the replay log');
      assert.ok(report.issues[2].startsWith('bundle signature: Ed25519 signature does not verify: '));
    });
  } else {
    console.log('[skip] bench proof artifacts not present');
  }

  // ---------------------------------------------------------------- tamper --
  await runCase(
    'tamper: record 1 node label edited (record only)',
    tamper(clean, (value) => {
      value.snapshot.records[0].node.label = 'TAMPERED gateway — Aqaba';
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [1],
        issueCount: 6,
        recordFlags: { 1: ['content-blake3', 'content-sha256', 'signature'] },
      });
      assert.equal(
        report.record_reports[0].issues[0],
        'record at position 1 (sequence 1): BLAKE3 digest does not match the canonical preimage'
      );
      assert.equal(
        report.record_reports[0].issues[1],
        'record at position 1 (sequence 1): SHA-256 digest does not match the canonical preimage'
      );
      assert.ok(
        report.record_reports[0].issues[2].startsWith('record at position 1 (sequence 1): Ed25519 signature does not verify: ')
      );
      assert.notEqual(report.record_reports[0].computed_blake3, report.record_reports[0].id);
    }
  );

  await runCase(
    'tamper: record 3 sha256 field edited',
    tamper(clean, (value) => {
      value.snapshot.records[2].node.sha256 = flipHex(value.snapshot.records[2].node.sha256);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [3],
        issueCount: 4,
        recordFlags: { 3: ['content-sha256'] },
      });
      assert.equal(
        report.record_reports[2].issues[0],
        'record at position 3 (sequence 3): SHA-256 digest does not match the canonical preimage'
      );
      assert.equal(report.record_reports[2].checks.signature, true);
    }
  );

  await runCase(
    'tamper: record 4 Ed25519 signature edited',
    tamper(clean, (value) => {
      value.snapshot.records[3].node.signature = flipHex(value.snapshot.records[3].node.signature);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [4],
        issueCount: 4,
        recordFlags: { 4: ['signature'] },
      });
      assert.ok(
        report.record_reports[3].issues[0].startsWith(
          'record at position 4 (sequence 4): Ed25519 signature does not verify: '
        )
      );
    }
  );

  await runCase(
    'tamper: record 3 prev_hash edited',
    tamper(clean, (value) => {
      value.snapshot.records[2].prev_hash = flipHex(value.snapshot.records[2].prev_hash);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['bundle_hash', 'bundle_signature'],
        flagged: [3],
        issueCount: 6,
        recordFlags: { 3: ['prev-hash', 'content-blake3', 'content-sha256', 'signature'] },
      });
      assert.equal(
        report.record_reports[2].issues[0],
        'record at position 3 (sequence 3): prev_hash does not match the previous record id'
      );
    }
  );

  await runCase(
    'tamper: record 4 parent DAG reference edited',
    tamper(clean, (value) => {
      value.snapshot.records[3].node.parents[0] = flipHex(value.snapshot.records[3].node.parents[0]);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [4],
        issueCount: 7,
        recordFlags: { 4: ['content-blake3', 'content-sha256', 'signature', 'parent-not-earlier'] },
      });
      assert.ok(
        report.record_reports[3].issues[3].startsWith('record at position 4 (sequence 4): parent ') &&
          report.record_reports[3].issues[3].endsWith(' is not an earlier node in the chain')
      );
    }
  );

  await runCase(
    'tamper: record 7 edge source endpoint edited',
    tamper(clean, (value) => {
      value.snapshot.records[6].edge.from = flipHex(value.snapshot.records[6].edge.from);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['edges_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [7],
        issueCount: 7,
        recordFlags: { 7: ['content-blake3', 'content-sha256', 'signature', 'edge-source-not-earlier'] },
      });
      assert.ok(
        report.record_reports[6].issues[3].startsWith('record at position 7 (sequence 7): edge source ') &&
          report.record_reports[6].issues[3].endsWith(' is not an earlier node in the chain')
      );
    }
  );

  await runCase(
    'tamper: bundle Ed25519 signature edited',
    tamper(clean, (value) => {
      value.signature = flipHex(value.signature);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['bundle_signature'],
        flagged: [],
        issueCount: 1,
      });
      assert.ok(report.issues[0].startsWith('bundle signature: Ed25519 signature does not verify: '));
      assert.ok(report.record_reports.every((record) => record.status === 'ok'));
    }
  );

  await runCase(
    'tamper: snapshot.nodes mirror edited only (QB-01-style)',
    tamper(clean, (value) => {
      value.snapshot.nodes[ids[0]].label = 'mirror-only tamper';
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['nodes_mirror', 'bundle_hash', 'bundle_signature'],
        flagged: [],
        issueCount: 3,
      });
      assert.ok(report.record_reports.every((record) => record.status === 'ok'));
    }
  );

  await runCase(
    'tamper: embedded ledger key swapped',
    tamper(clean, (value) => {
      value.ledger_public_key = '11'.repeat(32);
    }),
    (report, result) => {
      expectInvalid(report, result, {
        failedChecks: ['bundle_hash', 'bundle_signature'],
        flagged: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        issueCount: 12,
      });
      assert.ok(report.record_reports.every((record) => record.flags.join() === 'public-key'));
    }
  );

  // -------------------------------------------------------------- malformed --
  await runCase('malformed: "not json"', 'not json', (report, result) => {
    expectCodecError(report, result);
  });

  const bomPath = path.join(FIXTURES, 'smoke-05-proof-bom-tampered.qat-proof');
  await runCase('malformed: BOM-tampered smoke proof', load(bomPath), (report, result) => {
    expectCodecError(report, result);
  });

  await runCase('malformed: truncated JSON', '{"format": "qat-sijill/1"', (report, result) => {
    expectCodecError(report, result);
  });

  const summary = {
    schema: 'qat-verify-wasm-headless-summary/1',
    node: process.version,
    shim: 'docs/wasm/wasi_shim.js',
    wasm: 'docs/wasm/qat_verify.wasm',
    wasm_bytes: wasm.length,
    wasm_sha256: wasmSha,
    cases: results.length,
    passed: results.length - failed,
    failed,
    results,
  };
  const summaryPath = path.join(ROOT, '.state', 'evidence', 'verify-wasm-headless-summary.json');
  fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
  fs.writeFileSync(summaryPath, JSON.stringify(summary, null, 2) + '\n');

  console.log('');
  console.log(`SUMMARY: ${summary.passed}/${summary.cases} cases passed, ${failed} failed`);
  console.log(`summary json: ${path.relative(ROOT, summaryPath)}`);
  if (failed > 0) process.exit(1);
}

main().catch((error) => {
  console.error('[FATAL] ' + (error && error.stack ? error.stack : String(error)));
  process.exit(1);
});
