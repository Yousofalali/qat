import { evaluateAssertion, ASSERTION_KINDS } from './assertions.mjs';
import { EvidenceError, EXIT } from './errors.mjs';

export const PARSERS = Object.freeze(['cargo-test', 'qat-proof-verify-json', 'qat-aegis-verify-json', 'json', 'none']);

function requireObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new EvidenceError(`${label}: expected a JSON object on stdout`, EXIT.INTEGRITY);
  }
  return value;
}

function requireBoolean(object, key, label) {
  if (typeof object[key] !== 'boolean') throw new EvidenceError(`${label}: stdout JSON field ${JSON.stringify(key)} must be a boolean`, EXIT.INTEGRITY);
  return object[key];
}

function requireString(object, key, label) {
  if (typeof object[key] !== 'string') throw new EvidenceError(`${label}: stdout JSON field ${JSON.stringify(key)} must be a string`, EXIT.INTEGRITY);
  return object[key];
}

function parseJsonStdout(stdout, label) {
  try {
    return JSON.parse(stdout.trim());
  } catch (error) {
    throw new EvidenceError(`${label}: stdout is not valid JSON (${error.message})`, EXIT.INTEGRITY);
  }
}

/** Parse cargo test's human output into counts + a few fixed invariants. */
export function parseCargoTest(stdout, { exitCode, expectedExit, label = 'cargo-test' }) {
  const regex = /^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [0-9.]+s\s*$/gm;
  const summaries = [...stdout.matchAll(regex)].map((match) => ({
    status: match[1],
    passed: Number(match[2]),
    failed: Number(match[3]),
    ignored: Number(match[4]),
    measured: Number(match[5]),
    filtered_out: Number(match[6]),
  }));
  if (summaries.length === 0) {
    throw new EvidenceError(`${label}: no "test result:" summary lines found in stdout`, EXIT.INTEGRITY);
  }
  const sum = (key) => summaries.reduce((total, item) => total + item[key], 0);
  const passed = sum('passed');
  const failed = sum('failed');
  const ignored = sum('ignored');
  const status = failed === 0 && summaries.every((item) => item.status === 'ok') ? 'ok' : 'failed';
  const result = {
    exitCode,
    status,
    tests_run: passed + failed + ignored,
    passed,
    failed,
    ignored,
    filtered_out: sum('filtered_out'),
    measured: sum('measured'),
    suites: summaries.length,
  };
  const assertions = [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: expectedExit }];
  if (expectedExit === 0) {
    assertions.push(
      { id: 'tests.no_failures', kind: 'equals', path: 'result.failed', value: 0 },
      { id: 'tests.status', kind: 'equals', path: 'result.status', value: 'ok' },
      { id: 'tests.ran', kind: 'gte', path: 'result.passed', value: 1 },
    );
  }
  return { result, assertions };
}

/** Parse `qat proof verify <path>` JSON output. */
export function parseProofVerify(stdout, { exitCode, expectedExit, label = 'qat-proof-verify-json' }) {
  const json = requireObject(parseJsonStdout(stdout, label), label);
  const ok = requireBoolean(json, 'ok', label);
  requireString(json, 'trust', label);
  requireString(json, 'head', label);
  requireString(json, 'ledger_public_key', label);
  if (!Number.isInteger(json.records) || json.records < 0) throw new EvidenceError(`${label}: stdout JSON field "records" must be a non-negative integer`, EXIT.INTEGRITY);
  const keyPinned = requireBoolean(json, 'key_pinned', label);
  const result = {
    exitCode,
    ok,
    trust: json.trust,
    records: json.records,
    head: json.head,
    ledgerPublicKey: json.ledger_public_key,
    keyPinned,
    pinnedPublicKey: json.pinned_public_key ?? null,
  };
  const assertions = [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: expectedExit }];
  if (expectedExit === 0) {
    assertions.push(
      { id: 'proof.ok', kind: 'equals', path: 'result.ok', value: true },
      { id: 'proof.records', kind: 'gte', path: 'result.records', value: 1 },
    );
  }
  return { result, assertions };
}

function detailFor(checks, id) {
  const check = checks.find((item) => item?.id === id);
  return typeof check?.detail === 'string' ? check.detail : '';
}

/** Parse `qat aegis verify --json <bundle>` output and extract the recomputed facts we cite. */
export function parseAegisVerify(stdout, { exitCode, expectedExit, label = 'qat-aegis-verify-json' }) {
  const json = requireObject(parseJsonStdout(stdout, label), label);
  requireString(json, 'schema', label);
  const valid = requireBoolean(json, 'valid', label);
  if (!Array.isArray(json.checks)) throw new EvidenceError(`${label}: stdout JSON field "checks" must be an array`, EXIT.INTEGRITY);
  if (!Array.isArray(json.issues)) throw new EvidenceError(`${label}: stdout JSON field "issues" must be an array`, EXIT.INTEGRITY);
  requireString(json, 'receipt_id', label);
  requireString(json, 'proof_head', label);
  const keyPinned = requireBoolean(json, 'key_pinned', label);
  const verificationMode = requireString(json, 'verification_mode', label);
  for (const item of json.checks) {
    if (!item || typeof item.id !== 'string' || typeof item.ok !== 'boolean') {
      throw new EvidenceError(`${label}: each check must have a string id and boolean ok`, EXIT.INTEGRITY);
    }
  }
  const passed = json.checks.filter((item) => item.ok).length;
  const failed = json.checks.length - passed;
  const proofDetail = detailFor(json.checks, 'proof');
  const proofMatch = /Sijill verifies: (\d+) record\(s\)/.exec(proofDetail);
  const effectDetail = detailFor(json.checks, 'effect-diff');
  const effectMatch = /^(\d+) effect\(s\) recomputed/.exec(effectDetail);
  const policyDetail = detailFor(json.checks, 'policy-verdict');
  const policyMatch = /^policy verdict recomputes: ([A-Za-z]+) (\[.*\])$/.exec(policyDetail);
  let policyReasons = null;
  if (policyMatch) {
    try {
      const parsed = JSON.parse(policyMatch[2]);
      if (Array.isArray(parsed)) policyReasons = parsed;
    } catch {
      policyReasons = null;
    }
  }
  const commitDetail = detailFor(json.checks, 'commit-consistency');
  const commitMatch = /^commit state ([A-Za-z]+) is consistent with outcome ([A-Za-z]+) \((\d+) written, (\d+) deleted\)$/.exec(commitDetail);
  const result = {
    exitCode,
    schema: json.schema,
    valid,
    verdict: valid ? 'VALID' : 'INVALID',
    receiptId: json.receipt_id,
    proofHead: json.proof_head,
    keyPinned,
    verificationMode,
    checkCount: json.checks.length,
    passed,
    failed,
    issues: json.issues.length,
    issueList: json.issues,
    proofRecords: proofMatch ? Number(proofMatch[1]) : null,
    effectsRecomputed: effectMatch ? Number(effectMatch[1]) : null,
    policyVerdict: policyMatch ? policyMatch[1] : null,
    policyReasons,
    outcome: commitMatch ? commitMatch[2] : null,
    commitState: commitMatch ? commitMatch[1] : null,
    written: commitMatch ? Number(commitMatch[3]) : null,
    deleted: commitMatch ? Number(commitMatch[4]) : null,
  };
  const assertions = [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: expectedExit }];
  if (expectedExit === 0) {
    assertions.push(
      { id: 'aegis.valid', kind: 'equals', path: 'result.valid', value: true },
      { id: 'aegis.verdict', kind: 'equals', path: 'result.verdict', value: 'VALID' },
      { id: 'aegis.no_failed_checks', kind: 'equals', path: 'result.failed', value: 0 },
      { id: 'aegis.no_issues', kind: 'equals', path: 'result.issues', value: 0 },
    );
  }
  return { result, assertions };
}

/**
 * Convert captured process output into a parsed result plus the receipt-level assertions.
 * `expectedExit` is authoritative from the reviewed checks manifest, never from the receipt.
 */
export function parseOutput({ parser, stdout, stderr, exitCode, expectedExit, label }) {
  const text = Buffer.isBuffer(stdout) ? stdout.toString('utf8') : String(stdout ?? '');
  switch (parser) {
    case 'cargo-test':
      return parseCargoTest(text, { exitCode, expectedExit, label });
    case 'qat-proof-verify-json':
      return parseProofVerify(text, { exitCode, expectedExit, label });
    case 'qat-aegis-verify-json':
      return parseAegisVerify(text, { exitCode, expectedExit, label });
    case 'json': {
      return { result: parseJsonStdout(text, label), assertions: [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: expectedExit }] };
    }
    case 'none':
      return { result: { exitCode }, assertions: [{ id: 'exit.expected', kind: 'equals', path: 'exitCode', value: expectedExit }] };
    default:
      throw new EvidenceError(`${label}: unknown parser ${JSON.stringify(parser)}`, EXIT.USAGE);
  }
}

/**
 * Recompute everything a receipt claims about one check from raw stdout/stderr + exit code + the reviewed
 * expected exit. Both the producer and the offline verifier call this exact function.
 */
export function deriveCheck({ check, stdout, stderr, exitCode, spawnError = null }) {
  const expectedExit = Number.isInteger(check?.expectedExit) ? check.expectedExit : 0;
  const label = check?.id ?? 'check';
  if (spawnError || exitCode === null || exitCode === undefined) {
    return {
      status: 'error',
      result: null,
      assertions: [],
      parseError: spawnError ? String(spawnError) : 'process did not produce an exit code',
      exitCode: null,
      expectedExit,
      verdict: { status: 'error', exit_matches_expected: false, failed_assertions: [] },
    };
  }
  let parsed;
  try {
    parsed = parseOutput({
      parser: check?.parser ?? 'none',
      stdout,
      stderr,
      exitCode,
      expectedExit,
      label,
    });
  } catch (error) {
    return {
      status: 'error',
      result: null,
      assertions: [],
      parseError: error.message,
      exitCode,
      expectedExit,
      verdict: { status: 'error', exit_matches_expected: exitCode === expectedExit, failed_assertions: [] },
    };
  }
  const context = { result: parsed.result, exitCode, expectedExit };
  const assertions = parsed.assertions.map((assertion) => {
    if (!ASSERTION_KINDS.includes(assertion.kind)) {
      throw new EvidenceError(`${label}: parser produced unknown assertion kind ${JSON.stringify(assertion.kind)}`, EXIT.USAGE);
    }
    const evaluated = evaluateAssertion(assertion, context);
    return { ...assertion, holds: evaluated.holds };
  });
  const failedAssertions = assertions.filter((item) => !item.holds).map((item) => item.id);
  const exitMatches = exitCode === expectedExit;
  const status = exitMatches && failedAssertions.length === 0 ? 'pass' : 'fail';
  return {
    status,
    result: parsed.result,
    assertions,
    parseError: null,
    exitCode,
    expectedExit,
    verdict: { status, exit_matches_expected: exitMatches, failed_assertions: failedAssertions },
  };
}
