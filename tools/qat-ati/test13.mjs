// QAT ZK passport end-to-end suite.
// Runs the real Rust CLI (`qat-passport`) and the real verifier-only WASM
// module. ESM/Node, no test framework.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  REPO_ROOT,
  SCHEMAS,
  keygen,
  issue,
  proveDisclosure,
  proveRange,
  provePresentation,
  verify,
  locatePassportBin,
  wasmPath,
  loadWasmVerifier,
} from './src/passport-zk.mjs';

let passed = 0;
let failed = 0;
function check(condition, message) {
  if (condition) passed++;
  else {
    failed++;
    console.error('FAIL:', message);
  }
}
function eq(actual, expected, message) {
  check(
    actual === expected,
    `${message} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`,
  );
}
function okFile(file, message) {
  check(fs.existsSync(file) && fs.statSync(file).size > 0, message);
}
function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}
function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
  return file;
}
function flipHex(text) {
  return (text.startsWith('0') ? '1' : '0') + text.slice(1);
}
function hasKey(value, key) {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some((item) => hasKey(item, key));
  return Object.prototype.hasOwnProperty.call(value, key) ||
    Object.values(value).some((item) => hasKey(item, key));
}
function assertValid(report, label) {
  eq(report.verdict, 'valid', `${label}: verdict valid (errors: ${JSON.stringify(report.errors)})`);
}
function assertInvalid(report, label) {
  eq(report.verdict, 'invalid', `${label}: verdict invalid`);
}
function throwsWith(fn, includes, label) {
  try {
    fn();
    check(false, `${label}: expected an error`);
  } catch (error) {
    check(
      String(error.message || error).includes(includes),
      `${label}: error contains "${includes}" (got: ${String(error.message || error).slice(0, 300)})`,
    );
  }
}

const T0 = 1800000000;
const VALID_NOW = T0 + 100;
const EXPIRED_NOW = T0 + 30 * 86400;
const PRIVATE_VALUE = '987654321';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qat-passport-test13-'));
try {
  // ------------------------------------------------------------------
  // 0. Build artefacts exist
  // ------------------------------------------------------------------
  const binPath = locatePassportBin();
  okFile(binPath, 'native qat-passport binary exists');
  okFile(wasmPath(), 'verifier-only WASM artifact exists');
  const htmlPath = path.join(REPO_ROOT, 'docs', 'passport-zk.html');
  okFile(htmlPath, 'offline browser verifier docs/passport-zk.html exists');
  const html = fs.readFileSync(htmlPath, 'utf8');
  check(html.includes('id="wasm-base64"'), 'browser page embeds the WASM module');
  check(html.includes('qat_passport_verify'), 'browser page drives qat_passport_verify');
  check(!html.includes('__WASM_BASE64__') && !html.includes('__SAMPLE_ZK_JSON__'), 'browser page has no unreplaced template tokens');
  check(!/https?:\/\//.test(html.replace(/https?:\/\/www\.w3\.org[^"' ]*/g, '')), 'browser page loads no external URLs');

  // ------------------------------------------------------------------
  // 1. Keys + issue
  // ------------------------------------------------------------------
  const seedPath = path.join(dir, 'issuer.hex');
  const publicPath = path.join(dir, 'issuer.pub');
  const kg = keygen({ seedOut: seedPath, publicOut: publicPath });
  check(/^[0-9a-f]{64}$/.test(kg.seed), 'keygen seed is 32-byte lowercase hex');
  check(/^[0-9a-f]{64}$/.test(kg.publicKey), 'keygen public key is 32-byte lowercase hex');
  eq(fs.readFileSync(seedPath, 'utf8').trim(), kg.seed, 'seed file matches keygen output');
  eq(fs.readFileSync(publicPath, 'utf8').trim(), kg.publicKey, 'public key file matches keygen output');
  const kgWrong = keygen();
  check(kgWrong.publicKey !== kg.publicKey, 'second keypair differs from first');

  const standardSpecPath = path.join(REPO_ROOT, 'crates', 'qat-passport', 'examples', 'spec.standard.json');
  const spec = readJson(standardSpecPath);
  const issued = issue({ spec, issuerKey: kg.seed, issuedAt: T0, outDir: path.join(dir, 'issue') });
  okFile(issued.passportPath, 'passport file written');
  okFile(issued.openingsPath, 'openings file written');
  eq(issued.passport.schema, SCHEMAS.passport, 'passport schema qat-passport/2');
  eq(issued.passport.version, 2, 'passport version 2');
  eq(issued.passport.issuer.public_key, kg.publicKey, 'passport carries issuer public key');
  eq(issued.passport.attributes.length, 3, 'standard passport has 3 attributes');
  eq(issued.openings.schema, SCHEMAS.openings, 'openings schema');
  eq(issued.openings.openings.length, 2, 'two numeric_private openings');
  eq(issued.openings.issuer_root, issued.passport.issuer_root, 'openings bind issuer_root');
  check(!JSON.stringify(issued.passport).includes('"blinding"'), 'passport never contains blinding');
  check(
    issued.passport.attributes
      .filter((attribute) => attribute.kind === 'numeric_private')
      .every((attribute) => !('value' in attribute) && !('blinding' in attribute)),
    'numeric_private passport attributes contain only commitment/bits/range metadata, never value or blinding',
  );
  eq(issued.passport.attributes.map((a) => a.path).join(','), 'clearance,jurisdiction,residency_years', 'passport attributes sorted by path');
  const openingByPath = Object.fromEntries(issued.openings.openings.map((o) => [o.path, o]));
  eq(openingByPath.clearance.value, 5, 'clearance opening value is 5');
  eq(openingByPath.clearance.blinding.length, 64, 'opening has 32-byte blinding hex');

  // ------------------------------------------------------------------
  // 2. Selective disclosure (NOT zero-knowledge), verified without passport
  // ------------------------------------------------------------------
  const publicDisclosurePath = path.join(dir, 'public-disclosure.json');
  proveDisclosure({
    passport: issued.passportPath,
    paths: ['jurisdiction'],
    out: publicDisclosurePath,
    nonce: 'test13-public-nonce',
  });
  const publicDisclosure = readJson(publicDisclosurePath);
  eq(publicDisclosure.schema, SCHEMAS.disclosure, 'public disclosure schema');
  eq(publicDisclosure.proof_path, 'jurisdiction', 'public disclosure proof_path');
  eq(publicDisclosure.reveals.length, 1, 'public disclosure has one reveal');
  eq(publicDisclosure.reveals[0].kind, 'public', 'public reveal kind');
  eq(publicDisclosure.reveals[0].value, 'JO', 'public reveal value is plaintext JO');
  check(!hasKey(publicDisclosure, 'attributes') && !hasKey(publicDisclosure, 'openings'), 'disclosure omits the full passport');

  // The passport file is not supplied to verify at all.
  let res = verify(publicDisclosurePath, {
    now: VALID_NOW,
    issuerPublicKey: kg.publicKey,
    expectedRoot: issued.passport.issuer_root,
    expectedNonce: 'test13-public-nonce',
  });
  eq(res.exitCode, 0, 'public disclosure verify exit 0');
  assertValid(res.report, 'public disclosure');
  eq(res.report.mode, 'disclosure', 'public disclosure mode');
  eq(res.report.issuer_signature_valid, true, 'public disclosure issuer_signature_valid');
  eq(res.report.merkle_inclusion_valid, true, 'public disclosure merkle_inclusion_valid');
  eq(res.report.zk_range_proof_valid, false, 'public disclosure zk_range_proof_valid false');
  eq(res.report.zero_knowledge, false, 'public disclosure zero_knowledge false');
  eq(res.report.disclosures_are_plaintext, true, 'public disclosure disclosures_are_plaintext true');
  eq(res.report.expired, false, 'public disclosure not expired');

  res = verify(publicDisclosure, { now: VALID_NOW, expectedNonce: 'wrong-nonce' });
  eq(res.exitCode, 1, 'wrong nonce exit 1');
  assertInvalid(res.report, 'wrong nonce');
  eq(res.report.checks.expected_nonce_matches, false, 'expected_nonce_matches false');

  for (const [name, mutate] of [
    ['value', (doc) => { doc.reveals[0].value = 'US'; }],
    ['sibling', (doc) => { doc.reveals[0].siblings[0].hash = flipHex(doc.reveals[0].siblings[0].hash); }],
    ['proof_path', (doc) => { doc.proof_path = 'clearance'; }],
    ['metadata expiry', (doc) => { doc.metadata.expires_at += 1; }],
    ['issuer key', (doc) => { doc.issuer = kgWrong.publicKey; }],
  ]) {
    const tampered = structuredClone(publicDisclosure);
    mutate(tampered);
    res = verify(tampered, { now: VALID_NOW });
    eq(res.exitCode, 1, `public disclosure tampered ${name} exit 1`);
    assertInvalid(res.report, `public disclosure tampered ${name}`);
  }

  res = verify(publicDisclosurePath, { now: VALID_NOW, issuerPublicKey: kgWrong.publicKey });
  eq(res.exitCode, 1, 'public disclosure wrong issuer pin exit 1');
  eq(res.report.checks.expected_issuer_matches, false, 'public disclosure expected_issuer_matches false');
  eq(res.report.issuer_signature_valid, true, 'proof signature itself still valid under real key');

  res = verify(publicDisclosurePath, { now: EXPIRED_NOW });
  eq(res.exitCode, 1, 'expired public disclosure exit 1');
  eq(res.report.expired, true, 'expired public disclosure expired true');
  eq(res.report.zero_knowledge, false, 'expired disclosure zero_knowledge false');

  // numeric_private disclosure reveals value + blinding (opening)
  const numericDisclosurePath = path.join(dir, 'numeric-disclosure.json');
  proveDisclosure({
    passport: issued.passport, // object form
    openings: issued.openings, // object form
    paths: ['clearance'],
    out: numericDisclosurePath,
    nonce: 'test13-opening-nonce',
  });
  const numericDisclosure = readJson(numericDisclosurePath);
  eq(numericDisclosure.reveals[0].kind, 'numeric_private', 'numeric disclosure kind');
  eq(numericDisclosure.reveals[0].value, 5, 'numeric disclosure reveals value 5');
  eq(numericDisclosure.reveals[0].blinding, openingByPath.clearance.blinding, 'numeric disclosure reveals blinding');
  res = verify(numericDisclosure, { now: VALID_NOW });
  eq(res.exitCode, 0, 'numeric disclosure verify exit 0');
  assertValid(res.report, 'numeric disclosure');
  eq(res.report.disclosures_are_plaintext, true, 'numeric disclosure is plaintext');
  eq(res.report.zero_knowledge, false, 'numeric disclosure is not zero-knowledge');
  const tamperedNumeric = structuredClone(numericDisclosure);
  tamperedNumeric.reveals[0].value = 6;
  assertInvalid(verify(tamperedNumeric, { now: VALID_NOW }).report, 'numeric disclosure tampered value');
  const tamperedBlind = structuredClone(numericDisclosure);
  tamperedBlind.reveals[0].blinding = flipHex(tamperedBlind.reveals[0].blinding);
  assertInvalid(verify(tamperedBlind, { now: VALID_NOW }).report, 'numeric disclosure tampered blinding');

  // ------------------------------------------------------------------
  // 3. Real Bulletproofs range proof
  // ------------------------------------------------------------------
  const rangePath = path.join(dir, 'range-clearance.json');
  proveRange({
    passport: issued.passportPath,
    openings: issued.openingsPath,
    path: 'clearance',
    min: 3,
    max: 10,
    out: rangePath,
  });
  const rangeProof = readJson(rangePath);
  eq(rangeProof.schema, SCHEMAS.range, 'range proof schema');
  eq(rangeProof.path, 'clearance', 'range proof path');
  eq(rangeProof.min, 3, 'range proof min');
  eq(rangeProof.max, 10, 'range proof max');
  eq(rangeProof.bits, 8, 'range proof bits');
  check(rangeProof.proof_lower.length > 0 && rangeProof.proof_upper.length > 0, 'range proof has lower and upper proof bytes');
  check(rangeProof.proof_lower !== rangeProof.proof_upper, 'lower and upper Bulletproofs are distinct');
  check(!hasKey(rangeProof, 'value'), 'range proof has no value key');
  check(!hasKey(rangeProof, 'blinding'), 'range proof has no blinding key');
  check(!hasKey(rangeProof, 'openings'), 'range proof has no openings');
  const rangeText = fs.readFileSync(rangePath, 'utf8');
  check(!rangeText.includes(openingByPath.clearance.blinding), 'range proof does not contain the blinding hex');
  check(!rangeText.includes('agent-demo-01'), 'range proof does not contain the subject label');

  res = verify(rangePath, {
    now: VALID_NOW,
    issuerPublicKey: kg.publicKey,
    expectedRoot: issued.passport.issuer_root,
  });
  eq(res.exitCode, 0, 'range proof verify exit 0');
  assertValid(res.report, 'range proof');
  eq(res.report.mode, 'zk_range', 'range proof mode');
  eq(res.report.issuer_signature_valid, true, 'range issuer_signature_valid');
  eq(res.report.merkle_inclusion_valid, true, 'range merkle_inclusion_valid');
  eq(res.report.zk_range_proof_valid, true, 'range zk_range_proof_valid');
  eq(res.report.zero_knowledge, true, 'range zero_knowledge true');
  eq(res.report.disclosures_are_plaintext, false, 'range disclosures_are_plaintext false');
  eq(res.report.expired, false, 'range not expired');
  eq(res.report.range_proofs.length, 1, 'range report has one item');
  eq(res.report.range_proofs[0].proof_lower_valid, true, 'range report lower valid');
  eq(res.report.range_proofs[0].proof_upper_valid, true, 'range report upper valid');

  const rangeTampers = [
    ['proof_lower', (doc) => { doc.proof_lower = flipHex(doc.proof_lower); }],
    ['proof_upper', (doc) => { doc.proof_upper = flipHex(doc.proof_upper); }],
    ['commitment', (doc) => { doc.commitment = flipHex(doc.commitment); }],
    ['path', (doc) => { doc.path = 'residency_years'; }],
    ['min', (doc) => { doc.min = 4; }],
    ['max', (doc) => { doc.max = 11; }],
    ['bits', (doc) => { doc.bits = 16; }],
    ['siblings', (doc) => { doc.siblings[0].hash = flipHex(doc.siblings[0].hash); }],
    ['truncated proof', (doc) => { doc.proof_lower = '00'; }],
  ];
  for (const [name, mutate] of rangeTampers) {
    const tampered = structuredClone(rangeProof);
    mutate(tampered);
    res = verify(tampered, { now: VALID_NOW });
    eq(res.exitCode, 1, `range tamper ${name} exit 1`);
    assertInvalid(res.report, `range tamper ${name}`);
    eq(res.report.zk_range_proof_valid, false, `range tamper ${name} zk_range_proof_valid false`);
    eq(res.report.zero_knowledge, false, `range tamper ${name} zero_knowledge false`);
  }
  const tamperedSibling = structuredClone(rangeProof);
  tamperedSibling.siblings[0].hash = flipHex(tamperedSibling.siblings[0].hash);
  const siblingReport = verify(tamperedSibling, { now: VALID_NOW }).report;
  eq(siblingReport.merkle_inclusion_valid, false, 'tampered sibling flips merkle_inclusion_valid');
  eq(siblingReport.range_proofs[0].proof_lower_valid, true, 'tampered sibling leaves Bulletproofs valid');
  eq(siblingReport.range_proofs[0].proof_upper_valid, true, 'tampered sibling leaves upper Bulletproofs valid');

  for (const [name, mutate] of [
    ['expires_at header', (doc) => { doc.expires_at += 1; }],
    ['metadata expiry', (doc) => { doc.metadata.expires_at += 1; }],
  ]) {
    const tampered = structuredClone(rangeProof);
    mutate(tampered);
    res = verify(tampered, { now: VALID_NOW });
    eq(res.exitCode, 1, `range header tamper ${name} exit 1`);
    assertInvalid(res.report, `range header tamper ${name}`);
    eq(res.report.zero_knowledge, false, `range header tamper ${name} zero_knowledge false`);
  }

  res = verify(rangePath, { now: VALID_NOW, issuerPublicKey: kgWrong.publicKey });
  eq(res.exitCode, 1, 'range wrong issuer key exit 1');
  eq(res.report.checks.expected_issuer_matches, false, 'range wrong issuer key pin false');
  eq(res.report.issuer_signature_valid, true, 'range signature still valid under real key');
  res = verify(rangePath, { now: VALID_NOW, expectedRoot: '00'.repeat(32) });
  eq(res.exitCode, 1, 'range wrong root pin exit 1');
  eq(res.report.checks.expected_root_matches, false, 'range wrong root pin false');

  res = verify(rangePath, { now: EXPIRED_NOW });
  eq(res.exitCode, 1, 'expired range proof exit 1');
  eq(res.report.expired, true, 'expired range proof expired true');
  assertInvalid(res.report, 'expired range proof');
  eq(res.report.zero_knowledge, false, 'expired range proof zero_knowledge false');
  eq(res.report.issuer_signature_valid, true, 'expired range proof signature still valid');
  eq(res.report.zk_range_proof_valid, true, 'expired range proof Bulletproofs still valid');

  // satisfaction failure: value 5 outside requested 6..10
  const unsatisfiedOut = path.join(dir, 'unsatisfied.json');
  throwsWith(
    () => proveRange({
      passport: issued.passportPath,
      openings: issued.openingsPath,
      path: 'clearance',
      min: 6,
      max: 10,
      out: unsatisfiedOut,
    }),
    'does not satisfy predicate',
    'value outside predicate fails prove',
  );
  check(!fs.existsSync(unsatisfiedOut), 'unsatisfied prove writes no proof file');
  throwsWith(
    () => proveRange({
      passport: issued.passportPath,
      openings: issued.openingsPath,
      path: 'clearance',
      min: 2,
      max: 10,
      out: path.join(dir, 'outside-window.json'),
    }),
    'outside issuer-allowed range',
    'bounds outside issuer-allowed window fail prove',
  );

  // ------------------------------------------------------------------
  // 4. Boundaries: min and max pass; outside values fail
  // ------------------------------------------------------------------
  const boundarySpec = {
    expires_in_days: 5,
    attributes: [
      { path: 'low', kind: 'numeric_private', value: 100, bits: 8, range: { min: 100, max: 110 } },
      { path: 'high', kind: 'numeric_private', value: 110, bits: 8, range: { min: 100, max: 110 } },
      { path: 'below', kind: 'numeric_private', value: 99, bits: 8, range: { min: 100, max: 110 } },
      { path: 'above', kind: 'numeric_private', value: 111, bits: 8, range: { min: 100, max: 110 } },
    ],
  };
  const boundary = issue({ spec: boundarySpec, issuerKey: kg.seed, issuedAt: T0, outDir: path.join(dir, 'boundary') });
  eq(boundary.openings.openings.length, 4, 'boundary passport has four openings');
  for (const [attrPath, expectedLower, expectedUpper] of [['low', 100, 110], ['high', 100, 110]]) {
    const out = path.join(dir, `boundary-${attrPath}.json`);
    proveRange({ passport: boundary.passport, openings: boundary.openings, path: attrPath, min: 100, max: 110, out });
    res = verify(out, { now: VALID_NOW });
    eq(res.exitCode, 0, `boundary ${attrPath} at range edge verifies`);
    eq(res.report.zero_knowledge, true, `boundary ${attrPath} is zero-knowledge`);
  }
  const subsetOut = path.join(dir, 'boundary-subset.json');
  proveRange({ passport: boundary.passport, openings: boundary.openings, path: 'low', min: 100, max: 105, out: subsetOut });
  eq(verify(subsetOut, { now: VALID_NOW }).exitCode, 0, 'subset predicate inside allowed window verifies');
  for (const attrPath of ['below', 'above']) {
    throwsWith(
      () => proveRange({ passport: boundary.passport, openings: boundary.openings, path: attrPath, min: 100, max: 110, out: path.join(dir, `fail-${attrPath}.json`) }),
      'does not satisfy predicate',
      `out-of-range witness ${attrPath} refuses to prove`,
    );
  }

  // ------------------------------------------------------------------
  // 5. Privacy scan with a distinctive 9-digit value, subject and sibling claim
  // ------------------------------------------------------------------
  const privacySpec = {
    subject: 'secret-subject-label',
    expires_in_days: 30,
    attributes: [
      { path: 'risk_score', kind: 'numeric_private', value: 987654321, bits: 32, range: { min: 900000000, max: 999999999 } },
      { path: 'other_claim', kind: 'public', value: 'do-not-leak-this' },
    ],
  };
  const privacy = issue({ spec: privacySpec, issuerKey: kg.seed, issuedAt: T0, outDir: path.join(dir, 'privacy') });
  const privacyRangePath = path.join(dir, 'privacy-range.json');
  proveRange({ passport: privacy.passport, openings: privacy.openings, path: 'risk_score', min: 900000000, max: 999999999, out: privacyRangePath });
  const privacyText = fs.readFileSync(privacyRangePath, 'utf8');
  const privacyBlinding = privacy.openings.openings[0].blinding;
  check(!privacyText.includes(PRIVATE_VALUE), 'serialized range proof does not contain the decimal private value');
  check(!privacyText.includes(privacyBlinding), 'serialized range proof does not contain the blinding hex');
  check(!privacyText.includes('secret-subject-label'), 'serialized range proof does not contain the subject label');
  check(!privacyText.includes('other_claim') && !privacyText.includes('do-not-leak-this'), 'serialized range proof hides other claim paths and values');
  check(!hasKey(readJson(privacyRangePath), 'value') && !hasKey(readJson(privacyRangePath), 'blinding'), 'privacy JSON has no value/blinding keys anywhere');
  res = verify(privacyRangePath, { now: VALID_NOW });
  eq(res.exitCode, 0, 'privacy range proof verifies');
  eq(res.report.zero_knowledge, true, 'privacy range proof is zero-knowledge');
  eq(res.report.zk_range_proof_valid, true, 'privacy range Bulletproofs valid');

  // ------------------------------------------------------------------
  // 6. Combined presentations
  // ------------------------------------------------------------------
  const combinedRequest = readJson(path.join(REPO_ROOT, 'crates', 'qat-passport', 'examples', 'request.combined.json'));
  const mixedPath = path.join(dir, 'presentation-mixed.json');
  provePresentation({ passport: issued.passport, openings: issued.openings, request: combinedRequest, out: mixedPath, nonce: 'test13-mixed-nonce' });
  const mixed = readJson(mixedPath);
  eq(mixed.schema, SCHEMAS.presentation, 'mixed presentation schema');
  eq(mixed.disclosures.length, 1, 'mixed presentation one disclosure');
  eq(mixed.range_proofs.length, 2, 'mixed presentation two range proofs');
  const mixedText = fs.readFileSync(mixedPath, 'utf8');
  check(!mixedText.includes(openingByPath.clearance.blinding) && !mixedText.includes(openingByPath.residency_years.blinding), 'mixed presentation leaks no numeric blindings');
  check(!hasKey(mixed, 'blinding'), 'mixed presentation has no blinding key (public disclosure only)');
  res = verify(mixedPath, { now: VALID_NOW, expectedNonce: 'test13-mixed-nonce' });
  eq(res.exitCode, 0, 'mixed presentation verify exit 0');
  assertValid(res.report, 'mixed presentation');
  eq(res.report.mode, 'presentation', 'mixed presentation mode');
  eq(res.report.zk_range_proof_valid, true, 'mixed presentation range proofs valid');
  eq(res.report.zero_knowledge, false, 'mixed presentation zero_knowledge false');
  eq(res.report.disclosures_are_plaintext, true, 'mixed presentation plaintext true');
  eq(res.report.range_count, 2, 'mixed presentation range_count');
  eq(res.report.disclosure_count, 1, 'mixed presentation disclosure_count');
  const tamperedMixed = structuredClone(mixed);
  tamperedMixed.range_proofs[1].proof_upper = flipHex(tamperedMixed.range_proofs[1].proof_upper);
  res = verify(tamperedMixed, { now: VALID_NOW });
  eq(res.exitCode, 1, 'tampered mixed range exit 1');
  eq(res.report.zk_range_proof_valid, false, 'tampered mixed range invalid');
  eq(res.report.disclosures_are_plaintext, true, 'tampered mixed still reports plaintext disclosure');

  const zkRequest = readJson(path.join(REPO_ROOT, 'crates', 'qat-passport', 'examples', 'request.zk-only.json'));
  const zkPresentationPath = path.join(dir, 'presentation-zk-only.json');
  provePresentation({ passport: issued.passport, openings: issued.openings, request: zkRequest, out: zkPresentationPath, nonce: 'test13-zk-only-nonce' });
  const zkPresentation = readJson(zkPresentationPath);
  eq(zkPresentation.disclosures.length, 0, 'zk-only presentation has no disclosures');
  eq(zkPresentation.range_proofs.length, 2, 'zk-only presentation two ranges');
  res = verify(zkPresentationPath, { now: VALID_NOW, expectedNonce: 'test13-zk-only-nonce' });
  eq(res.exitCode, 0, 'zk-only presentation verify exit 0');
  assertValid(res.report, 'zk-only presentation');
  eq(res.report.zero_knowledge, true, 'zk-only presentation zero_knowledge true');
  eq(res.report.disclosures_are_plaintext, false, 'zk-only presentation plaintext false');
  eq(res.report.zk_range_proof_valid, true, 'zk-only presentation ranges valid');

  // ------------------------------------------------------------------
  // 7. Cross-passport replay and cross-attribute binding
  // ------------------------------------------------------------------
  const secondIssue = issue({ spec, issuerKey: kg.seed, issuedAt: T0 + 1, outDir: path.join(dir, 'second-issue') });
  check(secondIssue.passport.issuer_root !== issued.passport.issuer_root, 'second passport has a different root');
  const secondHeaderPath = path.join(dir, 'second-header.json');
  proveDisclosure({ passport: secondIssue.passport, paths: ['jurisdiction'], out: secondHeaderPath, nonce: 'second-header' });
  const secondHeaderDisc = readJson(secondHeaderPath);
  const replayed = structuredClone(rangeProof);
  for (const field of ['issuer', 'issuer_root', 'signature', 'expires_at']) replayed[field] = secondHeaderDisc[field];
  replayed.metadata = structuredClone(secondHeaderDisc.metadata);
  replayed.metadata_proof = structuredClone(secondHeaderDisc.metadata_proof);
  res = verify(replayed, { now: VALID_NOW });
  eq(res.exitCode, 1, 'cross-passport replay exit 1');
  assertInvalid(res.report, 'cross-passport replay');
  eq(res.report.issuer_signature_valid, true, 'replayed header signature is valid for its own root');
  eq(res.report.merkle_inclusion_valid, false, 'replayed commitment leaf is not in second passport tree');
  eq(res.report.zk_range_proof_valid, false, 'replayed cross-passport range proof invalid');
  eq(res.report.zero_knowledge, false, 'replayed cross-passport zero_knowledge false');

  // ------------------------------------------------------------------
  // 8. Verifier-only WASM parity with the native CLI
  // ------------------------------------------------------------------
  const wasm = await loadWasmVerifier();
  check(wasm.bytes > 0, 'WASM module loaded');
  check(/^[0-9a-f]{64}$/.test(wasm.sha256), 'WASM SHA-256 computed');
  check(html.includes(wasm.sha256), 'browser page embeds WASM whose SHA-256 matches the artifact');
  check(html.includes(String(wasm.bytes)), 'browser page records the WASM byte size');
  const parityCases = [
    ['valid range', rangeProof, { now: VALID_NOW, issuerPublicKey: kg.publicKey, expectedRoot: issued.passport.issuer_root }],
    ['tampered upper', (() => { const t = structuredClone(rangeProof); t.proof_upper = flipHex(t.proof_upper); return t; })(), { now: VALID_NOW }],
    ['expired range', rangeProof, { now: EXPIRED_NOW }],
    ['mixed presentation', mixed, { now: VALID_NOW, expectedNonce: 'test13-mixed-nonce' }],
    ['zk-only presentation', zkPresentation, { now: VALID_NOW }],
    ['numeric disclosure', numericDisclosure, { now: VALID_NOW }],
    ['replayed range', replayed, { now: VALID_NOW }],
  ];
  for (const [label, doc, opts] of parityCases) {
    const native = verify(doc, opts);
    const inWasm = wasm.verify(doc, opts);
    check(
      JSON.stringify(native.report) === JSON.stringify(inWasm),
      `WASM report equals native report for ${label}`,
    );
  }
  eq(wasm.verify(rangeProof, { now: VALID_NOW }).verdict, 'valid', 'WASM validates real Bulletproofs');
  eq(wasm.verify(rangeProof, { now: VALID_NOW }).zero_knowledge, true, 'WASM reports zero_knowledge true for pure range');
  eq(wasm.verify(mixed, { now: VALID_NOW }).zero_knowledge, false, 'WASM reports zero_knowledge false for disclosure mix');

  // Committed browser samples still verify in both engines.
  const sampleDir = path.join(REPO_ROOT, 'docs', 'wasm');
  for (const [file, expectedZk, expectedPlaintext] of [
    ['passport-sample-zk.json', true, false],
    ['passport-sample-mixed.json', false, true],
    ['passport-sample-disclosure.json', false, true],
    ['passport-sample-range.json', true, false],
  ]) {
    const samplePath = path.join(sampleDir, file);
    res = verify(samplePath, { now: 1798500000 });
    eq(res.exitCode, 0, `committed sample ${file} verifies natively`);
    eq(res.report.zero_knowledge, expectedZk, `committed sample ${file} zero_knowledge`);
    eq(res.report.disclosures_are_plaintext, expectedPlaintext, `committed sample ${file} disclosures_are_plaintext`);
    const wasmReport = wasm.verify(samplePath, { now: 1798500000 });
    eq(wasmReport.verdict, 'valid', `committed sample ${file} verifies in WASM`);
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log(JSON.stringify({
  suite: 'qat-passport-zk',
  assertions_passed: passed,
  assertions_failed: failed,
  wasm_bytes: fs.existsSync(wasmPath()) ? fs.statSync(wasmPath()).size : 0,
}, null, 2));
if (failed > 0) process.exit(1);
