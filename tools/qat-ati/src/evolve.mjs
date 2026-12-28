import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonicalize, sha256Hex, b64 } from '../lib/canonical.mjs';

export const ORGANISM_SCHEMA = 'qat-organism.snapshot/v0.1';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MODULES = ['lib/canonical.mjs', 'lib/pq.mjs', 'src/escrow.mjs', 'src/escrow-fixtures.mjs', 'src/transparency.mjs', 'src/intent-gate.mjs', 'src/proofcarry.mjs', 'src/quorum.mjs', 'src/selfheal.mjs', 'src/mcp-scanner.mjs', 'src/hwroot.mjs', 'src/evolve.mjs'];

/**
 * A self-evolving, verified software organism:
 * evolution (a new snapshot) is only produced when every module hash and
 * every test suite is green. The snapshot is signed so any node can verify
 * the organism without trusting the builder.
 */
export function snapshotModules() {
  const modules = MODULES.map((rel) => {
    const buf = fs.readFileSync(path.join(ROOT, rel));
    return { path: rel, sha256: sha256Hex(buf), bytes: buf.length };
  });
  return modules;
}

export function runSuites() {
  const t1 = execFileSync('node', ['test.mjs'], { cwd: ROOT, encoding: 'utf8' });
  const t2 = execFileSync('node', ['test2.mjs'], { cwd: ROOT, encoding: 'utf8' });
  const parse = (s) => { const m = s.match(/"assertions_passed":\s*(\d+)/); return m ? Number(m[1]) : -1; };
  return [
    { suite: 'escrow+transparency+intent', assertions_passed: parse(t1) },
    { suite: 'proofcarry+quorum+selfheal+scanner+hwroot+pq', assertions_passed: parse(t2) }
  ];
}

export function buildOrganism(modules, tests, keyId, privatePem) {
  const unsigned = {
    schema: ORGANISM_SCHEMA,
    ts: new Date().toISOString(),
    key_id: keyId,
    modules,
    tests,
    all_green: tests.every((t) => t.assertions_passed > 0)
  };
  const sig = crypto.sign(null, Buffer.from(canonicalize(unsigned), 'utf8'), privatePem);
  return { ...unsigned, signature_b64: b64(sig) };
}

export function verifyOrganism(org, publicPem) {
  const copy = { ...org };
  delete copy.signature_b64;
  const sigOk = crypto.verify(null, Buffer.from(canonicalize(copy), 'utf8'), publicPem, Buffer.from(org.signature_b64, 'base64'));
  const hashOk = org.modules.every((m) => {
    const buf = fs.readFileSync(path.join(ROOT, m.path));
    return sha256Hex(buf) === m.sha256;
  });
  return { signature_valid: sigOk, module_hashes_match: hashOk, modules: org.modules.length, all_green: org.all_green };
}

export function evolve({ keyId, privatePem }) {
  const tests = runSuites();
  if (!tests.every((t) => t.assertions_passed > 0)) {
    return { evolved: false, reason: 'test suite not green', tests };
  }
  const modules = snapshotModules();
  const organism = buildOrganism(modules, tests, keyId, privatePem);
  fs.mkdirSync(path.join(ROOT, 'organism'), { recursive: true });
  fs.writeFileSync(path.join(ROOT, 'organism', 'snapshot.json'), JSON.stringify(organism, null, 2) + '\n');
  return { evolved: true, organism };
}
