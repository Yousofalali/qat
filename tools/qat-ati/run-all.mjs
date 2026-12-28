import { execFileSync, spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const suites = ['test.mjs', 'test2.mjs', 'test3.mjs', 'test4.mjs', 'test5.mjs', 'test6.mjs', 'test7.mjs', 'test8.mjs', 'test9.mjs', 'test10.mjs', 'test11.mjs', 'test12.mjs', 'test13.mjs', 'attack-loop.mjs'];
const rows = [];
let total = 0;
let failures = 0;
let attacks = 0;
const repoRoot = path.resolve(ROOT, '..', '..');
const binName = process.platform === 'win32' ? 'qat-passport.exe' : 'qat-passport';
const passportCandidates = [
  process.env.QAT_PASSPORT_BIN,
  process.env.QAT_BIN ? path.join(path.dirname(process.env.QAT_BIN), binName) : null,
  path.join(repoRoot, 'target', 'debug', binName),
  path.join(repoRoot, 'target', 'release', binName),
].filter(Boolean);
let resolvedPassport = passportCandidates.find((candidate) => fs.existsSync(candidate));
if (!resolvedPassport) {
  const built = spawnSync('cargo', ['build', '-p', 'qat-passport', '--bin', 'qat-passport'], {
    cwd: repoRoot,
    stdio: 'inherit',
    timeout: 300000,
  });
  if (built.status !== 0) {
    console.error('qat-passport prerequisite build failed');
    process.exit(1);
  }
  resolvedPassport = passportCandidates.find((candidate) => fs.existsSync(candidate));
}
if (resolvedPassport) process.env.QAT_PASSPORT_BIN = resolvedPassport;
for (const f of suites) {
  let out = '';
  let code = 0;
  try {
    out = execFileSync('node', [f], { cwd: ROOT, encoding: 'utf8', timeout: 300000 });
  } catch (e) {
    code = e.status || 1;
    out = (e.stdout || '') + (e.stderr || '');
  }
  const m = out.match(/"assertions_passed":\s*(\d+)/);
  const passed = m ? Number(m[1]) : 0;
  const am = out.match(/"total_attacks":\s*(\d+)/);
  if (am) attacks += Number(am[1]);
  total += passed;
  if (code !== 0) failures++;
  rows.push({ suite: f.replace('.mjs', ''), passed, exit: code });
}
const report = {
  ship_report: 'QAT ATI',
  ts: new Date().toISOString(),
  suites: rows,
  total_assertions: total,
  adversarial_attacks: attacks,
  suites_failing: failures,
  pr: 'https://github.com/Yousofalali/qat/pull/102',
  verdict: failures === 0 ? 'ALL GREEN — first-party suites passed' : 'FAILED'
};
console.log(JSON.stringify(report, null, 2));
fs.writeFileSync(path.join(ROOT, 'SHIP_REPORT.json'), JSON.stringify(report, null, 2) + '\n');
if (failures > 0) process.exit(1);
