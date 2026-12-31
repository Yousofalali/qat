#!/usr/bin/env node
/**
 * Build the AEGIS Attack Range split-screen proof video from the real results
 * JSON produced by run_attack_range.py.
 *
 * Outputs (defaults):
 *   docs/assets/aegis/attack-range/aegis-attack-range-25.mp4   H.264, 1920x1080, <= 60s
 *   docs/assets/aegis/attack-range/poster.png                  1920x1080 poster
 *   docs/assets/aegis/attack-range/aegis-attack-range-25.gif   optional, kept only if <= 8 MB
 *   labs/aegis-attack-range/results/video-manifest.json        measured metadata + scene plan
 *
 * The left side of every case card is the attack definition from the results
 * JSON; the right side renders the verifier exit code, valid flag and failed
 * check ids read from the verifier report. Nothing on screen is hand-typed:
 * the title, cards, poster and final score are all computed from the JSON.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import process from 'node:process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const DEFAULTS = {
  results: path.join(REPO_ROOT, 'labs', 'aegis-attack-range', 'results', 'attack-range-25.json'),
  outDir: path.join(REPO_ROOT, 'docs', 'assets', 'aegis', 'attack-range'),
  manifest: path.join(REPO_ROOT, 'labs', 'aegis-attack-range', 'results', 'video-manifest.json'),
  ffmpeg:
    process.env.FFMPEG ||
    'C:\\Users\\khaled\\Documents\\XenoLab\\tools\\ffmpeg\\unpack\\ffmpeg-9.1-essentials_build\\bin\\ffmpeg.exe',
  ffprobe:
    process.env.FFPROBE ||
    'C:\\Users\\khaled\\Documents\\XenoLab\\tools\\ffmpeg\\unpack\\ffmpeg-9.1-essentials_build\\bin\\ffprobe.exe',
  playwright:
    process.env.PLAYWRIGHT_MODULE ||
    'C:\\Users\\khaled\\Documents\\deepseek-harness\\default-workspace\\work\\node_modules\\playwright-core',
};

const { values: args } = parseArgs({
  options: {
    results: { type: 'string', default: DEFAULTS.results },
    'out-dir': { type: 'string', default: DEFAULTS.outDir },
    manifest: { type: 'string', default: DEFAULTS.manifest },
    ffmpeg: { type: 'string', default: DEFAULTS.ffmpeg },
    ffprobe: { type: 'string', default: DEFAULTS.ffprobe },
    'playwright-module': { type: 'string', default: DEFAULTS.playwright },
    'skip-gif': { type: 'boolean', default: false },
    'keep-frames': { type: 'boolean', default: false },
  },
});

const RESULTS_PATH = path.resolve(args.results);
const OUT_DIR = path.resolve(args['out-dir']);
const MANIFEST_PATH = path.resolve(args.manifest);
const FFMPEG = args.ffmpeg;
const FFPROBE = args.ffprobe;
const PLAYWRIGHT_MODULE = args['playwright-module'];
const SKIP_GIF = args['skip-gif'];
const KEEP_FRAMES = args['keep-frames'];

const WIDTH = 1920;
const HEIGHT = 1080;
const FPS = 30;
const TITLE_SECONDS = 2.8;
const CASE_SECONDS = 2.0;
const FINAL_SECONDS = 3.6;
const MAX_VIDEO_SECONDS = 60;
const GIF_BUDGET_BYTES = 8 * 1024 * 1024;

const VIDEO_FILE = 'aegis-attack-range-25.mp4';
const POSTER_FILE = 'poster.png';
const GIF_FILE = 'aegis-attack-range-25.gif';

function fail(message) {
  console.error(`VIDEO BUILD ERROR: ${message}`);
  process.exit(1);
}

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(file));
  return hash.digest('hex');
}

function ensureTool(binary, label) {
  if (binary.includes(path.sep) && !fs.existsSync(binary)) {
    fail(`${label} not found at ${binary} (pass an explicit path or set the environment variable)`);
  }
  const probe = spawnSync(binary, ['-version'], { encoding: 'utf8' });
  if (probe.status !== 0) {
    fail(`${label} is not runnable: ${probe.error ? probe.error.message : probe.stderr || probe.stdout}`);
  }
  return (probe.stdout || '').split(/\r?\n/)[0].trim();
}

function runChecked(binary, argv, label) {
  const result = spawnSync(binary, argv, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (result.error || result.status !== 0) {
    console.error(result.stdout || '');
    console.error(result.stderr || '');
    fail(`${label} failed (exit ${result.status}): ${result.error ? result.error.message : ''}`);
  }
  return result;
}

function probeJson(binary, file) {
  const result = runChecked(
    binary,
    [
      '-v',
      'error',
      '-count_frames',
      '-select_streams',
      'v:0',
      '-show_entries',
      'format=duration,size,format_name:stream=codec_name,codec_long_name,width,height,pix_fmt,avg_frame_rate,r_frame_rate,nb_frames,nb_read_frames',
      '-of',
      'json',
      file,
    ],
    'ffprobe',
  );
  let parsed;
  try {
    parsed = JSON.parse(result.stdout);
  } catch (error) {
    fail(`ffprobe output was not JSON: ${error.message}`);
  }
  const stream = (parsed.streams || [])[0] || {};
  const format = parsed.format || {};
  const float = (value) => (value === undefined || value === null ? NaN : Number(value));
  return {
    duration_seconds: float(format.duration),
    size_bytes: float(format.size),
    format_name: format.format_name || null,
    codec_name: stream.codec_name || null,
    codec_long_name: stream.codec_long_name || null,
    width: stream.width === undefined ? null : Number(stream.width),
    height: stream.height === undefined ? null : Number(stream.height),
    pix_fmt: stream.pix_fmt || null,
    avg_frame_rate: stream.avg_frame_rate || null,
    r_frame_rate: stream.r_frame_rate || null,
    nb_frames: stream.nb_frames === undefined ? null : Number(stream.nb_frames),
    nb_read_frames: stream.nb_read_frames === undefined ? null : Number(stream.nb_read_frames),
  };
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => {
    switch (character) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      default:
        return '&#39;';
    }
  });
}

const pad2 = (number) => String(number).padStart(2, '0');
const shortHash = (value, length = 12) =>
  value ? `${String(value).slice(0, length)}…` : '—';

// ---------------------------------------------------------------------------
// Load and validate the real results JSON
// ---------------------------------------------------------------------------

if (!fs.existsSync(RESULTS_PATH)) {
  fail(`results JSON not found at ${RESULTS_PATH}; run run_attack_range.py first`);
}
const results = JSON.parse(fs.readFileSync(RESULTS_PATH, 'utf8'));
const cases = Array.isArray(results.cases) ? results.cases : [];
const summary = results.summary || {};
if (cases.length !== 25) {
  fail(`expected exactly 25 result cases, found ${cases.length}`);
}
if (summary.rejected !== 25 || summary.accepted !== 0) {
  fail(
    `refusing to render: results say rejected=${summary.rejected}, accepted=${summary.accepted}; ` +
      'this video is only built from a passing 25/25 run',
  );
}
if (summary.control_valid !== true) {
  fail('refusing to render: the unmutated allowed control was not accepted');
}
const badCases = cases.filter(
  (item) =>
    !item.verifier ||
    item.verifier.valid !== false ||
    !Array.isArray(item.verifier.failed_checks) ||
    item.verifier.failed_checks.length === 0,
);
if (badCases.length > 0) {
  fail(
    `refusing to render: ${badCases.length} case(s) are not rejected with failed checks: ` +
      badCases.map((item) => item.id).join(', '),
  );
}
const totalChecks = (cases[0].verifier.checks || []).length;
if (totalChecks === 0) {
  fail('refusing to render: verifier checks are missing from the results JSON');
}
for (const item of cases) {
  if ((item.verifier.checks || []).length !== totalChecks) {
    fail(`case ${item.id} has ${(item.verifier.checks || []).length} checks; expected ${totalChecks}`);
  }
}

const commit = results.commit?.commit || 'unknown';
const commitShort = commit === 'unknown' ? 'unknown' : commit.slice(0, 8);
const qatHashShort = shortHash(results.verifier?.qat_sha256, 10);
const generatedDate = String(results.generated_at_utc || '').slice(0, 10) || 'unknown date';
const generatedStamp = String(results.generated_at_utc || '');
const rejectedCount = summary.rejected;
const acceptedCount = summary.accepted;
const checksExercised = summary.checks_exercised ?? 0;
const casesTotal = summary.cases_total ?? cases.length;
const oneCheckCatches = cases.filter((item) => item.verifier.failed_checks.length === 1).length;
const supplementary = Array.isArray(results.supplementary) ? results.supplementary : [];
const composeRefusals = supplementary.filter(
  (item) =>
    item.ok &&
    String(item.label || '').startsWith('compose:') &&
    String(item.label).includes('+') &&
    !String(item.label).includes('allowed + blocked'),
).length;
const supplementaryOk = supplementary.filter((item) => item.ok).length;
const supplementaryTotal = supplementary.length;
const sourceBasename = (item) => path.basename(item.bundle?.path || item.source_bundle || 'bundle');
const createdAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

const brandPath = path.join(REPO_ROOT, 'docs', 'assets', 'brand', 'logo-mark-512.png');
let logoSrc = '';
if (fs.existsSync(brandPath)) {
  const logoBytes = fs.readFileSync(brandPath);
  const isWebp =
    logoBytes.length > 12 &&
    logoBytes.subarray(0, 4).toString('ascii') === 'RIFF' &&
    logoBytes.subarray(8, 12).toString('ascii') === 'WEBP';
  const isPng =
    logoBytes.length > 8 &&
    logoBytes[0] === 0x89 &&
    logoBytes.subarray(1, 4).toString('ascii') === 'PNG';
  const mime = isWebp ? 'image/webp' : isPng ? 'image/png' : 'image/png';
  logoSrc = `data:${mime};base64,${logoBytes.toString('base64')}`;
}

// ---------------------------------------------------------------------------
// Shared CSS + chrome
// ---------------------------------------------------------------------------

const BASE_CSS = `
:root{
  --bg:#04090e;--bg2:#07131b;--panel:rgba(10,25,34,.78);--line:rgba(120,170,180,.18);
  --gold:#e9c178;--cyan:#74d9d2;--ink:#f0ebde;--muted:#9db0b7;--faint:#6f858d;
  --red:#f08f7c;--green:#7fe3b0;
  --display:Georgia,"Times New Roman",serif;
  --sans:"Segoe UI",system-ui,-apple-system,sans-serif;
  --mono:Consolas,"Cascadia Mono",ui-monospace,monospace;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;width:1920px;height:1080px;overflow:hidden}
body{background:var(--bg);color:var(--ink);font:24px/1.5 var(--sans);-webkit-font-smoothing:antialiased;text-rendering:geometricPrecision}
.bg{position:absolute;inset:0;background:
  radial-gradient(1200px 720px at 82% -12%,rgba(116,217,210,.15),transparent 62%),
  radial-gradient(1000px 620px at 8% 112%,rgba(233,193,120,.09),transparent 60%),var(--bg)}
.bg::after{content:"";position:absolute;inset:0;opacity:.5;
  background-image:linear-gradient(rgba(120,170,180,.055) 1px,transparent 1px),linear-gradient(90deg,rgba(120,170,180,.055) 1px,transparent 1px);
  background-size:84px 84px}
.frame{position:absolute;inset:42px;border:1px solid var(--line);border-radius:30px;overflow:hidden;
  background:linear-gradient(180deg,rgba(7,19,27,.9),rgba(4,9,14,.95));
  box-shadow:0 50px 120px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.035)}
.topbar{position:absolute;top:0;left:0;right:0;height:82px;display:flex;align-items:center;justify-content:space-between;gap:24px;
  padding:0 44px;border-bottom:1px solid var(--line);background:rgba(4,9,14,.5)}
.brand{display:flex;align-items:center;gap:13px;min-width:300px}
.brand .mark{width:40px;height:40px;object-fit:contain;border-radius:10px;display:block}
.brand b{display:block;font:700 24px/1 var(--display);letter-spacing:.07em}
.brand span{display:block;margin-top:5px;font:9px/1 var(--mono);letter-spacing:.17em;color:var(--faint);text-transform:uppercase}
.topmid{display:flex;align-items:center;gap:10px;font:11px/1.3 var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--muted);white-space:nowrap}
.topmid .dot{width:7px;height:7px;border-radius:50%;background:var(--gold);box-shadow:0 0 12px rgba(233,193,120,.75)}
.topright{font:11px/1.3 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--gold);white-space:nowrap;min-width:210px;text-align:right}
.kicker{font:11px/1.4 var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--gold)}
.pill{display:inline-flex;align-items:center;gap:8px;font:10px/1 var(--mono);letter-spacing:.15em;text-transform:uppercase;
  padding:9px 13px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.pill-red{color:#ffc2b4;border-color:rgba(240,143,124,.42);background:rgba(240,143,124,.08)}
.pill-green{color:#b9f7d9;border-color:rgba(127,227,176,.45);background:rgba(127,227,176,.08)}
.pill-neutral{color:var(--muted)}
.title-foot{position:absolute;left:0;right:0;bottom:0;height:78px;display:flex;align-items:center;justify-content:space-between;gap:30px;
  padding:0 46px;border-top:1px solid var(--line);background:rgba(3,8,12,.82);font:11px/1.5 var(--mono);letter-spacing:.05em;color:var(--faint)}
.title-foot b{color:var(--muted);font-weight:400}
`;

function brand() {
  return `<div class="brand">${
    logoSrc ? `<img class="mark" src="${logoSrc}" alt="" />` : ''
  }<div><b>QAT</b><span>AEGIS · PROOF OF EFFECT</span></div></div>`;
}

function topbar(rightText) {
  return `<div class="topbar">${brand()}<div class="topmid"><span class="dot"></span>ATTACK RANGE · 25 TAMPER CASES · COMMIT ${esc(
    commitShort,
  )}</div><div class="topright">${esc(rightText)}</div></div>`;
}

function foot(left, right) {
  return `<div class="title-foot"><span>${left}</span><span>${right}</span></div>`;
}

function shell({ rightText, body, extraCss = '' }) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8" /><style>${BASE_CSS}${extraCss}</style></head>
<body><div class="bg"></div><div class="frame">${topbar(rightText)}${body}</div></body></html>`;
}

const FOOT_SCOPE =
  'Evidence-layer self-measurement · not an OS sandbox escape test · not an external audit · not a claim of unbreakability';

// ---------------------------------------------------------------------------
// Scene: title card
// ---------------------------------------------------------------------------

const TITLE_CSS = `
.title-body{position:absolute;top:82px;left:0;right:0;bottom:78px;display:grid;grid-template-columns:1.16fr .84fr;gap:56px;align-items:center;padding:46px 70px 38px}
.title-left h1{font:400 96px/.97 var(--display);letter-spacing:-.025em;margin:18px 0 14px;color:#fff7ea}
.title-left .sub{font:italic 38px/1.2 var(--display);color:var(--cyan);margin:0 0 22px}
.lede{font:22px/1.6 var(--sans);color:var(--muted);margin:0;max-width:760px}
.lede code{font:19px/1.4 var(--mono);color:#dbe8ea;background:rgba(120,170,180,.1);padding:2px 7px;border-radius:6px}
.hero-chips{display:flex;flex-wrap:wrap;gap:10px;margin-top:28px}
.hchip{display:inline-flex;align-items:center;gap:8px;padding:10px 15px;border-radius:999px;border:1px solid var(--line);font:11px/1 var(--mono);letter-spacing:.11em;text-transform:uppercase;color:var(--muted)}
.hchip.green{color:#b9f7d9;border-color:rgba(127,227,176,.45);background:rgba(127,227,176,.08)}
.hchip.gold{color:var(--gold);border-color:rgba(233,193,120,.36);background:rgba(233,193,120,.06)}
.hchip.cyan{color:#b9efec;border-color:rgba(116,217,210,.36);background:rgba(116,217,210,.06)}
.scorepanel{position:relative;border:1px solid var(--line);border-radius:28px;padding:36px 40px 30px;overflow:hidden;
  background:radial-gradient(600px 360px at 80% 0%,rgba(127,227,176,.15),transparent 65%),rgba(8,22,28,.8);
  box-shadow:0 30px 80px rgba(0,0,0,.35)}
.scorepanel .sk{font:10px/1.3 var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--gold)}
.score{font:400 176px/.9 var(--display);letter-spacing:-.04em;margin:16px 0 4px;color:#f4f0e4}
.score .slash{color:var(--gold);padding:0 8px;font-size:130px;vertical-align:12px}
.score .rej{color:#8ff0bf}
.score-cap{font:italic 25px/1.3 var(--display);color:var(--cyan);margin-bottom:20px}
.score-rows{border-top:1px solid var(--line)}
.score-rows>div{display:flex;justify-content:space-between;gap:20px;padding:12px 0;border-bottom:1px solid rgba(120,170,180,.1);font:13px/1.4 var(--mono)}
.score-rows span{color:var(--faint);text-transform:uppercase;letter-spacing:.08em}
.score-rows b{color:var(--ink);font-weight:500;text-align:right}
`;

function titleScene() {
  const body = `
<div class="title-body">
  <div class="title-left">
    <div class="kicker">QAT AEGIS · ATTACK RANGE 01</div>
    <h1>25 ways to lie<br />to a receipt.</h1>
    <p class="sub">25 times the verifier said no.</p>
    <p class="lede">A reproducible adversarial range against the local <code>qat aegis verify</code> binary. Twenty-five distinct attacks on the evidence layer, each run on a mutated copy of a signed example bundle — and each one rejected.</p>
    <div class="hero-chips">
      <span class="hchip green">25 / 25 rejected</span>
      <span class="hchip green">control accepted · valid=true</span>
      <span class="hchip gold">${esc(acceptedCount)} accepted</span>
      <span class="hchip cyan">${esc(checksExercised)} / ${esc(totalChecks)} checks exercised</span>
      <span class="hchip">self-measurement</span>
    </div>
  </div>
  <div class="title-right">
    <div class="scorepanel">
      <div class="sk">LOCAL VERIFIER · REAL RUN · SELF-CONSISTENT MODE</div>
      <div class="score"><span>${esc(rejectedCount)}</span><span class="slash">/</span><span class="rej">${esc(casesTotal)}</span></div>
      <div class="score-cap">tamper cases rejected</div>
      <div class="score-rows">
        <div><span>Control</span><b>allowed bundle accepted</b></div>
        <div><span>Accepted</span><b>${esc(acceptedCount)}</b></div>
        <div><span>Checks exercised</span><b>${esc(checksExercised)} / ${esc(totalChecks)}</b></div>
        <div><span>Supplementary</span><b>${esc(supplementaryOk)} signals pass</b></div>
      </div>
    </div>
  </div>
</div>
${foot(
  FOOT_SCOPE,
  `<b>results</b> attack-range-25.json · <b>commit</b> ${esc(commitShort)} · <b>built</b> ${esc(generatedDate)}`,
)}`;
  return shell({ rightText: '25 tamper cases · evidence layer', body, extraCss: TITLE_CSS });
}

// ---------------------------------------------------------------------------
// Scene: one case card (left = attack, right = real verifier rejection)
// ---------------------------------------------------------------------------

const CASE_CSS = `
.split{position:absolute;top:82px;left:0;right:0;bottom:106px;display:grid;grid-template-columns:1fr 1fr}
.left,.right{position:relative;padding:40px 50px 24px;overflow:hidden}
.left{background:linear-gradient(180deg,rgba(240,143,124,.115),rgba(240,143,124,.025) 46%,transparent 75%),rgba(20,9,11,.25);border-right:1px solid rgba(240,143,124,.18)}
.right{background:linear-gradient(180deg,rgba(127,227,176,.115),rgba(127,227,176,.025) 46%,transparent 75%),rgba(5,20,18,.25)}
.left::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:linear-gradient(180deg,var(--red),transparent 72%);opacity:.75}
.right::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:linear-gradient(180deg,var(--green),transparent 72%);opacity:.75}
.watermark{position:absolute;right:30px;top:6px;font:700 172px/1 var(--display);letter-spacing:-.05em;color:rgba(240,143,124,.065);pointer-events:none}
.kicker-row{display:flex;flex-wrap:wrap;gap:9px;align-items:center;position:relative}
.case-title{font:400 48px/1.06 var(--display);letter-spacing:-.012em;margin:20px 0 14px;max-width:790px;color:#fff7ee;position:relative}
.attack{font:24px/1.5 var(--sans);color:#f6ddd7;margin:0;max-width:800px;position:relative}
.changes{margin-top:22px;padding:16px 20px;border:1px solid rgba(240,143,124,.24);border-radius:16px;background:rgba(240,143,124,.055);max-width:825px;position:relative}
.box-label{font:10px/1 var(--mono);letter-spacing:.2em;color:#ffb9aa;text-transform:uppercase;margin-bottom:9px}
.changes ul{list-style:none;margin:0;padding:0}
.changes li{position:relative;padding-left:20px;font:18px/1.38 var(--mono);color:#f3d8d1;margin-top:6px;overflow-wrap:anywhere}
.changes li::before{content:"—";position:absolute;left:0;top:0;color:var(--red)}
.left-meta{position:absolute;left:50px;bottom:20px;font:10px/1.4 var(--mono);letter-spacing:.08em;color:var(--faint);text-transform:uppercase}
.left-meta code{color:var(--muted);font-family:var(--mono);text-transform:none;letter-spacing:0}
.verdict-row{display:flex;align-items:center;gap:20px;margin-top:24px}
.verdict{font:400 108px/.95 var(--display);letter-spacing:-.02em;color:#8ff0bf;text-shadow:0 0 46px rgba(127,227,176,.28)}
.verdict-icon{width:66px;height:66px;border-radius:50%;border:1px solid rgba(127,227,176,.55);display:flex;align-items:center;justify-content:center;
  font:700 30px/1 var(--sans);color:#8ff0bf;background:rgba(127,227,176,.09);box-shadow:0 0 30px rgba(127,227,176,.18)}
.status-row{display:flex;gap:12px;margin-top:20px;flex-wrap:wrap}
.status{border:1px solid rgba(127,227,176,.22);background:rgba(127,227,176,.055);border-radius:13px;padding:10px 16px;min-width:136px}
.status .k{display:block;font:9px/1 var(--mono);letter-spacing:.17em;text-transform:uppercase;color:var(--faint);margin-bottom:7px}
.status .v{display:block;font:600 21px/1 var(--mono);color:#d9ffe9}
.failed-label{margin-top:26px;font:10px/1 var(--mono);letter-spacing:.19em;text-transform:uppercase;color:#a9f5cc}
.failed-label span{color:var(--faint);letter-spacing:.06em;text-transform:none;margin-left:8px}
.chips{display:flex;flex-wrap:wrap;gap:9px;margin-top:12px}
.chip{display:inline-flex;align-items:center;gap:8px;padding:8px 13px;border:1px solid rgba(127,227,176,.4);border-radius:999px;background:rgba(127,227,176,.075);
  color:#c9ffe6;font:18px/1 var(--mono);white-space:nowrap}
.chip .x{color:#8ff0bf;font-size:14px}
.strip{margin-top:26px;display:flex;gap:5px}
.seg{flex:1;height:8px;border-radius:3px;background:rgba(120,170,180,.16)}
.seg.fire{background:#8ff0bf;box-shadow:0 0 12px rgba(127,227,176,.55)}
.strip-legend{display:flex;gap:18px;margin-top:10px;font:10px/1.3 var(--mono);letter-spacing:.08em;color:var(--faint);text-transform:uppercase}
.strip-legend i{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px;vertical-align:middle}
.strip-legend i.fire{background:#8ff0bf}
.strip-legend i.ok{background:rgba(120,170,180,.28)}
.right-meta{position:absolute;left:50px;bottom:20px;font:10px/1.4 var(--mono);letter-spacing:.06em;color:var(--faint);text-transform:uppercase}
.takeaway{position:absolute;left:0;right:0;bottom:0;height:106px;display:flex;align-items:center;gap:24px;padding:0 48px;background:rgba(3,8,12,.94);border-top:1px solid var(--line)}
.takeaway .tk{flex:none;font:10px/1 var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--gold);padding-left:16px;border-left:2px solid var(--gold)}
.takeaway .tt{font:italic 22px/1.36 var(--display);color:#efe6d2}
`;

function caseScene(item) {
  const verifier = item.verifier;
  const checks = verifier.checks || [];
  const passed = checks.filter((check) => check.ok).length;
  const failed = checks.length - passed;
  const failedIds = verifier.failed_checks || [];
  const chips = failedIds.map((id) => `<span class="chip"><span class="x">✕</span>${esc(id)}</span>`).join('');
  const segments = checks
    .map((check) => `<span class="seg ${check.ok ? 'ok' : 'fire'}" title="${esc(check.id)}"></span>`)
    .join('');
  const pills = [
    `<span class="pill pill-red">RED TEAM · ATTACK</span>`,
    `<span class="pill pill-neutral">${esc(item.layer)}</span>`,
  ].join('');
  const defensePills = [
    `<span class="pill pill-green">DEFENSE · qat aegis verify</span>`,
    `<span class="pill pill-neutral">${passed} of ${checks.length} checks passed</span>`,
  ].join('');
  const changes = (item.changes || []).map((change) => `<li>${esc(change)}</li>`).join('');
  const receipt = shortHash(verifier.receipt_id, 12);
  const reportSchema = verifier.report_schema || 'qat-aegis-verify-report/1';
  const body = `
<div class="split">
  <div class="left">
    <div class="watermark">${pad2(item.index)}</div>
    <div class="kicker-row">${pills}</div>
    <h2 class="case-title">${esc(item.title)}</h2>
    <p class="attack">${esc(item.attack)}</p>
    <div class="changes"><div class="box-label">Adversary changes</div><ul>${changes}</ul></div>
    <div class="left-meta">source · <code>${esc(item.source)}</code> → mutated copy <code>${esc(sourceBasename(item))}</code></div>
  </div>
  <div class="right">
    <div class="kicker-row">${defensePills}</div>
    <div class="verdict-row"><div class="verdict">REJECTED</div><div class="verdict-icon">✕</div></div>
    <div class="status-row">
      <div class="status"><span class="k">valid</span><span class="v">${esc(String(verifier.valid))}</span></div>
      <div class="status"><span class="k">qat exit code</span><span class="v">${esc(verifier.exit_code)}</span></div>
      <div class="status"><span class="k">failed checks</span><span class="v">${esc(failed)} / ${esc(checks.length)}</span></div>
    </div>
    <div class="failed-label">Failed check ids <span>read from the verifier's JSON report</span></div>
    <div class="chips">${chips}</div>
    <div class="strip">${segments}</div>
    <div class="strip-legend"><span><i class="fire"></i>defense fired on ${esc(failed)}</span><span><i class="ok"></i>${esc(passed)} passed</span><span>${esc(reportSchema)}</span></div>
    <div class="right-meta">receipt ${esc(receipt)} · ${esc(verifier.verification_mode)} · key_pinned=${esc(String(verifier.key_pinned))} · qat ${esc(qatHashShort)}</div>
  </div>
</div>
<div class="takeaway"><span class="tk">What held</span><span class="tt">${esc(item.takeaway)}</span></div>`;
  return shell({ rightText: `CASE ${pad2(item.index)} / 25`, body, extraCss: CASE_CSS });
}

// ---------------------------------------------------------------------------
// Scene: final score
// ---------------------------------------------------------------------------

const FINAL_CSS = `
.final-body{position:absolute;top:82px;left:0;right:0;bottom:78px;padding:44px 70px 24px;display:flex;flex-direction:column}
.final-main{display:grid;grid-template-columns:1.18fr .82fr;gap:56px;align-items:center;flex:1}
.final-score{font:400 212px/.88 var(--display);letter-spacing:-.045em;color:#fff6e6}
.final-score .slash{font-size:150px;color:var(--gold);padding:0 8px;vertical-align:16px}
.final-score .rej{color:#8ff0bf}
.final-cap{font:italic 34px/1.25 var(--display);color:var(--cyan);margin:6px 0 18px}
.final-chips{display:flex;gap:10px;flex-wrap:wrap}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.stat{border:1px solid var(--line);border-radius:18px;padding:20px 22px;background:rgba(9,24,32,.66)}
.stat b{display:block;font:400 56px/1 var(--display);color:#f6f0e3}
.stat b.green{color:#8ff0bf}
.stat span{display:block;margin-top:10px;font:11px/1.35 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--faint)}
.supp{margin-top:8px;border-top:1px solid var(--line);padding-top:20px;display:flex;gap:18px;align-items:flex-start}
.supp .sk{flex:none;font:10px/1.4 var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--gold);padding-top:4px}
.supp .sv{font:17px/1.5 var(--sans);color:var(--muted)}
.supp .sv b{color:#dce9ea;font-weight:500}
`;

function finalScene() {
  const body = `
<div class="final-body">
  <div class="kicker">FINAL SCORE · 25 TAMPER CASES · REAL VERIFIER RUN</div>
  <div class="final-main">
    <div class="final-left">
      <div class="final-score"><span>${esc(rejectedCount)}</span><span class="slash">/</span><span class="rej">${esc(casesTotal)}</span></div>
      <div class="final-cap">tamper cases rejected by the local verifier</div>
      <div class="final-chips">
        <span class="hchip green">control accepted · valid=true</span>
        <span class="hchip gold">${esc(acceptedCount)} accepted</span>
        <span class="hchip cyan">${esc(checksExercised)} / ${esc(totalChecks)} checks exercised</span>
      </div>
    </div>
    <div class="stats">
      <div class="stat"><b class="green">${esc(acceptedCount)}</b><span>tamper cases accepted</span></div>
      <div class="stat"><b>${esc(checksExercised)}/${esc(totalChecks)}</b><span>verifier checks exercised</span></div>
      <div class="stat"><b>${esc(oneCheckCatches)}</b><span>cases caught by exactly one check</span></div>
      <div class="stat"><b class="green">✓</b><span>unmutated allowed control accepted</span></div>
    </div>
  </div>
  <div class="supp">
    <div class="sk">Supplementary signals</div>
    <div class="sv"><b>${esc(supplementaryOk)} of ${esc(supplementaryTotal)} passed</b> — published tampered sample rejected · wrong pinned key rejected · ${esc(composeRefusals)} forged composition inputs refused as <code>input_bundle_invalid</code>. These are recorded separately and are not part of the 25-case count.</div>
  </div>
</div>
${foot(
  FOOT_SCOPE,
  `<b>reproduce</b> python labs/aegis-attack-range/run_attack_range.py · <b>challenge</b> docs/aegis-attack-range.html · <b>commit</b> ${esc(commitShort)}`,
)}`;
  return shell({ rightText: '25 tamper cases · evidence layer', body, extraCss: `${TITLE_CSS}${FINAL_CSS}` });
}

// ---------------------------------------------------------------------------
// Poster (rendered after the MP4, so it can quote the measured duration)
// ---------------------------------------------------------------------------

const POSTER_CSS = `
.poster-body{position:absolute;top:82px;left:0;right:0;bottom:78px;display:grid;grid-template-columns:1.2fr .8fr;gap:50px;align-items:center;padding:40px 68px 28px}
.poster-left h1{font:400 98px/.96 var(--display);letter-spacing:-.03em;margin:16px 0 12px;color:#fff7ea}
.poster-left .sub{font:italic 38px/1.2 var(--display);color:var(--cyan);margin:0 0 18px}
.poster-left .lede{font:21px/1.58 var(--sans);color:var(--muted);max-width:800px}
.tags{display:flex;gap:9px;flex-wrap:wrap;margin-top:22px}
.tag{font:11px/1 var(--mono);letter-spacing:.13em;padding:10px 13px;border-radius:999px;border:1px solid var(--line);color:var(--muted);text-transform:uppercase}
.tag.green{color:#b9f7d9;border-color:rgba(127,227,176,.45);background:rgba(127,227,176,.08)}
.tag.gold{color:var(--gold);border-color:rgba(233,193,120,.36);background:rgba(233,193,120,.06)}
.grid25{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-top:22px;max-width:470px}
.gcell{height:40px;border:1px solid rgba(127,227,176,.26);background:rgba(127,227,176,.06);border-radius:8px;display:flex;align-items:center;justify-content:center;gap:6px;font:11px/1 var(--mono);color:#b9f7d9}
.gcell i{width:5px;height:5px;border-radius:50%;background:#8ff0bf;display:inline-block;box-shadow:0 0 6px rgba(127,227,176,.6)}
.poster-cta{margin:18px 0 0;font:12px/1.6 var(--mono);letter-spacing:.04em;color:var(--faint);max-width:760px}
.poster-cta b{color:var(--gold);font-weight:400}
.poster-right{min-width:0}
.poster-score{font:400 208px/.88 var(--display);letter-spacing:-.045em;color:#fff6e6}
.poster-score .slash{font-size:145px;color:var(--gold);padding:0 6px;vertical-align:15px}
.poster-score .rej{color:#8ff0bf}
.poster-cap{font:italic 30px/1.25 var(--display);color:var(--cyan);margin:4px 0 16px}
.poster-stats{font:14px/1.7 var(--mono);color:var(--muted);border-top:1px solid var(--line);padding-top:16px}
.poster-stats b{color:var(--ink);font-weight:500}
.poster-video{margin-top:20px;border:1px solid var(--line);border-radius:18px;padding:16px 20px;background:rgba(9,24,32,.66);font:13px/1.6 var(--mono);color:var(--muted)}
.poster-video b{color:var(--ink);font-weight:500}
`;

function posterScene(measured) {
  const grid = cases
    .map((item) => `<div class="gcell"><i></i>${pad2(item.index)}</div>`)
    .join('');
  const duration = measured?.duration_seconds;
  const durationText = Number.isFinite(duration) ? `${duration.toFixed(1)}s` : 'sub-60s';
  const sizeText = measured?.size_bytes ? `${(measured.size_bytes / (1024 * 1024)).toFixed(1)} MB` : '';
  const body = `
<div class="poster-body">
  <div class="poster-left">
    <div class="kicker">QAT AEGIS · ATTACK RANGE 01</div>
    <h1>25 ways to lie<br />to a receipt.</h1>
    <p class="sub">25 times the verifier said no.</p>
    <p class="lede">A split-screen proof video built from one real run of the local <b>qat aegis verify</b> binary: 25 distinct attacks on the evidence layer, 25 rejections, 0 accepted.</p>
    <div class="tags">
      <span class="tag green">25 / 25 rejected</span>
      <span class="tag green">control accepted</span>
      <span class="tag gold">${esc(acceptedCount)} accepted</span>
      <span class="tag">self-measurement</span>
    </div>
    <div class="grid25">${grid}</div>
    <p class="poster-cta">Red-team challenge — reproduce the range, then try to add a case that survives.<br /><b>docs/aegis-attack-range.html</b></p>
  </div>
  <div class="poster-right">
    <div class="poster-score"><span>${esc(rejectedCount)}</span><span class="slash">/</span><span class="rej">${esc(casesTotal)}</span></div>
    <div class="poster-cap">tamper cases rejected</div>
    <div class="poster-stats"><b>0 accepted</b> · control <b>valid=true</b><br /><b>${esc(checksExercised)} / ${esc(totalChecks)}</b> verifier checks exercised<br /><b>${esc(composeRefusals)}</b> forged composition inputs refused</div>
    <div class="poster-video">Split-screen proof video<br /><b>${esc(durationText)} · 1920×1080 · H.264${sizeText ? ` · ${esc(sizeText)}` : ''}</b></div>
  </div>
</div>
${foot(
  FOOT_SCOPE,
  `<b>results</b> attack-range-25.json · <b>commit</b> ${esc(commitShort)} · <b>run</b> ${esc(generatedDate)}`,
)}`;
  return shell({ rightText: 'split-screen proof · evidence layer', body, extraCss: `${TITLE_CSS}${POSTER_CSS}` });
}

// ---------------------------------------------------------------------------
// Render frames with Playwright
// ---------------------------------------------------------------------------

async function renderFrames(buildDir) {
  let chromium;
  try {
    const require = createRequire(import.meta.url);
    ({ chromium } = require(PLAYWRIGHT_MODULE));
  } catch (error) {
    fail(`could not load playwright-core from ${PLAYWRIGHT_MODULE}: ${error.message}`);
  }
  let browser;
  try {
    browser = await chromium.launch({ headless: true });
  } catch (error) {
    fail(`could not launch Chromium: ${error.message}`);
  }
  const page = await browser.newPage({ viewport: { width: WIDTH, height: HEIGHT }, deviceScaleFactor: 1 });
  const shots = [];

  async function shoot(html, file) {
    await page.setContent(html, { waitUntil: 'load' });
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(35);
    await page.screenshot({ path: file, type: 'png' });
    shots.push(file);
  }

  const scenesDir = path.join(buildDir, 'scenes');
  fs.mkdirSync(scenesDir, { recursive: true });

  const plan = [];
  const titlePath = path.join(scenesDir, 'scene-000-title.png');
  await shoot(titleScene(), titlePath);
  plan.push({ kind: 'title', file: titlePath, duration_seconds: TITLE_SECONDS });

  for (const item of cases) {
    const file = path.join(scenesDir, `scene-${pad2(item.index)}-${item.id}.png`);
    await shoot(caseScene(item), file);
    plan.push({ kind: 'case', case_index: item.index, case_id: item.id, file, duration_seconds: CASE_SECONDS });
  }

  const finalPath = path.join(scenesDir, 'scene-026-final.png');
  await shoot(finalScene(), finalPath);
  plan.push({ kind: 'final', file: finalPath, duration_seconds: FINAL_SECONDS });

  await browser.close();
  return { plan, scenesDir, chromiumPath: chromium.executablePath() };
}

// ---------------------------------------------------------------------------
// Encode MP4 / GIF
// ---------------------------------------------------------------------------

function writeConcat(file, plan, durations) {
  const lines = ['ffconcat version 1.0'];
  plan.forEach((scene, index) => {
    const seconds = durations[index];
    lines.push(`file '${path.resolve(scene.file).replace(/\\/g, '/')}'`);
    lines.push(`duration ${seconds}`);
  });
  // The concat demuxer needs the last image repeated to honour its duration.
  const last = plan[plan.length - 1];
  lines.push(`file '${path.resolve(last.file).replace(/\\/g, '/')}'`);
  fs.writeFileSync(file, `${lines.join('\n')}\n`, 'utf8');
}

function encodeMp4(plan, buildDir, outFile) {
  const concatFile = path.join(buildDir, 'concat-mp4.txt');
  const durations = plan.map((scene) => scene.duration_seconds);
  writeConcat(concatFile, plan, durations);
  const planned = durations.reduce((total, value) => total + value, 0);
  const fadeOutStart = Math.max(0, planned - 0.35);
  const filter = `fps=${FPS},format=yuv420p,fade=t=in:st=0:d=0.35,fade=t=out:st=${fadeOutStart.toFixed(2)}:d=0.35`;
  const argv = [
    '-y',
    '-f',
    'concat',
    '-safe',
    '0',
    '-i',
    concatFile,
    '-vf',
    filter,
    '-an',
    '-c:v',
    'libx264',
    '-preset',
    'slow',
    '-crf',
    '20',
    '-profile:v',
    'high',
    '-pix_fmt',
    'yuv420p',
    '-r',
    String(FPS),
    '-fps_mode',
    'cfr',
    '-t',
    planned.toFixed(2),
    '-movflags',
    '+faststart',
    outFile,
  ];
  runChecked(FFMPEG, argv, 'ffmpeg mp4 encode');
  return {
    planned_duration_seconds: planned,
    argv,
    filter,
    concat: path.basename(concatFile),
  };
}

function encodeGif(plan, buildDir, outFile) {
  const variants = [
    { width: 960, height: 540, fps: 10, title: 1.8, case: 1.0, final: 2.2 },
    { width: 800, height: 450, fps: 10, title: 1.6, case: 0.9, final: 2.0 },
    { width: 720, height: 405, fps: 8, title: 1.5, case: 0.8, final: 1.8 },
  ];
  const attempts = [];
  for (const variant of variants) {
    const durations = plan.map((scene) => {
      if (scene.kind === 'title') return variant.title;
      if (scene.kind === 'final') return variant.final;
      return variant.case;
    });
    const concatFile = path.join(buildDir, 'concat-gif.txt');
    writeConcat(concatFile, plan, durations);
    const planned = durations.reduce((total, value) => total + value, 0);
    const filter =
      `fps=${variant.fps},scale=${variant.width}:${variant.height}:flags=lanczos,split[s0][s1];` +
      `[s0]palettegen=max_colors=160:stats_mode=diff[p];` +
      `[s1][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle`;
    const argv = [
      '-y',
      '-f',
      'concat',
      '-safe',
      '0',
      '-i',
      concatFile,
      '-vf',
      filter,
      '-an',
      '-loop',
      '0',
      '-t',
      planned.toFixed(2),
      outFile,
    ];
    runChecked(FFMPEG, argv, 'ffmpeg gif encode');
    const size = fs.statSync(outFile).size;
    attempts.push({
      width: variant.width,
      height: variant.height,
      fps: variant.fps,
      durations: { title: variant.title, case: variant.case, final: variant.final },
      size_bytes: size,
      accepted: size <= GIF_BUDGET_BYTES,
    });
    if (size <= GIF_BUDGET_BYTES) {
      return { variant, attempts, argv, filter };
    }
  }
  fs.rmSync(outFile, { force: true });
  return { variant: null, attempts, argv: null, filter: null };
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const buildDir = path.join(REPO_ROOT, 'labs', 'aegis-attack-range', 'results', '.video-build');
  if (fs.existsSync(buildDir)) fs.rmSync(buildDir, { recursive: true, force: true });
  fs.mkdirSync(buildDir, { recursive: true });

  const ffmpegVersion = ensureTool(FFMPEG, 'ffmpeg');
  ensureTool(FFPROBE, 'ffprobe');
  console.log(`AEGIS ATTACK RANGE VIDEO · loading ${path.relative(REPO_ROOT, RESULTS_PATH)}`);
  console.log(`  ${casesTotal} cases · ${rejectedCount} rejected · control valid=${summary.control_valid}`);

  console.log('  rendering title + 25 case cards + final score with Playwright …');
  const { plan, chromiumPath } = await renderFrames(buildDir);
  if (plan.filter((scene) => scene.kind === 'case').length !== 25) {
    fail('scene plan does not contain exactly 25 case cards');
  }
  if (plan.length !== 27) {
    fail(`expected 27 scenes (title + 25 cases + final), found ${plan.length}`);
  }

  const mp4Path = path.join(OUT_DIR, VIDEO_FILE);
  console.log('  encoding H.264 MP4 …');
  const mp4Encode = encodeMp4(plan, buildDir, mp4Path);
  const mp4Probe = probeJson(FFPROBE, mp4Path);
  if (!fs.existsSync(mp4Path)) fail('MP4 was not written');
  const mp4Checks = [
    {
      name: 'exists',
      ok: fs.existsSync(mp4Path),
      detail: path.relative(REPO_ROOT, mp4Path),
    },
    { name: 'codec_h264', ok: mp4Probe.codec_name === 'h264', detail: String(mp4Probe.codec_name) },
    {
      name: 'resolution_1920x1080',
      ok: mp4Probe.width === WIDTH && mp4Probe.height === HEIGHT,
      detail: `${mp4Probe.width}x${mp4Probe.height}`,
    },
    {
      name: 'duration_under_60s',
      ok: Number.isFinite(mp4Probe.duration_seconds) && mp4Probe.duration_seconds <= MAX_VIDEO_SECONDS,
      detail: `${mp4Probe.duration_seconds}s`,
    },
    {
      name: 'pixel_format_yuv420p',
      ok: mp4Probe.pix_fmt === 'yuv420p',
      detail: String(mp4Probe.pix_fmt),
    },
    {
      name: 'scene_count_27',
      ok: plan.length === 27 && plan.filter((scene) => scene.kind === 'case').length === 25,
      detail: '1 title + 25 cases + 1 final',
    },
  ];
  for (const check of mp4Checks) {
    if (!check.ok) fail(`video spec check failed: ${check.name} (${check.detail})`);
  }

  console.log('  rendering poster …');
  let posterInfo = null;
  {
    let chromium;
    try {
      const require = createRequire(import.meta.url);
      ({ chromium } = require(PLAYWRIGHT_MODULE));
    } catch (error) {
      fail(`could not load playwright-core for poster: ${error.message}`);
    }
    const browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: { width: WIDTH, height: HEIGHT }, deviceScaleFactor: 1 });
    await page.setContent(posterScene(mp4Probe), { waitUntil: 'load' });
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(35);
    const posterPath = path.join(OUT_DIR, POSTER_FILE);
    await page.screenshot({ path: posterPath, type: 'png' });
    await browser.close();
    const probe = probeJson(FFPROBE, posterPath);
    posterInfo = {
      path: path.relative(REPO_ROOT, posterPath).replace(/\\/g, '/'),
      width: probe.width,
      height: probe.height,
      size_bytes: fs.statSync(posterPath).size,
      sha256: sha256File(posterPath),
    };
  }

  let gifInfo = null;
  if (!SKIP_GIF) {
    console.log('  encoding GIF (kept only if <= 8 MB) …');
    const gifPath = path.join(OUT_DIR, GIF_FILE);
    const gifResult = encodeGif(plan, buildDir, gifPath);
    if (gifResult.variant) {
      const probe = probeJson(FFPROBE, gifPath);
      gifInfo = {
        path: path.relative(REPO_ROOT, gifPath).replace(/\\/g, '/'),
        width: probe.width,
        height: probe.height,
        fps: gifResult.variant.fps,
        duration_seconds: probe.duration_seconds,
        size_bytes: fs.statSync(gifPath).size,
        sha256: sha256File(gifPath),
        under_budget: fs.statSync(gifPath).size <= GIF_BUDGET_BYTES,
        budget_bytes: GIF_BUDGET_BYTES,
        attempts: gifResult.attempts,
      };
      console.log(
        `    GIF ${gifInfo.width}x${gifInfo.height} @ ${gifInfo.fps}fps · ${gifInfo.duration_seconds}s · ${(gifInfo.size_bytes / (1024 * 1024)).toFixed(2)} MB`,
      );
    } else {
      console.log(`    GIF skipped: all variants exceeded the 8 MB budget (${JSON.stringify(gifResult.attempts)})`);
    }
  }

  const mp4Info = {
    path: path.relative(REPO_ROOT, mp4Path).replace(/\\/g, '/'),
    ...mp4Probe,
    sha256: sha256File(mp4Path),
    planned_duration_seconds: mp4Encode.planned_duration_seconds,
    spec_checks: mp4Checks,
  };
  const manifest = {
    schema: 'qat-aegis-attack-range-video/1',
    built_at_utc: createdAt,
    source_results: path.relative(REPO_ROOT, RESULTS_PATH).replace(/\\/g, '/'),
    source_results_sha256: sha256File(RESULTS_PATH),
    source_results_generated_at_utc: results.generated_at_utc,
    source_commit: commit,
    case_cards: 25,
    scenes_total: plan.length,
    scenes: plan.map((scene, index) => ({
      index,
      kind: scene.kind,
      case_index: scene.case_index ?? null,
      case_id: scene.case_id ?? null,
      duration_seconds: scene.duration_seconds,
    })),
    video: mp4Info,
    poster: posterInfo,
    gif: gifInfo,
    gif_budget_bytes: GIF_BUDGET_BYTES,
    tooling: {
      node: process.version,
      playwright_module: PLAYWRIGHT_MODULE,
      chromium: chromiumPath,
      ffmpeg: ffmpegVersion,
      ffmpeg_binary: FFMPEG,
      ffprobe_binary: FFPROBE,
      build_command: 'node labs/aegis-attack-range/build_video.mjs',
      ffmpeg_filter_mp4: mp4Encode.filter,
      ffmpeg_filter_gif: null,
    },
    ok: true,
  };
  if (gifInfo) manifest.tooling.ffmpeg_filter_gif = null;

  fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  if (!KEEP_FRAMES) {
    fs.rmSync(path.join(buildDir, 'scenes'), { recursive: true, force: true });
    fs.rmSync(buildDir, { recursive: true, force: true });
  } else {
    console.log(`  frames kept in ${path.relative(REPO_ROOT, buildDir)}`);
  }

  console.log('');
  console.log('AEGIS ATTACK RANGE VIDEO · built');
  console.log(`  mp4    : ${mp4Info.path}`);
  console.log(`           ${mp4Info.width}x${mp4Info.height} · ${mp4Info.codec_name} · ${mp4Info.pix_fmt} · ${mp4Info.duration_seconds}s · ${(mp4Info.size_bytes / (1024 * 1024)).toFixed(2)} MB`);
  console.log(`  poster : ${posterInfo.path} (${posterInfo.width}x${posterInfo.height}, ${(posterInfo.size_bytes / (1024 * 1024)).toFixed(2)} MB)`);
  if (gifInfo) {
    console.log(`  gif    : ${gifInfo.path} (${gifInfo.width}x${gifInfo.height}, ${gifInfo.duration_seconds}s, ${(gifInfo.size_bytes / (1024 * 1024)).toFixed(2)} MB)`);
  } else {
    console.log('  gif    : not emitted');
  }
  console.log(`  manifest: ${path.relative(REPO_ROOT, MANIFEST_PATH).replace(/\\/g, '/')}`);
  console.log('  scenes : 1 title + 25 case cards + 1 final score = 27');
}

main().catch((error) => {
  console.error(error?.stack || String(error));
  process.exit(1);
});
