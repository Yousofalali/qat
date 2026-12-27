import fs from 'node:fs';
import path from 'node:path';

import { ASSERTION_KINDS, parsePath } from './assertions.mjs';
import { EvidenceError, EXIT, usageError } from './errors.mjs';
import { PARSERS } from './parsers.mjs';
import {
  normalizeRelPath,
  posix,
  readJsonFile,
  readFileMaybe,
  sha256Hex,
  sortByCodePoint,
} from './util.mjs';

export const LEVELS = Object.freeze(['L0', 'L1', 'L2', 'L3', 'L4']);
export const KIND_ORDER = Object.freeze(['security', 'feat', 'fix', 'perf', 'refactor', 'docs', 'chore']);
export const KIND_HEADINGS = Object.freeze({
  security: 'Security',
  feat: 'Added',
  fix: 'Fixed',
  perf: 'Performance',
  refactor: 'Changed',
  docs: 'Documentation',
  chore: 'Chore',
});

export const CHECK_ID_RE = /^[a-z0-9][a-z0-9._-]{0,79}$/;
export const CLAIM_ID_RE = /^QATREL-\d{4}-\d{2}-\d{2}-\d{3}$/;
export const CHECK_CLASSES = Object.freeze(['deterministic', 'seeded-deterministic', 'stochastic-bounded', 'advisory']);
const FRAGMENT_ID_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const SEMVER_KINDS = new Set(['patch', 'minor', 'major']);
const MAX_STRING = 4000;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function requireObject(value, label) {
  if (!isPlainObject(value)) throw usageError(`${label} must be a JSON object`);
  return value;
}

function requireString(value, label, { nonEmpty = true, max = MAX_STRING } = {}) {
  if (typeof value !== 'string') throw usageError(`${label} must be a string`);
  if (nonEmpty && value.trim() === '') throw usageError(`${label} must not be empty`);
  if (value.length > max) throw usageError(`${label} is longer than ${max} characters`);
  return value;
}

function optionalStringArray(value, label, { itemMax = 300 } = {}) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw usageError(`${label} must be an array of strings`);
  return value.map((item, index) => requireString(item, `${label}[${index}]`, { max: itemMax }));
}

function uniqueIds(values, label) {
  const seen = new Set();
  for (const value of values) {
    if (seen.has(value)) throw usageError(`${label}: duplicate id ${JSON.stringify(value)}`);
    seen.add(value);
  }
  return values;
}

function requireDate(value, label) {
  const text = requireString(value, label, { max: 10 });
  let roundTrips = false;
  if (DATE_RE.test(text)) {
    const parsed = new Date(`${text}T00:00:00Z`);
    roundTrips = Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === text;
  }
  if (!roundTrips) throw usageError(`${label} must be a real calendar date in YYYY-MM-DD form, got ${JSON.stringify(text)}`);
  return text;
}

function requireCheckId(value, label) {
  const text = requireString(value, label, { max: 80 });
  if (!CHECK_ID_RE.test(text)) throw usageError(`${label} must match ${CHECK_ID_RE}, got ${JSON.stringify(text)}`);
  return text;
}

function normalizeLinkPrefix(value, label) {
  if (value === undefined || value === null) return '';
  const raw = requireString(value, label, { nonEmpty: false, max: 300 });
  if (raw === '') return '';
  if (raw.includes('\\')) throw usageError(`${label} must use forward slashes`);
  if (raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) throw usageError(`${label} must be relative`);
  let prefix = raw.endsWith('/') ? raw : `${raw}/`;
  if (prefix.split('/').includes('..')) throw usageError(`${label} must not contain ".."`);
  return prefix;
}

/** Normalise + validate a checks manifest (verify/checks/<profile>.json). */
export function normalizeCheckManifest(raw) {
  requireObject(raw, 'checks manifest');
  if (raw.schema !== 'qat.evidence-checks.v1') throw usageError(`checks manifest schema must be "qat.evidence-checks.v1", got ${JSON.stringify(raw.schema)}`);
  const releaseRaw = requireObject(raw.release, 'checks manifest release');
  const release = {
    version: requireString(releaseRaw.version, 'release.version', { max: 80 }),
    date: requireDate(releaseRaw.date, 'release.date'),
    headline: requireString(releaseRaw.headline, 'release.headline', { max: 200 }),
    linkPrefix: normalizeLinkPrefix(releaseRaw.linkPrefix, 'release.linkPrefix'),
    preview: releaseRaw.preview === undefined ? false : Boolean(releaseRaw.preview),
  };
  if (raw.sourcePaths === undefined || !Array.isArray(raw.sourcePaths) || raw.sourcePaths.length === 0) {
    throw usageError('checks manifest sourcePaths must be a non-empty array');
  }
  const sourcePaths = sourcePathsValidation(raw.sourcePaths);
  if (!Array.isArray(raw.checks) || raw.checks.length === 0) throw usageError('checks manifest checks must be a non-empty array');
  const checks = raw.checks.map((item, index) => normalizeCheck(item, `checks[${index}]`));
  uniqueIds(checks.map((item) => item.id), 'checks manifest');
  let tools = [];
  if (raw.environment !== undefined) {
    requireObject(raw.environment, 'checks manifest environment');
    if (raw.environment.tools !== undefined) {
      if (!Array.isArray(raw.environment.tools)) throw usageError('environment.tools must be an array');
      tools = raw.environment.tools.map((tool, index) => {
        requireObject(tool, `environment.tools[${index}]`);
        if (!Array.isArray(tool.versionCommand) || tool.versionCommand.length === 0 || tool.versionCommand.some((part) => typeof part !== 'string' || part === '')) {
          throw usageError(`environment.tools[${index}].versionCommand must be a non-empty string array`);
        }
        return {
          name: requireString(tool.name, `environment.tools[${index}].name`, { max: 60 }),
          versionCommand: tool.versionCommand,
          digestPath: tool.digestPath === undefined ? null : normalizeRelPath(tool.digestPath, `environment.tools[${index}].digestPath`),
        };
      });
      uniqueIds(tools.map((tool) => tool.name), 'environment.tools');
    }
  }
  return { schema: raw.schema, release, sourcePaths, checks, environment: { tools }, raw };
}

function normalizeCheck(item, label) {
  requireObject(item, label);
  const id = requireCheckId(item.id, `${label}.id`);
  const title = requireString(item.title ?? id, `${label}.title`, { max: 120 });
  if (!Array.isArray(item.command) || item.command.length === 0 || item.command.some((part) => typeof part !== 'string' || part === '')) {
    throw usageError(`${label}.command must be a non-empty array of non-empty strings`);
  }
  let cwd = '.';
  if (item.cwd !== undefined) {
    cwd = requireString(item.cwd, `${label}.cwd`, { max: 200 });
    cwd = cwd === '.' ? '.' : normalizeRelPath(cwd, `${label}.cwd`);
  }
  const expectedExit = item.expectedExit === undefined ? 0 : item.expectedExit;
  if (!Number.isInteger(expectedExit)) throw usageError(`${label}.expectedExit must be an integer`);
  const timeoutSeconds = item.timeoutSeconds === undefined ? 600 : item.timeoutSeconds;
  if (typeof timeoutSeconds !== 'number' || !Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0 || timeoutSeconds > 7200) {
    throw usageError(`${label}.timeoutSeconds must be a positive number of at most 7200`);
  }
  const parser = item.parser === undefined ? 'none' : item.parser;
  if (!PARSERS.includes(parser)) throw usageError(`${label}.parser must be one of ${PARSERS.join(', ')}, got ${JSON.stringify(parser)}`);
  const checkClass = item.class === undefined ? 'deterministic' : item.class;
  if (!CHECK_CLASSES.includes(checkClass)) throw usageError(`${label}.class must be one of ${CHECK_CLASSES.join(', ')}, got ${JSON.stringify(checkClass)}`);
  const artifacts = item.artifacts === undefined ? [] : item.artifacts;
  if (!Array.isArray(artifacts)) throw usageError(`${label}.artifacts must be an array of repo-relative paths`);
  const normalizedArtifacts = uniqueIds(artifacts.map((artifact, index) => normalizeRelPath(artifact, `${label}.artifacts[${index}]`)), `${label}.artifacts`);
  return {
    id,
    title,
    command: item.command.map((part) => part.slice(0, 2000)),
    cwd,
    expectedExit,
    timeoutSeconds,
    parser,
    class: checkClass,
    artifacts: normalizedArtifacts,
    limitations: optionalStringArray(item.limitations, `${label}.limitations`, { itemMax: 500 }),
  };
}

function sourcePathsValidation(patterns) {
  return uniqueIds(
    patterns.map((pattern, index) => {
      const text = requireString(pattern, `sourcePaths[${index}]`, { max: 300 });
      if (text.includes('\\')) throw usageError(`sourcePaths[${index}] must use forward slashes`);
      if (text.startsWith('/') || /^[A-Za-z]:/.test(text) || text.includes('..')) throw usageError(`sourcePaths[${index}] must stay inside the repo`);
      return text;
    }),
    'sourcePaths',
  );
}

export function normalizePolicy(raw) {
  requireObject(raw, 'policy');
  if (raw.schema !== 'qat.evidence-policy.v1') throw usageError(`policy schema must be "qat.evidence-policy.v1", got ${JSON.stringify(raw.schema)}`);
  const policyId = requireString(raw.policyId, 'policy.policyId', { max: 120 });
  const profile = raw.profile === undefined ? 'release' : requireString(raw.profile, 'policy.profile', { max: 40 });
  const rulesRaw = raw.claimRules === undefined ? {} : requireObject(raw.claimRules, 'policy.claimRules');
  const maxClaimLevel = rulesRaw.maxClaimLevel === undefined ? 'L1' : rulesRaw.maxClaimLevel;
  const superlativeMinLevel = rulesRaw.superlativeMinLevel === undefined ? 'L3' : rulesRaw.superlativeMinLevel;
  if (!LEVELS.includes(maxClaimLevel)) throw usageError(`policy.claimRules.maxClaimLevel must be one of ${LEVELS.join(', ')}`);
  if (!LEVELS.includes(superlativeMinLevel)) throw usageError(`policy.claimRules.superlativeMinLevel must be one of ${LEVELS.join(', ')}`);
  const scanNumericTokens = rulesRaw.scanNumericTokens === undefined ? true : Boolean(rulesRaw.scanNumericTokens);
  const requireReviewerForSuperlative = rulesRaw.requireReviewerForSuperlative === undefined ? true : Boolean(rulesRaw.requireReviewerForSuperlative);
  let superlativeTerms = null;
  if (rulesRaw.superlativeTerms !== undefined) {
    if (!Array.isArray(rulesRaw.superlativeTerms) || rulesRaw.superlativeTerms.some((term) => typeof term !== 'string' || term === '')) {
      throw usageError('policy.claimRules.superlativeTerms must be an array of non-empty strings');
    }
    superlativeTerms = sortByCodePoint(rulesRaw.superlativeTerms);
  }
  const requiredChecksRaw = raw.requiredChecks === undefined ? [] : raw.requiredChecks;
  if (!Array.isArray(requiredChecksRaw)) throw usageError('policy.requiredChecks must be an array');
  const requiredChecks = uniqueIds(requiredChecksRaw.map((id, index) => requireCheckId(id, `requiredChecks[${index}]`)), 'policy.requiredChecks');
  const freshnessRaw = raw.freshness === undefined ? {} : requireObject(raw.freshness, 'policy.freshness');
  const maxReceiptAgeHours = freshnessRaw.maxReceiptAgeHours === undefined ? 24 : freshnessRaw.maxReceiptAgeHours;
  if (typeof maxReceiptAgeHours !== 'number' || !Number.isFinite(maxReceiptAgeHours) || maxReceiptAgeHours <= 0) {
    throw usageError('policy.freshness.maxReceiptAgeHours must be a positive number');
  }
  return {
    schema: raw.schema,
    policyId,
    profile,
    claimRules: { maxClaimLevel, superlativeMinLevel, scanNumericTokens, requireReviewerForSuperlative, superlativeTerms },
    requiredChecks,
    freshness: { maxReceiptAgeHours },
  };
}

function normalizeAssertion(raw, label) {
  requireObject(raw, label);
  const check = requireCheckId(raw.check, `${label}.check`);
  if (!ASSERTION_KINDS.includes(raw.kind)) throw usageError(`${label}.kind must be one of ${ASSERTION_KINDS.join(', ')}, got ${JSON.stringify(raw.kind)}`);
  if (typeof raw.path !== 'string') throw usageError(`${label}.path must be a string`);
  parsePath(raw.path); // validates the path grammar + forbidden segments up front
  if (!Object.prototype.hasOwnProperty.call(raw, 'value')) throw usageError(`${label}.value is required`);
  return { check, kind: raw.kind, path: raw.path, value: raw.value };
}

function normalizeClaim(raw, label, fallbackTitle) {
  requireObject(raw, label);
  const id = requireString(raw.id, `${label}.id`, { max: 40 });
  if (!CLAIM_ID_RE.test(id)) throw usageError(`${label}.id must match ${CLAIM_ID_RE}, got ${JSON.stringify(id)}`);
  const level = requireString(raw.level, `${label}.level`, { max: 2 });
  if (!LEVELS.includes(level)) throw usageError(`${label}.level must be one of ${LEVELS.join(', ')}`);
  const text = requireString(raw.text, `${label}.text`, { max: 1200 });
  const title = raw.title === undefined ? fallbackTitle : requireString(raw.title, `${label}.title`, { max: 120 });
  const narrative = raw.narrative === true;
  const reviewer = raw.reviewer === undefined ? null : requireString(raw.reviewer, `${label}.reviewer`, { max: 120 });
  const checks = optionalStringArray(raw.checks, `${label}.checks`, { itemMax: 80 }).map((check, index) => requireCheckId(check, `${label}.checks[${index}]`));
  const evidenceRequired = optionalStringArray(raw.evidence_required, `${label}.evidence_required`, { itemMax: 80 }).map((check, index) => requireCheckId(check, `${label}.evidence_required[${index}]`));
  const assertionsRaw = raw.assertions === undefined ? [] : raw.assertions;
  if (!Array.isArray(assertionsRaw)) throw usageError(`${label}.assertions must be an array`);
  const assertions = assertionsRaw.map((assertion, index) => normalizeAssertion(assertion, `${label}.assertions[${index}]`));
  const caveats = raw.caveats === undefined || raw.caveats === null ? null : requireString(raw.caveats, `${label}.caveats`, { nonEmpty: false, max: 1200 });
  if (narrative) {
    if (!reviewer) throw usageError(`${label}: a narrative claim requires a non-empty reviewer`);
    if (assertions.length > 0) throw usageError(`${label}: a narrative claim must not carry assertions (it is non-quantitative)`);
    if (checks.length + evidenceRequired.length === 0) throw usageError(`${label}: a narrative claim must cite at least one evidence check`);
  } else {
    if (assertions.length === 0) throw usageError(`${label}: a non-narrative claim requires at least one assertion`);
  }
  const allChecks = new Set([...checks, ...evidenceRequired, ...assertions.map((assertion) => assertion.check)]);
  if (allChecks.size === 0) throw usageError(`${label}: a claim must name at least one check`);
  return {
    id,
    title,
    level,
    text,
    narrative,
    reviewer,
    checks: uniqueIds(checks, `${label}.checks`),
    evidenceRequired: uniqueIds(evidenceRequired, `${label}.evidence_required`),
    referencedChecks: sortByCodePoint([...allChecks]),
    assertions,
    caveats,
  };
}

export function normalizeFragment(raw, label = 'fragment') {
  requireObject(raw, label);
  if (raw.schema !== 'qat.change-fragment.v1') throw usageError(`${label}: schema must be "qat.change-fragment.v1", got ${JSON.stringify(raw.schema)}`);
  const id = requireString(raw.id, `${label}.id`, { max: 100 });
  if (!FRAGMENT_ID_RE.test(id)) throw usageError(`${label}.id must match ${FRAGMENT_ID_RE}, got ${JSON.stringify(id)}`);
  const title = requireString(raw.title, `${label}.title`, { max: 120 });
  const kind = requireString(raw.kind, `${label}.kind`, { max: 20 });
  if (!KIND_ORDER.includes(kind)) throw usageError(`${label}.kind must be one of ${KIND_ORDER.join(', ')}, got ${JSON.stringify(kind)}`);
  const scope = optionalStringArray(raw.scope, `${label}.scope`, { itemMax: 80 });
  const semver = raw.semver === undefined ? 'minor' : requireString(raw.semver, `${label}.semver`, { max: 10 });
  if (!SEMVER_KINDS.has(semver)) throw usageError(`${label}.semver must be patch, minor or major`);
  if (!Array.isArray(raw.claims) || raw.claims.length === 0) throw usageError(`${label}.claims must be a non-empty array`);
  const claims = raw.claims.map((claim, index) => normalizeClaim(claim, `${label}.claims[${index}]`, title));
  uniqueIds(claims.map((claim) => claim.id), `${label}.claims`);
  const notClaimed = optionalStringArray(raw.not_claimed, `${label}.not_claimed`, { itemMax: 800 });
  return { id, title, kind, scope, semver, claims, notClaimed, raw };
}

export function normalizeWaivers(raw) {
  requireObject(raw, 'waivers');
  if (raw.schema !== 'qat.evidence-waivers.v1') throw usageError(`waivers schema must be "qat.evidence-waivers.v1", got ${JSON.stringify(raw.schema)}`);
  if (!Array.isArray(raw.waivers)) throw usageError('waivers.waivers must be an array');
  const waivers = raw.waivers.map((waiver, index) => {
    const label = `waivers[${index}]`;
    requireObject(waiver, label);
    const claimId = waiver.claimId === undefined || waiver.claimId === null ? null : requireString(waiver.claimId, `${label}.claimId`, { max: 40 });
    const checkId = waiver.checkId === undefined || waiver.checkId === null ? null : requireCheckId(waiver.checkId, `${label}.checkId`);
    if (claimId && !CLAIM_ID_RE.test(claimId)) throw usageError(`${label}.claimId must match ${CLAIM_ID_RE}`);
    if (!claimId && !checkId) throw usageError(`${label} must name a claimId or a checkId`);
    return {
      claimId,
      checkId,
      reason: requireString(waiver.reason, `${label}.reason`, { max: 400 }),
      approvedBy: requireString(waiver.approvedBy, `${label}.approvedBy`, { max: 120 }),
      expiresAt: requireDate(waiver.expiresAt, `${label}.expiresAt`),
    };
  });
  return { schema: raw.schema, waivers };
}

export const EMPTY_WAIVERS = Object.freeze({ schema: 'qat.evidence-waivers.v1', waivers: [] });

function readBytesOrThrow(filePath, label, exitCode = EXIT.USAGE) {
  try {
    return fs.readFileSync(filePath);
  } catch (error) {
    throw new EvidenceError(`${label}: cannot read ${filePath} (${error.code ?? error.message})`, exitCode);
  }
}

export function loadJsonWithBytes(filePath, label, exitCode = EXIT.USAGE) {
  const bytes = readBytesOrThrow(filePath, label, exitCode);
  let raw;
  try {
    raw = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new EvidenceError(`${label}: invalid JSON in ${filePath} (${error.message})`, exitCode);
  }
  return { bytes, raw, sha256: sha256Hex(bytes), size: bytes.length };
}

/**
 * Load and validate fragment JSON files from a directory (absolute or repo-relative).
 * `sourcePath` is the repo-relative display path; fragments outside the repo are displayed as `fragments/<name>`.
 */
export function loadFragmentFiles({ repoRoot, fragmentsDir }) {
  if (typeof fragmentsDir !== 'string' || fragmentsDir === '') throw usageError('fragments directory is required');
  const absDir = path.isAbsolute(fragmentsDir) ? fragmentsDir : path.resolve(repoRoot, fragmentsDir);
  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) throw usageError(`fragments directory not found: ${fragmentsDir}`);
  const names = sortByCodePoint(fs.readdirSync(absDir).filter((name) => name.endsWith('.json') && !name.startsWith('.')));
  if (names.length === 0) throw usageError(`fragments directory ${fragmentsDir} contains no *.json fragments`);
  const insideRepo = absDir === path.resolve(repoRoot) || absDir.startsWith(path.resolve(repoRoot) + path.sep);
  const fragments = names.map((name) => {
    if (!/^[A-Za-z0-9._-]+\.json$/.test(name)) throw usageError(`fragment file name must be [A-Za-z0-9._-]+.json, got ${JSON.stringify(name)}`);
    const abs = path.join(absDir, name);
    const bytes = readBytesOrThrow(abs, `fragment ${name}`);
    let raw;
    try {
      raw = JSON.parse(bytes.toString('utf8'));
    } catch (error) {
      throw usageError(`fragment ${name}: invalid JSON (${error.message})`);
    }
    const data = normalizeFragment(raw, `fragment ${name}`);
    const sourcePath = insideRepo ? posix(path.relative(repoRoot, abs)) : `fragments/${name}`;
    return {
      fileName: name,
      sourcePath,
      bundlePath: `config/fragments/${name}`,
      absPath: abs,
      bytes,
      sha256: sha256Hex(bytes),
      size: bytes.length,
      data,
    };
  });
  uniqueIds(fragments.map((fragment) => fragment.data.id), 'fragments');
  uniqueIds(fragments.flatMap((fragment) => fragment.data.claims.map((claim) => claim.id)), 'claims');
  return { fragments, absDir };
}

export function loadCheckManifestFile(filePath, label = 'checks manifest') {
  const loaded = loadJsonWithBytes(filePath, label);
  return { ...loaded, normalized: normalizeCheckManifest(loaded.raw) };
}

export function loadPolicyFile(filePath, label = 'policy') {
  const loaded = loadJsonWithBytes(filePath, label);
  return { ...loaded, normalized: normalizePolicy(loaded.raw) };
}

export function loadWaiversFile(filePath, label = 'waivers') {
  const loaded = loadJsonWithBytes(filePath, label);
  return { ...loaded, normalized: normalizeWaivers(loaded.raw) };
}

/** Read a JSON config copy from inside a bundle; used by the verifier (exit 2 on failure). */
export function readBundleJson(bundleDir, relPath, label) {
  const loaded = loadJsonWithBytes(path.join(bundleDir, ...relPath.split('/')), label, EXIT.INTEGRITY);
  return loaded;
}

export function readWaiversIfExists(filePath) {
  const bytes = readFileMaybe(filePath);
  if (bytes === null) return null;
  let raw;
  try {
    raw = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw usageError(`waivers: invalid JSON in ${filePath} (${error.message})`);
  }
  return { bytes, raw, normalized: normalizeWaivers(raw) };
}

export function readCheckManifestRaw(filePath) {
  return readJsonFile(filePath, `checks manifest ${filePath}`);
}
