import {
  DEFAULT_SUPERLATIVE_TERMS,
  evaluateAssertion,
  findSuperlatives,
  numericCoverage,
} from './assertions.mjs';
import { KIND_ORDER, LEVELS } from './config.mjs';
import { clampText, compareStrings, sortByCodePoint } from './util.mjs';

const LEVEL_RANK = new Map(LEVELS.map((level, index) => [level, index]));

function formatValue(value) {
  const text = JSON.stringify(value);
  return text === undefined ? 'undefined' : clampText(text, 140);
}

function checkStateMap(checks) {
  const map = new Map();
  for (const check of checks ?? []) map.set(check.id, check);
  return map;
}

/**
 * Evidence-gated claim evaluation.
 *
 * A claim is `verified` only when every check it names passed, every assertion re-derives true against the
 * *recomputed* check result, every digit in its title/text is covered by an assertion value, superlatives
 * satisfy policy, its level is supported, and (for narratives) a reviewer is named and no digits appear.
 * Gaps covered by a valid waiver make the claim `waived`; waived claims are never rendered as verified and
 * still block this fail-closed gate. Everything else is `unverified`.
 */
export function evaluateClaims({ checks, policy, fragments, waivers, releaseDate }) {
  const checkMap = checkStateMap(checks);
  const waiverList = Array.isArray(waivers) ? waivers : waivers?.waivers ?? [];
  const annotatedWaivers = waiverList.map((waiver) => {
    const valid = waiver.expiresAt >= releaseDate;
    return {
      ...waiver,
      valid,
      invalidReason: valid ? null : `expired on ${waiver.expiresAt} (release date ${releaseDate})`,
    };
  });
  const { maxClaimLevel, superlativeMinLevel, scanNumericTokens, requireReviewerForSuperlative, superlativeTerms } = policy.claimRules;
  const terms = superlativeTerms ?? DEFAULT_SUPERLATIVE_TERMS;
  const maxRank = LEVEL_RANK.get(maxClaimLevel);
  const superlativeRank = LEVEL_RANK.get(superlativeMinLevel);

  const claimResults = [];
  for (const fragment of fragments) {
    for (const claim of fragment.claims) {
      const gaps = []; // {checkId|null, reason}
      const waiversForClaim = annotatedWaivers.filter(
        (waiver) => waiver.claimId === claim.id || (waiver.checkId && claim.referencedChecks.includes(waiver.checkId)),
      );
      const invalidWaiverNotes = waiversForClaim
        .filter((waiver) => !waiver.valid)
        .map((waiver) => `waiver expired ${waiver.expiresAt} (approved by ${waiver.approvedBy})`);

      // 1. Every named check must exist and pass.
      for (const checkId of claim.referencedChecks) {
        const state = checkMap.get(checkId);
        if (!state) {
          gaps.push({ checkId, reason: `check '${checkId}' is missing from the evidence manifest` });
        } else if (state.class === 'advisory') {
          gaps.push({ checkId, reason: `check '${checkId}' is advisory and cannot satisfy a claim` });
        } else if (state.status !== 'pass') {
          const errorText = state.parseError ? `: ${clampText(state.parseError, 160)}` : '';
          gaps.push({ checkId, reason: `check '${checkId}' did not pass (status: ${state.status}${errorText})` });
        }
      }

      // 2. Re-derive every assertion from recomputed check state.
      const assertionResults = [];
      for (const assertion of claim.assertions) {
        const state = checkMap.get(assertion.check);
        if (!state || state.status !== 'pass' || state.class === 'advisory') {
          assertionResults.push({
            check: assertion.check,
            kind: assertion.kind,
            path: assertion.path,
            value: assertion.value,
            actual: null,
            holds: false,
            error: !state ? 'check missing' : state.class === 'advisory' ? 'check is advisory' : `check status ${state.status}`,
          });
          continue;
        }
        let evaluated;
        try {
          evaluated = evaluateAssertion(assertion, {
            result: state.result,
            exitCode: state.exitCode,
            expectedExit: state.expectedExit,
            status: state.status,
          });
        } catch (error) {
          evaluated = { holds: false, actual: null, found: false, error: error.message };
        }
        const entry = {
          check: assertion.check,
          kind: assertion.kind,
          path: assertion.path,
          value: assertion.value,
          actual: evaluated.actual,
          holds: evaluated.holds,
          found: evaluated.found,
        };
        if (evaluated.error) entry.error = evaluated.error;
        assertionResults.push(entry);
        if (!entry.holds) {
          const why = entry.error ? ` (${entry.error})` : '';
          gaps.push({
            checkId: null,
            reason: `assertion [${assertion.check}] ${assertion.path} ${assertion.kind} ${formatValue(assertion.value)} failed: actual ${formatValue(entry.actual)}${why}`,
          });
        }
      }

      // 3. Numeric tokens in prose must be covered by assertion values (narratives may contain none).
      const prose = [claim.title, claim.text];
      let coverage = { tokens: [], covered: [], missing: [] };
      if (claim.narrative) {
        coverage = numericCoverage(prose, []);
        if (coverage.tokens.length > 0) {
          gaps.push({
            checkId: null,
            reason: `narrative claim must not contain numeric tokens: ${coverage.tokens.join(', ')}`,
          });
        }
      } else if (scanNumericTokens) {
        coverage = numericCoverage(prose, claim.assertions);
        if (coverage.missing.length > 0) {
          gaps.push({
            checkId: null,
            reason: `unsupported numeric token(s) in claim prose: ${coverage.missing.join(', ')} (no assertion value covers them)`,
          });
        }
      }

      // 4. Superlatives/comparatives need L3+ and a named reviewer.
      const superlatives = findSuperlatives(prose.join('\n'), terms);
      if (superlatives.length > 0) {
        const levelOk = LEVEL_RANK.get(claim.level) >= superlativeRank;
        const reviewerOk = !requireReviewerForSuperlative || Boolean(claim.reviewer);
        if (!levelOk || !reviewerOk) {
          gaps.push({
            checkId: null,
            reason:
              `superlative/comparative term(s) ${superlatives.join(', ')} require level ${superlativeMinLevel}` +
              `${requireReviewerForSuperlative ? ' and a named reviewer' : ''} (claim is ${claim.level}${claim.reviewer ? `, reviewer ${claim.reviewer}` : ', no reviewer'})`,
          });
        }
      }

      // 5. Claim level must be supported by this evidence class.
      if (LEVEL_RANK.get(claim.level) > maxRank) {
        gaps.push({
          checkId: null,
          reason: `claim level ${claim.level} exceeds the maximum supported by this evidence (${maxClaimLevel}); independent reproduction or proofs are out of scope for this gate`,
        });
      }

      // 6. Waiver handling: waivers never make a claim verified.
      const validWaivers = waiversForClaim.filter((waiver) => waiver.valid);
      const coveredCheckIds = new Set(validWaivers.filter((waiver) => waiver.checkId).map((waiver) => waiver.checkId));
      const hasClaimWaiver = validWaivers.some((waiver) => waiver.claimId === claim.id);
      const uncoveredGaps = gaps.filter((gap) => !(gap.checkId && coveredCheckIds.has(gap.checkId)));
      let status;
      let reasons;
      if (gaps.length === 0) {
        status = 'verified';
        reasons = [];
      } else if (hasClaimWaiver || (uncoveredGaps.length === 0 && validWaivers.length > 0)) {
        status = 'waived';
        reasons = [];
      } else {
        status = 'unverified';
        reasons = [...uncoveredGaps.map((gap) => gap.reason), ...invalidWaiverNotes];
      }

      claimResults.push({
        id: claim.id,
        fragmentId: fragment.id,
        fragmentKind: fragment.kind,
        fragmentTitle: fragment.title,
        title: claim.title,
        level: claim.level,
        text: claim.text,
        narrative: claim.narrative,
        reviewer: claim.reviewer,
        caveats: claim.caveats,
        evidenceRequired: claim.evidenceRequired,
        checks: claim.referencedChecks,
        assertions: assertionResults,
        numeric: coverage,
        superlatives,
        gaps: gaps.map((gap) => gap.reason),
        reasons,
        waivers: validWaivers.map((waiver) => ({
          claimId: waiver.claimId,
          checkId: waiver.checkId,
          reason: waiver.reason,
          approvedBy: waiver.approvedBy,
          expiresAt: waiver.expiresAt,
        })),
        status,
      });
    }
  }

  claimResults.sort((a, b) => {
    const kind = KIND_ORDER.indexOf(a.fragmentKind) - KIND_ORDER.indexOf(b.fragmentKind);
    if (kind !== 0) return kind;
    const fragment = compareStrings(a.fragmentId, b.fragmentId);
    if (fragment !== 0) return fragment;
    return compareStrings(a.id, b.id);
  });

  const requiredChecks = policy.requiredChecks;
  const missingChecks = requiredChecks.filter((id) => !checkMap.has(id));
  const failedChecks = requiredChecks.filter((id) => {
    const state = checkMap.get(id);
    return state && (state.status !== 'pass' || state.class === 'advisory');
  });
  const unverifiedClaims = claimResults.filter((claim) => claim.status === 'unverified').map((claim) => claim.id);
  const waivedClaims = claimResults.filter((claim) => claim.status === 'waived').map((claim) => claim.id);
  const reasons = [];
  for (const id of missingChecks) reasons.push(`required check '${id}' is missing from the evidence manifest`);
  for (const id of failedChecks) {
    const state = checkMap.get(id);
    if (state?.class === 'advisory') {
      reasons.push(`required check '${id}' is advisory and cannot satisfy the gate`);
    } else {
      reasons.push(`required check '${id}' did not pass (status: ${state?.status ?? 'missing'})`);
    }
  }
  for (const claim of claimResults) {
    if (claim.status === 'unverified') reasons.push(`claim ${claim.id} is unverified: ${claim.reasons.join('; ')}`);
    if (claim.status === 'waived') {
      const waiver = claim.waivers[0];
      reasons.push(
        `claim ${claim.id} is waived, not verified (${waiver ? `${waiver.reason}; approved by ${waiver.approvedBy}; expires ${waiver.expiresAt}` : 'waiver'}); this gate is fail-closed`,
      );
    }
  }
  const checksList = [...checkMap.values()];
  const gate = {
    profile: policy.profile,
    status: reasons.length === 0 ? 'pass' : 'blocked',
    requiredChecks: [...requiredChecks],
    missingChecks: sortByCodePoint(missingChecks),
    failedChecks: sortByCodePoint(failedChecks),
    unverifiedClaims: sortByCodePoint(unverifiedClaims),
    waivedClaims: sortByCodePoint(waivedClaims),
    counts: {
      checks: checksList.length,
      checksPassed: checksList.filter((check) => check.status === 'pass').length,
      checksFailed: checksList.filter((check) => check.status === 'fail').length,
      checksError: checksList.filter((check) => check.status === 'error').length,
      claims: claimResults.length,
      verified: claimResults.filter((claim) => claim.status === 'verified').length,
      unverified: unverifiedClaims.length,
      waived: waivedClaims.length,
    },
    reasons,
  };
  return { claims: claimResults, gate, waivers: annotatedWaivers };
}
