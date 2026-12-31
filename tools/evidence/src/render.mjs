import { KIND_HEADINGS, KIND_ORDER } from './config.mjs';
import { prettyJson, sha256Hex, sortByCodePoint } from './util.mjs';

/**
 * Deterministic renderer. Every output is a pure function of the model passed in:
 * no wall-clock reads, no locale-dependent sorting/formatting, LF line endings, fixed integer formatting.
 * Model fields come from signed receipts / reviewed config / manifest metadata.
 */

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function code(text) {
  return `\`${String(text).replace(/`/g, '\\`')}\``;
}

function cell(text) {
  return String(text ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function bullets(items) {
  return items.map((item) => `- ${item}`).join('\n');
}

function statusLabel(status) {
  return status === 'verified' ? 'verified' : status === 'waived' ? 'waived' : 'unverified';
}

function anchorFor(claimId) {
  return claimId.toLowerCase();
}

function sortedClaims(model) {
  return [...model.claimsEval.claims].sort((a, b) => {
    const kind = KIND_ORDER.indexOf(a.fragmentKind) - KIND_ORDER.indexOf(b.fragmentKind);
    if (kind !== 0) return kind;
    const fragment = compareStrings(a.fragmentId, b.fragmentId);
    if (fragment !== 0) return fragment;
    return compareStrings(a.id, b.id);
  });
}

function bundlePathFor(model) {
  const prefix = model.release.linkPrefix;
  if (prefix) return prefix.replace(/\/$/, '');
  return `docs/release-evidence/${model.release.version}`;
}

function link(model, path) {
  return `${model.release.linkPrefix}${path}`;
}

function receiptsForClaim(model, claim) {
  const byId = new Map(model.checks.map((check) => [check.id, check]));
  return claim.checks
    .map((checkId) => byId.get(checkId))
    .filter((check) => Boolean(check?.receipt))
    .map((check) => ({ check: check.id, path: check.receipt.path, sha256: check.receipt.sha256 }));
}

function evidenceLink(model, claim) {
  const parts = [`[${claim.id} · ${claim.level}](${link(model, `README.md#${anchorFor(claim.id)}`)})`];
  const receipts = receiptsForClaim(model, claim);
  if (receipts.length > 0) parts.push(`[receipt](${link(model, receipts[0].path)})`);
  if (claim.narrative) parts.push(`narrative (reviewer: ${claim.reviewer})`);
  return parts.join(' · ');
}

function notClaimedText(model, claim) {
  if (claim.status === 'unverified') {
    return `**NOT CLAIMED — unverified ${claim.id}:** ${claim.text} _(excluded from verified release notes; ${claim.reasons.join('; ')})_`;
  }
  if (claim.status === 'waived') {
    const waiverText = claim.waivers
      .map((waiver) => `${waiver.reason}; approved by ${waiver.approvedBy}; expires ${waiver.expiresAt}`)
      .join(' | ');
    return `**NOT CLAIMED — waived ${claim.id}:** ${claim.text} _(not verified; waiver: ${waiverText || 'recorded'}; the gate stays blocked)_`;
  }
  return null;
}

function generatedNotClaimed(model) {
  const signing = model.signing;
  return [
    `Generated: this bundle is signed with ${signing.label} (${code(signing.keyId)}, origin ${code(signing.origin)}); ${
      signing.anchored
        ? 'the public key matches a pinned key in verify/keys.'
        : 'the public key is not pinned in verify/keys, so signatures prove internal consistency since generation, not who produced the evidence.'
    }`,
    'Generated: no GitHub/Sigstore attestation, transparency-log entry, independent reproduction (L2), formal proof (L3/L4), or SLSA build level is established by this bundle.',
  ];
}

/** Ordered "Not claimed" entries: unverified claims, waived claims, fragment not_claimed, generated notes. */
export function notClaimedEntries(model) {
  const entries = [];
  const claims = sortedClaims(model);
  for (const claim of claims) {
    if (claim.status === 'unverified') entries.push(notClaimedText(model, claim));
  }
  for (const claim of claims) {
    if (claim.status === 'waived') entries.push(notClaimedText(model, claim));
  }
  const fragments = [...model.fragments].sort((a, b) => compareStrings(a.id, b.id));
  for (const fragment of fragments) {
    for (const item of fragment.data.notClaimed) entries.push(item);
  }
  entries.push(...generatedNotClaimed(model));
  return entries.filter(Boolean);
}

function renderNotClaimedSection(model) {
  const where = model.release.preview ? 'this preview' : 'this release';
  return `### Not claimed in ${where}\n\n${bullets(notClaimedEntries(model))}`;
}

function renderGateLine(model) {
  const { gate } = model.claimsEval;
  const counts = gate.counts;
  return `Gate: **${gate.status.toUpperCase()}** — profile ${code(gate.profile)}; checks ${counts.checksPassed}/${counts.checks} passed; claims: ${counts.verified} verified, ${counts.unverified} unverified, ${counts.waived} waived.`;
}

function renderChangelog(model) {
  const { release } = model;
  const lines = [
    `## [${release.version}] - ${release.date}`,
    '',
    `**${release.headline}** Every number below re-derives from a signed receipt; claims that could not be verified are listed under *Not claimed*.`,
    '',
  ];
  if (model.claimsEval.gate.status !== 'pass') {
    lines.push(
      `> **Gate: BLOCKED — do not publish this section.** ${model.claimsEval.gate.reasons.length === 1 ? 'One issue is' : `${model.claimsEval.gate.reasons.length} issues are`} listed under *Not claimed*; see [VERIFICATION.md](${link(model, 'VERIFICATION.md')}) for details.`,
      '',
    );
  }
  const verified = sortedClaims(model).filter((claim) => claim.status === 'verified');
  if (verified.length === 0) {
    lines.push('_No claims were verified by this evidence; nothing here is a verified release note._', '');
  }
  for (const kind of Object.keys(KIND_HEADINGS)) {
    const group = verified.filter((claim) => claim.fragmentKind === kind);
    if (group.length === 0) continue;
    lines.push(`### ${KIND_HEADINGS[kind]}`, '');
    for (const claim of group) {
      lines.push(`- **${claim.title}** — ${claim.text} Evidence: ${evidenceLink(model, claim)}`);
    }
    lines.push('');
  }
  lines.push(renderNotClaimedSection(model));
  return `${lines.join('\n')}\n`;
}

function renderReadme(model) {
  const { release, signing, policy, environment, git, sourceTree } = model;
  const { gate } = model.claimsEval;
  const required = new Set(policy.requiredChecks);
  const bundlePath = bundlePathFor(model);
  const out = [];
  out.push(`# QAT release evidence — ${release.version}`, '');
  if (release.preview) {
    out.push(
    '> **Preview / local evidence — not a release artifact.** This is a prototype demonstration captured from the local working tree. It is not a tagged release, and its rendered changelog has not been merged into `CHANGELOG.md`.',
      '',
    );
  }
  out.push(
    `- **Generated:** ${code(model.generatedAt)}`,
    `- **Git:** ${code(git.commit)} on ${code(git.branch)} (dirty: ${code(String(git.dirty))})${git.dirty ? ' — the commit is provenance only; the tested tree included uncommitted changes' : ' — clean tree at the recorded commit'}`,
    `- **Source tree digest:** ${code(`sha256:${sourceTree.digest}`)} over ${sourceTree.fileCount} files (LF-normalised text, exact bytes for binaries; see \`source-tree.json\`)`,
    `- **Verifier:** tools/evidence on Node ${code(environment.node)}, ${code(environment.platform)}`,
    `- **Policy:** ${code(policy.policyId)} (profile ${code(policy.profile)}), SHA-256 ${code(model.policySha256)}`,
    '',
    `This directory is a self-contained Release Evidence Bundle (REB): ${model.checks.length} signed Verification Receipts, their raw stdout/stderr, hashed input artifacts, the signed manifest, and a changelog rendered only from verified claims.`,
    '',
    'Verify it offline (Node >= 22, built-in crypto, no dependencies, no network):',
    '',
    '```powershell',
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath}`,
    '```',
    '',
    '## Gate',
    '',
    `${renderGateLine(model)}`,
    '',
  );
  if (gate.status === 'blocked') {
    out.push('Blocking issues:', '');
    for (const reason of gate.reasons) out.push(`- ${reason}`);
    out.push('');
  } else {
    out.push('Every required check passed and every claim was re-derived from the captured raw outputs.', '');
  }
  out.push('### Checks', '', '| Check | Required | Status | Exit | Receipt |', '|---|---|---|---|---|');
  for (const check of model.checks) {
    out.push(
      `| ${code(check.id)} | ${required.has(check.id) ? 'yes' : 'no'} | ${check.status} | ${check.exitCode ?? '—'} | [${check.receipt.path}](${check.receipt.path}) |`,
    );
  }
  out.push('', '## Claims', '');
  for (const claim of sortedClaims(model)) {
    const receipts = receiptsForClaim(model, claim);
    out.push(
      `<a id="${anchorFor(claim.id)}"></a>`,
      `### ${claim.id} · ${claim.level} — ${statusLabel(claim.status)}`,
      '',
      `**${claim.title}** — ${claim.text}`,
      '',
      `- Checks: ${claim.checks.map(code).join(', ')}`,
      `- Receipts: ${receipts.map((receipt) => `[${receipt.path}](${receipt.path}) (${code(`sha256:${receipt.sha256}`)})`).join(' · ') || 'none'}`,
      `- Assertions: ${claim.assertions.filter((item) => item.holds).length}/${claim.assertions.length} re-derived true — see [VERIFICATION.md](VERIFICATION.md)`,
    );
    if (claim.caveats) out.push(`- Caveats: ${claim.caveats}`);
    if (claim.narrative) out.push(`- Narrative: reviewer ${claim.reviewer}; no numeric tokens permitted`);
    if (claim.status === 'unverified') out.push(`- Status: **unverified — excluded from the changelog.** ${claim.reasons.join('; ')}`);
    if (claim.status === 'waived') {
      out.push(
        `- Status: **waived — not verified; the gate stays blocked.** ${claim.waivers.map((waiver) => `${waiver.reason}; approved by ${waiver.approvedBy}; expires ${waiver.expiresAt}`).join(' | ')}`,
      );
    }
    out.push('');
  }
  out.push(renderNotClaimedSection(model), '');
  out.push(
    '## How this bundle is signed',
    '',
    `- **Key:** ${code(signing.keyId)} (origin ${code(signing.origin)}), anchored: ${code(String(signing.anchored))}`,
    `- **Key label:** ${signing.label}`,
    `- **Warning:** ${signing.warning}`,
    '- Each receipt is an in-toto Statement v1 wrapper (predicateType `https://qat.steadywrk.app/attestations/verification-receipt/v1`) with a detached Ed25519 signature file; the manifest is signed over its canonical JSON; `SHA256SUMS` lists every file.',
    '- A valid signature proves the bundle matches what this key signed since generation. It does not prove who controlled the key, that the runner or verifier was uncompromised, or that the checks are sufficient.',
    '',
    '## Trust limits',
    '',
    '- This is a local prototype, not an independent verification. The same host generated the evidence and the receipts.',
    '- No GitHub artifact attestation, Sigstore/Rekor entry, SLSA build level, Kani/Verus proof, or second-host reproduction is claimed.',
    '- Producer limitations are recorded per check in `VERIFICATION.md`. For the Aegis preview, `qat proof verify` ran without `--public-key` and `qat aegis verify` reported self-consistent mode (no key pin); those checks establish internal consistency, not signer identity.',
    '- A digit in a claim is only a claim when an assertion value covers it. `not_claimed` items and unverified/waived claims are excluded from verified release notes.',
    '- The checks manifest, policy, waivers, fragments, Node runtime, Ed25519 implementation, parsers and verifier are part of the trusted computing base.',
    '',
    '## Environment',
    '',
    '| Tool | Version | Digest |',
    '|---|---|---|',
    `| node | ${cell(environment.node)} | (process runtime) |`,
  );
  for (const tool of environment.tools ?? []) {
    const digest = tool.binarySha256 ? code(`sha256:${tool.binarySha256}`) : '—';
    out.push(`| ${cell(tool.name)} | ${cell(tool.version ?? 'unavailable')} | ${digest} |`);
  }
  out.push('', '## Captured input artifacts', '');
  if (model.inputs.length === 0) {
    out.push('No input artifacts were declared for this bundle.', '');
  } else {
    out.push('| Bundle path | Source | SHA-256 | Size |', '|---|---|---|---|');
    for (const input of model.inputs) {
      out.push(`| ${code(input.path)} | ${code(input.sourcePath)} | ${code(input.sha256)} | ${input.size} |`);
    }
    out.push('');
  }
  out.push(
    '## Bundle layout',
    '',
    '- `MANIFEST.json` — signed index: release, git, environment, source tree, checks, claims, gate, files, signature.',
    '- `SHA256SUMS` — SHA-256 of every file in this directory (including `MANIFEST.json`, excluding itself).',
    '- `receipts/` — one in-toto Statement and one detached Ed25519 signature per check.',
    '- `raw/` — exact stdout/stderr bytes captured for each check; assertions are re-derived from these.',
    '- `inputs/` — copies of the artifacts the checks verified, hashed in the receipts.',
    '- `config/` — frozen copies of the checks manifest, policy, waivers and changelog fragments used.',
    '- `source-tree.json` — source files + LF-normalised hashes bound by every receipt (`issuer.treeSha256`).',
    '- `CHANGELOG.md` — deterministic changelog section rendered only from verified claims.',
    '- `VERIFICATION.md` — gate report, check/claim tables and every re-derived assertion.',
    '- `VERIFY.md` — offline verification steps and exit codes.',
    '- `CHANGELOG.evidence.json` — machine-readable claim/receipt/rendered-file evidence record.',
    '',
    '## Regenerate',
    '',
    'From the repository root:',
    '',
    '```powershell',
    `node tools/evidence/bin/evidence.mjs build --manifest ${model.config.checks.sourcePath} --policy ${model.config.policy.sourcePath} --fragments ${model.fragmentsDir} --waivers ${model.config.waivers.sourcePath} --out ${bundlePath} --force`,
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath} --check-source`,
    '```',
    '',
    'Rebuilding without `QAT_EVIDENCE_SIGNING_KEY` generates a new ephemeral demo key; the committed bundle verifies with the key embedded in its manifest until it is rebuilt or pinned.',
    '',
  );
  return `${out.join('\n')}\n`;
}

function renderVerification(model) {
  const { release, signing, policy, git } = model;
  const { gate } = model.claimsEval;
  const out = [];
  out.push(`# Verification report — ${release.version}`, '');
  out.push(
    `**Gate: ${gate.status.toUpperCase()}** (profile ${code(gate.profile)})`,
    '',
    `- Release date: ${code(release.date)} · bundle generatedAt: ${code(model.generatedAt)}`,
    `- Git: ${code(git.commit)} on ${code(git.branch)} (dirty: ${code(String(git.dirty))})`,
    `- Policy: ${code(policy.policyId)} · max claim level ${code(policy.claimRules.maxClaimLevel)} · required checks: ${policy.requiredChecks.map(code).join(', ') || 'none'}`,
    `- Signing: ${code(signing.keyId)} (origin ${code(signing.origin)}, anchored ${code(String(signing.anchored))})`,
    `- Counts: ${gate.counts.checksPassed}/${gate.counts.checks} checks passed, ${gate.counts.checksFailed} failed, ${gate.counts.checksError} error; ${gate.counts.verified} claims verified, ${gate.counts.unverified} unverified, ${gate.counts.waived} waived.`,
    '',
  );
  if (gate.status === 'blocked') {
    out.push('Blocking issues:', '');
    for (const reason of gate.reasons) out.push(`- ${reason}`);
    out.push('');
  }
  out.push('## Checks', '', '| Check | Status | Exit | Expected | Duration (ms) | Receipt SHA-256 | Raw stdout |', '|---|---|---|---|---|---|---|');
  for (const check of model.checks) {
    out.push(
      `| ${code(check.id)} | ${check.status} | ${check.exitCode ?? '—'} | ${check.expectedExit} | ${check.durationMs} | ${code(check.receipt.sha256)} | [${check.raw.stdout.path}](${check.raw.stdout.path}) |`,
    );
  }
  out.push('', '### Commands', '', '```text');
  for (const check of model.checks) {
    out.push(`[${check.id}] (cwd: ${check.cwd}) $ ${check.command.join(' ')}`);
  }
  out.push('```', '');
  if (model.checks.some((check) => check.limitations.length > 0)) {
    out.push('### Producer limitations', '');
    for (const check of model.checks) {
      for (const limitation of check.limitations) out.push(`- ${code(check.id)}: ${limitation}`);
    }
    out.push('');
  }
  out.push(
    '## Claim gate',
    '',
    '| Claim | Level | Status | Checks | Assertions holding | Reasons |',
    '|---|---|---|---|---|---|',
  );
  for (const claim of sortedClaims(model)) {
    const holding = claim.assertions.filter((item) => item.holds).length;
    let reasons = '—';
    if (claim.status === 'unverified') reasons = claim.reasons.join('; ');
    if (claim.status === 'waived') {
      reasons = `waived: ${claim.waivers.map((waiver) => `${waiver.reason} (by ${waiver.approvedBy}, until ${waiver.expiresAt})`).join(' | ')}`;
    }
    out.push(
      `| ${code(claim.id)} | ${claim.level} | ${claim.status} | ${claim.checks.map(code).join(', ')} | ${holding}/${claim.assertions.length} | ${cell(reasons)} |`,
    );
  }
  out.push('', '## Assertions re-derived from raw output', '');
  for (const claim of sortedClaims(model)) {
    out.push(`### ${claim.id} · ${claim.level} — ${claim.status}`, '');
    if (claim.narrative) {
      out.push(`- Narrative claim; reviewer: ${claim.reviewer}; numeric tokens permitted: none.`);
    } else {
      for (const assertion of claim.assertions) {
        const actual = assertion.actual === null ? 'null' : JSON.stringify(assertion.actual);
        const error = assertion.error ? ` (${assertion.error})` : '';
        out.push(
          `- ${code(`[${assertion.check}] ${assertion.path} ${assertion.kind} ${JSON.stringify(assertion.value)}`)} — actual ${code(actual)} — holds: **${assertion.holds}**${error}`,
        );
      }
    }
    if (claim.status === 'unverified') {
      out.push(`- Verdict: **unverified** — ${claim.reasons.join('; ')}`);
    } else if (claim.status === 'waived') {
      out.push(`- Verdict: **waived** — ${claim.waivers.map((waiver) => `${waiver.reason} (by ${waiver.approvedBy}, until ${waiver.expiresAt})`).join(' | ')}; still not verified`);
      if (claim.gaps.length > 0) out.push(`- Recorded gaps: ${claim.gaps.join('; ')}`);
    } else {
      out.push('- Verdict: **verified** — all named checks passed and all assertions hold against recomputed raw output.');
    }
    out.push('');
  }
  out.push('## Waivers', '');
  if (model.claimsEval.waivers.length === 0) {
    out.push('No waivers are configured for this bundle. A waiver would be listed here and would keep the gate blocked (fail-closed).', '');
  } else {
    out.push('| Claim | Check | Reason | Approved by | Expires | Valid |', '|---|---|---|---|---|---|');
    for (const waiver of model.claimsEval.waivers) {
      out.push(
        `| ${waiver.claimId ? code(waiver.claimId) : '—'} | ${waiver.checkId ? code(waiver.checkId) : '—'} | ${cell(waiver.reason)} | ${cell(waiver.approvedBy)} | ${waiver.expiresAt} | ${waiver.valid ? 'yes' : `no (${waiver.invalidReason})`} |`,
      );
    }
    out.push('');
  }
  out.push(renderNotClaimedSection(model), '');
  out.push('This report is deterministic: re-rendering it from the verified receipts reproduces the same bytes.', '');
  return `${out.join('\n')}\n`;
}

function renderVerify(model) {
  const bundlePath = bundlePathFor(model);
  const anchored = model.signing.anchored;
  const out = [];
  out.push(`# Offline verification — ${model.release.version}`, '');
  out.push(
    'Run from the repository root with Node >= 22 (built-in crypto only; no dependencies, no network):',
    '',
    '```powershell',
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath}`,
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath} --check-source`,
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath} --json`,
    '```',
    '',
    '`--check-source` additionally re-hashes the working tree using `source-tree.json` and fails if the checkout no longer matches the signed source snapshot.',
    '',
    'To require a pinned signing key:',
    '',
    '```powershell',
    `node tools/evidence/bin/evidence.mjs verify ${bundlePath} --require-anchored`,
    '```',
    '',
    anchored
      ? 'This bundle records an anchored key, so `--require-anchored` is expected to pass.'
      : 'This bundle was signed with an ephemeral demo key, so `--require-anchored` is expected to **fail with exit code 2** until the key is pinned in `verify/keys/`. That failure is the trust limit, not a bug.',
    '',
    'What `verify` checks:',
    '',
    '1. `MANIFEST.json` schema and its Ed25519 signature over canonical JSON; the signing key is checked against `verify/keys/*.pub` (or `--trusted-keys`).',
    '2. The exact file set: every manifest digest, every `SHA256SUMS` entry, no missing or unlisted files (symlinks refused).',
    '3. `source-tree.json`: its digest, `fileCount`, and equality with every receipt’s `issuer.treeSha256`; `--check-source` re-hashes the checkout.',
    '4. For every receipt: detached Ed25519 signature, in-toto Statement shape, issuer/git/policy bindings, freshness window, raw artifact + subject digests, and a fresh re-derivation from raw stdout/stderr using the reviewed expected exit code.',
    '5. `producer.result`, `producer.assertions`, verdict, manifest summaries and receipt IDs recomputed from raw evidence — cached booleans are never trusted.',
    '6. Claims: every named check passes, every assertion re-derives, numeric tokens are covered, superlatives obey policy, claim levels are supported, waivers are applied fail-closed, and the gate is recomputed from scratch.',
    '7. `CHANGELOG.md`, `README.md`, `VERIFICATION.md`, `VERIFY.md` and `CHANGELOG.evidence.json` are re-rendered from the verified receipts and byte-compared with the files on disk.',
    '',
    'Exit codes:',
    '',
    '- `0` — integrity verified, anchor requirement satisfied (if requested), gate `pass`.',
    '- `1` — integrity verified but the claim gate is `blocked` (unverified/waived claims or failed/missing required checks).',
    '- `2` — signature, digest, re-derivation, render or trust-anchor failure (tampering, stale/inconsistent evidence).',
    '- `3` — usage or configuration error.',
    '',
    'What you must still trust: the Node runtime and its Ed25519 implementation, this verifier, the reviewed checks manifest/policy, and the host that produced the evidence. A demo key shows internal consistency only.',
    '',
  );
  return `${out.join('\n')}\n`;
}

function buildEvidenceRecord(model, renderedHashes) {
  const { release, signing, policy, git } = model;
  return {
    schema: 'qat.changelog-evidence.v1',
    release,
    generatedAt: model.generatedAt,
    git,
    policy: { policyId: policy.policyId, profile: policy.profile, sha256: model.policySha256 },
    linkPrefix: release.linkPrefix,
    signing: { keyId: signing.keyId, origin: signing.origin, anchored: signing.anchored, label: signing.label },
    gate: model.claimsEval.gate,
    fragments: [...model.fragments]
      .sort((a, b) => compareStrings(a.id, b.id))
      .map((fragment) => ({
        id: fragment.id,
        kind: fragment.kind,
        title: fragment.title,
        semver: fragment.semver,
        sourcePath: fragment.sourcePath,
        bundlePath: fragment.bundlePath,
        sha256: fragment.sha256,
        not_claimed: fragment.data.notClaimed,
      })),
    claims: sortedClaims(model).map((claim) => ({
      id: claim.id,
      fragmentId: claim.fragmentId,
      kind: claim.fragmentKind,
      title: claim.title,
      level: claim.level,
      status: claim.status,
      text: claim.text,
      narrative: claim.narrative,
      reviewer: claim.reviewer,
      checks: claim.checks,
      evidenceRequired: claim.evidenceRequired,
      assertions: claim.assertions,
      numericTokens: claim.numeric?.tokens ?? [],
      uncoveredNumericTokens: claim.numeric?.missing ?? [],
      superlatives: claim.superlatives,
      gaps: claim.gaps,
      reasons: claim.reasons,
      waivers: claim.waivers,
      caveats: claim.caveats,
      receipts: receiptsForClaim(model, claim),
    })),
    waivers: model.claimsEval.waivers,
    rendered: renderedHashes,
    limits: [
      'Local prototype evidence: the same host produced the checks, receipts and bundle; this is not independent verification.',
      'No GitHub/Sigstore attestation, transparency-log entry, or SLSA build level is claimed.',
      'Signatures bind the bundle to the embedded key; they do not prove signer identity unless the key is anchored in verify/keys.',
      'Verified claims are limited to the named checks, tools, platform and raw outputs in this bundle.',
    ],
  };
}

/**
 * Render every deterministic artifact from a verified model.
 * @returns {{files: Record<string,string>, evidence: object}}
 */
export function renderAll(model) {
  const files = {
    'CHANGELOG.md': renderChangelog(model),
    'README.md': renderReadme(model),
    'VERIFICATION.md': renderVerification(model),
    'VERIFY.md': renderVerify(model),
  };
  const renderedHashes = {};
  for (const name of sortByCodePoint(Object.keys(files))) {
    const bytes = Buffer.from(files[name], 'utf8');
    renderedHashes[name] = { sha256: sha256Hex(bytes), size: bytes.length };
  }
  const evidence = buildEvidenceRecord(model, renderedHashes);
  files['CHANGELOG.evidence.json'] = prettyJson(evidence);
  return { files, evidence };
}

export const RENDERED_FILES = Object.freeze(['CHANGELOG.md', 'CHANGELOG.evidence.json', 'README.md', 'VERIFICATION.md', 'VERIFY.md']);
