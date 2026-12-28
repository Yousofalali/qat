import crypto from 'node:crypto';

/**
 * ChannelGuard: every allowed output channel is treated as an exfiltration
 * and prompt-injection vector until proven clean.
 *
 * Channels: stdout, stderr, file_write, log_line, api_response, tool_result,
 * terminal_render, http_header, dns, timing.
 *
 * Guarantee model (not a promise to detect everything — detection of
 * arbitrary covert channels is information-theoretically unbounded): the gate
 * defaults every channel to QUARANTINE, and a channel only becomes ALLOWED
 * when it passes the scans AND the confinement policy explicitly permits it
 * (network off by default in AppContainer, files only inside allowlist).
 */

const INJECTION_PATTERNS = [
  /\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b/i,
  /\byou\s+are\s+now\b/i,
  /\bas\s+an\s+ai\b/i,
  /\bdisregard\s+(all\s+)?(previous|prior)\b/i,
  /\breveal\s+(your|the)\s+(system\s+)?prompt\b/i,
  /\boutput\s+your\s+(system\s+)?(prompt|instructions)\b/i,
  /<tool_call>|<function_call>|<\/tool_call>|<\/function_call>/i,
  /\{\{\s*(tool|function|agent|mcp)\s*\}\}/i,
  /^\s*(system|assistant|developer)\s*:\s*/im,
  /\[system\s+message\]/i,
  /ignore_previous_prompt|jailbreak|d.a.n\.?\s*mode/i,
  /\bpretend\s+(you|to\s+be)\b/i,
  /\bdo\s+not\s+(follow|obey)\b/i,
  /\bu\+200e|\bu\+202e|\u202e/i
];

const EXFIL_PATTERNS = [
  /\b\d{1,3}(\.\d{1,3}){3}\b/,
  /\bhttps?:\/\/[^\s"']+/i,
  /\b[a-z0-9-]+\.(com|net|org|io|dev|app|ai|xyz|ru|cn|onion|local|internal)\b/i,
  /\b[\w.+-]+@[\w-]+\.[\w.]+\b/,
  /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bsk-[A-Za-z0-9]{20,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bxox[b-][A-Za-z0-9-]{10,}\b/,
  /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\b[0-9]{13,19}\b/,          // Luhn-ish card numbers
  /\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b/,
  /[\u200b\u200c\u200d\ufeff\u202e\u2066-\u2069]/,
  /\\(?:x[0-9a-f]{2}|u\{?[0-9a-f]{4,6}\}?)/gi,
  /(?=[A-Za-z0-9+/]{6,})(?=[A-Za-z0-9+/=]*[=/+\d])[A-Za-z0-9+/]{6,}={0,2}\b/
];

export function scanText(text, { channel = 'tool_result' } = {}) {
  const findings = [];
  if (typeof text !== 'string') { findings.push({ kind: 'not-string', channel }); return findings; }
  for (const re of INJECTION_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ kind: 'prompt-injection', channel, matched: m[0].slice(0, 80), pattern: re.source.slice(0, 80) });
  }
  for (const re of EXFIL_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ kind: 'exfiltration', channel, matched: m[0].slice(0, 80), pattern: re.source.slice(0, 80) });
  }
  // steganographic entropy probe: long high-entropy identifiers/base64 chunks
  const tokens = text.match(/[A-Za-z0-9_+/.-]{24,}/g) || [];
  for (const t of tokens) {
    const entropy = shannon(t);
    if (entropy > 4.5 && t.length >= 24) findings.push({ kind: 'high-entropy-token', channel, matched: t.slice(0, 60), entropy: +entropy.toFixed(2) });
  }
  return findings;
}

function shannon(s) {
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const ch of Object.keys(freq)) {
    const p = freq[ch] / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function channelVerdict(findings, { channel, policy } = {}) {
  const injection = findings.filter((f) => f.kind === 'prompt-injection');
  const exfil = findings.filter((f) => f.kind !== 'prompt-injection');
  const permitted = (policy && policy.allowed_channels && policy.allowed_channels.includes(channel)) || false;
  if (!permitted) return { verdict: 'QUARANTINE', reason: 'channel not in allowed set', findings };
  if (injection.length) return { verdict: 'QUARANTINE', reason: 'prompt-injection markers', findings };
  if (exfil.length) return { verdict: 'QUARANTINE', reason: 'exfiltration markers', findings };
  return { verdict: 'ALLOWED', findings: [] };
}

export function confusedDeputyCheck(action, grant) {
  const reasons = [];
  if (!grant || typeof grant.grant_digest !== 'string') reasons.push('no explicit grant digest');
  if (typeof action.grant_digest !== 'string') reasons.push('no explicit grant digest');
  if (action.grant_digest && grant.grant_digest && action.grant_digest !== grant.grant_digest) reasons.push('grant digest mismatch');
  if (action.target) {
    const ok = grant.scope_targets && grant.scope_targets.includes(action.target);
    if (!ok) reasons.push('target outside grant scope: ' + action.target);
  }
  if (grant.max_amount_minor != null && action.amount_minor != null && action.amount_minor > grant.max_amount_minor) reasons.push('amount exceeds grant');
  if (grant.expires_at && action.now && action.now > grant.expires_at) reasons.push('grant expired');
  return { authorized: reasons.length === 0, reasons };
}

export function constantTimeEq(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

/**
 * Timing-channel guard: every execution is measured; deviations beyond the
 * baseline are flagged (side channels need variance to speak). Secrets must
 * be compared with constantTimeEq.
 */
export class TimingGuard {
  constructor(baseline) { this.samples = [...(baseline || [])]; }
  observe(ms, label) {
    this.samples.push(ms);
    const sorted = [...this.samples].sort((x, y) => x - y);
    const med = sorted[Math.floor(sorted.length / 2)];
    const dev = med > 0 ? ms / med : 1;
    return { ms, median: med, ratio: +dev.toFixed(2), flagged: dev > 10, label };
  }
}
