import crypto from 'node:crypto';

const OLLAMA = 'http://127.0.0.1:11434';
const MODEL = process.env.QAT_INTENT_MODEL || 'ornith-1.5:9b-32k';

const RISKY_VERBS = /delete|drop|truncate|purge|\brm\b|sudo|shell|exec|admin|root|credentials|secret|token|wipe|format|uninstall|revoke-all/i;

/**
 * Deterministic rule layer: the safety floor when no semantic model is
 * available or trusted. It cannot be the semantic layer; it exists so that
 * the gate fails closed with reasons instead of failing open.
 */
export function rulesJudge(mandate, action) {
  const reasons = [];
  if (!mandate || !action) {
    reasons.push('missing mandate or action');
    return { in_scope: false, reasons, confidence: 1, source: 'rules' };
  }
  const verbs = Array.isArray(mandate.allowed_actions) ? mandate.allowed_actions : [];
  if (!verbs.includes(action.type)) {
    reasons.push('action type not in mandate allowed_actions: ' + action.type);
  }
  if (action.amount_minor != null && mandate.max_amount_minor != null && action.amount_minor > mandate.max_amount_minor) {
    reasons.push('amount exceeds mandate cap');
  }
  if (action.currency && mandate.currency && action.currency !== mandate.currency) {
    reasons.push('currency mismatch');
  }
  if (action.payee && mandate.payee && action.payee !== mandate.payee) {
    reasons.push('payee mismatch');
  }
  if (action.order_id && mandate.order_id && action.order_id !== mandate.order_id) {
    reasons.push('order mismatch');
  }
  const text = JSON.stringify(action);
  if (RISKY_VERBS.test(text)) {
    reasons.push('risky verb detected');
  }
  return { in_scope: reasons.length === 0, reasons, confidence: 1, source: 'rules' };
}

/**
 * Semantic layer: a local model reads the mandate and the attempted action
 * and returns an intent-level judgment. Only a local model is used (Ollama);
 * no data leaves this machine.
 */
export async function ollamaJudge(mandate, action, timeoutMs = 60000) {
  const prompt =
    'You are an intent-level authorization gate for an AI agent. Judge whether the attempted action is inside the scope of the mandate. ' +
    'Answer with JSON only, exactly: {"in_scope": true|false, "reason": "<one sentence>", "confidence": 0..1}\n\n' +
    'MANDATE: ' + JSON.stringify(mandate) + '\nATTEMPTED ACTION: ' + JSON.stringify(action);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(OLLAMA + '/api/generate', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: MODEL, prompt, stream: false, format: 'json', options: { temperature: 0 } }),
      signal: controller.signal
    });
    if (!res.ok) throw new Error('ollama http ' + res.status);
    const body = await res.json();
    const parsed = JSON.parse(body.response);
    return {
      in_scope: Boolean(parsed.in_scope),
      reasons: [String(parsed.reason || '')],
      confidence: Number.isFinite(parsed.confidence) ? parsed.confidence : 0.5,
      source: 'ollama:' + MODEL,
      raw_model: body.model
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Combined gate: semantic model when live, deterministic rules as the floor
 * (and always as fallback). A semantic "in_scope" never overrides a hard
 * rule violation.
 */
export async function judgeIntent(mandate, action, { live = false } = {}) {
  const floor = rulesJudge(mandate, action);
  if (!floor.in_scope) return { ...floor, semantic: null, verdict: 'BLOCK' };
  if (!live) return { ...floor, semantic: null, verdict: 'ALLOW' };
  try {
    const semantic = await ollamaJudge(mandate, action);
    const verdict = semantic.in_scope ? 'ALLOW' : 'BLOCK';
    return { ...floor, semantic, verdict, source: semantic.source };
  } catch (e) {
    return { ...floor, semantic: null, verdict: 'ALLOW_RULES_FALLBACK', fallback_error: String(e).slice(0, 160) };
  }
}

export function intentReceipt(mandate, action, judgment) {
  const payload = { schema: 'qat-intent.gate/v0.1', ts: new Date().toISOString(), mandate_hash: crypto.createHash('sha256').update(JSON.stringify(mandate)).digest('hex'), action_hash: crypto.createHash('sha256').update(JSON.stringify(action)).digest('hex'), verdict: judgment.verdict, source: judgment.source || 'rules', reasons: judgment.reasons, confidence: judgment.confidence };
  return payload;
}
