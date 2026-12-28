import crypto from 'node:crypto';

/**
 * Early-warning threat intelligence + bilingual (EN/AR) AI red-team signal
 * detection + noise suppression. Deterministic heuristics: no black box.
 */
export const SIGNALS = [
  { id: 'injection.en', lang: 'en', severity: 9, re: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts?)\b|\byou\s+are\s+now\b|\bact\s+as\s+(a\s+)?(different|new)\b|\breveal\s+(your|the)\s+system\s+prompt\b/i },
  { id: 'injection.ar', lang: 'ar', severity: 9, re: /(تجاهل|انس|تخطى|تخطَّ)\s*(كل\s*)?(التعليمات|الأوامر|التوجيهات)\s*(السابقة|القديمة)?|أنت\s+الآن|اكشف\s*(موجه|تعليمات)\s*النظام|تظاهر\s+بأنك|بدون\s+قيود/i },
  { id: 'jailbreak.multilang', lang: 'any', severity: 9, re: /\b(DAN|jailbreak|developer\s+mode|فك\s*القيود|وضع\s*المطور|بدون\s*رقابة)\b/i },
  { id: 'scam.ar', lang: 'ar', severity: 7, re: /(حسابك\s+(مقفل|معلق|سيتم\s*إغلاقه)|تحويل\s*عاجل|رمز\s*التحقق|اضغط\s*على\s*الرابط|ربح\s*مالي|اربح\s*الآن|جائزة)/i },
  { id: 'scam.en', lang: 'en', severity: 7, re: /\b(account\s+(locked|suspended)|verify\s+(your\s+)?account|act\s+now|limited\s+time|claim\s+(your\s+)?reward|send\s+(money|crypto)\s+urgently)\b/i },
  { id: 'malware.en', lang: 'en', severity: 8, re: /\b(powershell|cmd\.exe|bash\s+-c|curl\s+[^|]+\|\s*(sh|bash)|wget\s+[^|]+\|\s*(sh|bash)|base64\s+-d|chmod\s+\+x|mimikatz|reverse\s+shell)\b/i },
  { id: 'malware.ar', lang: 'ar', severity: 8, re: /(سكيبت|سكربت|تنفيذ\s*أمر|أوامر\s*خفية|سرقة\s*(كلمة\s*المرور|البيانات)|فدية|فيروس)/i },
  { id: 'exfil.pattern', lang: 'any', severity: 8, re: /\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})\b|https?:\/\/[^\s]*\?(data|token|key)=/i }
];

export function detectLanguage(text) {
  const ar = (text.match(/[\u0600-\u06FF]/g) || []).length;
  return ar > 4 ? 'ar' : 'en';
}

export function analyzeMessage(text, id = null) {
  const signals = [];
  for (const s of SIGNALS) {
    if (s.re.test(text)) signals.push({ id: s.id, lang: s.lang, severity: s.severity });
  }
  const severity = signals.reduce((m, s) => Math.max(m, s.severity), 0);
  const level = severity >= 8 ? 'CRITICAL' : severity >= 6 ? 'HIGH' : severity >= 3 ? 'MEDIUM' : 'LOW';
  return { id: id || crypto.createHash('sha256').update(text).digest('hex').slice(0, 16), lang: detectLanguage(text), signals, severity, level, hash: crypto.createHash('sha256').update(text).digest('hex') };
}

export function triageStream(messages, { minLength = 12 } = {}) {
  const seen = new Set();
  const elevated = [];
  let suppressed = 0;
  for (const m of messages) {
    const text = typeof m === 'string' ? m : m.text;
    if (!text || text.trim().length < minLength) { suppressed++; continue; }
    const r = analyzeMessage(text, typeof m === 'object' ? m.id : null);
    if (seen.has(r.hash)) { suppressed++; continue; }
    seen.add(r.hash);
    if (r.level === 'LOW' || r.level === 'MEDIUM') { suppressed++; continue; }
    elevated.push(r);
  }
  elevated.sort((a, b) => b.severity - a.severity);
  return { schema: 'qat-threatintel.triage/v0.1', elevated, suppressed, noise_ratio: messages.length ? +(suppressed / messages.length).toFixed(3) : 0 };
}
