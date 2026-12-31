import { canonicalize, hashCanonical } from '../lib/canonical.mjs';

export const SCANNER_SCHEMA = 'qat-mcp.scan/v0.1';

const EXEC_PATTERNS = [
  /(^|\/|\s)(bash|sh|zsh|powershell|pwsh|cmd)(\.exe)?$/i,
  /exec|shell|spawn|eval|system|terminal|cli|sudo|admin|root/i
];

const GATED_PATTERNS = [
  /write_file|write-file|edit_file|replace|create_file|append/i,
  /delete|remove|unlink|rm\b|truncate|purge/i,
  /http_request|fetch|curl|wget|request|download|upload/i,
  /read_file|read-file|cat\b|sed\b|awk\b/i,
  /secret|token|credential|api_key|password|private_key/i
];

const PROMPT_INJECTION_SINKS = [/browser|web_page|url|link|html|markdown|email|message|chat|content|summar/i];

export function scanServer(server) {
  const findings = [];
  const tools = Array.isArray(server.tools) ? server.tools : [];
  for (const tool of tools) {
    const name = tool.name || tool.id || 'unnamed';
    const desc = (tool.description || '') + ' ' + (tool.inputSchema ? JSON.stringify(tool.inputSchema) : '');
    for (const re of EXEC_PATTERNS) {
      if (re.test(name) || re.test(desc)) {
        findings.push({ tool: name, severity: 'high', kind: 'dangerous-capability', matched: re.source, snippet: String(re.exec(name) || re.exec(desc) || [''])[0] });
        break;
      }
    }
    for (const re of GATED_PATTERNS) {
      if (re.test(name) || re.test(desc)) {
        findings.push({ tool: name, severity: 'medium', kind: 'gated-capability', matched: re.source });
        break;
      }
    }
    for (const re of PROMPT_INJECTION_SINKS) {
      if (re.test(name) || re.test(desc)) {
        findings.push({ tool: name, severity: 'medium', kind: 'injection-sink', matched: re.source });
        break;
      }
    }
  }
  const missing = [];
  if (!server.allowlist || !Array.isArray(server.allowlist) || server.allowlist.length === 0) {
    missing.push('no tool allowlist declared');
    findings.push({ tool: '*', severity: 'high', kind: 'missing-allowlist' });
  }
  const report = {
    schema: SCANNER_SCHEMA,
    server: server.name || server.id || 'unnamed-server',
    scanned_at: new Date().toISOString(),
    tools_scanned: tools.length,
    findings,
    missing_controls: missing,
    risk: findings.some((f) => f.severity === 'high') ? 'high' : findings.length ? 'medium' : 'low',
    manifest_hash: hashCanonical(server)
  };
  report.suggested_policy = {
    id: 'qat-policy/mcp-' + report.server,
    allow_tools: tools.filter((t) => !findings.some((f) => f.tool === (t.name || t.id))).map((t) => t.name || t.id),
    deny_tools: findings.filter((f) => f.kind === 'dangerous-capability' || f.kind === 'missing-allowlist').map((f) => f.tool),
    gate_through_policy: findings.filter((f) => f.kind === 'gated-capability').map((f) => f.tool),
    deny_patterns: EXEC_PATTERNS.map((r) => r.source)
  };
  return report;
}
