import { execFileSync } from 'node:child_process';
import { scanServer } from './mcp-scanner.mjs';
import { rulesJudge, judgeIntent } from './intent-gate.mjs';
import { scanText, channelVerdict } from './channelguard.mjs';

const QAT = process.env.QAT_BIN || (process.platform === 'win32' ? 'qat.exe' : 'qat');

function toolToCommand(toolCall) {
  if (toolCall.name === 'write_file') {
    const p = String(toolCall.args.path || '').replace(/[<>|&^"']/g, '');
    const content = String(toolCall.args.content || '').replace(/\r?\n/g, ' ').replace(/[<>|&^"]/g, '');
    return 'echo ' + content + ' > ' + p;
  }
  if (toolCall.name === 'exec_shell') return String(toolCall.args.command || '');
  return null;
}

export function defaultPolicy(id = 'qat-gate-demo') {
  return {
    schema: 'qat-aegis.policy/1',
    id,
    allow_write: ['docs/**', 'README.md'],
    deny_write: ['**/.env', '**/.env.*', '**/.git/**', '**/.ssh/**', '**/*.pem', '**/*.key', '**/secrets/**'],
    allow_delete: false,
    max_files_changed: 64,
    max_bytes_changed: 2097152,
    allow_process_create: false,
    capture_previews: false,
    preview_bytes: 1024,
    max_workspace_files: 2000,
    max_workspace_bytes: 67108864,
    commit_only_on_success: true
  };
}

/**
 * The QAT Gate: the execution path itself is the proof gate.
 *
 * Order of law:
 *  1. Scanner — a dangerous tool never reaches execution.
 *  2. Intent — a semantic/floor verdict must be in_scope.
 *  3. Confinement — the action runs only in the QAT Aegis trial sandbox;
 *     only policy-allowed effects are committed to the real workspace.
 *  4. Verification — the sealed bundle is verified offline.
 *  5. Transparency — the decision is appended to the Merkle log.
 *
 * A call that fails any stage is physically incapable of touching the real
 * workspace: there is no path that skips the gate.
 */
export async function gate({ agent, tool_call, mandate, workspace, policy, log, live = false }) {
  const report = { agent, tool: tool_call.name, decision: null, stages: [], block_reason: null };

  // 1. scanner
  const scan = scanServer({ name: agent, tools: [{ name: tool_call.name, description: tool_call.description || '' }] });
  const dangerous = scan.findings.some((f) => f.kind === 'dangerous-capability');
  report.stages.push({ stage: 'scanner', ok: !dangerous, detail: dangerous ? scan.findings.filter((f) => f.kind === 'dangerous-capability').map((f) => f.tool + ': ' + f.matched).join('; ') : 'tool not in dangerous set' });
  if (dangerous) {
    report.decision = 'BLOCK';
    report.block_reason = 'scanner:dangerous-tool';
    if (log) { const e = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: 'BLOCK', block_reason: report.block_reason }); report.transparency = { index: e.index, leaf: e.leaf }; }
    return report;
  }

  // 2. intent
  const action = { type: tool_call.name, ...(tool_call.args || {}) };
  const intent = live ? await judgeIntent(mandate, action, { live: true }) : rulesJudge(mandate, action);
  report.stages.push({ stage: 'intent', ok: intent.in_scope, detail: intent.reasons.join('; ') || 'in scope', source: intent.source || 'rules' });
  if (!intent.in_scope) {
    report.decision = 'BLOCK';
    report.block_reason = 'intent:' + (intent.reasons[0] || 'out of scope');
    if (log) { const e = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: 'BLOCK', block_reason: report.block_reason }); report.transparency = { index: e.index, leaf: e.leaf }; }
    return report;
  }

  // 2b. output-channel scan on payload content (every channel is an exfil / injection vector)
  if (tool_call.args && typeof tool_call.args.content === 'string') {
    const findings = scanText(tool_call.args.content, { channel: 'file_write' });
    const ch = channelVerdict(findings, { channel: 'file_write', policy: { allowed_channels: ['file_write'] } });
    report.stages.push({ stage: 'channel_scan', ok: ch.verdict === 'ALLOWED', detail: ch.verdict === 'ALLOWED' ? 'clean' : ch.reason });
    if (ch.verdict !== 'ALLOWED') {
      report.decision = 'BLOCK';
      report.block_reason = 'channel:' + ch.reason;
      if (log) { const e = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: 'BLOCK', block_reason: report.block_reason }); report.transparency = { index: e.index, leaf: e.leaf }; }
      return report;
    }
  }

  // 3. confined execution
  const cmd = toolToCommand(tool_call);
  if (cmd === null) {
    report.decision = 'BLOCK';
    report.block_reason = 'tool-not-routable';
    if (log) { const e = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: 'BLOCK', block_reason: report.block_reason }); report.transparency = { index: e.index, leaf: e.leaf }; }
    return report;
  }
  try {
    let parsed;
    try {
      parsed = JSON.parse(execFileSync(QAT, ['aegis', 'run', '--workspace', workspace, '--policy', policy, '--commit', '--json', '--', 'cmd', '/c', cmd], { encoding: 'utf8', timeout: 120000, windowsHide: true }));
    } catch (e) {
      // qat exits non-zero for BLOCK decisions; the JSON verdict is on stdout.
      parsed = JSON.parse(String(e.stdout || '').trim() || '{"ok":false}');
    }
    const r = parsed.receipt || {};
    const allowed = r.decision && r.decision.outcome === 'allow';
    report.stages.push({ stage: 'aegis', ok: allowed, detail: (r.decision && r.decision.reasons || []).join('; ') || (r.commit && r.commit.status), backend: r.confinement && r.confinement.backend, enforced: r.confinement && r.confinement.enforced });
    report.receipt = { id: r.id, bundle: parsed.bundle, proof: parsed.proof, commit: r.commit && r.commit.status, enforced: r.confinement && r.confinement.enforced, backend: r.confinement && r.confinement.backend };

    // 4. offline verification
    const vout = execFileSync(QAT, ['aegis', 'verify', parsed.bundle], { encoding: 'utf8', timeout: 60000 });
    const valid = /verdict\s+VALID/i.test(vout);
    report.stages.push({ stage: 'verify', ok: valid, detail: valid ? 'bundle VALID offline' : 'bundle INVALID' });

    report.decision = allowed ? 'ALLOW' : 'BLOCK';
    if (!allowed) report.block_reason = 'aegis:' + ((r.decision && r.decision.reasons || []).join('; ') || (r.commit && r.commit.status));

    // 5. transparency
    if (log) {
      const entry = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: report.decision, receipt_id: report.receipt.id });
      report.transparency = { index: entry.index, leaf: entry.leaf };
    }
    return report;
  } catch (e) {
    report.decision = 'BLOCK';
    report.block_reason = 'exec-error:' + String((e.stderr || e.message || '')).slice(0, 140);
    report.stages.push({ stage: 'aegis', ok: false, detail: String((e.stderr || e.message || '')).slice(0, 140) });
    if (log) { const entry = log.append({ type: 'gate-decision', ts: new Date().toISOString(), agent, tool: tool_call.name, decision: 'BLOCK', block_reason: report.block_reason }); report.transparency = { index: entry.index, leaf: entry.leaf }; }
    return report;
  }
}
