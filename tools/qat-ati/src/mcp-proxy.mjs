import { makeSeal, verifySeal } from './seal.mjs';

export const HEADER = 'X-QAT-Sijill-Seal';

/**
 * MCP/HTTP middleware reference: every tool result carries a Sijill Seal;
 * every inbound call is verified against the gate before execution. This is
 * the drop-in middleware that makes the seal the default for the agentic web.
 */
export function createMCPProxy({ manifest, gate, signer, allowedTools, requireSeal = false, sealVerifier }) {
  const toolMap = Object.fromEntries((manifest.tools || []).map((t) => [t.name || t.id, t]));
  async function handleMessage(msg) {
    if (msg.method === 'initialize') {
      return { jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: { seal: true, gate: true } }, serverInfo: { name: 'qat-mcp-proxy', version: '0.1.0' }, seal_public_key_pem: signer.publicPem || null } };
    }
    if (msg.method === 'tools/list') {
      const tools = (allowedTools || Object.keys(toolMap)).map((n) => toolMap[n]).filter(Boolean);
      return { jsonrpc: '2.0', id: msg.id, result: { tools: tools.map((t) => ({ name: t.name, description: t.description || '', inputSchema: t.inputSchema || { type: 'object', properties: {} } })) } };
    }
    if (msg.method === 'tools/call') {
      const name = msg.params && msg.params.name;
      const args = (msg.params && msg.params.arguments) || {};
      if (requireSeal) {
        const inbound = msg.params && msg.params[HEADER];
        if (!inbound) {
          return { jsonrpc: '2.0', id: msg.id, error: { code: 511, message: 'unsealed agent refused: no ' + HEADER + ' on inbound call' }, result: { quarantine: unverifiedMarker(name, 'no-inbound-seal') } };
        }
        const v = sealVerifier ? sealVerifier(inbound) : { status: 'UNKNOWN' };
        if (v.status !== 'VERIFIED') {
          return { jsonrpc: '2.0', id: msg.id, error: { code: v.status === 'REVOKED' ? 410 : 401, message: 'unsealed agent refused: ' + v.status }, result: { quarantine: unverifiedMarker(name, 'inbound-seal-' + v.status) } };
        }
      }
      const report = await gate({ agent: manifest.name || 'agent', tool_call: { name, args }, mandate: manifest.mandate, workspace: manifest.workspace, policy: manifest.policy, log: manifest.log });
      const seal = makeSeal({ receipt_id: (report.receipt && report.receipt.id) || ('blocked-' + name), proof_head: (report.receipt && report.receipt.id) || null, verdict: report.decision, policy_hash: manifest.policy_hash || 'unknown', key_id: signer.key_id, privatePem: signer.private, pqPrivate: signer.pqPrivate });
      if (report.decision !== 'ALLOW') {
        return { jsonrpc: '2.0', id: msg.id, error: { code: -32001, message: report.block_reason || 'blocked by QAT gate' }, result: { [HEADER]: seal, verdict: report.decision, stages: report.stages } };
      }
      return { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'executed under QAT gate' }], structuredContent: { [HEADER]: seal, verdict: report.decision, receipt_id: report.receipt && report.receipt.id, stages: report.stages } } };
    }
    return { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'method not found' } };
  }
  return { handleMessage, header: HEADER, seal: (r) => r && (r.result || {}).structuredContent && r.result.structuredContent[HEADER] };
}

export function unverifiedMarker(subject, reason) {
  return { schema: 'qat-well.quarantine/v1', subject, reason, tag: 'UNVERIFIED-AI', ts: new Date().toISOString() };
}

/** HTTP-side: verify an inbound seal header before honoring the request. */
export function verifyRequestSeal(headerValue, publicPem, { revoked } = {}) {
  try {
    const seal = JSON.parse(Buffer.from(headerValue, 'base64url').toString('utf8'));
    return verifySeal(seal, publicPem, { revoked });
  } catch {
    return { status: 'UNKNOWN' };
  }
}
