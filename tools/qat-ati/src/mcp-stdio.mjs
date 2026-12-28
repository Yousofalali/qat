import readline from 'node:readline';

/**
 * Transport binding for the QAT MCP middleware: newline-delimited JSON-RPC
 * over stdin/stdout (the MCP stdio transport). Every inbound message goes
 * through the gate; every outbound response carries a seal.
 */
export function attachStdio(proxy, { input = process.stdin, output = process.stdout } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n'); return; }
    try {
      const res = await proxy.handleMessage(msg);
      output.write(JSON.stringify(res) + '\n');
    } catch (e) {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: String(e.message || e) } }) + '\n');
    }
  });
  return rl;
}
