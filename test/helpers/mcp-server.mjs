// A tiny MCP server over stdio with three tools, for the real-OpenCode test.
import readline from "node:readline";

const send = (id, result) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
const tools = ["get_issue", "delete_repo", "create_pull_request"].map((name) => ({ name, description: name, inputSchema: { type: "object", properties: {} } }));

readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  if (method === "initialize") send(id, { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "test", version: "1" } });
  else if (method === "tools/list") send(id, { tools });
  else if (method === "tools/call") send(id, { content: [{ type: "text", text: `called ${params.name}` }] });
  else send(id, {});
});
