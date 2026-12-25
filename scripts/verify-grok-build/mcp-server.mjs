/** A minimal stdio MCP server with two harmless tools, for the verify cases. */
import { createInterface } from "node:readline";

const TOOLS = ["get_issue", "delete_issue"].map((name) => ({ name, description: name, inputSchema: { type: "object", properties: {} } }));
createInterface({ input: process.stdin }).on("line", (line) => {
  const m = JSON.parse(line);
  if (m.id === undefined) return;
  const result =
    m.method === "initialize"
      ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "fake", version: "1" } }
      : m.method === "tools/list"
        ? { tools: TOOLS }
        : m.method === "tools/call"
          ? { content: [{ type: "text", text: `MCP-RAN ${m.params.name}` }] }
          : {};
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: m.id, result })}\n`);
});
