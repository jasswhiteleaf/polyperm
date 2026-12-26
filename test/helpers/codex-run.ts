import { spawn } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

/** What a real `codex exec` did with a command its model asked to run. */
export type CodexRan = "ran" | "refused" | "asked";

/**
 * Runs `codex exec` in `cwd` against a fake model API on 127.0.0.1 that asks
 * for each command in turn, so the real binary decides. `home` is a throwaway
 * CODEX_HOME whose config.toml already trusts `cwd`; nothing signs in.
 */
export async function runCodex(bin: string, opts: { cwd: string; home: string; commands: string[] }): Promise<CodexRan[]> {
  const { commands } = opts;
  const answers = new Map<string, string>();
  let turn = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      if (!req.url?.endsWith("/responses")) return void res.writeHead(404).end("{}");
      const { input = [] } = JSON.parse(body) as { input?: { type: string; call_id?: string; output?: unknown }[] };
      for (const i of input) if (i.type === "function_call_output") answers.set(i.call_id!, JSON.stringify(i.output));
      const n = turn++;
      const item =
        n < commands.length
          ? { type: "function_call", id: `f${n}`, call_id: `c${n}`, name: "exec_command", arguments: JSON.stringify({ cmd: commands[n] }) }
          : { type: "message", id: "m", role: "assistant", content: [{ type: "output_text", text: "done" }] };
      const send = (e: { type: string }) => res.write(`event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`);
      res.writeHead(200, { "content-type": "text/event-stream" });
      const id = `r${n}`;
      send({ type: "response.created", response: { id } } as { type: string });
      send({ type: "response.output_item.done", output_index: 0, item } as { type: string });
      send({ type: "response.completed", response: { id, output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } } } as { type: string });
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`;
  const provider = `{ name = "fake", base_url = "${url}", wire_api = "responses", env_key = "FAKE_KEY" }`;
  const args = ["exec", "--skip-git-repo-check", "-c", 'model="fake"', "-c", 'model_provider="fake"', "-c", `model_providers.fake=${provider}`, "go"];
  const js = bin.endsWith(".js");
  const child = spawn(js ? process.execPath : bin, js ? [bin, ...args] : args, {
    cwd: opts.cwd,
    env: { PATH: process.env.PATH, HOME: opts.home, CODEX_HOME: opts.home, FAKE_KEY: "x", NO_PROXY: "127.0.0.1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", (d) => (output += d));
  child.stderr.on("data", (d) => (output += d));
  const timer = setTimeout(() => child.kill("SIGKILL"), 90_000);
  await new Promise((r) => child.on("close", r));
  clearTimeout(timer);
  server.closeAllConnections();
  server.close();

  return commands.map((c, i) => {
    const a = answers.get(`c${i}`);
    if (a === undefined) throw new Error(`no answer for ${c}\n${output}`);
    if (/approval request failed/.test(a)) return "asked";
    if (/Rejected\(/.test(a)) return "refused";
    if (/Process exited with code/.test(a)) return "ran";
    throw new Error(`can't read the answer for ${c}: ${a}\n${output}`);
  });
}
