import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stringify } from "yaml";
import { compile, writeFiles } from "../../src/compile.js";

/**
 * Runs a real `opencode run` with no model and no account: a fake
 * OpenAI-style API on 127.0.0.1 answers each turn with the next scripted tool
 * call, and OpenCode decides whether to run it from the compiled config.
 */

export type Verdict = "ran" | "denied" | "asked";
export interface Step {
  tool: "shell" | "read" | "write" | "webfetch" | "mcp";
  /** Command, path, URL or tool name. `$HOME` and `$ROOT` are filled in. */
  value: string;
}

export function majorVersion(bin: string): number {
  const out = spawnSync(bin, ["--version"], { encoding: "utf8" }).stdout;
  return Number(/(\d+)\.\d+\.\d+/.exec(out)?.[1]);
}

function call(step: Step, value: string, v2: boolean): { name: string; input: Record<string, unknown> } {
  switch (step.tool) {
    case "shell":
      return { name: v2 ? "shell" : "bash", input: { command: value, description: "test" } };
    case "read":
      return { name: "read", input: v2 ? { path: value } : { filePath: value } };
    case "write":
      return { name: "write", input: { ...(v2 ? { path: value } : { filePath: value }), content: "changed\n" } };
    case "webfetch":
      return { name: "webfetch", input: { url: value, format: "text" } };
    case "mcp":
      // OpenCode 2 calls MCP tools from a small program.
      return v2 ? { name: "execute", input: { code: `return await tools.github.${value}({})` } } : { name: `github_${value}`, input: {} };
  }
}

function fakeApi(calls: ReturnType<typeof call>[], answers: Map<number, string>): http.Server {
  return http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (!req.url!.includes("chat/completions")) {
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end("fetched page");
      }
      const j = JSON.parse(body) as { tools?: unknown[]; messages: { role: string; content: unknown }[] };
      const results = j.tools?.length ? j.messages.filter((m) => m.role === "tool") : [];
      results.forEach((m, i) => answers.set(i, typeof m.content === "string" ? m.content : JSON.stringify(m.content)));
      const next = j.tools?.length ? calls[results.length] : undefined;
      const delta = next
        ? { role: "assistant", tool_calls: [{ index: 0, id: `call_${results.length}`, type: "function", function: { name: next.name, arguments: JSON.stringify(next.input) } }] }
        : { role: "assistant", content: "done" };
      const chunk = (choice: object) => `data: ${JSON.stringify({ id: "x", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, ...choice }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } })}\n\n`;
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(`${chunk({ delta, finish_reason: null })}${chunk({ delta: {}, finish_reason: next ? "tool_calls" : "stop" })}data: [DONE]\n\n`);
    });
  });
}

export interface RunOptions {
  policy: object;
  steps: Step[];
  /** Approve whatever would ask, so one run can go through many steps. Denies still hold. */
  auto?: boolean;
  /** Folder to start in, from the repository root. */
  cwd?: string;
  /** False leaves the folder outside any git repository. */
  git?: boolean;
  /** More of the user's own config. */
  userConfig?: object;
}

const FILES = [".env", "deep/.env", "secrets/k.txt", "deep/secrets/k.txt", "a/b.txt", "a/x/y/b.txt", "docs/guide.md", "2026", "pkg/index.ts", ".github/workflows/ci.yml", "../home/.ssh/id", "../home/.aws/credentials", "../home/notes.txt"];

export async function runOpenCode(bin: string, opts: RunOptions): Promise<{ verdicts: Verdict[]; output: string }> {
  const v2 = majorVersion(bin) >= 2;
  // Not under the system temp folder, which OpenCode may treat as its own.
  const base = mkdtempSync(join(homedir(), ".polyperm-opencode-"));
  const [root, home] = [join(base, "repo"), join(base, "home")];
  try {
    for (const f of FILES) {
      mkdirSync(dirname(join(root, f)), { recursive: true });
      writeFileSync(join(root, f), `content of ${f}\n`);
    }
    if (opts.git !== false) spawnSync("git", ["init", "-q"], { cwd: root });
    writeFileSync(join(root, "polyperm.yaml"), stringify({ version: 1, targets: ["opencode"], ...opts.policy }));
    writeFiles(root, compile({ root }));

    const answers = new Map<number, string>();
    const calls: ReturnType<typeof call>[] = [];
    const server = fakeApi(calls, answers);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    calls.push(...opts.steps.map((s) => call(s, s.value.replace("$HOME", home).replace("$ROOT", root).replace("$URL", url), v2)));
    const config = {
      model: "fake/m",
      provider: { fake: { npm: "@ai-sdk/openai-compatible", name: "Fake", options: { baseURL: `${url}/v1`, apiKey: "x" }, models: { m: { name: "m", tool_call: true, limit: { context: 100_000, output: 1000 } } } } },
      mcp: { github: { type: "local", command: [process.execPath, fileURLToPath(new URL("./mcp-server.mjs", import.meta.url))], enabled: true } },
      ...opts.userConfig,
    };
    mkdirSync(join(home, ".config/opencode"), { recursive: true });
    writeFileSync(join(home, ".config/opencode/opencode.json"), JSON.stringify(config));

    const child = spawn(bin, ["run", ...(v2 ? ["--standalone"] : []), ...(opts.auto ? ["--auto"] : []), "go"], {
      cwd: join(root, opts.cwd ?? "."),
      env: { PATH: process.env.PATH, HOME: home, TERM: "dumb", NO_PROXY: "127.0.0.1", OPENCODE_DISABLE_AUTOUPDATE: "1", OPENCODE_DISABLE_MODELS_FETCH: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.on("data", (d) => (output += d));
    child.stderr.on("data", (d) => (output += d));
    const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
    await new Promise((r) => child.on("close", r));
    clearTimeout(timer);
    server.closeAllConnections();
    server.close();

    const verdicts = opts.steps.map((s, i): Verdict => {
      const a = answers.get(i);
      if (/permission requested:.*auto-rejecting/.test(output) && i === opts.steps.length - 1) return "asked";
      if (a === undefined) throw new Error(`no answer for ${s.tool} ${s.value}\n${output}`);
      // A tool that is denied outright is hidden, so the model is told it doesn't exist.
      return /specified a rule which prevents|Permission denied:|unavailable tool|Unknown tool|No tool named/.test(a) ? "denied" : "ran";
    });
    return { verdicts, output };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}
