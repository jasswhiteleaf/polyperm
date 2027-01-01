#!/usr/bin/env node
/**
 * Checks Grok Build's permission and sandbox behaviour for real, without a model.
 *
 * A fake chat-completions API on 127.0.0.1 answers each turn with one tool
 * call from a scripted list. The real `grok` binary decides whether to run
 * it, using the project files each case writes. Each case gets a throwaway
 * HOME, the API key is a dummy, and the model only ever points at 127.0.0.1.
 *
 *   GROK_BIN=/path/to/grok node scripts/verify-grok-build/verify.mjs [case-name ...]
 *
 * Needs `grok` on PATH or in GROK_BIN. The sandbox cases need Linux and bubblewrap.
 * Exits 1 if anything differs, so a Grok Build update that changes a
 * behaviour Polyperm relies on shows up here first.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CASES } from "./cases.mjs";

const GROK = process.env.GROK_BIN ?? "grok";
// Not under /tmp: every Grok sandbox profile can write there.
const TMP = "/var/tmp";
const MCP_SERVER = fileURLToPath(new URL("./mcp-server.mjs", import.meta.url));

const call = (name, input) => ({ name, input });
const tools = {
  bash: (command) => call("run_terminal_command", { command, description: "check" }),
  read: (path) => call("read_file", { target_file: path }),
  write: (path) => call("write", { file_path: path, content: "changed\n" }),
  edit: (path) => call("search_replace", { file_path: path, old_string: "secret", new_string: "SECRET" }),
  grep: (pattern, path) => call("grep", { pattern, path }),
  mcp: (tool) => call("use_tool", { tool_name: tool, tool_input: {} }),
  fetch: (url) => call("web_fetch", { url }),
};

function fakeApi(steps, state) {
  return http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const json = (o) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(o));
      };
      if (!req.url.includes("/chat/completions")) return json({ object: "list", data: [{ id: "fake", object: "model" }] });
      const j = JSON.parse(body || "{}");
      // Only drive the main loop: side requests, such as the title, have no tools.
      const main = (j.tools ?? []).length > 2;
      const results = (j.messages ?? []).filter((m) => m.role === "tool");
      if (main) {
        state.tools = j.tools.map((t) => t.function.name);
        for (const m of results) state.seen.set(m.tool_call_id, typeof m.content === "string" ? m.content : JSON.stringify(m.content));
      }
      const step = main ? steps[results.length] : undefined;
      const delta = step
        ? { role: "assistant", content: null, tool_calls: [{ index: 0, id: `call_${results.length}`, type: "function", function: { name: step.name, arguments: JSON.stringify(step.input) } }] }
        : { role: "assistant", content: "DONE" };
      const finish = step ? "tool_calls" : "stop";
      const base = { id: "fake", created: 1, model: "fake" };
      if (!j.stream) {
        return json({ ...base, object: "chat.completion", choices: [{ index: 0, message: delta, finish_reason: finish }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } });
      }
      res.writeHead(200, { "content-type": "text/event-stream" });
      for (const c of [{ index: 0, delta, finish_reason: null }, { index: 0, delta: {}, finish_reason: finish }]) {
        res.write(`data: ${JSON.stringify({ ...base, object: "chat.completion.chunk", choices: [c] })}\n\n`);
      }
      res.end("data: [DONE]\n\n");
    });
  });
}

/** Run Grok once over some steps. Returns each step's answer and Grok's own output. */
async function run(c, root, home, outside, steps) {
  const state = { seen: new Map(), tools: [] };
  const server = fakeApi(steps, state);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  writeFileSync(
    join(home, ".grok/config.toml"),
    [
      "[models]", 'default = "fake"', "[model.fake]", 'model = "fake"',
      `base_url = "http://127.0.0.1:${server.address().port}/v1"`, 'api_key = "dummy"', "context_window = 128000",
      "[features]", "telemetry = false", "web_fetch = true",
      ...(c.mcp ?? []).flatMap((name) => [`[mcp_servers.${JSON.stringify(name)}]`, `command = ${JSON.stringify(process.execPath)}`, `args = [${JSON.stringify(MCP_SERVER)}]`]),
      c.userConfig ?? "", "",
    ].join("\n"),
  );
  const env = {
    PATH: process.env.PATH, HOME: home, TERM: "dumb",
    XAI_API_KEY: "dummy", DISABLE_TELEMETRY: "1", GROK_TELEMETRY_ENABLED: "0", GROK_DISABLE_AUTOUPDATER: "1",
  };
  const args = ["-p", "go", ...(c.trust === false ? [] : ["--trust"]), ...(c.args ?? [])];
  const child = spawn(GROK, args, { cwd: join(root, c.cwd ?? "."), env, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  const timer = setTimeout(() => child.kill("SIGKILL"), 90_000);
  await new Promise((r) => child.on("close", r));
  clearTimeout(timer);
  server.closeAllConnections();
  server.close();
  return { ...state, out };
}

/** What happened to one call: ran, denied by a rule, held for a person, or failed on its own. */
function outcome(step, answer, out) {
  // A question nobody can answer ends a headless turn, so there is no answer.
  if (answer === undefined) return out.includes("permission required:") ? "asked" : "stopped";
  if (step.expectOutput) return answer.includes(step.expectOutput) ? step.expect : "other";
  if (/deny rule/i.test(answer)) return "denied";
  if (/not executed|was blocked|requires approval|cancelled|refused/i.test(answer)) return "asked";
  return "ran";
}

async function runCase(c) {
  const root = mkdtempSync(join(TMP, `grokverify-${c.name}-`));
  const home = mkdtempSync(join(TMP, "grokverify-home-"));
  const outside = mkdtempSync(join(TMP, "grokverify-outside-"));
  mkdirSync(join(home, ".grok"));
  if (c.git !== false) spawnSync("git", ["init", "-q"], { cwd: root });
  writeFileSync(join(outside, "notes.txt"), "secret outside\n");
  const put = (base, files) => {
    for (const [file, text] of Object.entries(files ?? {})) {
      mkdirSync(dirname(join(base, file)), { recursive: true });
      writeFileSync(join(base, file), text);
    }
  };
  put(root, c.files);
  put(home, c.homeFiles);
  for (const [link, to] of Object.entries(c.links ?? {})) symlinkSync(join(root, to), join(root, link));
  let failures = 0;
  const lines = [`\n${c.name}: ${c.about}`];
  const steps = c.steps({ root, home, outside, ...tools });
  // An "asked" call can end a headless turn, so each step gets its own run
  // unless the case says its steps belong together.
  const batches = c.together ? [steps] : steps.map((s) => [s]);
  for (const batch of batches) {
    const r = await run(c, root, home, outside, batch);
    batch.forEach((s, i) => {
      const answer = r.seen.get(`call_${i}`);
      const actual = s.startup ? (r.out.includes(s.startup) ? s.expect : "other") : outcome(s, answer, r.out);
      const ok = actual === s.expect;
      if (!ok) failures++;
      const what = (s.input.command ?? `${s.name} ${s.input.target_file ?? s.input.file_path ?? s.input.tool_name ?? s.input.url ?? `${s.input.pattern} in ${s.input.path ?? "."}`}`)
        .replaceAll(outside, "<outside>").replaceAll(root + "/", "").replaceAll(root, "<root>").replaceAll(home, "~");
      lines.push(`  ${ok ? "ok  " : "DIFF"} expect ${s.expect.padEnd(7)} got ${actual.padEnd(7)} ${what}`);
      if (!ok || process.env.VERBOSE) lines.push(`       answer: ${JSON.stringify(answer)?.slice(0, 300)}\n       output: ${JSON.stringify(r.out).slice(0, 400)}`);
    });
  }
  for (const d of [root, home, outside]) rmSync(d, { recursive: true, force: true });
  console.log(lines.join("\n"));
  return failures;
}

const only = process.argv.slice(2);
const queue = CASES.filter((c) => !only.length || only.includes(c.name));
let failures = 0;
async function worker() {
  for (let c = queue.shift(); c; c = queue.shift()) {
    if (c.needs && !c.needs.every((bin) => ["/usr/bin", "/usr/local/bin", "/bin"].some((d) => existsSync(join(d, bin))))) {
      console.log(`\n${c.name}: skipped, needs ${c.needs.join(" and ")}`);
      continue;
    }
    // Not `failures += await ...`: that reads the count before the wait and loses updates.
    const n = await runCase(c);
    failures += n;
  }
}
await Promise.all(Array.from({ length: Number(process.env.JOBS ?? 4) }, worker));
const version = spawnSync(GROK, ["--version"], { encoding: "utf8", env: { PATH: process.env.PATH, HOME: "/nonexistent" } }).stdout.trim();
console.log(`\n${version}: ${failures ? `${failures} behaviour(s) differ` : "all behaviours as expected"}`);
process.exit(failures ? 1 : 0);
