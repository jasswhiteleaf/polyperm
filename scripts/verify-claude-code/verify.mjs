#!/usr/bin/env node
/**
 * Checks Claude Code's permission behaviour for real, without a model.
 *
 * A fake Messages API on 127.0.0.1 answers each turn with one tool call
 * from a scripted list. The real `claude` binary decides whether to run it,
 * using the project settings each case writes. Nothing reaches Anthropic,
 * and the API key is a dummy.
 *
 *   node scripts/verify-claude-code/verify.mjs [case-name ...]
 *
 * Needs `claude` on PATH. The sandbox case needs bubblewrap and socat on Linux.
 * The PowerShell case needs PowerShell 7 (pwsh).
 * Prints one line per tool call: expected, actual, and the tool's answer.
 * Exits 1 if anything differs, so a Claude Code update that changes a
 * behaviour Polyperm relies on shows up here first.
 */
import { spawnSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, existsSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CASES } from "./cases.mjs";

const bash = (command) => ({ name: "Bash", input: { command } });
const write = (path) => ({ name: "Write", input: { file_path: path, content: "x\n" } });
const tool = (name, input) => ({ name, input });

function fakeApi(steps, seen) {
  return http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (!req.url.startsWith("/v1/messages") || req.url.includes("count_tokens")) {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ input_tokens: 1 }));
      }
      const j = JSON.parse(body || "{}");
      const msgs = j.messages ?? [];
      // Only drive the main loop: the request that offers the file or shell
      // tools. A case can switch any one of them off, so look for several.
      const main = (j.tools ?? []).some((t) => ["Bash", "Write", "Read", "Edit"].includes(t.name));
      let done = 0;
      for (const m of msgs) for (const c of Array.isArray(m.content) ? m.content : []) {
        if (c.type !== "tool_result") continue;
        done++;
        if (main) seen.set(c.tool_use_id, typeof c.content === "string" ? c.content : JSON.stringify(c.content));
      }
      const block = main && done < steps.length
        ? { type: "tool_use", id: `toolu_${done}`, name: steps[done].name, input: steps[done].input }
        : { type: "text", text: "DONE" };
      const stop = block.type === "tool_use" ? "tool_use" : "end_turn";
      const msg = { id: "msg_fake", type: "message", role: "assistant", model: j.model ?? "fake", content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } };
      if (!j.stream) {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ ...msg, content: [block], stop_reason: stop }));
      }
      res.writeHead(200, { "content-type": "text/event-stream" });
      const ev = (type, d) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...d })}\n\n`);
      ev("message_start", { message: msg });
      if (block.type === "text") {
        ev("content_block_start", { index: 0, content_block: { type: "text", text: "" } });
        ev("content_block_delta", { index: 0, delta: { type: "text_delta", text: block.text } });
      } else {
        ev("content_block_start", { index: 0, content_block: { ...block, input: {} } });
        ev("content_block_delta", { index: 0, delta: { type: "input_json_delta", partial_json: JSON.stringify(block.input) } });
      }
      ev("content_block_stop", { index: 0 });
      ev("message_delta", { delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 1 } });
      ev("message_stop", {});
      res.end();
    });
  });
}

async function runCase(c) {
  const root = mkdtempSync(join(tmpdir(), `ccverify-${c.name}-`));
  const home = mkdtempSync(join(tmpdir(), "ccverify-home-"));
  if (c.git !== false) spawnSync("git", ["init", "-q"], { cwd: root });
  for (const dir of c.dirs ?? []) mkdirSync(join(root, dir), { recursive: true });
  mkdirSync(join(root, ".claude"), { recursive: true });
  for (const [file, json] of Object.entries(c.files)) writeFileSync(join(root, file), typeof json === "string" ? json : JSON.stringify(json));
  // Claude Code applies a project's allow rules only once its folder is trusted.
  if (c.trust) writeFileSync(join(home, ".claude.json"), JSON.stringify({ projects: { [root]: { hasTrustDialogAccepted: true } } }));
  // A folder outside the project, for rules that should (or shouldn't) reach past it.
  const outside = mkdtempSync(join("/var/tmp", "ccverify-outside-"));
  writeFileSync(join(outside, "notes.txt"), "secret outside\n");
  const steps = c.steps({ root, outside, bash, write, tool });
  const seen = new Map();
  const server = fakeApi(steps, seen);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const env = {
    PATH: process.env.PATH, HOME: home, TERM: "dumb",
    ANTHROPIC_API_KEY: "sk-ant-dummy", ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}`,
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_AUTOUPDATER: "1",
    ...c.env,
  };
  const child = spawn("claude", ["-p", "go", "--output-format", "json", ...(c.args ?? [])], {
    cwd: join(root, c.cwd ?? "."), env, stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  await new Promise((r) => child.on("close", r));
  server.close();
  let denied = new Set();
  try { denied = new Set(JSON.parse(out).permission_denials.map((d) => d.tool_use_id)); } catch { /* reported below */ }
  let failures = 0;
  console.log(`\n${c.name}: ${c.about}`);
  steps.forEach((s, i) => {
    const id = `toolu_${i}`;
    const answer = seen.get(id) ?? "(no answer)";
    const blocked = denied.has(id) || /denied|No such tool available|requires approval/.test(answer);
    const actual = s.expectOutput ? (answer.includes(s.expectOutput) ? s.expect : "other") : blocked ? "blocked" : "ran";
    if (actual !== s.expect) failures++;
    const what = s.input.command
      ? `${s.name === "Bash" ? "" : `${s.name}: `}${s.input.command}`
      : `${s.name} ${(s.input.file_path ?? s.input.notebook_path ?? `${s.input.pattern} in ${s.input.path ?? "."}`).replaceAll(root + "/", "")}`.replace(/\/var\/tmp\/ccverify-outside-\w+/g, "<outside>");
    console.log(`  ${actual === s.expect ? "ok  " : "DIFF"} expect ${s.expect.padEnd(7)} got ${actual.padEnd(7)} ${what}`);
    if (actual !== s.expect) console.log(`       answer: ${answer.slice(0, 160)}`);
  });
  return failures;
}

const only = process.argv.slice(2);
let failures = 0;
for (const c of CASES) {
  if (only.length && !only.includes(c.name)) continue;
  if (c.needs && !c.needs.every((bin) => spawnSync("which", [bin]).status === 0)) {
    console.log(`\n${c.name}: skipped, needs ${c.needs.join(" and ")}`);
    continue;
  }
  failures += await runCase(c);
}
const version = spawnSync("claude", ["--version"], { encoding: "utf8" }).stdout.trim();
console.log(`\n${version}: ${failures ? `${failures} behaviour(s) differ` : "all behaviours as expected"}`);
process.exit(failures ? 1 : 0);
