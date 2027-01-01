#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { check, checkJson, checkText } from "./check.js";
import { compile, writeFiles } from "./compile.js";
import { TEST_KINDS, type TestKind, testInput, testText } from "./decide/index.js";
import { AGENT_NAMES, explainJson, explainText, removedLines, summaryLines } from "./explain/index.js";
import { askChoices, type InitChoices, parsePreset, parseTargets, suggest, writeInit } from "./init.js";
import { LOCAL_POLICY_FILE, POLICY_FILE, PolicyError } from "./policy/load.js";
import { CLAUDE_SETTINGS_PATH } from "./targets/claude/compile.js";
import { importClaude } from "./targets/claude/import.js";
import { policyJsonSchema } from "./schema/json-schema.js";

const HELP = `polyperm — one permission policy for every AI coding agent

Usage:
  polyperm init                Create polyperm.yaml from two questions
  polyperm compile [options]   Write native permission files from polyperm.yaml
  polyperm explain [options]   Show what each agent enforces, and where it can't
  polyperm check [options]     Exit 1 if the native files don't match polyperm.yaml
  polyperm test "<command>"    Show what each agent would decide for one command,
                               file, host or MCP tool. Nothing is run
  polyperm import --from claude   Build polyperm.yaml from .claude/settings.json
  polyperm schema              Print the JSON Schema for polyperm.yaml

Options for compile:
  -c, --config <file>   Policy file (default: polyperm.yaml in the current directory)
      --root <dir>      Repository root (default: the policy file's directory)
      --strict          Fail if a deny you wrote can't be enforced at all in a target
                        (a preset's deny only warns)
      --force           Write even if it removes hand-written deny or ask rules
      --dry-run         Show what would change without writing
      --no-local        Ignore polyperm.local.yaml

Options for explain:
  -c, --config, --root, --no-local   As for compile
      --agent <name>    Only this agent (claude, codex, grok-build, opencode)
      --json            Print JSON instead of text

Options for check:
  -c, --config, --root, --no-local, --strict   As for compile
      --json            Print JSON instead of a diff

Options for test:
  -c, --config, --root, --no-local, --agent    As for explain
      --as <kind>       Read the text as a command, file, host or mcp (server:tool).
                        Without it, Polyperm works it out and says which it chose
      --json            Print JSON instead of text

Options for init:
      --targets <list>  Agents, such as claude,codex (also grok-build, opencode)
      --preset <name>   safe-default, node-web or ci-headless
  -y, --yes             Don't ask: use the suggestions for anything not given
      --root <dir>      Repository root (default: the current directory)
      --force           Replace an existing polyperm.yaml

Options for import:
      --from <agent>    The agent to read. Only claude for now
      --root <dir>      Repository root (default: the current directory)
      --force           Replace an existing polyperm.yaml
      --dry-run         Print the new polyperm.yaml without writing it

  -h, --help            Show this help
  -v, --version         Show the version
`;

/** The options each command takes. Any other is an error, so a flag can't be dropped without a word. */
const OPTIONS: Record<string, string[]> = {
  compile: ["config", "root", "strict", "force", "dry-run", "no-local"],
  explain: ["config", "root", "no-local", "agent", "json"],
  check: ["config", "root", "no-local", "strict", "json"],
  test: ["config", "root", "no-local", "agent", "as", "json"],
  init: ["root", "targets", "preset", "yes", "force"],
  import: ["root", "from", "force", "dry-run"],
  schema: [],
};

function version(): string {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  return pkg.version;
}

/** Words after `--`, put back together as one command line. */
function joinWords(words: string[]): string {
  if (words.length === 1) return words[0]!;
  return words.map((w) => (/^[\w@%+=:,./*?~-]+$/.test(w) ? w : `'${w.replace(/'/g, "'\\''")}'`)).join(" ");
}

async function main(argv: string[]): Promise<number> {
  const dashes = argv.indexOf("--");
  const rest = dashes === -1 ? [] : argv.slice(dashes + 1);
  const { values, positionals } = parseArgs({
    args: dashes === -1 ? argv : argv.slice(0, dashes),
    allowPositionals: true,
    options: {
      config: { type: "string", short: "c" },
      root: { type: "string" },
      strict: { type: "boolean" },
      force: { type: "boolean" },
      "dry-run": { type: "boolean" },
      "no-local": { type: "boolean" },
      agent: { type: "string" },
      from: { type: "string" },
      json: { type: "boolean" },
      as: { type: "string" },
      targets: { type: "string" },
      preset: { type: "string" },
      yes: { type: "boolean", short: "y" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });
  if (values.version) {
    console.log(version());
    return 0;
  }
  const command = positionals[0];
  if (values.help || !command) {
    console.log(HELP);
    return command || values.help ? 0 : 1;
  }
  const known = Object.hasOwn(OPTIONS, command) ? OPTIONS[command]! : undefined;
  if (!known) {
    console.error(`Unknown command "${command}". Run polyperm --help.`);
    return 2;
  }
  const stray = Object.keys(values).find((k) => !known.includes(k));
  if (stray) {
    console.error(`polyperm ${command} has no --${stray} option.${command === "test" ? ' If it belongs to the command you are testing, put the whole command in quotes: polyperm test "git push --force"' : " Run polyperm --help."}`);
    return 2;
  }
  const extra = [...positionals.slice(1), ...rest];
  if (command !== "test" && extra.length) {
    console.error(`polyperm ${command} takes no "${extra[0]}". Run polyperm --help.`);
    return 2;
  }
  if (command === "schema") {
    console.log(JSON.stringify(policyJsonSchema(), null, 2));
    return 0;
  }
  if (command === "import") return runImport(values);
  if (command === "init") return runInit(values);

  const file = values.config ? resolve(values.config) : undefined;
  const root = resolve(values.root ?? (file ? dirname(file) : process.cwd()));
  const load = { root, ...(file ? { file } : {}), local: !values["no-local"], strict: !!values.strict };
  if (command === "check") return runCheck(load, !!values.json);

  let input = "";
  if (command === "test") {
    // Without quotes, a flag of the tested command would be taken for one of ours.
    if (positionals.length + (rest.length ? 1 : 0) !== 2) {
      console.error(positionals.length > 2 ? "Put the whole command in quotes." : "Give one command, file, host or server:tool to test.");
      console.error('For example: polyperm test "git push origin main"');
      return 2;
    }
    input = rest.length ? joinWords(rest) : positionals[1]!;
    if (values.as !== undefined && !TEST_KINDS.includes(values.as as TestKind)) {
      console.error(`--as ${values.as}: use ${TEST_KINDS.join(", ")}.`);
      return 2;
    }
  }
  const result = compile({ ...load, force: !!values.force });

  for (const d of result.diagnostics) {
    console.error(`${d.severity}: ${d.source ? `${d.source}: ` : ""}${d.message}`);
  }

  if (command === "explain" || command === "test") {
    const agent = values.agent === "cursor" ? "grok-build" : values.agent;
    if (agent && !result.policy.targets.includes(agent as never)) {
      console.error(`--agent ${agent}: not one of this policy's targets (${result.policy.targets.join(", ")}).`);
      return 2;
    }
    const opts = agent ? { agent } : {};
    if (command === "test") {
      const answers = testInput(result, input, { ...opts, root, ...(values.as ? { kind: values.as as TestKind } : {}) });
      if (values.json) console.log(JSON.stringify(answers, null, 2));
      else process.stdout.write(testText(answers));
      if (result.blockers.length) console.error("\nwarning: `polyperm compile` can't write this policy yet, so the agents don't follow it. Run it to see why.");
      else if (result.files.some((f) => !f.unchanged)) console.error("\nwarning: the native files don't match polyperm.yaml, so the agents may decide differently today. Run `polyperm compile` first.");
      return 0;
    }
    if (values.json) console.log(JSON.stringify(explainJson(result, opts), null, 2));
    else process.stdout.write(explainText(result, opts));
    return 0;
  }

  for (const t of result.skippedTargets) {
    console.error(`note: the ${AGENT_NAMES[t] ?? t} target isn't built yet, so nothing was written for it.`);
  }
  if (result.blockers.length) {
    for (const b of result.blockers) console.error(`error: ${b}`);
    console.error("Nothing was written.");
    return 1;
  }

  if (values["dry-run"]) {
    for (const f of result.files) {
      console.log(`${f.unchanged ? "unchanged" : "would write"}  ${f.path}`);
    }
  } else {
    const written = writeFiles(root, result);
    for (const f of result.files) console.log(`${written.includes(f.path) ? "wrote    " : "unchanged"}  ${f.path}`);
  }

  console.log("");
  for (const line of summaryLines(result)) console.log(line);
  const weak = new Set(
    result.gaps
      .filter((g) => g.level !== "enforced" && g.rule?.action !== "allow")
      .map((g) => (g.rule ? `${g.rule.domain} ${g.rule.server ?? ""} ${g.rule.action} ${g.rule.pattern}` : g.setting)),
  ).size;
  const removed = removedLines(result);
  if (removed.length) {
    console.log(`\n${removed.length} preset rule${removed.length === 1 ? " was" : "s were"} left out, for every agent:`);
    for (const r of removed) console.log(`  - ${r}`);
  }
  if (weak) console.log(`\n${weak} rule${weak === 1 ? " isn't" : "s aren't"} fully enforced in every agent. Run \`polyperm explain\` to see why.`);
  return 0;
}

function runCheck(opts: Parameters<typeof check>[0], json: boolean): number {
  const result = check(opts);
  const drifted = new Set(result.files.filter((f) => f.status !== "ok").map((f) => f.path));
  for (const d of result.compiled.diagnostics) {
    // The diff below says it better.
    if (d.source && drifted.has(d.source) && d.message.startsWith("was edited since")) continue;
    console.error(`${d.severity}: ${d.source ? `${d.source}: ` : ""}${d.message}`);
  }
  for (const b of result.blockers) console.error(`error: ${b}`);
  if (json) console.log(JSON.stringify(checkJson(result), null, 2));
  else process.stdout.write(checkText(result));
  if (result.compiled.policy.sources.some((s) => s.endsWith(LOCAL_POLICY_FILE))) {
    console.error(`note: ${LOCAL_POLICY_FILE} counted here. CI doesn't have it, so compile with --no-local before you commit the generated files.`);
  }
  return result.ok ? 0 : 1;
}

async function runInit(values: { root?: string; targets?: string; preset?: string; yes?: boolean; force?: boolean }): Promise<number> {
  const root = resolve(values.root ?? process.cwd());
  if (existsSync(join(root, POLICY_FILE)) && !values.force) {
    console.error(`error: ${POLICY_FILE} already exists. Nothing was written. Pass --force to replace it.`);
    return 1;
  }
  const given: Partial<InitChoices> = {
    ...(values.targets !== undefined ? { targets: parseTargets(values.targets) } : {}),
    ...(values.preset !== undefined ? { preset: parsePreset(values.preset) } : {}),
  };
  const start = suggest(root);
  let choices: InitChoices = { ...start, ...given };
  if (!values.yes && !(given.targets && given.preset)) {
    if (!process.stdin.isTTY) {
      console.error("error: init asks two questions, and there is no terminal to answer them. Pass --targets and --preset, or --yes to take the suggestions.");
      return 2;
    }
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    // Reading through the iterator keeps lines typed ahead, which question() drops.
    const lines = rl[Symbol.asyncIterator]();
    const ask = async (prompt: string) => {
      rl.setPrompt(prompt);
      rl.prompt();
      const line = await lines.next();
      // Ctrl+D or Ctrl+C ends the input without an answer.
      if (line.done) throw new Error("Stopped. Nothing was written.");
      return line.value;
    };
    try {
      choices = await askChoices(ask, (line) => console.log(line), start, given);
    } finally {
      rl.close();
    }
  }
  for (const path of writeInit(root, choices, !!values.force)) console.log(`wrote  ${path}`);
  console.log(`\nAgents: ${choices.targets.map((t) => AGENT_NAMES[t]).join(", ")}. Preset: polyperm:${choices.preset}.`);
  if (choices.targets.includes("claude") && existsSync(join(root, CLAUDE_SETTINGS_PATH))) {
    console.log(`You already have ${CLAUDE_SETTINGS_PATH}. To start from its rules instead, run \`polyperm import --from claude --force\`.`);
  }
  console.log("Next: read polyperm.yaml, then run `polyperm compile`.");
  return 0;
}

function runImport(values: { from?: string; root?: string; force?: boolean; "dry-run"?: boolean }): number {
  if (values.from !== "claude") {
    console.error(values.from ? `import --from ${values.from} isn't supported. Only claude is, for now.` : "import needs --from claude.");
    return 2;
  }
  const root = resolve(values.root ?? process.cwd());
  const settings = join(root, CLAUDE_SETTINGS_PATH);
  if (!existsSync(settings)) {
    console.error(`error: ${CLAUDE_SETTINGS_PATH} not found in ${root}. Run this from the repository root, or pass --root.`);
    return 1;
  }
  const target = join(root, POLICY_FILE);
  if (existsSync(target) && !values.force && !values["dry-run"]) {
    console.error(`error: ${POLICY_FILE} already exists. Nothing was written. Pass --force to replace it.`);
    return 1;
  }
  const result = importClaude(readFileSync(settings, "utf8"), CLAUDE_SETTINGS_PATH);
  if (values["dry-run"]) process.stdout.write(result.yaml);
  else writeFileSync(target, result.yaml);

  const say = (line: string) => console.error(line);
  say(`${values["dry-run"] ? "would write" : "wrote"}  ${POLICY_FILE} (${result.imported} rule${result.imported === 1 ? "" : "s"} from ${CLAUDE_SETTINGS_PATH})`);
  for (const n of result.notes) say(`note: ${n}`);
  if (result.changed.length) {
    say("\nThese rules change when compiled back:");
    for (const c of result.changed) say(`  - ${c.action} ${c.rule}: ${c.note}`);
  }
  if (result.skipped.length) {
    say(`\n${result.skipped.length} rule${result.skipped.length === 1 ? " wasn't" : "s weren't"} imported:`);
    for (const s of result.skipped) say(`  - ${s.action} ${s.rule}: ${s.reason}`);
    if (result.skipped.some((s) => s.action !== "allow")) {
      say("\ncompile keeps the deny and ask rules above in the settings file as they are. The other agents don't get them.");
    }
  }
  say("\nNext: read polyperm.yaml, then run `polyperm compile`.");
  return 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (e) {
  if (e instanceof PolicyError) {
    for (const d of e.diagnostics) console.error(`${d.severity}: ${d.source ? `${d.source}: ` : ""}${d.message}`);
  } else {
    console.error(`error: ${(e as Error).message}`);
  }
  process.exitCode = 1;
}
