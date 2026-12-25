#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { compile, writeFiles } from "./compile.js";
import { AGENT_NAMES, explainJson, explainText, removedLines, summaryLines } from "./explain/index.js";
import { POLICY_FILE, PolicyError } from "./policy/load.js";
import { CLAUDE_SETTINGS_PATH } from "./targets/claude/compile.js";
import { importClaude } from "./targets/claude/import.js";
import { policyJsonSchema } from "./schema/json-schema.js";

const HELP = `polyperm — one permission policy for every AI coding agent

Usage:
  polyperm compile [options]   Write native permission files from polyperm.yaml
  polyperm explain [options]   Show what each agent enforces, and where it can't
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

Options for import:
      --from <agent>    The agent to read. Only claude for now
      --root <dir>      Repository root (default: the current directory)
      --force           Replace an existing polyperm.yaml
      --dry-run         Print the new polyperm.yaml without writing it

  -h, --help            Show this help
  -v, --version         Show the version

Coming in later releases: init, check, test.
`;

const LATER = new Set(["init", "check", "test"]);

function version(): string {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  return pkg.version;
}

function main(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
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
  if (command === "schema") {
    console.log(JSON.stringify(policyJsonSchema(), null, 2));
    return 0;
  }
  if (LATER.has(command)) {
    console.error(`polyperm ${command} isn't built yet. It's planned for a later release.`);
    return 2;
  }
  if (command === "import") return runImport(values);
  if (command !== "compile" && command !== "explain") {
    console.error(`Unknown command "${command}". Run polyperm --help.`);
    return 2;
  }

  const file = values.config ? resolve(values.config) : undefined;
  const root = resolve(values.root ?? (file ? dirname(file) : process.cwd()));
  const result = compile({
    root,
    ...(file ? { file } : {}),
    local: !values["no-local"],
    strict: !!values.strict,
    force: !!values.force,
  });

  for (const d of result.diagnostics) {
    console.error(`${d.severity}: ${d.source ? `${d.source}: ` : ""}${d.message}`);
  }

  if (command === "explain") {
    const agent = values.agent === "cursor" ? "grok-build" : values.agent;
    if (agent && !result.policy.targets.includes(agent as never)) {
      console.error(`--agent ${agent}: not one of this policy's targets (${result.policy.targets.join(", ")}).`);
      return 2;
    }
    const opts = agent ? { agent } : {};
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
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  if (e instanceof PolicyError) {
    for (const d of e.diagnostics) console.error(`${d.severity}: ${d.source ? `${d.source}: ` : ""}${d.message}`);
  } else {
    console.error(`error: ${(e as Error).message}`);
  }
  process.exitCode = 1;
}
