#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { compile, writeFiles } from "./compile.js";
import { LEVEL_ORDER } from "./gaps/index.js";
import { PolicyError } from "./policy/load.js";
import { policyJsonSchema } from "./schema/json-schema.js";

const HELP = `polyperm — one permission policy for every AI coding agent

Usage:
  polyperm compile [options]   Write native permission files from polyperm.yaml
  polyperm schema              Print the JSON Schema for polyperm.yaml

Options for compile:
  -c, --config <file>   Policy file (default: polyperm.yaml in the current directory)
      --root <dir>      Repository root (default: the policy file's directory)
      --strict          Fail if any deny can't be enforced at all in a target
      --force           Write even if it removes hand-written deny or ask rules
      --dry-run         Show what would change without writing
      --no-local        Ignore polyperm.local.yaml
  -h, --help            Show this help
  -v, --version         Show the version

Coming in later releases: init, import, explain, check, test.
`;

const LATER = new Set(["init", "import", "explain", "check", "test"]);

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
  if (command !== "compile") {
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
  for (const t of result.skippedTargets) {
    console.error(`note: the ${t} target isn't built yet, so nothing was written for it.`);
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

  // Short gap summary; `polyperm explain` will give the full report.
  const byTarget = new Map<string, Map<string, number>>();
  for (const g of result.gaps) {
    const m = byTarget.get(g.target) ?? new Map<string, number>();
    m.set(g.level, (m.get(g.level) ?? 0) + 1);
    byTarget.set(g.target, m);
  }
  for (const [target, counts] of byTarget) {
    const parts = LEVEL_ORDER.filter((l) => counts.get(l)).map((l) => `${counts.get(l)} ${l}`);
    console.log(`\n${target}: ${parts.join(" · ")}`);
  }
  const weak = result.gaps.filter((g) => g.level !== "enforced" && g.rule?.action !== "allow");
  if (weak.length) {
    console.log("\nNot fully enforced:");
    const byReason = new Map<string, typeof weak>();
    for (const g of weak) {
      const key = `${g.target}\u0000${g.level}\u0000${g.reason ?? ""}`;
      byReason.set(key, [...(byReason.get(key) ?? []), g]);
    }
    for (const group of byReason.values()) {
      const head = group[0]!;
      for (const g of group) {
        const what = g.rule
          ? `${g.rule.action.padEnd(5)} ${g.rule.domain.padEnd(11)} ${g.rule.server ? `${g.rule.server}: ` : ""}${g.rule.pattern}`
          : g.setting;
        console.log(`  ${what}`);
      }
      console.log(`    ${head.target} ${head.level}: ${head.reason ?? ""}\n`);
    }
  }
  for (const n of result.notes) console.log(`\n${n}`);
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
