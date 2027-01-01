import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { compileCodex } from "../src/targets/codex/compile.js";
import { codexShellDecision } from "../src/decide/codex.js";
import { testInput } from "../src/decide/index.js";
import { runCodex } from "./helpers/codex-run.js";
import { fixtureNames, stageFixture } from "./helpers/fixture.js";

/**
 * Checks the Codex target against a real Codex binary. Skipped unless
 * CODEX_BIN points at one; CI installs a pinned @openai/codex for this job
 * (see .github/workflows/codex.yml).
 *
 *   CODEX_BIN=$(npm root -g)/@openai/codex/bin/codex.js npm test -- codex-real
 */
const CODEX = process.env.CODEX_BIN;
const run = CODEX ? describe : describe.skip;

function codex(args: string[], env: NodeJS.ProcessEnv = {}) {
  return spawnSync(CODEX!.endsWith(".js") ? process.execPath : CODEX!, CODEX!.endsWith(".js") ? [CODEX!, ...args] : args, {
    encoding: "utf8",
    env: { ...process.env, ...env },
    timeout: 60_000,
  });
}

/** Directories made under $HOME, removed after the run. */
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true, maxRetries: 5 });
});

type Decision = "allow" | "prompt" | "forbidden" | "sandboxed";

function realDecision(rulesFile: string, command: string[]): Decision {
  const out = codex(["execpolicy", "check", "--rules", rulesFile, "--", ...command]);
  expect(out.status, out.stderr).toBe(0);
  const json = JSON.parse(out.stdout) as { decision?: Decision };
  return json.decision ?? "sandboxed";
}

/** A CODEX_HOME outside the system temp dir (Codex refuses one inside it), trusting `project`. */
function codexHome(project: string, extra = ""): string {
  const home = mkdtempSync(join(homedir(), ".polyperm-codex-home-"));
  made.push(home);
  writeFileSync(join(home, "config.toml"), `[projects.${JSON.stringify(project)}]\ntrust_level = "trusted"\n${extra}`);
  return home;
}

function stageInHome(name: string): string {
  // Codex refuses some paths under the system temp dir, so stage under $HOME.
  const tmp = stageFixture(name);
  const dir = mkdtempSync(join(homedir(), `.polyperm-${name}-`));
  made.push(dir);
  execFileSync("cp", ["-R", `${tmp}/.`, dir]);
  return dir;
}

/** Commands, and what Codex should decide for each under the spec example. */
const SPEC_COMMANDS: [string[], Decision][] = [
  [["rm", "-rf", "/"], "forbidden"],
  [["rm", "-rf"], "forbidden"],
  [["/usr/bin/rm", "-rf", "build"], "forbidden"],
  [["/bin/rm", "-rf", "build"], "forbidden"],
  [["rm", "build/out.js"], "sandboxed"],
  [["sudo", "ls"], "forbidden"],
  [["sudo"], "forbidden"],
  [["/usr/bin/sudo", "-i"], "forbidden"],
  [["git", "push"], "prompt"],
  [["git", "push", "origin", "main"], "prompt"],
  [["git", "push", "--force", "origin", "main"], "prompt"],
  [["/usr/bin/git", "push"], "prompt"],
  [["git", "status"], "sandboxed"],
  [["git", "diff", "HEAD"], "sandboxed"],
  [["npm", "run", "build"], "sandboxed"],
  [["npm", "test"], "sandboxed"],
  [["curl", "https://example.com"], "sandboxed"],
  [["ls", "-la"], "sandboxed"],
  [["bash", "-lc", "git status"], "sandboxed"],
  [["sh"], "sandboxed"],
  [["gitpush"], "sandboxed"],
  [["RM", "-rf", "/"], "sandboxed"],
];

run("real Codex", { timeout: 180_000 }, () => {
  it("prints its version", () => {
    const out = codex(["--version"]);
    expect(out.status).toBe(0);
    console.log(out.stdout.trim());
  });

  it("execpolicy agrees with Polyperm on the spec example's commands", () => {
    const dir = stageFixture("spec-example");
    writeFiles(dir, compile({ root: dir }));
    const rules = join(dir, ".codex/rules/polyperm.rules");
    expect(SPEC_COMMANDS.length).toBeGreaterThanOrEqual(20);
    for (const [command, want] of SPEC_COMMANDS) {
      expect(realDecision(rules, command), command.join(" ")).toBe(want);
    }
  });

  it("execpolicy agrees with Polyperm's model of Codex for every fixture's rules", () => {
    for (const name of fixtureNames()) {
      const dir = stageFixture(name);
      const result = compile({ root: dir });
      if (!result.policy.targets.includes("codex")) continue;
      writeFiles(dir, result);
      const model = compileCodex(result.policy);
      const rulesFile = join(dir, ".codex/rules/polyperm.rules");
      const commands = new Set<string>(["ls", "git status --short", "/usr/bin/git push"]);
      for (const r of result.policy.rules.filter((x) => x.domain === "shell")) {
        commands.add(r.pattern.replace(/\*/g, "x").replace(/["']/g, ""));
        commands.add(r.pattern.replace(/ ?\*$/, "").replace(/["']/g, ""));
      }
      for (const c of commands) {
        const words = c.split(/\s+/).filter(Boolean);
        if (!words.length) continue;
        expect(realDecision(rulesFile, words), `${name}: ${c}`).toBe(codexShellDecision(model.rules, words.join(" ")));
      }
    }
  });

  it("loads every generated .codex/config.toml without errors", () => {
    for (const name of fixtureNames()) {
      const tmp = stageFixture(name);
      const result = compile({ root: tmp });
      if (!result.policy.targets.includes("codex")) continue;
      const dir = stageInHome(name);
      writeFiles(dir, compile({ root: dir }));
      // MCP filters need each server defined in the user's own config.
      const servers = Object.keys(compileCodex(result.policy).mcpServers)
        .map((s) => `[mcp_servers.${JSON.stringify(s)}]\ncommand = "true"\n`)
        .join("");
      const home = codexHome(dir, servers);
      const out = codex(["mcp", "list"], { CODEX_HOME: home });
      expect(out.status, `${name}: ${out.stderr}`).toBe(0);
      // The polyperm profile resolves.
      const probe = codex(["sandbox", "-P", "polyperm", "-C", dir, "--", "true"], { CODEX_HOME: home });
      expect(probe.status, `${name}: ${probe.stderr}`).toBe(0);
    }
  });

  it("skips shell rules on a line it can't split, and `polyperm test` says so", async (ctx) => {
    if (process.platform !== "linux" && process.platform !== "darwin") ctx.skip();
    const dir = mkdtempSync(join(homedir(), ".polyperm-unsplit-"));
    made.push(dir);
    writeFileSync(join(dir, "polyperm.yaml"), "version: 1\ntargets: [codex]\nshell:\n  deny: [touch -c *, rm -rf *]\n");
    const result = compile({ root: dir });
    writeFiles(dir, result);
    const want = {
      "touch -c gone": "refused",
      "true && touch -c gone": "refused",
      "touch -c 'gone'": "refused",
      // The same denied command, on a line Codex can't split.
      "touch -c g*": "ran",
      "touch -c gone > log": "ran",
      "touch -c ~/gone": "ran",
      'touch -c "$HOME/gone"': "ran",
      "A=1 touch -c gone": "ran",
      "(touch -c gone)": "ran",
      "if true; then touch -c gone; fi": "ran",
      // Codex has its own check for a forced rm, which asks.
      "rm -rf gone": "refused",
      "rm -rf g*": "asked",
      "A=1 rm -rf gone": "asked",
      "env A=1 rm -rf g*": "asked",
      "echo $(rm -rf gone)": "asked",
      "rm -f gone": "asked",
      // Ways past that check.
      "timeout 5 rm -rf g*": "ran",
      "command rm -rf g*": "ran",
      "\\rm -rf g*": "ran",
      "rm -r g* || true": "ran",
    } as const;
    const commands = Object.keys(want);
    const did = await runCodex(CODEX!, { cwd: dir, home: codexHome(dir), commands });
    expect(Object.fromEntries(commands.map((c, i) => [c, did[i]]))).toEqual(want);
    const says = { refused: "deny", asked: "ask", ran: "sandbox" } as const;
    for (const c of commands) {
      const agent = testInput(result, c, { root: dir, kind: "command" })[0]!.answers[0]!.agents[0]!;
      expect(agent.outcome, c).toBe(says[want[c as keyof typeof want]]);
    }
  });

  it("outside a git repository, finds the rules only from the folder that holds .codex/", async (ctx) => {
    if (process.platform !== "linux" && process.platform !== "darwin") ctx.skip();
    const dir = mkdtempSync(join(homedir(), ".polyperm-nogit-"));
    made.push(dir);
    mkdirSync(join(dir, "sub"));
    writeFileSync(join(dir, "polyperm.yaml"), "version: 1\ntargets: [codex]\nshell:\n  deny: [touch -c *]\n");
    writeFiles(dir, compile({ root: dir }));
    const from = (cwd: string) => runCodex(CODEX!, { cwd, home: codexHome(dir), commands: ["touch -c gone"] });
    expect(await from(dir)).toEqual(["refused"]);
    expect(await from(join(dir, "sub"))).toEqual(["ran"]);
    execFileSync("git", ["init", "-q"], { cwd: dir });
    expect(await from(join(dir, "sub"))).toEqual(["refused"]);
  });

  it("the sandbox enforces the spec example's file and network rules", (ctx) => {
    if (process.platform !== "linux" && process.platform !== "darwin") ctx.skip();
    const dir = stageInHome("spec-example");
    writeFiles(dir, compile({ root: dir }));
    writeFileSync(join(dir, ".env"), "SECRET=1\n");
    mkdirSync(join(dir, "secrets"), { recursive: true });
    writeFileSync(join(dir, "secrets/key"), "k\n");
    mkdirSync(join(dir, ".github/workflows"), { recursive: true });
    writeFileSync(join(dir, ".github/workflows/ci.yml"), "on: push\n");
    mkdirSync(join(dir, "src"), { recursive: true });
    const home = codexHome(dir);
    const sh = (script: string) => codex(["sandbox", "-P", "polyperm", "-C", dir, "--", "sh", "-c", script], { CODEX_HOME: home });

    const started = sh("true");
    if (started.status !== 0) {
      console.warn(`Codex sandbox can't start here, skipping: ${started.stderr}`);
      ctx.skip();
    }
    expect(sh("cat .env").status, "read .env").not.toBe(0);
    expect(sh("cat secrets/key").status, "read secrets/key").not.toBe(0);
    expect(sh("echo x >> .github/workflows/ci.yml").status, "write workflow").not.toBe(0);
    expect(sh("cat .github/workflows/ci.yml").status, "read workflow").toBe(0);
    expect(sh("echo x > src/ok.ts").status, "write src").toBe(0);
    expect(readFileSync(join(dir, "src/ok.ts"), "utf8")).toBe("x\n");
    expect(existsSync(join(dir, ".codex/config.toml"))).toBe(true);
  });
});
