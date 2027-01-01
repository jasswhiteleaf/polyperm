import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { explainJson, explainText } from "../src/explain/index.js";
import { globsIntersect, hostMatches, pathMatches, shellMatches } from "../src/match/index.js";
import { PolicyError, loadPolicy } from "../src/policy/load.js";
import { policyJsonSchema } from "../src/schema/json-schema.js";
import { claudePath, mcpRule } from "../src/targets/claude/rules.js";

function repo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "polyperm-unit-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(dir, name, ".."), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
}

function errorsOf(fn: () => unknown): string[] {
  try {
    fn();
  } catch (e) {
    if (e instanceof PolicyError) return e.diagnostics.filter((d) => d.severity === "error").map((d) => d.message);
    throw e;
  }
  return [];
}

describe("schema", () => {
  it("names an unknown key so typos are caught", () => {
    const root = repo({ "polyperm.yaml": "version: 1\nshel:\n  deny: [sudo *]\n" });
    expect(errorsOf(() => loadPolicy({ root }))).toEqual(['(top level): unknown key "shel". Check the spelling.']);
  });

  it("requires version 1", () => {
    const root = repo({ "polyperm.yaml": "shell:\n  deny: [sudo *]\n" });
    expect(errorsOf(() => loadPolicy({ root }))[0]).toMatch(/^version:/);
  });

  it("rejects a reason object without its pattern", () => {
    const root = repo({ "polyperm.yaml": "version: 1\nshell:\n  deny:\n    - why: oops\n" });
    expect(errorsOf(() => loadPolicy({ root })).length).toBeGreaterThan(0);
  });

  it("committed JSON Schema matches the Zod schema", () => {
    const committed = readFileSync(new URL("../schema/polyperm.schema.json", import.meta.url), "utf8");
    expect(JSON.parse(committed)).toEqual(policyJsonSchema());
  });
});

describe("loading and merging", () => {
  it("merges presets first, then the file, and dedupes with the first reason", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nshell:\n  deny: [sudo *]\n",
    });
    const { policy } = loadPolicy({ root });
    const sudo = policy.rules.filter((r) => r.pattern === "sudo *");
    expect(sudo).toHaveLength(1);
    expect(sudo[0]!.why).toBe("Agents shouldn't need root");
    expect(policy.sources).toEqual(["polyperm:safe-default", "polyperm.yaml"]);
  });

  it("follows relative extends and reports cycles", () => {
    const ok = repo({
      "polyperm.yaml": "version: 1\nextends: [./team/base.yaml]\n",
      "team/base.yaml": "version: 1\nshell:\n  deny: [terraform apply *]\n",
    });
    expect(loadPolicy({ root: ok }).policy.rules.map((r) => r.pattern)).toEqual(["terraform apply *"]);

    const cyc = repo({
      "polyperm.yaml": "version: 1\nextends: [./a.yaml]\n",
      "a.yaml": "version: 1\nextends: [./polyperm.yaml]\n",
    });
    expect(errorsOf(() => loadPolicy({ root: cyc }))[0]).toMatch(/extends cycle/);
  });

  it("rejects unknown presets and remote policies", () => {
    expect(errorsOf(() => loadPolicy({ root: repo({ "polyperm.yaml": "version: 1\nextends: [polyperm:nope]\n" }) }))[0]).toMatch(/unknown preset/);
    expect(errorsOf(() => loadPolicy({ root: repo({ "polyperm.yaml": "version: 1\nextends: [https://x.test/p.yaml]\n" }) }))[0]).toMatch(/remote/);
  });

  it("maps the cursor target to grok-build", () => {
    const root = repo({ "polyperm.yaml": "version: 1\ntargets: [claude, cursor, grok-build]\n" });
    expect(loadPolicy({ root }).policy.targets).toEqual(["claude", "grok-build"]);
  });

  it("lets a local file add denies but not loosen team rules", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\nunmatched: ask\nshell:\n  ask: [git push *]\n  deny: [rm -rf *]\nnetwork:\n  allow: [github.com]\n  deny: ['*']\n",
      "polyperm.local.yaml":
        "unmatched: allow\nshell:\n  allow: [git push origin main, rm -rf dist, ls *]\n  deny: [npm publish *]\nnetwork:\n  allow: [example.com]\n",
    });
    const { policy, diagnostics } = loadPolicy({ root });
    const local = policy.rules.filter((r) => r.local).map((r) => `${r.action} ${r.pattern}`);
    expect(local).toEqual(["deny npm publish *", "allow ls *"]);
    expect(policy.unmatched).toBe("ask");
    expect(diagnostics.filter((d) => d.severity === "warning")).toHaveLength(4);
  });

  it("lets a local file make unmatched stricter", () => {
    const root = repo({ "polyperm.yaml": "version: 1\n", "polyperm.local.yaml": "unmatched: deny\n" });
    expect(loadPolicy({ root }).policy.unmatched).toBe("deny");
    expect(loadPolicy({ root, local: false }).policy.unmatched).toBe("ask");
  });

  it("removes named preset rules and says so, so a preset block can be lifted", () => {
    const root = repo({
      "polyperm.yaml":
        "version: 1\nextends: [polyperm:safe-default]\nremove:\n  shell: [sh *]\nshell:\n  deny: [sh]\n  allow: [sh ./scripts/*]\n",
    });
    const { policy, diagnostics } = loadPolicy({ root });
    const sh = policy.rules.filter((r) => r.domain === "shell" && r.pattern.startsWith("sh"));
    expect(sh.map((r) => `${r.action} ${r.pattern} ${r.source}`)).toEqual([
      "deny sh polyperm.yaml",
      "allow sh ./scripts/* polyperm.yaml",
    ]);
    expect(policy.rules.some((r) => r.pattern === "bash *")).toBe(true);
    expect(policy.removed.map((x) => `${x.rule.pattern} ${x.by}`)).toEqual(["sh * polyperm.yaml"]);
    expect(diagnostics.filter((d) => /sh \.\/scripts/.test(d.message))).toEqual([]);
    const result = compile({ root });
    expect(result.notes[0]).toBe('Left out deny shell "sh *" from polyperm:safe-default, because polyperm.yaml removes it.');
    const claude = JSON.parse(result.files[0]!.text).permissions;
    expect(claude.deny).toContain("Bash(sh)");
    expect(claude.deny).not.toContain("Bash(sh *)");
    expect(claude.allow).toContain("Bash(sh ./scripts/*)");
  });

  it("denies Claude Code's PowerShell tool when there is a shell deny or ask, unless allowPowerShell is set", () => {
    const run = (yaml: string, existing?: string) => {
      const root = repo({
        "polyperm.yaml": `version: 1\ntargets: [claude]\n${yaml}`,
        ...(existing ? { ".claude/settings.json": existing } : {}),
      });
      const r = compile({ root });
      return {
        blockers: r.blockers,
        deny: JSON.parse(r.files[0]!.text).permissions.deny as string[],
        notes: r.byTarget[0]!.notes.join("\n"),
        reasons: r.byTarget[0]!.gaps.map((g) => g.reason ?? "").join("\n"),
      };
    };
    const optOut = "agents:\n  claude:\n    allowPowerShell: true\n";
    const old = JSON.stringify({ permissions: { deny: ["Bash(git tag *)", "PowerShell"] } });
    for (const action of ["deny", "ask"]) {
      const on = run(`shell:\n  ${action}: [git tag *]\n`);
      expect(on.deny).toContain("PowerShell");
      expect(on.notes).toMatch(/turns Claude Code's PowerShell tool off/);
      expect(on.reasons).not.toMatch(/PowerShell/);
      const out = run(`shell:\n  ${action}: [git tag *]\n${optOut}`);
      expect(out.deny).not.toContain("PowerShell");
      expect(out.notes).toMatch(/don't cover Claude Code's PowerShell tool/);
      expect(out.reasons).toMatch(/PowerShell/);
    }
    // Opting out lifts the deny an earlier compile wrote; nothing else does.
    const lifted = run(`shell:\n  deny: [git tag *]\n${optOut}`, old);
    expect(lifted.blockers).toEqual([]);
    expect(lifted.deny).toEqual(["Bash(git tag *)"]);
    expect(run("shell:\n  allow: [git tag *]\n", JSON.stringify({ permissions: { deny: ["PowerShell"] } })).deny).toEqual(["PowerShell"]);
    const allowOnly = run("shell:\n  allow: [git tag *]\n");
    expect(allowOnly.deny).toEqual([]);
    expect(allowOnly.notes).not.toMatch(/PowerShell/);
    expect(run('network:\n  deny: ["*"]\n').notes).toMatch(/not on native Windows/);
  });

  it("never removes a rule the team wrote itself, even one that repeats a preset rule", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nremove:\n  shell: [sh *]\nshell:\n  deny: [sh *]\n",
    });
    const { policy } = loadPolicy({ root });
    const sh = policy.rules.filter((r) => r.pattern === "sh *");
    expect(sh.map((r) => `${r.action} ${r.source}`)).toEqual(["deny polyperm.yaml"]);
  });

  it("rejects a remove that names no preset rule, and a remove in a local file", () => {
    const typo = repo({ "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nremove:\n  shell: [sh]\n" });
    expect(errorsOf(() => loadPolicy({ root: typo }))[0]).toMatch(/remove: shell "sh" isn't a rule in any preset/);
    const own = repo({ "polyperm.yaml": "version: 1\nshell:\n  deny: [rm *]\nremove:\n  shell: [rm *]\n" });
    expect(errorsOf(() => loadPolicy({ root: own }))[0]).toMatch(/isn't a rule in any preset/);
    const local = repo({
      "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\n",
      "polyperm.local.yaml": "remove:\n  shell: [sh *]\n",
    });
    expect(errorsOf(() => loadPolicy({ root: local }))[0]).toMatch(/unknown key "remove"/);
  });

  it("points a blocked allow at remove when a preset blocks it", () => {
    const root = repo({ "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nshell:\n  allow: [sh ./scripts/*]\n" });
    const warning = loadPolicy({ root }).diagnostics.find((d) => /never takes effect/.test(d.message));
    expect(warning?.message).toMatch(/add "sh \*" under remove\.shell in polyperm\.yaml/);
  });

  it("doesn't take a team file for a preset because of its name", () => {
    // Colons aren't allowed in Windows file names, so the case can't arise there.
    if (process.platform === "win32") return;
    const root = repo({
      "polyperm.yaml": "version: 1\nextends: ['./polyperm:team.yaml']\nremove:\n  shell: [rm -rf /]\n",
      "polyperm:team.yaml": "version: 1\nshell:\n  deny: [rm -rf /]\n",
    });
    expect(errorsOf(() => loadPolicy({ root }))[0]).toMatch(/isn't a rule in any preset/);
  });

  it("reports a removed rule once when a preset is reached twice", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default, polyperm:node-web]\nremove:\n  shell: [sh *]\n",
    });
    const result = compile({ root });
    expect(result.policy.removed).toHaveLength(1);
    expect(result.policy.rules.some((r) => r.pattern === "sh *")).toBe(false);
    expect(explainText(result)).toMatch(/Preset rules left out[^\n]*\n {2}- deny shell "sh \*" from polyperm:safe-default, removed by polyperm\.yaml/);
    expect(explainJson(result).removed).toEqual([
      { domain: "shell", action: "deny", pattern: "sh *", source: "polyperm:safe-default", by: "polyperm.yaml" },
    ]);
  });

  it("removing one preset rule changes nothing else in any agent", () => {
    const base = "version: 1\nextends: [polyperm:safe-default]\n";
    const native = (yaml: string) => {
      const result = compile({ root: repo({ "polyperm.yaml": yaml }) });
      const claude = JSON.parse(result.files.find((f) => f.target === "claude")!.text).permissions;
      const codex = result.files.filter((f) => f.target === "codex").map((f) => f.text).join("\n");
      return { deny: claude.deny as string[], ask: claude.ask as string[], allow: claude.allow as string[], codex };
    };
    const before = native(base);
    const cases: [string, string, string[]][] = [
      ["shell: [sh *]", "Bash(sh *)", []],
      ["shell: [sudo *]", "Bash(sudo *)", ["sudo"]],
      ["shell: [rm -rf *]", "Bash(rm -rf *)", ['"-rf"']],
      ["files:\n    read: [.env]", "(.env)", ['".env"']],
    ];
    for (const [remove, claudeText, codexGone] of cases) {
      const after = native(`${base}remove:\n  ${remove}\n`);
      expect(after.deny).toEqual(before.deny.filter((d) => !d.endsWith(claudeText)));
      expect(after.deny.length).toBeLessThan(before.deny.length);
      expect(after.ask).toEqual(before.ask);
      expect(after.allow).toEqual(before.allow);
      // Codex loses only the lines for that rule, and gains none.
      const beforeLines = before.codex.split("\n");
      const afterLines = after.codex.split("\n");
      expect(afterLines.filter((l) => !beforeLines.includes(l))).toEqual([]);
      for (const gone of codexGone) expect(after.codex).not.toContain(gone);
      if (!codexGone.length) expect(after.codex).toBe(before.codex);
    }
  });

  it("writes no Codex allow rule for a lifted shell block while a bare-shell deny stands", () => {
    const root = repo({
      "polyperm.yaml":
        "version: 1\nextends: [polyperm:safe-default]\nremove:\n  shell: [sh *]\nshell:\n  deny: [sh]\n  allow: [sh ./scripts/run.sh *]\nagents:\n  codex:\n    allow_runs_outside_sandbox: true\n",
    });
    const result = compile({ root });
    const rules = result.files.find((f) => f.path.endsWith(".rules"))!.text;
    expect(rules).not.toMatch(/decision = "allow"/);
    const gap = result.gaps.find((g) => g.target === "codex" && g.rule?.pattern === "sh" && g.rule.action === "deny");
    expect(gap?.level).toBe("not-possible");
  });

  it("refuses __proto__ as an MCP server name, which would drop its rules unseen", () => {
    const deny = repo({ "polyperm.yaml": "version: 1\nmcp:\n  __proto__:\n    deny: [danger]\n" });
    expect(errorsOf(() => loadPolicy({ root: deny }))[0]).toMatch(/__proto__/);
    const remove = repo({ "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nremove:\n  mcp:\n    __proto__: [x]\n" });
    expect(errorsOf(() => loadPolicy({ root: remove }))[0]).toMatch(/__proto__/);
    const local = repo({ "polyperm.yaml": "version: 1\n", "polyperm.local.yaml": "mcp:\n  __proto__:\n    deny: [danger]\n" });
    expect(errorsOf(() => loadPolicy({ root: local }))[0]).toMatch(/__proto__/);
  });

  it("strict warns about a preset deny an agent can't express, and fails on the team's own", () => {
    const preset = compile({ root: repo({ "polyperm.yaml": "version: 1\ntargets: [claude, codex]\nextends: [polyperm:safe-default]\n" }), strict: true });
    expect(preset.blockers).toEqual([]);
    const warned = preset.diagnostics.filter((d) => d.severity === "warning" && /--strict/.test(d.message));
    expect(warned.map((d) => /deny "([^"]+)"/.exec(d.message)![1])).toEqual(["sh *", "bash *", "zsh *"]);
    expect(warned.every((d) => /codex/.test(d.message))).toBe(true);

    const own = compile({ root: repo({ "polyperm.yaml": "version: 1\ntargets: [claude, codex]\nextends: [polyperm:safe-default]\nshell:\n  deny: [sh *, dash *]\n" }), strict: true });
    expect(own.blockers).toEqual([
      '--strict: deny "sh *" (shell) can\'t be enforced at all in codex',
      '--strict: deny "dash *" (shell) can\'t be enforced at all in codex',
    ]);

    const quiet = compile({ root: repo({ "polyperm.yaml": "version: 1\ntargets: [claude, codex]\nextends: [polyperm:safe-default]\n" }) });
    expect(quiet.diagnostics.filter((d) => /--strict/.test(d.message))).toEqual([]);
  });

  it("turns a preset deny into an ask by removing it and adding an ask", () => {
    const root = repo({ "polyperm.yaml": "version: 1\nextends: [polyperm:safe-default]\nremove:\n  shell: [sh *]\nshell:\n  ask: [sh *]\n" });
    const claude = JSON.parse(compile({ root }).files.find((f) => f.target === "claude")!.text).permissions;
    expect(claude.ask).toContain("Bash(sh *)");
    expect(claude.deny).not.toContain("Bash(sh *)");
    expect(claude.allow).not.toContain("Bash(sh *)");
  });

  it("refuses local agent escape hatches", () => {
    const root = repo({ "polyperm.yaml": "version: 1\n", "polyperm.local.yaml": "agents:\n  claude:\n    defaultMode: bypassPermissions\n" });
    expect(errorsOf(() => loadPolicy({ root }))[0]).toMatch(/unknown key "agents"/);
  });
});

describe("validation", () => {
  const warnings = (yaml: string) =>
    loadPolicy({ root: repo({ "polyperm.yaml": `version: 1\n${yaml}` }) }).diagnostics.map((d) => d.message);

  it("warns about a * before the subcommand in an allow", () => {
    expect(warnings("shell:\n  allow: [git * main]\n")[0]).toMatch(/before the subcommand/);
    expect(warnings("shell:\n  allow: [git log *]\n")).toEqual([]);
  });

  it("warns about shell operators", () => {
    expect(warnings("shell:\n  deny: [curl * | sh]\n")[0]).toMatch(/shell operator/);
  });

  it("warns when a deny makes an allow useless, but not for network deny *", () => {
    expect(warnings("shell:\n  allow: [git push origin *]\n  deny: [git push *]\n")[0]).toMatch(/never takes effect/);
    expect(warnings("network:\n  allow: [github.com]\n  deny: ['*']\n")).toEqual([]);
  });

  it("rejects hosts with a scheme and contradictory network rules", () => {
    expect(errorsOf(() => loadPolicy({ root: repo({ "polyperm.yaml": "version: 1\nnetwork:\n  allow: [https://github.com]\n" }) }))[0]).toMatch(/host name only/);
    expect(errorsOf(() => loadPolicy({ root: repo({ "polyperm.yaml": "version: 1\nnetwork:\n  allow: ['*']\n  deny: ['*']\n" }) }))[0]).toMatch(/contradicts/);
  });

  it("refuses a Claude defaultMode that would undo unmatched", () => {
    const run = (unmatched: string, mode: string) =>
      errorsOf(() => loadPolicy({ root: repo({ "polyperm.yaml": `version: 1\nunmatched: ${unmatched}\nagents:\n  claude:\n    defaultMode: ${mode}\n` }) }));
    expect(run("deny", "acceptEdits")[0]).toMatch(/unmatched is deny/);
    expect(run("ask", "bypassPermissions")[0]).toMatch(/unmatched is ask/);
    expect(run("allow", "bypassPermissions")).toEqual([]);
    expect(run("deny", "dontAsk")).toEqual([]);
  });
});

describe("Claude Code rule mapping", () => {
  it("anchors repository paths and keeps any-depth names", () => {
    expect(claudePath(".env")).toBe(".env");
    expect(claudePath("**/*.pem")).toBe("**/*.pem");
    expect(claudePath("secrets/**")).toBe("/secrets/**");
    expect(claudePath("./src/**")).toBe("/src/**");
    expect(claudePath("/build/")).toBe("/build/");
    expect(claudePath("docs/")).toBe("docs/");
    expect(claudePath("~/.ssh/**")).toBe("~/.ssh/**");
    expect(claudePath("//etc/passwd")).toBe("//etc/passwd");
    expect(claudePath("C:\\Users\\dev\\.aws")).toBe("//c/Users/dev/.aws");
    // Tested: Edit(*) in deny switches off Edit but not Write, Edit(**) blocks both.
    expect(claudePath("*")).toBe("**");
    expect(claudePath("/docs/")).toBe("/docs/");
  });

  it("converts MCP server names the way Claude Code does", () => {
    expect(mcpRule("my.server", "get_*")).toBe("mcp__my_server__get_*");
    expect(mcpRule("github", "*")).toBe("mcp__github__*");
  });
});

describe("matchers", () => {
  it("follow Claude Code's documented Bash examples", () => {
    expect(shellMatches("npm run *", "npm run")).toBe(true);
    expect(shellMatches("npm run *", "npm install")).toBe(false);
    expect(shellMatches("ls *", "lsof")).toBe(false);
    expect(shellMatches("ls*", "lsof")).toBe(true);
    expect(shellMatches("git * main", "git push origin main")).toBe(true);
    expect(shellMatches("* --help *", "npm --help")).toBe(false);
    expect(shellMatches("ls:*", "ls -la")).toBe(true);
  });

  it("match paths with gitignore anchoring", () => {
    expect(pathMatches(".env", "app/.env")).toBe(true);
    expect(pathMatches("secrets/**", "secrets/a.txt")).toBe(true);
    expect(pathMatches("secrets/**", "app/secrets/a.txt")).toBe(false);
    expect(pathMatches("**/*.pem", "a/b/key.pem")).toBe(true);
    expect(pathMatches("src/", "src/a.ts")).toBe(true);
  });

  it("match hosts like WebFetch domain rules", () => {
    expect(hostMatches("*.github.com", "api.github.com")).toBe(true);
    expect(hostMatches("*.github.com", "github.com")).toBe(false);
    expect(hostMatches("example.*", "example.evil.com")).toBe(false);
  });
});

describe("compile safety", () => {
  it("won't silently remove hand-written deny rules, unless forced", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\ntargets: [claude]\nshell:\n  deny: [sudo *]\n",
      ".claude/settings.json": JSON.stringify({ permissions: { deny: ["Bash(curl *)"], ask: ["Bash(git push *)"] } }),
    });
    const result = compile({ root });
    expect(result.blockers[0]).toMatch(/Bash\(curl \*\)[\s\S]*Bash\(git push \*\)/);
    expect(() => writeFiles(root, result)).toThrow();
    const forced = compile({ root, force: true });
    expect(forced.blockers).toEqual([]);
    writeFiles(root, forced);
    expect(JSON.parse(readFileSync(join(root, ".claude/settings.json"), "utf8")).permissions.deny).toEqual(["Bash(sudo *)", "PowerShell"]);
  });

  it("keeps other keys byte-for-byte and in order", () => {
    const original = {
      $schema: "https://example.test/schema.json",
      model: "opus",
      permissions: { additionalDirectories: ["../x"], deny: ["Bash(sudo *)"] },
      hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "x" }] }] },
      sandbox: { network: { allowedDomains: ["example.com"] } },
    };
    const root = repo({
      "polyperm.yaml": "version: 1\ntargets: [claude]\nshell:\n  deny: [sudo *]\nnetwork:\n  allow: [github.com]\n  deny: ['*']\n",
      ".claude/settings.json": JSON.stringify(original, null, 4),
    });
    writeFiles(root, compile({ root }));
    const out = JSON.parse(readFileSync(join(root, ".claude/settings.json"), "utf8"));
    expect(Object.keys(out)).toEqual(Object.keys(original));
    for (const k of ["$schema", "model", "hooks"] as const) expect(JSON.stringify(out[k])).toBe(JSON.stringify(original[k]));
    expect(out.permissions.additionalDirectories).toEqual(["../x"]);
    expect(out.sandbox).toEqual({ network: { allowedDomains: ["example.com"] }, enabled: true, autoAllowBashIfSandboxed: false });
    expect(readFileSync(join(root, ".claude/settings.json"), "utf8")).toMatch(/^\{\n {4}"\$schema"/);
  });

  it("writes every target when the policy names none", () => {
    const root = repo({ "polyperm.yaml": "version: 1\n" });
    const result = compile({ root });
    expect(result.skippedTargets).toEqual([]);
    expect(result.byTarget.map((t) => t.target)).toEqual(["claude", "codex", "grok-build", "agents-window"]);
  });
});

describe("codex target pieces", () => {
  it("turns shell patterns into Codex prefixes, or says why it can't", async () => {
    const { shellPrefix } = await import("../src/targets/codex/shell.js");
    expect(shellPrefix("git push *")).toEqual({ ok: true, tokens: ["git", "push"], widened: false });
    expect(shellPrefix("make:*")).toEqual({ ok: true, tokens: ["make"], widened: false });
    expect(shellPrefix("git status")).toEqual({ ok: true, tokens: ["git", "status"], widened: true });
    expect(shellPrefix(`git commit -m "two words"`)).toEqual({ ok: true, tokens: ["git", "commit", "-m", "two words"], widened: true });
    expect(shellPrefix("git * main").ok).toBe(false);
    expect(shellPrefix("npm run test*").ok).toBe(false);
    expect(shellPrefix("*").ok).toBe(false);
    expect(shellPrefix("curl x | sh").ok).toBe(false);
  });

  it("maps Polyperm paths to Codex profile keys", async () => {
    const { codexPath } = await import("../src/targets/codex/paths.js");
    expect(codexPath(".env")).toEqual({ scope: "workspace", key: "**/.env", glob: true, rootOnly: ".env" });
    expect(codexPath(".env.*")).toEqual({ scope: "workspace", key: "**/.env.*", glob: true });
    expect(codexPath("secrets/**")).toEqual({ scope: "workspace", key: "secrets", glob: false });
    expect(codexPath("/docs/")).toEqual({ scope: "workspace", key: "docs", glob: false });
    expect(codexPath("./tests/**")).toEqual({ scope: "workspace", key: "tests", glob: false });
    expect(codexPath("**/*.pem")).toEqual({ scope: "workspace", key: "**/*.pem", glob: true });
    expect(codexPath("~/.ssh/**")).toEqual({ scope: "absolute", key: "~/.ssh", glob: false });
    expect(codexPath("//etc/shadow")).toEqual({ scope: "absolute", key: "/etc/shadow", glob: false });
  });

  it("never writes a rule that would catch Codex's own bash -lc wrapper", () => {
    const root = repo({ "polyperm.yaml": "version: 1\ntargets: [codex]\nshell:\n  deny: [bash *, sh, zsh -lc *, bash ./deploy.sh *]\n" });
    const rules = compile({ root }).files.find((f) => f.path.endsWith(".rules"))!.text;
    expect(rules).not.toMatch(/"bash", "\/bin\/bash"[^\]]*\]\]/);
    expect(rules).not.toMatch(/"sh"/);
    expect(rules).not.toMatch(/"zsh"/);
    expect(rules).toMatch(/"\.\/deploy\.sh"/);
  });

  it("refuses to write over hand-written Codex settings that would undo the profile", async () => {
    const root = repo({
      "polyperm.yaml": "version: 1\ntargets: [codex]\nfiles:\n  read:\n    deny: [.env]\n",
      ".codex/config.toml": 'sandbox_mode = "danger-full-access"\n',
    });
    const result = compile({ root });
    expect(result.blockers.join("\n")).toMatch(/sandbox_mode/);
  });

  it("refuses to replace a rules file Polyperm didn't write, unless forced", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\ntargets: [codex]\nshell:\n  deny: [sudo *]\n",
      ".codex/rules/polyperm.rules": 'prefix_rule(pattern=["git"], decision="forbidden")\n',
    });
    expect(compile({ root }).blockers.join("\n")).toMatch(/wasn't written by Polyperm/);
    expect(compile({ root, force: true }).blockers).toEqual([]);
  });

  it("asks for network_proxy in an existing [features] table instead of breaking the TOML", () => {
    const root = repo({
      "polyperm.yaml": "version: 1\ntargets: [codex]\nnetwork:\n  allow: [registry.npmjs.org]\n",
      ".codex/config.toml": "[features]\nweb_search = true\n",
    });
    expect(compile({ root }).blockers.join("\n")).toMatch(/network_proxy = true/);
  });
});

describe("grok-build target pieces", () => {
  const policy = "version: 1\ntargets: [grok-build]\nshell:\n  allow: [npm test *, git *]\n  deny: [git push *]\nfiles:\n  read:\n    deny: [.env]\n";
  const fileOf = (root: string, path: string) => compile({ root }).files.find((f) => f.path === path)?.text;

  it("keeps a wildcard-free shell rule exact, since Grok reads one as a prefix", async () => {
    const { bashRules } = await import("../src/targets/grok/patterns.js");
    expect(bashRules("git status")).toEqual(["Bash([g]it status)"]);
    expect(bashRules("git push *")).toEqual(["Bash(git push *)", "Bash([g]it push)"]);
  });

  it("keeps an allow off the Agents Window's list when it could run a denied command", () => {
    const root = repo({ "polyperm.yaml": policy });
    expect(JSON.parse(fileOf(root, ".cursor/permissions.json")!)).toEqual({ terminalAllowlist: ["npm test"] });
  });

  it("strict fails on team denies the Agents Window can't hold, until that file is switched off", () => {
    const on = compile({ root: repo({ "polyperm.yaml": policy }), strict: true });
    expect(on.blockers.join("\n")).toMatch(/deny "git push \*" .* agents-window.*agents_window: false/);
    const off = compile({ root: repo({ "polyperm.yaml": `${policy}agents:\n  grok-build:\n    agents_window: false\n` }), strict: true });
    expect(off.blockers).toEqual([]);
    expect(off.files.map((f) => f.path)).toEqual([".grok/config.toml", ".grok/sandbox.toml", "polyperm.lock.json"]);
  });

  it("writes nothing over a Grok file it can't merge safely", () => {
    const cases: [string, string, RegExp][] = [
      [".grok/config.toml", '[permission]\ndeny = ["Bash(curl *)"]\n', /already has its own \[permission\] rules/],
      [".grok/config.toml", "[permission\n", /isn't valid TOML/],
      [".grok/config.toml", "# >>> polyperm rules (generated from polyperm.yaml; edit that file, not this block)\n", /broken polyperm block/],
      [".grok/sandbox.toml", '[profiles.polyperm]\nextends = "off"\n', /already defines \[profiles\.polyperm\]/],
      [".cursor/permissions.json", "{ nope", /isn't valid JSON/],
      [".cursor/permissions.json", "[]", /must hold an object/],
    ];
    for (const [path, text, message] of cases) {
      const root = repo({ "polyperm.yaml": policy, [path]: text });
      const result = compile({ root });
      expect(result.blockers.join("\n"), path).toMatch(message);
      expect(() => writeFiles(root, result)).toThrow();
      expect(readFileSync(join(root, path), "utf8")).toBe(text);
    }
  });

  it("changes nothing on a second compile, and drops its sandbox profile when no rule needs it", () => {
    const root = repo({ "polyperm.yaml": policy, ".grok/sandbox.toml": '[profiles.mine]\nextends = "strict"\n' });
    writeFiles(root, compile({ root }));
    expect(compile({ root }).files.every((f) => f.unchanged)).toBe(true);
    writeFileSync(join(root, "polyperm.yaml"), "version: 1\ntargets: [grok-build]\nshell:\n  deny: [sudo *]\n");
    writeFiles(root, compile({ root }));
    expect(readFileSync(join(root, ".grok/sandbox.toml"), "utf8")).toBe('[profiles.mine]\nextends = "strict"\n');
  });

  it("knows when two globs can match the same text", () => {
    expect(globsIntersect("git *", "git push *")).toBe(true);
    expect(globsIntersect("*_issue", "delete_*")).toBe(true);
    expect(globsIntersect("get_*", "delete_*")).toBe(false);
    expect(globsIntersect("npm test", "npm test *")).toBe(false);
  });
});
