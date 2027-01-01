import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { equivalentClaudeRule, fromClaudeRule, importClaude } from "../src/targets/claude/import.js";
import { fixtureNames, stageFixture } from "./helpers/fixture.js";

type Perms = { allow: string[]; ask: string[]; deny: string[]; [k: string]: unknown };

/** A repo holding only this .claude/settings.json. */
function repoWith(settings: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), "polyperm-import-"));
  mkdirSync(join(dir, ".claude"));
  writeFileSync(join(dir, ".claude/settings.json"), typeof settings === "string" ? settings : JSON.stringify(settings, null, 2));
  return dir;
}

/** Import the repo's settings, write polyperm.yaml, and compile for Claude Code only. */
function roundTrip(root: string) {
  const imported = importClaude(readFileSync(join(root, ".claude/settings.json"), "utf8"));
  writeFileSync(join(root, "polyperm.yaml"), `${imported.yaml}targets: [claude]\n`);
  const result = compile({ root });
  const perms = JSON.parse(result.files[0]!.text).permissions as Perms;
  return { imported, result, perms };
}

const sorted = (xs: string[]) => [...xs].sort();

describe("import --from claude", () => {
  it("returns the same Claude Code rules after import and compile", () => {
    const before: Perms = {
      allow: ["Bash(npm run *)", "Bash(git status)", "Read(/docs/**)", "Edit(/src/**)", "WebFetch(domain:registry.npmjs.org)", "mcp__github__get_issue"],
      ask: ["Bash(git push *)", "Edit(/package.json)", "WebFetch(domain:*.example.com)", "mcp__github__create_*"],
      deny: ["Bash(rm -rf *)", "Read(.env)", "Edit(.env)", "Read(~/.ssh/**)", "Edit(~/.ssh/**)", "Read(//etc/passwd)", "Edit(//etc/passwd)", "Edit(**/*.lock)", "WebFetch(domain:evil.example)", "mcp__github__delete_repo"],
    };
    const root = repoWith({ model: "opus", permissions: { ...before, defaultMode: "acceptEdits", additionalDirectories: ["../shared"], disableBypassPermissionsMode: "disable" } });
    const { imported, result, perms } = roundTrip(root);
    expect(imported.skipped).toEqual([]);
    expect(imported.changed).toEqual([]);
    expect(result.blockers).toEqual([]);
    // compile adds the PowerShell deny; everything else comes back as it was.
    before.deny.push("PowerShell");
    for (const k of ["allow", "ask", "deny"] as const) expect(sorted(perms[k])).toEqual(sorted(before[k]));
    expect(perms.defaultMode).toBe("acceptEdits");
    expect(perms.additionalDirectories).toEqual(["../shared"]);
    expect(perms.disableBypassPermissionsMode).toBe("disable");
    // Keys Polyperm doesn't own are untouched.
    expect(JSON.parse(result.files[0]!.text).model).toBe("opus");
  });

  for (const name of fixtureNames()) {
    it(`${name}: importing Polyperm's own Claude Code output gives the same rules back`, () => {
      const src = stageFixture(name);
      const first = compile({ root: src });
      const claude = first.files.find((f) => f.target === "claude");
      if (!claude) return;
      const before = JSON.parse(claude.text).permissions as Perms;
      const { result, perms, imported } = roundTrip(repoWith(claude.text));
      expect(imported.skipped).toEqual([]);
      expect(result.blockers).toEqual([]);
      for (const k of ["allow", "ask", "deny"] as const) expect(sorted(perms[k])).toEqual(sorted(before[k]));
      expect(perms.defaultMode).toBe(before.defaultMode);
    });
  }

  it("accepts other spellings, and compile doesn't count them as removed", () => {
    const root = repoWith({
      permissions: {
        allow: ["Bash(ls:*)", "mcp__github"],
        deny: ["Bash", "Read(./secrets/**)", "Read(config/keys.json)", "Edit"],
      },
    });
    const { imported, result, perms } = roundTrip(root);
    expect(imported.skipped).toEqual([]);
    expect(result.blockers).toEqual([]);
    expect(perms.allow).toEqual(["Bash(ls *)", "mcp__github__*"]);
    // The bare Edit stays: Edit(**) covers the project only, Edit covers every file.
    expect(sorted(perms.deny)).toEqual(sorted(["Bash(*)", "Read(/secrets/**)", "Edit(/secrets/**)", "Read(/config/keys.json)", "Edit(/config/keys.json)", "Edit(**)", "Edit", "PowerShell"]));
    writeFiles(root, result);
    expect(compile({ root }).files.every((f) => f.unchanged)).toBe(true);
  });

  it("never turns a rule into a looser one", () => {
    // Claude Code ignores Write(path), so as an allow it grants nothing.
    expect(fromClaudeRule("Write(docs/**)", "allow").ok).toBe(false);
    expect(fromClaudeRule("Grep(docs/**)", "allow").ok).toBe(false);
    expect(fromClaudeRule("Write", "allow").ok).toBe(false);
    // As a deny it becomes an Edit rule, which is stricter.
    expect(fromClaudeRule("Write(docs/**)", "deny")).toMatchObject({ ok: true, rule: { domain: "files.write", native: "Edit(/docs/**)" } });
    expect(fromClaudeRule("Grep(docs/**)", "ask")).toMatchObject({ ok: true, rule: { domain: "files.read", native: "Read(/docs/**)" } });
    // A bare Edit allow covers the Edit tool only; Edit(**) would also allow Write.
    expect(fromClaudeRule("Edit", "allow").ok).toBe(false);
    expect(fromClaudeRule("Edit(*)", "allow").ok).toBe(false);
    expect(fromClaudeRule("Read", "allow")).toMatchObject({ ok: true, rule: { native: "Read(**)" } });
    // A bare WebFetch allow would open every host to sandboxed commands as WebFetch(domain:*).
    expect(fromClaudeRule("WebFetch", "allow").ok).toBe(false);
    // network.deny ["*"] means something else in Polyperm.
    expect(fromClaudeRule("WebFetch(domain:*)", "deny").ok).toBe(false);
    expect(fromClaudeRule("WebFetch(domain:*)", "ask").ok).toBe(false);
    expect(fromClaudeRule("WebFetch(domain:*)", "allow").ok).toBe(true);
    for (const rule of ["Agent(Explore)", "WebSearch", "Skill(skill:deploy)", "PowerShell(Remove-Item *)", "*", "mcp__*", "mcp__gh__run(model:x)", "Bash()", "WebFetch(domain:a.com:8080)", "Read(C:\\secrets)"]) {
      expect(fromClaudeRule(rule, "deny").ok, rule).toBe(false);
    }
  });

  it("keeps a whole-tool file deny in the settings file, because Edit(**) and Read(**) cover the project only", () => {
    // Tested on Claude Code 2.1.353: these switch the tool off outside the project too.
    for (const [rule, native] of [
      ["Edit", "Edit(**)"], ["Edit(*)", "Edit(**)"], ["Write", "Edit(**)"], ["Write(*)", "Edit(**)"],
      ["NotebookEdit", "Edit(**)"], ["Read", "Read(**)"], ["Read(*)", "Read(**)"], ["Glob", "Read(**)"], ["Grep", "Read(**)"],
    ] as const) {
      for (const action of ["deny", "ask"] as const) {
        expect(fromClaudeRule(rule, action), rule).toMatchObject({ ok: true, rule: { native, keepNative: true } });
        expect(equivalentClaudeRule(rule, action), rule).toBeUndefined();
      }
    }
    // A path rule converts in full.
    expect(fromClaudeRule("Edit(/src/**)", "deny").ok && (fromClaudeRule("Edit(/src/**)", "deny") as { rule: { keepNative?: boolean } }).rule.keepNative).toBeFalsy();
    const root = repoWith({ permissions: { deny: ["Write", "Read(*)"], ask: ["Glob"] } });
    const { imported, result, perms } = roundTrip(root);
    expect(imported.changed.map((c) => c.rule)).toEqual(["Write", "Read(*)", "Glob"]);
    expect(result.blockers).toEqual([]);
    expect(sorted(perms.deny)).toEqual(sorted(["Edit(**)", "Read(**)", "Write", "Read(*)"]));
    expect(perms.ask).toEqual(["Glob"]);
  });

  it("says that compile turns PowerShell off, and takes back a deny an earlier compile wrote", () => {
    const deny = ["Bash(sudo *)", "PowerShell"];
    const again = roundTrip(repoWith({ permissions: { deny } }));
    expect(again.imported).toMatchObject({ imported: 2, skipped: [], notes: [] });
    expect(again.perms.deny).toEqual(deny);
    const own = roundTrip(repoWith({ permissions: { allow: ["PowerShell(git status *)"], deny: ["Bash(sudo *)"] } }));
    expect(own.imported.skipped.map((s) => s.rule)).toEqual(["PowerShell(git status *)"]);
    expect(own.imported.notes.join("\n")).toMatch(/suggest you use it.*allowPowerShell/);
    // With no shell deny or ask, a PowerShell deny is the file's own, and stays.
    const alone = roundTrip(repoWith({ permissions: { deny: ["PowerShell"] } }));
    expect(alone.imported.skipped.map((s) => s.rule)).toEqual(["PowerShell"]);
    expect(alone.perms.deny).toEqual(["PowerShell"]);
  });

  it("lists what it couldn't import, and compile keeps those restrictions in the settings file", () => {
    const root = repoWith({ permissions: { allow: ["Write(docs/**)"], ask: ["WebSearch"], deny: ["Agent(Explore)", "Bash(sudo *)"] } });
    const { imported, result, perms } = roundTrip(root);
    expect(imported.imported).toBe(1);
    expect(imported.skipped.map((s) => `${s.action} ${s.rule}`)).toEqual(["deny Agent(Explore)", "ask WebSearch", "allow Write(docs/**)"]);
    expect(imported.yaml).toContain("#   deny: Agent(Explore)");
    expect(perms.deny).toEqual(["Bash(sudo *)", "PowerShell", "Agent(Explore)"]);
    expect(perms.ask).toEqual(["WebSearch"]);
    expect(perms.allow).toEqual([]);
    expect(result.blockers).toEqual([]);
    expect(result.byTarget[0]!.notes.join("\n")).toMatch(/Kept 2 deny or ask rules .* Agent\(Explore\), WebSearch/);
    writeFiles(root, result);
    // Still there, and stable, on the next compile.
    const again = compile({ root });
    expect(again.files.every((f) => f.unchanged)).toBe(true);
    // A rule Polyperm could express but the policy lacks still stops compile.
    writeFileSync(join(root, ".claude/settings.json"), JSON.stringify({ permissions: { deny: ["Bash(curl *)", "Agent(Explore)"] } }));
    const blocked = compile({ root });
    expect(blocked.blockers).toHaveLength(1);
    expect(blocked.blockers[0]).toContain("Bash(curl *)");
    expect(blocked.blockers[0]).not.toContain("Agent(Explore)");
  });

  it("carries the permission mode across as unmatched", () => {
    const strict = roundTrip(repoWith({ permissions: { deny: ["Bash(sudo *)"], defaultMode: "dontAsk" } }));
    expect(strict.imported.yaml).toMatch(/^unmatched: deny$/m);
    expect(strict.perms.defaultMode).toBe("dontAsk");
    const open = roundTrip(repoWith({ permissions: { defaultMode: "bypassPermissions" } }));
    expect(open.imported.yaml).toMatch(/^unmatched: allow$/m);
    expect(open.imported.notes[0]).toMatch(/every agent/);
    expect(open.perms.defaultMode).toBe("bypassPermissions");
  });

  it("handles an empty or broken settings file", () => {
    const empty = roundTrip(repoWith({}));
    expect(empty.imported.imported).toBe(0);
    expect(empty.perms).toMatchObject({ allow: [], ask: [], deny: [] });
    expect(() => importClaude("{ not json")).toThrow(/isn't valid JSON/);
    expect(() => importClaude("[]")).toThrow(/JSON object/);
    expect(() => importClaude('{"permissions":{"deny":"Bash"}}')).toThrow(/must be a list/);
  });
});
