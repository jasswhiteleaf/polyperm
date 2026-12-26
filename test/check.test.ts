import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { check, checkText, visible } from "../src/check.js";
import { compile, writeFiles } from "../src/compile.js";
import { fixtureNames, stageFixture } from "./helpers/fixture.js";

const POLICY = "version: 1\ntargets: [claude, codex, grok-build, opencode]\nshell:\n  allow: [npm test *]\n  deny: [sudo *]\nfiles:\n  read:\n    deny: [.env]\n";

function setup() {
  const root = mkdtempSync(join(tmpdir(), "polyperm-check-"));
  const put = (path: string, text: string) => writeFileSync(join(root, path), text);
  const get = (path: string) => readFileSync(join(root, path), "utf8");
  put("polyperm.yaml", POLICY);
  const run = () => writeFiles(root, compile({ root }));
  const bad = () => check({ root }).files.filter((f) => f.status !== "ok");
  return { root, put, get, run, bad };
}

describe("polyperm check", () => {
  it("passes right after compile, for every fixture", () => {
    for (const name of fixtureNames()) {
      const root = stageFixture(name);
      expect(check({ root }).ok, name).toBe(false);
      writeFiles(root, compile({ root }));
      expect(check({ root }), name).toMatchObject({ ok: true, blockers: [] });
    }
  });

  it("passes when git checked the files out with CRLF", () => {
    const t = setup();
    t.run();
    for (const f of compile({ root: t.root }).files) t.put(f.path, t.get(f.path).replace(/\n/g, "\r\n"));
    expect(check({ root: t.root })).toMatchObject({ ok: true, blockers: [] });
  });

  it("catches a hand edit in every generated file, and writes nothing", () => {
    const edits: [string, RegExp, string][] = [
      [".claude/settings.json", /\s*"Bash\(sudo \*\)",/, ""],
      [".codex/rules/polyperm.rules", /forbidden/, "allow"],
      [".codex/config.toml", /= "deny"/, '= "read"'],
      [".grok/config.toml", /sudo/, "doas"],
      [".grok/sandbox.toml", /\.env/, ".nope"],
      [".cursor/permissions.json", /npm test/, "rm"],
      ["opencode.json", /"sudo \*": "deny"/, '"sudo *": "allow"'],
    ];
    for (const [path, from, to] of edits) {
      const t = setup();
      t.run();
      const edited = t.get(path).replace(from, to);
      expect(edited, path).not.toBe(t.get(path));
      t.put(path, edited);
      const result = check({ root: t.root });
      expect(result.ok, path).toBe(false);
      const [file, ...others] = result.files.filter((f) => f.status !== "ok");
      expect(others, path).toEqual([]);
      expect(file).toMatchObject({ path, status: "differs", edited: [expect.any(String)] });
      expect(file!.diff).toMatch(/^[-+](?![-+])/m);
      expect(checkText(result)).toContain(`${path} was edited by hand`);
      expect(t.get(path)).toBe(edited);
    }
  });

  it("tells a policy change from a hand edit, and a missing file from both", () => {
    const t = setup();
    t.run();
    t.put("polyperm.yaml", POLICY.replace("[sudo *]", "[sudo *, doas *]"));
    expect(t.bad().every((f) => f.status === "differs" && !f.edited.length)).toBe(true);
    expect(t.bad().map((f) => f.path)).toContain("polyperm.lock.json");
    t.run();
    rmSync(join(t.root, ".claude/settings.json"));
    expect(t.bad()).toMatchObject([{ path: ".claude/settings.json", status: "missing" }]);
  });

  it("ignores settings Polyperm doesn't own", () => {
    const t = setup();
    t.run();
    t.put(".claude/settings.json", JSON.stringify({ model: "opus", ...JSON.parse(t.get(".claude/settings.json")) }, null, 2) + "\n");
    expect(check({ root: t.root }).ok).toBe(true);
  });

  it("fails on whatever stops compile", () => {
    const t = setup();
    t.run();
    t.put(".claude/settings.json", t.get(".claude/settings.json").replace('"Bash(sudo *)"', '"Bash(sudo *)", "Bash(dd *)"'));
    const result = check({ root: t.root });
    expect(result.ok).toBe(false);
    expect(result.blockers[0]).toMatch(/Bash\(dd \*\)/);
  });

  it("shows escape codes instead of printing them", () => {
    expect(visible("a\u001b[2Kb\u202ec\td\n")).toBe("a\\u001b[2Kb\\u202ec\td\n");
  });
});
