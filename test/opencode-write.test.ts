import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { parse } from "jsonc-parser";
import { stringify } from "yaml";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { loadPolicy } from "../src/policy/load.js";
import { pathPatterns, shellPatterns } from "../src/targets/opencode/patterns.js";
import { planOpenCode } from "../src/targets/opencode/write.js";

let root: string;
beforeEach(() => void (root = mkdtempSync(join(tmpdir(), "polyperm-opencode-"))));
afterEach(() => rmSync(root, { recursive: true, force: true }));

const put = (path: string, text: string | object) => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), typeof text === "string" ? text : JSON.stringify(text, null, 2));
};
const plan = (rules: object, force = false) => {
  put("polyperm.yaml", stringify({ version: 1, targets: ["opencode"], ...rules }));
  return planOpenCode(root, loadPolicy({ root }).policy, force);
};
const DENY_RM = { unmatched: "ask", shell: { deny: ["rm *"] } };

describe("opencode.json", () => {
  it("is created when missing, and compiling twice changes nothing", () => {
    const first = plan(DENY_RM);
    expect(first.path).toBe("opencode.json");
    expect(Object.entries(JSON.parse(first.text).permission.bash)).toEqual([["*", "ask"], ["rm *", "deny"], ["*/rm *", "deny"]]);
    put("opencode.json", first.text);
    expect(plan(DENY_RM).unchanged).toBe(true);
  });

  it("uses opencode.jsonc when that is the file there, and keeps comments, tabs and line endings", () => {
    put("opencode.jsonc", '{\r\n\t// our model\r\n\t"model": "a/b", // keep\r\n\t"permission": "ask"\r\n}\r\n');
    const out = plan(DENY_RM);
    expect(out.path).toBe("opencode.jsonc");
    expect(out.text).toContain('\t// our model\r\n\t"model": "a/b", // keep\r\n');
    expect(out.text.replace(/\r\n/g, "")).not.toContain("\n");
    expect(parse(out.text).permission.bash["rm *"]).toBe("deny");
  });

  it("puts a kept catch-all first, so it can't undo the rules after it", () => {
    put("opencode.json", { permission: { bash: "ask", "*": "ask", task: "deny" } });
    const out = plan(DENY_RM);
    expect(out.blockers).toEqual([]);
    expect(Object.keys(JSON.parse(out.text).permission)[0]).toBe("*");
    expect(JSON.parse(out.text).permission.task).toBe("deny");
  });

  it("drops a blanket allow", () => {
    put("opencode.json", { permission: "allow" });
    const out = plan(DENY_RM);
    expect(JSON.parse(out.text).permission["*"]).toBeUndefined();
    expect(out.notes.join()).toContain("hand-written allow");
  });

  it.each([
    ["a deny", { permission: { bash: { "curl *": "deny" } } }, 'bash "curl *": deny'],
    ["a deny under OpenCode 2's name", { permission: { shell: { "curl *": "deny" } } }, 'shell "curl *": deny'],
    ["a deny that would become an ask", { permission: { edit: "deny" } }, "edit: deny"],
    ["a switched-off tool", { tools: { bash: false } }, "tools.bash: false"],
  ])("won't drop %s without --force", (_, doc, shown) => {
    put("opencode.json", doc);
    expect(plan(DENY_RM).blockers.join()).toContain(shown);
    expect(plan(DENY_RM, true).blockers).toEqual([]);
  });

  it("refuses files whose rules could undo these, even with --force", () => {
    put("opencode.json", { permissions: [{ action: "shell", resource: "*", effect: "allow" }] });
    put(".opencode/opencode.json", { permission: { bash: "allow" } });
    const { blockers } = plan(DENY_RM, true);
    expect(blockers).toHaveLength(2);
    expect(blockers[0]).toContain('"permissions" list');
    expect(blockers[1]).toContain(".opencode/opencode.json");
  });

  it("names agents that have their own rules", () => {
    put("opencode.json", { agent: { build: { permission: { bash: "allow" } }, quiet: { model: "a/b" } } });
    put(".opencode/agents/team/writer.md", "---\r\npermission:\r\n  edit: allow\r\n---\r\nWrite.");
    put(".opencode/agents/plain.md", "---\ndescription: x\n---\npermission: none");
    expect(plan(DENY_RM).notes.join()).toContain("Check the permissions of: build, team/writer.");
  });

  it("stops on a file it can't read", () => {
    put("opencode.json", '{ "permission": ');
    expect(() => plan(DENY_RM)).toThrow(/isn't valid JSON/);
  });
});

describe("OpenCode patterns", () => {
  it("names a denied command by path too, but not an allowed one", () => {
    expect(shellPatterns("rm -rf *", "deny")).toEqual(["rm -rf *", "*/rm -rf *"]);
    expect(shellPatterns("rm -rf *", "allow")).toEqual(["rm -rf *"]);
  });
  it("widens only rules that restrict", () => {
    expect(pathPatterns("secrets/**", "allow").patterns).toEqual(["secrets/*"]);
    expect(pathPatterns("secrets/**", "deny").patterns).toEqual(["secrets/*", "../*secrets/*"]);
    expect(pathPatterns("a/**/b", "allow").patterns).toEqual(["a/b", "a/b/*", "a/*/b", "a/*/b/*"]);
  });
});
