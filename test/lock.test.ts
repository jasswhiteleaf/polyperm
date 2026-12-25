import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { LOCK_PATH, parseLock } from "../src/lock.js";

const POLICY = `version: 1
shell:
  allow: [npm test *]
  deny:
    - cmd: sudo *
      why: No root
files:
  read:
    deny: [.env]
network:
  allow: [github.com]
  deny: ["*"]
`;

function setup(policy = POLICY, extra: Record<string, string> = {}) {
  const root = mkdtempSync(join(tmpdir(), "polyperm-lock-"));
  const put = (path: string, text: string) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const get = (path: string) => readFileSync(join(root, path), "utf8");
  put("polyperm.yaml", policy);
  for (const [path, text] of Object.entries(extra)) put(path, text);
  const run = () => {
    const result = compile({ root });
    writeFiles(root, result);
    return result;
  };
  const warnings = () => compile({ root }).diagnostics.filter((d) => d.severity === "warning").map((d) => `${d.source}: ${d.message}`);
  return { root, put, get, run, warnings };
}

describe("lock file", () => {
  it("records every section Polyperm owns, and the reasons", () => {
    const t = setup();
    t.run();
    const lock = parseLock(t.get(LOCK_PATH))!;
    expect(Object.fromEntries(Object.entries(lock.files).map(([p, s]) => [p, Object.keys(s)]))).toEqual({
      ".claude/settings.json": expect.arrayContaining(["permissions.allow", "permissions.ask", "permissions.deny", "sandbox.enabled"]),
      ".codex/rules/polyperm.rules": ["file"],
      ".codex/config.toml": ["polyperm settings", "polyperm profile"],
      ".grok/config.toml": ["polyperm rules"],
      ".grok/sandbox.toml": ["polyperm profile"],
      ".cursor/permissions.json": ["terminalAllowlist"],
    });
    expect(lock.why).toEqual([{ action: "deny", domain: "shell", pattern: "sudo *", why: "No root" }]);
  });

  it("stays the same when only things Polyperm doesn't own change", () => {
    const t = setup();
    t.run();
    const before = t.get(LOCK_PATH);
    const settings = JSON.parse(t.get(".claude/settings.json"));
    t.put(".claude/settings.json", JSON.stringify({ model: "opus", ...settings }, null, 4));
    t.put(".grok/config.toml", `[mcp_servers.x]\ncommand = "x"\n\n${t.get(".grok/config.toml")}`);
    t.put(".codex/rules/polyperm.rules", t.get(".codex/rules/polyperm.rules").replace(/\n/g, "\r\n"));
    expect(t.warnings()).toEqual([]);
    t.run();
    expect(t.get(LOCK_PATH)).toBe(before);
  });

  it("warns before it replaces a hand edit, once", () => {
    const edits: [string, string, string, string][] = [
      [".codex/rules/polyperm.rules", "forbidden", "allow", "file"],
      [".codex/config.toml", '= "deny"', '= "read"', "polyperm profile"],
      [".grok/config.toml", "sudo", "doas", "polyperm rules"],
      [".grok/sandbox.toml", 'default = "deny"', 'default = "allow"', "polyperm profile"],
      [".cursor/permissions.json", "npm test", "rm", "terminalAllowlist"],
    ];
    for (const [path, from, to, section] of edits) {
      const t = setup();
      t.run();
      const good = t.get(path);
      expect(good, path).toContain(from);
      t.put(path, good.replace(from, to));
      expect(t.warnings()).toEqual([`${path}: was edited since the last compile (${section}), and compile replaces those edits. Put changes in polyperm.yaml to keep them.`]);
      t.run();
      expect(t.get(path)).toBe(good);
      expect(t.warnings()).toEqual([]);
    }
  });

  it("tracks OpenCode's rules key by key, and leaves its other permissions alone", () => {
    const t = setup(`${POLICY}mcp:\n  "my.server":\n    deny: [drop]\ntargets: [opencode]\n`, { "opencode.jsonc": '{\n  // ours\n  "permission": { "task": "deny" }\n}\n' });
    t.run();
    const good = t.get("opencode.jsonc");
    const sections = Object.keys(parseLock(t.get(LOCK_PATH))!.files["opencode.jsonc"]!);
    expect(sections).toContain("permission.bash");
    expect(sections.some((s) => /my.server_drop/.test(s))).toBe(true);
    expect(sections).not.toContain("permission.task");
    t.put("opencode.jsonc", good.replace('"task": "deny"', '"task": "ask"'));
    expect(t.warnings()).toEqual([]);
    t.put("opencode.jsonc", good.replace('"npm test *": "allow"', '"npm *": "allow"'));
    expect(t.warnings()).toEqual([expect.stringMatching(/^opencode\.jsonc: was edited since the last compile \(permission\.bash\)/)]);
  });

  it("doesn't take a policy change for a hand edit", () => {
    const t = setup();
    t.run();
    t.put("polyperm.yaml", POLICY.replace("[npm test *]", "[npm test *, npm run *]").replace("[.env]", "[.env, secrets/**]"));
    expect(t.warnings()).toEqual([]);
  });

  it("points out a file that a dropped target leaves behind", () => {
    const t = setup();
    t.run();
    t.put("polyperm.yaml", `${POLICY}targets: [claude, codex]\n`);
    const left = t.warnings();
    expect(left.map((w) => w.split(":")[0])).toEqual([".grok/config.toml", ".grok/sandbox.toml", ".cursor/permissions.json"]);
    expect(left[0]).toMatch(/still holds rules Polyperm wrote/);
  });

  it("replaces a lock it can't read, and ignores paths that aren't Polyperm's", () => {
    const t = setup();
    t.run();
    const good = t.get(LOCK_PATH);
    t.put(LOCK_PATH, `<<<<<<< HEAD\n${good}`);
    expect(t.warnings()).toEqual([expect.stringMatching(/^polyperm\.lock\.json: can't be read/)]);
    t.run();
    expect(t.get(LOCK_PATH)).toBe(good);
    t.put(LOCK_PATH, JSON.stringify({ version: 1, files: { "../../etc/passwd": { file: "x" }, "polyperm.yaml": { file: "x" } }, why: [] }));
    expect(t.warnings()).toEqual([]);
  });

  it("keeps a reason from polyperm.local.yaml out of the committed file", () => {
    const t = setup(POLICY, { "polyperm.local.yaml": "shell:\n  deny:\n    - cmd: git push *\n      why: private note\n" });
    t.run();
    expect(t.get(LOCK_PATH)).not.toContain("private note");
  });

  it("isn't written when compile stops", () => {
    const t = setup(POLICY, { ".grok/config.toml": "[permission]\ndeny = []\n" });
    expect(() => t.run()).toThrow();
    expect(existsSync(join(t.root, LOCK_PATH))).toBe(false);
  });
});
