import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compile } from "../src/compile.js";
import { askChoices, ignoreLocal, type InitTarget, parsePreset, parseTargets, PRESETS, suggest, writeInit } from "../src/init.js";

const dir = () => mkdtempSync(join(tmpdir(), "polyperm-init-"));

describe("polyperm init", () => {
  it("writes a policy that compiles, for every preset and agent", () => {
    const targets: InitTarget[] = ["claude", "codex", "grok-build", "opencode"];
    for (const { name } of PRESETS) {
      const root = dir();
      expect(writeInit(root, { targets, preset: name })).toEqual(["polyperm.yaml", ".gitignore"]);
      const result = compile({ root });
      expect(result.blockers).toEqual([]);
      expect(result.policy.targets).toEqual(targets);
      expect(result.policy.sources).toContain(`polyperm:${name}`);
      // The commented examples are valid once uncommented.
      const path = join(root, "polyperm.yaml");
      const [head, tail] = readFileSync(path, "utf8").split("in every agent.\n") as [string, string];
      writeFileSync(path, `${head}in every agent.\n${tail.replace(/^# /gm, "")}`);
      expect(compile({ root }).policy.rules.some((r) => r.pattern === "terraform apply *" && r.action === "deny")).toBe(true);
    }
  });

  it("never replaces a policy unless told to", () => {
    const root = dir();
    writeFileSync(join(root, "polyperm.yaml"), "mine");
    expect(() => writeInit(root, { targets: ["claude"], preset: "safe-default" })).toThrow(/EEXIST/);
    expect(readFileSync(join(root, "polyperm.yaml"), "utf8")).toBe("mine");
    writeInit(root, { targets: ["claude"], preset: "safe-default" }, true);
    expect(readFileSync(join(root, "polyperm.yaml"), "utf8")).toContain("targets: [claude]");
  });

  it("suggests the agents already in the repository", () => {
    const root = dir();
    expect(suggest(root)).toEqual({ targets: ["claude", "codex", "grok-build"], preset: "safe-default" });
    mkdirSync(join(root, ".cursor"));
    writeFileSync(join(root, "opencode.json"), "{}");
    writeFileSync(join(root, "package.json"), "{}");
    expect(suggest(root)).toEqual({ targets: ["grok-build", "opencode"], preset: "node-web" });
  });

  it("reads answers by number or name", () => {
    expect(parseTargets("4, 1")).toEqual(["claude", "opencode"]);
    expect(parseTargets("cursor codex")).toEqual(["codex", "grok-build"]);
    for (const bad of ["5", "0", "gemini", "", ","]) expect(() => parseTargets(bad), bad).toThrow();
    expect(parsePreset("2")).toBe("node-web");
    expect(parsePreset("polyperm:ci-headless")).toBe("ci-headless");
    expect(() => parsePreset("strict")).toThrow();
  });

  it("asks again after a bad answer, and takes Enter for the suggestion", async () => {
    const lines = ["9", "1,2", ""];
    const said: string[] = [];
    const start = { targets: ["claude" as const], preset: "node-web" as const };
    const got = await askChoices(async () => lines.shift()!, (l) => said.push(l), start);
    expect(got).toEqual({ targets: ["claude", "codex"], preset: "node-web" });
    expect(said.join("\n")).toMatch(/"9" isn't an agent/);
    expect(lines).toEqual([]);
  });

  it("adds polyperm.local.yaml to .gitignore once", () => {
    expect(ignoreLocal(undefined)).toBe("polyperm.local.yaml\n");
    expect(ignoreLocal("dist")).toBe("dist\npolyperm.local.yaml\n");
    expect(ignoreLocal("dist\r\n")).toBe("dist\r\npolyperm.local.yaml\r\n");
    expect(ignoreLocal("/polyperm.local.yaml\n")).toBeUndefined();
    expect(ignoreLocal("polyperm.local.yaml\n!polyperm.local.yaml\n")).toMatch(/\npolyperm\.local\.yaml\n$/);
  });
});
