import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stringify } from "yaml";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { compile } from "../src/compile.js";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "polyperm-explain-"));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

function reason(target: string, action: "deny" | "ask", pattern: string): string {
  writeFileSync(join(root, "polyperm.yaml"), stringify({ version: 1, targets: [target], shell: { [action]: [pattern] } }));
  return compile({ root }).gaps.find((g) => g.rule?.action === action)!.reason!;
}

describe("explain: how a shell rule can be sidestepped", () => {
  it("says which lines Codex checks no shell rule on", () => {
    for (const action of ["deny", "ask"] as const) {
      expect(reason("codex", action, "git push *")).toMatch(/checks no shell rule on a line it can't split.*such as "git push \$X".*redirect/);
    }
  });
  it("mentions Codex's own rm check only for a rule about a forced rm", () => {
    for (const p of ["rm -rf *", "rm --force *", "rm -f x"]) expect(reason("codex", "deny", p), p).toMatch(/asks before most of those that force an rm/);
    for (const p of ["rm -r *", "rm *", "git push -f *"]) expect(reason("codex", "deny", p), p).not.toMatch(/force an rm/);
  });
  it("says that OpenCode misses a redirect after an exact pattern", () => {
    expect(reason("opencode", "deny", "touch zz")).toMatch(/doesn't end in "\*".*"touch zz > out".*wouldn't match this rule/);
    expect(reason("opencode", "ask", "touch zz")).toMatch(/"touch zz > out".*wouldn't trigger this prompt/);
    for (const p of ["touch zz *", "make:*"]) expect(reason("opencode", "deny", p), p).not.toMatch(/> out/);
  });
});
