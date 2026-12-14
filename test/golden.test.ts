import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { FIXTURES, fixtureNames, stageFixture } from "./helpers/fixture.js";

/**
 * Golden files: each fixture compiles to the expected native files and gap
 * report. To update after a deliberate change, run `npm run test:update-golden`
 * and review the diff; snapshot updates need a reviewer.
 */
const UPDATE = process.env.UPDATE_GOLDEN === "1";

function golden(path: string, actual: string): void {
  if (UPDATE) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, actual);
    return;
  }
  expect(existsSync(path), `missing golden file ${path}; run npm run test:update-golden`).toBe(true);
  expect(actual).toBe(readFileSync(path, "utf8"));
}

describe("golden fixtures", () => {
  const names = fixtureNames();

  it("has at least five fixtures", () => {
    expect(names.length).toBeGreaterThanOrEqual(5);
  });

  for (const name of names) {
    it(`${name}: compiles .claude/settings.json`, () => {
      const root = stageFixture(name);
      const result = compile({ root });
      expect(result.blockers).toEqual([]);
      writeFiles(root, result);
      const expected = join(FIXTURES, name, "expected", "claude");
      golden(join(expected, ".claude", "settings.json"), readFileSync(join(root, ".claude/settings.json"), "utf8"));
      const report = {
        gaps: result.gaps,
        notes: result.notes,
        diagnostics: result.diagnostics,
        skippedTargets: result.skippedTargets,
      };
      golden(join(expected, "report.json"), `${JSON.stringify(report, null, 2)}\n`);

      // Compiling again over our own output changes nothing.
      const again = compile({ root });
      expect(again.blockers).toEqual([]);
      expect(again.files.every((f) => f.unchanged)).toBe(true);
    });
  }
});
