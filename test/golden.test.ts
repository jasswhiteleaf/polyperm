import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { parse as parseJsonc, type ParseError } from "jsonc-parser";
import { parse as parseToml } from "smol-toml";
import { describe, expect, it } from "vitest";
import { compile, writeFiles } from "../src/compile.js";
import { explainText } from "../src/explain/index.js";
import { LOCK_PATH } from "../src/lock.js";
import { FIXTURES, fixtureNames, stageFixture } from "./helpers/fixture.js";

/**
 * Golden files: each fixture compiles to the expected native files and gap
 * report for every target it names. To update after a deliberate change, run
 * `npm run test:update-golden` and review the diff; snapshot updates need a
 * reviewer.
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
    it(`${name}: compiles every target's native files`, () => {
      const root = stageFixture(name);
      const result = compile({ root });
      expect(result.blockers).toEqual([]);
      writeFiles(root, result);
      for (const t of result.byTarget) {
        const expected = join(FIXTURES, name, "expected", t.target);
        for (const f of result.files.filter((x) => x.target === t.target)) {
          const text = readFileSync(join(root, f.path), "utf8");
          golden(join(expected, f.path), text);
          // Round trip: generated TOML and JSON parse cleanly.
          if (f.path.endsWith(".toml")) expect(() => parseToml(text)).not.toThrow();
          if (f.path.startsWith(".cursor/")) {
            // Grok reads this one as JSON with comments.
            const errors: ParseError[] = [];
            parseJsonc(text, errors, { allowTrailingComma: true });
            expect(errors).toEqual([]);
          } else if (f.path.endsWith(".json")) expect(() => JSON.parse(text)).not.toThrow();
        }
        const report = {
          gaps: t.gaps,
          notes: t.notes,
          diagnostics: result.diagnostics,
          skippedTargets: result.skippedTargets,
        };
        golden(join(expected, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
      }

      golden(join(FIXTURES, name, "expected", LOCK_PATH), readFileSync(join(root, LOCK_PATH), "utf8"));
      golden(join(FIXTURES, name, "expected", "explain.txt"), explainText(result));

      // Compiling again over our own output changes nothing.
      const again = compile({ root });
      expect(again.blockers).toEqual([]);
      expect(again.files.every((f) => f.unchanged)).toBe(true);
    });
  }
});
