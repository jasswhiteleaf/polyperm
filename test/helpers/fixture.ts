import { cpSync, existsSync, mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const FIXTURES = fileURLToPath(new URL("../fixtures/", import.meta.url));

export function fixtureNames(): string[] {
  return readdirSync(FIXTURES, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
}

/** Copy a fixture's policy files and its input/ tree into a fresh temp repo. */
export function stageFixture(name: string): string {
  const src = join(FIXTURES, name);
  const dir = mkdtempSync(join(tmpdir(), `polyperm-${name}-`));
  for (const f of ["polyperm.yaml", "polyperm.local.yaml"]) {
    if (existsSync(join(src, f))) cpSync(join(src, f), join(dir, f));
  }
  if (existsSync(join(src, "input"))) cpSync(join(src, "input"), dir, { recursive: true });
  return dir;
}
