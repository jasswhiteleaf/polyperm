import { posix } from "node:path";
import type { Probe } from "./claude.js";

/**
 * A small model of how OpenCode decides, following its source and the
 * behaviour tested on 1.19.6 and 2.6.7 (see docs/agents/opencode.md). Used by
 * `polyperm test` and the never-weaker property test; opencode-real.test.ts checks the real thing.
 */

export type OpenCodeAction = "allow" | "ask" | "deny";
export type OpenCodeConfig = Record<string, OpenCodeAction | Record<string, OpenCodeAction>>;

/** OpenCode's Wildcard.match. */
export function wildcard(input: string, pattern: string): boolean {
  let re = pattern.replaceAll("\\", "/").replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  if (re.endsWith(" .*")) re = `${re.slice(0, -3)}( .*)?`;
  return new RegExp(`^${re}$`, "s").test(input.replaceAll("\\", "/"));
}

const HOME = "/home/dev";
const ROOT = "/work/repo";
const expand = (p: string, home = HOME) => (p.startsWith("~/") ? home + p.slice(1) : p);

/** The allow-all default, then its .env prompts, then the project's rules. The last match wins. */
export function decide(config: OpenCodeConfig, key: string, value: string, home = HOME): OpenCodeAction {
  const rules: [string, string, OpenCodeAction][] = [["*", "*", "allow"], ["read", "*.env", "ask"], ["read", "*.env.*", "ask"], ["read", "*.env.example", "allow"]];
  for (const [k, v] of Object.entries(config))
    for (const [p, a] of typeof v === "string" ? [["*", v] as const] : Object.entries(v)) rules.push([k, expand(p, home), a]);
  return rules.findLast(([k, p]) => wildcard(key, k) && wildcard(value, p))![2];
}

export type Version = "v1" | "v2" | "v2-subfolder";

/** How each version names a file. Values use Polyperm's spelling: `//` absolute, `~/` home, else from the root. */
export function resource(value: string, version: Version, root = ROOT, home = HOME): string {
  const v = value.replace(/\\/g, "/");
  const outside = /^(\/\/|~\/|[A-Za-z]:\/)/.test(v);
  const abs = v.startsWith("//") ? v.slice(1) : outside ? expand(v, home) : posix.join(root, v);
  if (outside && version !== "v1") return abs;
  const drive = (p: string) => /^[A-Za-z]:/.exec(p)?.[0].toLowerCase();
  if (outside && drive(abs) && drive(abs) !== drive(root)) return `../../${abs.slice(3)}`;
  return posix.relative(version === "v2-subfolder" ? `${root}/pkg` : root, abs) || ".";
}

export function openCodeDecides(config: OpenCodeConfig, probe: Probe, version: Version): OpenCodeAction {
  switch (probe.domain) {
    case "shell":
      return decide(config, "bash", probe.value);
    case "files.read":
      return decide(config, "read", resource(probe.value, version));
    case "files.write":
      return decide(config, "edit", resource(probe.value, version));
    case "network":
      return decide(config, "webfetch", `https://${probe.value}/x`);
    case "mcp":
      return decide(config, `${probe.server}_${probe.value}`.replace(/[^A-Za-z0-9_-]/g, "_"), "*");
  }
}
