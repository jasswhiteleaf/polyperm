import { normaliseShellPattern } from "../../match/index.js";
import type { Action } from "../../schema/policy.js";

/**
 * Polyperm patterns -> OpenCode wildcards.
 *
 * OpenCode matches a whole value: `*` is any text, `/` included, `?` is any
 * one character, and a trailing ` *` also matches the bare command. Tested on
 * OpenCode 1.19.6 and 2.6.7. See docs/agents/opencode.md.
 */

export interface PathPatterns {
  /** Patterns for `read` and `edit`. */
  patterns: string[];
  /** Folder patterns for `external_directory`, for a path outside the repository. */
  external: string[];
  /** The path is absolute, or under the home folder. */
  outside: boolean;
  /** The pattern names a place in the repository, not just a name, so it only matches from the right starting point. */
  inPlace: boolean;
  /** OpenCode's `*` reaches into subfolders, where the Polyperm pattern doesn't. */
  widened: boolean;
}

/** `a/**` + `/b` also matches `a/b`, which `a/*` + `/b` doesn't, so write both. */
function spellings(body: string): string[] {
  const parts = body.split("/**/");
  let out = [parts[0]!];
  // Past three, one looser spelling stands in for the 2^n exact ones.
  parts.slice(1).forEach((part, i) => {
    out = out.flatMap((o) => (i < 3 ? [`${o}/${part}`, `${o}/*/${part}`] : [`${o}/*${part}`]));
  });
  return out.map((o) => o.replace(/\*{2,}/g, "*"));
}

/**
 * OpenCode 1 matches a file as a path relative to the repository root, and
 * OpenCode 2 relative to the folder it was started in. Outside the
 * repository, 1 uses `../` paths and 2 absolute ones. A `deny` or `ask` gets
 * the extra spellings that cover all of these; they can only make it wider.
 */
export function pathPatterns(pattern: string, action: Action): PathPatterns {
  const restrict = action !== "allow";
  let p = pattern.trim().replace(/\\/g, "/");
  const drive = /^([A-Za-z]:\/)(.*)$/.exec(p);
  let root = "";
  if (drive) [root, p] = [drive[1]!, drive[2]!];
  else if (p.startsWith("//")) [root, p] = ["/", p.slice(2)];
  else if (p.startsWith("~/")) [root, p] = ["~/", p.slice(2)];
  else if (p.startsWith("./")) p = p.slice(2);
  const outside = root !== "";
  if (p.endsWith("/")) p = p.slice(0, -1);
  let anchored = outside || p.includes("/");
  if (p.startsWith("/")) p = p.slice(1);
  if (!outside && p.startsWith("**/")) {
    p = p.replace(/^(\*\*\/)+/, "");
    anchored = false;
  }
  if (p === "" || p === ".") p = "**";

  const widened = /[*?]/.test(p.replace(/(^|\/)\*\*(?=\/|$)/g, ""));
  // A pattern that matches a folder also matches everything in it.
  const forms = spellings(p).flatMap((b) => (b.endsWith("*") ? [b] : [b, `${b}/*`]));
  const patterns = forms.flatMap((f) => {
    if (outside) return restrict ? [`${root}${f}`, `../*${f}`] : [`${root}${f}`];
    if (f.startsWith("*")) return [f];
    if (!anchored) return [f, `*/${f}`];
    return restrict ? [f, `../*${f}`] : [f];
  });
  return {
    patterns: [...new Set(patterns)],
    external: outside ? forms.filter((f) => f.endsWith("/*") || f === "*").map((f) => `${root}${f}`) : [],
    outside,
    inPlace: anchored && !outside,
    widened,
  };
}

/** The parts of a pattern outside quotes hold a shell operator. OpenCode checks each command on its own. */
export function hasOperator(pattern: string): boolean {
  return /\||;|&&/.test(pattern.replace(/"[^"]*"|'[^']*'/g, ""));
}

export function shellPatterns(pattern: string, action: Action): string[] {
  let p = normaliseShellPattern(pattern);
  // JSON objects list number-like keys first, which would put the rule before the ones it must beat.
  if (/^\d+$/.test(p)) p = `${p} *`;
  const first = p.split(" ")[0]!;
  // Tested: "rm *" doesn't match /bin/rm, so a deny or ask also names the command by path.
  return action === "allow" || /[/*]/.test(first) ? [p] : [p, `*/${p}`];
}

/** MCP tools are `<server>_<tool>`; anything but letters, digits, `_` and `-` becomes `_`. */
export function mcpKey(server: string, tool: string): string {
  return `${server.replace(/[^A-Za-z0-9_-]/g, "_")}_${tool.replace(/[^A-Za-z0-9_*-]/g, "_")}`;
}

/** URL patterns that match a host and nothing else. Safe where the rule loosens the default. */
export function exactHostPatterns(host: string): string[] {
  return ["https", "http"].flatMap((s) => [`${s}://${host}`, `${s}://${host}/*`]);
}

/** URL patterns that catch a host in any spelling OpenCode can match. Only for rules that tighten. */
export function wideHostPatterns(host: string): string[] {
  return [`*://${host}`, `*://${host}/*`, `*://${host}:*`];
}
