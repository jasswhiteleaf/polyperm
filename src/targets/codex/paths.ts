/**
 * Polyperm path (gitignore syntax, relative to the repository root) -> Codex
 * permission-profile filesystem key.
 *
 * Codex keys under `[permissions.<name>.filesystem.":workspace_roots"]` are
 * relative to each workspace root; `.` is the root itself. Absolute and `~/`
 * paths go directly under `[permissions.<name>.filesystem]`. Only `deny` may
 * use a glob: a `read` or `write` glob makes Codex refuse the whole profile
 * (tested with Codex 0.177.4), except a trailing `/**`, which is the same as
 * the directory itself.
 */

export type FsAccess = "read" | "write" | "deny";

export interface CodexPath {
  scope: "workspace" | "absolute";
  key: string;
  /** True when the key holds `*`, `?` or `[`, so Codex accepts it only with `deny`. */
  glob: boolean;
  /**
   * For an any-depth name such as `.env` or `node_modules/`: the same path at
   * the workspace root, for accesses that can't use a glob.
   */
  rootOnly?: string;
}

const GLOB = /[*?[]/;

export function codexPath(pattern: string): CodexPath {
  let p = pattern.trim();
  const drive = /^([A-Za-z]):[\\/](.*)$/.exec(p);
  if (drive) return finish("absolute", `${drive[1]!.toUpperCase()}:/${drive[2]!.replace(/\\/g, "/")}`);
  p = p.replace(/\\/g, "/");
  if (p.startsWith("//")) return finish("absolute", p.slice(1));
  if (p.startsWith("~/")) return finish("absolute", p);
  if (p.startsWith("./")) p = p.slice(2);
  const body = p.endsWith("/") ? p.slice(0, -1) : p;
  const anchored = body.startsWith("/") || body.includes("/");
  p = body.startsWith("/") ? body.slice(1) : body;
  if (p === "" || p === "**") return { scope: "workspace", key: ".", glob: false };
  if (!anchored) {
    const name = stripTrailingGlobstar(p);
    return { scope: "workspace", key: `**/${p}`, glob: true, ...(GLOB.test(name) ? {} : { rootOnly: name }) };
  }
  return finish("workspace", p);
}

function stripTrailingGlobstar(p: string): string {
  let out = p;
  while (out.endsWith("/**")) out = out.slice(0, -3);
  return out;
}

function finish(scope: CodexPath["scope"], raw: string): CodexPath {
  const key = stripTrailingGlobstar(raw) || (scope === "workspace" ? "." : "/");
  return { scope, key, glob: GLOB.test(key) };
}

/** Is `a` the same path as `b`, or a directory above it? Plain keys only. */
export function isAncestorOrSelf(a: string, b: string): boolean {
  if (a === "." || a === b) return true;
  return b.startsWith(`${a}/`);
}

export const ACCESS_STRICTNESS: Record<FsAccess, number> = { write: 0, read: 1, deny: 2 };
