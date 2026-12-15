/**
 * Polyperm rule -> Claude Code permission rule strings.
 *
 * Checked against https://code.claude.com/docs/en/permissions on Dec 13, 2026.
 * See docs/agents/claude-code.md for the findings behind each choice.
 */

/**
 * Polyperm paths are gitignore patterns relative to the repository root.
 * Claude Code reads `path` relative to the current directory and `/path`
 * relative to the project root (for project settings), so anchored patterns
 * get a leading `/`. Unanchored patterns (no slash, or starting with a double-star segment) keep
 * their any-depth meaning as written.
 */
export function claudePath(pattern: string): string {
  let p = pattern.trim();
  // Windows drive paths: Claude Code normalises C:\x to /c/x, absolute is //c/x.
  const drive = /^([A-Za-z]):[\\/](.*)$/.exec(p);
  if (drive) return `//${drive[1]!.toLowerCase()}/${drive[2]!.replace(/\\/g, "/")}`;
  p = p.replace(/\\/g, "/");
  if (p.startsWith("//") || p.startsWith("~/")) return p;
  if (p.startsWith("./")) p = p.slice(2);
  // Tested on Claude Code 2.1.346: a bare `*` acts as a whole-tool rule, and
  // Edit(*) in deny switches off the Edit tool but still lets Write create or
  // overwrite files. `**` matches every path in the project for both tools.
  if (p === "*") return "**";
  if (p.startsWith("/")) return p;
  if (p.startsWith("**/")) return p;
  const body = p.endsWith("/") ? p.slice(0, -1) : p;
  return body.includes("/") ? `/${p}` : p;
}

export function bashRule(pattern: string): string {
  return `Bash(${pattern})`;
}

export function readRule(pattern: string): string {
  return `Read(${claudePath(pattern)})`;
}

export function editRule(pattern: string): string {
  return `Edit(${claudePath(pattern)})`;
}

export function webFetchRule(host: string): string {
  return `WebFetch(domain:${host})`;
}

/**
 * Claude Code turns characters such as `.` and spaces in a server name into
 * `_` in tool names, so the rule must use the converted name.
 */
export function claudeServerName(server: string): string {
  return server.replace(/[^A-Za-z0-9_-]/g, "_");
}

export function mcpRule(server: string, tool: string): string {
  return `mcp__${claudeServerName(server)}__${tool}`;
}
