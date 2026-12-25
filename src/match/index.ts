/**
 * Small matchers for Polyperm's own pattern languages. They follow the
 * documented Claude Code semantics closely enough for validation, merge
 * safety and tests. They are not used to make runtime decisions for any agent.
 */

function escapeRegex(s: string): string {
  return s.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}

/** Normalise the legacy `:*` suffix to the ` *` form. */
export function normaliseShellPattern(pattern: string): string {
  const p = pattern.trim().replace(/\s+/g, " ");
  return p.endsWith(":*") ? `${p.slice(0, -2)} *` : p;
}

/**
 * Claude Code Bash rule semantics: `*` matches any text including spaces;
 * a trailing ` *` that is the only wildcard also matches the bare command.
 */
export function shellPatternToRegex(pattern: string): RegExp {
  const p = normaliseShellPattern(pattern);
  const stars = (p.match(/\*/g) ?? []).length;
  if (stars === 1 && p.endsWith(" *")) {
    const head = escapeRegex(p.slice(0, -2));
    return new RegExp(`^${head}(?: .*)?$`, "s");
  }
  const body = p.split("*").map(escapeRegex).join(".*");
  return new RegExp(`^${body}$`, "s");
}

export function shellMatches(pattern: string, command: string): boolean {
  return shellPatternToRegex(pattern).test(command.trim().replace(/\s+/g, " "));
}

/** gitignore-style glob, relative to the repository root. */
export function pathPatternToRegex(pattern: string): RegExp {
  let p = pattern.replace(/\\/g, "/");
  if (p.startsWith("./")) p = p.slice(2);
  const trailingSlash = p.endsWith("/");
  if (trailingSlash) p = p.slice(0, -1);
  // A pattern with no slash (other than a trailing one) matches at any depth.
  const anchored = p.startsWith("/") || p.includes("/");
  if (p.startsWith("/")) p = p.slice(1);
  let re = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i]!;
    if (c === "*" && p[i + 1] === "*") {
      const slashAfter = p[i + 2] === "/";
      re += slashAfter ? "(?:.*/)?" : ".*";
      i += slashAfter ? 2 : 1;
    } else if (c === "*") {
      re += "[^/]*";
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += escapeRegex(c);
    }
  }
  const prefix = anchored ? "^" : "^(?:.*/)?";
  // A pattern that matches a directory also matches everything under it.
  return new RegExp(`${prefix}${re}(?:/.*)?$`);
}

export function pathMatches(pattern: string, path: string): boolean {
  return pathPatternToRegex(pattern).test(path.replace(/\\/g, "/").replace(/^\.\//, ""));
}

/** Host patterns: exact host, `*.example.com` (any subdomain depth), or `*`. */
export function hostMatches(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase().replace(/\.$/, "");
  const h = host.toLowerCase().replace(/\.$/, "");
  if (p === "*") return true;
  if (p.startsWith("*.")) return h.endsWith(p.slice(1));
  const re = new RegExp(`^${p.split("*").map(escapeRegex).join("[^.]*")}$`);
  return re.test(h);
}

/** MCP tool names: `*` matches any text. */
export function toolMatches(pattern: string, tool: string): boolean {
  const re = new RegExp(`^${pattern.split("*").map(escapeRegex).join(".*")}$`);
  return re.test(tool);
}

/** Can any text match both patterns? Exact, for patterns whose only wildcard is `*` (any text). */
export function globsIntersect(a: string, b: string): boolean {
  const seen = new Set<number>();
  const stack: [number, number][] = [[0, 0]];
  while (stack.length) {
    const [i, j] = stack.pop()!;
    const id = i * (b.length + 1) + j;
    if (seen.has(id)) continue;
    seen.add(id);
    if (i === a.length && j === b.length) return true;
    if (a[i] === "*") {
      stack.push([i + 1, j]);
      if (j < b.length) stack.push([i, j + 1]);
    }
    if (b[j] === "*") {
      stack.push([i, j + 1]);
      if (i < a.length) stack.push([i + 1, j]);
    }
    if (i < a.length && j < b.length && a[i] === b[j]) stack.push([i + 1, j + 1]);
  }
  return false;
}

/** A concrete example the pattern matches, used to test overlap between rules. */
export function sampleFor(domain: "shell" | "path" | "host" | "tool", pattern: string): string {
  switch (domain) {
    case "shell":
      return normaliseShellPattern(pattern).replace(/\*/g, "x");
    case "path":
      return pattern.replace(/^\.\//, "").replace(/^\//, "").replace(/\*\*/g, "a/b").replace(/\*/g, "x").replace(/\?/g, "x");
    case "host":
      return pattern === "*" ? "x.example" : pattern.replace(/\*/g, "x");
    case "tool":
      return pattern.replace(/\*/g, "x");
  }
}
