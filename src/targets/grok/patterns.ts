import { normaliseShellPattern } from "../../match/index.js";
import type { Action } from "../../schema/policy.js";

/**
 * Polyperm patterns -> Grok Build's rule patterns and sandbox entries.
 * Every form here was tested against Grok Build 1.0.116; the cases are in
 * scripts/verify-grok-build/.
 */

/** Characters Grok's globs treat as special and Polyperm's patterns don't. */
function literal(s: string, special: RegExp): string {
  return s.replace(special, (c) => (c === "\\" ? "[\\\\]" : `[${c}]`));
}

/**
 * Make a wildcard-free pattern match itself and nothing longer. Grok reads a
 * rule without a wildcard as a prefix, so an allow for `git status` would also
 * approve `git status --anything`. A one-letter class ("[g]it status") turns
 * it into a glob, and a glob has to match the whole command.
 */
function exact(pattern: string): string {
  return /[*?[]/.test(pattern) ? pattern : pattern.replace(/[A-Za-z0-9]|[^!^\]\s]/, (c) => `[${c}]`);
}

/** The Bash(...) rules for one shell pattern. */
export function bashRules(pattern: string): string[] {
  const p = normaliseShellPattern(pattern);
  const glob = literal(p, /[?[{}$\\]/g);
  const bare = bareCommand(p);
  const out = [`Bash(${exact(glob)})`];
  // `rm -rf *` also covers a bare `rm -rf`, which Grok's glob doesn't.
  if (bare !== undefined) out.push(`Bash(${exact(literal(bare, /[?[{}$\\]/g))})`);
  return out;
}

/** `git push *` -> `git push`. Undefined unless the only wildcard is a trailing ` *`. */
export function bareCommand(normalised: string): string | undefined {
  const head = normalised.slice(0, -2);
  return normalised.endsWith(" *") && !head.includes("*") ? head : undefined;
}

interface SplitPath {
  /** Where the pattern starts. "any" is any depth inside the repository. */
  anchor: "root" | "any" | "absolute" | "drive";
  /** The path without its anchor and without trailing slashes or `/**`. */
  body: string;
  /** Written as a directory: `secrets/` or `secrets/**`. */
  dir: boolean;
  /** Written as `secrets/**`: what's inside, not the directory itself. */
  inside: boolean;
}

function splitPath(pattern: string): SplitPath {
  let p = pattern.trim().replace(/\\/g, "/");
  let anchor: SplitPath["anchor"] = "root";
  if (/^[A-Za-z]:\//.test(p)) anchor = "drive";
  else if (p.startsWith("//")) {
    anchor = "absolute";
    p = p.slice(1);
  } else if (p.startsWith("~/")) anchor = "absolute";
  p = p.replace(/(.)\/{2,}/g, "$1/");
  if (p.startsWith("./")) p = p.slice(2);
  const slash = p.endsWith("/") && p.length > 1;
  if (slash) p = p.slice(0, -1);
  if (anchor === "root") {
    // As in gitignore: a name with no slash matches at any depth.
    if (!p.includes("/") && p !== "**") anchor = "any";
    p = p.replace(/^\//, "");
    if (p.startsWith("**/")) {
      anchor = "any";
      p = p.replace(/^(\*\*\/)+/, "");
    }
  }
  let inside = false;
  while (p === "**" || p.endsWith("/**")) {
    inside = true;
    p = p === "**" ? "" : p.slice(0, -3);
  }
  return { anchor, body: p, dir: slash || inside, inside };
}

/**
 * Grok wants `**` to be a whole path segment; Polyperm lets it sit inside one.
 * `src/**.ts` becomes `src/*.ts` and `src/*` + `/**` + `/*.ts`.
 */
function wholeSegments(path: string): string[] {
  const parts = path.split("/");
  const i = parts.findIndex((s) => s !== "**" && s.includes("**"));
  if (i === -1) return [path];
  const at = parts[i]!.indexOf("**");
  const before = parts[i]!.slice(0, at);
  const after = parts[i]!.slice(at).replace(/^\*+/, "");
  const put = (s: string) => [...parts.slice(0, i), s, ...parts.slice(i + 1)].join("/");
  return [put(`${before}*${after}`), put(`${before}*/**/*${after}`)].flatMap(wholeSegments);
}

/** The path globs for a Read(...) or Edit(...) rule. */
export function pathGlobs(pattern: string, action: Action): string[] {
  const { anchor, body, inside } = splitPath(pattern);
  // Grok's `**/x` matches anywhere on the disk. That only makes a deny or ask
  // stricter, but an allow has to stay inside the repository.
  const prefix = anchor === "root" ? "./" : anchor === "any" ? (action === "allow" ? "./**/" : "**/") : "";
  const out: string[] = [];
  for (const p of wholeSegments(body)) {
    const path = prefix + literal(p, /[[{}$]/g);
    // A pattern that matches a directory covers everything inside it.
    if (!inside) out.push(path);
    out.push(path.endsWith("/") ? `${path}**` : `${path}/**`);
  }
  return out;
}

/** Sandbox `deny` entries, or why there are none. */
export function sandboxDeny(pattern: string): { entries: string[] } | { reason: string } {
  const { anchor, body, dir } = splitPath(pattern);
  if (anchor === "drive") return { reason: "Grok has no file sandbox on Windows, so there is no profile entry for a drive path." };
  if (body === "" || body === "/" || body === "~" || body === "~/") {
    return { reason: "Grok can't run with this whole folder hidden, so it isn't in the sandbox profile." };
  }
  const glob = anchor === "any" || /[*?[]/.test(body);
  // Tested: any of these in a glob makes Grok refuse to start.
  if (glob && (/[[\]{}\\]/.test(body) || body.split("/").some((s) => s === "." || s === ".."))) {
    return { reason: "Grok's sandbox refuses to start on a glob with brackets, braces or dot segments, so this isn't in the profile." };
  }
  if (glob) return { entries: wholeSegments(body).map((p) => (anchor === "any" ? `**/${p}` : p)) };
  // An exact folder ends in "/", so that Grok leaves an empty folder rather
  // than an empty file in its place when it doesn't exist.
  return { entries: [dir ? `${body}/` : body] };
}

export type HostKind = "any" | "exact" | "subdomains" | "glob";

export function hostKind(host: string): HostKind {
  if (host === "*") return "any";
  if (!host.includes("*")) return "exact";
  return /^\*\.[^*]+$/.test(host) ? "subdomains" : "glob";
}

export function normaliseHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

/** Hosts Grok's sandbox network table accepts: a name, or `*.` and a name. No IP addresses. */
export function sandboxHost(host: string): boolean {
  return /^(\*\.)?([a-z0-9_-]+\.)*[a-z0-9_-]+$/.test(host) && !isAddress(host);
}

export function isAddress(host: string): boolean {
  return /^[\d.]+$/.test(host) || host.includes(":");
}

/** The WebFetch rule for a host, or why it can't be written. */
export function webFetchRule(host: string, action: Action): { rule: string } | { reason: string } {
  const kind = hostKind(host);
  if (kind === "any") return { rule: "WebFetch" };
  if (kind === "glob") {
    // Loose on purpose: for a deny or ask, a match too many is the safe side.
    if (action !== "allow") return { rule: `WebFetch(*://${host}*)` };
    return { reason: 'Grok has no safe way to allow a "*" in the middle of a host name, so it asks instead.' };
  }
  if (action !== "allow") return { rule: `WebFetch(domain:${host.replace(/^\*\./, "")})` };
  // `domain:` also covers every subdomain, so an exact host is written as a URL.
  if (kind === "exact") return { rule: `WebFetch(https://${host}/*)` };
  const domain = host.slice(2);
  // Grok drops a leading "www." from a domain, which would allow the whole parent domain.
  if (domain.startsWith("www.")) return { reason: 'Grok ignores a leading "www." in a domain rule, so this would allow the parent domain too. It asks instead.' };
  return { rule: `WebFetch(domain:${domain})` };
}

/** `server__tool`, the name Grok matches MCP rules against. */
export function mcpRule(server: string, tool: string): string {
  const special = /[?[{}$\\]/g;
  // `*` in a server name isn't a Polyperm wildcard.
  return `MCPTool(${exact(`${literal(server, /[*?[{}$\\]/g)}__${literal(tool, special)}`)})`;
}
