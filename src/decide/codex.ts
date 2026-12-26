import type { CodexCompileResult, CodexPrefixRule } from "../targets/codex/compile.js";
import { isAncestorOrSelf } from "../targets/codex/paths.js";
import { splitWords } from "../targets/codex/shell.js";

/**
 * A small model of how Codex decides, following its docs and the behaviour
 * tested against Codex 0.177.4 (see docs/agents/codex.md). Used by
 * `polyperm test` and the never-weaker property test; the real-Codex test
 * checks the model itself.
 */

export type ShellDecision = "allow" | "prompt" | "forbidden" | "sandboxed";
const SHELL_STRENGTH: Record<ShellDecision, number> = { allow: -1, sandboxed: 0, prompt: 1, forbidden: 2 };

export function prefixMatches(rule: CodexPrefixRule, words: string[]): boolean {
  if (words.length < rule.pattern.length) return false;
  return rule.pattern.every((p, i) => (Array.isArray(p) ? p.includes(words[i]!) : p === words[i]));
}

/** Strictest matching rule wins; no match means the command runs in the sandbox. */
export function codexShellDecision(rules: CodexPrefixRule[], command: string): ShellDecision {
  const words = splitWords(command) ?? command.split(/\s+/);
  let best: ShellDecision = "sandboxed";
  let matched = false;
  for (const r of rules) {
    if (!prefixMatches(r, words)) continue;
    if (!matched || SHELL_STRENGTH[r.decision] > SHELL_STRENGTH[best]) best = r.decision;
    matched = true;
  }
  return best;
}

function globRe(key: string): RegExp {
  let re = "";
  for (let i = 0; i < key.length; i++) {
    const c = key[i]!;
    if (c === "*" && key[i + 1] === "*") {
      if (key[i + 2] === "/") {
        re += "(?:.*/)?";
        i += 2;
      } else {
        re += ".*";
        i += 1;
      }
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

export interface ProbePath {
  scope: "workspace" | "absolute";
  key: string;
}

/** A concrete path from a Polyperm probe value. */
export function probePath(value: string): ProbePath {
  let v = value.replace(/\\/g, "/");
  const drive = /^([A-Za-z]):\/(.*)$/.exec(v);
  if (drive) return { scope: "absolute", key: `${drive[1]!.toUpperCase()}:/${drive[2]}` };
  if (v.startsWith("//")) return { scope: "absolute", key: v.slice(1) };
  if (v.startsWith("~/")) return { scope: "absolute", key: v };
  if (v.startsWith("./")) v = v.slice(2);
  v = v.replace(/^\/+/, "").replace(/\/+$/, "");
  return { scope: "workspace", key: v || "." };
}

export type FsDecision = "write" | "read" | "deny";

/**
 * Codex filesystem precedence: a matching deny glob wins; otherwise the most
 * specific plain entry; otherwise the base profile.
 */
export function codexFsDecision(result: CodexCompileResult, path: ProbePath): FsDecision {
  const entry = codexFsEntry(result, path);
  if (entry) return entry;
  if (path.scope === "absolute") return "read";
  return result.profile.extends === ":workspace" ? "write" : "read";
}

/** What the profile's own entries say about this path. Undefined when none covers it. */
export function codexFsEntry(result: CodexCompileResult, path: ProbePath): FsDecision | undefined {
  const entries = result.profile.filesystem.filter((e) => e.scope === path.scope);
  if (entries.some((e) => e.glob && e.access === "deny" && globRe(e.key).test(path.key))) return "deny";
  let best: { len: number; access: FsDecision } | undefined;
  for (const e of entries) {
    if (e.glob || !isAncestorOrSelf(e.key, path.key)) continue;
    const len = e.key === "." ? 0 : e.key.length;
    if (!best || len > best.len || (len === best.len && rank(e.access) > rank(best.access))) best = { len, access: e.access };
  }
  return best?.access;
}

function rank(a: FsDecision): number {
  return a === "deny" ? 2 : a === "read" ? 1 : 0;
}

function hostMatch(pattern: string, host: string): boolean {
  if (pattern === "*") return true;
  if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1));
  return pattern === host;
}

/** Can a sandboxed command reach this host? */
export function codexHostReachable(result: CodexCompileResult, host: string): boolean {
  const n = result.profile.network;
  if (!n || !n.enabled) return false;
  if (!n.proxy) return true;
  const domains = Object.entries(n.domains);
  if (domains.some(([p, d]) => d === "deny" && hostMatch(p, host))) return false;
  return domains.some(([p, d]) => d === "allow" && hostMatch(p, host));
}

export function codexMcpDecision(result: CodexCompileResult, server: string, tool: string): "deny" | "prompt" | "default" {
  const s = result.mcpServers[server];
  if (!s) return "default";
  if (s.disabled_tools.includes(tool)) return "deny";
  if (s.tools[tool]) return "prompt";
  return "default";
}
