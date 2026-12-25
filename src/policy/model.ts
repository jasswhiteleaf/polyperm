import type { Action, CodexAgentOptions, GrokAgentOptions, OpenCodeAgentOptions, TargetName } from "../schema/policy.js";
import {
  hostMatches,
  pathMatches,
  sampleFor,
  shellMatches,
  toolMatches,
} from "../match/index.js";

export type Domain = "shell" | "files.read" | "files.write" | "network" | "mcp";

/** One rule in the merged, normalised policy. */
export interface Rule {
  domain: Domain;
  action: Action;
  /** Command, path, host or tool pattern as written (after light normalisation). */
  pattern: string;
  /** MCP server name, for domain "mcp". */
  server?: string;
  why?: string;
  /** Where the rule came from: a file path or `polyperm:<preset>`. */
  source: string;
  /** True when the rule came from a shipped preset. Set by the loader, never by a file's name. */
  preset?: boolean;
  /** True when the rule came from polyperm.local.yaml. */
  local?: boolean;
}

export type Unmatched = "allow" | "ask" | "deny";

export interface ClaudeOptions {
  defaultMode?: string;
  additionalDirectories?: string[];
  disableBypassPermissionsMode?: "disable";
  disableAutoMode?: "disable";
  allowPowerShell?: boolean;
}

export interface Policy {
  targets: Exclude<TargetName, "cursor">[];
  unmatched: Unmatched;
  rules: Rule[];
  agents: {
    claude?: ClaudeOptions;
    codex?: CodexAgentOptions;
    "grok-build"?: GrokAgentOptions;
    opencode?: OpenCodeAgentOptions;
  };
  /** Every file that went into the policy, in merge order. */
  sources: string[];
  /** Preset rules left out because a policy file's `remove` names them. */
  removed: { rule: Rule; by: string }[];
}

export interface Diagnostic {
  severity: "error" | "warning";
  message: string;
  source?: string;
}

export const ACTION_STRENGTH: Record<Action, number> = { allow: 0, ask: 1, deny: 2 };

export function ruleKey(r: Pick<Rule, "domain" | "server" | "pattern">): string {
  return `${r.domain}\u0000${r.server ?? ""}\u0000${r.pattern}`;
}

function matcherFor(domain: Domain): (pattern: string, value: string) => boolean {
  switch (domain) {
    case "shell":
      return shellMatches;
    case "files.read":
    case "files.write":
      return pathMatches;
    case "network":
      return hostMatches;
    case "mcp":
      return toolMatches;
  }
}

function sampleDomain(domain: Domain): "shell" | "path" | "host" | "tool" {
  if (domain === "shell") return "shell";
  if (domain === "network") return "host";
  if (domain === "mcp") return "tool";
  return "path";
}

/** Does `pattern` match `value` in this rule's domain? */
export function ruleMatches(rule: Pick<Rule, "domain" | "pattern">, value: string): boolean {
  return matcherFor(rule.domain)(rule.pattern, value);
}

/**
 * Conservative overlap test: two rules overlap when an example of either one
 * matches the other. Used to stop a local allow from loosening a team rule.
 */
export function rulesOverlap(a: Rule, b: Rule): boolean {
  if (a.domain !== b.domain || (a.server ?? "") !== (b.server ?? "")) return false;
  if (a.pattern === b.pattern) return true;
  const kind = sampleDomain(a.domain);
  const m = matcherFor(a.domain);
  return m(a.pattern, sampleFor(kind, b.pattern)) || m(b.pattern, sampleFor(kind, a.pattern));
}

/** Does every example of `inner` also match `outer`? (Approximated with one sample.) */
export function ruleCovers(outer: Rule, inner: Rule): boolean {
  if (outer.domain !== inner.domain || (outer.server ?? "") !== (inner.server ?? "")) return false;
  if (outer.pattern === inner.pattern) return true;
  return matcherFor(outer.domain)(outer.pattern, sampleFor(sampleDomain(inner.domain), inner.pattern));
}
