import { hostMatches, pathMatches, shellMatches, toolMatches } from "../../src/match/index.js";
import type { Domain } from "../../src/policy/model.js";

export type Decision = "allow" | "ask" | "deny" | "unmatched";

export interface Probe {
  domain: Domain;
  value: string;
  server?: string;
}

/** Does one Claude Code rule string match this probe? Mirrors the documented semantics. */
export function claudeRuleMatches(rule: string, probe: Probe): boolean {
  const m = /^(\w+)\((.*)\)$/s.exec(rule);
  if (m) {
    const [, tool, spec] = m as unknown as [string, string, string];
    switch (tool) {
      case "Bash":
        return probe.domain === "shell" && shellMatches(spec, probe.value);
      case "Read":
        // A Read deny also blocks edits; we model reads and writes separately,
        // so Read rules apply only to read probes here (the stricter reading for tests).
        return probe.domain === "files.read" && pathMatches(spec, probe.value);
      case "Edit":
        return probe.domain === "files.write" && pathMatches(spec, probe.value);
      case "WebFetch":
        return probe.domain === "network" && spec.startsWith("domain:") && hostMatches(spec.slice(7), probe.value);
      default:
        return false;
    }
  }
  if (rule.startsWith("mcp__") && probe.domain === "mcp") {
    const tool = `mcp__${probe.server!.replace(/[^A-Za-z0-9_-]/g, "_")}__${probe.value}`;
    return toolMatches(rule, tool);
  }
  return false;
}

/** Claude Code's evaluation order: deny, then ask, then allow. */
export function claudeDecide(perms: { allow?: string[]; ask?: string[]; deny?: string[] }, probe: Probe): Decision {
  if ((perms.deny ?? []).some((r) => claudeRuleMatches(r, probe))) return "deny";
  if ((perms.ask ?? []).some((r) => claudeRuleMatches(r, probe))) return "ask";
  if ((perms.allow ?? []).some((r) => claudeRuleMatches(r, probe))) return "allow";
  return "unmatched";
}
