import { hostMatches, shellMatches, toolMatches } from "../match/index.js";
import { pathRuleMatches } from "./paths.js";
import type { Domain } from "../policy/model.js";

export type Decision = "allow" | "ask" | "deny" | "unmatched";

/** One thing an agent might do. Paths use Polyperm's spelling: from the root, `//` absolute or `~/` home. */
export interface Probe {
  domain: Domain;
  value: string;
  server?: string;
}

/**
 * Does one Claude Code rule string match this probe? Mirrors the documented
 * semantics, corrected by what we saw in a running Claude Code (see
 * docs/agents/claude-code.md, "Tested behaviour").
 */
export function claudeRuleMatches(rule: string, probe: Probe, list: "allow" | "ask" | "deny" = "deny"): boolean {
  const m = /^(\w+)\((.*)\)$/s.exec(rule);
  if (m) {
    const [, tool, spec] = m as unknown as [string, string, string];
    switch (tool) {
      case "Bash":
        return probe.domain === "shell" && shellMatches(spec, probe.value);
      case "Read":
        // A Read deny also blocks edits; we model reads and writes separately,
        // so Read rules apply only to read probes here (the stricter reading for tests).
        if (spec === "*") return probe.domain === "files.read";
        return probe.domain === "files.read" && pathRuleMatches(spec, probe.value);
      case "Edit":
        // Tested: Edit(*) acts as a whole-tool rule. In deny or ask it switches
        // off the Edit tool but leaves the Write tool alone, so it doesn't stop
        // a file being written. In allow, treat it as covering every write.
        if (spec === "*") return probe.domain === "files.write" && list === "allow";
        return probe.domain === "files.write" && pathRuleMatches(spec, probe.value);
      case "WebFetch":
        if (spec === "*") return probe.domain === "network";
        return probe.domain === "network" && spec.startsWith("domain:") && hostMatches(spec.slice(7), probe.value);
      default:
        return false;
    }
  }
  if (rule.startsWith("mcp__") && probe.domain === "mcp") {
    const tool = `mcp__${probe.server!.replace(/[^A-Za-z0-9_-]/g, "_")}__${probe.value}`;
    // A rule that stops at the server covers all of its tools.
    return toolMatches(rule, tool) || toolMatches(`${rule}__*`, tool);
  }
  // A bare tool name covers the whole tool. A bare Edit covers Edit but not
  // Write (tested), so it settles nothing about a write.
  if (rule === "Bash") return probe.domain === "shell";
  if (rule === "Read") return probe.domain === "files.read";
  if (rule === "WebFetch") return probe.domain === "network";
  return false;
}

/** Claude Code's evaluation order: deny, then ask, then allow. */
export function claudeDecide(perms: { allow?: string[]; ask?: string[]; deny?: string[] }, probe: Probe): Decision {
  if ((perms.deny ?? []).some((r) => claudeRuleMatches(r, probe, "deny"))) return "deny";
  if ((perms.ask ?? []).some((r) => claudeRuleMatches(r, probe, "ask"))) return "ask";
  if ((perms.allow ?? []).some((r) => claudeRuleMatches(r, probe, "allow"))) return "allow";
  return "unmatched";
}
