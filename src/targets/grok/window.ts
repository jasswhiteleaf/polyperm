import type { Gap } from "../../gaps/index.js";
import { globsIntersect, normaliseShellPattern } from "../../match/index.js";
import type { Policy, Rule } from "../../policy/model.js";
import { grokGap } from "./compile.js";
import { bareCommand } from "./patterns.js";

/**
 * Polyperm -> Grok Build's Agents Window (the former Cursor editor): the two
 * allowlists in .cursor/permissions.json. There is no deny or ask list, so
 * the one job here is to never allowlist something another rule restricts.
 *
 * Written from the docs on Dec 25, 2026. The Agents Window is a desktop app,
 * so unlike the terminal tool this isn't tested against the real thing.
 */

export const WINDOW_PATH = ".cursor/permissions.json";
export const WINDOW_TARGET = "agents-window";

export interface WindowCompileResult {
  /** Undefined when the policy has no shell rules, so the key is left alone. */
  terminalAllowlist?: string[];
  /** Undefined when the policy has no MCP rules. */
  mcpAllowlist?: string[];
  gaps: Gap[];
  notes: string[];
}

/** The texts a shell pattern covers, as globs. */
function shellForms(pattern: string): string[] {
  const p = normaliseShellPattern(pattern);
  const bare = bareCommand(p);
  return bare === undefined ? [p] : [p, bare];
}

export function compileWindow(policy: Policy): WindowCompileResult {
  const gaps: Gap[] = [];
  const terminal: string[] = [];
  const mcp: string[] = [];
  const add = (list: string[], entry: string) => {
    if (!list.includes(entry)) list.push(entry);
  };
  const restrictive = policy.rules.filter((r) => r.action !== "allow");
  const no = (r: Rule, reason: string) => gaps.push(grokGap(WINDOW_TARGET, r, "not-possible", [], reason));

  for (const r of policy.rules) {
    if (r.domain !== "shell" && r.domain !== "mcp") {
      no(r, `The Agents Window has no ${r.domain === "network" ? "host" : "file"} rules in this file.`);
      continue;
    }
    if (r.action === "deny") {
      no(r, "The Agents Window has no deny list. This stays off its allowlist, which is all Polyperm can do.");
      continue;
    }
    if (r.action === "ask") {
      gaps.push(grokGap(WINDOW_TARGET, r, "prompt-only", [], "Left off the allowlist, so the Agents Window's run mode decides whether to ask."));
      continue;
    }
    if (r.domain === "shell") {
      const p = normaliseShellPattern(r.pattern);
      const command = bareCommand(p) ?? p;
      if (/[*?[\]:]/.test(command)) {
        no(r, 'Left out: the allowlist takes a plain command prefix, and reads ":" and wildcards its own way.');
        continue;
      }
      // An entry matches the command and anything after it.
      const covers = [command, `${command} *`];
      const clash = restrictive.find((x) => x.domain === "shell" && shellForms(x.pattern).some((f) => covers.some((c) => globsIntersect(f, c))));
      if (clash) {
        no(r, `Left out: an allowlist entry for "${command}" could also run commands that match ${clash.action} "${clash.pattern}", and there is no deny list to stop them.`);
        continue;
      }
      add(terminal, command);
      gaps.push(grokGap(WINDOW_TARGET, r, "best-effort", [`terminalAllowlist ${JSON.stringify(command)}`],
        `Runs without asking${bareCommand(p) === undefined ? ", with any arguments after it" : ""}. Grok's docs call the allowlist a convenience, not a security boundary.`));
      continue;
    }
    const server = r.server!;
    if (/[:*]/.test(server) || r.pattern.includes(":")) {
      no(r, 'Left out: the allowlist writes server:tool, so a ":" or "*" in a name can\'t be told apart.');
      continue;
    }
    const lower = (s: string) => s.toLowerCase();
    const clash = restrictive.find((x) => x.domain === "mcp" && lower(x.server!) === lower(server) && globsIntersect(lower(x.pattern), lower(r.pattern)));
    if (clash) {
      no(r, `Left out: it could also run tools that match ${clash.action} "${clash.pattern}", and there is no deny list to stop them.`);
      continue;
    }
    add(mcp, `${server}:${r.pattern}`);
    gaps.push(grokGap(WINDOW_TARGET, r, "best-effort", [`mcpAllowlist ${JSON.stringify(`${server}:${r.pattern}`)}`],
      "Runs without asking. Grok's docs call the allowlist a convenience, not a security boundary."));
  }

  gaps.push({
    target: WINDOW_TARGET,
    setting: `unmatched: ${policy.unmatched}`,
    level: "prompt-only",
    native: [],
    reason: "Each person's run mode decides. A repository can't set it.",
  });

  const has = (d: Rule["domain"]) => policy.rules.some((r) => r.domain === d);
  const notes: string[] = [];
  if (has("shell") || has("mcp")) {
    notes.push(
      "In the Agents Window, a list in .cursor/permissions.json replaces the allowlist of the same kind in your own editor settings. If nobody on the team uses the Agents Window, set agents.grok-build.agents_window: false.",
    );
  }
  return {
    ...(has("shell") ? { terminalAllowlist: terminal } : {}),
    ...(has("mcp") ? { mcpAllowlist: mcp } : {}),
    gaps,
    notes,
  };
}
