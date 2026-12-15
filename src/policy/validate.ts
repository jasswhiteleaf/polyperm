import { type Diagnostic, type Policy, type Rule, ruleCovers } from "./model.js";

const SHELL_OPERATORS = /(&&|\|\||;|\||&)/;

/** Checks that catch mistakes the schema can't. */
export function validatePolicy(policy: Policy): Diagnostic[] {
  const out: Diagnostic[] = [];
  for (const r of policy.rules) {
    const where = { source: r.source };
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f]/.test(r.pattern) || (r.server && /[\u0000-\u001f\u007f]/.test(r.server))) {
      out.push({ ...where, severity: "error", message: `${r.domain} ${r.action} ${JSON.stringify(r.pattern)}: control characters such as tabs or newlines aren't allowed in a rule` });
      continue;
    }
    if (r.domain === "shell") {
      const p = r.pattern;
      const stars = [...p.matchAll(/\*/g)].map((m) => m.index!);
      const trailingOnly = stars.length === 1 && p.endsWith(" *");
      if (r.action === "allow" && stars.length && !trailingOnly) {
        // Same warning Claude Code gives for `git * main`.
        const first = stars[0]!;
        const words = p.slice(0, first).trim().split(" ").filter(Boolean);
        if (words.length < 2) {
          out.push({
            ...where,
            severity: "warning",
            message: `shell allow "${p}": the * comes before the subcommand, so it matches far more than it looks (for example "${p.replace("*", "-c core.pager=evil")}"). Put the * after the subcommand.`,
          });
        }
      }
      if (SHELL_OPERATORS.test(p.replace(/\*/g, ""))) {
        out.push({
          ...where,
          severity: "warning",
          message: `shell ${r.action} "${p}" contains a shell operator. Agents split compound commands and match each part on its own, so this rule may never match. Write one rule per command.`,
        });
      }
    }
    if (r.domain === "network" && r.pattern !== "*") {
      const p = r.pattern;
      if (/[/:]/.test(p)) {
        out.push({
          ...where,
          severity: "error",
          message: `network ${r.action} "${p}": write a host name only, without a scheme, port or path`,
        });
      } else if (p.includes("*") && !/^\*\.[^*]+$/.test(p)) {
        out.push({
          ...where,
          severity: "warning",
          message: `network ${r.action} "${p}": only a leading "*." wildcard works everywhere. Claude Code's sandbox ignores other wildcards.`,
        });
      }
    }
    if (r.domain === "mcp") {
      if (r.server!.includes("*")) {
        out.push({
          ...where,
          severity: "error",
          message: `mcp server "${r.server}": name one server; wildcards in server names aren't supported`,
        });
      }
    }
    if (r.action === "allow") {
      // network deny "*" means "every host not allowed", so it doesn't shadow allows.
      const shadow = policy.rules.find(
        (d) => d.action === "deny" && !(d.domain === "network" && d.pattern === "*") && ruleCovers(d, r),
      );
      if (shadow) {
        out.push({
          ...where,
          severity: "warning",
          message:
            `${r.domain} allow "${r.pattern}" never takes effect: deny "${shadow.pattern}" (${shadow.source}) covers it, and deny always wins` +
            (shadow.source.startsWith("polyperm:")
              ? `. To unblock it, add "${shadow.pattern}" under remove.${removeSection(shadow)} in polyperm.yaml`
              : ""),
        });
      }
    }
  }
  const net = policy.rules.filter((r) => r.domain === "network" && r.pattern === "*");
  const allowAll = net.find((r) => r.action === "allow");
  const denyAll = net.find((r) => r.action === "deny");
  if (allowAll && denyAll) {
    out.push({
      severity: "error",
      source: allowAll.source,
      message: `network allow "*" contradicts deny "*" from ${denyAll.source}. Remove one; Polyperm won't guess which you meant.`,
    });
  }
  out.push(...validateClaudeMode(policy));
  return out;
}

/** agents.claude.defaultMode is an escape hatch, but it can't undo `unmatched`. */
function validateClaudeMode(policy: Policy): Diagnostic[] {
  const mode = policy.agents.claude?.defaultMode;
  if (!mode) return [];
  if (policy.unmatched === "deny" && mode !== "dontAsk") {
    return [
      {
        severity: "error",
        message: `agents.claude.defaultMode: ${mode} would let Claude Code run or prompt for actions no rule covers, but unmatched is deny. Use dontAsk, or remove defaultMode.`,
      },
    ];
  }
  if (policy.unmatched === "ask" && mode === "bypassPermissions") {
    return [
      {
        severity: "error",
        message: "agents.claude.defaultMode: bypassPermissions would run actions no rule covers without asking, but unmatched is ask. Set unmatched: allow if that is what you want.",
      },
    ];
  }
  return [];
}

/** Where a rule goes in a `remove` block, e.g. `shell` or `files.write`. */
function removeSection(r: Rule): string {
  return r.domain === "mcp" ? `mcp.${r.server}` : r.domain;
}
