import type { Gap, Level } from "../../gaps/index.js";
import { globsIntersect } from "../../match/index.js";
import type { Policy, Rule } from "../../policy/model.js";
import type { Action } from "../../schema/policy.js";
import { bashRules, hostKind, isAddress, mcpRule, normaliseHost, pathGlobs, sandboxDeny, sandboxHost, webFetchRule } from "./patterns.js";

/**
 * Polyperm -> Grok Build's terminal tool: `[permission]` rules in
 * .grok/config.toml and a `polyperm` sandbox profile in .grok/sandbox.toml.
 *
 * Checked against the Grok docs and the user guide inside the binary, and
 * tested with Grok Build 1.0.116 on Dec 25, 2026. See docs/agents/grok-build.md
 * for the findings behind each choice.
 */

export const GROK_CONFIG_PATH = ".grok/config.toml";
export const GROK_SANDBOX_PATH = ".grok/sandbox.toml";
export const GROK_PROFILE = "polyperm";
const TARGET = "grok-build";
const START = `\`grok --sandbox ${GROK_PROFILE}\``;

export interface GrokNetwork {
  default: "allow" | "deny";
  allow: string[];
  deny: string[];
}

export interface GrokProfile {
  deny: string[];
  /** Absent when the policy has nothing to say about the network. */
  network?: GrokNetwork;
}

export interface GrokCompileResult {
  permission: Record<Action, string[]>;
  /** Absent when no rule needs the sandbox. */
  profile?: GrokProfile;
  gaps: Gap[];
  notes: string[];
}

export function grokGap(target: string, rule: Rule, level: Level, native: string[], reason?: string): Gap {
  const { domain, action, pattern, server, source, why } = rule;
  return {
    target,
    rule: { domain, action, pattern, source, ...(server ? { server } : {}), ...(why ? { why } : {}) },
    level,
    native,
    ...(reason ? { reason } : {}),
  };
}

export function compileGrok(policy: Policy): GrokCompileResult {
  const permission: Record<Action, string[]> = { deny: [], ask: [], allow: [] };
  const gaps: Gap[] = [];
  const denyPaths: string[] = [];
  const add = (action: Action, rules: string[]) => {
    for (const r of rules) if (!permission[action].includes(r)) permission[action].push(r);
    return rules;
  };
  const push = (r: Rule, level: Level, native: string[], reason?: string) => gaps.push(grokGap(TARGET, r, level, native, reason));

  const network = compileNetwork(policy);

  for (const r of policy.rules) {
    switch (r.domain) {
      case "shell": {
        const native = add(r.action, bashRules(r.pattern));
        if (r.action === "allow") push(r, "enforced", native);
        else push(r, "best-effort", native, shellReason(r));
        break;
      }
      case "files.read": {
        if (r.action === "allow") {
          push(r, "enforced", [], "Grok reads files without asking by default.");
          break;
        }
        const globs = pathGlobs(r.pattern, r.action);
        const native = globs.map((g) => `Read(${g})`);
        if (r.action === "ask") {
          push(r, "best-effort", add("ask", native), `${COMMANDS_THAT_NAME_IT} Always-approve mode skips this question for Grok's own file tools.`);
          break;
        }
        // A file you can't read, you can't change either.
        native.push(...globs.map((g) => `Edit(${g})`));
        add("deny", native);
        const box = sandboxDeny(r.pattern);
        if ("reason" in box) {
          push(r, "best-effort", native, `${COMMANDS_THAT_NAME_IT} ${box.reason}`);
          break;
        }
        for (const e of box.entries) if (!denyPaths.includes(e)) denyPaths.push(e);
        const late = box.entries.some((e) => /[*?]/.test(e)) ? " On Linux, a matching file created later in the session isn't covered." : "";
        push(r, "best-effort", [...native, ...box.entries.map((e) => `sandbox deny ${JSON.stringify(e)}`)],
          `${COMMANDS_THAT_NAME_IT} Start Grok with ${START} to block those at the OS level too.${late}`);
        break;
      }
      case "files.write": {
        const native = add(r.action, pathGlobs(r.pattern, r.action).map((g) => `Edit(${g})`));
        if (r.action === "allow") push(r, "enforced", native);
        else if (r.action === "ask") push(r, "best-effort", native, `${COMMANDS_THAT_NAME_IT} Always-approve mode skips this question for Grok's own file tools.`);
        else push(r, "best-effort", native, `${COMMANDS_THAT_NAME_IT} Grok's sandbox can't make a path inside the repository read-only, so it doesn't close this gap.`);
        break;
      }
      case "network":
        compileHost(r);
        break;
      case "mcp": {
        const native = add(r.action, [mcpRule(r.server!, r.pattern)]);
        if (r.action === "ask") push(r, "best-effort", native, "Always-approve mode skips this question.");
        else push(r, "enforced", native);
        break;
      }
    }
  }

  function compileHost(r: Rule): void {
    const host = normaliseHost(r.pattern);
    const table = network!;
    const inTable = (r.action === "allow" ? table.allow : table.deny).includes(host);
    const boxed = inTable ? [`sandbox network ${r.action === "allow" ? "allow" : "deny"} ${JSON.stringify(host)}`] : [];

    if (host === "*" && r.action !== "allow") {
      // Not a bare WebFetch rule: deny and ask both beat allow in Grok, so it
      // would catch the allowed hosts too.
      push(r, r.action === "deny" ? "best-effort" : "prompt-only", ['sandbox network default "deny"'],
        r.action === "deny"
          ? `${UNLISTED_HOSTS} Shell commands such as curl are limited only when you start Grok with ${START}, which blocks unlisted hosts on Linux; on macOS a program can ignore the limit.`
          : `${UNLISTED_HOSTS} Shell commands such as curl follow the shell rules. With ${START} they can't reach unlisted hosts at all, since a sandbox can't ask.`);
      return;
    }
    const web = webFetchRule(host, r.action);
    if ("reason" in web) {
      push(r, "not-possible", boxed, web.reason);
      return;
    }
    const native = [...add(r.action, [web.rule]), ...boxed];
    if (r.action === "allow") {
      const wider = hostKind(host) === "subdomains" ? `This also allows ${host.slice(2)} itself.` : undefined;
      const noBox = table.default === "deny" && !inTable && host !== "*" ? `Shell commands can't reach it under ${START}: ${isAddress(host) ? "the sandbox refuses IP addresses" : "a deny or ask rule the sandbox can't express might cover it"}.` : undefined;
      const reason = [wider, noBox].filter(Boolean).join(" ");
      push(r, "enforced", native, reason || undefined);
      return;
    }
    const covers = hostKind(host) === "exact" && !isAddress(host) ? " It covers the host's subdomains too." : "";
    push(r, "best-effort", native,
      r.action === "deny"
        ? `Blocks Grok's web fetch.${covers} Shell commands such as curl are blocked only when you start Grok with ${START}; on macOS a program can ignore that limit.`
        : `Asks before Grok's web fetch, except in always-approve mode.${covers} Shell commands such as curl follow the shell rules, and can't reach the host at all with ${START}.`);
  }

  gaps.push(unmatchedGap(policy));

  const profile: GrokProfile | undefined = denyPaths.length || network ? { deny: denyPaths, ...(network ? { network } : {}) } : undefined;
  const notes = [
    "Grok applies .grok/config.toml only after you trust this folder. Until then none of these rules apply, deny rules included.",
    // Tested Jan 1, 2027 on Grok 1.0.116. It looks for .git, and doesn't need Git installed.
    "If the project isn't a Git repository, start Grok from the folder that holds .grok/. Started in a subfolder, it doesn't find .grok/, and none of these rules apply.",
  ];
  if (profile) {
    notes.push(
      `A repository can't switch Grok's sandbox on. Start Grok from the repository root with ${START}; Linux needs bubblewrap installed, and Windows has no sandbox.`,
    );
  }
  if (policy.targets.includes("claude")) {
    notes.push(
      "Grok also reads .claude/settings.json. The deny and ask rules are the same, but Grok takes an exact allow there, such as Bash(git status), to cover longer commands that start with it.",
    );
  }
  return { permission, ...(profile ? { profile } : {}), gaps, notes };
}

const COMMANDS_THAT_NAME_IT =
  "Applies to Grok's file tools and to shell commands that name the file (cat, sed, cp). A script that opens the file itself, or a search such as \"grep -r\" in always-approve mode, isn't stopped.";
const UNLISTED_HOSTS =
  "Grok asks before it fetches a host that isn't allowed, or lets its classifier decide in Auto-review mode, and its web search never asks.";

/** Tested on Grok Build 1.0.116: see the rm-star case in scripts/verify-grok-build. */
function shellReason(r: Rule): string {
  const literal = r.pattern.replace(/ \*$/, "").replace(/\*/g, "...");
  const slips = `eval "${literal}", a script file that runs it, or the same flags in another order`;
  return r.action === "deny"
    ? `Grok checks every command in a chain or pipe, and looks through sudo, env, xargs and bash -c, but it matches text: ${slips} wouldn't match.`
    : `Grok asks even in always-approve mode, but it matches text: ${slips} wouldn't trigger this question.`;
}

/**
 * The sandbox profile's host table. A sandboxed command has nobody to ask, so
 * an asked host is blocked rather than let through.
 */
function compileNetwork(policy: Policy): GrokNetwork | undefined {
  const net = policy.rules.filter((r) => r.domain === "network").map((r) => ({ action: r.action, host: normaliseHost(r.pattern) }));
  if (!net.length && policy.unmatched !== "deny") return undefined;
  const restrictive = net.filter((r) => r.action !== "allow");
  // A rule the table can't hold must not be undone by a wider allow. An
  // address is no problem: Grok's proxy refuses every request to one.
  const unwritable = restrictive.filter((r) => r.host !== "*" && !sandboxHost(r.host) && !isAddress(r.host));
  const open = policy.unmatched === "allow" || net.some((r) => r.action === "allow" && r.host === "*");
  const closed = restrictive.some((r) => r.host === "*") || unwritable.length > 0;
  const uniq = (hosts: string[]) => [...new Set(hosts)];
  return {
    default: open && !closed ? "allow" : "deny",
    allow: uniq(
      net.filter((r) => r.action === "allow" && sandboxHost(r.host)).map((r) => r.host).filter((h) => !unwritable.some((u) => hostsOverlap(h, u.host))),
    ),
    deny: uniq(restrictive.filter((r) => sandboxHost(r.host)).map((r) => r.host)),
  };
}

/** Could one host match both? `*.d` counts as covering `d`, as it does in Grok. */
export function hostsOverlap(a: string, b: string): boolean {
  const forms = (h: string) => (hostKind(h) === "subdomains" ? [h, h.slice(2)] : [h]);
  return forms(a).some((x) => forms(b).some((y) => globsIntersect(x, y)));
}

function unmatchedGap(policy: Policy): Gap {
  const base = { target: TARGET, setting: `unmatched: ${policy.unmatched}`, native: [] };
  switch (policy.unmatched) {
    case "deny":
      return {
        ...base,
        level: "prompt-only",
        reason: "A repository can't set Grok's permission mode in .grok/config.toml, so Grok asks, or its classifier decides. Start it with --permission-mode dontAsk to refuse everything no rule allows.",
      };
    case "ask":
      return {
        ...base,
        level: "best-effort",
        reason: "Grok asks in Ask mode, but its terminal starts in Auto-review mode, where a classifier approves what it judges safe. Read-only commands never ask.",
      };
    case "allow":
      return {
        ...base,
        level: "best-effort",
        reason: "Stricter than you asked for: Grok still asks, or lets its classifier decide, unless you pick always-approve mode.",
      };
  }
}
