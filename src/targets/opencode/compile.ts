import type { Gap, Level } from "../../gaps/index.js";
import { ACTION_STRENGTH, type Policy, type Rule } from "../../policy/model.js";
import type { Action } from "../../schema/policy.js";
import { exactHostPatterns, hasOperator, mcpKey, pathPatterns, shellPatterns, wideHostPatterns } from "./patterns.js";

/**
 * Polyperm -> OpenCode's `permission` object in opencode.json.
 *
 * Written in OpenCode 1's format, because OpenCode 2 reads it too, while
 * OpenCode 1 refuses to start on OpenCode 2's `permissions` list. The last
 * matching rule wins, so each key lists the default, then allow, ask and deny.
 *
 * Checked against the OpenCode docs and source, and tested with OpenCode
 * 1.19.6 and 2.6.7 on Dec 25, 2026. See docs/agents/opencode.md.
 */

const TARGET = "opencode";

/** Permission keys in the order they're written. Each holds [pattern, action] in match order. */
export type OpenCodePermission = [key: string, rules: [pattern: string, action: Action][]][];

export interface OpenCodeCompileResult {
  permission: OpenCodePermission;
  gaps: Gap[];
  notes: string[];
}

/**
 * Matches MCP and plugin tools, whose names hold a `_`. A plain `*` would do
 * more harm: OpenCode 1 merges the user's own config first, so a `*` written
 * here can land after their `bash` key and undo every rule in it.
 */
const OTHER_TOOLS = "*_*";

function gap(rule: Rule, level: Level, native: string[], reason?: string): Gap {
  const { domain, action, pattern, server, source, why } = rule;
  return {
    target: TARGET,
    rule: { domain, action, pattern, source, ...(server ? { server } : {}), ...(why ? { why } : {}) },
    level,
    native,
    ...(reason ? { reason } : {}),
  };
}

export function compileOpenCode(policy: Policy): OpenCodeCompileResult {
  const keys = new Map<string, Map<string, Action>>();
  const gaps = new Map<Rule, Gap>();
  const base = policy.unmatched;
  let placesNeedGit = false;

  /** Add a rule after the ones already there. Callers go from the weakest action to the strictest. */
  const add = (key: string, pattern: string, action: Action): string => {
    const rules = keys.get(key) ?? new Map<string, Action>();
    rules.delete(pattern);
    rules.set(pattern, action);
    // Keep keys in match order too: MCP keys can overlap each other.
    keys.delete(key);
    keys.set(key, rules);
    return `${key}[${JSON.stringify(pattern)}] = ${JSON.stringify(action)}`;
  };
  /** A bare number as a JSON key would jump ahead of the rules it must beat, so loosen its last digit. */
  const addPath = (key: string, pattern: string, action: Action): string[] => {
    if (!/^\d+$/.test(pattern)) return [add(key, pattern, action)];
    return action === "allow" ? [] : [add(key, `${pattern.slice(0, -1)}?`, action)];
  };

  // ---- Defaults ----------------------------------------------------------
  // OpenCode allows everything by default, so ask and deny are written out.
  const web = webDefaults(policy);
  if (base !== "allow") for (const key of [OTHER_TOOLS, "external_directory", "edit", "bash"]) add(key, "*", base);
  if (web.fetch) add("webfetch", "*", web.fetch);
  if (web.search) add("websearch", "*", web.search);

  // ---- Rules, weakest first ----------------------------------------------
  for (const action of ["allow", "ask", "deny"] as const) {
    for (const r of policy.rules.filter((x) => x.action === action)) {
      switch (r.domain) {
        case "shell":
          gaps.set(r, shell(r));
          break;
        case "files.read":
        case "files.write":
          gaps.set(r, files(r));
          break;
        case "network":
          gaps.set(r, network(r));
          break;
        case "mcp": {
          const native = [add(mcpKey(r.server!, r.pattern), "*", action)];
          gaps.set(r, action === "ask" ? gap(r, "best-effort", native, "OpenCode asks first, but its --auto mode approves every prompt.") : gap(r, "enforced", native));
        }
      }
    }
  }

  function shell(r: Rule): Gap {
    if (hasOperator(r.pattern))
      return gap(r, "not-possible", [], "OpenCode checks each command in a chain or pipe on its own, so a rule with a shell operator never matches. Write one rule per command.");
    if (r.action === "allow" && r.pattern.includes("?"))
      return gap(r, "not-possible", [], "Left out: in OpenCode \"?\" matches any character, so this would allow more commands than it says.");
    const native = shellPatterns(r.pattern, r.action).map((p) => add("bash", p, r.action));
    if (r.action === "allow") return gap(r, "enforced", native);
    const plain = r.pattern.replace(/(:| )\*$/, "").replace(/\*/g, "...");
    const verb = r.action === "deny" ? "match this rule" : "trigger this prompt";
    const slips = `OpenCode checks each command in a chain or pipe, but only as written, so "env ${plain}", "A=1 ${plain}", extra spaces, bash -c "${plain}" or a script file that runs it wouldn't ${verb}.`;
    // Tested on 1.19.6 and 2.6.7: without a "*" at the end, the whole text has to be the same.
    const exact = r.pattern.endsWith("*") ? "" : ` This pattern doesn't end in "*", so a redirect after the command ("${plain} > out") wouldn't ${verb} either. End it with " *" to cover that, and longer commands too.`;
    return gap(r, "best-effort", native, `${slips}${exact} OpenCode has no sandbox to fall back on.`);
  }

  function files(r: Rule): Gap {
    const read = r.domain === "files.read";
    const p = pathPatterns(r.pattern, r.action);
    const native = p.patterns.flatMap((x) => addPath(read ? "read" : "edit", x, r.action));
    if (r.action === "allow") {
      if (p.outside) return gap(r, "best-effort", native, "OpenCode checks the folder first when a path is outside the project, and Polyperm leaves that check on, so it can still ask or refuse.");
      return p.widened ? gap(r, "best-effort", native, 'Also covers subfolders: in OpenCode "*" matches "/" too.') : gap(r, "enforced", native);
    }
    // Tested Jan 1, 2027 on 1.19.6 and 2.6.7.
    const needsGit = p.inPlace ? " The rule names a place in the project, so it needs Git (see Notes)." : "";
    if (needsGit) placesNeedGit = true;
    if (read) {
      // A file you can't read, you can't change. The folder check also covers
      // cat, cp and the like in OpenCode 1.
      if (r.action === "deny") native.push(...p.patterns.flatMap((x) => addPath("edit", x, "deny")));
      native.push(...p.external.map((x) => add("external_directory", x, r.action)));
      return gap(r, "best-effort", native, `Applies to OpenCode's read ${r.action === "deny" ? "and edit tools" : "tool"}. Its grep tool, and shell commands such as cat, can still show the file.${needsGit}`);
    }
    return gap(r, "best-effort", native, `Applies to OpenCode's edit, write and patch tools. A shell command can still change the file.${needsGit}`);
  }

  function network(r: Rule): Gap {
    const shellToo = "Shell commands such as curl can still reach it.";
    const whole = [`webfetch = ${JSON.stringify(web.fetch ?? "allow")}`];
    if (r.pattern === "*") {
      if (r.action === "allow") return web.fetch === "allow" ? gap(r, "enforced", whole) : gap(r, "best-effort", whole, "OpenCode 1 has one webfetch setting for every host, and another rule needs it to ask.");
      if (web.fetch === r.action || web.fetch === "deny")
        return gap(r, "best-effort", whole, "Applies to OpenCode's webfetch and websearch tools. Shell commands such as curl can still reach any host.");
      return gap(r, "prompt-only", whole, `OpenCode 1 has one webfetch setting for every host, so it asks each time instead of refusing the hosts you didn't allow. ${HOSTS_TIP}`);
    }
    if (web.perHost) {
      const loosens = ACTION_STRENGTH[r.action] < ACTION_STRENGTH[web.fetch ?? "allow"];
      if (loosens && r.pattern.includes("*"))
        return gap(r, r.action === "allow" ? "not-possible" : "best-effort", [], `Left out, so webfetch ${web.fetch === "deny" ? "refuses" : "asks for"} these hosts: in OpenCode "*" also matches "/", so the rule would let through a URL such as https://evil.example/x${r.pattern.replace(/^\*/, "")}/.`);
      const native = (loosens || r.action === "allow" ? exactHostPatterns : wideHostPatterns)(r.pattern).map((p) => add("webfetch", p, r.action));
      if (r.action === "allow") return gap(r, "enforced", native);
      return gap(r, "best-effort", native, `Applies to webfetch, which compares the URL as written, so a host in capitals isn't matched. ${shellToo}`);
    }
    if (r.action === "allow") {
      if (web.fetch === "allow") return gap(r, "enforced", whole);
      return web.fetch === "deny"
        ? gap(r, "not-possible", whole, `OpenCode 1 has one webfetch setting for every host, and it is off. ${HOSTS_TIP}`)
        : gap(r, "best-effort", whole, `OpenCode 1 has one webfetch setting for every host, so it still asks. ${HOSTS_TIP}`);
    }
    if (web.fetch === "deny") return gap(r, "best-effort", whole, `webfetch is off for every host. ${shellToo}`);
    if (r.action === "ask") return gap(r, "best-effort", whole, `webfetch asks for every host. ${shellToo}`);
    return gap(r, "prompt-only", whole, `OpenCode 1 has one webfetch setting for every host, so it asks each time instead of refusing this one. ${shellToo} ${HOSTS_TIP}`);
  }

  const has = (key: string, ...actions: Action[]) => [...(keys.get(key)?.values() ?? [])].some((a) => actions.includes(a));
  const notes = [
    "Start OpenCode from the folder that holds opencode.json.",
    ...(placesNeedGit
      ? ['A file rule that names a place in the project, such as "secrets/**", needs Git installed and the project in a Git repository. Without both, OpenCode 1 ignores it, and so does OpenCode 2 when it starts in a subfolder. Rules for a bare name such as ".env", paths outside the project and shell commands still hold.']
      : []),
    "OpenCode's --auto mode approves everything that would ask. Deny rules still hold.",
    "OpenCode 1 merges each person's own ~/.config/opencode/opencode.json into this file. A pattern they also have there keeps its earlier place, so a broader rule here can override it.",
  ];
  if (has("read", "ask", "deny") || has("edit", "ask", "deny"))
    notes.push('In OpenCode 1, answering "Allow always" to one read or edit prompt lifts every rule of that kind, deny rules too, until the session ends. In OpenCode 2, deny rules hold.');
  if (web.perHost && web.fetch) notes.push("webfetch_hosts is on, so OpenCode 1 refuses to start with this file. Everyone needs OpenCode 2.");
  if (has("edit", "allow", "ask"))
    notes.push("OpenCode applies these rules after its own agents' rules, so its plan agent, which normally can't edit, follows the edit rules here instead.");
  if (has("bash", "allow"))
    notes.push('An allowed command can still write a file through a redirect: "git diff > file" matches "git diff *", and OpenCode doesn\'t check the edit rules for it.');

  return {
    permission: [...keys].sort(([a], [b]) => keyRank(a) - keyRank(b)).map(([k, rules]) => [k, [...rules]]),
    gaps: [...policy.rules.map((r) => gaps.get(r)!), unmatchedGap(policy)],
    notes,
  };
}

const HOSTS_TIP = "Set agents.opencode.webfetch_hosts: true once everyone is on OpenCode 2.";

/** The catch-all goes first, so every named key beats it. MCP keys keep the order they were added in. */
function keyRank(key: string): number {
  const i = [OTHER_TOOLS, "read", "edit", "bash", "external_directory", "webfetch", "websearch"].indexOf(key);
  return i === -1 ? 7 : i;
}

/** One action for webfetch and websearch, before any per-host rule. */
function webDefaults(policy: Policy): { fetch?: Action; search?: Action; perHost: boolean } {
  const net = policy.rules.filter((r) => r.domain === "network");
  const perHost = policy.agents.opencode?.webfetch_hosts === true;
  const all = net.filter((r) => r.pattern === "*").map((r) => r.action);
  const some = (...actions: Action[]) => net.some((r) => r.pattern !== "*" && actions.includes(r.action));
  const wanted: Action = all.includes("deny") ? "deny" : all.includes("ask") ? "ask" : all.includes("allow") ? "allow" : policy.unmatched;
  if (!net.length && wanted === "allow") return { perHost };
  let fetch = wanted;
  if (!perHost) {
    // One setting for every host. Ask when hosts differ, but with
    // `unmatched: deny` nobody is there to answer, so stay closed.
    if (wanted === "deny" && all.includes("deny") && policy.unmatched !== "deny" && some("allow", "ask")) fetch = "ask";
    if (wanted === "allow" && some("ask", "deny")) fetch = "ask";
  }
  return { fetch, search: wanted, perHost };
}

function unmatchedGap(policy: Policy): Gap {
  const setting = `unmatched: ${policy.unmatched}`;
  if (policy.unmatched === "allow")
    return { target: TARGET, setting, level: "enforced", native: [], reason: "OpenCode's default. It still asks before reading .env files." };
  const native = [OTHER_TOOLS, "external_directory", "edit", "bash"].map((k) => `${k}["*"] = ${JSON.stringify(policy.unmatched)}`);
  const free = "Reads and searches inside the project, subagents and skills run without asking.";
  return {
    target: TARGET,
    setting,
    level: "best-effort",
    native,
    reason:
      policy.unmatched === "deny"
        ? `Commands, edits, web access, MCP tools and folders outside the project are refused unless a rule allows them. ${free}`
        : `OpenCode asks before commands, edits, web access, MCP tools and folders outside the project. ${free} --auto approves every prompt.`,
  };
}
