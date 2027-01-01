import type { Gap, Level } from "../../gaps/index.js";
import { normaliseShellPattern } from "../../match/index.js";
import { ACTION_STRENGTH, type Policy, type Rule } from "../../policy/model.js";
import type { CodexAgentOptions } from "../../schema/policy.js";
import { ACCESS_STRICTNESS, type CodexPath, type FsAccess, codexPath, isAncestorOrSelf } from "./paths.js";
import { WRAPPER_SHELLS, firstWordAlternatives, shellPrefix } from "./shell.js";

/**
 * Polyperm -> Codex: a Starlark rules file for shell commands and a
 * `[permissions.polyperm]` permission profile for files and network.
 *
 * Checked against the Codex docs and tested with Codex 0.177.4 on
 * Dec 14, 2026. See docs/agents/codex.md for the findings behind each choice.
 */

export const CODEX_RULES_PATH = ".codex/rules/polyperm.rules";
export const CODEX_CONFIG_PATH = ".codex/config.toml";
export const PROFILE_NAME = "polyperm";
const TARGET = "codex";

export type CodexDecision = "allow" | "prompt" | "forbidden";

export interface CodexPrefixRule {
  /** Each position is one word, or a list of alternatives. */
  pattern: (string | string[])[];
  decision: CodexDecision;
  justification?: string;
}

export interface CodexFsEntry extends CodexPath {
  access: FsAccess;
}

export interface CodexNetwork {
  enabled: boolean;
  /** Host -> allow | deny. Written only when the network proxy is on. */
  domains: Record<string, "allow" | "deny">;
  proxy: boolean;
}

export interface CodexMcpServer {
  disabled_tools: string[];
  /** Tool -> approval mode. */
  tools: Record<string, "prompt">;
}

export interface CodexCompileResult {
  rules: CodexPrefixRule[];
  profile: {
    extends: ":workspace" | ":read-only";
    filesystem: CodexFsEntry[];
    glob_scan_max_depth?: number;
    network?: CodexNetwork;
  };
  /** Top-level settings for the head block of config.toml. */
  approvalPolicy?: { granular: { sandbox_approval: false; rules: true; mcp_elicitations: true } };
  mcpServers: Record<string, CodexMcpServer>;
  gaps: Gap[];
  notes: string[];
}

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

function q(s: string): string {
  return JSON.stringify(s);
}

export function renderPattern(pattern: CodexPrefixRule["pattern"]): string {
  return `[${pattern.map((p) => (Array.isArray(p) ? `[${p.map(q).join(", ")}]` : q(p))).join(", ")}]`;
}

function fsNative(e: CodexFsEntry): string {
  const table = e.scope === "workspace" ? `filesystem.":workspace_roots"` : "filesystem";
  return `${table}.${q(e.key)} = "${e.access}"`;
}

export function compileCodex(policy: Policy): CodexCompileResult {
  const opts: CodexAgentOptions = policy.agents.codex ?? {};
  const outside = opts.allow_runs_outside_sandbox === true;
  const escalation = opts.sandbox_escalation !== false;
  const gaps: Gap[] = [];
  const notes: string[] = [];
  const rules: CodexPrefixRule[] = [];

  // How firmly the sandbox holds a file or network rule.
  const sandboxLevel: Level = escalation || outside ? "best-effort" : "enforced";
  const sandboxWays = [
    escalation
      ? "Codex can ask you to rerun a blocked command outside the sandbox, and the rule doesn't apply there. Set agents.codex.sandbox_escalation: false to make it a hard limit."
      : "",
    outside ? "Commands matched by a shell allow rule run outside the sandbox, where the rule doesn't apply." : "",
  ]
    .filter(Boolean)
    .join(" ");
  const sandboxReason = (what: string) => `${what}${sandboxWays ? ` ${sandboxWays}` : ""}`;

  // ---- Shell -------------------------------------------------------------
  const shellRules = policy.rules.filter((r) => r.domain === "shell");
  const notExpressed: Rule[] = [];
  const decisionFor: Record<Rule["action"], CodexDecision> = { allow: "allow", ask: "prompt", deny: "forbidden" };

  for (const r of shellRules.filter((x) => x.action !== "allow")) {
    const prefix = shellPrefix(r.pattern);
    if (!prefix.ok) {
      notExpressed.push(r);
      gaps.push(gap(r, "not-possible", [], `${prefix.reason} The sandbox still limits what the command can touch.`));
      continue;
    }
    if (catchesWrapper(prefix.tokens)) {
      const sh = prefix.tokens[0]!;
      notExpressed.push(r);
      gaps.push(
        gap(r, "not-possible", [],
          `Codex rules match prefixes, so this rule would also catch "${sh} -lc ...", which Codex uses to run every command it can't split. Polyperm leaves it out rather than break Codex. The sandbox still limits what a piped script can reach.`),
      );
      continue;
    }
    const [first, ...rest] = prefix.tokens;
    const alts = firstWordAlternatives(first!);
    const rule: CodexPrefixRule = {
      pattern: [alts.length > 1 ? alts : first!, ...rest],
      decision: decisionFor[r.action],
      ...(r.why ? { justification: r.why } : {}),
    };
    rules.push(rule);
    const text = prefix.tokens.join(" ");
    // Tested on Codex 0.177.4: a line it can't split matches no rule, and its
    // own check for a forced rm asks before running one of those.
    const unsplit = `Codex also checks no shell rule on a line it can't split into plain words: one with a *, ~, $ or {} (such as "${text} $X"), a redirect, A=1 in front, or a loop.`;
    const forcedRm = first === "rm" && rest.some((t) => t === "--force" || /^-[A-Za-z]*f[A-Za-z]*$/.test(t));
    const asksForRm = forcedRm ? " It asks before most of those that force an rm." : "";
    const parts = [
      r.action === "deny"
        ? `Codex compares the command's words from the start, so a reordered or split form (such as "${reorder(prefix.tokens)}") wouldn't match. ${unsplit}${asksForRm} The sandbox still limits what any command can touch.`
        : `Codex compares the command's words from the start, so a reordered form runs without this prompt, inside the sandbox. ${unsplit}${asksForRm}`,
      prefix.widened ? `It also ${r.action === "deny" ? "blocks" : "asks before"} longer commands that start with "${text}", which the Polyperm pattern doesn't cover.` : "",
    ];
    gaps.push(gap(r, "best-effort", [`prefix_rule(pattern=${renderPattern(rule.pattern)}, decision="${rule.decision}")`], parts.filter(Boolean).join(" ")));
  }

  for (const r of shellRules.filter((x) => x.action === "allow")) {
    if (!outside) {
      gaps.push(
        gap(r, "enforced", [],
          "Runs inside the sandbox without asking. Polyperm doesn't write a Codex allow rule, because Codex runs allowed commands outside the sandbox; set agents.codex.allow_runs_outside_sandbox to change that."),
      );
      continue;
    }
    const prefix = shellPrefix(r.pattern);
    // A Codex allow matches every command that starts with its words, so it
    // clashes with any rule Codex can't express whose literal start is
    // compatible with those words. Conservative on purpose.
    const allowText = prefix.ok ? prefix.tokens.join(" ") : "";
    const clash = notExpressed.find((d) => {
      const head = literalHead(d.pattern);
      return head === "" || allowText.startsWith(head) || head.startsWith(allowText);
    });
    if (!prefix.ok || clash) {
      gaps.push(
        gap(r, "not-possible", [],
          clash
            ? `Left out: as a Codex rule it could also run commands matching ${clash.action} "${clash.pattern}" outside the sandbox without asking, and Codex can't express that rule. It runs inside the sandbox instead.`
            : `${prefix.ok ? "" : prefix.reason} It runs inside the sandbox without asking instead.`),
      );
      continue;
    }
    const [first, ...rest] = prefix.tokens;
    const rule: CodexPrefixRule = { pattern: [first!, ...rest], decision: "allow", ...(r.why ? { justification: r.why } : {}) };
    rules.push(rule);
    gaps.push(
      gap(r, "best-effort", [`prefix_rule(pattern=${renderPattern(rule.pattern)}, decision="allow")`],
        `Runs outside the sandbox without asking, so file and network rules don't apply to it.${prefix.widened ? ` It also allows longer commands that start with "${prefix.tokens.join(" ")}".` : ""}`),
    );
  }

  // ---- Files -------------------------------------------------------------
  const fs = new Map<string, CodexFsEntry>();
  const fileGaps: { rule: Rule; entry?: CodexFsEntry; extra?: CodexFsEntry; level: Level; reason?: string }[] = [];
  const put = (path: CodexPath, access: FsAccess): CodexFsEntry => {
    const id = `${path.scope}\u0000${path.key}`;
    const old = fs.get(id);
    if (old && ACCESS_STRICTNESS[old.access] >= ACCESS_STRICTNESS[access]) return old;
    const entry: CodexFsEntry = { scope: path.scope, key: path.key, glob: path.glob, access };
    fs.set(id, entry);
    return entry;
  };
  const base = opts.sandbox === "read-only" ? ":read-only" : ":workspace";
  const GLOB_LATE =
    " Codex expands a deny glob when each command starts, so a matching file that the command creates itself isn't covered.";

  for (const r of policy.rules.filter((x) => x.domain === "files.read" || x.domain === "files.write")) {
    if (/^[A-Za-z]:[\\/]/.test(r.pattern)) {
      // Codex on Linux and macOS refuses the whole profile when it holds a
      // Windows path (tested with Codex 0.177.4), and the policy is shared.
      fileGaps.push({ rule: r, level: "not-possible", reason: "Codex on Linux and macOS rejects the whole permission profile if it contains a Windows drive path, so Polyperm leaves it out. Use a ~/ path if it lives in the home folder." });
      continue;
    }
    const path = codexPath(r.pattern);
    const wantRead = r.domain === "files.read";
    if (r.action === "allow") {
      if (wantRead || base === ":workspace") {
        fileGaps.push({ rule: r, level: "enforced", reason: wantRead ? "Codex's sandbox lets commands read files by default." : "The workspace profile already lets commands write inside the repository." });
        continue;
      }
      const key = path.glob ? path.rootOnly : path.key;
      if (!key) {
        fileGaps.push({ rule: r, level: "not-possible", reason: "Codex only accepts globs for deny rules, so this stays read-only. Use a directory or exact path." });
        continue;
      }
      fileGaps.push({ rule: r, entry: put({ scope: path.scope, key, glob: false }, "write"), level: "enforced", ...(path.glob ? { reason: `Written for "${key}" at the repository root only; Codex can't allow writes by glob.` } : {}) });
      continue;
    }
    // ask and deny
    const access: FsAccess = wantRead ? "deny" : "read";
    const isAsk = r.action === "ask";
    const what = wantRead
      ? "The sandbox stops every command Codex runs from reading this path (and from writing it)."
      : "The sandbox makes this path read-only for every command Codex runs.";
    const askNote = isAsk
      ? escalation
        ? " Codex has no file prompt: it blocks the command, then asks you before running it outside the sandbox."
        : " Codex has no file prompt, and with sandbox_escalation off this is a hard block rather than a question."
      : "";
    if (access === "deny" || !path.glob) {
      const entry = put(path, access);
      // A deny glob that matches a directory doesn't cover what's inside it
      // (tested with Codex 0.177.4), so add the same glob with "/**".
      const inside = path.glob && !path.key.endsWith("/**") ? put({ ...path, key: `${path.key}/**` }, access) : undefined;
      fileGaps.push({ rule: r, entry, ...(inside ? { extra: inside } : {}), level: isAsk ? "best-effort" : sandboxLevel, reason: sandboxReason(`${what}${askNote}${path.glob ? GLOB_LATE : ""}`) });
    } else if (path.rootOnly) {
      const entry = put({ scope: path.scope, key: path.rootOnly, glob: false }, access);
      fileGaps.push({ rule: r, entry, level: "best-effort", reason: sandboxReason(`Written for "${path.rootOnly}" at the repository root only: Codex can make a path read-only, but not by glob, so copies deeper in the tree stay writable.${askNote}`) });
    } else {
      fileGaps.push({ rule: r, level: "not-possible", reason: "Codex can block a glob completely (deny), but can't make a glob read-only, so writes to it aren't limited. Use a directory or exact path, or add it to files.read.deny." });
    }
  }

  // A looser entry inside a stricter one would win in Codex (the more specific
  // path wins), so it must go: deny beats ask beats allow.
  const entries = [...fs.values()];
  const dropped = new Set<CodexFsEntry>();
  for (const e of entries) {
    if (e.glob) continue;
    const stricter = entries.find(
      (f) => f !== e && !f.glob && f.scope === e.scope && ACCESS_STRICTNESS[f.access] > ACCESS_STRICTNESS[e.access] && isAncestorOrSelf(f.key, e.key),
    );
    if (stricter) dropped.add(e);
  }
  for (const g of fileGaps) {
    if (g.entry && dropped.has(g.entry)) {
      if (g.rule.action === "allow") {
        gaps.push(gap(g.rule, "not-possible", [], "Left out: it sits inside a path that a stricter rule limits, and in Codex the more specific path would win."));
      } else {
        gaps.push(gap(g.rule, g.level, [], `Covered by a stricter rule on a parent path. ${g.reason ?? ""}`.trim()));
      }
      continue;
    }
    const native = [g.entry, g.extra]
      .filter((e): e is CodexFsEntry => !!e)
      .map((e) => fs.get(`${e.scope}\u0000${e.key}`)!)
      .map(fsNative);
    gaps.push(gap(g.rule, g.level, native, g.reason));
  }
  const filesystem = entries.filter((e) => !dropped.has(e));

  // ---- Network -----------------------------------------------------------
  const net = policy.rules.filter((r) => r.domain === "network");
  const denyAll = net.some((r) => r.pattern === "*" && r.action === "deny") || policy.unmatched === "deny";
  let network: CodexNetwork | undefined;
  if (net.length || policy.unmatched === "deny") {
    const domains: Record<string, "allow" | "deny"> = {};
    const hostOk = (h: string) => h === "*" || /^(\*\.)?[^*]+$/.test(h);
    for (const r of net) {
      if (r.pattern === "*") continue;
      if (!hostOk(r.pattern)) continue;
      if (r.action === "deny") domains[r.pattern] = "deny";
      else if (r.action === "allow" && domains[r.pattern] !== "deny") domains[r.pattern] = "allow";
    }
    if (!denyAll && policy.unmatched === "allow") domains["*"] = "allow";
    // Codex has no network prompt. An asked host must be blocked so that Codex
    // asks before going outside the sandbox: drop it from the allow list, and
    // deny it outright when a wider allow (such as "*" or "*.github.com") covers it.
    for (const r of net) {
      if (r.action !== "ask" || r.pattern === "*" || !hostOk(r.pattern)) continue;
      if (domains[r.pattern] === "allow") delete domains[r.pattern];
      const covered = Object.entries(domains).some(([h, d]) => d === "allow" && coversHost(h, r.pattern));
      if (covered) domains[r.pattern] = "deny";
    }
    const anyAllow = Object.values(domains).includes("allow");
    network = anyAllow ? { enabled: true, domains, proxy: true } : { enabled: false, domains: {}, proxy: false };
  }
  const PROXY_SCOPE = "The proxy covers commands Codex runs; Codex's hosted web search and MCP tools don't go through it.";
  for (const r of net) {
    const native = network?.proxy
      ? r.pattern === "*"
        ? ["features.network_proxy = true", "network.enabled = true"]
        : network.domains[r.pattern]
          ? [`network.domains.${q(r.pattern)} = "${network.domains[r.pattern]}"`]
          : []
      : ["network.enabled = false"];
    if (r.pattern !== "*" && !/^(\*\.)?[^*]+$/.test(r.pattern)) {
      gaps.push(gap(r, "not-possible", [], `Codex domain rules take an exact host or a leading "*." only.${r.action !== "allow" && network?.proxy && !network.domains["*"] ? " Hosts that aren't allowed are blocked anyway." : ""}`));
      continue;
    }
    if (r.action === "allow") {
      gaps.push(gap(r, network?.proxy ? "enforced" : "not-possible", native, network?.proxy ? undefined : "Network is off for this profile."));
    } else if (r.action === "deny") {
      gaps.push(gap(r, sandboxLevel, native, sandboxReason(r.pattern === "*"
        ? network?.proxy
          ? `With the network proxy on, sandboxed commands reach only the allowed hosts. ${PROXY_SCOPE}`
          : "Network is off for sandboxed commands."
        : network?.proxy
          ? `The network proxy blocks this host for sandboxed commands. ${PROXY_SCOPE}`
          : "Network is off for sandboxed commands.")));
    } else {
      gaps.push(gap(r, "best-effort", native, `Codex has no network prompt: the host stays off the allow list, so the sandbox blocks it${escalation ? " and Codex asks before rerunning the command outside the sandbox" : ", with no way to approve it"}. ${PROXY_SCOPE}`));
    }
  }

  // ---- MCP ---------------------------------------------------------------
  const mcpServers: Record<string, CodexMcpServer> = {};
  const filters = opts.mcp_tool_filters === true;
  for (const r of policy.rules.filter((x) => x.domain === "mcp")) {
    const server = r.server!;
    const exact = !r.pattern.includes("*");
    if (r.action === "allow") {
      gaps.push(gap(r, "best-effort", [], "Codex's own approval setting for this server decides whether it asks first."));
      continue;
    }
    if (!filters) {
      gaps.push(
        gap(r, r.action === "deny" ? "not-possible" : "prompt-only", [],
          "Not written: Codex refuses to start if .codex/config.toml filters an MCP server that has no command or url there, and the server is usually defined in each user's own config. Set agents.codex.mcp_tool_filters: true once every user has it."),
      );
      continue;
    }
    if (!exact) {
      gaps.push(
        gap(r, r.action === "deny" ? "not-possible" : "prompt-only", [],
          "Codex's enabled_tools and disabled_tools take exact tool names, not wildcards. List the tools one by one."),
      );
      continue;
    }
    const s = (mcpServers[server] ??= { disabled_tools: [], tools: {} });
    if (r.action === "deny") {
      if (!s.disabled_tools.includes(r.pattern)) s.disabled_tools.push(r.pattern);
      delete s.tools[r.pattern];
      gaps.push(gap(r, "enforced", [`mcp_servers.${server}.disabled_tools`]));
    } else if (!s.disabled_tools.includes(r.pattern)) {
      s.tools[r.pattern] = "prompt";
      gaps.push(gap(r, "best-effort", [`mcp_servers.${server}.tools.${r.pattern}.approval_mode = "prompt"`], "Uses the tool's approval_mode, which the Codex docs list but don't fully define (verify)."));
    } else {
      gaps.push(gap(r, "enforced", [`mcp_servers.${server}.disabled_tools`], "Denied, which is stricter than ask."));
    }
  }

  gaps.push(unmatchedGap(policy, network));

  notes.push(
    "Codex reads .codex/ only after you trust this project. Until then none of these rules apply, deny rules included.",
    // Tested Jan 1, 2027 on Codex 0.177.4. It looks for .git, and doesn't need Git installed.
    "If the project isn't a Git repository, start Codex from the folder that holds .codex/. Started in a subfolder, it doesn't find .codex/, and none of these rules apply.",
    "If your own ~/.codex/config.toml sets sandbox_mode, or Codex is started with --sandbox, Codex uses that instead of the polyperm profile, and the file and network rules don't apply.",
  );

  return {
    rules,
    profile: {
      extends: base,
      filesystem,
      ...(opts.glob_scan_max_depth ? { glob_scan_max_depth: opts.glob_scan_max_depth } : {}),
      ...(network ? { network } : {}),
    },
    ...(escalation ? {} : { approvalPolicy: { granular: { sandbox_approval: false as const, rules: true as const, mcp_elicitations: true as const } } }),
    mcpServers,
    gaps,
    notes,
  };
}

/** Could Codex host pattern `a` match some host that `b` matches? Conservative. */
function coversHost(a: string, b: string): boolean {
  if (a === "*" || a === b) return true;
  if (a.startsWith("*.")) return b.endsWith(a.slice(1));
  return b.startsWith("*.") && a.endsWith(b.slice(1));
}

/**
 * Would this prefix match Codex's own wrapper, `bash -lc "<script>"`? True for
 * a bare shell and for a shell followed by login or -c flags only.
 */
function catchesWrapper(tokens: string[]): boolean {
  const [first, ...rest] = tokens;
  if (!first || !WRAPPER_SHELLS.has(first.split("/").pop()!)) return false;
  return rest.every((t) => /^-[a-z]*$/.test(t) && /^-[lic]+$/.test(t));
}

/** The words of a shell pattern before its first `*`. */
function literalHead(pattern: string): string {
  const p = normaliseShellPattern(pattern);
  const i = p.indexOf("*");
  return (i === -1 ? p : p.slice(0, i)).trim();
}

/** A short example of the same command written another way. */
function reorder(tokens: string[]): string {
  const [first, ...rest] = tokens;
  const flag = rest.find((t) => /^-[a-zA-Z]{2,}$/.test(t));
  if (flag) {
    const split = flag.slice(1).split("").map((c) => `-${c}`).join(" ");
    return [first, ...rest.map((t) => (t === flag ? split : t))].join(" ");
  }
  return `env ${tokens.join(" ")}`;
}

function unmatchedGap(policy: Policy, network: CodexNetwork | undefined): Gap {
  const setting = `unmatched: ${policy.unmatched}`;
  const base = { target: TARGET, setting };
  switch (policy.unmatched) {
    case "deny":
      return {
        ...base,
        native: network ? [network.proxy ? "network allow list" : "network.enabled = false"] : [],
        level: "best-effort",
        reason:
          "Hosts that aren't allowed are refused, but Codex has no rule for \"refuse every other command\": commands no rule covers run inside the sandbox without asking.",
      };
    case "ask":
      return {
        ...base,
        native: [],
        level: "best-effort",
        reason:
          "Codex runs commands no rule covers inside the sandbox without asking. It asks only when a command needs more than the sandbox allows.",
      };
    case "allow":
      return {
        ...base,
        native: network?.domains["*"] ? ['network.domains."*" = "allow"'] : [],
        level: "enforced",
        reason: "Commands no rule covers run inside the sandbox without asking.",
      };
  }
}

/** Strictest Codex decision for a rule set, as `codex execpolicy check` reports it. */
export const DECISION_STRENGTH: Record<CodexDecision, number> = { allow: 0, prompt: 1, forbidden: 2 };
export { ACTION_STRENGTH };
