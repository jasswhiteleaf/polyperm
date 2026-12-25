/**
 * Claude Code permission rules -> Polyperm rules, for `polyperm import --from claude`.
 *
 * Checked against https://code.claude.com/docs/en/permissions on Dec 16, 2026.
 * A rule is converted only when compiling it back gives Claude Code a rule
 * that is the same or stricter. Anything else is reported, never guessed.
 */
import { stringify } from "yaml";
import { normaliseShellPattern } from "../../match/index.js";
import type { Domain } from "../../policy/model.js";
import type { Action } from "../../schema/policy.js";
import { ClaudeDefaultMode } from "../../schema/policy.js";
import { bashRule, editRule, mcpRule, readRule, webFetchRule } from "./rules.js";

export interface ConvertedRule {
  domain: Domain;
  pattern: string;
  server?: string;
  /** The rule `compile` writes back for it. */
  native: string;
  /** Set when the rule that comes back differs in more than spelling. */
  note?: string;
  /**
   * Set when `native` doesn't cover everything the original rule did, so
   * `compile` must keep the original in the settings file beside it.
   */
  keepNative?: boolean;
}

export type Conversion = { ok: true; rule: ConvertedRule } | { ok: false; reason: string };

const no = (reason: string): Conversion => ({ ok: false, reason });

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;
const EDIT_TOOLS = new Set(["Edit", "Write", "NotebookEdit", "MultiEdit"]);
const READ_TOOLS = new Set(["Read", "Glob", "Grep"]);

/** A Claude Code path pattern as a Polyperm path that compiles back to the same place. */
function polyPath(spec: string): string {
  let p = spec.trim().replace(/\\/g, "/");
  if (p.startsWith("./")) p = p.slice(2);
  return p === "*" ? "**" : p;
}

/** Convert one Claude Code rule from the given list. */
export function fromClaudeRule(native: string, action: Action): Conversion {
  const text = native.trim();
  if (CONTROL.test(text)) return no("It contains a control character, such as a tab or a newline.");

  if (text.startsWith("mcp__")) {
    if (/[()]/.test(text)) return no("Polyperm has no rule for an MCP tool's input parameters.");
    const rest = text.slice("mcp__".length);
    const cut = rest.indexOf("__");
    const server = cut === -1 ? rest : rest.slice(0, cut);
    const tool = cut === -1 ? "*" : rest.slice(cut + 2);
    if (!server || !tool) return no("It doesn't name an MCP server and tool.");
    if (!/^[A-Za-z0-9_-]+$/.test(server) || server === "__proto__") {
      return no("Polyperm rules name one MCP server, without wildcards.");
    }
    return { ok: true, rule: { domain: "mcp", server, pattern: tool, native: mcpRule(server, tool) } };
  }

  const m = /^([A-Za-z]+)(?:\((.*)\))?$/s.exec(text);
  if (!m) return no("Polyperm doesn't recognise this rule.");
  const tool = m[1]!;
  const spec = m[2]?.trim();
  if (spec === "") return no("It has empty brackets.");

  if (tool === "Bash") {
    const pattern = normaliseShellPattern(spec ?? "*");
    return { ok: true, rule: { domain: "shell", pattern, native: bashRule(pattern) } };
  }

  if (EDIT_TOOLS.has(tool) || READ_TOOLS.has(tool)) {
    const read = READ_TOOLS.has(tool);
    const base = read ? "Read" : "Edit";
    const verb = read ? "read" : "edit";
    // Tested on Claude Code 2.1.353 (scripts/verify-claude-code): a bare tool
    // name, or the tool with `*`, switches that one tool off everywhere,
    // outside the project too. Edit(**) and Read(**) cover the project only.
    const whole = spec === undefined || spec === "*";
    let note: string | undefined;
    let keepNative = false;
    if (action === "allow") {
      if (tool !== base) {
        // Claude Code doesn't match Write(path), Glob(path) and the like. As an
        // allow that makes them no-ops, so converting one would add a permission.
        return no(
          whole
            ? `Polyperm has no rule for the ${tool} tool on its own. Use files.${read ? "read" : "write"}.allow to allow every ${verb}.`
            : `Claude Code doesn't match ${tool}(path) rules, so this one does nothing today. Add the path under files.${read ? "read" : "write"}.allow if you want it.`,
        );
      }
      if (whole && !read) {
        // A bare Edit allow lets the Edit tool through but not Write or
        // NotebookEdit. Edit(**) would let all three write in the project.
        return no(
          "In Claude Code a bare Edit allow covers the Edit tool only, not Write. Polyperm's files.write.allow would also allow Write, so add the paths there if you want that.",
        );
      }
      if (whole) note = `A bare ${tool} allow also covers paths outside the project. Polyperm writes ${base}(**), which covers the project.`;
    } else if (whole) {
      // Converting to Edit(**) or Read(**) would stop covering files outside
      // the project, so the rule also stays in the settings file as it is.
      keepNative = true;
      note = `Becomes ${base}(**) for every agent, and stays in the settings file as it is, because ${base}(**) covers the project only and ${text} also covers files outside it.`;
    } else if (tool !== base) {
      note = `Claude Code doesn't match ${tool}(path) rules, so this did nothing. As ${base}(path) it takes effect.`;
    }
    const pattern = polyPath(whole ? "**" : spec!);
    if (/^[A-Za-z]:\//.test(pattern)) return no("Write Windows drive paths as //c/path in Claude Code before importing.");
    const domain: Domain = read ? "files.read" : "files.write";
    const nativeRule = read ? readRule(pattern) : editRule(pattern);
    return {
      ok: true,
      rule: { domain, pattern, native: nativeRule, ...(note ? { note } : {}), ...(keepNative ? { keepNative } : {}) },
    };
  }

  if (tool === "WebFetch") {
    if (spec === undefined) {
      return no("A bare WebFetch rule covers the tool, not hosts, and Polyperm's network rules are per host.");
    }
    if (!spec.startsWith("domain:")) return no("Polyperm reads WebFetch(domain:host) rules only.");
    const host = spec.slice("domain:".length).trim();
    if (!host || /[/:]/.test(host)) return no("Polyperm network rules take a host name only, without a scheme, port or path.");
    if (host === "*" && action !== "allow") {
      return no(
        `In Polyperm, network.${action}: ["*"] means every host that isn't allowed, which isn't what this rule does. Add it by hand if that is what you want.`,
      );
    }
    return { ok: true, rule: { domain: "network", pattern: host, native: webFetchRule(host) } };
  }

  return no(`Polyperm has no rule for the ${tool} tool.`);
}

/**
 * The rule `compile` writes for an existing Claude Code rule, when that rule
 * is the same or stricter. Used so that a rule spelled another way, such as
 * `Bash(ls:*)` for `Bash(ls *)`, doesn't count as removed.
 */
export function equivalentClaudeRule(native: string, action: Action): string | undefined {
  const c = fromClaudeRule(native, action);
  return c.ok && !c.rule.keepNative ? c.rule.native : undefined;
}

export interface SkippedRule {
  action: Action;
  rule: string;
  reason: string;
}

export interface ImportResult {
  /** The text of the new polyperm.yaml. */
  yaml: string;
  /** How many rules were converted. */
  imported: number;
  /** Rules that couldn't be converted. Deny and ask come first. */
  skipped: SkippedRule[];
  /** Converted rules that change in more than spelling. */
  changed: { action: Action; rule: string; note: string }[];
  notes: string[];
}

type Lists = { deny?: string[]; ask?: string[]; allow?: string[] };

function push(lists: Lists, action: Action, pattern: string): void {
  const list = (lists[action] ??= []);
  if (!list.includes(pattern)) list.push(pattern);
}

/** Build a polyperm.yaml from the text of a .claude/settings.json. */
export function importClaude(settingsText: string, path = ".claude/settings.json"): ImportResult {
  let doc: unknown;
  try {
    doc = JSON.parse(settingsText);
  } catch (e) {
    throw new Error(`${path} isn't valid JSON (${(e as Error).message}).`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error(`${path} must hold a JSON object.`);
  const raw = (doc as Record<string, unknown>).permissions;
  const perms = (raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}) as Record<string, unknown>;

  const shell: Lists = {};
  const read: Lists = {};
  const write: Lists = {};
  const network: Lists = {};
  const mcp = new Map<string, Lists>();
  const skipped: SkippedRule[] = [];
  const changed: ImportResult["changed"] = [];
  const notes: string[] = [];
  let imported = 0;

  for (const action of ["deny", "ask", "allow"] as Action[]) {
    const list = perms[action];
    if (list === undefined) continue;
    if (!Array.isArray(list)) throw new Error(`${path}: permissions.${action} must be a list.`);
    for (const entry of list) {
      if (typeof entry !== "string") {
        skipped.push({ action, rule: JSON.stringify(entry), reason: "It isn't a text rule." });
        continue;
      }
      const c = fromClaudeRule(entry, action);
      if (!c.ok) {
        skipped.push({ action, rule: entry, reason: c.reason });
        continue;
      }
      const r = c.rule;
      imported++;
      if (r.note) changed.push({ action, rule: entry, note: r.note });
      if (r.domain === "shell") push(shell, action, r.pattern);
      else if (r.domain === "files.read") push(read, action, r.pattern);
      else if (r.domain === "files.write") push(write, action, r.pattern);
      else if (r.domain === "network") push(network, action, r.pattern);
      else {
        if (!mcp.has(r.server!)) mcp.set(r.server!, {});
        push(mcp.get(r.server!)!, action, r.pattern);
      }
    }
  }

  // Mode and the other permissions keys Polyperm can carry.
  const claude: Record<string, unknown> = {};
  let unmatched: "deny" | "allow" | undefined;
  const mode = perms.defaultMode;
  if (mode !== undefined) {
    if (!ClaudeDefaultMode.safeParse(mode).success) {
      notes.push(`defaultMode ${JSON.stringify(mode)} isn't a mode Polyperm knows, so it was left out. compile keeps it in ${path}.`);
    } else if (mode === "dontAsk") {
      unmatched = "deny";
      notes.push("defaultMode dontAsk became unmatched: deny, which also tells the other agents to refuse anything no rule covers.");
    } else if (mode === "bypassPermissions") {
      unmatched = "allow";
      claude.defaultMode = mode;
      notes.push("defaultMode bypassPermissions became unmatched: allow, which tells every agent to run anything no rule covers without asking. Change it if you didn't mean that.");
    } else {
      claude.defaultMode = mode;
    }
  }
  const dirs = perms.additionalDirectories;
  if (Array.isArray(dirs) && dirs.length && dirs.every((d) => typeof d === "string" && d.trim())) {
    claude.additionalDirectories = dirs;
  }
  for (const key of ["disableBypassPermissionsMode", "disableAutoMode"] as const) {
    if (perms[key] === "disable") claude[key] = "disable";
  }

  // compile denies the whole PowerShell tool when there is a shell deny or
  // ask rule, so a bare PowerShell deny comes back by itself.
  if (shell.deny || shell.ask) {
    const psRules = skipped.filter((s) => /^PowerShell(\(|$)/.test(s.rule));
    const back = psRules.filter((s) => s.action === "deny" && s.rule === "PowerShell");
    imported += back.length;
    for (const s of back) skipped.splice(skipped.indexOf(s), 1);
    if (!back.length) {
      notes.push(
        `compile also turns Claude Code's PowerShell tool off, because shell rules cover its Bash tool only.${psRules.length ? " Your PowerShell rules suggest you use it." : ""} Set agents.claude.allowPowerShell: true to keep it on.`,
      );
    }
  }

  const ordered = (l: Lists): Lists => ({
    ...(l.deny ? { deny: l.deny } : {}),
    ...(l.ask ? { ask: l.ask } : {}),
    ...(l.allow ? { allow: l.allow } : {}),
  });
  const has = (l: Lists) => !!(l.deny || l.ask || l.allow);
  const policy: Record<string, unknown> = { version: 1 };
  if (unmatched) policy.unmatched = unmatched;
  if (has(shell)) policy.shell = ordered(shell);
  if (has(read) || has(write)) {
    policy.files = { ...(has(read) ? { read: ordered(read) } : {}), ...(has(write) ? { write: ordered(write) } : {}) };
  }
  if (has(network)) policy.network = ordered(network);
  if (mcp.size) policy.mcp = Object.fromEntries([...mcp].map(([server, l]) => [server, ordered(l)]));
  if (Object.keys(claude).length) policy.agents = { claude };

  // Restrictions first: a skipped deny or ask is the one that matters.
  skipped.sort((a, b) => Number(a.action === "allow") - Number(b.action === "allow"));

  const header = [
    `# Imported from ${path} by \`polyperm import --from claude\`.`,
    "# Run `polyperm compile` to write every agent's files, and `polyperm explain`",
    "# to see what each agent can enforce.",
  ];
  if (skipped.length) {
    header.push("#", `# Not imported, because Polyperm has no rule for them (they are still in ${path}):`);
    for (const s of skipped) header.push(`#   ${s.action}: ${s.rule.replace(/\s+/g, " ")}`);
  }
  const yaml = `${header.join("\n")}\n${stringify(policy, { lineWidth: 0 })}`;
  return { yaml, imported, skipped, changed, notes };
}
