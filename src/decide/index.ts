import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { posix, resolve } from "node:path";
import { parse as parseJsonc } from "jsonc-parser";
import type { CompileResult } from "../compile.js";
import { AGENT_NAMES, LEVEL_TEXT, wrap } from "../explain/index.js";
import type { Gap, Level } from "../gaps/index.js";
import { type Policy, type Rule, ruleMatches } from "../policy/model.js";
import type { Action } from "../schema/policy.js";
import { CLAUDE_SETTINGS_PATH, type ClaudePermissions } from "../targets/claude/compile.js";
import { compileCodex } from "../targets/codex/compile.js";
import { compileGrok } from "../targets/grok/compile.js";
import { compileWindow, WINDOW_TARGET } from "../targets/grok/window.js";
import { type Decision, type Probe, claudeDecide } from "./claude.js";
import { codexFsDecision, codexFsEntry, codexHostReachable, codexMcpDecision, codexShellDecision, probePath } from "./codex.js";
import { grokDecide, windowRuns } from "./grok.js";
import { type OpenCodeAction, type OpenCodeConfig, decide as openCodeDecide, resource as openCodeResource } from "./opencode.js";
import { type Location, locate, pathRuleMatches } from "./paths.js";
import { CLAUDE_STRIPS, type ShellReading, bareWords, codexForcedRm, plainWords, readCommand, seenThrough, unwrap } from "./shell.js";

/**
 * `polyperm test`: what each agent would decide for one command, file, host
 * or MCP tool. It runs the rules Polyperm writes through the same models of
 * the agents that the tests check against the real ones.
 *
 * One rule above all: when the policy says deny or ask, nothing here may look
 * like a pass. An agent that would let it through is marked as looser than
 * the policy, and anything that can't be worked out is "depends", not "runs".
 */

export type TestKind = "command" | "file" | "host" | "mcp";
export const TEST_KINDS: TestKind[] = ["command", "file", "host", "mcp"];

/**
 * - allow: goes ahead without asking.
 * - sandbox: goes ahead without asking, inside the agent's sandbox.
 * - depends: the person's mode or the agent's own judgement decides.
 * - ask, deny: as in the policy.
 */
export type Outcome = "allow" | "sandbox" | "depends" | "ask" | "deny";
const STRENGTH: Record<Outcome, number> = { allow: 0, sandbox: 0, depends: 0, ask: 1, deny: 2 };

export interface AgentAnswer {
  target: string;
  name: string;
  outcome: Outcome;
  /** How firmly the agent holds the rule that decided, when the policy has one. */
  level?: Level;
  /** The agent is less strict here than the policy asks for. */
  looser: boolean;
  reason?: string;
}

export interface TestAnswer {
  /** "shell", "files.read" and so on: a file is tested once for reading and once for writing. */
  domain: Rule["domain"];
  value: string;
  policy: { action: Action; rule?: Pick<Rule, "domain" | "action" | "pattern" | "server" | "source" | "why"> };
  agents: AgentAnswer[];
}

export interface TestResult {
  input: string;
  kind: TestKind;
  /** True when the kind was worked out from the text rather than given. */
  guessed: boolean;
  answers: TestAnswer[];
  notes: string[];
}

export interface TestOptions {
  kind?: TestKind;
  /** Only this agent. */
  agent?: string;
  root: string;
  cwd?: string;
  home?: string;
}

/**
 * What a bare argument means. A word that could be a file or a host is both,
 * so neither answer can be mistaken for the other.
 */
export function guessKinds(input: string): TestKind[] {
  const text = input.trim();
  if (/^https?:\/\/\S+$/i.test(text)) return ["host"];
  if (/\s/.test(text)) return ["command"];
  if (/^[^\s:/\\]+:[^\s:/\\]+$/.test(text) && !/:\d+$/.test(text)) return ["mcp"];
  if (/^\*\.|^localhost$|^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return ["host"];
  if (/[/\\]/.test(text) || /^[.~]/.test(text)) return ["file"];
  if (/^[\w-]+(\.[\w-]+)*\.[a-z]{2,}$/i.test(text)) return ["file", "host"];
  return ["command"];
}

export function testInput(result: CompileResult, input: string, opts: TestOptions): TestResult[] {
  const text = input.trim();
  if (!text) throw new Error("Nothing to test. Give a command, a file, a host or a server:tool.");
  let kinds = opts.kind ? [opts.kind] : guessKinds(text);
  // README.md could be a host in Moldova, but not when the file is right there.
  if (kinds.length > 1 && existsSync(resolve(opts.cwd ?? process.cwd(), text))) kinds = ["file"];
  return kinds.map((kind) => {
    const notes: string[] = [];
    const answers = answersFor(result, kind, text, opts, notes);
    return { input: text, kind, guessed: !opts.kind, answers, notes };
  });
}

function answersFor(result: CompileResult, kind: TestKind, text: string, opts: TestOptions, notes: string[]): TestAnswer[] {
  const { policy } = result;
  const ctx = context(result, opts);
  switch (kind) {
    case "command":
      return [shellAnswer(ctx, text, notes)];
    case "file": {
      const loc = locate(text, opts.root, opts.cwd, opts.home);
      if (loc.linksTo) notes.push(`This is a link, or behind one. It leads to ${loc.linksTo}, so test that path too: agents may check either one.`);
      return (["files.read", "files.write"] as const).map((domain) => fileAnswer(ctx, domain, text, loc));
    }
    case "host": {
      const host = hostOf(text);
      if (policy.rules.some((r) => r.domain === "shell")) notes.push(`This is about the agents' own web tools and sandboxes. A command such as "curl https://${host}" also has to pass the shell rules, so test that too.`);
      return [hostAnswer(ctx, host)];
    }
    case "mcp": {
      const cut = text.indexOf(":");
      if (cut < 1 || cut === text.length - 1) throw new Error(`"${text}": write an MCP tool as server:tool, such as github:get_issue.`);
      return [mcpAnswer(ctx, text.slice(0, cut), text.slice(cut + 1))];
    }
  }
}

function hostOf(text: string): string {
  if (!/^[a-z]+:\/\//i.test(text)) {
    if (/[\s/:]/.test(text)) throw new Error(`"${text}" isn't a host name. Write one such as api.github.com, or a full URL.`);
    return text.toLowerCase().replace(/\.$/, "");
  }
  try {
    return new URL(text).hostname.replace(/\.$/, "");
  } catch {
    throw new Error(`"${text}" isn't a URL Polyperm can read.`);
  }
}

// ---- The policy's own answer ----------------------------------------------

interface Context {
  policy: Policy;
  targets: string[];
  claude?: { permissions: ClaudePermissions; mode: string };
  /** The `permission` block of the merged OpenCode config. */
  openCode: OpenCodeConfig;
  gapFor: (target: string, rule?: Rule) => Gap | undefined;
  root: string;
  home: string;
}

function context(result: CompileResult, opts: TestOptions): Context {
  const { policy } = result;
  // The merged file, not just the compiled rules: it can hold deny and ask
  // rules that polyperm.yaml can't express and compile keeps.
  const file = result.files.find((f) => f.path === CLAUDE_SETTINGS_PATH);
  const permissions = file && (JSON.parse(file.text) as { permissions: ClaudePermissions }).permissions;
  const openCode = result.files.find((f) => f.target === "opencode");
  const wanted = opts.agent;
  return {
    policy,
    root: resolve(opts.root).replace(/\\/g, "/"),
    home: (opts.home ?? homedir()).replace(/\\/g, "/"),
    openCode: (openCode && (parseJsonc(openCode.text, [], { allowTrailingComma: true }) as { permission?: OpenCodeConfig }).permission) || {},
    targets: result.byTarget.map((t) => t.target).filter((t) => !wanted || t === wanted || (t === WINDOW_TARGET && wanted === "grok-build")),
    ...(permissions ? { claude: { permissions, mode: permissions.defaultMode ?? "default" } } : {}),
    gapFor: (target, rule) => {
      const gaps = result.byTarget.find((t) => t.target === target)?.gaps ?? [];
      if (!rule) return gaps.find((g) => !g.rule);
      return gaps.find((g) => g.rule && g.rule.domain === rule.domain && g.rule.action === rule.action && g.rule.pattern === rule.pattern && (g.rule.server ?? "") === (rule.server ?? ""));
    },
  };
}

/** The strictest rule that `hits` picks. `*` under network deny or ask means "every host not allowed", so it comes last. */
function strictest(rules: Rule[], hits: (r: Rule) => boolean): Rule | undefined {
  const found = rules.filter(hits);
  const catchAll = (r: Rule) => r.domain === "network" && r.pattern === "*" && r.action !== "allow";
  for (const group of [found.filter((r) => !catchAll(r)), found.filter(catchAll)]) {
    for (const action of ["deny", "ask", "allow"] as const) {
      const hit = group.find((r) => r.action === action);
      if (hit) return hit;
    }
  }
  return undefined;
}

type Verdict = { outcome: Outcome; reason?: string };

function answer(ctx: Context, domain: Rule["domain"], value: string, rule: Rule | undefined, verdicts: (target: string) => Verdict): TestAnswer {
  const action = rule?.action ?? ctx.policy.unmatched;
  const agents = ctx.targets.map((target): AgentAnswer => {
    let { outcome, reason: own } = verdicts(target);
    if (target === "claude" && outcome === "ask" && ctx.claude!.mode === "dontAsk") {
      outcome = "deny";
      own = "dontAsk mode refuses what would otherwise prompt. Anyone can switch modes during a session.";
    }
    const gap = ctx.gapFor(target, rule);
    const looser = STRENGTH[outcome] < STRENGTH[action];
    const reason = own ?? (looser || outcome === "depends" ? gap?.reason : undefined);
    return {
      target,
      name: AGENT_NAMES[target] ?? target,
      outcome,
      ...(rule && gap ? { level: gap.level } : {}),
      looser,
      ...(reason ? { reason } : {}),
    };
  });
  const shown = rule && {
    domain: rule.domain,
    action: rule.action,
    pattern: rule.pattern,
    ...(rule.server ? { server: rule.server } : {}),
    source: rule.source,
    ...(rule.why ? { why: rule.why } : {}),
  };
  return { domain, value, policy: { action, ...(shown ? { rule: shown } : {}) }, agents };
}

const WINDOW_MODE = "The Agents Window has no deny or ask rules. Each person's run mode decides.";

// ---- Commands --------------------------------------------------------------

/** Commands Claude Code's docs list as running without a prompt (Dec 25, 2026). */
const CLAUDE_READ_ONLY = /^(?:ls|cat|echo|pwd|head|tail|grep|find|wc|which|diff|stat|du|cd|git (?:status|log|diff|show))(?:\s|$)/;

function shellAnswer(ctx: Context, text: string, notes: string[]): TestAnswer {
  const cmd = readCommand(text);
  const all = [...cmd.parts, ...cmd.nested];
  const rules = ctx.policy.rules.filter((r) => r.domain === "shell");
  const covers = (r: Rule, c: string) => ruleMatches(r, c) || ruleMatches(r, bareWords(c));
  const limit = strictest(rules, (r) => r.action !== "allow" && all.some((c) => covers(r, c)));
  // An allow has to cover every command on the line.
  const allows = all.map((c) => rules.find((r) => r.action === "allow" && covers(r, c)));
  // With `unmatched: deny`, a command no rule covers is stricter than an ask on its neighbour.
  const stray = ctx.policy.unmatched === "deny" && limit?.action === "ask" && all.some((c) => !rules.some((r) => covers(r, c)));
  const rule = stray ? undefined : (limit ?? (all.length && allows.every(Boolean) ? allows[0] : undefined));
  const touched = touches(ctx, text);
  if (touched) notes.push(touched);

  return answer(ctx, "shell", text, rule, (target) => {
    const v = shellVerdict(ctx, target, cmd, rule);
    if (STRENGTH[v.outcome] > 0 || !touched) return v;
    // The command names something the file or network rules limit. Never call that a pass.
    return { outcome: v.outcome === "sandbox" ? "sandbox" : "depends", reason: ["See the note below.", v.outcome === "allow" ? undefined : v.reason].filter(Boolean).join(" ") };
  });
}

/** A file or host named in the command that another section denies or asks about. */
function touches(ctx: Context, text: string): string | undefined {
  for (const word of plainWords(text)) {
    for (const w of [word, word.replace(/^[^=]*=/, ""), word.replace(/^[<>&\d]+/, "")]) {
      if (/^https?:\/\/[^/]/i.test(w)) {
        let host: string;
        try {
          host = hostOf(w);
        } catch {
          continue;
        }
        const hit = strictest(ctx.policy.rules, (r) => r.domain === "network" && ruleMatches(r, host));
        if (hit && hit.action !== "allow") return `The command names ${host}, which your network rules ${hit.action} ("${hit.pattern}"). Shell rules alone don't settle that: test the host too.`;
        continue;
      }
      if (!w || w.startsWith("-") || w.includes("://")) continue;
      const { spellings } = locate(w, ctx.root, ctx.root);
      const hit = strictest(ctx.policy.rules, (r) => r.domain.startsWith("files.") && r.action !== "allow" && spellings.some((s) => pathRuleMatches(r.pattern, s)));
      if (hit) return `The command names ${w}, which your files.${hit.domain.slice(6)} rules ${hit.action} ("${hit.pattern}"). Shell rules alone don't settle that: test the file too.`;
    }
  }
  return undefined;
}

const UNREADABLE = "This line has a redirect, a substitution or control flow, which each agent reads in its own way.";

function shellVerdict(ctx: Context, target: string, cmd: ShellReading, rule: Rule | undefined): Verdict {
  const all = [...cmd.parts, ...cmd.nested];
  const probe = (value: string): Probe => ({ domain: "shell", value });
  /** Deny if any command is denied under any name the agent sees, then ask, then allow if every command is allowed. */
  const combine = (limits: (c: string) => Decision[], allowed: (c: string) => boolean): Decision => {
    const seen = all.flatMap(limits);
    if (seen.includes("deny")) return "deny";
    if (seen.includes("ask")) return "ask";
    return all.length && all.every(allowed) ? "allow" : "unmatched";
  };

  if (target === "claude") {
    const { permissions, mode } = ctx.claude!;
    const d = combine(
      (c) => seenThrough(c).map((x) => claudeDecide(permissions, probe(x))),
      (c) => unwrap(c, CLAUDE_STRIPS).some((x) => claudeDecide(permissions, probe(x)) === "allow") || (cmd.plain && CLAUDE_READ_ONLY.test(c)),
    );
    if (d === "deny" || d === "ask") {
      const direct = all.some((c) => claudeDecide(permissions, probe(c)) === d);
      return { outcome: d, ...(direct ? {} : { reason: "Claude Code was seen to check the command inside a wrapper, a full path or bash -c, but its docs don't promise it." }) };
    }
    if (d === "allow") return cmd.plain ? { outcome: "allow", ...(rule ? {} : { reason: "Claude Code runs its built-in read-only commands, and any you allow, without asking." }) } : { outcome: "depends", reason: UNREADABLE };
    return claudeDefault(mode, "shell");
  }

  if (target === "codex") {
    const codex = compileCodex(ctx.policy);
    const asksForRm = "Codex asks before any rm with a force flag. Saying yes runs it.";
    if (!cmd.codexSplits) {
      const unsplit = "Codex can't split this line, because of a character such as *, ~, $ or >, so it matches no shell rule.";
      return all.some(codexForcedRm) ? { outcome: "ask", reason: `${unsplit} ${asksForRm}` } : { outcome: "sandbox", reason: `${unsplit} It runs inside the sandbox.` };
    }
    const decisions = cmd.parts.map((c) => codexShellDecision(codex.rules, c));
    if (decisions.includes("forbidden")) return { outcome: "deny" };
    if (decisions.includes("prompt")) return { outcome: "ask" };
    if (cmd.parts.some((c, i) => decisions[i] === "sandboxed" && codexForcedRm(c))) return { outcome: "ask", reason: asksForRm };
    if (decisions.length && decisions.every((x) => x === "allow")) return { outcome: "allow", reason: "Runs outside the sandbox, because allow_runs_outside_sandbox is on." };
    return { outcome: "sandbox" };
  }

  if (target === "grok-build") {
    const grok = compileGrok(ctx.policy);
    const d = combine(
      (c) => seenThrough(c).map((x) => grokDecide(grok, { tool: "Bash", value: x })),
      (c) => grokDecide(grok, { tool: "Bash", value: c }) === "allow",
    );
    if (d === "allow" && !cmd.plain) return { outcome: "depends", reason: UNREADABLE };
    return d === "unmatched" ? grokDefault(ctx) : { outcome: d };
  }

  if (target === "opencode") {
    // Tested on 1.19.6 and 2.6.7: it checks each command in a chain and inside
    // $(...), but as typed. A wrapper, quotes or a redirect gets past an exact rule.
    const seen = all.map((c) => openCodeDecide(ctx.openCode, "bash", c));
    const d = seen.includes("deny") ? "deny" : seen.includes("ask") || !seen.length ? "ask" : "allow";
    return d === "allow" && !cmd.plain ? { outcome: "depends", reason: UNREADABLE } : { outcome: d };
  }

  // The Agents Window's docs don't say how it treats chains, so only a single plain command counts.
  const win = compileWindow(ctx.policy);
  if (cmd.plain && cmd.parts.length === 1 && windowRuns(win, { command: cmd.parts[0]! })) return { outcome: "allow" };
  if (cmd.parts.some((c) => windowRuns(win, { command: c }))) return { outcome: "depends", reason: "Part of this line is on the allowlist. Grok's docs don't say how the Agents Window treats chains, so it may run the whole line." };
  return { outcome: "depends", reason: WINDOW_MODE };
}

/** What Claude Code does when no rule matches, by permission mode. */
function claudeDefault(mode: string, what: "shell" | "read" | "write" | "other", inside = true): Verdict {
  if (what === "read" && inside) return { outcome: "allow", reason: "Claude Code reads files in the project without asking, unless a rule says otherwise." };
  switch (mode) {
    case "bypassPermissions":
      return { outcome: "allow", reason: "defaultMode: bypassPermissions skips every prompt." };
    case "dontAsk":
      return { outcome: "deny", reason: "No rule allows it, and dontAsk mode refuses what isn't allowed. Anyone can switch modes during a session." };
    case "auto":
      return { outcome: "depends", reason: "defaultMode: auto lets a classifier decide." };
    case "plan":
      return { outcome: "depends", reason: "defaultMode: plan holds changes back until the plan is approved." };
    case "acceptEdits":
      if (what === "write" && inside) return { outcome: "allow", reason: "defaultMode: acceptEdits approves edits in the project." };
      if (what === "shell") return { outcome: "depends", reason: "defaultMode: acceptEdits runs simple file commands in the project without asking, and asks for the rest." };
  }
  return { outcome: "ask" };
}

/** What Grok does when no rule matches. A repository can't set its mode. */
function grokDefault(ctx: Context): Verdict {
  const reason = ctx.gapFor("grok-build")?.reason;
  return { outcome: "depends", reason: `No Grok rule matches.${reason ? ` ${reason}` : ""}` };
}

// ---- Files -----------------------------------------------------------------

/** One decision from the ones each spelling of a path gets: any limit counts, and one allow is enough. */
function merge(decisions: Decision[]): Decision {
  return (["deny", "ask", "allow"] as const).find((d) => decisions.includes(d)) ?? "unmatched";
}

/** Codex blocks in the sandbox, and by default offers to rerun outside it. */
function codexBlocked(ctx: Context, action: Action | undefined): Verdict {
  if (action === "deny" || ctx.policy.agents.codex?.sandbox_escalation === false) return { outcome: "deny" };
  return { outcome: "ask", reason: "The sandbox blocks it, then Codex asks before running the command again outside the sandbox." };
}

function fileAnswer(ctx: Context, domain: "files.read" | "files.write", text: string, loc: Location): TestAnswer {
  const { spellings } = loc;
  const read = domain === "files.read";
  const covers = (r: Rule) => spellings.some((s) => pathRuleMatches(r.pattern, s));
  const own = strictest(ctx.policy.rules, (r) => r.domain === domain && covers(r));
  // A file nobody may read is one nobody may change.
  const unreadable = read || own?.action === "deny" ? undefined : ctx.policy.rules.find((r) => r.domain === "files.read" && r.action === "deny" && covers(r));
  const rule = unreadable ?? own;

  return answer(ctx, domain, text, rule, (target) => {
    if (target === "claude") {
      const { permissions, mode } = ctx.claude!;
      const by = (d: Rule["domain"]) => merge(spellings.map((value) => claudeDecide(permissions, { domain: d, value })));
      // Tested: a Read deny blocks writes to the same path.
      const d = !read && by("files.read") === "deny" ? "deny" : by(domain);
      return d === "unmatched" ? claudeDefault(mode, read ? "read" : "write", loc.inside) : { outcome: d };
    }
    if (target === "codex") {
      const codex = compileCodex(ctx.policy);
      const paths = spellings.map(probePath);
      const entries = paths.flatMap((p) => codexFsEntry(codex, p) ?? []);
      const access = (["deny", "read", "write"] as const).find((a) => entries.includes(a)) ?? codexFsDecision(codex, paths[0]!);
      if (access === "deny" || (!read && access === "read")) return codexBlocked(ctx, rule?.action);
      return { outcome: "allow" };
    }
    if (target === "grok-build") {
      const grok = compileGrok(ctx.policy);
      const names = [loc.absolute, ...spellings.filter((s) => s.startsWith("~/"))];
      const d = merge(names.map((value) => grokDecide(grok, { tool: read ? "Read" : "Edit", value }, ctx.root)));
      if (d === "unmatched" && read) return { outcome: "allow", reason: "Grok reads files without asking, unless a rule says otherwise." };
      return d === "unmatched" ? grokDefault(ctx) : { outcome: d };
    }
    if (target === "opencode") return openCodeFile(ctx, read, loc);
    return { outcome: "depends", reason: "The Agents Window has no file rules." };
  });
}

/** OpenCode 1 and 2 name the same file differently, so answer with the looser of the two. */
function openCodeFile(ctx: Context, read: boolean, loc: Location): Verdict {
  const strength: Record<OpenCodeAction, number> = { allow: 0, ask: 1, deny: 2 };
  const answers = (["v1", "v2"] as const).map((version) => {
    const value = openCodeResource(/^[A-Za-z]:/.test(loc.absolute) && !loc.inside ? loc.absolute : loc.spellings[0]!, version, ctx.root, ctx.home);
    const own = openCodeDecide(ctx.openCode, read ? "read" : "edit", value, ctx.home);
    if (loc.inside) return own;
    // It checks the folder first when a file is outside the project, and asks by default.
    const folder = openCodeDecide({ external_directory: "ask", ...ctx.openCode }, "external_directory", `${posix.dirname(loc.absolute)}/*`, ctx.home);
    return strength[folder] > strength[own] ? folder : own;
  });
  const [v1, v2] = answers as [OpenCodeAction, OpenCodeAction];
  if (v1 === v2) return { outcome: v1 };
  const say = { allow: "runs it", ask: "asks", deny: "blocks it" };
  return { outcome: strength[v1] < strength[v2] ? v1 : v2, reason: `OpenCode 1 ${say[v1]} and OpenCode 2 ${say[v2]}.` };
}

// ---- Hosts and MCP tools ---------------------------------------------------

function hostAnswer(ctx: Context, host: string): TestAnswer {
  const rule = strictest(ctx.policy.rules, (r) => r.domain === "network" && ruleMatches(r, host));
  return answer(ctx, "network", host, rule, (target) => {
    if (target === "claude") {
      const { permissions, mode } = ctx.claude!;
      const d = claudeDecide(permissions, { domain: "network", value: host });
      if (d !== "unmatched") return { outcome: d };
      const v = claudeDefault(mode, "other");
      // Say why a deny on "*" is only a prompt here.
      return v.outcome === "ask" && rule?.action === "deny" ? { outcome: "ask" } : v;
    }
    if (target === "codex") return codexHostReachable(compileCodex(ctx.policy), host) ? { outcome: "allow" } : codexBlocked(ctx, rule?.action);
    if (target === "grok-build") {
      const d = grokDecide(compileGrok(ctx.policy), { tool: "WebFetch", value: host });
      if (d !== "unmatched") return { outcome: d };
      return rule ? { outcome: "depends" } : grokDefault(ctx);
    }
    if (target === "opencode") return { outcome: openCodeDecide(ctx.openCode, "webfetch", `https://${host}/x`) };
    return { outcome: "depends", reason: "The Agents Window has no host rules." };
  });
}

function mcpAnswer(ctx: Context, server: string, tool: string): TestAnswer {
  const rule = strictest(ctx.policy.rules, (r) => r.domain === "mcp" && r.server === server && ruleMatches(r, tool));
  return answer(ctx, "mcp", `${server}:${tool}`, rule, (target) => {
    if (target === "claude") {
      const { permissions, mode } = ctx.claude!;
      const d = claudeDecide(permissions, { domain: "mcp", server, value: tool });
      return d === "unmatched" ? claudeDefault(mode, "other") : { outcome: d };
    }
    if (target === "codex") {
      const d = codexMcpDecision(compileCodex(ctx.policy), server, tool);
      if (d === "default") return { outcome: "depends", ...(rule ? {} : { reason: "Codex's own approval setting for this server decides." }) };
      return { outcome: d === "deny" ? "deny" : "ask" };
    }
    if (target === "grok-build") {
      const d = grokDecide(compileGrok(ctx.policy), { tool: "MCPTool", value: `${server}__${tool}` });
      return d === "unmatched" ? grokDefault(ctx) : { outcome: d };
    }
    if (target === "opencode") return { outcome: openCodeDecide(ctx.openCode, `${server}_${tool}`.replace(/[^A-Za-z0-9_-]/g, "_"), "*") };
    return windowRuns(compileWindow(ctx.policy), { server, tool }) ? { outcome: "allow" } : { outcome: "depends", reason: WINDOW_MODE };
  });
}

// ---- Output ----------------------------------------------------------------

const OUTCOME_TEXT: Record<Outcome, string> = {
  allow: "runs",
  sandbox: "runs in sandbox",
  depends: "depends",
  ask: "asks",
  deny: "blocked",
};
const KIND_TEXT: Record<TestKind, string> = { command: "command", file: "file", host: "host", mcp: "MCP tool" };
const DOMAIN_TEXT: Record<Rule["domain"], string> = { shell: "Run", "files.read": "Read", "files.write": "Write", network: "Reach", mcp: "Call" };

export function testText(results: TestResult[], width = 88): string {
  const out: string[] = [];
  for (const r of results) {
    if (out.length) out.push("");
    const other = r.guessed ? TEST_KINDS.filter((k) => !results.some((x) => x.kind === k)) : [];
    out.push(`polyperm test, as a ${KIND_TEXT[r.kind]}${other.length ? ` (--as ${other.join(", ")} reads it differently)` : ""}: ${r.input}`);
    for (const a of r.answers) {
      const names = Math.max("Your policy".length, ...a.agents.map((x) => x.name.length)) + 2;
      const verb = r.answers.length > 1 ? `${DOMAIN_TEXT[a.domain]}` : undefined;
      out.push("", ...(verb ? [verb] : []));
      const p = a.policy.rule;
      const why = p ? `${p.action} ${p.domain}${p.server ? ` ${p.server}` : ""} "${p.pattern}" from ${p.source}${p.why ? ` (${p.why})` : ""}` : `no rule matches, and unmatched is ${a.policy.action}`;
      out.push(...row("Your policy", a.policy.action, why, names, width));
      for (const x of a.agents) {
        const level = x.level && x.level !== "enforced" && !x.looser && STRENGTH[x.outcome] > 0 ? LEVEL_TEXT[x.level] : "";
        // With no rule and `unmatched: ask`, each agent's own default is what the policy asks for.
        const warn = x.looser && (p || a.policy.action === "deny");
        const text = [warn ? "LOOSER than your policy." : "", x.reason ?? level].filter(Boolean).join(" ");
        out.push(...row(x.name, OUTCOME_TEXT[x.outcome], text, names, width));
      }
    }
    for (const n of r.notes) out.push("", ...wrap(`Note: ${n}`, width, 0));
  }
  out.push(
    "",
    ...wrap(
      "This is worked out from the rules Polyperm writes, once you trust the folder. It doesn't run anything or ask the agents, and your own agent settings can change it. `polyperm explain` says how each rule can be sidestepped.",
      width,
      0,
    ),
  );
  return `${out.join("\n")}\n`;
}

function row(name: string, outcome: string, text: string, names: number, width: number): string[] {
  const head = `  ${name.padEnd(names)}${outcome.padEnd(17)}`;
  const body = wrap(text, width, head.length);
  return [`${head}${body[0] ?? ""}`.trimEnd(), ...body.slice(1).map((l) => " ".repeat(head.length) + l)];
}
