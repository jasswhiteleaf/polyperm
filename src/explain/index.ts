import type { CompileResult } from "../compile.js";
import { type Gap, LEVEL_ORDER, type Level } from "../gaps/index.js";

/** Plain-English report of what each agent enforces. Text for people, JSON for tools. */

export const AGENT_NAMES: Record<string, string> = {
  claude: "Claude Code",
  codex: "Codex",
  "grok-build": "Grok Build",
  "agents-window": "Agents Window",
  opencode: "OpenCode",
};

/** The Agents Window is a second surface of Grok Build, not an agent of its own. */
const PART_OF: Record<string, string> = { "agents-window": "grok-build" };

export const LEVEL_TEXT: Record<Level, string> = {
  enforced: "enforced",
  "best-effort": "best-effort",
  "prompt-only": "prompt-only",
  "not-possible": "not possible",
};

export interface ExplainOptions {
  /** Only this agent. */
  agent?: string;
  /** Wrap width for text output. */
  width?: number;
}

export interface ExplainJson {
  rules: number;
  agents: { target: string; name: string; counts: Partial<Record<Level, number>> }[];
  gaps: Gap[];
  notes: string[];
  /** Preset rules that a `remove` block left out. They apply to no agent. */
  removed: { domain: string; action: string; pattern: string; server?: string; source: string; by: string }[];
  skippedTargets: string[];
}

/** One line per preset rule that `remove` left out, for compile and explain. */
export function removedLines(result: CompileResult): string[] {
  return result.policy.removed.map(
    ({ rule: r, by }) =>
      `${r.action} ${r.domain}${r.server ? ` ${r.server}` : ""} "${r.pattern}" from ${r.source}, removed by ${by}`,
  );
}

function pick(result: CompileResult, agent?: string) {
  return result.byTarget.filter((t) => !agent || t.target === agent || PART_OF[t.target] === agent);
}

function counts(gaps: Gap[]): Partial<Record<Level, number>> {
  const out: Partial<Record<Level, number>> = {};
  for (const g of gaps) out[g.level] = (out[g.level] ?? 0) + 1;
  return out;
}

export function explainJson(result: CompileResult, opts: ExplainOptions = {}): ExplainJson {
  const targets = pick(result, opts.agent);
  return {
    rules: result.policy.rules.length,
    agents: targets.map((t) => ({ target: t.target, name: AGENT_NAMES[t.target] ?? t.target, counts: counts(t.gaps) })),
    gaps: targets.flatMap((t) => t.gaps),
    notes: targets.flatMap((t) => t.notes),
    removed: result.policy.removed.map(({ rule: r, by }) => ({
      domain: r.domain,
      action: r.action,
      pattern: r.pattern,
      ...(r.server ? { server: r.server } : {}),
      source: r.source,
      by,
    })),
    skippedTargets: result.skippedTargets,
  };
}

export function wrap(text: string, width: number, indent: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    if (line && line.length + 1 + word.length > width - indent) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(line);
  return lines;
}

function label(g: Gap): string {
  if (!g.rule) return g.setting ?? "";
  const kind = g.rule.domain.startsWith("files.") ? g.rule.domain.slice(6) : g.rule.domain;
  const what = g.rule.server ? `${g.rule.server}: ${g.rule.pattern}` : g.rule.pattern;
  return `${g.rule.action.padEnd(5)} ${kind.padEnd(7)} ${what}`;
}

/** Summary lines: one per agent, with its counts. */
export function summaryLines(result: CompileResult, opts: ExplainOptions = {}): string[] {
  const targets = pick(result, opts.agent);
  const nameWidth = Math.max(...targets.map((t) => (AGENT_NAMES[t.target] ?? t.target).length), 0) + 4;
  return targets.map((t) => {
    const c = counts(t.gaps);
    const parts = LEVEL_ORDER.filter((l) => c[l]).map((l) => `${c[l]} ${LEVEL_TEXT[l]}`);
    return `${(AGENT_NAMES[t.target] ?? t.target).padEnd(nameWidth)}${parts.join(" · ")}`;
  });
}

export function explainText(result: CompileResult, opts: ExplainOptions = {}): string {
  const width = opts.width ?? 88;
  const targets = pick(result, opts.agent);
  const out: string[] = [];
  const agents = targets.filter((t) => !PART_OF[t.target]).length;
  out.push(`polyperm explain — ${agents} agent${agents === 1 ? "" : "s"}, ${result.policy.rules.length} rules`, "");
  out.push(...summaryLines(result, opts));

  // Group by rule (or setting), keeping policy order.
  const groups = new Map<string, Gap[]>();
  for (const t of targets) {
    for (const g of t.gaps) {
      const weak = g.level !== "enforced" && (g.rule?.action !== "allow" || g.level === "not-possible");
      if (!weak) continue;
      const key = g.rule ? `${g.rule.domain}\u0000${g.rule.server ?? ""}\u0000${g.rule.action}\u0000${g.rule.pattern}` : `setting\u0000${g.setting}`;
      groups.set(key, [...(groups.get(key) ?? []), g]);
    }
  }
  if (groups.size) {
    out.push("", "Not fully enforced:");
    const nameWidth = Math.max(...targets.map((t) => (AGENT_NAMES[t.target] ?? t.target).length)) + 2;
    const levelWidth = 14;
    for (const gaps of groups.values()) {
      const first = gaps[0]!;
      out.push(`  ${label(first)}${first.rule?.why ? `   (${first.rule.why})` : ""}`);
      for (const g of gaps) {
        const head = `        ${(AGENT_NAMES[g.target] ?? g.target).padEnd(nameWidth)}${LEVEL_TEXT[g.level].padEnd(levelWidth)}`;
        const body = wrap(g.reason ?? "", width, head.length);
        out.push(`${head}${body[0] ?? ""}`);
        for (const l of body.slice(1)) out.push(`${" ".repeat(head.length)}${l}`);
      }
    }
  } else {
    out.push("", "Every rule is enforced as written.");
  }

  const removed = removedLines(result);
  if (removed.length) {
    out.push("", "Preset rules left out (they apply to no agent):");
    for (const r of removed) {
      const body = wrap(r, width, 4);
      out.push(`  - ${body[0]}`);
      for (const l of body.slice(1)) out.push(`    ${l}`);
    }
  }

  const notes = targets.flatMap((t) => t.notes);
  if (notes.length) {
    out.push("", "Notes:");
    for (const n of notes) {
      const body = wrap(n, width, 4);
      out.push(`  - ${body[0]}`);
      for (const l of body.slice(1)) out.push(`    ${l}`);
    }
  }
  for (const t of result.skippedTargets) {
    out.push("", `${AGENT_NAMES[t] ?? t}: not built yet in this version, so nothing is written for it.`);
  }
  return `${out.join("\n")}\n`;
}
