import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { Gap } from "./gaps/index.js";
import { type LoadOptions, loadPolicy } from "./policy/load.js";
import type { Diagnostic, Policy } from "./policy/model.js";
import { CLAUDE_SETTINGS_PATH, compileClaude } from "./targets/claude/compile.js";
import { mergeClaudeSettings } from "./targets/claude/write.js";

export interface OutputFile {
  /** Path relative to the repository root. */
  path: string;
  text: string;
  /** True when the file on disk already has this content. */
  unchanged: boolean;
}

export interface CompileOptions extends LoadOptions {
  /** Fail when any deny can't be expressed at all in a target. */
  strict?: boolean;
  /**
   * Write even when the existing native file has deny or ask rules the policy
   * doesn't, which would remove them. Off by default, so compile never
   * silently weakens a file.
   */
  force?: boolean;
}

export interface CompileResult {
  policy: Policy;
  files: OutputFile[];
  gaps: Gap[];
  notes: string[];
  diagnostics: Diagnostic[];
  /** Targets in the policy that this version can't write yet. */
  skippedTargets: string[];
  /** Problems that stop the write. Empty means the files are safe to write. */
  blockers: string[];
}

/** Compile a policy into native files, without writing anything. */
export function compile(opts: CompileOptions = {}): CompileResult {
  const root = resolve(opts.root ?? (opts.file ? dirname(resolve(opts.file)) : process.cwd()));
  const { policy, diagnostics } = loadPolicy({ ...opts, root });
  const files: OutputFile[] = [];
  const gaps: Gap[] = [];
  const notes: string[] = [];
  const blockers: string[] = [];
  const skippedTargets: string[] = [];
  for (const { rule: r, by } of policy.removed) {
    notes.push(
      `Left out ${r.action} ${r.domain}${r.server ? ` ${r.server}` : ""} "${r.pattern}" from ${r.source}, because ${by} removes it.`,
    );
  }

  for (const target of policy.targets) {
    if (target !== "claude") {
      skippedTargets.push(target);
      continue;
    }
    const result = compileClaude(policy);
    const abs = join(root, CLAUDE_SETTINGS_PATH);
    const existing = existsSync(abs) ? readFileSync(abs, "utf8") : undefined;
    const merged = mergeClaudeSettings(existing, result);
    if (merged.droppedRestrictions.length && !opts.force) {
      blockers.push(
        `${CLAUDE_SETTINGS_PATH} has deny or ask rules that polyperm.yaml doesn't, and writing would remove them:\n` +
          merged.droppedRestrictions.map((r) => `    ${r}`).join("\n") +
          "\n  Add them to polyperm.yaml, or run again with --force to remove them.",
      );
    }
    if (merged.droppedAllows.length) {
      notes.push(
        `Removing ${merged.droppedAllows.length} hand-written allow rule${merged.droppedAllows.length > 1 ? "s" : ""} from ${CLAUDE_SETTINGS_PATH} that polyperm.yaml doesn't have: ${merged.droppedAllows.join(", ")}`,
      );
    }
    files.push({ path: CLAUDE_SETTINGS_PATH, text: merged.text, unchanged: existing === merged.text });
    gaps.push(...result.gaps);
    notes.push(...result.notes);
  }

  if (opts.strict) {
    for (const g of gaps) {
      if (g.rule?.action === "deny" && g.level === "not-possible") {
        blockers.push(`--strict: deny "${g.rule.pattern}" (${g.rule.domain}) can't be enforced at all in ${g.target}`);
      }
    }
  }
  return { policy, files, gaps, notes, diagnostics, skippedTargets, blockers };
}

/** Write compiled files to disk. Refuses when the result has blockers. */
export function writeFiles(root: string, result: CompileResult): string[] {
  if (result.blockers.length) throw new Error(result.blockers.join("\n"));
  const written: string[] = [];
  for (const f of result.files) {
    if (f.unchanged) continue;
    const abs = join(root, f.path);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, f.text);
    written.push(f.path);
  }
  return written;
}
