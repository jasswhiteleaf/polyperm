import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { Gap } from "./gaps/index.js";
import { buildLock, editedSections, LOCK_PATH, LOCK_TARGET, parseLock, readSection, WHOLE_FILE } from "./lock.js";
import { type LoadOptions, loadPolicy } from "./policy/load.js";
import type { Diagnostic, Policy } from "./policy/model.js";
import { CLAUDE_SETTINGS_PATH, compileClaude } from "./targets/claude/compile.js";
import { mergeClaudeSettings } from "./targets/claude/write.js";
import { CODEX_CONFIG_PATH, CODEX_RULES_PATH, compileCodex } from "./targets/codex/compile.js";
import { checkRulesFile, mergeCodexConfig, renderRules } from "./targets/codex/write.js";
import { compileGrok, GROK_CONFIG_PATH, GROK_SANDBOX_PATH } from "./targets/grok/compile.js";
import { compileWindow, WINDOW_PATH, WINDOW_TARGET } from "./targets/grok/window.js";
import { mergeGrokConfig, mergeGrokSandbox, mergeWindow } from "./targets/grok/write.js";
import { planOpenCode } from "./targets/opencode/write.js";

const NATIVE_PATHS = [CLAUDE_SETTINGS_PATH, CODEX_RULES_PATH, CODEX_CONFIG_PATH, GROK_CONFIG_PATH, GROK_SANDBOX_PATH, WINDOW_PATH, "opencode.json", "opencode.jsonc"];

export interface OutputFile {
  /** The target that owns this file, or "lock" for polyperm.lock.json. */
  target: string;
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
  /** Gaps and notes per target, in the policy's target order. */
  byTarget: { target: string; gaps: Gap[]; notes: string[] }[];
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
  const byTarget: CompileResult["byTarget"] = [];

  /** The sections Polyperm owns in each file, for the lock. */
  const owned: { path: string; text: string; sections: string[] }[] = [];

  const read = (rel: string) => {
    const abs = join(root, rel);
    return existsSync(abs) ? readFileSync(abs, "utf8") : undefined;
  };
  for (const { rule: r, by } of policy.removed) {
    notes.push(
      `Left out ${r.action} ${r.domain}${r.server ? ` ${r.server}` : ""} "${r.pattern}" from ${r.source}, because ${by} removes it.`,
    );
  }

  for (const target of policy.targets) {
    if (target === "claude") {
      const result = compileClaude(policy);
      const existing = read(CLAUDE_SETTINGS_PATH);
      const merged = mergeClaudeSettings(existing, result);
      if (merged.droppedRestrictions.length && !opts.force) {
        blockers.push(
          `${CLAUDE_SETTINGS_PATH} has deny or ask rules that polyperm.yaml doesn't, and writing would remove them:\n` +
            merged.droppedRestrictions.map((r) => `    ${r}`).join("\n") +
            "\n  Add them to polyperm.yaml, or run again with --force to remove them.",
        );
      }
      if (merged.keptRestrictions.length) {
        result.notes.push(
          `Kept ${merged.keptRestrictions.length} deny or ask rule${merged.keptRestrictions.length > 1 ? "s" : ""} in ${CLAUDE_SETTINGS_PATH} that polyperm.yaml can't express in full: ${merged.keptRestrictions.join(", ")}. Edit that file to change them.`,
        );
      }
      if (merged.droppedAllows.length) {
        notes.push(
          `Removing ${merged.droppedAllows.length} hand-written allow rule${merged.droppedAllows.length > 1 ? "s" : ""} from ${CLAUDE_SETTINGS_PATH} that polyperm.yaml doesn't have: ${merged.droppedAllows.join(", ")}`,
        );
      }
      owned.push({
        path: CLAUDE_SETTINGS_PATH,
        text: merged.text,
        sections: [...Object.keys(result.permissions).map((k) => `permissions.${k}`), ...Object.keys(result.sandbox ?? {}).map((k) => `sandbox.${k}`)],
      });
      files.push({ target, path: CLAUDE_SETTINGS_PATH, text: merged.text, unchanged: existing === merged.text });
      gaps.push(...result.gaps);
      notes.push(...result.notes);
      byTarget.push({ target, gaps: result.gaps, notes: result.notes });
    } else if (target === "codex") {
      const result = compileCodex(policy);
      const existingRules = read(CODEX_RULES_PATH);
      if (!opts.force) blockers.push(...checkRulesFile(existingRules, CODEX_RULES_PATH));
      const rulesText = renderRules(result);
      const existingConfig = read(CODEX_CONFIG_PATH);
      const merged = mergeCodexConfig(existingConfig, result, CODEX_CONFIG_PATH);
      blockers.push(...merged.blockers);
      owned.push({ path: CODEX_RULES_PATH, text: rulesText, sections: [WHOLE_FILE] });
      owned.push({ path: CODEX_CONFIG_PATH, text: merged.text, sections: ["polyperm settings", "polyperm profile"] });
      files.push({ target, path: CODEX_RULES_PATH, text: rulesText, unchanged: existingRules === rulesText });
      files.push({ target, path: CODEX_CONFIG_PATH, text: merged.text, unchanged: existingConfig === merged.text });
      gaps.push(...result.gaps);
      notes.push(...result.notes);
      byTarget.push({ target, gaps: result.gaps, notes: result.notes });
    } else if (target === "grok-build") {
      const put = (owner: string, path: string, existing: string | undefined, merged: { text: string | undefined; blockers: string[] }, sections: string[]) => {
        blockers.push(...merged.blockers);
        if (merged.text === undefined) return;
        owned.push({ path, text: merged.text, sections });
        files.push({ target: owner, path, text: merged.text, unchanged: existing === merged.text });
      };
      const report = (owner: string, r: { gaps: Gap[]; notes: string[] }) => {
        gaps.push(...r.gaps);
        notes.push(...r.notes);
        byTarget.push({ target: owner, gaps: r.gaps, notes: r.notes });
      };
      const result = compileGrok(policy);
      const config = read(GROK_CONFIG_PATH);
      const sandbox = read(GROK_SANDBOX_PATH);
      put(target, GROK_CONFIG_PATH, config, mergeGrokConfig(config, result), ["polyperm rules"]);
      put(target, GROK_SANDBOX_PATH, sandbox, mergeGrokSandbox(sandbox, result), ["polyperm profile"]);
      report(target, result);
      // The Agents Window is a second surface of the same agent, with its own
      // file and far weaker rules, so it gets its own lines in the report.
      if (policy.agents["grok-build"]?.agents_window !== false) {
        const win = compileWindow(policy);
        const existing = read(WINDOW_PATH);
        const merged = mergeWindow(existing, win);
        if (merged.droppedAllows.length) {
          notes.push(
            `Removing ${merged.droppedAllows.length} hand-written allowlist entr${merged.droppedAllows.length > 1 ? "ies" : "y"} from ${WINDOW_PATH} that polyperm.yaml doesn't have: ${merged.droppedAllows.join(", ")}`,
          );
        }
        put(WINDOW_TARGET, WINDOW_PATH, existing, merged, [
          ...(win.terminalAllowlist ? ["terminalAllowlist"] : []),
          ...(win.mcpAllowlist ? ["mcpAllowlist"] : []),
        ]);
        report(WINDOW_TARGET, win);
      }
    } else if (target === "opencode") {
      const { result, path, text, unchanged, blockers: found } = planOpenCode(root, policy, opts.force);
      blockers.push(...found);
      owned.push({ path, text, sections: result.permission.map(([key]) => `permission.${key}`) });
      files.push({ target, path, text, unchanged });
      gaps.push(...result.gaps);
      notes.push(...result.notes);
      byTarget.push({ target, gaps: result.gaps, notes: result.notes });
    } else {
      skippedTargets.push(target);
    }
  }

  const oldLock = read(LOCK_PATH);
  if (oldLock !== undefined) diagnostics.push(...compareLock(oldLock, files, read));
  const lockText = buildLock(policy, owned);
  files.push({ target: LOCK_TARGET, path: LOCK_PATH, text: lockText, unchanged: oldLock === lockText });

  if (opts.strict) {
    for (const g of gaps) {
      if (g.rule?.action === "deny" && g.level === "not-possible") {
        const rule = g.rule;
        // A preset rule is a default nobody on the team chose, so strict
        // doesn't fail on it. It warns instead, so the gap stays visible.
        const fromPreset = policy.rules.some(
          (r) =>
            r.preset &&
            r.action === "deny" &&
            r.domain === rule.domain &&
            r.pattern === rule.pattern &&
            (r.server ?? "") === (rule.server ?? ""),
        );
        if (fromPreset) {
          diagnostics.push({
            severity: "warning",
            source: rule.source,
            message: `--strict: deny "${rule.pattern}" (${rule.domain}) can't be enforced at all in ${g.target}. It comes from a preset, so strict doesn't fail on it; write the rule in your own file to make strict fail.`,
          });
          continue;
        }
        blockers.push(`--strict: deny "${g.rule.pattern}" (${g.rule.domain}) can't be enforced at all in ${g.target}${g.target === WINDOW_TARGET ? ", which has no deny rules. If nobody uses it, set agents.grok-build.agents_window: false" : ""}`);
      }
    }
  }
  return { policy, files, gaps, notes, diagnostics, byTarget, skippedTargets, blockers };
}

/** What the last lock says about the files on disk: hand edits this run replaces, and files left behind. */
function compareLock(text: string, files: OutputFile[], read: (rel: string) => string | undefined): Diagnostic[] {
  const lock = parseLock(text);
  if (!lock) {
    return [{ severity: "warning", source: LOCK_PATH, message: "can't be read, so hand edits to the generated files can't be spotted. compile writes a new one." }];
  }
  const out: Diagnostic[] = [];
  for (const path of Object.keys(lock.files)) {
    const file = files.find((f) => f.path === path);
    // The lock is a committed file, so only look at paths Polyperm could have written.
    if (!file && !NATIVE_PATHS.includes(path)) continue;
    const existing = read(path);
    if (existing === undefined) continue;
    if (!file) {
      if (Object.keys(lock.files[path]!).some((name) => readSection(path, name, existing) !== undefined)) {
        out.push({ severity: "warning", source: path, message: "still holds rules Polyperm wrote, but this policy no longer writes that file, so they won't be updated. Remove them if you don't want them." });
      }
      continue;
    }
    const edited = editedSections(lock, path, existing).filter((name) => readSection(path, name, existing) !== readSection(path, name, file.text));
    if (edited.length) {
      out.push({ severity: "warning", source: path, message: `was edited since the last compile (${edited.join(", ")}), and compile replaces those edits. Put changes in polyperm.yaml to keep them.` });
    }
  }
  return out;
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
