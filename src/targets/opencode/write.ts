import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { type ParseError, applyEdits, modify, parse, printParseErrorCode } from "jsonc-parser";
import { ACTION_STRENGTH, type Policy } from "../../policy/model.js";
import { Action } from "../../schema/policy.js";
import { type OpenCodeCompileResult, type OpenCodePermission, compileOpenCode } from "./compile.js";

/** Every project file OpenCode reads its config from. It merges them all. */
const CONFIG_PATHS = ["opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"];
const AGENT_DIRS = [".opencode/agent", ".opencode/agents", ".opencode/mode", ".opencode/modes"];

/** Built-in permissions Polyperm has no rule for. Hand-written ones stay as they are. */
const NOT_OURS = new Set(["*", "task", "subagent", "skill", "question", "todowrite", "lsp", "list", "glob", "grep", "doom_loop", "plan_enter", "plan_exit"]);
const ALIASES: Record<string, string> = { shell: "bash", write: "edit", patch: "edit", apply_patch: "edit" };
const alias = (key: string) => (Object.hasOwn(ALIASES, key) ? ALIASES[key]! : key);

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);

export interface OpenCodeOutput {
  path: string;
  text: string;
  unchanged: boolean;
  blockers: string[];
  /** Notes about this repository's files, on top of the ones compileOpenCode gives. */
  notes: string[];
}

function readConfig(text: string, path: string): Json {
  if (!text.trim()) return {};
  const errors: ParseError[] = [];
  const doc: unknown = parse(text, errors, { allowTrailingComma: true });
  if (errors.length) throw new Error(`${path} isn't valid JSON (${printParseErrorCode(errors[0]!.error)} at character ${errors[0]!.offset}). Fix it, then compile again.`);
  if (!isObject(doc)) throw new Error(`${path} must hold a JSON object.`);
  return doc;
}

/** Permission entries as [key, pattern, action], in file order. */
function entriesOf(permission: unknown): [string, string, Action][] {
  const top = typeof permission === "string" ? { "*": permission } : isObject(permission) ? permission : {};
  return Object.entries(top).flatMap(([key, value]) =>
    Object.entries(isObject(value) ? value : { "*": value }).flatMap(([pattern, action]): [string, string, Action][] => {
      const a = Action.safeParse(action);
      return a.success ? [[key, pattern, a.data]] : [];
    }),
  );
}

const show = (key: string, pattern: string, action: string) => `${key}${pattern === "*" ? "" : ` ${JSON.stringify(pattern)}`}: ${action}`;

function toJson(permission: OpenCodePermission): [string, unknown][] {
  return permission.map(([key, rules]) => [key, rules.length === 1 && rules[0]![0] === "*" ? rules[0]![1] : Object.fromEntries(rules)]);
}

/**
 * Merge the compiled rules into an existing config. Polyperm owns
 * `permission`, except the built-in keys it has no rule for. Everything else
 * in the file keeps its bytes, comments included.
 */
export function mergeOpenCodeConfig(existing: string | undefined, result: OpenCodeCompileResult, path = "opencode.json") {
  const text = existing?.trim() ? existing : '{\n  "$schema": "https://opencode.ai/config.json"\n}\n';
  const doc = readConfig(text, path);
  const old = entriesOf(doc.permission);
  const next = new Map(result.permission.map(([key, rules]) => [key, new Map(rules)]));

  // A plugin tool with no `_` in its name can't be an MCP tool, so it isn't ours either.
  const ours = (key: string) => !NOT_OURS.has(key) && (next.has(alias(key)) || key.includes("_") || ["read", "edit", "bash", "webfetch", "websearch"].includes(alias(key)));
  const droppedRestrictions: string[] = [];
  const droppedAllows: string[] = [];
  for (const [key, pattern, action] of old) {
    if (!ours(key)) {
      // A blanket allow is looser than any policy that asks or denies.
      if (key === "*" && action === "allow") droppedAllows.push(show(key, pattern, action));
      continue;
    }
    const now = next.get(alias(key))?.get(pattern);
    if (now !== undefined && ACTION_STRENGTH[now] >= ACTION_STRENGTH[action]) continue;
    (action === "allow" ? droppedAllows : droppedRestrictions).push(show(key, pattern, action));
  }
  // OpenCode reads `tools` before `permission`, so a rule here would switch a disabled tool back on.
  if (isObject(doc.tools)) {
    for (const [tool, on] of Object.entries(doc.tools)) if (on === false && ours(tool)) droppedRestrictions.push(`tools.${tool}: false`);
  }

  const top = isObject(doc.permission) ? doc.permission : typeof doc.permission === "string" ? { "*": doc.permission } : {};
  const kept = Object.entries(top).filter(([key, value]) => !ours(key) && !(key === "*" && value === "allow"));
  const all = toJson(result.permission);
  const first = kept.filter(([k]) => k === "*");
  const catchAll = all.filter(([k]) => k === "*_*");
  const permission = Object.fromEntries([...first, ...catchAll, ...kept.filter(([k]) => k !== "*"), ...all.filter(([k]) => k !== "*_*")]);

  // Leave the file alone when it already says this, however it is formatted.
  if (existing && JSON.stringify(doc.permission) === JSON.stringify(permission)) return { text: existing, droppedRestrictions, droppedAllows, kept: kept.map(([k]) => k) };
  const indent = /^([ \t]+)"/m.exec(text)?.[1] ?? "  ";
  const edits = modify(text, ["permission"], permission, {
    formattingOptions: { insertSpaces: !indent.includes("\t"), tabSize: indent.includes("\t") ? 1 : indent.length, eol: text.includes("\r\n") ? "\r\n" : "\n" },
  });
  return { text: applyEdits(text, edits), droppedRestrictions, droppedAllows, kept: kept.map(([k]) => k) };
}

const s = (n: number) => (n === 1 ? "" : "s");

/** Agents whose own rules run after the ones in `permission`. */
function agentsWithRules(doc: Json): string[] {
  return ["agent", "agents", "mode"].flatMap((group) =>
    Object.entries(isObject(doc[group]) ? doc[group] : {})
      .filter(([, a]) => isObject(a) && ["permission", "permissions", "tools"].some((k) => k in a))
      .map(([name]) => name),
  );
}

export function planOpenCode(root: string, policy: Policy, force = false): OpenCodeOutput & { result: OpenCodeCompileResult } {
  const result = compileOpenCode(policy);
  const read = (rel: string) => (existsSync(join(root, rel)) ? readFileSync(join(root, rel), "utf8") : undefined);
  const present = CONFIG_PATHS.filter((p) => read(p) !== undefined);
  const path = present.find((p) => !p.startsWith(".opencode/")) ?? "opencode.json";
  const existing = read(path);
  const blockers: string[] = [];
  const notes: string[] = [];
  const agents: string[] = [];

  for (const p of new Set([path, ...present])) {
    const doc = readConfig(read(p) ?? "", p);
    agents.push(...agentsWithRules(doc));
    const clash = ["permission", "permissions", "tools"].filter((k) => k in doc && (p !== path || k === "permissions"));
    if (clash.length)
      blockers.push(
        p === path
          ? `${p} has a "permissions" list. OpenCode 2 applies it after Polyperm's rules, so it could undo them, and OpenCode 1 refuses to start with it. Move its rules to polyperm.yaml and delete it.`
          : `${p} sets ${clash.map((k) => `"${k}"`).join(" and ")}. OpenCode merges it with ${path}, so it could undo Polyperm's rules. Move its rules to polyperm.yaml and delete ${clash.length > 1 ? "them" : "it"}.`,
      );
  }
  for (const dir of AGENT_DIRS) {
    if (!existsSync(join(root, dir))) continue;
    for (const f of readdirSync(join(root, dir), { recursive: true, encoding: "utf8" })) {
      if (!f.endsWith(".md")) continue;
      const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(readFileSync(join(root, dir, f), "utf8"))?.[1] ?? "";
      if (/^(permissions?|tools)\s*:/m.test(front)) agents.push(f.replace(/\\/g, "/").slice(0, -3));
    }
  }

  const merged = mergeOpenCodeConfig(existing, result, path);
  if (merged.droppedRestrictions.length && !force) {
    blockers.push(
      `${path} has deny or ask rules that polyperm.yaml doesn't, and writing would remove or override them:\n` +
        merged.droppedRestrictions.map((r) => `    ${r}`).join("\n") +
        "\n  Add them to polyperm.yaml, or run again with --force to go ahead without them.",
    );
  }
  if (agents.length) {
    const names = [...new Set(agents)];
    notes.push(`OpenCode applies an agent's own rules after these, so they can loosen them. Check the permissions of: ${names.join(", ")}.`);
  }
  if (merged.kept.length) notes.push(`Kept ${merged.kept.map((k) => JSON.stringify(k)).join(", ")} in ${path}'s permission block, which polyperm.yaml has no rule for. Edit that file to change ${merged.kept.length > 1 ? "them" : "it"}.`);
  if (merged.droppedAllows.length)
    notes.push(`Removing ${merged.droppedAllows.length} hand-written allow rule${s(merged.droppedAllows.length)} from ${path} that polyperm.yaml doesn't have: ${merged.droppedAllows.join(", ")}`);
  result.notes.push(...notes);
  return { result, path, text: merged.text, unchanged: existing === merged.text, blockers, notes };
}
