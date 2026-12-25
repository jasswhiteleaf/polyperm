import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import type { z } from "zod";
import { LocalPolicyFile, PolicyFile, type Removals } from "../schema/policy.js";
import type { Action } from "../schema/policy.js";
import {
  ACTION_STRENGTH,
  type Diagnostic,
  type Domain,
  type Policy,
  type Rule,
  type Unmatched,
  ruleKey,
  rulesOverlap,
} from "./model.js";
import { normaliseShellPattern } from "../match/index.js";
import { validatePolicy } from "./validate.js";

export const POLICY_FILE = "polyperm.yaml";
export const LOCAL_POLICY_FILE = "polyperm.local.yaml";
const PRESET_PREFIX = "polyperm:";

export class PolicyError extends Error {
  constructor(public readonly diagnostics: Diagnostic[]) {
    super(diagnostics.map((d) => (d.source ? `${d.source}: ${d.message}` : d.message)).join("\n"));
    this.name = "PolicyError";
  }
}

export interface LoadOptions {
  /** Repository root. Defaults to the policy file's directory. */
  root?: string;
  /** Path to polyperm.yaml. Defaults to `<root>/polyperm.yaml`. */
  file?: string;
  /** Read polyperm.local.yaml next to the policy file. Default true. */
  local?: boolean;
}

export interface LoadResult {
  policy: Policy;
  diagnostics: Diagnostic[];
}

/** Find the shipped presets directory, from src/ (tests) or dist/ (published). */
export function presetsDir(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 5; i++) {
    const candidate = join(dir, "presets");
    if (existsSync(join(candidate, "safe-default.yaml"))) return candidate;
    dir = dirname(dir);
  }
  throw new Error("Polyperm presets directory not found. Is the package installed correctly?");
}

function formatZodIssues(error: z.ZodError, source: string): Diagnostic[] {
  return error.issues.map((issue) => {
    const where = issue.path.length ? issue.path.join(".") : "(top level)";
    let message = issue.message;
    if (issue.code === "unrecognized_keys") {
      message = `unknown key${issue.keys.length > 1 ? "s" : ""} ${issue.keys.map((k) => `"${k}"`).join(", ")}. Check the spelling.`;
    }
    return { severity: "error" as const, source, message: `${where}: ${message}` };
  });
}

function readYaml(path: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new PolicyError([{ severity: "error", source: label, message: "file not found" }]);
  }
  try {
    return parseYaml(text) ?? {};
  } catch (e) {
    throw new PolicyError([
      { severity: "error", source: label, message: `not valid YAML: ${(e as Error).message}` },
    ]);
  }
}

type Lists = { allow?: unknown[]; ask?: unknown[]; deny?: unknown[] } | undefined;

function patternOf(entry: unknown, key: string): { pattern: string; why?: string } {
  if (typeof entry === "string") return { pattern: entry.trim() };
  const obj = entry as Record<string, string>;
  return { pattern: obj[key]!.trim(), ...(obj.why ? { why: obj.why } : {}) };
}

function collect(
  out: Rule[],
  lists: Lists,
  domain: Domain,
  key: string,
  source: string,
  local: boolean,
  preset: boolean,
  server?: string,
): void {
  if (!lists) return;
  for (const action of ["deny", "ask", "allow"] as Action[]) {
    for (const entry of lists[action] ?? []) {
      const { pattern, why } = patternOf(entry, key);
      out.push({
        domain,
        action,
        pattern: domain === "shell" ? normaliseShellPattern(pattern) : pattern,
        ...(server !== undefined ? { server } : {}),
        ...(why ? { why } : {}),
        source,
        ...(preset ? { preset } : {}),
        ...(local ? { local } : {}),
      });
    }
  }
}

function rulesFrom(file: PolicyFile | LocalPolicyFile, source: string, local: boolean, preset = false): Rule[] {
  const rules: Rule[] = [];
  collect(rules, file.shell, "shell", "cmd", source, local, preset);
  collect(rules, file.files?.read, "files.read", "path", source, local, preset);
  collect(rules, file.files?.write, "files.write", "path", source, local, preset);
  collect(rules, file.network, "network", "host", source, local, preset);
  for (const [server, lists] of Object.entries(file.mcp ?? {})) {
    collect(rules, lists, "mcp", "tool", source, local, preset, server);
  }
  return rules;
}

/**
 * A server called `__proto__` would vanish while the file is read, taking its
 * deny rules with it, so it is refused by name.
 */
function rejectUnsafeServerNames(raw: unknown, label: string): void {
  const bad = (v: unknown) => typeof v === "object" && v !== null && Object.hasOwn(v, "__proto__");
  const file = raw as { mcp?: unknown; remove?: { mcp?: unknown } } | null;
  if (bad(file?.mcp) || bad(file?.remove?.mcp)) {
    throw new PolicyError([
      { severity: "error", source: label, message: 'mcp: "__proto__" can\'t be used as a server name' },
    ]);
  }
}

interface Layer {
  source: string;
  /** True for a shipped preset. A team file can't claim this through its name. */
  preset: boolean;
  file: PolicyFile;
}

function resolveLayers(
  ref: string,
  fromDir: string,
  root: string,
  stack: string[],
  out: Layer[],
): void {
  let path: string;
  let label: string;
  let preset = false;
  if (ref.startsWith(PRESET_PREFIX)) {
    const name = ref.slice(PRESET_PREFIX.length);
    if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
      throw new PolicyError([{ severity: "error", message: `"${ref}" is not a valid preset name` }]);
    }
    path = join(presetsDir(), `${name}.yaml`);
    label = ref;
    preset = true;
    if (!existsSync(path)) {
      throw new PolicyError([{ severity: "error", message: `unknown preset "${ref}"` }]);
    }
  } else if (/^[a-z]+:\/\//i.test(ref)) {
    throw new PolicyError([
      { severity: "error", message: `"${ref}": remote policies aren't supported; use a preset or a local path` },
    ]);
  } else {
    path = resolve(fromDir, ref);
    label = relative(root, path) || path;
  }
  if (stack.includes(path)) {
    throw new PolicyError([
      { severity: "error", message: `extends cycle: ${[...stack, path].map((p) => relative(root, p) || p).join(" -> ")}` },
    ]);
  }
  const raw = readYaml(path, label);
  rejectUnsafeServerNames(raw, label);
  const parsed = PolicyFile.safeParse(raw);
  if (!parsed.success) throw new PolicyError(formatZodIssues(parsed.error, label));
  for (const child of parsed.data.extends ?? []) {
    resolveLayers(child, dirname(path), root, [...stack, path], out);
  }
  out.push({ source: label, preset, file: parsed.data });
}

/** The rules a `remove` block names, as domain/server/pattern keys. */
function removalKeys(remove: Removals): { key: string; label: string }[] {
  const out: { key: string; label: string }[] = [];
  const add = (domain: Domain, list: string[] | undefined, server?: string) => {
    for (const raw of list ?? []) {
      const pattern = domain === "shell" ? normaliseShellPattern(raw) : raw.trim();
      out.push({
        key: ruleKey({ domain, pattern, ...(server !== undefined ? { server } : {}) }),
        label: `${domain}${server !== undefined ? ` ${server}` : ""} "${pattern}"`,
      });
    }
  };
  add("shell", remove.shell);
  add("files.read", remove.files?.read);
  add("files.write", remove.files?.write);
  add("network", remove.network);
  for (const [server, list] of Object.entries(remove.mcp ?? {})) add("mcp", list, server);
  return out;
}

/**
 * Drop the preset rules that `remove` blocks name. Only rules whose source
 * is a preset are touched, so a rule a team wrote itself, even one that
 * repeats a preset rule word for word, always stays.
 */
function applyRemovals(rules: Rule[], layers: Layer[]): { rules: Rule[]; removed: Policy["removed"] } {
  const removed: Policy["removed"] = [];
  const wanted = new Map<string, string>();
  const errors: Diagnostic[] = [];
  for (const layer of layers) {
    if (!layer.file.remove) continue;
    for (const { key, label } of removalKeys(layer.file.remove)) {
      if (!rules.some((r) => r.preset && ruleKey(r) === key)) {
        errors.push({
          severity: "error",
          source: layer.source,
          message: `remove: ${label} isn't a rule in any preset you extend. Write it exactly as the preset does; to change a rule in your own files, edit it there.`,
        });
      }
      wanted.set(key, layer.source);
    }
  }
  if (errors.length) throw new PolicyError(errors);
  const kept = rules.filter((r) => {
    const by = r.preset ? wanted.get(ruleKey(r)) : undefined;
    // A preset reached twice (say, through node-web and directly) is reported once.
    if (by && !removed.some((x) => x.rule.action === r.action && x.rule.source === r.source && ruleKey(x.rule) === ruleKey(r))) {
      removed.push({ rule: r, by });
    }
    return !by;
  });
  return { rules: kept, removed };
}

/** Merge rules: dedupe identical rules, keep the first `why`. */
function dedupe(rules: Rule[]): Rule[] {
  const seen = new Map<string, Rule>();
  const out: Rule[] = [];
  for (const r of rules) {
    const k = `${r.action}\u0000${ruleKey(r)}`;
    const prev = seen.get(k);
    if (prev) {
      if (!prev.why && r.why) prev.why = r.why;
      // A rule the team repeats in its own file is the team's rule, not just a preset default.
      if (prev.preset && !r.preset) delete prev.preset;
      continue;
    }
    const copy = { ...r };
    seen.set(k, copy);
    out.push(copy);
  }
  return out;
}

/**
 * Load polyperm.yaml, its presets and polyperm.local.yaml, and merge them
 * into one policy. Throws PolicyError on any error.
 */
export function loadPolicy(opts: LoadOptions = {}): LoadResult {
  const root = resolve(opts.root ?? (opts.file ? dirname(resolve(opts.file)) : process.cwd()));
  const file = resolve(root, opts.file ?? POLICY_FILE);
  const layers: Layer[] = [];
  resolveLayers(relative(root, file) || file, root, root, [], layers);
  const diagnostics: Diagnostic[] = [];

  let rules: Rule[] = [];
  let unmatched: Unmatched = "ask";
  let targets: Policy["targets"] = ["claude", "codex", "grok-build"];
  const agents: Policy["agents"] = {};
  for (const layer of layers) {
    rules.push(...rulesFrom(layer.file, layer.source, false, layer.preset));
    if (layer.file.unmatched) unmatched = layer.file.unmatched;
    if (layer.file.targets) {
      targets = [...new Set(layer.file.targets.map((t) => (t === "cursor" ? "grok-build" : t)))];
    }
    const a = layer.file.agents;
    if (a?.claude) agents.claude = { ...agents.claude, ...a.claude };
    if (a?.codex) agents.codex = { ...agents.codex, ...a.codex };
    if (a?.opencode) agents.opencode = { ...agents.opencode, ...a.opencode };
    const grok = { ...a?.cursor, ...a?.["grok-build"] };
    if (Object.keys(grok).length) agents["grok-build"] = { ...agents["grok-build"], ...grok };
  }
  // Before dedupe, so a team rule that repeats a removed preset rule survives.
  const removal = applyRemovals(rules, layers);
  rules = dedupe(removal.rules);
  const sources = layers.map((l) => l.source);

  const localPath = join(dirname(file), LOCAL_POLICY_FILE);
  if (opts.local !== false && existsSync(localPath)) {
    const label = relative(root, localPath) || localPath;
    const rawLocal = readYaml(localPath, label);
    rejectUnsafeServerNames(rawLocal, label);
    const parsed = LocalPolicyFile.safeParse(rawLocal);
    if (!parsed.success) throw new PolicyError(formatZodIssues(parsed.error, label));
    sources.push(label);
    const team = rules;
    for (const r of rulesFrom(parsed.data, label, true)) {
      if (r.action !== "deny") {
        // A local allow or ask can't loosen a team rule that is stricter.
        const blocker = team.find(
          (t) => ACTION_STRENGTH[t.action] > ACTION_STRENGTH[r.action] && rulesOverlap(t, r),
        );
        if (blocker) {
          diagnostics.push({
            severity: "warning",
            source: label,
            message: `ignored local ${r.action} "${r.pattern}" (${r.domain}${r.server ? ` ${r.server}` : ""}): it overlaps team ${blocker.action} "${blocker.pattern}" from ${blocker.source}, and a local file can't loosen a team rule`,
          });
          continue;
        }
      }
      rules.push(r);
    }
    rules = dedupe(rules);
    const want = parsed.data.unmatched;
    if (want) {
      if (ACTION_STRENGTH[want] >= ACTION_STRENGTH[unmatched]) {
        unmatched = want;
      } else {
        diagnostics.push({
          severity: "warning",
          source: label,
          message: `ignored local unmatched: ${want}; the team policy says ${unmatched} and a local file can only make it stricter`,
        });
      }
    }
  }

  const policy: Policy = { targets, unmatched, rules, agents, sources, removed: removal.removed };
  diagnostics.push(...validatePolicy(policy));
  const errors = diagnostics.filter((d) => d.severity === "error");
  if (errors.length) throw new PolicyError(diagnostics);
  return { policy, diagnostics };
}
