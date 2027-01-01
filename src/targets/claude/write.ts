import type { ClaudeCompileResult } from "./compile.js";
import { equivalentClaudeRule } from "./import.js";

export interface MergeOutcome {
  /** The new file text. */
  text: string;
  /**
   * Hand-written deny or ask rules in the existing file that the policy
   * doesn't contain. Writing would remove them, which weakens the file.
   */
  droppedRestrictions: string[];
  /**
   * Deny and ask rules polyperm.yaml can't express in full, such as
   * Agent(Explore), or a bare Edit, which also covers files outside the
   * project. They are kept in the file as they are.
   */
  keptRestrictions: string[];
  /** Hand-written allow rules that would be removed (this only tightens). */
  droppedAllows: string[];
}

function detectIndent(text: string): string | number {
  const m = /^[ \t]+(?=")/m.exec(text);
  return m ? m[0] : 2;
}

/**
 * Merge Polyperm's output into an existing .claude/settings.json.
 *
 * Polyperm owns permissions.allow, .ask, .deny, and the permissions keys the
 * policy sets. Every other key, in permissions and at the top level, keeps its
 * value and its position. When network rules need the sandbox, Polyperm sets
 * sandbox.enabled and sandbox.autoAllowBashIfSandboxed and leaves the rest of
 * the sandbox object alone.
 */
export function mergeClaudeSettings(existing: string | undefined, result: ClaudeCompileResult): MergeOutcome {
  let doc: Record<string, unknown> = {};
  if (existing !== undefined && existing.trim() !== "") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(existing);
    } catch (e) {
      throw new Error(`.claude/settings.json isn't valid JSON (${(e as Error).message}). Fix it, then compile again.`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(".claude/settings.json must hold a JSON object.");
    }
    doc = parsed as Record<string, unknown>;
  }

  const oldPerms = (doc.permissions && typeof doc.permissions === "object" ? doc.permissions : {}) as Record<string, unknown>;
  const list = (k: string) => (Array.isArray(oldPerms[k]) ? (oldPerms[k] as unknown[]).map(String) : []);
  const next = result.permissions;
  // A rule also counts as kept when the policy writes the same rule spelled
  // another way (Bash(ls:*) for Bash(ls *)), or a stricter one in its place.
  const kept = (r: string, action: "deny" | "ask" | "allow", lists: string[][]) => {
    const same = equivalentClaudeRule(r, action);
    return lists.some((l) => l.includes(r) || (same !== undefined && l.includes(same)));
  };
  // A deny or ask rule polyperm.yaml can't express in full can't come from
  // polyperm.yaml, so removing it would weaken the file for no reason. Keep it.
  // The one exception is a PowerShell deny when the policy sets
  // allowPowerShell: polyperm.yaml says in so many words that it should go.
  const lifted = (r: string) => result.allowPowerShell === true && /^PowerShell(\(\s*\*\s*\))?$/.test(r.trim());
  const foreign = (action: "deny" | "ask") =>
    [...new Set(list(action))].filter((r) => !lifted(r) && !kept(r, action, [next.deny, next.ask]) && equivalentClaudeRule(r, action) === undefined);
  const keptDeny = foreign("deny");
  const keptAsk = foreign("ask");
  const keptRestrictions = [...keptDeny, ...keptAsk];
  const droppedRestrictions = [
    ...list("deny").filter((r) => !lifted(r) && !keptDeny.includes(r) && !kept(r, "deny", [next.deny])),
    ...list("ask").filter((r) => !lifted(r) && !keptAsk.includes(r) && !kept(r, "ask", [next.deny, next.ask])),
  ];
  const droppedAllows = list("allow").filter((r) => !kept(r, "allow", [next.allow]));

  // Rebuild permissions, keeping unknown keys in place.
  const perms: Record<string, unknown> = {};
  const owned: Record<string, unknown> = { ...next, deny: [...next.deny, ...keptDeny], ask: [...next.ask, ...keptAsk] };
  for (const [k, v] of Object.entries(oldPerms)) {
    if (k in owned) {
      perms[k] = owned[k];
      delete owned[k];
    } else {
      perms[k] = v;
    }
  }
  for (const [k, v] of Object.entries(owned)) perms[k] = v;

  const out: Record<string, unknown> = {};
  let placed = false;
  for (const [k, v] of Object.entries(doc)) {
    if (k === "permissions") {
      out[k] = perms;
      placed = true;
    } else if (k === "sandbox" && result.sandbox) {
      out[k] = { ...(v as object), ...result.sandbox };
    } else {
      out[k] = v;
    }
  }
  if (!placed) out.permissions = perms;
  if (result.sandbox && !("sandbox" in doc)) out.sandbox = { ...result.sandbox };

  const indent = existing ? detectIndent(existing) : 2;
  return { text: `${JSON.stringify(out, null, indent)}\n`, droppedRestrictions, keptRestrictions, droppedAllows };
}
