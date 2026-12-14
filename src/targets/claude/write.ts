import type { ClaudeCompileResult } from "./compile.js";

export interface MergeOutcome {
  /** The new file text. */
  text: string;
  /**
   * Hand-written deny or ask rules in the existing file that the policy
   * doesn't contain. Writing would remove them, which weakens the file.
   */
  droppedRestrictions: string[];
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
  const droppedRestrictions = [
    ...list("deny").filter((r) => !next.deny.includes(r)),
    ...list("ask").filter((r) => !next.deny.includes(r) && !next.ask.includes(r)),
  ];
  const droppedAllows = list("allow").filter((r) => !next.allow.includes(r));

  // Rebuild permissions, keeping unknown keys in place.
  const perms: Record<string, unknown> = {};
  const owned: Record<string, unknown> = { ...next };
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
  return { text: `${JSON.stringify(out, null, indent)}\n`, droppedRestrictions, droppedAllows };
}
