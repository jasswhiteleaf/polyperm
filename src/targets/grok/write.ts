import { applyEdits, modify, parse as parseJsonc, type ParseError, printParseErrorCode } from "jsonc-parser";
import { parse as parseToml } from "smol-toml";
import { type Markers, removeBlock } from "../blocks.js";
import { type GrokCompileResult, type GrokProfile, GROK_CONFIG_PATH, GROK_PROFILE, GROK_SANDBOX_PATH } from "./compile.js";
import { WINDOW_PATH, type WindowCompileResult } from "./window.js";

/**
 * Writers for Grok Build's files. Polyperm owns one marked block at the end of
 * .grok/config.toml and one at the end of .grok/sandbox.toml, and the two
 * allowlists in .cursor/permissions.json. Everything else keeps its bytes.
 */

const RULES: Markers = {
  start: "# >>> polyperm rules (generated from polyperm.yaml; edit that file, not this block)",
  end: "# <<< polyperm rules",
};
const PROFILE: Markers = {
  start: "# >>> polyperm profile (generated from polyperm.yaml; edit that file, not this block)",
  end: "# <<< polyperm profile",
};

export interface GrokMerge {
  /** Undefined when there is nothing to write and no file to clean up. */
  text: string | undefined;
  /** Problems that stop the write. */
  blockers: string[];
}

/** A TOML basic string. JSON string escapes are valid TOML. */
const str = (s: string) => JSON.stringify(s);

function list(key: string, items: string[]): string[] {
  return items.length ? [`${key} = [`, ...items.map((i) => `  ${str(i)},`), "]"] : [`${key} = []`];
}

function ruleLines(result: GrokCompileResult): string[] {
  const { deny, ask, allow } = result.permission;
  const out = ["[permission]"];
  if ([...deny, ...ask, ...allow].some((r) => /\((\S*?)\[[A-Za-z0-9]\]/.test(r))) {
    out.push('# "[g]it status" means exactly "git status": without a wildcard, Grok would match longer commands too.');
  }
  for (const [key, items] of [["deny", deny], ["ask", ask], ["allow", allow]] as const) if (items.length) out.push(...list(key, items));
  return out;
}

function profileLines(profile: GrokProfile): string[] {
  const out = [
    `# Use it with: grok --sandbox ${GROK_PROFILE}`,
    `[profiles.${GROK_PROFILE}]`,
    'extends = "workspace"',
  ];
  if (profile.deny.length) out.push(...list("deny", profile.deny));
  if (profile.network) {
    out.push("", `[profiles.${GROK_PROFILE}.network]`, `default = ${str(profile.network.default)}`);
    out.push(...list("allow", profile.network.allow), ...list("deny", profile.network.deny));
  }
  return out;
}

type Table = Record<string, unknown>;
const isTable = (v: unknown): v is Table => !!v && typeof v === "object" && !Array.isArray(v);

function mergeToml(existing: string | undefined, path: string, markers: Markers, lines: string[] | undefined, conflict: (user: Table) => string | undefined): GrokMerge {
  const removed = removeBlock((existing ?? "").replace(/\r\n/g, "\n"), markers);
  if (removed.error) {
    return { text: existing, blockers: [`${path} has a broken polyperm block: ${removed.error}. Fix or remove it, then compile again.`] };
  }
  const user = removed.text.trimEnd();
  let parsed: Table;
  try {
    parsed = parseToml(user) as Table;
  } catch (e) {
    return { text: existing, blockers: [`${path} isn't valid TOML outside the polyperm block (${(e as Error).message.split("\n")[0]}). Fix it, then compile again.`] };
  }
  if (!lines) return { text: existing === undefined ? undefined : user ? `${user}\n` : "", blockers: [] };
  const text = `${user ? `${user}\n\n` : ""}${[markers.start, ...lines, markers.end].join("\n")}\n`;
  try {
    parseToml(text);
  } catch (e) {
    // The usual cause is the same table written twice, once by hand.
    const clash = conflict(parsed);
    if (clash) return { text: existing, blockers: [clash] };
    return { text: existing, blockers: [`Polyperm built an invalid ${path} (${(e as Error).message.split("\n")[0]}). Please report this; nothing was written.`] };
  }
  return { text, blockers: [] };
}

/** Merge Polyperm's rules into an existing .grok/config.toml. */
export function mergeGrokConfig(existing: string | undefined, result: GrokCompileResult): GrokMerge {
  return mergeToml(existing, GROK_CONFIG_PATH, RULES, ruleLines(result), (user) =>
    "permission" in user
      ? `${GROK_CONFIG_PATH} already has its own [permission] rules, and TOML allows only one such table. Move them to polyperm.yaml, or to ~/.grok/config.toml if they are only yours, then compile again.`
      : undefined,
  );
}

/** Merge the polyperm profile into an existing .grok/sandbox.toml. */
export function mergeGrokSandbox(existing: string | undefined, result: GrokCompileResult): GrokMerge {
  return mergeToml(existing, GROK_SANDBOX_PATH, PROFILE, result.profile && profileLines(result.profile), (user) =>
    isTable(user.profiles) && GROK_PROFILE in user.profiles
      ? `${GROK_SANDBOX_PATH} already defines [profiles.${GROK_PROFILE}]. Polyperm owns that profile. Rename yours.`
      : undefined,
  );
}

export interface WindowMerge extends GrokMerge {
  /** Hand-written allowlist entries that would be removed (this only tightens). */
  droppedAllows: string[];
}

/** Set the two allowlists in an existing .cursor/permissions.json, which may hold comments. */
export function mergeWindow(existing: string | undefined, result: WindowCompileResult): WindowMerge {
  const next = { terminalAllowlist: result.terminalAllowlist, mcpAllowlist: result.mcpAllowlist };
  const droppedAllows: string[] = [];
  const has = Object.values(next).some((v) => v !== undefined);
  if (!has) return { text: existing, blockers: [], droppedAllows };

  let text = existing?.trim() ? existing : "{}\n";
  const errors: ParseError[] = [];
  const doc: unknown = parseJsonc(text, errors, { allowTrailingComma: true });
  if (errors.length || !isTable(doc)) {
    const what = errors.length ? printParseErrorCode(errors[0]!.error) : "it must hold an object";
    return { text: existing, blockers: [`${WINDOW_PATH} isn't valid JSON (${what}). Fix it, then compile again.`], droppedAllows };
  }
  const indent = /^([ \t]+)(?=")/m.exec(text)?.[1] ?? "  ";
  const formattingOptions = { insertSpaces: !indent.includes("\t"), tabSize: indent.length, eol: text.includes("\r\n") ? "\r\n" : "\n" };
  for (const [key, entries] of Object.entries(next)) {
    if (entries === undefined) continue;
    const old = Array.isArray(doc[key]) ? (doc[key] as unknown[]).map(String) : [];
    droppedAllows.push(...old.filter((o) => !entries.includes(o)));
    if (Array.isArray(doc[key]) && JSON.stringify(doc[key]) === JSON.stringify(entries)) continue;
    text = applyEdits(text, modify(text, [key], entries, { formattingOptions }));
  }
  return { text, blockers: [], droppedAllows };
}
