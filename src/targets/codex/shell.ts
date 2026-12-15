/**
 * Polyperm shell pattern -> Codex prefix_rule pattern.
 *
 * Codex rules compare the command's argument list, word by word, from the
 * start. There are no wildcards: a rule matches any command that begins with
 * its words. Checked against Codex 0.177.4 (`codex execpolicy check`) on
 * Dec 14, 2026. See docs/agents/codex.md.
 */
import { normaliseShellPattern } from "../../match/index.js";

export type PrefixResult =
  | {
      ok: true;
      tokens: string[];
      /** True when the Polyperm pattern matches only the exact command, but Codex matches any longer one too. */
      widened: boolean;
    }
  | { ok: false; reason: string };

/** Shells that Codex itself runs commands through (`bash -lc "..."`). */
export const WRAPPER_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);

/** Directories added as alternatives for a bare program name, so "/usr/bin/rm" meets the same rule as "rm". */
export const PROGRAM_DIRS = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/** Split a pattern into words, honouring simple single and double quotes. */
export function splitWords(text: string): string[] | undefined {
  const words: string[] = [];
  let cur = "";
  let inWord = false;
  let quote: '"' | "'" | undefined;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === quote) quote = undefined;
      else if (c === "\\" && quote === '"' && i + 1 < text.length) cur += text[++i];
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      inWord = true;
    } else if (c === "\\" && i + 1 < text.length) {
      cur += text[++i];
      inWord = true;
    } else if (/\s/.test(c)) {
      if (inWord) words.push(cur);
      cur = "";
      inWord = false;
    } else {
      cur += c;
      inWord = true;
    }
  }
  if (quote) return undefined;
  if (inWord) words.push(cur);
  return words;
}

const NO_WILDCARD =
  "Codex rules match whole words from the start of a command and have no wildcards, so a `*` anywhere but at the very end can't be written as a Codex rule.";

export function shellPrefix(pattern: string): PrefixResult {
  const p = normaliseShellPattern(pattern);
  const stars = (p.match(/\*/g) ?? []).length;
  let head = p;
  let widened = true;
  if (stars === 1 && p.endsWith(" *")) {
    head = p.slice(0, -2);
    widened = false;
  } else if (stars > 0) {
    return { ok: false, reason: NO_WILDCARD };
  }
  const words = splitWords(head);
  if (!words || words.length === 0) {
    return { ok: false, reason: NO_WILDCARD };
  }
  if (words.some((w) => w.includes("*"))) return { ok: false, reason: NO_WILDCARD };
  if (/[|;&<>`$()]/.test(head)) {
    return {
      ok: false,
      reason:
        "Codex rules match a single command's words. A pattern with a pipe, redirect or `$(...)` can't be written as one; Codex splits simple chains such as `a && b` and checks each part on its own.",
    };
  }
  return { ok: true, tokens: words, widened };
}

/**
 * The first word of a prefix rule, with absolute-path alternatives for a bare
 * program name. Codex compares the first word exactly, so without these
 * "/usr/bin/rm -rf" would miss a rule for "rm -rf".
 */
export function firstWordAlternatives(word: string): string[] {
  if (word.includes("/")) return [word];
  return [word, ...PROGRAM_DIRS.map((d) => `${d}/${word}`)];
}
