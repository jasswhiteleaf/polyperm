/**
 * Reads a shell command the way `polyperm test` needs to: which commands a
 * line runs, and whether anything in it is beyond a plain reading. It isn't a
 * shell parser. Whatever it can't read, it says so, and the caller must not
 * turn that into an "allow".
 */

export interface ShellReading {
  /** The commands joined by `&&`, `||`, `;`, `|`, `&` or a newline. */
  parts: string[];
  /** Commands inside `$(...)`, backticks, `( )` and `<( )`. */
  nested: string[];
  /** No redirect, substitution, group, control flow or broken quote. */
  plain: boolean;
  /**
   * Codex splits the line and checks each command. It does so only for plain
   * words and quotes joined by `&&`, `||`, `;` and `|`: a `*`, `~`, `$HOME`
   * or `A=1` anywhere makes it treat the whole line as one opaque script.
   * From codex-rs/shell-command/src/bash.rs at rust-v0.177.4, Dec 25, 2026.
   */
  codexSplits: boolean;
}

const KEYWORDS = /^(?:(?:if|then|elif|else|do|while|until|fi|done|time|!|\{|\})(?:\s+|$))+/;
const CONTROL = /^(?:if|then|elif|else|fi|for|while|until|do|done|case|esac|select|function|\{|\}|!|\[\[)(?:\s|$)/;

export function readCommand(text: string): ShellReading {
  const parts: string[] = [];
  const nested: string[] = [];
  let plain = true;
  let codexSplits = true;
  let cur = "";
  const src = text.replace(/\r\n/g, "\n").replace(/\\\n/g, " ");

  const push = () => {
    const part = cur.trim();
    cur = "";
    if (!part) return;
    if (CONTROL.test(part)) plain = codexSplits = false;
    if (/^=|\s=/.test(part) || /^[A-Za-z_]\w*\+?=/.test(part)) codexSplits = false;
    const command = part.replace(KEYWORDS, "").trim();
    if (command) parts.push(command);
  };
  /** Read a nested command that opens at `start`, and return the index of its closing character. */
  const inner = (start: number, close: ")" | "`"): number => {
    plain = codexSplits = false;
    const end = findClose(src, start, close);
    const sub = readCommand(src.slice(start, end));
    nested.push(...sub.parts, ...sub.nested);
    return end;
  };

  let quote: '"' | "'" | undefined;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    const next = src[i + 1];
    if (quote === "'") {
      if (c === "'") quote = undefined;
      cur += c;
    } else if (c === "\\") {
      codexSplits = false;
      cur += c + (next ?? "");
      i++;
    } else if ((c === "$" || (!quote && (c === "<" || c === ">"))) && next === "(") {
      const end = inner(i + 2, ")");
      cur += src.slice(i, end + 1);
      i = end;
    } else if (c === "`") {
      const end = inner(i + 1, "`");
      cur += src.slice(i, end + 1);
      i = end;
    } else if (c === "$") {
      codexSplits = false;
      // $'...' and $"..." are quotes with their own escapes.
      if (!quote && (next === "'" || next === '"')) plain = false;
      cur += c;
    } else if (quote) {
      if (c === quote) quote = undefined;
      cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      cur += c;
    } else if (c === "(") {
      // A subshell, or a function or case pattern, which `plain` covers.
      push();
      i = inner(i + 1, ")");
    } else if (c === "<" || c === ">" || (c === "&" && next === ">")) {
      plain = codexSplits = false;
      cur += c;
      // 2>&1, &> and >&: the "&" and "|" here don't separate commands.
      if (next === "&" || next === "|" || c === "&") {
        cur += next;
        i++;
      }
    } else if (c === "&" || c === "|" || c === ";" || c === "\n") {
      if (c === "&" && next !== "&") codexSplits = false;
      if (c === "|" && next === "&") codexSplits = false;
      if (c === ";" && next === ";") plain = codexSplits = false;
      push();
      if (next === c || (c === "|" && next === "&")) i++;
    } else {
      if ("{}*?[]~^#".includes(c)) codexSplits = false;
      if (c === "#" && (cur === "" || /\s$/.test(cur))) plain = false;
      if (c === ")") plain = codexSplits = false;
      cur += c;
    }
  }
  if (quote) plain = codexSplits = false;
  push();
  // An operator with nothing after it is a syntax error.
  if (/(?:&&|\|\||\|)\s*$/.test(src)) plain = codexSplits = false;
  return { parts, nested, plain, codexSplits };
}

/** The index of the bracket or backtick that closes a substitution, or the end of the text. */
function findClose(src: string, start: number, close: ")" | "`"): number {
  let depth = 1;
  let quote: string | undefined;
  for (let i = start; i < src.length; i++) {
    const c = src[i]!;
    if (c === "\\" && quote !== "'") i++;
    else if (close === "`") {
      if (c === "`") return i;
    } else if (quote) {
      if (c === quote) quote = undefined;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return i;
  }
  return src.length;
}

/** Split into words, keeping quotes and escapes as written. */
function rawWords(command: string): string[] {
  return command.match(/(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s"'\\]|["'\\])+/gs) ?? [];
}

const unquote = (word: string) => word.replace(/^(['"])(.*)\1$/s, "$2");

/** Words a wrapper takes before the command it runs: its flags, their values, and a duration for `timeout`. */
const WRAPPER_VALUE_FLAGS: Record<string, RegExp> = {
  timeout: /^(?:-s|-k|--signal|--kill-after)$/,
  nice: /^(?:-n|--adjustment)$/,
  stdbuf: /^(?:-i|-o|-e)$/,
  env: /^(?:-u|-C|--unset|--chdir)$/,
  xargs: /^(?:-I|-n|-P|-L|-d|-a|-E|-s)$/,
  sudo: /^(?:-u|-g|-h|-p|-C|-r|-t|-U)$/,
};

/** Wrappers Claude Code drops before it matches any rule, allow included, per its docs (Dec 25, 2026). */
export const CLAUDE_STRIPS = new Set(["timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob"]);
const SEEN_THROUGH = new Set([...CLAUDE_STRIPS, "env", "xargs", "sudo", "exec"]);

/** The command inside one wrapper, or undefined when there is none. */
function unwrapOnce(command: string, wrappers: Set<string>): string | undefined {
  const words = rawWords(command);
  const name = unquote(words[0] ?? "").split("/").pop()!;
  let i = 0;
  if (/^[A-Za-z_]\w*\+?=/.test(words[0] ?? "")) {
    // `A=1 cmd` is what `env A=1 cmd` does, so only an agent that sees through env sees through it.
    if (!wrappers.has("env")) return undefined;
    while (i < words.length && /^[A-Za-z_]\w*\+?=/.test(words[i]!)) i++;
  } else {
    if (!wrappers.has(name)) return undefined;
    // `command -v x` looks a command up. It doesn't run it.
    if (name === "command" && /^-[vV]/.test(words[1] ?? "")) return undefined;
    i = 1;
    const valueFlags = WRAPPER_VALUE_FLAGS[name];
    while (i < words.length && (words[i]!.startsWith("-") || (name === "env" && /^\w+=/.test(words[i]!)))) {
      i += words[i] !== "--" && valueFlags?.test(words[i]!) ? 2 : 1;
      if (words[i - 1] === "--") break;
    }
    if (name === "timeout") i++;
  }
  return i < words.length ? words.slice(i).join(" ") : undefined;
}

/** The command with the wrappers in `wrappers` taken off, one more at a time. The first is the command itself. */
export function unwrap(command: string, wrappers: Set<string>): string[] {
  const out = [command];
  for (let next = unwrapOnce(command, wrappers); next !== undefined && out.length < 20; next = unwrapOnce(next, wrappers)) out.push(next);
  return out;
}

/** The command without its redirects and without quotes around plain words: what it runs, not how it was typed. */
export function bareWords(command: string): string {
  let out = "";
  for (let i = 0; i < command.length; ) {
    const rest = command.slice(i);
    const redirect = /^(?:&>>?|\d*(?:>>|>\||>&|<<<|<<-?|<&|>|<))\s*(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s"'\\<>])*/s.exec(rest);
    if (redirect && (!/^\d/.test(rest) || i === 0 || /\s/.test(command[i - 1]!))) {
      out += " ";
      i += redirect[0].length;
      continue;
    }
    const chunk = /^(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|.)/s.exec(rest)![0];
    out += chunk;
    i += chunk.length;
  }
  // Keep quotes that hold more than a plain word: "a b" is one word, not two.
  return rawWords(out).map((w) => w.replace(/(['"])([\w./:@%+=,-]+)\1/g, "$2")).join(" ");
}

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);

/**
 * Every spelling of a command that Claude Code and Grok Build were seen to
 * check a deny against: behind env, xargs and other wrappers, by its full
 * path, with a redirect or quotes, and inside `bash -c "..."`. Tested, see
 * docs/agents and scripts/verify-*.
 */
export function seenThrough(command: string): string[] {
  const out = new Set<string>();
  const visit = (cmd: string, depth: number) => {
    for (const form of [...unwrap(cmd, SEEN_THROUGH), ...unwrap(bareWords(cmd), SEEN_THROUGH)]) {
      out.add(form);
      const words = rawWords(form);
      const first = unquote(words[0] ?? "");
      const name = first.split("/").pop()!;
      if (name !== words[0]) out.add([name, ...words.slice(1)].join(" "));
      if (!SHELLS.has(name) || depth > 4) continue;
      const at = words.findIndex((w, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(w));
      if (at === -1 || !words[at + 1]) continue;
      const sub = readCommand(unquote(words[at + 1]!));
      for (const s of [...sub.parts, ...sub.nested]) visit(s, depth + 1);
    }
  };
  visit(command, 0);
  return [...out];
}

/** The plain text of each word, for spotting file names and URLs in a command. */
export function plainWords(command: string): string[] {
  return rawWords(command).map((w) => w.replace(/['"\\]/g, "")).filter(Boolean);
}

/**
 * Codex asks before an `rm` with a force flag, whatever the rules say, unless
 * a rule already decides. It looks inside lines it can't split too, but not
 * past `timeout`, `command`, `xargs` or `\rm`. Tested on Codex 0.177.4,
 * Dec 26, 2026. When unsure this says no: "asks" would sound safer than what
 * may happen.
 */
export function codexForcedRm(command: string): boolean {
  let words = rawWords(command);
  while (/^[A-Za-z_]\w*=/.test(words[0] ?? "")) words = words.slice(1);
  if (unquote(words[0] ?? "") === "env") {
    words = words.slice(1);
    while (/^[A-Za-z_]\w*=/.test(words[0] ?? "")) words = words.slice(1);
  }
  if (!/^(?:[\w./-]*\/)?rm$/.test(unquote(words[0] ?? ""))) return false;
  const end = words.indexOf("--");
  return words.slice(1, end === -1 ? undefined : end).some((w) => /^(?:--force|-[A-Za-z]*f[A-Za-z]*)$/.test(unquote(w)));
}
