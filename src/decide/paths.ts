import { existsSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve } from "node:path";
import { pathMatches } from "../match/index.js";
import { claudePath } from "../targets/claude/rules.js";

/** A file, under every name a rule could know it by. */
export interface Location {
  /** Polyperm spellings: from the repository root when it is inside, then `~/`, then `//` absolute. */
  spellings: string[];
  /** Is it inside the repository? */
  inside: boolean;
  /** Absolute, with forward slashes. */
  absolute: string;
  /** Where the file really is, when a link leads somewhere else. */
  linksTo?: string;
}

const slashes = (p: string) => p.replace(/\\/g, "/");

export function locate(input: string, root: string, cwd = process.cwd(), home = homedir()): Location {
  // `//etc/hosts` is Polyperm's own spelling of an absolute path.
  const typed = input.startsWith("//") ? input.slice(1) : input;
  const abs = typed === "~" || typed.startsWith("~/") ? resolve(home, `.${typed.slice(1)}`) : resolve(cwd, typed);
  const within = (dir: string) => {
    const rel = relative(dir, abs);
    return rel.split(/[\\/]/)[0] === ".." || isAbsolute(rel) ? undefined : slashes(rel) || ".";
  };
  const fromRoot = within(root);
  const fromHome = within(home);
  const spellings = [
    ...(fromRoot !== undefined ? [fromRoot] : []),
    ...(fromHome !== undefined ? [`~/${fromHome}`] : []),
    // C:\x becomes //c/x, the form Claude Code and Polyperm patterns share.
    claudePath(/^[A-Za-z]:/.test(abs) ? abs : `/${abs}`),
  ];
  const linksTo = linkTarget(abs, root);
  return { spellings, inside: fromRoot !== undefined, absolute: slashes(abs), ...(linksTo ? { linksTo } : {}) };
}

/** Follow links below the root, so that a root that is itself behind a link (as /tmp is on macOS) isn't news. */
function linkTarget(abs: string, root: string): string | undefined {
  try {
    if (!existsSync(abs)) return undefined;
    const real = realpathSync(abs);
    const rel = relative(root, abs);
    const plain = rel.startsWith("..") || isAbsolute(rel) ? abs : resolve(realpathSync(root), rel);
    return real === plain ? undefined : real;
  } catch {
    return undefined;
  }
}

/**
 * Does a path rule cover this spelling of a path? A rule anchored outside the
 * repository (`~/`, `//`) only covers paths spelled the same way, and a rule
 * without an anchor only covers the repository.
 */
export function pathRuleMatches(pattern: string, value: string): boolean {
  const p = claudePath(pattern);
  const anchor = (s: string) => (s.startsWith("//") ? "//" : s.startsWith("~/") ? "~/" : "");
  const kind = anchor(p);
  if (kind !== anchor(value)) return false;
  // The "x/" keeps an outside pattern anchored: gitignore lets a bare name match at any depth.
  return kind ? pathMatches(`x/${p.slice(2)}`, `x/${value.slice(2)}`) : pathMatches(p, value);
}
