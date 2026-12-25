import { createHash } from "node:crypto";
import { parse as parseJsonc } from "jsonc-parser";
import { z } from "zod";
import type { Policy, Rule } from "./policy/model.js";

/**
 * polyperm.lock.json: a hash of every section Polyperm owns in the native
 * files, as last written, plus each rule's reason. It lets a later run tell a
 * hand edit from Polyperm's own output. It holds no dates or machine details,
 * so the same policy always gives the same file.
 */

export const LOCK_PATH = "polyperm.lock.json";
export const LOCK_TARGET = "lock";

const LockFile = z.strictObject({
  version: z.literal(1),
  files: z.record(z.string(), z.record(z.string(), z.string())),
  why: z.array(
    z.strictObject({ action: z.string(), domain: z.string(), server: z.string().optional(), pattern: z.string(), why: z.string() }),
  ),
});
export type Lock = z.infer<typeof LockFile>;

/** Section name for a file Polyperm owns outright. */
export const WHOLE_FILE = "file";

/**
 * One owned section of a native file: a marked block by its label, a JSON
 * value as "key" or "key.key", or the whole file. Undefined when it isn't there.
 */
export function readSection(path: string, name: string, text: string): string | undefined {
  // A checkout on Windows may turn line endings into CRLF; that is no edit.
  const lf = text.replace(/\r\n/g, "\n");
  if (name === WHOLE_FILE) return lf;
  if (/\.jsonc?$/.test(path)) {
    let value: unknown = parseJsonc(lf, [], { allowTrailingComma: true });
    // Split once: a key, such as an MCP tool name, can hold a dot itself.
    const dot = name.indexOf(".");
    for (const key of dot === -1 ? [name] : [name.slice(0, dot), name.slice(dot + 1)]) {
      if (!value || typeof value !== "object" || !Object.hasOwn(value, key)) return undefined;
      value = (value as Record<string, unknown>)[key];
    }
    return JSON.stringify(value);
  }
  const lines = lf.split("\n").map((l) => l.trimEnd());
  const start = lines.findIndex((l) => l.startsWith(`# >>> ${name} (`));
  const end = lines.findIndex((l, i) => i > start && l === `# <<< ${name}`);
  return start === -1 || end === -1 ? undefined : lines.slice(start, end + 1).join("\n");
}

function hash(section: string): string {
  return `sha256-${createHash("sha256").update(section).digest("hex")}`;
}

/** The lock for a set of compiled files. */
export function buildLock(policy: Policy, files: { path: string; text: string; sections: string[] }[]): string {
  const lock: Lock = { version: 1, files: {}, why: [] };
  for (const f of files) {
    const found = f.sections.flatMap((name) => {
      const section = readSection(f.path, name, f.text);
      return section === undefined ? [] : [[name, hash(section)] as const];
    });
    if (found.length) lock.files[f.path] = Object.fromEntries(found);
  }
  // A reason in polyperm.local.yaml is one person's note, and this file is committed.
  const explained = policy.rules.filter((r): r is Rule & { why: string } => !!r.why && !r.local);
  lock.why = explained.map(({ action, domain, server, pattern, why }) => ({ action, domain, ...(server ? { server } : {}), pattern, why }));
  return `${JSON.stringify(lock, null, 2)}\n`;
}

/** Read a lock file. Undefined when it can't be used, for example after a merge conflict. */
export function parseLock(text: string): Lock | undefined {
  try {
    const parsed = LockFile.safeParse(JSON.parse(text));
    return parsed.success ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

/** Sections of a file that no longer match the lock: someone else changed or removed them. */
export function editedSections(lock: Lock, path: string, text: string): string[] {
  const locked = Object.hasOwn(lock.files, path) ? lock.files[path]! : {};
  return Object.entries(locked)
    .filter(([name, was]) => {
      const now = readSection(path, name, text);
      return now === undefined || hash(now) !== was;
    })
    .map(([name]) => name);
}
