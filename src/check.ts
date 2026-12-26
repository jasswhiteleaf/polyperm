import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createTwoFilesPatch } from "diff";
import { type CompileOptions, type CompileResult, compile } from "./compile.js";
import { editedSections, LOCK_PATH, parseLock } from "./lock.js";

/**
 * `polyperm check`: do the native files say what polyperm.yaml says? Made for
 * CI, so it writes nothing and fails on any difference `compile` would write.
 */

export interface CheckedFile {
  target: string;
  path: string;
  /** missing: compile would create it. differs: compile would change it. */
  status: "ok" | "differs" | "missing";
  /** Sections changed by hand since the last compile, going by polyperm.lock.json. */
  edited: string[];
  /** Unified diff from the file on disk to what compile would write. Empty when ok. */
  diff: string;
}

export interface CheckResult {
  ok: boolean;
  files: CheckedFile[];
  /** Problems that would stop compile. Any of them fails the check. */
  blockers: string[];
  compiled: CompileResult;
}

/** Git on Windows may check files out with CRLF. That is no drift. */
const lf = (text: string) => text.replace(/\r\n/g, "\n");

export function check(opts: Omit<CompileOptions, "force"> = {}): CheckResult {
  const root = resolve(opts.root ?? (opts.file ? dirname(resolve(opts.file)) : process.cwd()));
  const compiled = compile({ ...opts, root, force: false });
  const read = (path: string) => (existsSync(join(root, path)) ? readFileSync(join(root, path), "utf8") : undefined);
  const lock = parseLock(read(LOCK_PATH) ?? "");

  const files = compiled.files.map((f): CheckedFile => {
    const base = { target: f.target, path: f.path };
    const now = f.unchanged ? f.text : read(f.path);
    if (now !== undefined && lf(now) === lf(f.text)) return { ...base, status: "ok", edited: [], diff: "" };
    const diff = createTwoFilesPatch(now === undefined ? "/dev/null" : `on disk: ${f.path}`, `from the policy: ${f.path}`, lf(now ?? ""), lf(f.text), "", "", { context: 3 });
    return {
      ...base,
      status: now === undefined ? "missing" : "differs",
      edited: lock && now !== undefined ? editedSections(lock, f.path, now) : [],
      // The first line is only a row of "=", and each header ends in an empty timestamp.
      diff: diff.replace(/^=+\n/, "").replace(/^((?:---|\+\+\+) .*)\t$/gm, "$1"),
    };
  });
  return { ok: !compiled.blockers.length && files.every((f) => f.status === "ok"), files, blockers: compiled.blockers, compiled };
}

/** A file in a pull request can hold escape codes that would hide part of the diff in a terminal or a CI log. */
export function visible(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function checkText(result: CheckResult): string {
  const out: string[] = [];
  const bad = result.files.filter((f) => f.status !== "ok");
  for (const f of bad) {
    const cause = f.status === "missing" ? "is missing" : f.edited.length ? `was edited by hand (${f.edited.join(", ")})` : "doesn't match polyperm.yaml";
    out.push(`${f.path} ${cause}`, visible(f.diff).trimEnd(), "");
  }
  if (result.ok) out.push(`Every file matches polyperm.yaml (${result.files.length} checked).`);
  else if (bad.length) {
    out.push(
      `${bad.length} of ${result.files.length} files ${bad.length === 1 ? "doesn't" : "don't"} match polyperm.yaml.`,
      ...(result.blockers.length
        ? ["Fix the errors above, then run `polyperm compile` and commit the result."]
        : ["To keep a hand edit, put it in polyperm.yaml. Then run `polyperm compile` and commit the result."]),
    );
  }
  return out.length ? `${out.join("\n")}\n` : "";
}

export function checkJson(result: CheckResult) {
  return {
    ok: result.ok,
    files: result.files,
    blockers: result.blockers,
    warnings: result.compiled.diagnostics.map((d) => ({ ...(d.source ? { source: d.source } : {}), message: d.message })),
  };
}
