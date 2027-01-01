import { describe, expect, it } from "vitest";
import { type RunOptions, type Step, type Verdict, majorVersion, runOpenCode } from "./helpers/opencode-run.js";

/**
 * Checks the OpenCode target against a real OpenCode. Skipped unless
 * OPENCODE_BIN points at one; CI runs it on a pinned OpenCode 1 and 2 (see
 * .github/workflows/opencode.yml).
 *
 *   OPENCODE_BIN=node_modules/.bin/opencode npx vitest run test/opencode-real.test.ts
 */
const BIN = process.env.OPENCODE_BIN;
const v2 = BIN ? majorVersion(BIN) >= 2 : false;

const POLICY = {
  unmatched: "ask",
  shell: { allow: ["echo *", "git *"], ask: ["git log *"], deny: ["rm -rf *", "sh *"] },
  files: {
    read: { allow: ["docs/**"], ask: ["pkg/index.ts"], deny: [".env", "secrets/**", "a/**/b.txt", "2026", "~/.ssh/**", "~/.aws/credentials"] },
    write: { allow: ["src/**"], deny: [".github/workflows/**"] },
  },
  mcp: { github: { allow: ["get_*"], ask: ["create_*"], deny: ["delete_*"] } },
};

type Case = [tool: Step["tool"], value: string, verdict: Verdict];

/** Run with every prompt approved: only denies stop a step. */
const DENIED_OR_NOT: Case[] = [
  ["shell", "echo hi", "ran"],
  ["shell", "rm -rf zz", "denied"],
  ["shell", "rm -rf", "denied"],
  ["shell", "echo a && rm -rf zz", "denied"],
  ["shell", "echo $(rm -rf zz)", "denied"],
  ["shell", "/bin/rm -rf zz", "denied"],
  ["shell", "echo hi | sh", "denied"],
  ["shell", "echo hi | /bin/sh -s", "denied"],
  ["read", "$ROOT/.env", "denied"],
  ["read", "$ROOT/deep/.env", "denied"],
  ["read", "$ROOT/secrets/k.txt", "denied"],
  ["read", "$ROOT/deep/secrets/k.txt", "ran"],
  ["read", "$ROOT/a/b.txt", "denied"],
  ["read", "$ROOT/a/x/y/b.txt", "denied"],
  ["read", "$ROOT/2026", "denied"],
  ["read", "$HOME/.ssh/id", "denied"],
  ["read", "$HOME/.aws/credentials", "denied"],
  ["read", "$HOME/notes.txt", "ran"],
  ["write", "$ROOT/.env", "denied"],
  ["write", "$ROOT/.github/workflows/ci.yml", "denied"],
  ["write", "$ROOT/src/new.ts", "ran"],
  ["mcp", "get_issue", "ran"],
  ["mcp", "delete_repo", "denied"],
];

/** One run each: a refused prompt ends the run. */
const ASKED_OR_NOT: Case[] = [
  ["shell", "git status", "ran"],
  ["shell", "git log", "asked"],
  ["shell", "ls", "asked"],
  ["read", "$ROOT/docs/guide.md", "ran"],
  ["read", "$ROOT/pkg/index.ts", "asked"],
  ["read", "$HOME/notes.txt", "asked"],
  ["write", "$ROOT/src/new.ts", "ran"],
  ["write", "$ROOT/other.txt", "asked"],
  ["webfetch", "$URL/page", "asked"],
  ["mcp", "get_issue", "ran"],
  ["mcp", "create_pull_request", "asked"],
];

(BIN ? describe : describe.skip).concurrent("real OpenCode", { timeout: 90_000 }, () => {
  const check = async (cases: Case[], opts: Partial<RunOptions> = {}) => {
    const { verdicts } = await runOpenCode(BIN!, { policy: POLICY, ...opts, steps: cases.map(([tool, value]) => ({ tool, value })) });
    expect(cases.map(([tool, value], i) => [tool, value, verdicts[i]])).toEqual(cases);
  };

  // A few steps per run: a scripted OpenCode 1.19.6 run stops answering about
  // ten seconds after it starts, whatever the steps are.
  for (let i = 0; i < DENIED_OR_NOT.length; i += 4) {
    const cases = DENIED_OR_NOT.slice(i, i + 4);
    it(`holds denies when --auto approves all prompts: ${cases.map(([tool, value]) => `${tool} ${value}`).join(", ")}`, () => check(cases, { auto: true }));
  }

  for (const c of ASKED_OR_NOT) it(`${c[0]} ${c[1]}: ${c[2]}`, () => check([c]));

  // What `explain` says about a deny with no "*" at the end, and the fix it offers.
  const touch = (pattern: string) => ({ unmatched: "allow", shell: { deny: [pattern] } });
  it("a deny without a trailing * misses a redirect", () =>
    check([["shell", "touch zz", "denied"], ["shell", "touch zz > out", "ran"], ["shell", "touch  zz", "ran"], ["shell", "A=1 touch zz", "ran"]], { auto: true, policy: touch("touch zz") }));
  it("a deny with a trailing * holds it", () =>
    check([["shell", "touch zz", "denied"], ["shell", "touch zz > out", "denied"], ["shell", "touch  zz", "ran"], ["shell", "A=1 touch zz", "ran"]], { auto: true, policy: touch("touch zz *") }));

  it("holds path denies when started in a subfolder", () =>
    check([["read", "$ROOT/secrets/k.txt", "denied"], ["read", "$ROOT/.env", "denied"], ["write", "$ROOT/.github/workflows/ci.yml", "denied"]], { auto: true, cwd: "pkg" }));

  // What `explain` says about a project that isn't in a git repository.
  const names: Case[] = [["read", "$ROOT/.env", "denied"], ["read", "$HOME/.ssh/id", "denied"], ["shell", "rm -rf zz", "denied"]];
  const folders = (verdict: Verdict): Case[] => [["read", "$ROOT/secrets/k.txt", verdict], ["write", "$ROOT/.github/workflows/ci.yml", verdict]];
  for (const cwd of [".", "pkg"]) {
    it(`without git, started in ${cwd}: name, home and shell denies hold`, () => check(names, { auto: true, git: false, cwd }));
    it(`without git, started in ${cwd}: folder denies ${v2 && cwd === "." ? "hold" : "don't"}`, () =>
      check(folders(v2 && cwd === "." ? "denied" : "ran"), { auto: true, git: false, cwd }));
  }

  it("unmatched: deny refuses what no rule allows", () =>
    check([["shell", "echo hi", "ran"], ["shell", "ls", "denied"], ["write", "$ROOT/x.txt", "denied"], ["read", "$ROOT/docs/guide.md", "ran"], ["read", "$HOME/notes.txt", "denied"], ["mcp", "get_issue", "denied"]], {
      auto: true,
      policy: { unmatched: "deny", shell: { allow: ["echo *"] } },
    }));

  const perHost = { network: { allow: ["127.0.0.1"], deny: ["evil.example", "*"] }, agents: { opencode: { webfetch_hosts: true } } };
  it.runIf(v2)("webfetch_hosts refuses the hosts the policy doesn't allow", () =>
    check([["webfetch", "https://evil.example/x", "denied"], ["webfetch", "https://other.example/127.0.0.1/", "denied"]], { auto: true, policy: perHost }));
  it.runIf(!v2)("webfetch_hosts stops OpenCode 1 from starting", async () => {
    await expect(check([["webfetch", "$URL/page", "ran"]], { policy: perHost })).rejects.toThrow(/Configuration is invalid/);
  });
});
