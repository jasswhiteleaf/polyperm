import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { compile } from "../src/compile.js";
import { type Outcome, type TestKind, guessKinds, testInput, testText } from "../src/decide/index.js";
import { resource } from "../src/decide/opencode.js";
import { bareWords, readCommand, seenThrough } from "../src/decide/shell.js";

const ALL = "targets: [claude, codex, grok-build, opencode]\n";

function setup(policy: string, files: Record<string, string> = {}) {
  const root = mkdtempSync(join(tmpdir(), "polyperm-decide-"));
  writeFileSync(join(root, "polyperm.yaml"), `version: 1\n${ALL}${policy}`);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  const result = compile({ root });
  const test = (input: string, kind?: TestKind) => testInput(result, input, { root, cwd: root, ...(kind ? { kind } : {}) });
  /** Outcome per agent, for the first (or the given) answer. */
  const outcomes = (input: string, kind?: TestKind, at = 0) =>
    Object.fromEntries(test(input, kind)[0]!.answers[at]!.agents.map((a) => [a.target, a.outcome])) as Record<string, Outcome>;
  return { root, result, test, outcomes };
}

describe("reading a command", () => {
  it("splits chains and finds nested commands", () => {
    expect(readCommand("a 1 && b || c; d | e & f\ng").parts).toEqual(["a 1", "b", "c", "d", "e", "f", "g"]);
    expect(readCommand("echo 'a && b' \"c; d\" e\\;f").parts).toEqual(["echo 'a && b' \"c; d\" e\\;f"]);
    expect(readCommand('echo "$(rm x; ls)" `pwd` <(cat y)').nested).toEqual(["rm x", "ls", "pwd", "cat y"]);
    expect(readCommand("(cd a && rm b)")).toMatchObject({ parts: [], nested: ["cd a", "rm b"], plain: false });
    expect(readCommand("for f in *; do rm $f; done").parts).toContain("rm $f");
    expect(readCommand("if true; then sudo ls; fi").parts).toContain("sudo ls");
    expect(readCommand("ls 2>&1 | wc").parts).toEqual(["ls 2>&1", "wc"]);
  });

  it("knows what it can't read plainly", () => {
    for (const c of ["a > b", "a $(b)", "a `b`", "(a)", "a 'b", "a &&", "while a; do b; done", "{ a; }", "f() { a; }", "a # b"]) expect(readCommand(c).plain, c).toBe(false);
    for (const c of ["a b", "a && b | c", "a 'x > y'", "a $HOME", "a *.ts"]) expect(readCommand(c).plain, c).toBe(true);
  });

  it("follows Codex's rules for which lines it splits", () => {
    for (const c of ["ls -1", "ls && pwd; echo 'hi there' | wc -l", 'echo "a b"', "echo 'a*b $x'"]) expect(readCommand(c).codexSplits, c).toBe(true);
    for (const c of ["rm -rf *", "rm ~/x", "rm $X", "A=1 rm x", "a & b", "a > b", "(a)", "a {b,c}", 'a "$b"', "a \\b", "! a"]) expect(readCommand(c).codexSplits, c).toBe(false);
  });

  it("takes off redirects and plain quotes", () => {
    for (const [c, want] of [["a b > out", "a b"], ["a b 2>&1", "a b"], ["a>out b", "a b"], ["a &> x", "a"], ["a 'b' \"c d\" '>'", 'a b "c d" \'>\''], ["a v2 < 'my file' c", "a v2 c"]]) expect(bareWords(c!), c).toBe(want);
  });

  it("looks inside wrappers", () => {
    for (const c of ["env A=1 rm x", "/bin/rm x", "sudo -u root rm x", "timeout -s KILL 5 rm x", "nice -n 5 rm x", "xargs -n 1 rm x", "bash -lc 'ls; rm x'", 'env bash -c "rm x"', "A=1 rm x", "command rm x"]) expect(seenThrough(c), c).toContain("rm x");
    for (const c of ["command -v rm x", 'eval "rm x"', "echo rm x"]) expect(seenThrough(c), c).not.toContain("rm x");
  });
});

describe("polyperm test: commands", () => {
  const t = setup("shell:\n  allow: [make *]\n  ask: [git push *]\n  deny: [rm -rf *]\n");

  it("agrees with what the real agents did (scripts/verify-*, docs/agents)", () => {
    // Blocked by Claude Code 2.1.346 and Grok Build 1.0.116.
    for (const c of ["rm -rf zz", "/bin/rm -rf zz", "env A=1 rm -rf zz", "timeout 5 rm -rf zz", "echo zz | xargs rm -rf", "bash -c 'rm -rf zz'", "cd /tmp && rm -rf zz", "echo $(rm -rf zz)"]) {
      expect(t.outcomes(c), c).toMatchObject({ claude: "deny", "grok-build": "deny" });
    }
    // These got past both.
    for (const c of ["rm -r -f zz", "eval 'rm -rf zz'", "echo 'rm -rf zz' | sh"]) {
      const o = t.outcomes(c);
      expect([o.claude, o["grok-build"]], c).not.toContain("deny");
    }
    // OpenCode 1.19.6 and 2.6.7: chains and $(...) yes, wrappers no.
    for (const c of ["a && rm -rf x", "echo $(rm -rf x)", "(rm -rf x)", "a | rm -rf x"]) expect(t.outcomes(c).opencode, c).toBe("deny");
    for (const c of ["env rm -rf x", 'bash -c "rm -rf x"', "eval 'rm -rf x'"]) expect(t.outcomes(c).opencode, c).toBe("ask");
    // An exact rule, Dec 26, 2026: Claude Code 2.1.358 and Grok 1.0.116 hold it, OpenCode compares the text.
    const e = setup("unmatched: allow\nshell:\n  deny: [touch zz]\n");
    for (const c of ["touch zz > out", "touch zz 2>&1", "touch 'zz'", "touch  zz", "A=1 touch zz"]) {
      const answer = e.test(c, "command")[0]!.answers[0]!;
      expect(e.outcomes(c, "command"), c).toMatchObject({ claude: "deny", "grok-build": "deny" });
      expect(answer.agents.find((a) => a.target === "opencode")!.outcome, c).not.toBe("deny");
    }
    for (const c of ["(touch zz)", "if true; then touch zz; fi", "touch zz &", "{ touch zz; }"]) {
      expect(e.outcomes(c, "command"), c).toMatchObject({ claude: "deny", "grok-build": "deny", opencode: "deny" });
    }
    // Codex splits only plain words.
    expect(t.outcomes("ls && rm -rf x").codex).toBe("deny");
    expect(t.outcomes("git push $X").codex).toBe("sandbox");
    // Codex 0.177.4 has its own check for a forced rm, which asks.
    for (const c of ["rm -rf *", "A=1 rm -rf x", "echo $(rm -rf x)", "rm -f x"]) expect(t.outcomes(c).codex, c).toBe("ask");
    for (const c of ["rm -r *", "timeout 5 rm -rf *", "\\\\rm -rf *", "rm -- -f *"]) expect(t.outcomes(c).codex, c).toBe("sandbox");
  });

  it("allows a chain only when every part is allowed", () => {
    expect(t.outcomes("make a && make b")).toMatchObject({ claude: "allow", "grok-build": "allow", opencode: "allow" });
    expect(t.outcomes("make a && curl x")).toMatchObject({ claude: "ask", "grok-build": "depends", opencode: "ask", "agents-window": "depends" });
    expect(t.test("make a && curl x")[0]!.answers[0]!.policy).toEqual({ action: "ask" });
    expect(Object.values(t.outcomes("make a > /etc/x"))).not.toContain("allow");
    expect(t.outcomes("timeout 5 make a").claude).toBe("allow");
  });

  it("marks an agent that is looser than the policy", () => {
    const agents = t.test("rm -rf *")[0]!.answers[0]!.agents;
    expect(agents.filter((a) => a.looser).map((a) => a.target)).toEqual(["codex", "agents-window"]);
    expect(testText(t.test("rm -rf *"))).toMatch(/Codex +asks +LOOSER than your policy\. Codex can't split/);
  });

  it("doesn't pass a command that names a denied file or host", () => {
    const u = setup('shell:\n  allow: ["*"]\nfiles:\n  read:\n    deny: [.env]\nnetwork:\n  deny: [evil.com]\n');
    for (const c of ["cat .env", "cp ./.env x", "tool --file=.env", "cat <.env", "curl https://evil.com/x"]) {
      expect(Object.values(u.outcomes(c)), c).not.toContain("allow");
      expect(u.test(c)[0]!.notes[0], c).toMatch(/names/);
    }
    expect(u.outcomes("cat a.txt").claude).toBe("allow");
  });

  it("turns an ask into a refusal in Claude Code's dontAsk mode", () => {
    const u = setup("unmatched: deny\nshell:\n  ask: [git push *]\n");
    expect(u.outcomes("git push")).toMatchObject({ claude: "deny", codex: "ask", opencode: "ask" });
  });

  it("counts rules compile keeps in .claude/settings.json", () => {
    const u = setup("shell:\n  allow: [ls]\n", { ".claude/settings.json": '{"permissions":{"deny":["WebFetch"]}}' });
    expect(u.outcomes("example.com", "host").claude).toBe("deny");
  });
});

describe("polyperm test: files, hosts and MCP tools", () => {
  const t = setup(
    `unmatched: ask
files:
  read:
    deny: [.env, ~/.ssh/**, //etc/shadow]
  write:
    allow: [src/**]
    deny: [src/gen/**]
network:
  allow: [registry.npmjs.org]
  deny: ["*"]
mcp:
  github:
    allow: [get_*]
    deny: [delete_*]
`,
  );

  it("answers for reading and for writing", () => {
    for (const f of [".env", "a/b/.env", "~/.ssh/id_rsa", join(homedir(), ".ssh/id_rsa")]) {
      for (const at of [0, 1]) {
        const { "agents-window": win, ...rest } = t.outcomes(f, "file", at);
        expect(new Set(Object.values(rest)), `${f} ${at}`).toEqual(new Set(["deny"]));
        expect(win).toBe("depends");
      }
    }
    expect(t.outcomes("src/a.ts", "file", 1)).toMatchObject({ claude: "allow", codex: "allow", "grok-build": "allow", opencode: "allow" });
    expect(t.outcomes("src/gen/a.ts", "file", 1)).toMatchObject({ claude: "deny", codex: "deny", "grok-build": "deny", opencode: "deny" });
    expect(t.outcomes("../elsewhere/a.ts", "file", 1)).toMatchObject({ claude: "ask", codex: "ask", opencode: "ask" });
  });

  it.skipIf(process.platform === "win32")("knows an absolute path and follows a link", () => {
    expect(t.outcomes("/etc/shadow")).toMatchObject({ claude: "deny", codex: "deny", "grok-build": "deny", opencode: "deny" });
    expect(t.outcomes(join(t.root, "src/a.ts"), undefined, 1).claude).toBe("allow");
    expect(t.test("src/a.ts")[0]!.notes).toEqual([]);
    writeFileSync(join(t.root, ".env"), "");
    symlinkSync(join(t.root, ".env"), join(t.root, "link"));
    expect(t.test("link", "file")[0]!.notes[0]).toMatch(/leads to .*\.env/);
  });

  it("puts a named host before the catch-all", () => {
    expect(t.test("registry.npmjs.org", "host")[0]!.answers[0]!.policy.action).toBe("allow");
    const other = t.test("https://evil.com/x")[0]!;
    expect(other).toMatchObject({ kind: "host", answers: [{ value: "evil.com", policy: { action: "deny" } }] });
    // Claude Code only prompts for an unlisted host, so this has to be flagged.
    expect(other.answers[0]!.agents.find((a) => a.target === "claude")).toMatchObject({ outcome: "ask", looser: true, level: "prompt-only" });
    expect(other.answers[0]!.agents.find((a) => a.target === "codex")).toMatchObject({ outcome: "deny", looser: false });
  });

  it("answers for MCP tools", () => {
    expect(t.outcomes("github:delete_repo")).toMatchObject({ claude: "deny", codex: "depends", "grok-build": "deny", opencode: "deny" });
    expect(t.outcomes("github:get_issue")).toMatchObject({ claude: "allow", "grok-build": "allow", opencode: "allow", "agents-window": "allow" });
    expect(() => t.test("github", "mcp")).toThrow(/server:tool/);
  });
});

describe("OpenCode's name for a file on Windows", () => {
  it("is relative to the repository on the same drive", () => {
    expect(resource("src/a.ts", "v1", "C:/work/repo", "C:/Users/me")).toBe("src/a.ts");
    expect(resource("~/.ssh/id", "v1", "C:/work/repo", "C:/Users/me")).toBe("../../Users/me/.ssh/id");
    expect(resource("~/.ssh/id", "v2", "C:/work/repo", "C:/Users/me")).toBe("C:/Users/me/.ssh/id");
  });
});

describe("guessing what was typed", () => {
  it("never picks silently between a file and a host", () => {
    const cases: [string, TestKind[]][] = [
      ["git push origin main", ["command"]],
      ["npm", ["command"]],
      [".env", ["file"]],
      ["src/a.ts", ["file"]],
      ["~/.ssh/id", ["file"]],
      ["https://a.com/b", ["host"]],
      ["10.0.0.1", ["host"]],
      ["api.github.com", ["file", "host"]],
      ["github:get_issue", ["mcp"]],
    ];
    for (const [text, kinds] of cases) expect(guessKinds(text), text).toEqual(kinds);
    const t = setup("shell:\n  allow: [ls]\n", { "README.md": "" });
    expect(t.test("README.md").map((r) => r.kind)).toEqual(["file"]);
  });
});

/**
 * The one rule: what the policy denies or asks about never shows as a plain
 * pass. An agent that lets it through is marked looser, and Claude Code and
 * Grok, which check every command on a line, hold it.
 */
describe("never shows a deny as an allow", () => {
  const CMDS = ["rm -rf x", "git push", "git status", "make a", "sudo ls", "cat .env", "ls"];
  const JOIN = [" && ", "; ", " | ", " || ", "\n", " & "];
  const WRAP = [(c: string) => c, (c: string) => `$(${c})`, (c: string) => `(${c})`, (c: string) => `echo "$(${c})"`, (c: string) => `if true; then ${c}; fi`, (c: string) => `${c} > out`];
  const RULES = ["rm -rf *", "git push *", "git *", "make *", "sudo *", "*", "ls"];
  const list = fc.subarray(RULES, { maxLength: 3 });

  it("for random policies and lines", () => {
    fc.assert(
      fc.property(
        fc.record({ allow: list, ask: list, deny: list }),
        fc.constantFrom("ask", "allow", "deny"),
        fc.array(fc.tuple(fc.constantFrom(...CMDS), fc.constantFrom(...WRAP), fc.constantFrom(...JOIN)), { minLength: 1, maxLength: 3 }),
        (shell, unmatched, pieces) => {
          const line = pieces.map(([c, w, j], i) => w(c) + (i < pieces.length - 1 ? j : "")).join("");
          const t = setup(`unmatched: ${unmatched}\nshell: ${JSON.stringify(shell)}\n`);
          const { policy, agents } = t.test(line, "command")[0]!.answers[0]!;
          const covered = (rules: string[]) => pieces.some(([c]) => rules.some((r) => r === "*" || c === r || (r.endsWith(" *") && `${c} `.startsWith(r.slice(0, -1)))));
          if (covered(shell.deny)) expect(policy.action, line).toBe("deny");
          else if (covered(shell.ask)) expect(["ask", unmatched === "deny" ? "deny" : "ask"], line).toContain(policy.action);
          for (const a of agents) {
            const what = `${line}: ${a.target} ${a.outcome}, policy ${policy.action}`;
            if (policy.action === "allow") continue;
            if (["allow", "sandbox", "depends"].includes(a.outcome)) expect(a.looser, what).toBe(true);
            if (policy.rule && ["claude", "grok-build"].includes(a.target)) expect(a.looser, what).toBe(false);
          }
        },
      ),
      { numRuns: Number(process.env.NEVER_WEAKER_RUNS ?? 200) },
    );
  }, 120_000);
});
