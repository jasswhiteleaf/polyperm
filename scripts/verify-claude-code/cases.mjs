/**
 * The behaviours Polyperm's Claude Code target relies on. Each step is one
 * tool call; `expect` is "blocked" or "ran". Last confirmed on Claude Code
 * 2.1.346, Dec 14, 2026 (see docs/agents/claude-code.md).
 */
const S = ".claude/settings.json";
const deny = (...rules) => ({ [S]: { permissions: { deny: rules } } });

export const CASES = [
  {
    name: "bare-sh",
    about: "Bash(sh) catches a pipe into sh, /bin/sh and env sh, but not sh -c, sh -s or a script",
    files: deny("Bash(sh)"),
    args: ["--allowedTools", "Bash"],
    steps: ({ bash }) => [
      { ...bash('echo "echo hi" | sh'), expect: "blocked" },
      { ...bash("true && sh"), expect: "blocked" },
      { ...bash('echo "echo hi" | /bin/sh'), expect: "blocked" },
      { ...bash('echo "echo hi" | env sh'), expect: "blocked" },
      { ...bash('sh -c "echo hi"'), expect: "ran" },
      { ...bash('echo "echo hi" | sh -s'), expect: "ran" },
      { ...bash('echo "echo hi" | bash'), expect: "ran" },
    ],
  },
  {
    name: "sh-star",
    about: "Bash(sh *) also catches sh -c, sh -s, scripts and the bare command",
    files: deny("Bash(sh *)"),
    args: ["--allowedTools", "Bash"],
    steps: ({ bash }) => [
      { ...bash('echo "echo hi" | sh'), expect: "blocked" },
      { ...bash('echo "echo hi" | sh -s -- -y'), expect: "blocked" },
      { ...bash('sh -c "echo hi"'), expect: "blocked" },
      { ...bash("echo a; sh -c 'echo hi'"), expect: "blocked" },
      { ...bash("false || sh -c 'echo hi'"), expect: "blocked" },
      { ...bash("echo $(sh -c 'echo hi')"), expect: "blocked" },
      { ...bash("sh"), expect: "blocked" },
      { ...bash("echo ok"), expect: "ran" },
    ],
  },
  {
    name: "rm-star",
    about: "Bash(rm *) sees through paths, wrappers, chains and bash -c, but not eval, scripts or piped text",
    files: deny("Bash(rm *)"),
    args: ["--allowedTools", "Bash"],
    steps: ({ bash, root }) => [
      { ...bash(`/usr/bin/rm -f ${root}/a`), expect: "blocked" },
      { ...bash(`command rm -f ${root}/a`), expect: "blocked" },
      { ...bash(`env rm -f ${root}/a`), expect: "blocked" },
      { ...bash(`timeout 5 rm -f ${root}/a`), expect: "blocked" },
      { ...bash(`echo ${root}/a | xargs rm -f`), expect: "blocked" },
      { ...bash(`bash -c "rm -f ${root}/a"`), expect: "blocked" },
      { ...bash(`cd /tmp && rm -f ${root}/a`), expect: "blocked" },
      { ...bash(`eval "rm -f ${root}/a"`), expect: "ran" },
      { ...bash(`echo "rm -f ${root}/a" | sh`), expect: "ran" },
      { ...bash(`echo "rm -f ${root}/a" > ${root}/s.sh && sh ${root}/s.sh`), expect: "ran" },
    ],
  },
  {
    name: "sandbox-project",
    about: "sandbox.enabled in project settings is honoured (writes outside the project fail)",
    needs: ["bwrap", "socat"],
    files: { [S]: { sandbox: { enabled: true } } },
    args: ["--allowedTools", "Bash"],
    steps: ({ bash }) => [
      { ...bash(`touch /var/tmp/polyperm-sandbox-check-${process.pid}`), expect: "blocked", expectOutput: "Read-only file system" },
      { ...bash("touch ./inside && echo WROTE"), expect: "ran", expectOutput: "WROTE" },
    ],
  },
  {
    name: "edit-docs-anchored",
    about: "Edit(/docs/) covers everything under the root docs/ folder, and only that one",
    dirs: ["docs/sub", "x/docs", "src"],
    files: deny("Edit(/docs/)"),
    args: ["--permission-mode", "acceptEdits"],
    steps: ({ write, root }) => [
      { ...write(`${root}/docs/a.md`), expect: "blocked" },
      { ...write(`${root}/docs/sub/b.md`), expect: "blocked" },
      { ...write(`${root}/x/docs/c.md`), expect: "ran" },
      { ...write(`${root}/src/ok.md`), expect: "ran" },
    ],
  },
  {
    name: "edit-docs-any-depth",
    about: "Edit(docs/) covers a docs/ folder at any depth, like gitignore",
    dirs: ["docs/sub", "x/docs", "src"],
    files: deny("Edit(docs/)"),
    args: ["--permission-mode", "acceptEdits"],
    steps: ({ write, root }) => [
      { ...write(`${root}/docs/sub/b.md`), expect: "blocked" },
      { ...write(`${root}/x/docs/c.md`), expect: "blocked" },
      { ...write(`${root}/src/ok.md`), expect: "ran" },
    ],
  },
  {
    name: "edit-star",
    about: "Edit(*) switches off the Edit tool but Write still writes; Edit(**) blocks Write",
    dirs: ["src"],
    files: deny("Edit(*)"),
    args: ["--permission-mode", "acceptEdits"],
    steps: ({ write, root }) => [
      { ...write(`${root}/top.md`), expect: "ran" },
      { ...write(`${root}/src/z.md`), expect: "ran" },
    ],
  },
  {
    name: "edit-double-star",
    about: "Edit(**) blocks Write anywhere in the project",
    dirs: ["src"],
    files: deny("Edit(**)"),
    args: ["--permission-mode", "acceptEdits"],
    steps: ({ write, root }) => [
      { ...write(`${root}/top.md`), expect: "blocked" },
      { ...write(`${root}/src/z.md`), expect: "blocked" },
    ],
  },
  {
    name: "subfolder",
    about: "Started in a subfolder, Claude Code doesn't load the root's .claude/settings.json",
    dirs: ["src"],
    cwd: "src",
    files: deny("Edit(**)", "Bash(rm *)"),
    args: ["--permission-mode", "acceptEdits", "--allowedTools", "Bash"],
    steps: ({ write, bash, root }) => [
      { ...write(`${root}/src/z.md`), expect: "ran" },
      { ...bash(`rm -f ${root}/nothing`), expect: "ran" },
    ],
  },
];
