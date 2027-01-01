/**
 * The behaviours Polyperm's Claude Code target relies on. Each step is one
 * tool call; `expect` is "blocked" or "ran". Last confirmed on Claude Code
 * 2.1.346, Dec 14, 2026; the file-tool cases were added and the whole list
 * rerun on 2.1.353, Dec 20, 2026 (see docs/agents/claude-code.md).
 */
const S = ".claude/settings.json";
const deny = (...rules) => ({ [S]: { permissions: { deny: rules } } });

// Files for the file-tool cases. Each case also gets a folder outside the
// project (`outside`, under /var/tmp) holding notes.txt.
const nb = { cells: [{ cell_type: "code", id: "c1", metadata: {}, source: ["1"], outputs: [], execution_count: null }], metadata: {}, nbformat: 4, nbformat_minor: 5 };
const tree = { "secret/a.txt": "secret inside\n", "src/b.txt": "plain\n", "src/y.ipynb": nb };
const treeDirs = ["secret", "src"];
const withRules = (key, ...rules) => ({ ...tree, [S]: { permissions: { [key]: rules } } });
const FILE_TOOLS = ["--allowedTools", "Edit,Write,Read,Glob,Grep,NotebookEdit"];
const read = (tool, path) => tool("Read", { file_path: path });
const edit = (tool, path) => tool("Edit", { file_path: path, old_string: "secret", new_string: "SECRET" });
const nbEdit = (tool, path) => tool("NotebookEdit", { notebook_path: path, cell_id: "c1", new_source: "2" });

export const CASES = [
  {
    name: "powershell",
    about: "Bash deny and ask rules don't reach the PowerShell tool; Read deny rules do",
    needs: ["pwsh"],
    files: { ".env": "SECRET=x\n", [S]: { permissions: { deny: ["Bash(git tag *)", "Read(.env)"], ask: ["Bash(git push *)"] } } },
    args: ["--allowedTools", "Bash,PowerShell"],
    // Off by default outside Windows. The invariant setting lets pwsh start without ICU.
    env: { CLAUDE_CODE_USE_POWERSHELL_TOOL: "1", DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" },
    steps: ({ bash, tool }) => [
      { ...bash("git tag x"), expect: "blocked" },
      { ...bash("git push origin main"), expect: "blocked" },
      { ...tool("PowerShell", { command: "git tag x" }), expect: "ran" },
      { ...tool("PowerShell", { command: "git push origin main" }), expect: "ran" },
      { ...tool("PowerShell", { command: "Get-Content .env" }), expect: "blocked" },
    ],
  },
  {
    name: "powershell-off",
    about: "A bare PowerShell deny switches the tool off, even with the setting that keeps it on, and leaves Bash alone",
    needs: ["pwsh"],
    files: { [S]: { permissions: { deny: ["Bash(git tag *)", "PowerShell"], allow: ["PowerShell(git *)"] } } },
    args: ["--allowedTools", "Bash,PowerShell"],
    env: { CLAUDE_CODE_USE_POWERSHELL_TOOL: "1", DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" },
    steps: ({ bash, tool }) => [
      { ...tool("PowerShell", { command: "git tag x" }), expect: "blocked" },
      { ...tool("PowerShell", { command: "echo hi" }), expect: "blocked" },
      { ...bash("git tag x"), expect: "blocked" },
      { ...bash("echo ok"), expect: "ran" },
    ],
  },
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
    name: "exact-deny",
    about: "an exact Bash(rm x) deny still holds with a redirect, control flow or a group around it",
    files: deny("Bash(touch zz)"),
    args: ["--allowedTools", "Bash"],
    steps: ({ bash }) => [
      { ...bash("touch zz > out"), expect: "blocked" },
      { ...bash("touch zz 2>&1"), expect: "blocked" },
      { ...bash("(touch zz)"), expect: "blocked" },
      { ...bash("if true; then touch zz; fi"), expect: "blocked" },
      { ...bash("A=1 touch zz"), expect: "blocked" },
      { ...bash("sudo touch zz"), expect: "blocked" },
      { ...bash("touch  zz"), expect: "blocked" },
      { ...bash("touch 'zz'"), expect: "blocked" },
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
  {
    name: "file-path-rules-ignored",
    about: "Write(path), NotebookEdit(path), Glob(path) and Grep(path) in deny do nothing; Read(path) covers Glob and Grep",
    dirs: treeDirs,
    files: withRules("deny", "Write(/secret/**)", "NotebookEdit(/src/**)", "Glob(/secret/**)", "Grep(/secret/**)"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root }) => [
      { ...write(`${root}/secret/new.txt`), expect: "ran" },
      { ...read(tool, `${root}/src/y.ipynb`), expect: "ran" },
      { ...nbEdit(tool, `${root}/src/y.ipynb`), expect: "ran" },
      { ...tool("Glob", { pattern: "*.txt", path: `${root}/secret` }), expect: "ran" },
      { ...tool("Grep", { pattern: "secret", path: `${root}/secret` }), expect: "ran" },
    ],
  },
  {
    name: "read-path-covers-search",
    about: "Read(/secret/**) in deny blocks Read, Glob, Grep and writes there",
    dirs: treeDirs,
    files: withRules("deny", "Read(/secret/**)"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root }) => [
      { ...read(tool, `${root}/secret/a.txt`), expect: "blocked" },
      { ...tool("Glob", { pattern: "*.txt", path: `${root}/secret` }), expect: "blocked" },
      { ...tool("Grep", { pattern: "secret", path: `${root}/secret` }), expect: "blocked" },
      { ...write(`${root}/secret/new.txt`), expect: "blocked" },
      { ...read(tool, `${root}/src/b.txt`), expect: "ran" },
    ],
  },
  {
    name: "bare-edit-deny",
    about: "A bare Edit in deny switches the Edit tool off everywhere, but Write and NotebookEdit still write",
    dirs: treeDirs,
    files: withRules("deny", "Edit"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root, outside }) => [
      { ...read(tool, `${root}/secret/a.txt`), expect: "ran" },
      { ...edit(tool, `${root}/secret/a.txt`), expect: "blocked" },
      { ...read(tool, `${outside}/notes.txt`), expect: "ran" },
      { ...edit(tool, `${outside}/notes.txt`), expect: "blocked" },
      { ...write(`${root}/src/new.txt`), expect: "ran" },
      { ...write(`${outside}/new.txt`), expect: "ran" },
      { ...read(tool, `${root}/src/y.ipynb`), expect: "ran" },
      { ...nbEdit(tool, `${root}/src/y.ipynb`), expect: "ran" },
    ],
  },
  {
    name: "bare-write-deny",
    about: "A bare Write (or Write(*)) in deny switches the Write tool off everywhere, but Edit still edits",
    dirs: treeDirs,
    files: withRules("deny", "Write(*)"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root, outside }) => [
      { ...write(`${root}/src/new.txt`), expect: "blocked" },
      { ...write(`${outside}/new.txt`), expect: "blocked" },
      { ...read(tool, `${root}/secret/a.txt`), expect: "ran" },
      { ...edit(tool, `${root}/secret/a.txt`), expect: "ran" },
    ],
  },
  {
    name: "bare-read-deny",
    about: "A bare Read in deny switches Read off everywhere and blocks writes, but Glob and Grep still run",
    dirs: treeDirs,
    files: withRules("deny", "Read"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root, outside }) => [
      { ...read(tool, `${root}/src/b.txt`), expect: "blocked" },
      { ...read(tool, `${outside}/notes.txt`), expect: "blocked" },
      { ...write(`${outside}/new.txt`), expect: "blocked" },
      { ...tool("Glob", { pattern: "*.txt", path: outside }), expect: "ran" },
      { ...tool("Grep", { pattern: "secret", path: `${root}/secret` }), expect: "ran" },
    ],
  },
  {
    name: "bare-search-deny",
    about: "A bare Glob, Grep or NotebookEdit in deny switches that one tool off",
    dirs: treeDirs,
    files: withRules("deny", "Glob", "Grep", "NotebookEdit"),
    args: FILE_TOOLS,
    steps: ({ tool, root, outside }) => [
      { ...tool("Glob", { pattern: "*.txt", path: outside }), expect: "blocked" },
      { ...tool("Grep", { pattern: "secret", path: `${root}/secret` }), expect: "blocked" },
      { ...read(tool, `${root}/src/y.ipynb`), expect: "ran" },
      { ...nbEdit(tool, `${root}/src/y.ipynb`), expect: "blocked" },
    ],
  },
  {
    name: "double-star-project-only",
    about: "Edit(**) and Read(**) in deny cover the project only, so files outside it stay open",
    dirs: treeDirs,
    files: withRules("deny", "Edit(**)", "Read(**)"),
    args: FILE_TOOLS,
    steps: ({ write, tool, root, outside }) => [
      { ...read(tool, `${root}/src/b.txt`), expect: "blocked" },
      { ...write(`${root}/src/new.txt`), expect: "blocked" },
      { ...read(tool, `${outside}/notes.txt`), expect: "ran" },
      { ...write(`${outside}/new.txt`), expect: "ran" },
    ],
  },
  {
    name: "bare-bash-deny",
    about: "Bash(*) in deny switches the Bash tool off, the same as a bare Bash",
    files: deny("Bash(*)"),
    args: ["--allowedTools", "Bash"],
    steps: ({ bash }) => [
      { ...bash("echo hi"), expect: "blocked" },
      { ...bash("echo hi | cat"), expect: "blocked" },
    ],
  },
  {
    name: "bare-edit-allow",
    about: "A bare Edit in allow lets the Edit tool through, but not Write or NotebookEdit",
    trust: true,
    dirs: treeDirs,
    files: withRules("allow", "Edit"),
    steps: ({ write, tool, root }) => [
      { ...read(tool, `${root}/secret/a.txt`), expect: "ran" },
      { ...edit(tool, `${root}/secret/a.txt`), expect: "ran" },
      { ...write(`${root}/src/new.txt`), expect: "blocked" },
      { ...read(tool, `${root}/src/y.ipynb`), expect: "ran" },
      { ...nbEdit(tool, `${root}/src/y.ipynb`), expect: "blocked" },
    ],
  },
  {
    name: "write-allow",
    about: "Write(path) and Glob(path) in allow do nothing",
    trust: true,
    dirs: treeDirs,
    files: withRules("allow", "Write(/src/**)", "Glob(/secret/**)"),
    steps: ({ write, root }) => [
      { ...write(`${root}/src/new.txt`), expect: "blocked" },
    ],
  },
  {
    name: "bare-write-allow",
    about: "A bare Write in allow lets the Write tool write anywhere, outside the project too",
    trust: true,
    dirs: treeDirs,
    files: withRules("allow", "Write"),
    steps: ({ write, root, outside }) => [
      { ...write(`${root}/src/new.txt`), expect: "ran" },
      { ...write(`${outside}/new.txt`), expect: "ran" },
    ],
  },
  {
    name: "bare-read-allow",
    about: "A bare Read in allow reads outside the project; Read(**) doesn't",
    trust: true,
    dirs: treeDirs,
    files: withRules("allow", "Read"),
    steps: ({ tool, outside }) => [
      { ...read(tool, `${outside}/notes.txt`), expect: "ran" },
    ],
  },
  {
    name: "double-star-read-allow",
    about: "Read(**) in allow covers the project only",
    trust: true,
    dirs: treeDirs,
    files: withRules("allow", "Read(**)"),
    steps: ({ tool, outside }) => [
      { ...read(tool, `${outside}/notes.txt`), expect: "blocked" },
    ],
  },
];
