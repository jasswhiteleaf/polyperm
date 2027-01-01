# Claude Code

Polyperm writes `.claude/settings.json`. It owns `permissions.allow`, `permissions.ask` and `permissions.deny`, plus `permissions.defaultMode` and the other `permissions` keys your policy sets. When the policy has `network.deny: ["*"]`, it also sets `sandbox.enabled` and `sandbox.autoAllowBashIfSandboxed`. Every other key keeps its value and its place in the file.

Checked against Claude Code's [permissions](https://code.claude.com/docs/en/permissions), [settings](https://code.claude.com/docs/en/settings-reference) and [sandbox](https://code.claude.com/docs/en/sandbox-reference) docs on Dec 13, 2026, and tested against a running Claude Code 2.1.346 on Dec 14, 2026. See [Tested behaviour](#tested-behaviour).

## Mapping

| Polyperm | Claude Code | Level |
| --- | --- | --- |
| `shell.allow` | `Bash(...)` in `allow` | enforced |
| `shell.ask` | `Bash(...)` in `ask` | best-effort: `eval "..."` or a script file slips past |
| `shell.deny` or `shell.ask` | `PowerShell` in `deny`, unless `agents.claude.allowPowerShell` | enforced: turns the tool off |
| `shell.deny` | `Bash(...)` in `deny` | best-effort: `eval "..."` or a script file slips past |
| `files.read.allow` / `ask` | `Read(path)` | enforced / best-effort |
| `files.read.deny` | `Read(path)` and `Edit(path)` in `deny` | best-effort: a script or `grep -r` can still read it |
| `files.write.*` | `Edit(path)` | enforced for allow, best-effort for ask and deny |
| `network.allow` | `WebFetch(domain:host)` in `allow`, which also feeds the sandbox allow list | enforced |
| `network.ask` | `WebFetch(domain:host)` in `ask` | best-effort: WebFetch only |
| `network.deny` (a host) | `WebFetch(domain:host)` in `deny` | best-effort: shell commands only with the sandbox on |
| `network.deny: ["*"]` | `sandbox.enabled: true`, `sandbox.autoAllowBashIfSandboxed: false` | prompt-only, or best-effort with `unmatched: deny` |
| `mcp.<server>.*` | `mcp__<server>__<tool>` | enforced |
| `unmatched: deny` | `defaultMode: dontAsk` | best-effort: anyone can switch modes |
| `unmatched: ask` | nothing (Claude Code's default) | best-effort: read-only commands run without asking |
| `unmatched: allow` | nothing; Polyperm never writes `bypassPermissions` | not possible |
| `agents.claude` | `defaultMode`, `additionalDirectories`, `disableBypassPermissionsMode`, `disableAutoMode` | passed through |

## Findings that differ from the v1 spec

1. **A repository can't hard-block unlisted hosts.** The spec maps `network.deny: ["*"]` to "sandbox on with only the allowed domains". With the sandbox on, a host outside the allow list still gets a prompt in Manual mode. The setting that refuses it, `sandbox.network.strictAllowlist`, is honoured only in user, managed or `--settings` files, never in project settings. So Polyperm reports this rule as prompt-only, or best-effort when `unmatched: deny` puts Claude Code in `dontAsk` mode, where unlisted hosts are refused.
2. **Turning the sandbox on can auto-approve commands.** With `sandbox.autoAllowBashIfSandboxed` on, sandboxed commands run without a prompt, which would quietly turn `unmatched: ask` into allow. Polyperm sets it to `false` whenever it turns the sandbox on.
3. **A `Read` deny doesn't cover NotebookEdit.** It blocks Edit and Write on the same path, but not NotebookEdit, so Polyperm adds an `Edit(path)` deny next to every `Read(path)` deny.
4. **Path anchoring.** In project settings, `path` is relative to the current directory and `/path` to the project root. Polyperm paths follow gitignore rules relative to the repository root, so a path with a slash in it (`secrets/**`) is written as `/secrets/**`, and a bare name (`.env`) or `**/` pattern keeps its any-depth meaning.
5. **MCP server names.** Characters such as `.` and spaces become `_` in Claude Code's tool names, so server `my.server` is written as `mcp__my_server__*`.
6. **Pipelines.** Claude Code matches each part of a compound command on its own, so a rule like `curl * | sh` never matches. The presets deny `sh *`, `bash *` and `zsh *` instead. A bare `sh` rule catches `curl ... | sh` but not `curl ... | sh -s -- -y`, the usual installer form, nor `sh -c '...'`.
7. **`Edit(*)` doesn't stop Write.** A bare `*` acts as a whole-tool rule: `Edit(*)` in `deny` removes the Edit tool, but the Write tool can still create and overwrite files. Polyperm writes the path `*` as `**`, which blocks both.
8. **Start from the repository root.** Claude Code reads `.claude/settings.json` from the folder it starts in. Started in a subfolder, it didn't load the root's file, so none of the rules applied. `compile` prints a note saying so.
9. **Shell rules don't cover the PowerShell tool.** On Windows, Claude Code can run commands with a separate PowerShell tool that has [its own rules](https://code.claude.com/docs/en/permissions.md#powershell). So when a policy has a shell deny or ask rule, Polyperm also denies the whole `PowerShell` tool. See [Windows](#windows).

## Windows

Checked against Claude Code's [tools](https://code.claude.com/docs/en/tools-reference.md#powershell-tool) and [sandboxing](https://code.claude.com/docs/en/sandboxing) docs on Dec 25, 2026. Not yet tested on a Windows machine.

| Setup | What Claude runs commands with | Your shell deny and ask rules |
| --- | --- | --- |
| Git Bash installed | Bash | Apply |
| No Git Bash | Nothing: PowerShell is off, and there is no Bash | Nothing to apply to |
| `allowPowerShell: true`, no Git Bash | PowerShell | **Don't apply** |
| `allowPowerShell: true`, Git Bash installed | Bash. PowerShell too, if the policy has no shell deny rule, or if `CLAUDE_CODE_USE_POWERSHELL_TOOL=1` or a `PowerShell(...)` rule keeps it on | Apply to Bash only |

Without Git Bash, install [Git for Windows](https://git-scm.com/downloads/win) so that Claude has a shell your rules cover. To keep PowerShell anyway:

```yaml
agents:
  claude:
    allowPowerShell: true
```

A denied command then gets Claude Code's usual prompt in PowerShell, or runs if PowerShell is allowed. `Read(...)` denies still catch PowerShell commands that name the file, such as `Get-Content .env`. `compile` also removes a bare `PowerShell` deny from the settings file when this is set.

Polyperm doesn't write scoped rules such as `PowerShell(git tag *)`: they cover one spelling of a command, and any scoped rule keeps PowerShell on beside Git Bash, where Claude Code would otherwise turn it off.

The sandbox doesn't run on native Windows, only in WSL2. So `network.deny: ["*"]` has no sandbox behind it there.

## Trust

Claude Code applies a project's `allow` rules and `additionalDirectories` only after someone accepts the folder's trust dialog. `deny` and `ask` rules apply right away.

## Safety checks in `compile`

- If the existing file has `deny` or `ask` rules the policy doesn't, `compile` stops and lists them, because writing would remove them. `--force` overrides this.
- A rule spelled another way counts as the same rule: `Bash(ls:*)` for `Bash(ls *)`, `Read(./a/b)` or `Read(a/b)` for `Read(/a/b)`, a bare `Bash` for `Bash(*)`, and `mcp__server` for `mcp__server__*`.
- A `deny` or `ask` rule that Polyperm has no rule for, such as `Agent(Explore)`, `WebSearch` or a bare `WebFetch`, stays in the file as it is, and `explain` names it in its notes. Edit the file to change it.
- `agents.claude.defaultMode` can't undo `unmatched`: `unmatched: deny` requires `dontAsk`, and `bypassPermissions` requires `unmatched: allow`.

## Import

`polyperm import --from claude` builds `polyperm.yaml` from `.claude/settings.json`. Checked against the [permissions](https://code.claude.com/docs/en/permissions) docs on Dec 16, 2026, and the file-tool rows tested on Claude Code 2.1.353 on Dec 20, 2026 (see [Tested behaviour](#tested-behaviour)). A rule is converted only when compiling it back gives Claude Code the same rule or a stricter one.

| Claude Code | Polyperm | Notes |
| --- | --- | --- |
| `Bash(cmd)`, `Bash(cmd:*)`, bare `Bash` | `shell` | `:*` becomes ` *`, and a bare `Bash` becomes `*` |
| `Read(path)` | `files.read` | A deny also comes back with an `Edit(path)` deny |
| `Edit(path)` | `files.write` | |
| `Write(path)`, `NotebookEdit(path)`, `MultiEdit(path)` in `deny` or `ask` | `files.write` | Claude Code doesn't match these, so the rule did nothing. As `Edit(path)` it takes effect |
| `Glob(path)`, `Grep(path)` in `deny` or `ask` | `files.read` | The same, as `Read(path)` |
| A bare `Edit`, `Write`, `NotebookEdit` or `MultiEdit`, or one with `(*)`, in `deny` or `ask` | `files.write: ["**"]` | The original rule also stays in the settings file, because it covers files outside the project and `Edit(**)` doesn't |
| A bare `Read`, `Glob` or `Grep`, or one with `(*)`, in `deny` or `ask` | `files.read: ["**"]` | The same, beside `Read(**)` |
| A bare `Read` in `allow` | `files.read.allow: ["**"]` | Narrower: the bare rule also allows reads outside the project |
| `WebFetch(domain:host)` | `network` | |
| `mcp__server__tool`, `mcp__server` | `mcp.<server>` | |
| `defaultMode: dontAsk` | `unmatched: deny` | Applies to every agent |
| `defaultMode: bypassPermissions` | `unmatched: allow` and `agents.claude.defaultMode` | Applies to every agent, so read it before you compile |
| Other modes, `additionalDirectories`, `disableBypassPermissionsMode`, `disableAutoMode` | `agents.claude` | |

Not imported, and listed when you run it:

- `Write(path)`, `Glob(path)` and the like in `allow`. They do nothing in Claude Code today, so converting one would add a permission.
- A bare `Edit`, `Write`, `NotebookEdit`, `Glob` or `Grep` in `allow`. Each allows that one tool only, and `files.write.allow` would also allow the others.
- A bare `WebFetch`, and `WebFetch(domain:*)` in `deny` or `ask`. Polyperm's network rules are per host, and `network.deny: ["*"]` means every host that isn't allowed.
- Rules for other tools (`Agent`, `Skill`, `WebSearch`, `PowerShell`), tool-name wildcards such as `mcp__*`, and rules on an MCP tool's parameters.

Paths written relative to the current directory, such as `Read(a/b)`, come back anchored at the repository root, as `Read(/a/b)`. That is the same place when Claude Code starts in the root. `import` reads `.claude/settings.json` only, not `settings.local.json` or your user settings, and leaves the `sandbox` block alone.

## Tested behaviour

Run `node scripts/verify-claude-code/verify.mjs` to repeat these checks. It starts a fake Messages API on 127.0.0.1 that answers each turn with one scripted tool call, so the real `claude` binary makes every permission decision from the project settings each case writes. No model and no Anthropic account are involved. Results below are from Claude Code 2.1.346 in print mode (`claude -p`) on Linux, Dec 14, 2026.

**Sandbox in project settings: honoured.** With `{"sandbox": {"enabled": true}}` in `.claude/settings.json`, a Bash command that writes outside the project fails with "Read-only file system", and the same command runs without the sandbox. `.claude/settings.local.json` behaves the same. In print mode, sandboxed commands were not auto-approved unless `autoAllowBashIfSandboxed` was set to `true`, and setting it to `true` in project settings did auto-approve them, so Polyperm keeps writing `false`.

**Bash deny with pipes and chains.** Claude Code checks every command in a chain (`&&`, `||`, `;`), a pipe, and `$(...)` on its own, and it sees through `/usr/bin/rm`, `command`, `env`, `timeout`, `nice`, `xargs` and `bash -c "..."`. With `Bash(rm *)` denied, all of these were blocked. These still ran: `eval "rm ..."`, `echo "rm ..." | sh`, and a script file that runs `rm`. A bare `Bash(sh)` blocked `... | sh`, `... | /bin/sh`, `... | env sh` and `true && sh`, but not `sh -c`, `sh -s` or `sh script.sh`. `Bash(sh *)` blocked all of them, and the bare `sh` too.

An exact deny holds however the command is dressed up (2.1.358, Dec 26, 2026): with `Bash(touch zz)` denied, `touch zz > out`, `touch 'zz'`, `(touch zz)`, `A=1 touch zz`, `sudo touch zz` and `if true; then touch zz; fi` were all blocked. The docs promise less than this: they say a deny on `rm` doesn't stop `/bin/rm` or `bash -c`, so `polyperm test` says when an answer rests on it.

**Edit path patterns.** Paths are matched like gitignore:

| Rule in `deny` | `docs/a.md` | `docs/sub/b.md` | `x/docs/c.md` |
| --- | --- | --- | --- |
| `Edit(/docs/)` | blocked | blocked | allowed |
| `Edit(/docs/**)` | blocked | blocked | allowed |
| `Edit(docs/)` | blocked | blocked | blocked |
| `Edit(**/docs/)` | blocked | blocked | blocked |

`Edit(docs)`, `Edit(docs/**)` and `Edit(**/docs/**)` also matched a file named `src/docs`, which is broader than gitignore but never weaker. Every `Edit` path rule applied to the Write tool. `Edit(**)` covers files inside the project only, not `/var/tmp`.

**File tools, Dec 20, 2026, Claude Code 2.1.353.** These are the behaviours `import` relies on. "Outside" is a folder under `/var/tmp`.

| Rule | What it does |
| --- | --- |
| `Write(path)`, `NotebookEdit(path)`, `Glob(path)`, `Grep(path)` in `deny` | Nothing. The tool still runs on that path |
| `Write(path)`, `Glob(path)` in `allow` | Nothing |
| `Read(/secret/**)` in `deny` | Blocks `Read`, `Glob` and `Grep` there, and writes too |
| Bare `Edit` (or `Edit(*)`) in `deny` | Switches the `Edit` tool off, outside the project too. `Write` and `NotebookEdit` still write |
| Bare `Write` (or `Write(*)`) in `deny` | Switches the `Write` tool off everywhere. `Edit` still edits |
| Bare `Read` (or `Read(*)`) in `deny` | Switches `Read` off everywhere and blocks every write. `Glob` and `Grep` still run |
| Bare `Glob`, `Grep`, `NotebookEdit` in `deny` | Switches that one tool off |
| `Edit(**)`, `Read(**)` in `deny` | Inside the project only: reads and writes outside still run |
| `Bash` or `Bash(*)` in `deny` | Switches the `Bash` tool off |
| Bare `Edit` in `allow` | Allows the `Edit` tool, but not `Write` or `NotebookEdit` |
| Bare `Write` in `allow` | Allows `Write` everywhere, outside the project too |
| Bare `Read` in `allow` | Allows reads outside the project. `Read(**)` doesn't |

`MultiEdit` is no longer a tool in 2.1.353, so a `MultiEdit` rule matches nothing. The `allow` cases need a trusted folder, so the script marks the test folder as trusted in its throwaway home.

**PowerShell tool, Dec 25, 2026, Claude Code 2.1.358 on Linux with PowerShell 7.6.** With `Bash(git tag *)` in `deny` and `Bash(git push *)` in `ask`, both commands were stopped in Bash and ran in the PowerShell tool once it was allowed. `Read(.env)` in `deny` blocked `Get-Content .env` there. A bare `PowerShell` in `deny` switched the tool off, even with `CLAUDE_CODE_USE_POWERSHELL_TOOL=1` and a `PowerShell(git *)` allow rule, and Bash kept working.

Not yet tested: interactive mode, macOS (Seatbelt rather than bubblewrap), and Windows.
