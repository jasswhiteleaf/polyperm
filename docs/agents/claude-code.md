# Claude Code

Polyperm writes `.claude/settings.json`. It owns `permissions.allow`, `permissions.ask` and `permissions.deny`, plus `permissions.defaultMode` and the other `permissions` keys your policy sets. When the policy has `network.deny: ["*"]`, it also sets `sandbox.enabled` and `sandbox.autoAllowBashIfSandboxed`. Every other key keeps its value and its place in the file.

Checked against Claude Code's [permissions](https://code.claude.com/docs/en/permissions), [settings](https://code.claude.com/docs/en/settings-reference) and [sandbox](https://code.claude.com/docs/en/sandbox-reference) docs on Dec 13, 2026. Not yet tested against a running Claude Code; items marked **verify** stay open until they are.

## Mapping

| Polyperm | Claude Code | Level |
| --- | --- | --- |
| `shell.allow` | `Bash(...)` in `allow` | enforced |
| `shell.ask` | `Bash(...)` in `ask` | best-effort: matches the command text only |
| `shell.deny` | `Bash(...)` in `deny` | best-effort: `/usr/bin/rm` or `sh -c '...'` slip past |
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
6. **Pipelines.** Claude Code matches each part of a compound command on its own, so a rule like `curl * | sh` never matches. The presets deny a bare `sh`, `bash` and `zsh` instead, which catches `curl ... | sh`.

## Trust

Claude Code applies a project's `allow` rules and `additionalDirectories` only after someone accepts the folder's trust dialog. `deny` and `ask` rules apply right away.

## Safety checks in `compile`

- If the existing file has `deny` or `ask` rules the policy doesn't, `compile` stops and lists them, because writing would remove them. `--force` overrides this.
- `agents.claude.defaultMode` can't undo `unmatched`: `unmatched: deny` requires `dontAsk`, and `bypassPermissions` requires `unmatched: allow`.

## To verify

- `sandbox.enabled` from project `.claude/settings.json`. The settings reference lists its scope as any file, but the sandbox reference names only user and local settings files for sandbox settings.
- `Edit(/docs/)` with a trailing slash matching files under `docs/`.
- `Bash(sh)` denying the `sh` in `curl ... | sh`.
