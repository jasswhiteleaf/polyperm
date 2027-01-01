# Codex

Polyperm writes two files for Codex:

- `.codex/rules/polyperm.rules`, which it owns outright: Starlark `prefix_rule()` entries for shell commands. Other files in `.codex/rules/` are left alone, and Codex applies them all (the strictest decision wins).
- Two marked blocks in `.codex/config.toml`: one at the top for top-level keys (`default_permissions`, and `features.network_proxy` or `approval_policy` when needed), because TOML only allows those before the first table, and one at the end with the `[permissions.polyperm]` profile. Everything outside the blocks keeps its bytes and its place.

Checked against the Codex docs ([rules](https://learn.chatgpt.com/docs/agent-configuration/rules), [permissions](https://learn.chatgpt.com/codex/permissions), [config reference](https://learn.chatgpt.com/docs/config-file/config-reference), [MCP](https://learn.chatgpt.com/docs/extend/mcp.md?surface=cli)), the Codex source at tag `rust-v0.177.4`, and **tested against the real Codex 0.177.4 binary on Linux** on Dec 14, 2026. `test/codex-real.test.ts` repeats those checks; CI runs it against the pinned version on every pull request and against the latest Codex nightly.

## Mapping

| Polyperm | Codex | Level |
| --- | --- | --- |
| `shell.allow` | Nothing by default: the command runs inside the sandbox without asking. With `agents.codex.allow_runs_outside_sandbox: true`, `prefix_rule(decision="allow")` | enforced; best-effort when written, since it runs outside the sandbox |
| `shell.ask` | `prefix_rule(decision="prompt")` | best-effort |
| `shell.deny` | `prefix_rule(decision="forbidden")`, first word also as `/bin/x`, `/usr/bin/x`, `/usr/local/bin/x`, `/opt/homebrew/bin/x` | best-effort |
| shell `*` before the end, `\|`, `$(...)` | Nothing | not possible |
| shell deny of `sh`, `bash *`, `zsh -c *` and the like | Nothing (see finding 4) | not possible |
| `files.read.deny` | Profile `"path" = "deny"`; a glob gets a second `"glob/**"` entry | best-effort, or enforced with `sandbox_escalation: false` |
| `files.read.ask` | `"path" = "deny"`: blocked, then Codex asks to rerun outside the sandbox | best-effort |
| `files.write.deny` / `ask` | `"path" = "read"` | as read deny; a glob is not possible |
| `files.write.allow` | Nothing under the default `:workspace` base (already writable); `"path" = "write"` with `agents.codex.sandbox: read-only` | enforced |
| `network.allow` | `network.domains."host" = "allow"`, `network.enabled = true`, `features.network_proxy = true` | enforced |
| `network.deny` (a host) | `network.domains."host" = "deny"` | best-effort, or enforced with `sandbox_escalation: false` |
| `network.deny: ["*"]` | Proxy on with only the allowed hosts; network off when nothing is allowed | as above |
| `network.ask` | Left off the allow list, or `"deny"` when a wider allow covers it | best-effort |
| `mcp.<server>.deny` (exact name) | `disabled_tools`, only with `agents.codex.mcp_tool_filters: true` | enforced |
| `mcp.<server>.ask` (exact name) | `tools.<tool>.approval_mode = "prompt"`, same opt-in | best-effort (verify) |
| `mcp` with a wildcard | Nothing | not possible |
| `unmatched: deny` | Network allow list only | best-effort |
| `unmatched: ask` | Nothing (Codex's default) | best-effort |
| `unmatched: allow` | `network.domains."*" = "allow"` when network rules exist | enforced |
| `why:` | `justification` on the rule | |

### `agents.codex` options

| Option | Effect |
| --- | --- |
| `sandbox: read-only \| workspace-write` | The profile's base: `:read-only` or `:workspace` (default). Full access isn't offered: it would switch off every file and network rule. |
| `allow_runs_outside_sandbox: true` | Write shell allows as Codex `allow` rules. Polyperm leaves out any allow that could match a deny or ask rule Codex can't express. |
| `sandbox_escalation: false` | Sets `approval_policy = { granular = { sandbox_approval = false, rules = true, mcp_elicitations = true } }`, so Codex can't offer to rerun a blocked command outside the sandbox. Prompt rules still ask. This is what makes file and network denies hard limits. |
| `mcp_tool_filters: true` | Write `[mcp_servers.<name>]` tool filters. Only safe when every user defines those servers in their own config (finding 7). |
| `glob_scan_max_depth: <n>` | Passed to the profile's `filesystem.glob_scan_max_depth`. |

## Findings that differ from the v1 spec

1. **There is no `network.mode = "limited"` setting for this.** `network.mode` exists (`limited` or `full`) but domain rules are what limit hosts, and they apply only with `features.network_proxy = true`. Tested: without the proxy, a profile with domain rules reaches every host; with it, unlisted and denied hosts fail. `features.network_proxy` **can** be set in a project's `.codex/config.toml` (tested), which closes the spec's "verify" cell.
2. **Only `deny` takes a glob.** A `read` or `write` glob, such as `"**/*.lock" = "read"`, makes Codex refuse the whole profile. So a glob under `files.write.deny` can't be expressed, and Polyperm reports it as not possible rather than turning it into a stricter `deny`, which would also block reading. An any-depth name such as `build/` is written for the repository root only, and reported as best-effort.
3. **A wildcard in the command itself gets past every shell rule.** Tested on Codex 0.177.4 on Dec 26, 2026, and [in the docs](https://learn.chatgpt.com/docs/agent-configuration/rules): Codex splits a line into commands only when it holds nothing but plain words and quotes joined by `&&`, `||`, `;` and `|`. An unquoted `*`, `?`, `~`, `$HOME`, `{a,b}` or `\`, a redirect, a subshell or an `A=1` makes it one opaque script that no `prefix_rule` matches. So with `touch -c *` denied, `touch -c gone` is refused, and `touch -c g*` and `touch -c gone > log` run inside the sandbox. **A forced `rm` is the exception:** Codex has its own check, which asks before `rm` with `-f` even on a line it can't split. So `rm -rf *` asks rather than runs, but a deny still becomes a question, and `timeout 5 rm -rf *`, `command rm -rf *` and `\rm -rf *` run. `polyperm test` shows all this.
4. **A rule for a bare shell catches Codex's own wrapper.** Codex runs commands it can't split as `bash -lc "<script>"` and checks that whole argument list. A `forbidden` rule for `["bash"]` would block every such command, so Polyperm doesn't write a rule for `sh`, `bash`, `zsh`, `dash`, `ksh` or `fish` on their own or followed only by `-c`, `-l` or `-lc` (so `bash *` too). This is why the presets' `sh *`, `bash *` and `zsh *` denies are not possible in Codex; the sandbox still limits what a piped script can reach.
5. **A deny glob that matches a directory doesn't cover its contents.** Tested: `"**/secrets" = "deny"` leaves `secrets/key` readable. Polyperm writes `"**/secrets/**"` next to every deny glob. Codex also expands deny globs when each command starts, so a file the command creates itself isn't covered.
6. **A more specific entry wins, even when it is looser.** Tested: `"secrets" = "deny"` with `"secrets/public/keep.txt" = "read"` leaves `keep.txt` readable. Polyperm drops any entry that sits inside a stricter one (deny beats ask beats allow). Deny globs win over specific entries, as documented.
7. **MCP filters can break Codex for teammates.** `enabled_tools` and `disabled_tools` take exact names only (`ToolFilter` in `codex-mcp`, no wildcards). Worse, a project `[mcp_servers.github]` table with filters but no `command` or `url` makes Codex refuse to start ("invalid transport") for anyone who hasn't defined that server themselves. So MCP rules are written only when `agents.codex.mcp_tool_filters: true`.
8. **A Windows drive path breaks the profile on Linux and macOS.** Codex rejects the whole profile ("must be absolute, use `~/...`, or start with `:`"). Since the policy is shared, Polyperm leaves `C:\...` paths out of the Codex profile and reports them as not possible.
9. **Every sandbox rule can be stepped around with your approval.** With the default approval policy, Codex can ask to rerun a blocked command outside the sandbox. That's why file and network denies are best-effort unless `sandbox_escalation: false`.
10. **`sandbox_mode` anywhere switches profiles off.** If any loaded config sets `sandbox_mode` (or Codex is started with `--sandbox`), Codex uses the legacy settings and ignores `default_permissions`. `compile` refuses to write when the project file sets it, and the explain notes warn about user config, which Polyperm can't see.

## Trust

Codex reads a project's `.codex/` folder, rules included, only after you trust the project. Unlike Claude Code, that covers deny rules too: in an untrusted project none of these rules apply. Tested: in an untrusted folder the `polyperm` profile doesn't exist.

## Safety checks in `compile`

`compile` stops, writes nothing, and says what to fix when:

- `.codex/rules/polyperm.rules` exists and wasn't written by Polyperm (`--force` replaces it);
- `.codex/config.toml` isn't valid TOML outside the blocks, or a block marker is broken;
- the file sets `default_permissions`, `sandbox_mode`, `[sandbox_workspace_write]` or its own `[permissions.polyperm]`;
- network rules need the proxy and the file has a `[features]` table without `network_proxy = true` (Polyperm can't add a key to your table, so it asks you to);
- `sandbox_escalation: false` needs `approval_policy` and the file already sets one;
- MCP filters are on and the file defines one of those servers itself;
- the result wouldn't parse as TOML.

## To verify

- `tools.<tool>.approval_mode = "prompt"` for MCP ask rules: the docs list the value but define only `writes`.
- Whether Codex's own file-edit tool (`apply_patch`) follows the profile in the same way as shell commands. The docs describe the sandbox for commands.
- Sandbox enforcement on macOS (Seatbelt) and Windows. Tests so far ran on Linux (bubblewrap).
- Whether `prompt` rules still ask with `approval_policy = "never"`.
