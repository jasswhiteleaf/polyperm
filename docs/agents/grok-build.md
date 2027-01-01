# Grok Build

Grok Build (Cursor until Dec 1, 2026) is two tools with separate permission files, and `explain` reports them separately:

- **The terminal tool, `grok`.** Polyperm writes a marked block with a `[permission]` table in `.grok/config.toml`, and a marked block with a `polyperm` sandbox profile in `.grok/sandbox.toml`.
- **The Agents Window**, the former Cursor editor. Polyperm sets the two allowlists in `.cursor/permissions.json` and keeps every other key and comment.

`cursor` works as an alias for the `grok-build` target.

The terminal tool was checked against the [Grok docs](https://docs.grok.com/build/features/permissions) and the user guide inside the binary, and **tested on the real Grok Build 1.0.116 on Linux** on Dec 25, 2026. [`scripts/verify-grok-build`](../../scripts/verify-grok-build) repeats those checks, including Polyperm's own generated files. CI runs it against the pinned version on every pull request and against the latest version nightly. The Agents Window is a desktop app, so its part is **written from the docs only and not tested**.

## Before the rules work

1. **Trust the folder.** Until you do, Grok applies none of the rules in `.grok/config.toml`, deny rules included. Grok finds the project's root by its `.git`, which doesn't need Git installed. Outside a git repository, start Grok in the folder that holds `.grok/`: from a subfolder it applies none of the rules (tested Jan 1, 2027).
2. **Start Grok from the repository root with `grok --sandbox polyperm`.** A repository can define a sandbox profile but can't switch it on. Without the flag, Grok's file and shell rules still apply, but nothing stops a script from opening a denied file or `curl` from reaching a denied host. Linux needs `bubblewrap`; Windows has no sandbox.

## Mapping: terminal tool

| Polyperm | Grok Build | Level |
| --- | --- | --- |
| `shell.allow` | `Bash(...)` in `allow` | enforced |
| `shell.ask` | `Bash(...)` in `ask`; asks even in always-approve mode | best-effort |
| `shell.deny` | `Bash(...)` in `deny` | best-effort |
| `files.read.deny` | `Read(...)` and `Edit(...)` in `deny`, plus the profile's `deny` list | best-effort |
| `files.read.ask`, `files.write.ask` | `Read(...)` or `Edit(...)` in `ask` | best-effort |
| `files.read.allow` | Nothing: Grok reads without asking | enforced |
| `files.write.allow` | `Edit(...)` in `allow` | enforced |
| `files.write.deny` | `Edit(...)` in `deny`. The sandbox can't help (finding 6) | best-effort |
| `network.allow` | `WebFetch(...)` in `allow`, plus the profile's host table | enforced |
| `network.deny` (a host) | `WebFetch(domain:...)` in `deny`, plus the host table | best-effort |
| `network.deny: ["*"]` | The host table with `default = "deny"`. Not a WebFetch rule, because deny beats allow and it would block the allowed hosts | best-effort |
| `network.ask` | `WebFetch(...)` in `ask`; blocked in the sandbox, which can't ask | best-effort |
| `mcp.<server>` | `MCPTool(server__tool)`, wildcards included | enforced; ask is best-effort |
| `unmatched: deny` | Host table only. Start Grok with `--permission-mode dontAsk` to refuse the rest | prompt-only |
| `unmatched: ask`, `allow` | Nothing: the person's permission mode decides | best-effort |
| `why:` | `explain` only | |

## Mapping: Agents Window

| Polyperm | `.cursor/permissions.json` | Level |
| --- | --- | --- |
| `shell.allow` | A command prefix in `terminalAllowlist` | best-effort |
| `mcp.<server>.allow` | `server:tool` in `mcpAllowlist` | best-effort |
| `shell.ask`, `mcp.<server>.ask` | Left off the list | prompt-only |
| Any deny | Nothing: there is no deny list | not possible |
| `files`, `network` | Nothing | not possible |

Because nothing there can take an allow back, Polyperm leaves out any allow that could also run something you deny or ask about. With `allow: [git *]` and `deny: [git push *]`, `git` stays off the list, and `explain` says so.

A list in this file replaces the same list in each person's own editor settings. If nobody on the team uses the Agents Window, switch the file off:

```yaml
agents:
  grok-build:
    agents_window: false
```

`compile --strict` fails on every deny your team wrote while this file is on, because the Agents Window can't hold one.

## Findings that differ from the v1 spec

1. **Grok has an `ask` list now.** The order is deny, ask, allow. In always-approve mode a shell ask still asks, but an ask on Grok's own file tools is skipped.
2. **A shell rule without a wildcard is a prefix.** `Bash(git status)` in `allow` also approves `git status --anything`, and `Bash(sh)` in `deny` also blocks `shuf`. Polyperm writes the first letter as a one-letter class, `Bash([g]it status)`, which matches that exact command only. `Bash(git push *)` doesn't match a bare `git push`, so Polyperm writes both.
3. **Shell denies see more than text, but not everything.** They hold through `/bin/rm`, `sudo`, `env`, `timeout`, `xargs`, `bash -c`, chains, pipes and `$(...)`. They miss `eval`, text piped into a shell, script files, and flags in another order (`rm -r -f` for `rm -rf *`).
4. **File rules cover shell commands that name the file**, such as `cat .env` or `sed -i ... ci.yml`. They miss a script that opens the file itself, and `grep -r` in always-approve mode.
5. **The sandbox closes that gap for reads.** Files on the `deny` list can't be opened by any program Grok starts. On Linux:
   - a matching file created later in the session isn't covered;
   - Grok creates an empty placeholder file or folder for a denied exact path that doesn't exist yet, such as `secrets/`;
   - a deny glob that matches a symlink makes Grok refuse to start. Replace the symlink, or name the real files;
   - a glob with braces, or with `**` inside a path segment, makes Grok refuse to start too, so Polyperm leaves such a pattern to the rules and says so.
6. **The sandbox can't protect a file from writes inside the repository.** `read_only` has no effect there, so `files.write.deny` rests on the rules alone.
7. **The sandbox has a host table**, which the spec didn't know about. Unlisted hosts get a 403 and direct connections fail on Linux. Per the docs, a program on macOS can ignore the proxy.
8. **`domain:` works in one of Grok's two rule formats only.** `WebFetch(domain:x)` covers `x` and its subdomains. In a hand-written `[[permission.rules]]` table, `pattern = "domain:x"` is read as a URL and silently does nothing. Polyperm uses the first form. For an exact host in `allow` it writes `WebFetch(https://x/*)`, so subdomains aren't let in.
9. **Grok also reads `.claude/settings.json`.** The denies and asks there apply too, which is harmless. The bare `PowerShell` deny that Polyperm writes for Claude Code doesn't switch Grok's own shell off (tested on Linux). An exact allow such as `Bash(git status)` is read as a prefix, so if you compile for both agents, Grok approves longer commands that start the same way unless a deny or ask covers them.

## Safety checks in `compile`

`compile` stops, writes nothing, and says what to fix when:

- `.grok/config.toml` already has its own `[permission]` table (TOML allows one; hand-written `[[permission.rules]]` entries can stay);
- `.grok/sandbox.toml` already defines `[profiles.polyperm]`;
- either file isn't valid TOML outside the block, or a block marker is broken;
- `.cursor/permissions.json` isn't valid JSON (comments are fine).

Allowlist entries in `.cursor/permissions.json` that aren't in your policy are removed, and `compile` lists them.

## To verify

- The whole Agents Window mapping on the real app, above all how the allowlist treats chains and pipes such as `npm test && curl ...`. The docs don't say.
- The sandbox on macOS (Seatbelt). Tests so far ran on Linux.
