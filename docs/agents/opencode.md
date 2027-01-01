# OpenCode

Polyperm writes the `permission` block in `opencode.json`, or in `opencode.jsonc` if that is the file you have. The rest of the file keeps its bytes, comments included.

OpenCode isn't in the default `targets`, so add it:

```yaml
targets: [claude, codex, opencode]
```

Two major versions are in use: OpenCode 1 (npm `opencode-ai`) and OpenCode 2 (npm `@opencode/cli`). OpenCode 2 has a new `permissions` list, but still reads the older `permission` block, while OpenCode 1 refuses to start on the new list. So Polyperm writes the older block, which works in both.

Checked against the OpenCode docs ([permissions](https://opencode.ai/docs/permissions/), [config](https://opencode.ai/docs/config/)) and source, and **tested against the real OpenCode 1.19.6 and 2.6.7 on Linux** on Dec 25, 2026. `test/opencode-real.test.ts` repeats the main checks. CI runs it on both versions for every pull request, and on the latest releases nightly.

## Mapping

OpenCode uses the last rule that matches, so each key lists the default first, then allow, ask and deny rules.

| Polyperm | OpenCode `permission` | Level |
| --- | --- | --- |
| `shell.allow` | `bash["cmd *"] = "allow"` | enforced; a pattern with `?` is not possible |
| `shell.ask` / `deny` | `bash["cmd *"]` and `bash["*/cmd *"]`, so `/bin/cmd` matches too | best-effort |
| a shell rule with `\|`, `;` or `&&` | Nothing (each command is checked on its own) | not possible |
| `files.read.allow` | `read["path"] = "allow"` | enforced, or best-effort where `*` reaches further or the path is outside the project |
| `files.read.ask` / `deny` | `read["path"]`; a deny also goes under `edit`, and a folder outside the project under `external_directory` | best-effort |
| `files.write.*` | `edit["path"]`, which covers the edit, write and patch tools | as for read |
| `network.*` | One `webfetch` and one `websearch` setting for every host (see finding 6) | enforced to not possible, see `explain` |
| `mcp.<server>.<tool>` | `<server>_<tool>` | allow and deny enforced, ask best-effort |
| `unmatched: ask` / `deny` | `*` under `bash`, `edit`, `external_directory`, `webfetch` and `websearch`, and `*_*` for MCP and plugin tools | best-effort |
| `unmatched: allow` | Nothing (OpenCode's default) | enforced |
| `why:` | Nothing (no field for it) | |

### `agents.opencode` options

| Option | Effect |
| --- | --- |
| `webfetch_hosts: true` | Write network rules host by host. Everyone needs OpenCode 2: OpenCode 1 refuses to start with it. |

## Findings

1. **There is no sandbox.** Every rule checks a tool call before it runs. Nothing limits what a command does once it is running, which is why almost every deny is best-effort.
2. **Shell rules see through chains, not wrappers.** Tested with `rm -rf *` denied: `a && rm -rf x`, `$(rm -rf x)`, subshells and pipes are all refused. `env rm -rf x`, `X=1 rm -rf x`, `\rm -rf x`, `rm -r -f x`, a double space, `bash -c "rm -rf x"` and `eval 'rm -rf x'` all run.
3. **Read rules don't cover the shell or grep.** Tested: with `.env` denied, `cat .env` and the grep tool still show it.
4. **An allowed command can write files.** Tested: with `git diff *` allowed, `git diff > file` writes the file whatever the `edit` rules say.
5. **Paths are written differently in each version.** OpenCode 1 matches them from the root of the git repository and OpenCode 2 from the folder it starts in, so a deny on `secrets/*` misses when OpenCode 2 starts in a subfolder. Polyperm adds a `../*secrets/*` spelling to deny and ask rules to cover that. **File rules that name a place in the project need Git.** Tested Jan 1, 2027: when Git isn't installed, or the project isn't in a git repository, OpenCode 1 ignores rules such as `secrets/**` or `docs/guide.md`, and OpenCode 2 ignores them when it starts in a subfolder. Rules for a bare name such as `.env`, a `~/` path or a shell command hold either way.
6. **OpenCode 1 can't tell hosts apart.** A list of hosts under `webfetch` is a config error there. By default Polyperm writes one setting for every host: ask when your rules differ by host, or deny with `unmatched: deny`. With `webfetch_hosts: true`, a wildcard host that would loosen the default is left out, because `*` also matches `/` and would let `https://evil.example/x.github.com/` through.
7. **"Allow always" in OpenCode 1 lifts deny rules.** Tested on an edit prompt: answering "Allow always" approves every edit until the session ends, including files with a deny. The source does the same for reads. For shell commands it approves only that kind of command.
8. **`--auto` approves every prompt.** Denies still hold in both versions (tested).
9. **A person's own config can get in the way in OpenCode 1.** It merges `~/.config/opencode/opencode.json` with the project's file key by key and keeps the first file's order. Tested: when the same deny is in both, a broader rule in the project file came after it and won. OpenCode 2 keeps the deny. This is also why Polyperm writes `*_*` instead of `*` for other tools.
10. **An agent's own rules come last.** Rules under `agent.<name>.permission`, or in an agent's Markdown file, beat the ones here. `compile` names the agents that have them. The built-in plan agent works the other way round: it follows the `edit` rules here, so an edit you allow is one it can make.

## Safety checks in `compile`

`compile` stops, writes nothing, and says what to fix when:

- the config file isn't valid JSON;
- it has a `permissions` list, which OpenCode 2 applies after Polyperm's rules;
- another project config file (`.opencode/opencode.json`, or both `opencode.json` and `opencode.jsonc`) sets `permission`, `permissions` or `tools`, because OpenCode merges them all;
- writing would drop a deny or ask rule, or a `tools.<name>: false`, that `polyperm.yaml` doesn't have (`--force` goes ahead without it).

Built-in permissions Polyperm has no rule for, such as `task`, `skill` and `doom_loop`, stay as you wrote them.

`compile` looks only at the repository root and its `.opencode/` folder. OpenCode also merges an `opencode.json` from the subfolder it starts in, and from system and managed settings, and those can override the rules here.

## Not verified

- macOS and Windows. All tests ran on Linux.
- "Allow always" in OpenCode 2 leaving deny rules in place, and lifting read denies in OpenCode 1. Both are read from the docs and source, not tested.
- MCP resources and prompts. Polyperm's MCP rules cover tools only.
