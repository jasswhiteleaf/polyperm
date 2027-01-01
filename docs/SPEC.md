# Polyperm v1 spec

One permission policy for every AI coding agent. Written Dec 13, 2026; agent formats checked against their docs that day.

## Summary

Polyperm is a TypeScript CLI and GitHub Action: you write one `polyperm.yaml`, it writes the native permission config for Claude Code, Codex and Grok Build (formerly Cursor), and it tells you plainly where an agent can't enforce a rule. v1 launches Thursday, Feb 4, 2027, after a six-week build that starts Monday, Dec 28.

The one thing v1 must get right is honesty about gaps. Every agent enforces rules differently, and no existing tool shows a team which of its rules are real limits and which are only prompts.

## What each agent supports today

All three v1 targets have allow and deny rules for shell commands, but only some of them have an OS-level sandbox that makes a file or network rule a real boundary. Checked against each agent's own docs on Dec 13, 2026.

| Agent | Where rules live (project) | Shell rules | File rules | Network rules | MCP rules | Real boundary? |
| --- | --- | --- | --- | --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/permissions) | `.claude/settings.json`, key `permissions` | `Bash(npm run *)` in `allow`, `ask`, `deny`; deny beats ask beats allow | `Read(path)` and `Edit(path)`, gitignore syntax, `//` for absolute | `WebFetch(domain:host)`, also feeds the sandbox domain list | `mcp__server__tool`, `mcp__server__*` | Only with the sandbox on. Docs say Bash rules match command text, so `/bin/rm` or `sh -c` slips past a deny |
| [Codex](https://learn.chatgpt.com/docs/agent-configuration/rules) | `.codex/rules/*.rules` (Starlark `prefix_rule`) and `.codex/config.toml` | `prefix_rule(pattern=["git","push"], decision="forbidden")`; decisions `allow`, `prompt`, `forbidden`; strictest wins | Permission profiles (beta): `permissions.<name>.filesystem.<glob> = "read" / "write" / "deny"`, plus `sandbox_mode` | `permissions.<name>.network.domains.<host> = "allow" / "deny"`, enforced only with `features.network_proxy` on | `mcp_servers.<id>.enabled_tools` and `disabled_tools` | Yes for files and network, through the sandbox. Note: a rule's `allow` runs the command outside the sandbox |
| [Grok Build](https://docs.grok.com/build/features/permissions) terminal | `.grok/config.toml` `[permission]`, `.grok/sandbox.toml` | `Bash(rm -rf *)` in `allow`, `ask`, `deny`; deny beats ask beats allow | `Read(path)` and `Edit(path)`, plus the sandbox profile's `deny = ["**/.env"]` | `WebFetch(domain:host)`, plus a host table in the sandbox profile | `MCPTool(server__tool)` | Yes on Linux (Landlock, bubblewrap) and macOS (Seatbelt), but only when the user starts `grok --sandbox <profile>`; a project can't switch it on |
| [Grok Build](https://docs.grok.com/build/agents-window/reference/permissions) Agents Window | `.cursor/permissions.json` | `terminalAllowlist` only, no deny list | None | None | `mcpAllowlist` (`server:tool`) | No. Docs call it "best-effort convenience", not a security boundary |

Four facts shape the design:

1. **Cursor became Grok Build on Dec 1, 2026** ([The Next Web](https://thenextweb.com/news/grok-build-cursor-rename-spacexsi-agents-window)). Cursor's docs now redirect to Grok's. The Agents Window still reads `.cursor/permissions.json`, while the terminal tool uses `.grok/`. The target is `grok-build`, with `cursor` kept as an alias.
2. **Project rules wait for trust.** Claude Code holds a project's allow rules until you accept its trust dialog, and Codex skips `.codex/` entirely in untrusted projects. Grok Build skips the project's rules, denies included, until the folder is trusted. Deny rules in Claude Code apply right away.
3. **Codex rules are marked experimental**, and its permission profiles are beta. Expect format changes, so the Codex writer needs its own tests against a pinned Codex version.
4. **Codex's `allow` is stronger than the others'.** It means "run outside the sandbox without asking", so the compiler maps a Polyperm allow to Codex `allow` only when you opt in.

For later versions:

- **GitHub Copilot CLI:** `--allow-tool` and `--deny-tool` flags such as `shell(git push)`; deny always wins. Flags last one session, and saved approvals live in `~/.copilot/permissions-config.json`, so there's no project file to write. Polyperm can emit a wrapper script. ([docs](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools))
- **Gemini CLI:** a strong TOML policy engine with `[[rule]]`, `commandPrefix`, `decision = "allow" / "deny" / "ask_user"` and priorities. The workspace tier (`.gemini/policies/`) is disabled today, so rules only work at user or admin level. ([docs](https://geminicli.com/docs/reference/policy-engine))

## Existing projects and how v1 beats them

Three projects already try this, all under 5 stars. ExaDev's is the serious one, so v1 has to win on honesty, CI and Grok Build support rather than on the basic idea.

| Project | Stars | Approach | Targets | What it lacks |
| --- | --- | --- | --- | --- |
| [ExaDev/agent-permissions](https://github.com/ExaDev/agent-permissions) (npm `agent-perms`) | 4 | One `.agents/permissions.json`, two-way codecs per agent, an evaluator and an MCP sync daemon. Apache-2.0, about 400 commits | Claude Code, Codex, OpenCode, Crush, Oh My Pi | No Cursor or Grok Build, no explain, no drift check or GitHub Action, no presets. A deny a target can't express fails the whole compile |
| [Fusengine/harness](https://github.com/Fusengine/harness) | 2 | Runtime hooks: installs hook wiring and checks each tool call live. Bun, MIT | 13 agents detected; full coverage only for Claude Code, Cursor edits advisory | Doesn't write native config, so it needs Bun at every call. No explain or presets |
| [ai-solutions-sk/bylaws](https://github.com/ai-solutions-sk/bylaws) | 4 | Policy in English, compiled to rules, enforced through each agent's pre-run hook | Several, through hooks | Hook-dependent, so it inherits each agent's hook gaps |

Star counts and descriptions are from GitHub search on Dec 13, 2026. I read ExaDev's and Fusengine's READMEs; I only saw the description for bylaws.

Where v1 wins:

- **A gap report instead of a hard stop.** Every compiled rule gets a level per agent: enforced, prompt-only, best-effort or not possible. `polyperm explain` prints it in plain English, and `--strict` turns any unenforceable deny into a failure for teams that want ExaDev's behaviour.
- **Drift check in CI.** A GitHub Action fails a pull request when someone edits `.claude/settings.json` or `.codex/rules` by hand.
- **Grok Build from day one**, both the Agents Window and the terminal tool. Nobody covers it yet.
- **Presets** that work in one line, so the first run takes under a minute.
- **YAML with comments and `why:` reasons**, which flow into Codex `justification` and the explain output.
- **Native files only.** No daemon, no hooks, nothing running at tool-call time.

## Policy schema

One file, `polyperm.yaml`, at the repository root, with five sections: shell, files, network, mcp and per-agent overrides. Each list takes plain strings or objects with a `why:` reason. The schema is written in Zod and exported as JSON Schema, so editors give autocomplete.

```yaml
# polyperm.yaml
version: 1
extends: [polyperm:node-web]      # presets, then local files, merged in order
targets: [claude, codex, grok-build]
unmatched: ask                    # ask | allow | deny for anything no rule covers (best-effort)

shell:
  allow:
    - npm run *
    - git status
    - git diff *
  ask:
    - cmd: git push *
      why: Pushes leave your machine
  deny:
    - cmd: rm -rf *
      why: Use git clean or delete files one by one
    - sudo *

files:
  read:
    deny: [.env, .env.*, secrets/**, "**/*.pem"]
  write:
    allow: [src/**, tests/**, docs/**]
    deny:
      - path: .github/workflows/**
        why: CI changes go through review

network:
  allow: [registry.npmjs.org, "*.github.com"]
  deny: ["*"]                      # everything else

mcp:
  github:
    allow: [get_*, list_*, search_*]
    deny: [delete_*, merge_*]

agents:                           # escape hatches, passed through as-is
  codex:
    sandbox: workspace-write
    allow_runs_outside_sandbox: false
  claude:
    defaultMode: acceptEdits
```

Rules for the format:

- **Shell patterns** use Claude Code's wording: words up to the first `*` are literal, and a trailing `  * ` also matches the bare command. That's the syntax most people already know.
- **Paths** are relative to the repository root and use gitignore syntax. Absolute paths start with `//`, home paths with `~/`, the same as Claude Code.
- **Precedence** is always deny, then ask, then allow, in every agent. Where an agent has no ask, Polyperm writes the strictest thing that still lets the command run with approval, and the gap report says so.
- **`polyperm.local.yaml`** is git-ignored and merged last, for personal additions. It can add denies freely, but an allow there can't override a team deny.
- **Validation** catches typos, a `*` before the subcommand (the same warning Claude Code gives), and allow rules that a deny makes useless.

## Compile mapping per agent

Each Polyperm rule becomes the closest native rule, and every cell carries an enforcement level for the gap report. Cells marked "verify" rest on a docs gap and are the first thing to test in that agent's build week. Cells marked "Tested" were checked against the real agent; the Codex column was tested against Codex 0.177.4 on Dec 14, 2026, with details in [docs/agents/codex.md](agents/codex.md). The Grok Build terminal column was tested against Grok Build 1.0.116 on Dec 25, 2026, with details in [docs/agents/grok-build.md](agents/grok-build.md); the Agents Window column rests on the docs.

| Polyperm rule | Claude Code | Codex | Grok Build terminal | Grok Build Agents Window |
| --- | --- | --- | --- | --- |
| `shell.allow` | `Bash(...)` in `allow`. Prompt-free, text match | No rule by default, since sandboxed commands already run. With `allow_runs_outside_sandbox`, `prefix_rule(decision="allow")` | `Bash(...)` in `allow`; an exact command as `Bash([g]it status)`, since a rule without a wildcard is a prefix. Tested | `terminalAllowlist`, as `npm run`. Left out when it could also run a denied or asked command (verify chain handling) |
| `shell.ask` | `Bash(...)` in `ask` | `prefix_rule(decision="prompt")` | `Bash(...)` in `ask`, which asks even in always-approve mode. Tested | Left out of allowlist. Gap: prompt-only |
| `shell.deny` | `Bash(...)` in `deny`. Gap: best-effort, text match only | `prefix_rule(decision="forbidden")`. Prefix patterns only; a `*` mid-pattern is not possible, and neither is a bare `sh`/`bash` (it would catch Codex's own `bash -lc`). Tested | `Bash(...)` in `deny`. Gap: best-effort, `eval` and scripts slip past. Tested | Not possible. Gap: none |
| `files.read.deny` | `Read(path)` in `deny`, also blocks Edit and Write | Profile `filesystem."path" = "deny"`, plus `"glob/**"` for globs. Enforced by sandbox; best-effort while Codex may rerun outside it. Tested | `Read(path)` and `Edit(path)` in `deny`, plus sandbox profile `deny = [...]`. Best-effort, since only the user can switch the sandbox on. Tested | Not possible |
| `files.write.allow` | `Edit(path)` in `allow` | Already writable under `:workspace`; `"path" = "write"` on a read-only base. No globs | `Edit(path)` in `allow`. Tested | Not possible |
| `files.write.deny` | `Edit(path)` in `deny` | Profile `filesystem."path" = "read"`. A glob is not possible (Codex refuses `read` globs). Tested | `Edit(path)` in `deny`. The sandbox can't make a path inside the repository read-only. Tested | Not possible |
| `network.allow` | `WebFetch(domain:...)` in `allow`, which also feeds the sandbox domain list | Profile `network.domains."host" = "allow"` plus `features.network_proxy`, which a project can set. Tested | `WebFetch(...)` in `allow`, plus the sandbox profile's host table. Tested | Not possible |
| `network.deny: ["*"]` | Sandbox on with only the allowed domains. Not `WebFetch(domain:*)` in deny, because deny beats allow and would block everything | Proxy on with only the allowed hosts (not `network.mode`). Tested | Sandbox host table with `default = "deny"`, not a WebFetch rule. Tested | Not possible |
| `mcp.<server>.allow` | `mcp__server__tool` in `allow` | Nothing. Filters break Codex for users without the server, so MCP rules need `agents.codex.mcp_tool_filters`. Tested | `MCPTool(server__tool)` in `allow`, wildcards included. Tested | `mcpAllowlist`, as `server:tool` |
| `mcp.<server>.deny` | `mcp__server__tool` in `deny` | `disabled_tools`, exact names only, with the opt-in | `MCPTool(server__tool)` in `deny`. Tested | Not possible |
| `why:` | Kept in `polyperm.lock.json` and explain only | `justification` on the rule | Explain only | Explain only |

Files Polyperm writes, and how it avoids clobbering your settings:

- **Claude Code:** only the `permissions` key (and `sandbox` when network rules need it) in `.claude/settings.json`. Every other key stays as it is.
- **Codex:** owns `.codex/rules/polyperm.rules` outright, and writes `default_permissions = "polyperm"` in a marked block at the top of `.codex/config.toml` (TOML only allows top-level keys before the first table) and the `[permissions.polyperm]` profile in a marked block at the end. Codex ignores profiles when `sandbox_mode` is set anywhere, so the writer refuses a project file that sets it.
- **Grok Build:** a marked block in `.grok/config.toml`, a `polyperm` profile in `.grok/sandbox.toml`, and the two arrays in `.cursor/permissions.json`. Grok concatenates user and project arrays, so Polyperm writes only the project file.
- **`polyperm.lock.json`** records a hash of each section Polyperm owns. That's how `check` tells your edits from its own. It also keeps each rule's `why`, except those from `polyperm.local.yaml`. `compile` warns before it replaces a hand edit, and when a file is left behind by a target you dropped.

## CLI commands, explain, the Action and presets

v1 has six commands. `explain` is the one people will screenshot, so its output gets the most design care.

| Command | What it does |
| --- | --- |
| `polyperm init` | Asks which agents you use and which preset, writes `polyperm.yaml`, adds `polyperm.local.yaml` to `.gitignore`. `--targets`, `--preset` and `--yes` skip the questions |
| `polyperm import --from claude` | Builds `polyperm.yaml` from an existing `.claude/settings.json`, so current Claude Code users start in one step |
| `polyperm compile` | Writes the native files. `--strict` fails if any deny the team wrote lands as "none" in a target. A preset's deny that lands as "none" only warns, so the default presets pass |
| `polyperm explain [--agent codex] [--json]` | Plain-English report of what each agent can do and where a rule isn't enforced |
| `polyperm check` | Exits 1 when native files differ from what `compile` would write, and prints the diff. Takes `--strict` and `--json`. Used in CI |
| `polyperm test "git push origin main"` | Shows the decision each agent would make for one command, file, domain or MCP tool, and marks any agent that is looser than the policy |

Example `explain` output:

```text
polyperm explain — 3 agents, 14 rules

Claude Code    12 enforced · 2 best-effort
Codex          11 enforced · 2 prompt-only · 1 not possible
Grok Build     8 enforced · 3 prompt-only · 3 not possible

Not fully enforced:
  deny  shell  rm -rf *
        Claude Code  best-effort  Matches the command text only. "/bin/rm -rf" or
                                  "sh -c 'rm -rf'" would not match. Turn on the sandbox
                                  for a real limit.
        Agents Window  not possible  The Agents Window has no deny list.
  ask   shell  git push *
        Agents Window  prompt-only  Left off the allowlist, so the Agents Window's
                                    run mode decides whether to ask.

Trust: Claude Code and Codex apply project allow rules only after you trust this folder.
Grok Build applies none of the project's rules until you do.
```

### GitHub Action

```yaml
# .github/workflows/polyperm.yml
on: [pull_request]
jobs:
  polyperm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <owner>/polyperm@v1
        with:
          strict: true          # fail on denies no target can enforce
          comment: true         # post the explain summary on the PR
```

The Action runs `check`, fails on drift, and posts or updates one PR comment with the explain summary when the policy changes. It's a composite action that runs the published npm package, so it needs no Docker image.

### Presets

| Preset | For | Highlights |
| --- | --- | --- |
| `polyperm:safe-default` | Any repo, first install | Read secrets denied (`.env*`, `*.pem`, `~/.ssh`), `rm -rf`, `sudo` and `curl \| sh` denied, `git push` asks, network asks |
| `polyperm:node-web` | Next.js, React Native, Node services | Extends safe-default. Allows `npm`, `pnpm`, `yarn` scripts, `git` read commands, writes under `src`, `app`, `tests`; npm and GitHub domains allowed |
| `polyperm:ci-headless` | Agents running in CI or unattended | Everything not allowed is denied, no ask rules (nobody is there to answer), network limited to the package registry |

Presets live in the repo as plain YAML, so contributors can add `python`, `dotnet` or `monorepo` presets as first issues.

## Repo layout, tests and docs

One TypeScript package on Node 20+, built with tsup and tested with Vitest. Each agent is a self-contained "target" module, so adding Copilot or Gemini later is one folder and a fixture set.

```text
polyperm/
  src/
    schema/          Zod schema, JSON Schema export, validation messages
    policy/          load, merge presets + local file, normalise into one model
    targets/
      claude/        compile() -> files + gaps, import()
      codex/         rules writer (Starlark), config.toml block writer
      grok-build/    terminal config, sandbox profile, Agents Window JSON
    gaps/            enforcement levels and their plain-English reasons
    explain/         text and JSON renderers
    io/              marked-block merge for TOML/JSON, lock file, diff
    cli.ts
  presets/           safe-default.yaml, node-web.yaml, ci-headless.yaml
  action/action.yml  composite GitHub Action
  schema/polyperm.schema.json
  test/
    fixtures/<case>/polyperm.yaml + expected/<target>/...
  docs/              agents/, recipes/, gaps.md
  examples/          next-app/, monorepo/
```

Tests that matter:

- **Golden files:** each fixture compiles to expected native files for every target. Snapshot updates need a reviewer.
- **Never weaker:** a property test that a compiled deny is never an allow in any target, and that an ask never becomes a silent allow.
- **Round trip:** generated TOML and JSON parse cleanly; `import --from claude` then `compile` returns the same Claude rules.
- **Merge safety:** compiling into a settings file with other keys leaves those keys byte-for-byte unchanged.
- **Real agents in CI (nightly):** run `codex execpolicy check` against the generated rules file for a list of commands. Add Claude Code and Grok Build checks where they have a headless way to ask "would this run?".
- **Windows paths:** fixtures with `C:\` paths, since Claude Code normalises them to `/c/...`.

Docs plan:

- **README:** one-line pitch, a 30-second GIF of `init` then `explain`, the gap table, the three presets, and "Why not just copy settings between agents?".
- **docs/agents/:** one page per agent: files written, mapping, gaps, trust behaviour, tested version.
- **docs/gaps.md:** every gap with its reason and a source link, so `explain` can link to it.
- **docs/recipes/:** monorepo, CI bot, "migrate from Claude Code settings".
- **CONTRIBUTING.md:** how to add a target and a preset, with labelled good first issues for Copilot CLI, Gemini CLI, OpenCode and new presets.

## Release plan

Ship in three steps so the public launch has real users behind it: a quiet alpha, a beta with a few outside testers, then v1.0 with the posts.

| Release | Target date | What's in it | Who sees it |
| --- | --- | --- | --- |
| 0.1 alpha | Jan 10, 2027 | Schema, Claude Code and Codex targets, `explain` | Public repo, no announcement |
| 0.9 beta | Jan 31, 2027 | All three targets, `check`, the Action, presets, `import` | 5 to 10 invited developers; dogfooded on real repos |
| 1.0 | Feb 4, 2027 (a Thursday) | Docs finished, Action on the GitHub Marketplace | Launch posts, Show HN |

Release mechanics: Changesets for versions and changelog, npm publish with provenance from GitHub Actions, and a moving `v1` tag for the Action.

## Week-by-week build plan

Six weeks from Monday, Dec 28 to the Feb 4 launch. Each week ends with something that runs.

| Week | Dates | Build | Done when |
| --- | --- | --- | --- |
| 1 | Dec 28 to Jan 3 | Repo, CI, Zod schema and JSON Schema, policy loading and merging, Claude Code target, golden tests | `polyperm compile` writes a correct `.claude/settings.json` for 5 fixtures |
| 2 | Jan 4 to Jan 10 | Codex target (rules file and permission profile), gap model, `explain` text and JSON, `import --from claude` | 0.1 alpha tagged; `codex execpolicy check` agrees with Polyperm on 20 test commands |
| 3 | Jan 11 to Jan 17 | Grok Build target (terminal config, sandbox profile, Agents Window JSON), marked-block merging, lock file | The "verify" cells in the mapping table are tested and fixed |
| 4 | Jan 18 to Jan 24 | `check`, `test`, `init`, the three presets, the GitHub Action with PR comment | The Action fails a demo PR that edits `.claude/settings.json` by hand |
| 5 | Jan 25 to Jan 31 | Dogfood on real repos, fix what breaks, write README and docs, invite 5 to 10 testers | 0.9 beta published; README GIF recorded |
| 6 | Feb 1 to Feb 7 | Tester fixes, Windows path checks, Marketplace listing, launch posts drafted | 1.0 published Thursday, Feb 4; launch posts go out |

After launch, in order: Copilot CLI wrapper script, Gemini CLI user-level policy, then an optional Claude Code hook that closes the "text match only" gap. OpenCode was on this list and moved into v1 (see [OpenCode](agents/opencode.md)).

## Sources

- Claude Code permissions: [code.claude.com/docs/en/permissions](https://code.claude.com/docs/en/permissions)
- Codex config reference: [learn.chatgpt.com/docs/config-file/config-reference](https://learn.chatgpt.com/docs/config-file/config-reference)
- Codex rules: [learn.chatgpt.com/docs/agent-configuration/rules](https://learn.chatgpt.com/docs/agent-configuration/rules)
- Grok Build terminal permissions: [docs.grok.com/build/features/permissions](https://docs.grok.com/build/features/permissions)
- Grok Build sandbox: [docs.grok.com/build/features/sandbox](https://docs.grok.com/build/features/sandbox)
- Grok Build Agents Window permissions.json: [docs.grok.com/build/agents-window/reference/permissions](https://docs.grok.com/build/agents-window/reference/permissions)
- Cursor renamed Grok Build: [The Next Web, Dec 1, 2026](https://thenextweb.com/news/grok-build-cursor-rename-spacexsi-agents-window)
- GitHub Copilot CLI allowing tools: [docs.github.com](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools)
- Gemini CLI policy engine: [geminicli.com/docs/reference/policy-engine](https://geminicli.com/docs/reference/policy-engine)
- Existing projects: [ExaDev/agent-permissions](https://github.com/ExaDev/agent-permissions), [Fusengine/harness](https://github.com/Fusengine/harness), [ai-solutions-sk/bylaws](https://github.com/ai-solutions-sk/bylaws)
