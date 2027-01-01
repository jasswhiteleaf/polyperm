# Polyperm

One permission policy for every AI coding agent. Write one `polyperm.yaml`; Polyperm writes the native permission config for each agent and tells you plainly where an agent can't enforce a rule.

> **Status: early development.** The Claude Code, Codex and Grok Build (formerly Cursor) targets, `import` and `explain` work today. `check` and the GitHub Action are on the way.

## Try it

```sh
npm install
npm run build
cat > polyperm.yaml <<'YAML'
version: 1
extends: [polyperm:node-web]
targets: [claude, codex, grok-build]
shell:
  deny:
    - cmd: rm -rf *
      why: Use git clean or delete files one by one
YAML
node dist/cli.js compile
node dist/cli.js explain
```

`compile` writes `.claude/settings.json`, `.codex/rules/polyperm.rules`, `.grok/config.toml`, `.grok/sandbox.toml`, `.cursor/permissions.json` and marked blocks in `.codex/config.toml`, keeping everything it doesn't own. `explain` shows, rule by rule, which agents enforce it fully, which only partly, and why. Add `--json` for tools, or `--agent codex` for one agent.

On Windows, Claude Code also has a PowerShell tool that shell rules don't cover, so `compile` turns it off when your policy denies or asks about shell commands. Claude then needs Git Bash. See [Windows](docs/agents/claude-code.md#windows) for how to keep PowerShell on.

`compile` also writes `polyperm.lock.json`: a hash of each section it owns, plus the reasons in your policy. Commit it. If someone edits a generated section by hand, the next `compile` warns before it replaces the edit (`--dry-run` shows the warning without writing). Your own settings around those sections aren't tracked.

### Already use Claude Code?

```sh
node dist/cli.js import --from claude
```

`import` reads `.claude/settings.json` and writes a `polyperm.yaml` with the same rules, so `compile` gives Claude Code back what it had and gives the other agents the same policy. It lists every rule it couldn't turn into a Polyperm rule, such as `Agent(Explore)` or `WebSearch`, and `compile` keeps the deny and ask ones in `.claude/settings.json` as they are. It never replaces an existing `polyperm.yaml` unless you pass `--force`. See [Claude Code](docs/agents/claude-code.md#import) for the details.

## The policy

```yaml
version: 1
extends: [polyperm:safe-default]   # presets, then this file, then polyperm.local.yaml
targets: [claude, codex, grok-build]
unmatched: ask                     # ask | allow | deny for anything no rule covers

shell:
  allow: [npm run *, git status]
  ask:
    - cmd: git push *
      why: Pushes leave your machine
  deny: [sudo *]

files:
  read:
    deny: [.env, .env.*, "**/*.pem"]
  write:
    allow: [src/**, tests/**]

network:
  allow: [registry.npmjs.org, "*.github.com"]
  deny: ["*"]                      # every host not allowed

mcp:
  github:
    allow: [get_*, list_*]
    deny: [delete_*]
```

Deny beats ask beats allow, in every agent. `polyperm.local.yaml` (git-ignored) can add rules for you alone, but it can't loosen a team rule. Editors get autocomplete from [`schema/polyperm.schema.json`](schema/polyperm.schema.json).

Presets: `polyperm:safe-default`, `polyperm:node-web`, `polyperm:ci-headless` (see [`presets/`](presets)).

### Lifting a preset rule

Because deny always wins, an `allow` can't get past a preset's deny. To lift one, name it under `remove`, written exactly as the preset writes it. For example, `safe-default` denies `sh *` so that `curl ... | sh` installers can't run, which also blocks your own shell scripts:

```yaml
extends: [polyperm:safe-default]
remove:
  shell: [sh *]          # lift the preset's block on every sh command
shell:
  deny: [sh]             # still block a download piped into a bare sh
  allow: [sh ./scripts/*]
```

`remove` takes the same sections as the policy (`shell`, `files.read`, `files.write`, `network`, `mcp.<server>`). It only removes rules that come from a preset: a rule your own files write always stays, and a name that matches no preset rule is an error, so a typo can't pass silently. `polyperm.local.yaml` can't use it. `compile` and `explain` list every rule that was left out.

Before you lift a rule, know what it changes:

- A removed rule is gone for every agent, not just one. Codex already can't enforce the `sh *`, `bash *` and `zsh *` blocks (see [Codex](docs/agents/codex.md)), so lifting them changes nothing there, but it does open them in Claude Code.
- `remove` matches by pattern, not by action. If two presets you extend both have `git push *`, one as `ask` and one as `deny`, both go. To turn a preset's deny into an ask, remove the pattern and add your own rule: `remove: { shell: [sh *] }` with `shell: { ask: [sh *] }`.
- The bare `sh` deny above lets `curl ... | sh -s -- -y` through again, and Codex can't enforce it at all.
- An allow such as `sh ./scripts/*` also matches `sh ./scripts/../anything.sh`, because `*` matches any text. Name the scripts one by one if that matters.
- Once the team file lifts a block, a `polyperm.local.yaml` can allow what the preset used to deny, unless your own files deny it.

## Agents

Each page has the full mapping, what was tested on the real agent, and what the agent can't enforce.

- [Claude Code](docs/agents/claude-code.md)
- [Codex](docs/agents/codex.md)
- [Grok Build](docs/agents/grok-build.md), formerly Cursor: the terminal tool and the Agents Window. Start it with `grok --sandbox polyperm`, because a repository can't switch Grok's sandbox on by itself.
- [OpenCode](docs/agents/opencode.md): add `opencode` to `targets`. It isn't there by default.

## Development

```sh
npm ci
npm test                    # unit, golden and never-weaker property tests
npm run test:update-golden  # after a deliberate output change; review the diff
npm run schema              # regenerate the JSON Schema
```

Requires Node 22.12 or later.

## License

MIT
