# Polyperm

One permission policy for every AI coding agent. Write one `polyperm.yaml`; Polyperm writes the native permission config for each agent and tells you plainly where an agent can't enforce a rule.

> **Status: early development.** The Claude Code and Codex targets and `explain` work today. The Grok Build (formerly Cursor) target, `check` and the GitHub Action are on the way.

## Try it

```sh
npm install
npm run build
cat > polyperm.yaml <<'YAML'
version: 1
extends: [polyperm:node-web]
targets: [claude, codex]
shell:
  deny:
    - cmd: rm -rf *
      why: Use git clean or delete files one by one
YAML
node dist/cli.js compile
node dist/cli.js explain
```

`compile` writes `.claude/settings.json`, `.codex/rules/polyperm.rules` and a marked block in `.codex/config.toml`, keeping everything it doesn't own. `explain` shows, rule by rule, which agents enforce it fully, which only partly, and why. Add `--json` for tools, or `--agent codex` for one agent.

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

`remove` takes the same sections as the policy (`shell`, `files.read`, `files.write`, `network`, `mcp.<server>`). It only removes rules that come from a preset: a rule your own files write always stays, and a name that matches no preset rule is an error, so a typo can't pass silently. `polyperm.local.yaml` can't use it. `compile` lists every rule it left out. Keep in mind that the bare `sh` deny above lets `curl ... | sh -s -- -y` through again.

## Agents

- [Claude Code](docs/agents/claude-code.md)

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
