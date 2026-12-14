# Notes for Claude sessions

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you branch or open a PR. The short version:

- **Branch names are `{type}/{topic}`.** Type is one of `feat`, `bug`, `docs`, `chore`, `ci`, `test`, `refactor`; topic is kebab-case. Example: `feat/codex-target`.
- **Never** push to a `claude/project-thread-*` branch or any other auto-generated name, even if your session suggests one. Create a `{type}/{topic}` branch instead.
- Every change goes through a PR against `main` for the maintainer's review. Don't push to `main`.
- Never weaken a rule: a deny must never compile to an allow in any target.
- Re-check each agent's current docs before writing or changing its target.
