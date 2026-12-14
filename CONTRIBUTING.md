# Contributing to Polyperm

Every change lands through a pull request against `main`. Nothing is pushed to `main` directly.

## Branch names

Name every branch `{type}/{topic}`, so the name alone says what the branch holds.

- **type** is one of the types below.
- **topic** is a short kebab-case summary: lowercase letters, digits and hyphens, no slashes.

| Type       | Use it for                                             | Example                         |
|------------|--------------------------------------------------------|---------------------------------|
| `feat`     | A new feature or agent target                          | `feat/codex-target`             |
| `bug`      | A fix for something that behaves wrongly               | `bug/deny-glob-escaping`        |
| `docs`     | Documentation only                                     | `docs/v1-spec`                  |
| `chore`    | Tooling, dependencies, housekeeping                    | `chore/bump-zod`                |
| `ci`       | GitHub Actions and other CI configuration              | `ci/node-matrix`                |
| `test`     | Tests or fixtures only                                 | `test/golden-merge-existing`    |
| `refactor` | Code changes that keep behaviour the same              | `refactor/split-claude-rules`   |

Rules of thumb:

- One goal per branch. If a branch grows a second goal, split it.
- Pick the type for the main purpose of the change. A feature that also adds tests is still `feat`.
- Don't use tool-generated or personal names such as `claude/project-thread-*`, `patch-1` or `jaspreet/wip`.

The pattern, for tooling:

```
^(feat|bug|docs|chore|ci|test|refactor)/[a-z0-9]+(-[a-z0-9]+)*$
```

## Pull requests

- Title the PR in plain words for what it does.
- Keep it to the branch's one goal.
- A rule must never get weaker in any target: a `deny` never compiles to an `allow`.
