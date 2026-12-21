# GitHub Workflow Skills

Agent Skills (SKILL.md format) for GitHub work — built for coding agents
(Claude Code, OpenCode, Copilot, Cursor) to do GitHub chores correctly and
consistently. Copy them into your agent's skills directory or keep them in
the repo and reference them from `AGENTS.md`.

## Skills

| Skill | Trigger | Kya karta hai |
|---|---|---|
| [github-pr-create](github-pr-create/SKILL.md) | "create a PR", "open a pull request" | Branch → conventional commit → push → PR with structured body → watch CI |
| [github-pr-review](github-pr-review/SKILL.md) | "review PR #N", "is this mergeable" | Context → checkout → **run the tests** → checklist → approve/request-changes with findings |
| [github-issue-triage](github-issue-triage/SKILL.md) | "triage issues", "file a bug report" | Survey → classify → label → reproducible issue templates → close with reasons |
| [github-release](github-release/SKILL.md) | "cut a release", "tag v1.2.0" | Semver → changelog → green-tree pre-flight → `gh release create` → verify |
| [github-ci-fix](github-ci-fix/SKILL.md) | "CI is red", "fix the pipeline" | Failed-job logs → classify → reproduce locally → minimal fix → re-run failed only |
| [github-repo-growth](github-repo-growth/SKILL.md) | "make repo trending", "more stars" | Honest visibility work: README, topics, templates, good-first-issues, traffic metrics |

## Format

Each skill is a single `SKILL.md` with YAML frontmatter:

```yaml
---
name: github-pr-create          # kebab-case, matches folder name
description: …                  # WHEN to use it — this is what agents match on
---
```

The `description` is the trigger surface: write it as "Use when the user says
X, Y, or asks for Z" so the agent loads the skill at the right moment.

## Install (per agent)

- **Claude Code**: copy folders into `~/.claude/skills/` (project: `.claude/skills/`)
- **OpenCode**: copy into `.opencode/skill/` in the project
- **Cursor / Copilot**: reference from `AGENTS.md` / instructions file

## Design rules used here

1. **Run before approving** — no review ends with a verdict without a real test run.
2. **Explicit `gh` commands** — no vague advice; every step has a copy-pasteable command.
3. **Honesty over hype** — especially `github-repo-growth`: no guarantee, no ToS violations.
4. **Safety rails** — never `git add -A` in shared repos, never print secrets,
   never weaken a test to go green, confirm before identity changes.
