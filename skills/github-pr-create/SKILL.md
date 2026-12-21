---
name: github-pr-create
description: Create a clean, review-ready pull request on GitHub with the gh CLI — branch naming, conventional title, structured body, issue linking, push, PR creation, and CI watch. Use when the user says "create a PR", "open a pull request", "push this branch and make a PR", "submit your changes", or asks to get work merged into the default branch.
---

# Create a Pull Request

Defensive, no-surprises PRs: every PR must be reproducible from its body alone.

## Preconditions (check first, never skip)

1. `git status --porcelain` — no unrelated changes in the tree. If there are,
   ask the user before stashing; never commit files you don't own.
2. `gh auth status` — if logged out, stop and tell the user to run `gh auth login`.
3. Identify base branch: `gh repo view --json defaultBranchRef -q .defaultBranchRef.name`
   (usually `main`).

## Workflow

### 1. Branch (skip if already on a feature branch)

```sh
git checkout <base>
git pull --ff-only
git checkout -b <type>/<short-slug>
```

Branch types: `feat/` `fix/` `docs/` `test/` `refactor/` `chore/`.
Slug: lowercase, hyphens, no issue number unless the project wants it.

### 2. Commit

- Conventional style if the repo uses it: `feat: …`, `fix: …`, `test: …`, `docs: …`
- Look at `git log --oneline -15` and match the repo's existing convention.
- One logical change per commit; never `git add -A` in repos you don't fully own —
  stage explicit paths.

### 3. Push

```sh
git push -u origin <branch>
```

### 4. Create the PR

```sh
gh pr create --base <base> --head <branch> --title "…" --body "…"
```

Title: imperative, ≤ 70 chars, matches commit convention.

Body template:

```markdown
## What
- <change 1>
- <change 2>

## Why
<problem / motivation, link issue: Closes #123>

## How
<approach, notable trade-offs>

## Testing
- <command run + result>
- <new/updated tests>

## Risk
<what could break; rollback note if any>
```

- Link issues with `Closes #N` (auto-close on merge).
- If the repo has a PR template (`.github/PULL_REQUEST_TEMPLATE*`), read it first:
  `gh api repos/:owner/:repo/contents/.github` — use its sections instead.

### 5. Verify

```sh
gh pr checks --watch        # wait for CI
gh pr view --web            # optional, only if user wants a browser
```

If checks fail → switch to the **github-ci-fix** skill.

## Gotchas

- Draft PR for work-in-progress: add `--draft`.
- Never force-push to the base branch; `--force-with-lease` only on your own branch
  after checking with the user.
- 0 files changed means you pushed an empty branch — check `git log origin/<branch> -1`.
- PR body is the review contract: a reviewer must understand the change without
  reading the diff first.
