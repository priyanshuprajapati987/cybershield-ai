---
name: github-pr-review
description: Review a GitHub pull request end-to-end with the gh CLI — fetch context, read the diff, check out the branch, run the test suite, inspect CI status, and submit an approve / request-changes / comment review with concrete findings. Use when the user says "review this PR", "check PR #N", "look at the pull request", "is this safe to merge", or asks for a merge decision.
---

# Review a Pull Request

Rule: **never approve code you have not run.** A review ends with a verdict —
approve, request changes, or an explicit "needs human decision" note.

## Workflow

### 1. Context (no checkout yet)

```sh
gh pr view <N> --json title,body,author,baseRefName,headRefName,isDraft,mergeable,url
gh pr checks <N>                    # CI status before you invest time
gh pr diff <N>                      # the actual change
```

- Draft PRs: review is advisory; say so in the comment.
- `mergeable: CONFLICTING` → tell the user to rebase first; don't review stale code.

### 2. Check it out and run it

```sh
gh pr checkout <N>
```

Run the project's real test command (find it in README / CI workflow,
e.g. `python -m unittest discover -s tests` or `pytest -o addopts=""`).
Also run linters if the repo has them. **A green local run is the floor, not a bonus.**

If you can't run it (missing tooling, no env), say that explicitly in the review
instead of pretending you did.

### 3. Review checklist

Read the diff with these lenses, in this order:

1. **Correctness** — does it do what the title/body claim? Edge cases, off-by-one,
   error paths swallowed by bare `except`.
2. **Security** — new network calls, command execution, path traversal, secrets
   committed, missing auth on new endpoints. (For this repo: anything touching
   `block`, firewall, quarantine, tokens must stay defensive + confirmation-gated.)
3. **Tests** — are new code paths covered? Tests that assert nothing (`assert True`,
   no assertions) are a finding.
4. **Scope** — unrelated changes in the diff? Flag for split.
5. **API/data contracts** — public functions still never raise / return the
   documented `{"ok": bool, ...}` shape (repo convention).
6. **Docs** — commands added? README/help text updated?
7. **Style** — match surrounding code, not your personal taste.

### 4. Submit the review

```sh
# approve (only with green local tests + green CI)
gh pr review <N> --approve --body "…"

# changes needed
gh pr review <N> --request-changes --body "…"

# neutral comment (questions, no verdict)
gh pr comment <N> --body "…"
```

Review body format:

```
## Verdict: approve / request changes

## Blocking
- file.py:12 — <why this breaks> → <suggested fix>

## Non-blocking
- style nit: …

## Verified
- tests: <command> → <result>
- CI: <status>
```

## Gotchas

- One `gh pr review` per PR — you can't submit twice; edit via `gh api` if needed.
- Don't bikeshed: max ~3 blocking findings; a wall of nits gets ignored.
- Never approve your own PR on an account that both authored and reviews it —
  ask the user to review.
- `gh pr diff` shows the merge diff; for "what did this branch alone change" use
  `gh pr diff <N> --diff-filter=...` or compare `main...branch`.
