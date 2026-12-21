---
name: github-ci-fix
description: Diagnose and fix failing GitHub Actions CI with the gh CLI — list runs, pull failed job logs, map the failure to a local reproduction, apply a minimal fix, and re-run only the failed jobs until green. Use when the user says "CI failed", "checks are red", "fix the pipeline", "the build broke", "workflow failed", or when gh pr checks shows failing jobs after a push.
---

# Fix a Red CI

Order of attack: **read the log → reproduce locally → minimal fix → re-run failed only.**

## 1. Find the failure

```sh
gh run list --limit 10                 # or for a PR: gh pr checks <N>
gh run view <RUN_ID> --log-failed      # failed jobs, error lines only
gh run view <RUN_ID> --json jobs \
  --jq '.jobs[] | select(.conclusion=="failure") | {name, steps: [.steps[] | select(.conclusion=="failure") | .name]}'
```

No `gh` access? Ask the user to paste the failing step's log tail (~50 lines).

## 2. Classify before touching code

| Failure type | Typical log line | Fix direction |
|---|---|---|
| Real bug | `AssertionError`, traceback | Fix code/test — the CI is right |
| Flaky test | passes locally, random timeout/ordering | Stabilize test (timeouts, ordering, isolation) |
| Lint/format | `ruff`, `flake8`, `black --check` | Run the linter locally, apply its fix |
| Env/infra | `command not found`, rate limit, network | Retry first; then workflow file |
| Windows-specific | path (`\` vs `/`), cp1252 encode, `.exe` | Guard platform code, use `pathlib` |
| Dependency drift | `ModuleNotFoundError`, resolver conflict | Pin/lock the dependency |
| Secret missing | `secret not found` | Never print it — tell user to add repo secret |

**Do not "fix" a failing test by deleting or weakening it** unless the user explicitly
asks. If the test is wrong, say so and explain why.

## 3. Reproduce locally

Run the *same* command CI runs — read the workflow file first:

```sh
cat .github/workflows/*.yml          # find the run: step
```

Match the matrix (OS, Python version) if it differs from your machine. A failure
you can't reproduce locally → inspect the full job log, not just the failed step.

## 4. Fix minimally

- One concern per commit: `fix(ci): …`, `test: …`.
- Stage explicit paths (never blind `git add -A` in shared repos).
- If the fix is a workflow change, validate YAML indentation by pushing and watching —
  a syntax error shows as "invalid workflow file" on the run itself.

## 5. Re-run

```sh
git push                            # new run starts automatically for PRs
gh run rerun <RUN_ID> --failed      # for infra flakes on the same commit
gh run watch <RUN_ID>               # stream to green
```

Re-running without a new commit only helps true flakes — never rerun-loop a real
failure more than twice; re-diagnose instead.

## Gotchas

- `gh run view --log-failed` truncates: for missing-symbol/import errors also check
  the *earlier* setup steps (checkout, setup-python, cache restore).
- Fork PRs: secrets are unavailable by design — a job needing secrets must skip on
  forks, not fail.
- Don't commit `__pycache__`, `.venv`, or local config to make errors disappear.
- If CI is red on `main` before your change, fix-forward or report — don't rebase
  your way out of someone else's breakage silently.
