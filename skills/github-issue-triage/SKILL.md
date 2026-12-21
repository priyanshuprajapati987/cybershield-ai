---
name: github-issue-triage
description: Triage and manage GitHub issues with the gh CLI — list and filter open issues, spot duplicates, add labels, write reproducible bug reports, link issues to PRs, and close resolved/stale issues with a comment. Use when the user says "triage issues", "what issues are open", "label the bugs", "file an issue", "write a bug report", "close issue #N", or asks what work is pending on the tracker.
---

# Issue Triage

Goal: every open issue is either actionable, duplicate-linked, or closed with a
reason. No issue sits unlabeled forever.

## 1. Survey

```sh
gh issue list --state open --limit 50 --json number,title,labels,updatedAt \
  --template '{{range .}}{{.number}}\t{{.updatedAt}}\t{{.title}}{{"\n"}}{{end}}'
```

Useful filters: `--label bug`, `--assignee @me`, `--search "sort:updated-desc"`,
`--state all` (before filing, to catch duplicates).

## 2. Classify each issue

| Signal | Action |
|---|---|
| Has repro + logs + env | Ready — label `bug`, confirm severity |
| No repro / vague | Comment asking for the missing info (template below) |
| Already fixed in a PR | Comment `Possible fix in #<PR>` + `Closes #N` |
| Duplicate | Close as duplicate: `gh issue close N --comment "Duplicate of #M"` |
| Stale (>90d, author gone) | `gh issue close N --comment "Closing due to inactivity — reopen if still relevant."` |
| Not planned | Close with honest reason — never silently close |

Labels (create if missing): `bug` `enhancement` `question` `docs` `good first issue`
`needs-repro` `wontfix`.

```sh
gh issue edit 42 --add-label bug,needs-repro
gh issue comment 42 --body "…"
gh issue close 42 --comment "…"
```

## 3. File a new issue (reproducible template)

```sh
gh issue create --title "…" --label bug --body "…
## Summary
<one line>

## Environment
- OS / version: Windows 11, Python 3.12
- Version / commit: <tag or sha>

## Steps to reproduce
1. …
2. …

## Expected
<what should happen>

## Actual
<what happened — paste output, redact tokens/IPs you don't own>

## Logs
\`\`\`
<relevant excerpt only, not the whole file>
\`\`\`
"
```

Rules for good issues:
- **One problem per issue** — split multi-part reports.
- Title = symptom, not diagnosis ("Service crashes after 1h", not "fix race condition").
- Redact secrets; never paste real tokens, full IPs of other people, or home addresses.
- Feature requests: label `enhancement`, include the *use case*, not just the solution.

## 4. Link to work

- A PR that resolves it puts `Closes #N` in the description (auto-close on merge).
- Manual close only after verifying the fix: check the commit/tag, don't trust the PR title.

## Gotchas

- `gh issue close` is instant — always leave a closing comment with the reason.
- Search before creating: `gh issue list --state all --search "<keywords>"`.
- Don't mass-label or mass-close in one session without user confirmation —
  triage is curation, not cleanup spam.
