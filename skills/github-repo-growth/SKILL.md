---
name: github-repo-growth
description: Improve a GitHub repository's visibility and attractiveness honestly — README polish, repo description and topics, license, issue/PR templates, demo assets, good-first-issues, releases cadence, and community files. Use when the user says "make my repo trending", "get more stars", "improve repo visibility", "make the README better", "set up this repo properly", or wants the project to look credible to visitors.
---

# Repo Growth (honest edition)

Hard truth first: **no one can guarantee GitHub Trending.** Trending follows
sustained star velocity from real people. What *does* work: making the first
10 seconds on the repo page convert a visitor into a star. This skill optimizes
that — no star farming, no follow-for-follow, no fake accounts (violates GitHub
ToS and gets repos flagged).

## 1. The 10-second audit

Open the repo page fresh and answer: *What is it? Why should I care? How do I run it in 5 minutes?*

Checklist (fix in this order):

1. **Description** — one sentence with the key nouns a searcher would type:
   `gh repo edit <owner>/<repo> --description "…"`
2. **Topics** — 3–8 real topics, they drive GitHub search + the sidebar:
   `gh repo edit <owner>/<repo> --add-topic security --add-topic ai-agent --add-topic local-first`
3. **README above the fold** — name, one-liner, badges, a demo GIF/screenshot,
   and a Quick start that works copy-paste. (This repo's README already has
   Quick start + Commands — keep them accurate as features land.)
4. **License** — none = many orgs can't use it: `gh api repos/:owner/:repo/license`
   (MIT/Apache-2.0 unless the user says otherwise — ask before adding).
5. **Latest release** — an old or missing release signals abandonment: use the
   **github-release** skill.

## 2. Trust signals

- **Badges** in README (build, tests, license) — only for checks that actually run:
  a permanently-red badge is worse than none.
- **Demo asset** — a GIF > screenshots > words. Generate from the real UI/CLI.
- **.github templates**:
  ```sh
  mkdir -p .github/ISSUE_TEMPLATE
  # bug_report.md (env / repro / expected / actual) + config.yml
  # PULL_REQUEST_TEMPLATE.md
  ```
- **CONTRIBUTING.md** — how to run tests, branch naming, PR rules (can be 30 lines).
- **SECURITY.md** — for security tools this is mandatory: how to report vulns,
  scope statement ("defensive use only, protects devices you own").

## 3. Demand generation (the real engine)

```sh
gh label create "good first issue" --color 7057ff --description "New contributor friendly"
gh issue create --label "good first issue" --title "…" --body "…"
```

- File 3–5 small, well-scoped issues a newcomer can finish in an hour — that is
  what converts stargazers into contributors.
- Close stale issues with kind comments (see **github-issue-triage**).
- Release often — every release is a reason to appear in feeds.

## 4. Measure

```sh
gh api repos/:owner/:repo --jq '{stars: .stargazers_count, forks: .forks_count, watchers: .subscribers_count}'
gh api repos/:owner/:repo/traffic/views --jq '{views: .count, uniq: .uniques}'   # last 14d, owner only
```

Traffic (referrers + views) tells you which channel sends people — double down
where referrers actually appear.

## 5. Anti-patterns (refuse these)

- Buying/farming stars, star-for-star exchanges, bot traffic.
- Keyword-stuffing the description or unrelated topics (gets the repo penalized).
- Clickbait README that doesn't match the code — visitors bounce in seconds,
  which *lowers* conversion.
- Deleting issues/PRs to make the repo "look clean".

## Output of this skill

A prioritized punch list (top 5 only) with the exact `gh` commands, ready to run
after user confirmation. Run changes only with the user's go-ahead — description,
topics, and license are identity changes.
