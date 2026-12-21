# Contributing to CyberShield AI

Thanks for helping. This project is a **local-first, defensive security agent** —
everything it does protects devices **you own**. Changes that add attack/offensive
features will be declined, no matter how small.

## Dev setup (Windows first)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m cybershield.agent.cli      # interactive CLI
```

## Run tests

```powershell
python -m unittest discover -s tests -v
```

All tests must pass before a PR is reviewable. Tests must never touch the real
system — mock external calls (Task Scheduler, firewall, network) and use temp
directories for file IO (see existing tests for the pattern).

## Ground rules (repo conventions)

1. **Stdlib + psutil only** — no new runtime dependencies without prior discussion.
2. **Public functions never raise** — return `{"ok": bool, ...}` dicts; internal
   readers may raise but are wrapped.
3. **Findings shape** is `{level, points, title, detail, action}` with levels
   `critical | high | medium | low | info`.
4. **Defensive only** — read-only by default; any state change (block, quarantine,
   delete) asks for confirmation.
5. **No external assets** in generated HTML reports — inline styles, everything
   `html.escape`d, atomic writes (tmp + `os.replace`).
6. **Never commit secrets or local runtime data** — `config.json`, `data/*.txt`,
   `data/*.token`, `reports/*` are gitignored; keep it that way.
7. Stage **explicit paths** (`git add <file>`), never `git add -A`.

## Branching & PRs

- Branch: `feat/<slug>` · `fix/<slug>` · `docs/<slug>` · `test/<slug>`
- Conventional commits: `feat:`, `fix:`, `test:`, `docs:`, `chore:`
- Use the PR template (What / Why / How / Testing / Risk).
- One logical change per PR — split unrelated work.

## Reporting bugs / requesting features

Use the [issue templates](.github/ISSUE_TEMPLATE/). For security-sensitive
reports see [SECURITY.md](SECURITY.md) — do **not** open a public issue for those.
