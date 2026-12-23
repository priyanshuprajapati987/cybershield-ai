# Changelog

All notable changes to CyberShield AI are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions are assigned per development batch (early batches shipped as
MVP/Step commits); dates are the commit dates. Each version links to its
batch commit.

## [0.6.0] - 2026-12-23

### Added
- Personal-use `LICENSE` — free for a single individual on their own devices;
  commercial/industry/organizational use requires a paid license (coming soon)
- README license banner under the badges
- `content/` drafts for the paid edition: landing copy, pricing tiers
  (Free/Pro/Business), free-vs-paid comparison — paywalled items marked
  *Planned* until shipped
- GitHub workflow Agent Skills pack (`skills/`) — PR create/review, issue
  triage, release, CI fix, repo growth
- CI workflow (GitHub Actions, Windows + Python 3.12), issue templates
  (bug/feature/config), PR template, `CONTRIBUTING.md`, `SECURITY.md`,
  README badges
- CLI dispatch tests for the Batch-5 commands (`tests/test_cli_dispatch.py`):
  help/policy/secrets/incident — hermetic (temp policy file, planted-token
  scan, mocked report generation)
- README Demo section with real dashboard + incident report screenshots
  (`docs/assets/dashboard.png`, `docs/assets/incident-report.png`)

### Fixed
- `test_default_watch_paths` now compares against on-disk reality instead of
  assuming the gitignored `config.json` exists (checkout-independent; CI fix)

## [0.5.0] - 2026-12-20

### Added
- **Batch 5** — incident report (`incident`): one self-contained HTML with
  alerts + risk + eventlog + FIM + quarantine + blocklist + policy
- Allow/deny policy engine (`policy`): process/domain/ip rules in
  `data/policy.json`, deny > allow, `check` verdicts
- Secret exposure scan (`secrets`): pattern scan of your own files
  (AWS/GitHub/Google/Slack/Stripe, JWT, private keys, DB URLs) — values are
  never printed, only masked previews
- Android network protection: `--protect` connection monitor + `/api/blocklist`
  ingest endpoint
- 72 new tests → 261 passing

## [0.4.0] - 2026-12-12

### Added
- **Batch 4** — blocklist live integration: background service matches
  active/new connections against the local blocklist every cycle
- Auth-Key support for abuse.ch feeds (`ABUSECH_AUTH_KEY` env or `data/abusech.key`)
- Security digest report (`digest`): self-contained HTML KPI cards + 14-day risk table
- Windows Security log audit (`eventlog`): failed logons, new users,
  privileged adds, log-cleared detection
- 55 new tests → 189 passing

## [0.3.0] - 2026-12-11

### Added
- Threat blocklist (`blocklist`): urlhaus / feodotracker / stevenblack feeds, local cache
- Multi-device registry + local ingest API (`devices`, `/api/ingest`) — Android-ready
- System tray icon (optional `pystray`) + scheduled-task auto-start (`install task`)
- Android agent v0 (Termux status reporter → PC hub, LAN only)
- Autorun audit (read-only registry Run keys + Startup folders)
- Risk history trend + dashboard sparkline (`/api/history`) + LAN dashboard mode
- File integrity monitor (FIM baseline + tamper detection, `fim` command)
- PC → phone alert push (`/api/alerts` + Termux notifications)
- Dashboard daily risk summary card (14-day min/avg/max)

## [0.2.0] - 2026-12-09

### Added
- Risk scoring engine (transparent 0–100 score with reasons + fixes)
- Process signature verification (disk + parallel cache) + desktop toast alerts
- Auto-start installer (Startup folder + hidden launcher, `--service` mode)
- Jarvis brain: natural-language commands, Ollama auto-detect, `explain`
- Containment: `stop` + `quarantine` with confirmation, one-click `actions`
- Local web dashboard (live risk + alerts, localhost-only) + smoke test
- CLI scripting mode: run a single command from argv (e.g. `dashboard 8787`)

## [0.1.0] - 2026-12-07

### Added
- Initial MVP: network/process/port monitors, local scan, signature check
- Windows Firewall `block`/`unblock` with confirmation
- Real-time `watch`, local Ollama brain fallback, config
- Entry point + product vision roadmap

[0.6.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/46ec3bc
[0.5.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/37f10db
[0.4.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/5e8874c
[0.3.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/3c482a9
[0.2.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/43157b2
[0.1.0]: https://github.com/priyanshuprajapati987/cybershield-ai/commit/aeaedb7
