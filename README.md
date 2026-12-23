# CyberShield AI (Jarvis-style, local-first)

[![tests](https://github.com/priyanshuprajapati987/cybershield-ai/actions/workflows/tests.yml/badge.svg)](https://github.com/priyanshuprajapati987/cybershield-ai/actions/workflows/tests.yml)
![platform](https://img.shields.io/badge/platform-Windows%20%C2%B7%20Termux-2ea44f)
![python](https://img.shields.io/badge/python-3.12-blue)
![style](https://img.shields.io/badge/stdlib%20%2B%20psutil-only-ff9900)

> 📄 **License — personal use only:** free for **one individual** on their own devices — see [LICENSE](LICENSE).
> **Commercial / industry / organizational use requires a paid license** (coming soon). The code stays source-available; the paid edition will add the production features drafted in [`content/`](content/).

Local-first cybersecurity agent MVP for **your own devices** (Windows first).
It scans, monitors, scores risk, explains findings, and can block suspicious connections using Windows Firewall (confirmation required).

> ⚠️ Authorized/defensive use only. This project protects devices you own/manage. It does **not** include hacking/attack features.

## What this MVP does
- **Network monitor:** active connections + listening ports
- **Process monitor:** top processes + processes with most network activity
- **Signature check:** detects unsigned/tampered binaries among network-active processes (`verify`)
- **Risk scoring:** transparent 0-100 score with reasons + fix suggestions (`risk`)
- **Background agent:** continuous monitoring with alerts (`service`, `alerts`)
- **Desktop alerts:** Windows toast notifications on high/critical findings
- **Local scan:** quick local security checks
- **Defend:** block/unblock an IP via Windows Firewall (`netsh`) with confirmation
- **Jarvis brain:** `ask ...` uses local **Ollama** if available, else offline rule-based fallback
- **Reports:** JSON reports + alert log (`reports/`)

## Quick start (Windows)
```powershell
cd "D:\cyber shield"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m cybershield.agent.cli
```
> If `python` is not on PATH, use your install path, e.g.
> `C:\Users\<you>\AppData\Local\Programs\Python\Python312\python.exe`

## Demo

**Dashboard** (`dashboard` → `http://127.0.0.1:8787`) — live risk score, trend sparkline,
daily risk bars, device activity:

![CyberShield dashboard: risk score 61 HIGH with 5 findings, risk trend sparkline, daily risk bars and device activity (200 connections, 44 listening ports)](docs/assets/dashboard.png)

**Incident report** (`incident` → one self-contained HTML) — alerts by level, risk
latest/avg/max, security events, recent alerts:

![CyberShield incident report: 201 alerts (5 critical, 6 high), risk 75/62/100, eventlog status and recent alerts list](docs/assets/incident-report.png)

## Commands
- `status` — system snapshot
- `connections` / `ports` — network view
- `processes` / `netproc` — process view
- `scan local` — quick local security checks
- `risk` — risk score 0-100 + findings with fix suggestions
- `verify` — signature check of network-active processes (unsigned/tampered detection)
- `service [seconds]` — background monitor with alerts (safe mode, no auto-block)
- `alerts [n]` — recent alerts (`reports/alerts.jsonl`)
- `watch [seconds]` — real-time NEW connection monitor
- `ask <question>` — Jarvis explanation (local Ollama or fallback)
- `brain` — show Ollama brain status (models detected)
- `explain` — explain the latest alert in simple words + safe next step
- **Natural language** — any sentence works, e.g. `abhi risk kya hai?`, `kaise block karun?`
- `block <ip>` / `unblock <ip>` — firewall block/unblock (admin, confirmation)
- `install [task]` / `uninstall` / `protect` — auto-start protection at login (hidden; `task` = also register a Scheduled Task)
- `actions` — one-click action suggestions for current findings
- `stop <pid>` — stop a suspicious process (asks confirmation)
- `quarantine <path>` — move a file to local quarantine (`.quarantined`, restorable)
- `q-list` / `q-restore <id>` — list / restore quarantined files
- `report` — save JSON report to `reports/`
- `config` — show/create config
- `blocklist [update|check <host>]` — local threat blocklist (feeds: urlhaus, feodotracker, stevenblack)
- `autorun [entries]` — audit auto-start entries (registry Run keys + Startup folders, read-only)
- `fim [init]` — file integrity monitor (init = baseline, default = verify against it)
- `eventlog [hours]` — Windows Security log audit: failed logons, new users, admin adds, log cleared (Admin needed)
- `digest [hours] [open]` — self-contained HTML security digest (alerts + risk + status cards)
- `incident [hours] [open]` — HTML incident report (alerts + risk + eventlog + FIM + quarantine + blocklist + policy, sab ek jagah)
- `policy [list|add|remove|check]` — allow/deny rules for process/domain/ip (`data/policy.json`, deny > allow)
- `secrets [path]` — scan own files for hardcoded secrets (values masked, read-only)
- `devices [add|remove|token|list]` — multi-device registry (Android-ready, local API)
- `tray [port]` — system-tray icon (optional: `pip install pystray Pillow`)
- `help` / `exit`

## Run tests
```powershell
python -m unittest discover -s tests -v
```

## Security digest (one-page HTML report)
```powershell
python -m cybershield.agent.cli digest          # last 24h -> reports/digest-*.html
python -m cybershield.agent.cli digest 168 open # last 7 days + open in browser
```
- Self-contained dark HTML (zero external assets, all messages HTML-escaped): KPI cards
  (alerts by level, latest/avg/max risk), 14-day daily risk table, recent alerts, plus
  live status cards (blocklist, autorun, FIM, auto-start, devices).

## Windows Security log audit
```powershell
python -m cybershield.agent.cli eventlog        # last 24h (Admin terminal recommended)
python -m cybershield.agent.cli eventlog 168    # last 7 days
```
- Read-only `wevtutil` audit of your OWN machine: failed logons (4625 — brute-force
  pattern detection ≥10/24h), new local users (4720), privileged group adds (4732),
  audit-log-cleared (1102 → critical). Non-admin runs degrade to a clear hint.

## Incident report (one HTML, sab kuch)
```powershell
python -m cybershield.agent.cli incident          # last 24h -> reports/incident-*.html
python -m cybershield.agent.cli incident 168 open # last 7 days + open in browser
```
- Digest jaisa self-contained dark HTML par **incident focus**: alerts by level, latest/avg/max
  risk, Windows Security eventlog findings, FIM integrity status, quarantine containment log,
  blocklist + policy status — ek jagah (local-only, atomic write, sab HTML-escaped).

## Allow/deny policy engine
```powershell
python -m cybershield.agent.cli policy                      # rules + counts
python -m cybershield.agent.cli policy add deny ip 1.2.3.4  # deny rule
python -m cybershield.agent.cli policy add allow process chrome.exe
python -m cybershield.agent.cli policy add deny domain evil.example
python -m cybershield.agent.cli policy check 1.2.3.4        # verdict: deny/allow/unknown
python -m cybershield.agent.cli policy remove deny ip 1.2.3.4
```
- Rules `data/policy.json` (gitignored) me: `allow|deny × processes|domains|ips`.
- Matching: IP exact + CIDR, domain exact + subdomain (parent match), process case-insensitive.
  **Deny > allow** (safety first). Service har cycle pe deny-matched connections ko
  high-severity findings me badalta hai — auto-block OFF, blocking tum confirmation se karte ho.

## Secret exposure scan (apni hi files)
```powershell
python -m cybershield.agent.cli secrets           # scan project (skip .venv/tests/data/reports)
python -m cybershield.agent.cli secrets some/dir  # scan a specific path
```
- Read-only pattern scan: AWS/GitHub/Google/Slack/Stripe tokens, JWT, private-key blocks,
  hardcoded passwords, DB connection strings. **Values kabhi print nahi hote** (masked
  preview: `abcd...(32 chars)`) — finding bolti hai credential rotate karo aur env var pe le jao.

## Containment (defensive, own device only)
- `stop <pid>` — terminates a process after explicit confirmation (protected PIDs refused).
- `quarantine <path>` — moves a file into `quarantine/` (renamed `*.quarantined`, SHA-256 logged,
  system folders refused). `q-list` / `q-restore <id>` to inspect and undo.
- `actions` — maps current risk findings to safe next commands.
- Everything is logged locally (audit trail).

## Local web dashboard
```powershell
python -m cybershield.agent.cli dashboard           # http://127.0.0.1:8787 (local only)
python -m cybershield.agent.cli dashboard 9000      # custom port
python -m cybershield.agent.cli dashboard 8787 --lan  # LAN mode (phone access, token-protected API)
```
- Dark single-page UI: risk score, findings, recent alerts, protection status, connection counts,
  **risk trend sparkline** (last readings from `reports/risk_history.jsonl`, auto-refresh) and a
  **daily risk card** (14-day min/avg/max bars from `history.daily_summary()`).
- History API: `GET /api/history?limit=N` → `{readings, trend.points}`.
- Alert feed (for the phone agent): `GET /api/alerts?token=&since=&limit=` → `{alerts}`
  (token required, 401 otherwise).
- Auto-refresh every 5s, fully offline (no CDN/external assets).
- Default binds **127.0.0.1 only**; `--lan` binds 0.0.0.0 for the Android agent
  (ingest/add/alerts endpoints still require the device token).

## Threat blocklist (local, user-initiated)
```powershell
python -m cybershield.agent.cli blocklist update           # refresh from public feeds
python -m cybershield.agent.cli blocklist check evil.example
python -m cybershield.agent.cli blocklist status
```
- Feeds: **urlhaus** (malware hosts), **feodotracker** (C2 IPs), **stevenblack** (ads/malware hosts).
  > ℹ️ Since 2026-10-21 abuse.ch exports need a free **Auth-Key** (https://auth.abuse.ch/).
  > Put the key in env `ABUSECH_AUTH_KEY` or `data/abusech.key` to re-enable urlhaus;
  > feodotracker + stevenblack work without any key.
- Cached in `data/blocklist.txt` (gitignored). Works offline once cached.
- `update` only runs when **you** ask — never auto-fetches. Live integration: the
  background `service` matches active + new connections against the blocklist every cycle
  ("Blocked-host connection" findings, +20 points each) for connections on your own device.

## Multi-device registry (Android-ready)
```powershell
python -m cybershield.agent.cli devices add "My PC" pc
python -m cybershield.agent.cli devices add "Pixel Phone" android
python -m cybershield.agent.cli devices          # list (online/offline/risk)
python -m cybershield.agent.cli devices token    # shared local API token
```
- Registry: `data/devices.json` + token in `data/devices.token` (both gitignored, local-only).
- Dashboard API: `GET/POST /api/devices`, `POST /api/ingest` (token-auth), `DELETE /api/devices/<id>`.
- A device is **online** if it reported within 90s. The future Android agent will POST its
  status here — no cloud needed, the PC dashboard is the hub.

## Android agent (Termux, local-only)
```sh
# phone pe (Termux): pkg install python
python agent.py --register --pc http://<PC-LAN-IP>:8787 --token <devices-token>
python agent.py --check      # connectivity test
python agent.py              # report every 60s (battery/temp/network/risk)
```
- Standalone stdlib script: `android/agent.py` (see `android/README.md` for full setup).
- Collects battery, temperature, network type + a local 0–100 device-health risk,
  then `POST /api/ingest` to your PC dashboard. No cloud, no account, LAN only.
- `--alerts` mode: polls `GET /api/alerts` and fires **Termux notifications** for new
  high/critical alerts (baseline on first run, no re-notify on restart).
- PC pe dashboard **LAN mode** se chalao: `dashboard 8787 --lan`.

## Startup / autorun audit (read-only)
```powershell
python -m cybershield.agent.cli autorun           # audit: entries + suspicious findings
python -m cybershield.agent.cli autorun entries   # full entry list
```
- Scans HKCU/HKLM `Run`/`RunOnce` (32- and 64-bit views) + user/common Startup folders.
- Flags: missing targets (hijack-prone), Temp/Downloads paths, encoded/hidden PowerShell,
  `mshta`/`regsvr32`+URL tricks, user-writable targets — max 8 findings, strongest first.
- **Read-only** — nothing is deleted or modified; actions always say "verify first".

## File integrity monitor (FIM) — tool self-protection
```powershell
python -m cybershield.agent.cli fim init    # create baseline (sha256 of critical files)
python -m cybershield.agent.cli fim         # verify current files against baseline
```

- Watches all `cybershield/**/*.py`, `scripts/*.py`, `config.json`, `run_service.cmd`
  (baseline in `data/fim_baseline.json`, gitignored).
- Detects **changed / removed / added** files since the baseline → high/medium/low findings
  with old→new SHA-256 and safe actions (verify with git, restore, re-baseline).
- Purpose: the security tool detects if **it itself** was silently altered (tamper alert).
- Never modifies watched files; `fim init` is the only writer (baseline file).

## System tray (optional)
```powershell
pip install pystray Pillow
python -m cybershield.agent.cli tray    # Open dashboard / scan now / pause alerts / quit
```
- Tray "Pause alerts" silences console+toast noise (alerts still logged to `alerts.jsonl`).

## Jarvis brain (100% local)
- Detects local **Ollama** automatically (`brain` command shows models).
- Unknown sentences are treated as questions: type `abhi risk kya hai?` directly.
- `ask` / `explain` send device context (risk score, findings, alerts) to the local model —
  no cloud, no data leaves the machine. If Ollama is missing, a rule-based fallback answers.

## Auto-start protection (install & forget)
```powershell
python -m cybershield.agent.cli --install    # start at every login (hidden)
python -m cybershield.agent.cli --service    # run the monitor now, foreground
python -m cybershield.agent.cli --uninstall  # remove auto-start
```
- Uses the user **Startup folder** (no admin needed) + hidden `run_service.cmd` launcher.
- Optional: `install task` also registers a **Scheduled Task** (`ONLOGON`); if rights are missing
  it falls back gracefully to the Startup folder (still protected).
- Service output: `reports/service.log`; alerts: `reports/alerts.jsonl`.
- Or from inside the CLI: `install`, `uninstall`, `protect`.

## Notes
- Firewall block/unblock needs an **Administrator** terminal.
- Default is safe: **no auto-block**. You confirm before blocking.
- Config file: `cybershield/config.json` (auto-created, gitignored).
- Alerts: `reports/alerts.jsonl` (gitignored).

## Agent Skills (GitHub workflow)

This repo ships **[Agent Skills](skills/README.md)** — SKILL.md files that teach
any coding agent (Claude Code, OpenCode, Copilot, Cursor) to do GitHub work properly:

| Skill | Trigger |
|---|---|
| `github-pr-create` | "create a PR" → branch, conventional title, structured body, CI watch |
| `github-pr-review` | "review PR #N" → checkout, **run tests**, checklist, verdict |
| `github-issue-triage` | "triage issues" → label, dedupe, repro templates, close with reason |
| `github-release` | "cut a release" → semver, changelog, green-tree, `gh release create` |
| `github-ci-fix` | "CI is red" → failed logs → classify → local repro → re-run failed only |
| `github-repo-growth` | "more stars" → honest visibility work (README, topics, templates) |

Copy `skills/<name>/` into your agent's skills dir — see [skills/README.md](skills/README.md).

## Contributing & security

- Bugs/features → use the issue templates; PRs follow [CONTRIBUTING.md](CONTRIBUTING.md)
  (test-first, stdlib + psutil, defensive-only scope).
- Release history → [CHANGELOG.md](CHANGELOG.md).
- Security-sensitive reports → [SECURITY.md](SECURITY.md) (private, not public issues).

## Roadmap
- [x] Real-time alerts & background agent
- [x] Better detection rules / anomaly scoring
- [x] Auto-start protection (install/uninstall, Startup folder + Scheduled Task)
- [x] Local LLM (Ollama) command + explanation layer
- [x] Threat blocklist (urlhaus / feodotracker / stevenblack, local cache)
- [x] Multi-device registry + local ingest API (Android-ready)
- [x] System tray icon (optional pystray)
- [x] Android agent v0 (Termux status reporter -> PC hub, LAN ingest)
- [x] Startup/autorun audit (read-only, suspicious-entry findings)
- [x] Risk history + dashboard trend sparkline (`/api/history`)
- [x] File integrity monitor (FIM baseline + tamper detection, `fim` command)
- [x] PC → phone alert push (`/api/alerts` + Android `--alerts` termux notifications)
- [x] Dashboard daily risk summary card (14-day min/avg/max)
- [x] Blocklist live integration (service matches connections every cycle)
- [x] Security digest report (`digest` — self-contained HTML, status cards)
- [x] Windows Security log audit (`eventlog` — failed logins/user changes)
- [x] Android agent (network protection: `--protect` connection monitor + `/api/blocklist`)
- [x] Incident report (`incident` — alerts+eventlog+FIM+quarantine+policy ek HTML me)
- [x] Allow/deny policy engine (`policy` — process/domain/ip rules, deny > allow)
- [x] Secret exposure scan (`secrets` — hardcoded credential detection, masked output)
- [x] Local dashboard (live risk + alerts)
- [x] Central dashboard & multi-device management (device list + online/offline)
