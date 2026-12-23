# CyberShield AI — Landing Page Copy (draft)

> Internal marketing asset. Source for the future product site. Every claim
> below must stay true to what the code actually does — no invented features.

## Meta

- **Title:** CyberShield AI — Local-First Security Agent for Your Own Devices
- **Meta description:** Scan, monitor, score risk, and block threats on your
  own Windows/Android device. 100% local — no cloud, no telemetry, no subscription.

## Hero (pick one)

**Option A — Jarvis angle**
> **Your device's own security agent.**
> CyberShield watches connections, verifies binaries, scores risk in plain
> English, and blocks threats — entirely on your machine. Nothing leaves it.

**Option B — Privacy angle**
> **Security that doesn't spy on you.**
> A local-first cybersecurity agent: real-time monitoring, transparent risk
> scoring, one-click firewall blocks. No cloud. No telemetry. No account.

**Option C — Direct**
> **Know what's on your network — in one command.**
> `python -m cybershield.agent.cli risk` → a 0–100 score, every reason behind
> it, and the exact fix.

## Problem

Consumer antivirus is either a black box that phones home, or a subscription
that renews forever. Power users want visibility — active connections,
unsigned binaries, listening ports — without shipping telemetry to a vendor.

## Solution

CyberShield is a source-available, stdlib-only agent you can actually read:

- **See everything** — live connections, listening ports, top processes
- **Trust nothing** — signature verification of every network-active binary
- **Understand risk** — transparent 0–100 scoring with reasons + fixes
- **Act fast** — block an IP via Windows Firewall with confirmation
- **Stay private** — local reports, local Ollama brain, offline fallback
- **Stay in control** — policy engine, approvals, rollback snapshots for edits

## Trust strip

- ✅ Runs 100% locally — no account, no cloud, no telemetry
- ✅ Source-available — read every line before you run it
- ✅ Stdlib + psutil only — tiny dependency surface
- ✅ Authorized/defensive use only — protects devices you own
- ✅ Free for personal use ([LICENSE](../LICENSE))

## Feature bullets (map to real commands)

| Copy line | Backed by |
|---|---|
| Live network map of every connection and listening port | `connections`, `ports`, `watch` |
| Instant flag on unsigned or tampered binaries | `verify` |
| Plain-English risk score with one-click fixes | `risk` |
| Background monitoring with desktop alerts | `service`, `alerts` |
| One-confirm IP blocking via Windows Firewall | `defend` |
| Incident reports + policy engine + secrets scan | `incident`, `policy`, `secrets` |
| Ask your security agent anything (local Ollama) | `ask` |

## CTAs

1. **Primary:** `Star on GitHub` — free, personal use
2. **Secondary:** `Get notified for Pro` — email waitlist link (TBD)
3. **Tertiary:** `Read the docs` → README Quick start

## FAQ (short)

- **Does any data leave my machine?** No. Reports are written locally to
  `reports/`; there is no telemetry code in the project.
- **Is it safe to let it run?** It monitors in safe mode — blocking always
  requires confirmation, and file edits go through approvals with rollback.
- **What does free include?** The full current MVP for one person on their
  own devices ([LICENSE](../LICENSE)).
- **What is Pro?** Scheduled automation, richer reporting, and priority
  support — see [pricing.md](pricing.md).
