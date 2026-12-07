# Product Vision — CyberShield AI

## Goal
A local-first, Jarvis-style cybersecurity agent that installs on user devices (PC + mobile) to **monitor, detect, explain, and protect** — with user control.

## Principles
- **Local-first & privacy-first:** analysis happens on-device by default.
- **Defensive only:** protect owned/authorized devices. No hacking/offense features.
- **User consent:** risky actions (like blocking) require confirmation by default.
- **Clear explanations:** tell the user what happened, risk level, and safe next step.

## MVP (now) — Windows
- Network/process monitoring
- Quick local scan
- Real-time new-connection watch
- Firewall block/unblock (admin + confirmation)
- Jarvis CLI (`ask`) with local Ollama fallback to rules
- JSON reports

## Phase 2 — Windows product hardening
- Background agent + tray/notifications
- Better detection rules & risk scoring
- Allowlist/denylist policies
- Signed updates & secure config
- Event logs + exportable incident report

## Phase 3 — Android (feasible scope)
- Network protection via VPN/DNS filtering
- Suspicious connection alerts
- App/network risk summaries
- (Note: Android/iOS sandboxing limits deep system scanning)

## Phase 4 — iOS (limited scope)
- DNS/filtering/profile-based protection where permitted
- Security guidance & alerts

## Safety / Legal
- Scan/act only on devices the user owns or is authorized to manage.
- No malware, no exploit generation, no unauthorized access features.
