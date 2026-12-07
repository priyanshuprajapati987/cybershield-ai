# CyberShield AI (Jarvis-style, local-first)

Local-first cybersecurity agent MVP for **your own devices** (Windows first).
It scans, monitors, explains risks in simple terms, and can block suspicious connections using Windows Firewall (with confirmation by default).

> ⚠️ Authorized/defensive use only. This project is for protecting devices you own/manage. It does **not** include hacking/attack features.

## What this MVP does
- **Network monitor:** shows active connections and listening ports
- **Process monitor:** shows running processes and suspicious high-network activity hints
- **Local scan:** quick local port/config checks on your own machine
- **Defend:** block/unblock an IP via Windows Firewall (`netsh`)
- **Jarvis CLI:** simple command interface (Ollama-ready hook for later)

## Quick start (Windows)
```powershell
cd "D:\cyber shield"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m cybershield.agent.cli
```

## Jarvis commands
- `status` — system snapshot
- `connections` — active network connections
- `ports` — listening ports
- `processes` — top processes
- `netproc` — processes with most network connections
- `scan local` — quick local security checks
- `block <ip>` — block IP in Windows Firewall (asks confirmation)
- `unblock <ip>` — remove block rule
- `report` — save a JSON report to `reports/`
- `help` / `exit`

## Notes
- Blocking needs **Administrator** PowerShell/CMD.
- This is an MVP foundation for a PC/mobile protection product (local-first).

## Roadmap
- [ ] Real-time alerts & background agent
- [ ] Better detection rules / anomaly scoring
- [ ] Local LLM (Ollama) command + explanation layer
- [ ] Android agent (network protection)
- [ ] Central dashboard & multi-device management
