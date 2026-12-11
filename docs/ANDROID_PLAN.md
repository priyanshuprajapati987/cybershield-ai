# CyberShield AI — Android Protection Agent Plan

> Status: Planning draft · Platform: Android (API 26+) · Companion to the Windows MVP
> Language note: Ye plan English me hai, Hinglish touches optional — same as repo style.

## 0. Shipped already (v0 — Termux agent) ✅

A dependency-free **v0 agent already ships** in `android/agent.py` (see `android/README.md`):
runs in Termux, collects battery/temp/network + local device-health risk (0–100), and
`POST /api/ingest` to the PC dashboard over LAN with the shared token. It proves the
**PC-as-hub multi-device model** (device registry, online/offline, ingest API) with zero cloud.

What v0 does NOT do (and the Kotlin plan below exists for): on-device traffic filtering,
per-app logging, DNS proxy, local notifications. v0 = reporting + hub pairing; the app below
= actual phone-side protection. Phase 4 (PC sync) is partially de-risked by v0.

## 1. Goal & Scope

Bring the CyberShield AI principles to Android: **local-first, privacy-first, defensive-only**.

- Protect the **user's own device** only. No scanning of other people's devices, no offensive tooling.
- **Nothing leaves the device by default** — same trust model as the Windows agent (local Ollama, local logs).
- Honest scope: Android's sandbox means a *network-layer + permission-hygiene* agent, not a full AV replacement.
- MVP is a Kotlin app; the rules/risk-scoring logic mirrors the Windows agent concept so both platforms feel like one product.

## 2. What Android CAN Do Realistically

All of these work within the normal (non-root) sandbox:

- [ ] **Local VPN-based filtering** via `VpnService` — a loopback tun interface the app owns; traffic is inspected and forwarded locally, never routed to a remote server.
- [ ] **DNS filtering / ad-blocking** — set the VPN's DNS to `127.0.0.1`, run a local DNS proxy (e.g. dnscrypt-proxy port or in-app resolver) that resolves against a bundled blocklist; blocked domains return `NXDOMAIN`/0.0.0.0.
- [ ] **Per-app connection logging** — Android exposes `netstat`-style sockets per UID; the VPN sees each packet's owning app → build a local log: *app → domain/IP → timestamp → action (allowed/blocked)*.
- [ ] **Suspicious connection alerts** — match destinations against local blocklist categories (phishing, malware C2, newly-seen domains, dynamic-DNS hosts) and raise a local notification.
- [ ] **Risky network warnings** — detect open/rogue Wi-Fi (no encryption, captive portal, unexpected DNS, self-signed MITM hints) and notify; optionally warn on "Wi-Fi on, VPN off".
- [ ] **Permission hygiene checklist** — on-device audit UI: apps with dangerous permissions they don't need (mic, camera, accessibility, usage access, "install unknown apps"), stale device admin, suspicious overlay access. Purely informational + deep links to system settings; no auto-revocation.
- [ ] **Phishing / malicious URL checks against a local list** — bundle (and periodically update via user-initiated pull) a blocklist; check URLs from browser intents / clipboard-ish flows before the user opens them.
- [ ] **Export alerts** — share/save the local alert log (JSON/CSV) to a file the user controls.

## 3. What Android CANNOT Do Without Root (be honest)

- ❌ **No global process memory scanning** — the sandbox forbids reading another app's memory or `/proc/<pid>` details.
- ❌ **No Windows-style firewall rules** — you can only filter traffic that flows through *your own* VpnService; another app can bypass it with its own VpnService or by design (system traffic, some OEM quirks).
- ❌ **No deep file scanning of other apps' private storage** — only shared storage/media the user grants access to.
- ❌ **Limited background execution** — Doze, App Standby, and battery-optimization pauses; a killed VPN = no protection until reconnected.
- ❌ **OEM "battery killers"** (MIUI/ColorOS/OnePlus/EMUI) aggressively kill background VPNs — needs per-OEM guidance in-app.
- ❌ **No kernel-level or driver-level instrumentation, no packet capture of non-routed interfaces** without root.
- ❌ **Root-only extras stay out of scope**: real process inspection, system-wide hosts file, certificate installation for TLS inspection (also a Play policy landmine).

**iOS note:** even more limited — no persistent VPN DNS rewriting for other apps beyond NETransparentProxy (entitlement-gated), no per-app socket logging. iOS plan = DNS filtering + local blocklist only, later and smaller.

## 4. Architecture

```
┌─────────────────────────────────────────────┐
│ Android App (Kotlin, minSdk 26)             │
│                                             │
│  UI (Compose) ── Alerts / Stats / Checklist │
│       │                                     │
│  Rules Engine (shared risk-scoring logic)   │
│       │                                     │
│  VpnService (loopback, local-only)          │
│    ├─ local DNS proxy → blocklist resolve   │
│    └─ per-UID socket logger                 │
│       │                                     │
│  Room/SQLite  ←── alerts, per-app stats,    │
│                  blocklist cache            │
│  Optional: TFLite / llama.cpp (on-device)   │
│            → alert explanations             │
└─────────────────────────────────────────────┘
        no traffic leaves the device
```

- **Kotlin app**, Jetpack Compose UI, `VpnService` foreground service with a visible persistent notification (required by Android for VPN).
- **Local storage only**: Room (SQLite) for alerts, per-app connection aggregates, and blocklist metadata. Export = user-triggered file write (SAF).
- **On-device rules engine**: port the Windows agent's risk-scoring concept (domain features → score → threshold → alert) as a small pure-Kotlin module so logic stays conceptually identical across platforms. Rules ship as local JSON; updates are opt-in downloads the user starts.
- **Optional on-device model**: Phase 3 — TFLite (small classifier) or llama.cpp/Android bindings for short local explanations of an alert ("Why was this flagged?"). Fully offline; can be a downloadable asset to keep the APK small.
- **No backend required.** Optional Phase 4 sync = LAN/local export to the PC dashboard (e.g. user-approved export over local network or file handoff), never cloud telemetry.

## 5. MVP Milestones

| Phase | Scope | Rough effort |
|---|---|---|
| **1 — DNS/VPN filter + alerts** | VpnService loopback, local DNS proxy, bundled blocklist, foreground notification, basic allow/block alert list, settings screen | 4–6 weeks (1 dev) |
| **2 — Per-app stats + risk scoring** | Per-UID connection logging, Room schema, per-app dashboard, risk-scoring engine (mirrors Windows logic), risky-network detection | 4–5 weeks |
| **3 — Local LLM explanations** | TFLite or llama.cpp asset, "explain this alert" feature, model download manager, prompt guardrails (defensive output only) | 3–4 weeks |
| **4 — Optional PC sync** | Local export/import to the Windows dashboard, shared rules format, optional LAN pairing | 2–3 weeks |

Each phase ships independently; Phase 1 alone is a useful product.

**Phase 1 checklist (definition of done)**
- [ ] VPN starts/stops cleanly, survives rotation, clear foreground notification
- [ ] Blocklist bundled; manual "check for updates" pull
- [ ] Blocked-domain alert appears in-app + notification
- [ ] Kill-switch behavior documented (VPN revoked → notify user)
- [ ] No network egress except user-initiated blocklist update

## 6. Privacy & Security Principles

1. **All data on device** — Room DB is app-private; nothing synced unless the user explicitly exports.
2. **No telemetry by default** — crash reports, analytics, remote config = off unless user opts in (and then minimized).
3. **Open local logs** — user can view the raw alert/connection log and export it; no opaque "trust us" screen.
4. **Minimal permissions** — VpnService, notifications, and (optional) usage access for per-app stats only. Accessibility/overlay are *audited*, never requested by the agent itself.
5. **Transparency** — the persistent VPN notification states plainly: "Local filtering active — no traffic leaves this device."
6. **Defensive only** — features are limited to protecting the owner's device; no traffic interception for third parties, no TLS interception.

## 7. Parity Table: Windows → Android

| Windows MVP feature | Android equivalent | Notes |
|---|---|---|
| Local packet/connection inspection | Per-UID socket logging via VpnService | Only traffic routed through our VPN |
| Firewall rule management | **Not possible** (no netfilter access) | App can only allow/deny inside its own VPN |
| Process memory scanning | **Not possible** without root | Sandbox forbids it |
| Malicious file scanning (filesystem) | **Limited** — shared storage only, on user grant | No access to other apps' private data |
| DNS/URL blocklist | ✅ Local DNS proxy + blocklist | Core of Phase 1 |
| Risk scoring / alerts | ✅ Shared rules engine, local notifications | Same conceptual logic |
| Local LLM explanations (Ollama) | ✅ TFLite / llama.cpp on-device | Heavier; Phase 3 |
| Local logs + export | ✅ Room DB + SAF export | Same principle |
| Auto-start at boot | ⚠️ Boot receiver + VPN always-on setting | Subject to OEM kills |
| System tray dashboard | ✅ Compose UI + persistent notification | — |
| PC dashboard sync | ⚠️ Phase 4, local/LAN only | No cloud by default |

## 8. Risks & Open Questions

- **VPN always-on UX**: Android's "Always-on VPN" gives resilience but surprises users (battery, captive portals, hotspot issues). Need clear first-run education and a easy pause path.
- **Play Store policy for VpnService**: Google Play allows local VPN apps but scrutinizes them (foreground service types, background limits, `QUERY_ALL_PACKAGES` restriction). Need: proper `foregroundServiceType`, privacy policy URL, and justification for any package-visibility queries (use targeted queries for the apps we display, not blanket access).
- **Battery & Doze**: constant DNS proxy + logging drains battery. Mitigations: efficient selector-based VPN, aggregated stats (not per-packet logging), allow-list of "protected apps only" mode.
- **OEM battery killers**: MIUI/ColorOS/etc. kill background VPNs. Ship an in-app OEM guide (deep-link to battery settings) and a "VPN dropped" alert.
- **Split-tunnel / other-VPN conflicts**: system may refuse our VPN if another VPN is active; some apps bypass via their own VPN. Document honestly in-app.
- **Blocklist freshness**: bundled list rots. Open question: frequency and source of updates (manual pull vs. optional scheduled background fetch — default manual to stay privacy-first).
- **Per-app stats accuracy**: UID → app mapping needs package visibility; keep it narrow.
- **Legal/compliance**: blocklist categories must stay clearly defensive (phishing/malware protection), never used to monitor other people.

---

**Next step:** review scope → confirm Phase 1 checklist → start a Kotlin project skeleton with a minimal `VpnService` + local DNS proxy spike (1-week timebox) to validate battery and OEM behavior early.
