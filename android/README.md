# CyberShield Android Agent

> Defensive / authorized use only — ye **tera apna device** report karta hai tere apne PC ke
> local dashboard ko. Koi cloud nahi, koi account nahi. Sirf LAN.

Android phone ko CyberShield ke **multi-device dashboard** se jodta hai: battery, temperature,
network aur ek local risk score (0–100) — sab PC ke `http://127.0.0.1:8787` (ya LAN IP) pe
`/api/ingest` se aata hai, token-protected.

## Architecture

```
[Android: Termux + agent.py]  --POST /api/ingest (token)-->  [PC: CyberShield dashboard]
        battery / temp / net / risk                              device list + online/offline
```

- PC = hub (dashboard wahi chalta hai, `dashboard` command se)
- Phone sirf report karta hai — phone pe koi scanning nahi (wo future me)
- Device **online** tab mana jata hai jab 90 sec ke andar report aaye

## Setup (Termux)

### 1. Termux install karo
Play Store se hata diya gaya hai — **F-Droid** ya **GitHub releases** se lo:
`https://f-droid.org/packages/com.termux/` (ya `https://github.com/termux/termux-app/releases`)

### 2. Python ready karo
```pkg install python```

### 3. Agent file phone pe daalo
PC se (same LAN pe):
```powershell
adb push "D:\cyber shield\android\agent.py" /sdcard/Download/
```
ya Telegram/email se bhej kar Termux me:
```sh
cp ~/storage/downloads/agent.py ~/cybershield-agent.py
```

### 4. PC pe pehle ye do cheezein nikal
```powershell
# PC ka LAN IP (phone ko wahi dena hai):
ipconfig   # IPv4 Address line dekho, e.g. 192.168.1.5

# Dashboard start (LAN mode):
python -m cybershield.agent.cli dashboard 8787 --lan

# Device API token:
python -m cybershield.agent.cli devices token
```

### 5. Phone pe register + run
```sh
python ~/cybershield-agent.py --register \
  --pc http://192.168.1.5:8787 \
  --token <devices-token>

python ~/cybershield-agent.py --check     # connectivity test
python ~/cybershield-agent.py --once      # single report test
python ~/cybershield-agent.py             # continuous (60s interval)
```

Register hote hi phone **dashboard pe "Pixel/Android" device** ke roop me dikhne lagega
(online/offline + live risk).

## Commands

| Flag | Kaam |
|---|---|
| `--register` | PC pe device add + `config.json` save (token, device_id) |
| `--check` | Config + PC connectivity + sample status (JSON) |
| `--once` | Ek report bhejkar exit |
| `--alerts` | PC ke high/critical alerts → Termux notifications (poll loop) |
| `--protect` | Network protection: active connections vs PC blocklist (monitor + alert) |
| `--pc URL` | PC dashboard URL (default `http://127.0.0.1:8787`) |
| `--token T` | devices API token |
| `--interval N` | Report interval seconds (default 60, min 10) |
| `--config PATH` | config path (default `android/config.json` ke bagal me) |

## Alert push (PC → phone)

```sh
python ~/cybershield-agent.py --alerts              # watch mode (Ctrl+C = stop)
python ~/cybershield-agent.py --alerts --interval 30
```

- PC ke dashboard se `GET /api/alerts` (token-authed) poll karta hai.
- **Pehla run baseline set karta hai** — purane alerts notify nahi hote; uske baad sirf
  **naye** high/critical alerts → `termux-notification` (agar available ho, warna console print).
- State `config.json` me `last_alert_time` se save hota hai — restart pe dobara notify nahi hote.
- Termux notification ke liye `pkg install termux-api` + Termux:API app chahiye
  (optional — agent bina notification ke bhi console pe alerts dikhata hai).

## Network protection (`--protect`)

```sh
python ~/cybershield-agent.py --protect              # monitor loop (Ctrl+C = stop)
python ~/cybershield-agent.py --protect --interval 30
```

- Phone ke **active connections** (`/proc/net/tcp` + `tcp6` — root nahi chahiye,
  read-only) ko PC ke **threat blocklist** se check karta hai
  (`GET /api/blocklist`, token-authed; PC offline ho to local cache fallback).
- Match hit ho to **Termux notification** + console print (session me per-IP ek hi baar).
- **Honest scope:** bina root/VPN ke doosre apps ke connections **block nahi hote** —
  ye **monitor + alert** hai (detective control), preventive nahi. Blocking chahiye to
  PC pe `block <ip>` (Windows Firewall, admin) use karo.
- Cache: `android/blocklist.cache.json` (gitignored) — offline fallback.

## Auto-start on phone (optional)

Termux boot script se login pe khud start:
```sh
mkdir -p ~/.termux/boot
cat > ~/.termux/boot/cybershield.sh <<'EOF'
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock
python ~/cybershield-agent.py >> ~/cybershield-agent.log 2>&1
EOF
chmod +x ~/.termux/boot/cybershield.sh
```

## Local risk rules (phone pe hi bante hain)

| Rule | Points |
|---|---|
| Network down (no default route) | +30 |
| Battery ≤ 15% (not charging) | +30 |
| Battery ≤ 5% (not charging) | +40 |
| Temp ≥ 42°C | +20 |
| Temp ≥ 45°C | +35 |

Score 0–100: `ok <15 ≤ low <40 ≤ medium <70 ≤ high`. Ye sirf **device-health** risk hai —
PC wala risk score (connections, processes, signatures) alag chalta hai.

## Notes & limits

- **Root ki zarurat nahi** — sysfs + `dumpsys` se chalta hai (best-effort; kuch device
  par values `null` aayengi, agent phir bhi chalta hai).
- **LAN only** — PC aur phone same Wi-Fi pe hone chahiye. `--lan` flag se dashboard
  LAN pe bind hota hai (token sirf ingest/add ke liye zaroori hai).
- **Token secret hai** — `android/config.json` gitignored hai; token kisi ko mat bhejo.
- Dashboard band ho to agent fail dikhata hai aur retry karta hai (crash nahi karta).
- Windows pe bhi chal jayega (sysfs missing hain, values `null`/`unknown` aayengi) —
  testing ke liye.

## Roadmap (is file ka plan)

- [x] PC → phone alert push (`--alerts` mode, termux-notification)
- [ ] Background foreground-service wrapper (Termux ke bahar, native app)
- [ ] Phone-side local alerts (Termux notification on high risk)
- [ ] Bluetooth/Wi-Fi based proximity trust (device nearby = trusted network)
