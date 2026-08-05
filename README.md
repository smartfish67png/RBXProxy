# RBXProxy - Transparent Roblox Traffic Proxy & Filtering Engine

**RBXProxy** is a high-performance, low-level WinDivert transparent kernel proxy tailored for Roblox network traffic. It enables real-time packet capture, inspection, filtering, de-jittering, dynamic DNS learning, and payload modification without requiring a local proxy port or browser configuration.

---

## Key Features

- **Active DNS Responder (`--dns-override`)**: Intercepts UDP/53 DNS queries for Roblox domains (`*.rbxcdn.com`, `*.roblox.com`) and synthesizes clean DoH responses, eliminating browser `net::ERR_NAME_NOT_RESOLVED` errors caused by ISP DNS blocking.
- **Windows Hosts Auto-Manager (`python rbxproxy.py apply-hosts` / `--hosts`)**: Resolves Roblox domains via DoH and updates `C:\Windows\System32\drivers\etc\hosts` so all browsers and Roblox clients resolve image CDNs system-wide.
- **Kernel-Level Transparent Interception**: Uses [WinDivert 2.2.2](https://github.com/basil00/WinDivert) to filter and re-inject packets transparently at the kernel network layer.
- **Dynamic Category Auto-Discovery**: Automatically discovers and loads any `ROBLOX_*.txt` domain list file from the `domains/` directory (e.g. `ROBLOX_SERVICES.txt` $\rightarrow$ `SERVICES`, `ROBLOX_CDNS.txt` $\rightarrow$ `CDNS`, `ROBLOX_ANALYTICS.txt` $\rightarrow$ `ANALYTICS`, `ROBLOX_CHINA.txt` $\rightarrow$ `CHINA`).
- **Multi-Provider DNS Resolution**: Features DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) support with automatic fallback across CleanBrowsing, OpenDNS, Cloudflare, Google DoH/DoT, and system DNS.
- **Adaptive Sniffing**: Automatically monitors local DNS queries (UDP port 53) to learn newly rotated Roblox CDN IPs in real time without restarting.
- **UDP De-Jitter Buffer**: Smooths packet bursts on game UDP ports (`49152-65535`) with configurable millisecond pacing.
- **Flexible Rules Engine**: JSON-driven packet rule matcher (`rules.json`) supporting actions (`allow`, `drop`, `log`, `modify`), payload hex/string searching, port ranges, and domain categories.

---

## Project Structure

```
RBXProxy/
├── start_proxy.bat      # 🚀 Double-click launcher (Auto Administrator elevation)
├── apply_hosts.bat      # 📌 Applies OpenDNS Roblox host overrides
├── remove_hosts.bat     # 🧹 Removes host overrides
├── run_self_test.bat    # 🧪 Runs offline self-test suite
├── main.py              # Main CLI entry point
├── rbxproxy.py          # Core proxy capture loop & CLI commands
├── domains.py           # Domain resolution, dynamic file loader & WinDivert filter builder
├── rules.py             # Packet rule engine
├── win_divert.py        # Ctypes wrapper for WinDivert.dll / kernel driver
├── rules.json           # Default packet filtering rules
├── self_test.py         # Functional offline test suite (no admin required)
├── setup.ps1            # PowerShell setup script for driver binaries
├── bin/                 # WinDivert DLLs and driver binaries (.dll, .sys)
├── domains/             # Domain list categories (ROBLOX_*.txt)
│   ├── ROBLOX_SERVICES.txt   # Core API endpoints & auth services
│   ├── ROBLOX_CDNS.txt       # Asset CDNs, thumbnails & static media edges
│   ├── ROBLOX_ANALYTICS.txt  # Event telemetry, crash reporting & captchas
│   └── ROBLOX_CHINA.txt      # Luobu / Tencent China infrastructure
└── tests/               # Standalone diagnostic & performance test suite
    ├── cross_process_test.py
    ├── dejitter_test.py
    ├── e2e_monitor.py
    ├── live_test.py
    ├── loopback_probe.py
    ├── minimal_send_test.py
    ├── perf_latency.py
    ├── perf_test.py
    └── udp_ports_test.py
```

---

## Quick Start

### 1. Requirements
- Windows OS (64-bit recommended)
- Python 3.8+
- Administrator Console (for running capture loops with the WinDivert driver)

### 2. Setup Driver
Run the automated setup script to download and verify WinDivert binaries:
```powershell
.\setup.ps1
```

### 3. Verify Offline Self-Tests (No Admin Required)
```bash
python self_test.py
```

### 4. Test Domain Resolution & Filter Compilation
```bash
python rbxproxy.py resolve
```

### 5. Launch Proxy Capture Loop (Admin Console Required)
```bash
python main.py
```

---

## CLI Options

```text
usage: main [-h] [--domains FILE] [--game] [--game-ip IP] [--all-udp-gameports]
            [--dejitter MS] [--udp-ports PORTS] [--all-https] [--adaptive]
            [--dns {system,doh,cloudflare,google,cleanbrowsing,opendns,dot,auto}]
            [--capture-all] [--refresh SEC] [--rules FILE] [--log FILE]
            [--summary-sec SEC] [--duration SEC] [--quiet]
```

### Common Command Examples

- **Standard Proxy using `rules.json`**:
  ```bash
  python main.py
  ```

- **Enable Adaptive DNS Learning & Game Server IP Tracking**:
  ```bash
  python main.py --adaptive --game
  ```

- **Enable 100ms UDP Jitter Buffer for Game Traffic**:
  ```bash
  python main.py --dejitter 100
  ```

- **Capture All HTTPS Traffic (Port 443 DPI Bypass)**:
  ```bash
  python main.py --all-https --quiet
  ```

- **Auto-Stop After 60 Seconds**:
  ```bash
  python main.py --duration 60
  ```

---

## Rules Reference (`rules.json`)

Rules are evaluated sequentially; the first matching rule dictates the action (`allow`, `drop`, `log`, `modify`).

```json
{
  "default_action": "allow",
  "rules": [
    {
      "name": "drop telemetry and crash reports",
      "categories": ["ANALYTICS"],
      "action": "drop",
      "log": true
    },
    {
      "name": "modify payload byte sequence",
      "categories": ["SERVICES"],
      "action": "modify",
      "modify": {
        "type": "replace",
        "search_hex": "41424344",
        "replace_hex": "58585858",
        "limit": 1
      }
    }
  ]
}
```

---

## Adding Custom Domain Categories

To add a new domain list category:
1. Create a file named `ROBLOX_<YOUR_CATEGORY>.txt` in the `domains/` folder.
2. Add your hostnames (e.g. `example.roblox.com` or `*.roblox.com`).
3. RBXProxy will automatically pick it up under the category `<YOUR_CATEGORY>` upon launch.
