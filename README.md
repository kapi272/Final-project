# Autonomous IoT Cyber Defense System

An autonomous, containerized host-level IoT cyber defense testbed and Security Operations Center (SOC) combining virtual IoT nodes, multi-protocol deception honeypots, sub-second closed-loop Netfilter mitigation, real-world LAN/CCTV hardware monitoring, and enterprise SIEM/RBAC controls.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose%20v2+-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![Release: v3.1.1-SOC](https://img.shields.io/badge/Release-v3.1.1--SOC-blue)](./)
[![Reaction SLA](https://img.shields.io/badge/Mitigation%20Latency-~2.0%20ms-emerald)](./context/specs/06-red-team-simulation.md)
[![Tests Passing](https://img.shields.io/badge/Tests-120%2F120%20Passing-brightgreen)](./tests/)

---

## Overview

This project unifies an educational cyber-range simulator and a live local-perimeter IoT defense monitor behind dual **`Simulated` / `Live`** operating modes:

- **`Simulated Mode` (Educational Cyber Range):** Orchestrates 4 virtual MQTT IoT nodes (`temp_sensor_01`, `smart_bulb_01`, `motion_sensor_02`, `smart_lock_01`), Mosquitto broker, and Cowrie honeypot inside isolated Docker bridges (`172.20.0.0/24` / `172.21.0.0/24`) alongside 5 Red-Team simulation cards (single, rotating RFC 5737 pool, custom IP, and swarm bursts) and CLI adversary runner (`tests/attacker_sim.py`).
- **`Live Mode` (Real-World IoT & CCTV Shield):** Pauses mock container telemetry, locks simulation endpoints (`HTTP 409 Conflict`), provides **1-Click LAN Auto-Discovery** (ONVIF WS-Discovery multicast `239.255.255.250:3702` + concurrent `/24` TCP port sweep), and onboards real physical LAN IoT sensors (ESP32, Raspberry Pi) and IP/CCTV cameras via MQTT (`home/#`), SHA-256 `X-Device-Token` webhooks, 15s TCP health polling, inline device renaming, and an SSRF-guarded HTTP/MJPEG live camera viewer.
- **MQTT Honey-Topic & Payload Anomaly Engine (`v2.2.0`):** Role-separated Mosquitto ACLs (`acl.conf`) with deceptive honey-topics (`home/admin/#`, `home/debug/#`, `home/system/firmware_update`, `home/gateway/exec`), command-injection detection, 32 KB buffer cap, and publish-flood rate limiting.
- **Threat Intelligence, Forensics & Dynamic Splunk SIEM (`v2.4.0` / `v3.1.1`):** Automated **OASIS STIX 2.1** JSON bundle export mapped to MITRE ATT&CK (`T1110`, `T1059`, `T1046`, `T1078`), SSRF-guarded outbound webhooks (Splunk HEC, Generic SIEM, Slack, Discord), Deep Adversary IP Dossiers, and **real-time host Splunk health probing** (`GET /api/defense/siem/status`).
- **Multi-Protocol Deception Engine (`v2.5.0`):** Zero-dependency `asyncio` CoAP (`RFC 7252`, UDP `5683`) smart-sensor and RTSP (`RFC 2326`, TCP `8554`) camera decoys alongside Cowrie SSH/Telnet.
- **Self-Healing Watchdog & Automated Drill (`v3.0.0`):** Monitors Netfilter chain integrity (`IOT_DEFENSE_BLOCKLIST`), auto-rehydrates flushed rules from SQLite WAL, audits listener sockets, and executes 5-point closed-loop verification drills.
- **User Login Gateway & 3-Tier RBAC (`v3.1.0`):** Memory-hard **`hashlib.scrypt`** (`N=16384, r=8, p=1`, 32-byte salt) authentication, sliding-window brute-force lockout, `HttpOnly` sessions, 1-click Demo Operator pills, and role enforcement (`admin`, `operator`, `analyst`) in a dedicated **Users & Sessions** portal.
- **Executive SOC Dashboard (`http://localhost:8050`):** Dual **Dark / Light** theme UI across 5 full-width workspace tabs (**Live Operations**, **Mitigation Ledger**, **Activity Logs** with IST timestamps & JSON/CSV/TXT export, **Users & Sessions**, and **About & Architecture**).

Built following the **Six-File Context Methodology** for spec-driven development.

---

## Prerequisites

Make sure the following requirements are met before setting up the project on any operating system:

### 1. Required Software
| Component | Requirement | Purpose |
| :--- | :--- | :--- |
| **Git** | Any modern version | Clone repository and track updates |
| **Docker Engine & Compose v2** | `docker compose version` (`v2.x+`) | Build and run the 7-container stack (`mqtt_broker`, `sensor_node`, `bulb_node`, `motion_node`, `lock_node`, `cowrie_honeypot`, `defense_controller`) |
| **Docker Socket (`/var/run/docker.sock`)** | Shared/mounted with controller | Required for autonomous Docker dual-bridge container quarantine & dynamic node discovery |
| **Linux Capabilities (`NET_ADMIN`)** | Provided via `docker-compose.yml` | Allows `iot_defense_controller` to manage the `IOT_DEFENSE_BLOCKLIST` `iptables` chain inside the controller container (host OS does **not** need native `iptables`) |
| **Web Browser & Network** | Modern Chromium/Firefox/Safari + Internet on first boot | First build pulls base Docker images (~2 GB disk free); browser loads Tailwind CSS CDN (`https://cdn.tailwindcss.com`) |

### 2. Optional Host Python (Recommended for Live LAN Auto-Discovery, Real Attacker Perimeter & Running Tests)
- **Python 3.11+ (stdlib only):** Powers the **Host Wi-Fi LAN Discovery & Perimeter Gatekeeper** (`scripts/host_discovery_agent.py`, launched automatically by `./start.sh` on macOS/Linux or `.\start.ps1` on Windows) as well as CLI attacks (`python3 tests/attacker_sim.py --all`).
- **Python 3.11+ with Virtual Environment (`controller/requirements.txt` + `httpx`):** Required only to run the **120-test `unittest` suite** natively on your host machine or run `controller/main.py` locally (`httpx` is required by Starlette's `TestClient`).

### 3. Host Ports Used
Ensure these ports are free before starting the stack:

| Port | Protocol | Service | External LAN Firewall Note (`Live Mode`) |
| :--- | :--- | :--- | :--- |
| **`8050`** | TCP / HTTP | SOC Dashboard, REST API, SSE Stream & Device Webhooks | Allow inbound if physical IoT hardware pushes HTTP webhooks |
| **`8051`** | TCP / HTTP | Host Wi-Fi Discovery & Perimeter Control Agent (`./start.sh` / `.\start.ps1`) | Bound locally for authenticated Docker controller bridge callbacks |
| **`1883`** | TCP / MQTT | Eclipse Mosquitto Broker (`home/#`) & Perimeter MQTT Gatekeeper | Allow inbound for external ESP32/RPi MQTT telemetry & trap inspection |
| **`2222`** | TCP / SSH | Cowrie Deception Honeypot (SSH Decoy, HAProxy v1 attribution) | Allow inbound to capture live LAN / Kali Linux SSH probes & brute-force (`root/socdemo` shell decoy) |
| **`2223`** | TCP / Telnet | Cowrie Deception Honeypot (Telnet Decoy enabled, HAProxy v1 attribution) | Allow inbound to capture Telnet IoT botnet brute-force |
| **`8088`** | TCP / HTTP | Guarded Camera Gateway Proxy (when Host Agent is active) | Forwards live MJPEG/HTTP CCTV streams & quarantines targeted cameras |
| **`8554`** | TCP / RTSP | Guarded RTSP Camera Gateway Proxy (when Host Agent is active) | Monitors RTSP sweeps/brute-force & triggers camera containment |

---

## Cross-Platform Setup Guide (macOS, Windows, Linux)

Start by cloning the repository on your chosen OS:
```bash
git clone https://github.com/kapi272/Final-project.git
cd Final-project
```

### Option A: macOS (Apple Silicon & Intel)

1. **Install & Launch Docker Desktop for Mac:** Download from [docker.com](https://www.docker.com/products/docker-desktop/) or run `brew install --cask docker`, then launch **Docker Desktop** until the Engine is running.
2. **Verify Docker Socket & File Sharing:**
   - Open **Docker Desktop → Settings → Advanced** and confirm **"Allow the default Docker socket to be used"** is enabled (`/var/run/docker.sock`).
   - Open **Docker Desktop → Settings → Resources → File Sharing** and verify your workspace parent folder is shared so `./controller`, `./data`, and `./honeypot/logs` mount cleanly.
3. **Start & Stop the Stack:**
   * **Full Mode (Recommended — Host Wi-Fi Auto-Discovery + Real Attacker IP Perimeter + Camera Guard Gateway):**
     ```bash
     ./start.sh        # Starts 7 containers + Host Discovery/Perimeter Agent
     ./stop.sh         # Stops Host Agent + Docker containers cleanly
     ```
   * **Container-Only Mode (No Host Python Required):**
     ```bash
     docker compose up -d --build
     docker compose down
     ```
4. **Open the Dashboard:** Visit **`http://localhost:8050`**.
5. **macOS Note for `Live Mode` Real Hardware / Kali:**
   - `./start.sh` automatically detects your active Wi-Fi interface/subnet (`en0`), preserves real external attacker IPs (e.g. Kali Linux) past macOS Docker Desktop NAT via HAProxy PROXY v1, enforces real host-level drops synced with **Reset Database**, and exposes the Guarded Camera Gateway on `:8088` / `:8554`.

### Option B: Windows 10 / 11 (Native PowerShell OR WSL 2 + Docker Desktop)

1. **Install Docker Desktop for Windows:** Download from [docker.com](https://www.docker.com/products/docker-desktop/) (uses WSL 2 backend automatically on modern Windows 10/11).
2. **Start & Stop Natively in Windows PowerShell (No `.sh` Compatibility Layer Required):**
   * **Full Mode (Recommended — Native PowerShell Launcher + Host Wi-Fi Agent):**
     ```powershell
     .\start.ps1       # Starts 7 containers + Host Wi-Fi Discovery & Perimeter Agent
     .\stop.ps1        # Stops Host Agent + Docker containers cleanly
     ```
     *(If PowerShell blocks local scripts on first run, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.)*
   * **Container-Only Mode (Works in PowerShell, CMD, or WSL 2):**
     ```powershell
     docker compose up -d --build
     docker compose down
     ```
   * *(Optional) Using WSL 2 / Git Bash:* You may also clone inside WSL 2 (`~/Final-project`) and use `./start.sh` / `./stop.sh`.
3. **Open the Dashboard:** Visit **`http://localhost:8050`**.
4. **Windows Note for `Live Mode`:** Set your Wi-Fi network profile to **Private**, allow inbound TCP ports `8050, 1883, 2222, 2223, 8088, 8554` in Windows Defender Firewall so external phones, cameras, and Kali VMs on your Wi-Fi can connect.

### Option C: Linux (Ubuntu / Debian / Fedora)

1. **Install Docker Engine & Compose Plugin v2:**
   ```bash
   sudo apt-get update
   sudo apt-get install -y git ca-certificates curl docker.io docker-compose-plugin python3 python3-venv
   sudo systemctl enable --now docker
   sudo usermod -aG docker "$USER"
   newgrp docker
   ```
2. **Start & Stop the Stack:**
   * **Full Mode (Recommended — Host Wi-Fi Auto-Discovery + Perimeter Gatekeeper):**
     ```bash
     ./start.sh        # host.docker.internal maps via extra_hosts host-gateway automatically
     ./stop.sh
     ```
   * **Container-Only Mode:**
     ```bash
     mkdir -p data honeypot/logs
     docker compose up -d --build
     docker compose down
     ```
3. **Open the Dashboard:** Visit **`http://localhost:8050`** (if `ufw` is enabled in `Live Mode`, allow ports `8050,1883,2222,2223,8088,8554/tcp`).

---

## Network Architecture & Dual-Bridge Topology

```text
                  [ External Attacker / Local Machine ]
                                    │
                                    ▼
       [ Linux Netfilter: DOCKER-USER (or INPUT) -> IOT_DEFENSE_BLOCKLIST ]
                                    │
            ┌───────────────────────┴───────────────────────┐
            ▼                                               ▼
  [ iot_production_net ]                          [ iot_quarantine_net ]
  Subnet: 172.20.0.0/24                           Subnet: 172.21.0.0/24
  Gateway: 172.20.0.1                             Mode: internal: true (Air-Gapped)
  ├── Mosquitto Broker (172.20.0.10:1883)         └── Compromised Containers
  ├── Temp Sensor 01   (172.20.0.21)                  (Isolated from internet
  ├── Smart Bulb 01    (172.20.0.22)                   & production MQTT broker,
  ├── Motion Sensor 02 (172.20.0.23)                   preserving live forensics)
  ├── Smart Lock 01    (172.20.0.24)
  ├── Cowrie Decoy     (172.20.0.50:2222/2223)
  └── SOC Controller   (172.20.0.5:8000 -> Host :8050)
```

---

## Quick Start & Demo Login

### 1. Start the Stack
```bash
# macOS / Linux (Full Live Discovery + Host Perimeter + Camera Guard):
./start.sh

# Windows PowerShell (Native equivalent — no .sh compatibility layer needed):
.\start.ps1

# Or pure containers on any OS:
docker compose up -d
```

### 2. Log In to the SOC Dashboard (`http://localhost:8050`)
Default seeded operator accounts (with 1-click Quick Demo pills on the login screen):

| Username | Role | Password | Permissions |
| :--- | :--- | :--- | :--- |
| `soc_admin` | `admin` | `SocAdmin@2026!` | Full system control, user/session management, database resets |
| `operator_01` | `operator` | `Operator@2026!` | Quarantine/restore nodes, device probing/renaming, defense drills |
| `analyst_01` | `analyst` | `Analyst@2026!` | Read-only forensics, log inspection, STIX 2.1 / audit exports |

### 3. Navigate the Workspace
- **Top Bar:** Switch **`Simulated | Live`** mode, **`Dark | Light`** theme (`soc_theme`), sign out, or inspect live SSE status.
- **Workspace Tabs:** **Live Operations** → **Mitigation Ledger** → **Activity Logs** → **Users & Sessions** → **About & Architecture**.
- **Utility Tools:** **Analytics & Forensics** (STIX 2.1, Audit JSON, Live Splunk Status, Webhooks, IP Dossier), **Verify & Drill** (Watchdog 5-check drill), **Reset All Bans**, **Reset Database**.

### 4. Trigger CLI Red-Team Attacks (Optional)
```bash
python3 tests/attacker_sim.py --all
```

### 5. Stop Services cleanly (Preserves `./data/defense_history.db`)
```bash
./stop.sh        # macOS / Linux
.\stop.ps1       # Windows PowerShell
# Or container-only: docker compose down
```

---

## Automated Test Suite

The automated suite contains **120 unit & integration tests** across **12 test modules** covering detection sliding windows, SQLite WAL concurrency, SSRF guards, Host Perimeter Proxy & Camera Gateway containment, Scrypt auth & RBAC, STIX 2.1 bundles, webhook dispatch, CoAP/RTSP decoys, self-healing watchdogs, Splunk status probing, UI security headers, and closed-loop mitigation latency benchmarks.

**macOS / Linux (`bash` / `zsh`):**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r controller/requirements.txt httpx
python3 -m unittest discover -s tests -v
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r controller\requirements.txt httpx
python -m unittest discover -s tests -v
```

---

## Specifications, Documentation & Presentations

All architectural decisions, invariants, presentations, and build plans are organized in [`context/`](./context/) and [`docs/`](./docs/):

| Document | Purpose |
| :--- | :--- |
| **[`docs/EVALUATION_RUNBOOK.md`](./docs/EVALUATION_RUNBOOK.md)** | **Live demonstration script, evaluator Q&A, and viva walkthrough** |
| **[`docs/Autonomous_IoT_Cyber_Defense_v3.1.1_Presentation.pptx`](./docs/Autonomous_IoT_Cyber_Defense_v3.1.1_Presentation.pptx)** | **13-slide dark-theme detailed technical presentation with speaker notes** |
| **[`docs/Autonomous_IoT_Cyber_Defense_v3.1.1_White_Professional.pptx`](./docs/Autonomous_IoT_Cyber_Defense_v3.1.1_White_Professional.pptx)** | **10-slide minimalist white-background speaker presentation** |
| **[`context/project-overview.md`](./context/project-overview.md)** | Core user flow, operating modes, goals, and feature scope |
| **[`context/architecture.md`](./context/architecture.md)** | Network topology, system boundaries, storage & security invariants |
| **[`context/code-standards.md`](./context/code-standards.md)** | Python type safety, FastAPI conventions, error handling |
| **[`context/ai-workflow-rules.md`](./context/ai-workflow-rules.md)** | Spec-driven workflow, verification criteria, change protocol |
| **[`context/ui-context.md`](./context/ui-context.md)** | Executive Cyber SOC palette, Dual Dark/Light theme & 5-tab layout specs |
| **[`context/progress-tracker.md`](./context/progress-tracker.md)** | Complete milestone history through `v3.1.1-SOC` |
| **[`context/specs/`](./context/specs/)** | Unit build specifications (`00-build-plan.md` through `06-red-team-simulation.md`) |

---

## Directory Structure

```text
.
├── .gitignore                                    # Ignores Python caches, venvs, SQLite DBs & runtime logs
├── AGENTS.md                                     # Universal AI agent context & workflow instructions
├── CLAUDE.md                                     # Claude Code entry point referencing AGENTS.md
├── README.md                                     # Project guide, setup, architecture & repository map
├── docker-compose.yml                            # 7-service orchestration (iot_production_net + iot_quarantine_net)
├── start.sh / stop.sh                            # macOS & Linux wrappers launching Host Discovery/Perimeter Agent + stack
├── start.ps1 / stop.ps1                          # Native Windows PowerShell launchers (no Bash/WSL needed)
├── config/
│   └── mosquitto/
│       ├── acl.conf                              # Role-separated MQTT topic ACLs & honey-topic rules
│       ├── mosquitto.conf                        # Eclipse Mosquitto listener (:1883) & auth config
│       └── password.txt                          # PBKDF2/SHA-512 Mosquitto operator credentials
├── context/
│   ├── ai-workflow-rules.md                      # Scoping & verification workflow rules
│   ├── architecture.md                           # Subnets, security invariants & API architecture
│   ├── code-standards.md                         # Coding, typing & security rules
│   ├── progress-tracker.md                       # Completed milestones & current status
│   ├── project-overview.md                       # Product scope & feature definitions
│   ├── ui-context.md                             # Executive Cyber SOC Dark/Light tokens & layout specs
│   └── specs/                                    # Unit 00–06 engineering build specifications
├── controller/                                   # FastAPI SOC backend, detector & Netfilter/Docker controller
│   ├── Dockerfile                                # Python 3.11-slim + iptables + curl container image
│   ├── main.py                                   # Uvicorn server entrypoint
│   ├── requirements.txt                          # Controller Python dependencies (fastapi, uvicorn, docker, paho-mqtt)
│   ├── api/
│   │   ├── __init__.py
│   │   ├── app.py                                # App factory, CORS/CSP headers, lifespan, background workers
│   │   ├── routes.py                             # 40+ REST & SSE endpoints (auth, modes, devices, forensics, drill)
│   │   └── sse_broker.py                         # Unidirectional Server-Sent Events broadcaster
│   ├── core/
│   │   ├── __init__.py
│   │   ├── auth.py                               # Scrypt auth, rate limiting, session TTL & 3-tier RBAC
│   │   ├── db.py                                 # SQLite WAL manager (7 tables: bans, events, devices, users, etc.)
│   │   ├── decoy_services.py                     # Zero-dependency async CoAP (UDP:5683) & RTSP (TCP:8554) decoys
│   │   ├── detector.py                           # In-memory sliding-window Cowrie, MQTT & CoAP threat detector
│   │   ├── device_discovery.py                   # ONVIF WS-Discovery UDP multicast & /24 async TCP port sweep
│   │   ├── device_manager.py                     # Real hardware registry, SSRF guard, webhook auth & MJPEG proxy
│   │   ├── log_tailer.py                         # Async Cowrie JSON tailer with log-rotation/inode handling
│   │   ├── models.py                             # Structured dataclasses (CowrieEvent, MitigationRecord)
│   │   ├── mqtt_listener.py                      # Mosquitto home/# subscriber feeding anomaly engine & SSE
│   │   ├── stix_exporter.py                      # OASIS STIX 2.1 + MITRE ATT&CK JSON bundle generator
│   │   ├── watchdog.py                           # Netfilter self-healing audit & 5-check automated drill engine
│   │   └── webhook_notifier.py                   # SSRF-guarded Splunk HEC, Slack & Discord alert dispatcher
│   ├── mitigation/
│   │   ├── __init__.py
│   │   ├── allowlist.py                          # Protected IP / gateway validation & spoofing guard
│   │   ├── firewall.py                           # Netfilter iptables IOT_DEFENSE_BLOCKLIST driver
│   │   ├── host_perimeter.py                     # Sync client bridging firewall bans/unbans/resets to host agent
│   │   └── quarantine.py                         # Docker SDK bridge isolation & dynamic node discovery
│   ├── static/
│   │   ├── app.js                                # Vanilla ES6+ SOC dashboard client (v3.1.5)
│   │   └── images/
│   │       ├── architecture_overview.jpg         # Closed-loop defense pipeline illustration
│   │       └── dual_mode_comparison.jpg          # Simulated vs Live operating modes illustration
│   └── templates/
│       └── index.html                            # 5-tab SOC login, monitoring & forensics dashboard UI
├── data/                                         # Persistent SQLite WAL store created at runtime
├── docs/
│   ├── EVALUATION_RUNBOOK.md                     # Step-by-step live demo script & evaluator Q&A
│   ├── Autonomous_IoT_Cyber_Defense_v3.1.1_Presentation.pptx
│   └── Autonomous_IoT_Cyber_Defense_v3.1.1_White_Professional.pptx
├── honeypot/
│   ├── userdb.txt                                # Cowrie decoy credential rules (rejects wordlists; allows root/socdemo)
│   └── logs/                                     # Shared Cowrie JSON log mount (runtime JSONL files gitignored)
├── scripts/
│   ├── host_discovery_agent.py                   # Cross-platform LAN Wi-Fi ONVIF/TCP agent (port 8051)
│   └── host_perimeter_proxy.py                   # Host gatekeeper (2222 SSH, 2223 Telnet, 1883 MQTT, 8088/8554 Cam Guard)
├── simulators/
│   ├── bulb/
│   │   ├── Dockerfile
│   │   ├── bulb.py                               # Multi-kind smart actuator node (smart_bulb_01, smart_lock_01)
│   │   └── requirements.txt
│   └── sensor/
│       ├── Dockerfile
│       ├── requirements.txt
│       └── sensor.py                             # Multi-type sensor publisher (temp_sensor_01, motion_sensor_02)
└── tests/
    ├── attacker_sim.py                           # CLI Red Team adversary test script
    ├── test_api_endpoints.py                     # REST & SSE API route unit tests (18 tests)
    ├── test_auth_and_user_dashboard.py           # Scrypt auth, rate limit, RBAC & session tests (10 tests)
    ├── test_dashboard_ui.py                      # Dashboard HTML/JS/CSS & header security tests (4 tests)
    ├── test_decoy_services.py                    # CoAP & RTSP decoy protocol tests (8 tests)
    ├── test_detection_engine.py                  # Sliding-window detector & SQLite WAL tests (17 tests)
    ├── test_end_to_end_pipeline.py               # Sub-second mitigation latency benchmark tests (2 tests)
    ├── test_host_perimeter.py                    # Host Perimeter Gatekeeper, Camera Guard & Reset DB sync tests (7 tests)
    ├── test_live_mode_and_devices.py             # Simulated/Live toggle, ONVIF discovery, SSRF & MQTT tests (19 tests)
    ├── test_mitigation_drivers.py                # Allowlist, Netfilter & Docker quarantine driver tests (11 tests)
    ├── test_mqtt_acls_and_auth.py                # Mosquitto ACL & auth tests (5 tests)
    ├── test_stix_and_webhooks.py                 # STIX 2.1, webhook SSRF & Splunk SIEM probe tests (11 tests)
    └── test_watchdog_and_drill.py                # Self-healing Netfilter & 5-check drill tests (8 tests)
```
