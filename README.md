# 🛡️ IoT Vulnerability Scanner & Threat Intelligence Platform (v2.0)
> **Course:** Information Security (IS)  
> **Architecture:** Zero-Cost Stack (`Python` • `FastAPI` • `Flask` • `Nmap` • `SQLite` • `Cytoscape.js` • `LangChain` • `Gemini API` • `n8n` • `Docker` • `GitHub CI`)

---

## 📌 1. Zero-Cost Technology Stack

| Technology | Role in Project | Cost |
| :--- | :--- | :--- |
| **Python + FastAPI + Flask** | Async scanner engine, hardened REST API, and web dashboard | Free |
| **Nmap** | Active host discovery (`-sn`) and service version scanning (`-sV`) with pure-Python fallback | Free |
| **SQLite** | Local security history database, device snapshots, alert logs & drift tracking | Free |
| **Cytoscape.js** | Interactive network topology graph highlighting risky/KEV nodes (bundled locally for offline mode) | Free |
| **LangChain + Gemini API** | AI Security Analyst translating CVEs & open ports into simple English fixes (with offline fallback) | Free Tier |
| **n8n Community Edition** | Automated webhook alerting workflow when critical/KEV risks are found | Free (Self-Hosted) |
| **Docker & Docker Compose** | One-command container orchestration (Backend + Frontend + n8n) | Free |
| **GitHub + GitHub Actions** | Version control & automated CI testing pipeline | Free Tier |

---

## 🚀 2. The 7 Competitive Upgrades Implemented

| # | Upgrade | Technology | Problem Solved |
| :---: | :--- | :--- | :--- |
| **1** | **Network Discovery** | Python + Nmap + IEEE OUI | Combines `nmap -sn` with Python ARP sweep & `data/oui.csv` lookup to discover IoT devices & manufacturers. |
| **2** | **Advanced Vulnerability Intelligence** | NVD + CISA KEV + EPSS APIs | Prioritizes **actively exploited** bugs (CISA KEV) and real-world **exploitation probability** (EPSS %) over raw CVSS alone. |
| **3** | **AI Security Analyst** | Gemini API + LangChain | Explains technical CVEs & misconfigurations in plain English with prioritized fix steps (includes Offline Demo fallback). |
| **4** | **Network Topology** | Cytoscape.js | Visually maps the router gateway and connected IoT devices, color-coded by risk and KEV status. |
| **5** | **Automated Security Alerts** | n8n Webhooks | Dispatches structured JSON alerts to n8n when risk exceeds threshold (or logs offline simulation payloads). |
| **6** | **Security History & Drift** | SQLite + FastAPI | Stores scan history and detects **new rogue devices**, **newly opened ports**, **new CVEs**, and **risk increases**. |
| **7** | **Security Hardening & Access Control** | FastAPI + Pydantic + JWT | Protects the platform with HS256 JWT tokens, RBAC (`admin` vs `analyst`), PBKDF2-SHA256 hashing, brute-force rate limiting, HTTP security headers, and strict IP/CIDR validation. |

---

## 📁 3. Project Structure

```text
iot-vuln-scanner/
├── backend/
│   ├── main.py              # FastAPI REST API + Cytoscape builder + HTML report generator
│   ├── auth.py              # JWT authentication, RBAC, PBKDF2 hashing, rate limiting, IP validation
│   ├── database.py          # SQLite persistence & security drift/change detection
│   ├── ai_analyst.py        # LangChain + Gemini AI Security Analyst (+ Offline fallback)
│   └── alerts.py            # n8n Webhook dispatcher & SQLite alert audit log
├── frontend/
│   ├── app.py               # Flask web dashboard + JWT protection + standalone fallback
│   ├── templates/index.html # Cyber dashboard UI (5 tabs + JWT login gate)
│   └── static/
│       ├── css/style.css    # Dark security theme
│       └── js/
│           ├── main.js      # Dashboard controller, Cytoscape renderer, AI & history handlers
│           └── cytoscape.min.js # Locally bundled Cytoscape.js for 100% offline demos
├── scanner/
│   ├── discovery.py         # Python ARP sweep + Nmap `-sn` host discovery + OUI lookup
│   ├── port_scan.py         # Async Nmap `-sV` wrapper + pure-Python asyncio banner grabber
│   ├── cve_lookup.py        # NVD 2.0 + CISA KEV + FIRST.org EPSS + Offline IoT Cache
│   └── auditor.py           # OWASP IoT Top 10 checks + KEV/EPSS-weighted 0-100 risk score
├── n8n/
│   └── iot_alert_workflow.json # Ready-to-import n8n Community Edition alert workflow
├── tests/
│   └── test_scanner.py      # Automated pytest suite verifying all 7 upgrades
├── data/
│   ├── oui.csv              # IEEE MAC vendor prefix database
│   └── scanner_history.db   # SQLite database (auto-created at runtime)
├── .github/workflows/ci.yml # Free GitHub Actions CI test pipeline
├── Dockerfile               # Container image with Python + Nmap
├── docker-compose.yml       # Full stack (FastAPI + Flask + n8n Community Edition)
├── .env.example             # Environment config template
└── run.py                   # Master CLI runner (frontend, backend, scan, demo, test)
```

---

## ⚙️ 4. How to Run (Using the Project `venv`)

### Activate Virtual Environment (or invoke directly)
```powershell
.\venv\Scripts\Activate.ps1
```

### Run Options
```powershell
# 1. Start the Interactive Web Dashboard (http://localhost:5000)
.\venv\Scripts\python.exe run.py frontend

# 2. (Optional) Start the FastAPI Backend Server (http://127.0.0.1:8000/docs)
.\venv\Scripts\python.exe run.py backend

# 3. Run Automated Tests (All 7 Upgrades)
.\venv\Scripts\python.exe run.py test

# 4. Run Offline Demo Lab CLI & Generate HTML Report
.\venv\Scripts\python.exe run.py demo

# 5. Run Live Network Scan via Terminal
.\venv\Scripts\python.exe run.py scan
```

### Default Login Accounts (JWT + RBAC)
- **Administrator (`admin` / `InfoSec@2026!`):** Full access (Live Network Scans, n8n Test Alerts, Demo Lab, AI Analyst, History).
- **Analyst (`analyst` / `Viewer@2026!`):** Read-only access (Offline Demo Lab, View Topology & History, AI Analyst — blocked from running live scans with HTTP `403 Forbidden`).

---

## 🐳 5. Docker + n8n Community Edition Setup (Zero-Cost Deployment)

1. Copy `.env.example` to `.env` (optionally add your free `GEMINI_API_KEY`):
   ```powershell
   copy .env.example .env
   ```
2. Launch Backend, Frontend, and n8n together:
   ```powershell
   docker compose up --build
   ```
3. Open:
   - **Scanner Dashboard:** `http://localhost:5000`
   - **FastAPI Swagger Docs:** `http://localhost:8000/docs`
   - **n8n Workflow Editor:** `http://localhost:5678` (import `n8n/iot_alert_workflow.json` and activate the webhook).
