# 🛡️ IoT Vulnerability Scanner & Security Auditor
> **Course:** Information Security (IS)  
> **Project Focus:** IoT Network Asset Discovery, Attack Surface Enumeration, CVE Correlation, & Security Auditing  
> **Backend:** FastAPI  
> **Frontend:** Flask  

---

## 📌 1. Project Overview

The **IoT Vulnerability Scanner** is a defensive cybersecurity assessment system engineered for the **Information Security (IS)** curriculum. The objective of this project is to provide automated visibility into connected Internet of Things (IoT) hardware on a local network, evaluate their compliance against the **OWASP IoT Top 10**, correlate open services with the **NIST National Vulnerability Database (NVD)**, and produce audit-ready security reports.

### Key Capabilities
- **Layer 2 / Layer 3 Asset Discovery:** ARP cache resolution combined with active sweep probes to discover live hosts without triggering security alarm tripwires.
- **Hardware Vendor Identification:** Uses IEEE OUI (Organizationally Unique Identifier) 24-bit MAC address prefixes from `data/oui.csv` to classify devices (Raspberry Pi, Hikvision Cameras, Espressif ESP32/ESP8266, TP-Link, Dahua, etc.).
- **Dual-Engine Port Scanner:** Hybrid architecture featuring an asynchronous Nmap wrapper (`-sV` version detection) paired with a high-performance native Python `asyncio` TCP connect scanner with protocol-specific banner grabbing.
- **Vulnerability Correlation (CVE & CVSS):** Queries the live NIST NVD REST API 2.0 and falls back to a curated offline IoT vulnerability database with CVSS v3.1 severity scores.
- **OWASP IoT Top 10 Security Auditor:** Non-destructive auditing for legacy cleartext protocols (Telnet, HTTP, FTP, unencrypted MQTT) and verification of common factory default credentials.
- **Explainable 0–100 Risk Score:** An academic risk index scoring each endpoint based on CVSS metrics and protocol exposure.
- **Reporting Engine:** Automated generation of executive HTML audit reports and structured JSON logs in `reports/`.

---

## 📁 2. Project Directory Structure

```text
iot-vuln-scanner/
├── backend/
│   ├── __init__.py
│   └── main.py              # FastAPI REST API (discovery, scan, CVE, audit, demo, reports)
├── frontend/
│   ├── __init__.py
│   ├── app.py               # Flask Web Application & controller
│   ├── templates/
│   │   └── index.html       # Cyber-security dashboard UI
│   └── static/
│       ├── css/style.css    # Dark cyber theme styling
│       └── js/main.js       # Live progress, card rendering & report exports
├── scanner/
│   ├── __init__.py
│   ├── discovery.py         # Layer 2 ARP sweep + IEEE OUI vendor lookup
│   ├── port_scan.py         # Async Nmap wrapper + Pure Python Async Socket fallback
│   ├── cve_lookup.py        # NIST NVD API 2.0 client + Curated offline CVE database
│   └── auditor.py           # Protocol checks, default creds audit & 0-100 risk scoring
├── data/
│   └── oui.csv              # MAC vendor prefix database (Raspberry Pi, Dahua, Espressif, etc.)
├── reports/                 # Output folder storing timestamped JSON & HTML audit reports
│   └── .gitkeep
├── run.py                   # Master CLI runner (backend, frontend, scan, demo)
├── requirements.txt         # Project dependencies (FastAPI, Uvicorn, Requests, Flask)
└── README.md                # Comprehensive documentation & IS Course Presentation Guide
```

---

## 🧠 3. Information Security (IS) Theoretical Foundations

This project bridges theoretical networking and security principles taught in course IS with hands-on defensive engineering:

### A. Data Link Layer (L2) vs. Network Layer (L3)
- **Problem:** IP addresses on a LAN are dynamic (assigned via DHCP) and can be reassigned.
- **Solution:** Physical Network Interface Cards (NICs) carry a 48-bit **MAC (Media Access Control)** address. The **Address Resolution Protocol (ARP)** maps IP $\rightarrow$ MAC.
- **OUI Fingerprinting:** The first 3 octets (24 bits) represent the IEEE Organizationally Unique Identifier. By inspecting the MAC prefix, we identify the exact vendor (e.g., `B8:27:EB` $\rightarrow$ Raspberry Pi) even if the device has no hostname.

### B. Attack Surface & Port Enumeration
- Every exposed TCP port represents a potential entry point into the device.
- Standard IoT ports scanned:
  - **Port 23 (Telnet):** Insecure, unencrypted remote terminal (prime target for the Mirai botnet).
  - **Port 80 (HTTP):** Embedded web portals, often lacking HTTPS encryption.
  - **Port 554 (RTSP):** Real-Time Streaming Protocol for IP video surveillance.
  - **Port 1883 (MQTT):** Machine-to-machine IoT telemetry.
  - **Port 5000 / 1900 (UPnP):** Universal Plug-and-Play (frequently allows unauthorized firewall hole-punching).

### C. Banner Grabbing & Service Versioning
- Connecting to an open socket and sending protocol headers (`HEAD / HTTP/1.0` or `OPTIONS rtsp://...`) prompts the server to reply with its identity (e.g., `Server: lighttpd/1.4.35` or `SSH-2.0-OpenSSH_7.4p1`).
- The version string is the prerequisite for matching known vulnerabilities.

### D. Vulnerability Mapping (CVE & CVSS v3.1)
- **CVE (Common Vulnerabilities and Exposures):** Standardized identifiers (e.g., `CVE-2021-36260`).
- **CVSS (Common Vulnerability Scoring System):**
  - **CRITICAL (9.0 – 10.0):** Unauthenticated Remote Code Execution (RCE) or Authentication Bypass.
  - **HIGH (7.0 – 8.9):** Privilege escalation or local code execution.
  - **MEDIUM (4.0 – 6.9):** Denial of Service (DoS) or information disclosure.
  - **LOW (0.1 – 3.9):** Minor reconnaissance or configuration leakage.

### E. OWASP IoT Top 10 Compliance
1. **I1: Weak, Guessable, or Hardcoded Passwords:** The scanner audits for factory default credentials (`admin:admin`, `admin:12345`, `root:root`).
2. **I2: Insecure Network Services:** Flags unencrypted Telnet and legacy FTP.
3. **I3: Insecure Ecosystem Interfaces:** Detects unauthenticated RTSP camera streams.
4. **I7: Insecure Data Transfer:** Flags unencrypted HTTP web management and cleartext MQTT.

---

## ⚙️ 4. Installation & Quickstart

### Step 1: Activate the Project Virtual Environment (`venv`)
A virtual environment has already been created and configured in the project root:

**PowerShell:**
```powershell
.\venv\Scripts\Activate.ps1
```

**Command Prompt (cmd):**
```cmd
.\venv\Scripts\activate.bat
```

*(Optional) If you ever need to reinstall dependencies into the venv:*
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 2: Run the Application
You can run any part of the project using the unified `run.py` launcher:

#### Option A: Launch Interactive Flask Dashboard (Recommended)
```powershell
python run.py frontend
# Or directly with the venv python:
.\venv\Scripts\python.exe run.py frontend
```
*Opens `http://localhost:5000` in your browser with interactive cards, real-time scanning progress, and one-click report exports.*

#### Option B: Launch FastAPI Backend Server
```powershell
python run.py backend
# Or directly with the venv python:
.\venv\Scripts\python.exe run.py backend
```
*Runs FastAPI on `http://127.0.0.1:8000`. Interactive Swagger API docs are available at `http://127.0.0.1:8000/docs`.*

#### Option C: Run a Direct Terminal Scan
```powershell
python run.py scan
# Or directly with the venv python:
.\venv\Scripts\python.exe run.py scan
```
*Performs an instant ARP sweep, port scan, and security audit directly in your terminal.*

#### Option D: Run Demo Lab Mode
```powershell
python run.py demo
# Or directly with the venv python:
.\venv\Scripts\python.exe run.py demo
```
*Generates a simulated multi-device IoT network scan and produces an executive HTML report in `reports/`.*

---

## 🖥️ 5. Walkthrough of Scanner Modules (Simple Logic)

Each module is written in clean, readable Python with no obscure dependencies:

### 1. `scanner/discovery.py` (ARP Sweep + OUI Lookup)
```python
# 1. Probe the subnet to populate the operating system's ARP table
sweep_subnet("192.168.1")

# 2. Read 'arp -a' from the OS to get IP & MAC addresses
devices = parse_arp_table()

# 3. Match the first 6 hex characters of the MAC address to oui.csv
vendor_info = lookup_mac_vendor("b8:27:eb:11:22:33", oui_db)
# Result: Vendor = 'Raspberry Pi Foundation', Class = 'Single Board Computer'
```

### 2. `scanner/port_scan.py` (Async Port Scanning & Banners)
```python
# Checks if Nmap is installed; if not, uses native asyncio sockets
if check_nmap_installed():
    results = await scan_with_nmap(ip, ports)
else:
    results = await scan_ports_async(ip, ports)

# Grabs service version from the banner (e.g. "Server: lighttpd/1.4.35")
```

### 3. `scanner/cve_lookup.py` (NVD API Client & Knowledge Base)
```python
# 1. Check local offline database for known high-impact IoT CVEs
cves = query_offline_cves("Hikvision")

# 2. If online and needed, query NIST NVD REST API 2.0
online_cves = query_nvd_api("lighttpd 1.4")
```

### 4. `scanner/auditor.py` (Security Audit & 0–100 Risk Score)
```python
# 1. Checks if Telnet, cleartext HTTP, or unencrypted MQTT are exposed
issues = audit_insecure_protocols(open_ports)

# 2. Tests common default credentials safely
cred_issues = audit_default_credentials(ip, open_ports)

# 3. Computes 0-100 composite risk score
risk = calculate_device_risk_score(open_ports, cves, issues)
```

---

## 📊 6. Risk Scoring Formula

The scanner calculates a transparent, normalized risk index from $0$ to $100$:

$$\text{Risk Score} = \min\left(100, \, \text{Score}_{\text{ports}} + \text{Score}_{\text{credentials}} + \sum \text{Score}_{\text{CVE}}\right)$$

- **Cleartext Telnet Exposed:** $+25$
- **Unencrypted HTTP (No HTTPS):** $+10$
- **Unencrypted MQTT Broker:** $+10$
- **Confirmed Factory Default Credentials:** $+35$ (Critical vulnerability)
- **Unauthenticated Video Stream (RTSP):** $+20$
- **Per Critical CVE (CVSS $\ge 9.0$):** $+30$
- **Per High CVE (CVSS $7.0 - 8.9$):** $+20$

| Score Range | Severity | Action Required |
| :---: | :---: | :--- |
| **$76 - 100$** | **CRITICAL** | Immediate network disconnection or firmware update |
| **$56 - 75$** | **HIGH** | Disable cleartext protocols, rotate credentials |
| **$26 - 55$** | **MEDIUM** | Migrate to encrypted transport (HTTPS/TLS) |
| **$0 - 25$** | **LOW** | Complies with baseline security hardening |

---

## 🎓 7. Information Security (IS) Viva / Exam Defense Guide

Here are standard questions examiners ask and how to answer them using this project:

### Q1: Why did you use ARP discovery instead of a simple ICMP ping sweep?
> **Answer:** Many modern IoT devices and firewalls silently drop ICMP Echo requests (ping) to prevent reconnaissance. However, devices on an Ethernet/Wi-Fi local network **must** respond to Layer 2 ARP requests to communicate at the link layer. Querying the ARP cache is stealthier, faster, and guaranteed to discover active local hosts.

### Q2: What is the risk of cleartext Telnet in IoT devices?
> **Answer:** Telnet (Port 23) transmits commands, usernames, and passwords across the network without encryption. An attacker on the same Wi-Fi network can passively capture credentials using packet sniffers like Wireshark. Telnet is the primary vector exploited by the Mirai botnet to enslave IoT devices into DDoS swarms.

### Q3: Why is an offline CVE database included alongside the NVD API?
> **Answer:** The NIST NVD 2.0 API enforces strict rate limits (5 requests per 30 seconds for unauthenticated clients) and can be blocked by institutional or classroom firewalls. The hybrid architecture guarantees deterministic, instant results during grading and offline demonstrations.

### Q4: How should a network administrator remediate the findings?
> **Answer:**
> 1. **Network Segmentation:** Place IoT devices into an isolated VLAN separated from personal computers and corporate servers.
> 2. **Disable Insecure Services:** Turn off Telnet, FTP, and UPnP; replace with SSH and SFTP.
> 3. **Credential Rotation:** Mandate changing default factory passwords on initial setup.
> 4. **Firmware Patching:** Regularly update firmware to address known CVEs.

---

## 📄 8. License & Academic Integrity
Developed for academic assessment in **Information Security (IS)**. The scanner performs safe, non-destructive evaluations intended solely for network defense, asset inventory, and vulnerability mitigation.
