"""
==============================================================================
MODULE: backend/main.py
PURPOSE: FastAPI REST API for the IoT Vulnerability Scanner.
CONCEPTS COVERED (Course: Information Security):
  1. Service-Oriented Security Architecture:
     - Separating backend scanning logic from frontend presentation.
     - Standard RESTful endpoints for integration into SIEM / SecOps dashboards.
  2. End-to-End Orchestration:
     - Asset Discovery -> Port Scan -> CVE Correlation -> Security Audit -> Report.
  3. Executive & Technical Reporting:
     - Automated generation of structured JSON logs and audit-ready HTML reports.
==============================================================================
"""

import os
import json
import time
from datetime import datetime
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Import scanning engine modules
from scanner.discovery import (
    discover_devices,
    get_local_ip,
    get_default_subnet,
    lookup_mac_vendor,
    load_oui_database
)
from scanner.port_scan import scan_device_ports, COMMON_IOT_PORTS, check_nmap_installed
from scanner.cve_lookup import lookup_cves_for_service
from scanner.auditor import run_full_security_audit

# Directory paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Initialize FastAPI application
app = FastAPI(
    title="IoT Vulnerability Scanner API",
    description="Defensive Information Security Scanner for IoT Networks: ARP/OUI Asset Discovery, Banner Grabbing, CVE Lookup & OWASP Security Auditing",
    version="1.0.0"
)

# Enable CORS for flexible frontend communication (Streamlit, React, or browser clients)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# Pydantic Request & Response Data Models
# ============================================================================

class DiscoverRequest(BaseModel):
    subnet: Optional[str] = None
    perform_sweep: bool = True

class PortScanRequest(BaseModel):
    ip: str
    ports: Optional[List[int]] = None
    use_nmap: bool = True

class CVELookupRequest(BaseModel):
    service: str
    banner: Optional[str] = ""
    version: Optional[str] = ""

class AuditRequest(BaseModel):
    ip: str
    open_ports: List[Dict[str, Any]]
    cves: List[Dict[str, Any]]

class SingleDeviceScanRequest(BaseModel):
    ip: str
    mac: Optional[str] = "UNKNOWN"
    vendor: Optional[str] = "Generic IoT Device"
    device_class: Optional[str] = "IoT Endpoint"
    ports: Optional[List[int]] = None
    use_nmap: bool = True

class SaveReportRequest(BaseModel):
    scan_title: Optional[str] = "IoT Vulnerability Assessment"
    target_network: str
    devices: List[Dict[str, Any]]


# ============================================================================
# Helper Functions: Report Generation (HTML & JSON)
# ============================================================================

def generate_html_report(report_data: Dict[str, Any]) -> str:
    """
    Generates a standalone, professional HTML security assessment report
    complete with executive summary, risk metrics, and remediation guide.
    """
    timestamp = report_data.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    devices = report_data.get("devices", [])
    total_devices = len(devices)
    total_vulns = sum(len(d.get("cves", [])) for d in devices)
    critical_count = sum(1 for d in devices if d.get("risk_level") == "CRITICAL")
    high_count = sum(1 for d in devices if d.get("risk_level") == "HIGH")

    devices_html = ""
    for d in devices:
        risk_color = d.get("risk_color", "#888")
        ports_badges = "".join([f"<span class='badge port-badge'>{p['port']}/{p['service']}</span>" for p in d.get("ports", [])]) or "<span class='text-muted'>None detected</span>"

        cves_rows = ""
        for cve in d.get("cves", []):
            sev_class = "badge-danger" if cve["severity"] == "CRITICAL" else ("badge-warning" if cve["severity"] == "HIGH" else "badge-info")
            cves_rows += f"""
            <tr>
                <td><strong>{cve.get('cve_id')}</strong></td>
                <td><span class='badge {sev_class}'>{cve.get('severity')} ({cve.get('cvss_score')})</span></td>
                <td>{cve.get('description')}</td>
                <td><em>{cve.get('remediation')}</em></td>
            </tr>
            """

        findings_rows = ""
        for f in d.get("findings", []):
            findings_rows += f"""
            <li class="finding-item">
                <strong class="text-danger">[{f.get('severity')}] {f.get('title')}</strong><br>
                <span>{f.get('description')}</span><br>
                <span class="text-success"><strong>Remediation:</strong> {f.get('remediation')}</span>
            </li>
            """

        devices_html += f"""
        <div class="card device-card mb-4">
            <div class="card-header d-flex justify-content-between align-items-center">
                <div>
                    <h5 class="mb-0"><strong>{d.get('vendor')}</strong> ({d.get('device_class')})</h5>
                    <small class="text-muted">IP: <code>{d.get('ip')}</code> | MAC: <code>{d.get('mac')}</code></small>
                </div>
                <div>
                    <span class="badge risk-pill" style="background-color: {risk_color};">
                        Risk Score: {d.get('risk_score', 0)} / 100 ({d.get('risk_level', 'LOW')})
                    </span>
                </div>
            </div>
            <div class="card-body">
                <p><strong>Open Ports:</strong> {ports_badges}</p>

                {f"<h6>Security Audit Findings:</h6><ul>{findings_rows}</ul>" if findings_rows else "<p class='text-success'>No critical configuration misconfigurations identified.</p>"}

                {f"<h6>Identified CVE Vulnerabilities:</h6><table class='table table-sm'><thead><tr><th>CVE</th><th>Severity</th><th>Description</th><th>Remediation</th></tr></thead><tbody>{cves_rows}</tbody></table>" if cves_rows else "<p class='text-muted'>No direct CVE vulnerabilities matched for running service banners.</p>"}
            </div>
        </div>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>IoT Security Assessment Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #f8fafc; padding: 30px; margin: 0; }}
        .container {{ max-width: 1100px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 35px; border: 1px solid #334155; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        h1, h2, h3, h5, h6 {{ color: #f1f5f9; }}
        .badge {{ padding: 5px 10px; border-radius: 6px; font-size: 0.82rem; font-weight: 600; display: inline-block; margin: 2px; }}
        .port-badge {{ background: #3b82f6; color: white; }}
        .badge-danger {{ background: #ef4444; color: white; }}
        .badge-warning {{ background: #f59e0b; color: white; }}
        .badge-info {{ background: #06b6d4; color: white; }}
        .risk-pill {{ font-size: 1rem; padding: 8px 16px; border-radius: 20px; color: white; font-weight: bold; }}
        .summary-box {{ display: flex; gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ flex: 1; background: #0f172a; padding: 20px; border-radius: 8px; border: 1px solid #334155; text-align: center; }}
        .stat-val {{ font-size: 2.2rem; font-weight: bold; color: #38bdf8; }}
        .card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; margin-bottom: 25px; }}
        .card-header {{ padding: 15px 20px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; background: #162032; }}
        .card-body {{ padding: 20px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.9rem; }}
        th, td {{ padding: 10px; border: 1px solid #334155; text-align: left; }}
        th {{ background: #1e293b; color: #94a3b8; }}
        code {{ background: #334155; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
        .text-danger {{ color: #f87171; }}
        .text-warning {{ color: #fbbf24; }}
        .text-success {{ color: #4ade80; }}
        .text-muted {{ color: #94a3b8; }}
        .finding-item {{ margin-bottom: 12px; line-height: 1.5; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>IoT Vulnerability Assessment Report</h1>
        <p class="text-muted">Target Subnet: <code>{report_data.get('target_network', 'Local Network')}</code> | Generated on: {timestamp} | Course: Information Security</p>
        <hr style="border: 0; border-top: 1px solid #334155; margin: 25px 0;">

        <h3>Executive Security Summary</h3>
        <div class="summary-box">
            <div class="stat-card">
                <div class="stat-val">{total_devices}</div>
                <div class="text-muted">Scanned Devices</div>
            </div>
            <div class="stat-card">
                <div class="stat-val" style="color: #f87171;">{critical_count}</div>
                <div class="text-muted">Critical Assets</div>
            </div>
            <div class="stat-card">
                <div class="stat-val" style="color: #fbbf24;">{high_count}</div>
                <div class="text-muted">High Risk Assets</div>
            </div>
            <div class="stat-card">
                <div class="stat-val">{total_vulns}</div>
                <div class="text-muted">Identified CVEs</div>
            </div>
        </div>

        <h3>Device Analysis & Vulnerability Findings</h3>
        {devices_html}

        <hr style="border: 0; border-top: 1px solid #334155; margin: 30px 0;">
        <h3>Course Information Security Hardening Principles</h3>
        <ol class="text-muted">
            <li><strong>Network Segmentation:</strong> Isolate all IoT devices (cameras, sensors, smart plugs) into a dedicated VLAN separated from primary workstations.</li>
            <li><strong>Credential Hardening:</strong> Mandate immediate change of default passwords. Enforce 16+ character passphrases and disable legacy Telnet/FTP.</li>
            <li><strong>Encrypted Transport:</strong> Enforce TLS encryption for web management (HTTPS) and telemetry protocols (MQTT over TLS port 8883).</li>
            <li><strong>Firmware Maintenance:</strong> Continuously monitor vendor security bulletins and patch known CVE vulnerabilities to prevent automated botnet recruitment.</li>
        </ol>
    </div>
</body>
</html>
"""
    return html_content


# ============================================================================
# API Endpoints
# ============================================================================

@app.get("/")
def read_root():
    """
    Health check and status endpoint.
    """
    return {
        "status": "online",
        "service": "IoT Vulnerability Scanner API",
        "nmap_installed": check_nmap_installed(),
        "local_ip": get_local_ip(),
        "default_subnet": get_default_subnet(),
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/network/info")
def get_network_info():
    """
    Returns local host IP, subnet, and default gateway details.
    """
    local_ip = get_local_ip()
    subnet = get_default_subnet()
    return {
        "local_ip": local_ip,
        "default_subnet": subnet,
        "nmap_available": check_nmap_installed(),
        "common_ports_count": len(COMMON_IOT_PORTS)
    }


@app.post("/api/scan/discover")
def api_discover(request: DiscoverRequest):
    """
    Performs ARP sweep and IEEE OUI vendor lookup.
    Discovers live devices on the local subnet.
    """
    devices = discover_devices(
        subnet=request.subnet,
        perform_sweep=request.perform_sweep
    )
    return {
        "subnet": request.subnet or get_default_subnet(),
        "device_count": len(devices),
        "devices": devices
    }


@app.post("/api/scan/ports")
async def api_port_scan(request: PortScanRequest):
    """
    Scans a single device for open ports and extracts service banners.
    """
    open_ports = await scan_device_ports(
        ip=request.ip,
        ports=request.ports,
        use_nmap=request.use_nmap
    )
    return {
        "ip": request.ip,
        "open_ports_count": len(open_ports),
        "open_ports": open_ports
    }


@app.post("/api/scan/cves")
def api_cve_lookup(request: CVELookupRequest):
    """
    Correlates a service name/banner with known CVEs from NVD API and offline database.
    """
    cves = lookup_cves_for_service(
        service_name=request.service,
        banner=request.banner or "",
        version=request.version or ""
    )
    return {
        "query": f"{request.service} {request.version}",
        "cve_count": len(cves),
        "cves": cves
    }


@app.post("/api/scan/audit")
def api_security_audit(request: AuditRequest):
    """
    Runs security misconfiguration audits, checks default credentials,
    and calculates overall risk score.
    """
    audit_results = run_full_security_audit(
        ip=request.ip,
        open_ports=request.open_ports,
        cves=request.cves
    )
    return audit_results


@app.post("/api/scan/device")
async def api_scan_single_device(request: SingleDeviceScanRequest):
    """
    Full automated vulnerability scan for a single target device:
    1. Scan open ports & grab banners
    2. Correlate services with CVEs
    3. Run security audits & default credential checks
    4. Compute composite risk score
    """
    # Step 1: Port Scan
    open_ports = await scan_device_ports(
        ip=request.ip,
        ports=request.ports,
        use_nmap=request.use_nmap
    )

    # Step 2: CVE Lookup for each discovered port
    all_cves = []
    seen_cve_ids = set()
    for p in open_ports:
        matched = lookup_cves_for_service(
            service_name=p["service"],
            banner=p["banner"],
            version=p["version"]
        )
        for cve in matched:
            if cve["cve_id"] not in seen_cve_ids:
                seen_cve_ids.add(cve["cve_id"])
                all_cves.append(cve)

    # Step 3: Security Auditing & Risk Calculation
    audit_results = run_full_security_audit(
        ip=request.ip,
        open_ports=open_ports,
        cves=all_cves
    )

    return {
        "ip": request.ip,
        "mac": request.mac,
        "vendor": request.vendor,
        "device_class": request.device_class,
        "ports": open_ports,
        "cves": all_cves,
        "findings": audit_results["findings"],
        "risk_score": audit_results["risk_score"],
        "risk_level": audit_results["risk_level"],
        "risk_color": audit_results["risk_color"],
        "risk_factors": audit_results["risk_factors"]
    }


@app.post("/api/scan/full-network")
async def api_full_network_scan(request: DiscoverRequest):
    """
    Complete end-to-end automated assessment:
    Discovers all devices on subnet, scans every device, calculates risk, and returns full results.
    """
    devices = discover_devices(subnet=request.subnet, perform_sweep=request.perform_sweep)
    evaluated_devices = []

    for dev in devices:
        ip = dev["ip"]
        # Skip broadcast or loopback if needed
        open_ports = await scan_device_ports(ip=ip)

        all_cves = []
        seen_cve_ids = set()
        for p in open_ports:
            matched = lookup_cves_for_service(
                service_name=p["service"],
                banner=p["banner"],
                version=p["version"]
            )
            for cve in matched:
                if cve["cve_id"] not in seen_cve_ids:
                    seen_cve_ids.add(cve["cve_id"])
                    all_cves.append(cve)

        audit_results = run_full_security_audit(
            ip=ip,
            open_ports=open_ports,
            cves=all_cves
        )

        evaluated_devices.append({
            "ip": ip,
            "mac": dev["mac"],
            "vendor": dev["vendor"],
            "device_class": dev["device_class"],
            "is_gateway": dev.get("is_gateway", False),
            "is_self": dev.get("is_self", False),
            "ports": open_ports,
            "cves": all_cves,
            "findings": audit_results["findings"],
            "risk_score": audit_results["risk_score"],
            "risk_level": audit_results["risk_level"],
            "risk_color": audit_results["risk_color"],
            "risk_factors": audit_results["risk_factors"]
        })

    return {
        "timestamp": datetime.now().isoformat(),
        "subnet": request.subnet or get_default_subnet(),
        "total_devices": len(evaluated_devices),
        "devices": evaluated_devices
    }


@app.post("/api/scan/demo")
def api_demo_network():
    """
    Generates a realistic simulated multi-device IoT network dataset.
    Essential for course demonstrations, viva, or grading when physical IoT devices
    are not connected to the local test machine.
    """
    demo_devices = [
        {
            "ip": "192.168.10.1",
            "mac": "4C:D0:CB:97:22:54",
            "vendor": "TP-Link Technologies",
            "device_class": "Router / Gateway",
            "is_gateway": True,
            "is_self": False,
            "ports": [
                {"port": 53, "state": "open", "protocol": "tcp", "service": "domain", "banner": "dnsmasq 2.80", "version": "dnsmasq 2.80"},
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "RomPager/4.07 (Router Web Admin)", "version": "RomPager 4.07"},
                {"port": 1900, "state": "open", "protocol": "tcp", "service": "upnp", "banner": "MiniUPnPd 2.1", "version": "MiniUPnPd"}
            ],
            "cves": [
                {
                    "cve_id": "CVE-2014-9222",
                    "cvss_score": 9.8,
                    "severity": "CRITICAL",
                    "description": "Misfortune Cookie: Memory corruption vulnerability in Allegro RomPager web server. Allows remote attackers to gain administrator rights over residential routers.",
                    "remediation": "Update router firmware to replace vulnerable RomPager stack; disable WAN management.",
                    "source": "Offline Curated IoT Knowledge Base"
                },
                {
                    "cve_id": "CVE-2019-12109",
                    "cvss_score": 8.8,
                    "severity": "HIGH",
                    "description": "Stack buffer overflow in MiniUPnPd when parsing SOAP HTTP requests, permitting remote denial of service or arbitrary code execution.",
                    "remediation": "Disable UPnP service on router.",
                    "source": "Offline Curated IoT Knowledge Base"
                }
            ],
            "findings": [
                {
                    "category": "Insecure Transport (OWASP I7)",
                    "severity": "MEDIUM",
                    "title": "Cleartext HTTP Web Management (No HTTPS)",
                    "description": "The router web interface operates over unencrypted HTTP. Web login passwords and session cookies are vulnerable to sniffing.",
                    "remediation": "Enable HTTPS with TLS 1.3 encryption and redirect all HTTP traffic to HTTPS."
                },
                {
                    "category": "Insecure Interface (OWASP I3)",
                    "severity": "LOW",
                    "title": "UPnP / Control Endpoint Exposed",
                    "description": "Universal Plug and Play (UPnP) can allow rogue devices to automatically open port forwarding rules without authentication.",
                    "remediation": "Disable UPnP service unless explicitly required by home automation."
                }
            ],
            "risk_score": 85,
            "risk_level": "CRITICAL",
            "risk_color": "#ff4b4b",
            "risk_factors": ["Unencrypted HTTP web management (+10)", "Critical CVE CVE-2014-9222 (CVSS 9.8) (+30)", "High CVE CVE-2019-12109 (CVSS 8.8) (+20)"]
        },
        {
            "ip": "192.168.10.45",
            "mac": "BC:54:51:88:A1:02",
            "vendor": "Hangzhou Hikvision Digital Technology",
            "device_class": "IP Security Camera / DVR",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "Hikvision Web Server", "version": "Hikvision Camera Web"},
                {"port": 554, "state": "open", "protocol": "tcp", "service": "rtsp", "banner": "RTSP/1.0 Streaming Server", "version": "RTSP Server"},
                {"port": 8000, "state": "open", "protocol": "tcp", "service": "http-alt", "banner": "Hikvision Device Management API", "version": "Hikvision DVR"}
            ],
            "cves": [
                {
                    "cve_id": "CVE-2021-36260",
                    "cvss_score": 9.8,
                    "severity": "CRITICAL",
                    "description": "Critical command injection vulnerability in Hikvision web server. Allows unauthenticated remote attackers to execute arbitrary code with root privileges.",
                    "remediation": "Upgrade Hikvision camera firmware immediately to the latest patched release from the official vendor portal.",
                    "source": "Offline Curated IoT Knowledge Base"
                },
                {
                    "cve_id": "CVE-2017-7921",
                    "cvss_score": 9.8,
                    "severity": "CRITICAL",
                    "description": "Improper authentication vulnerability in Hikvision IP cameras. Allows remote attackers to bypass authentication and retrieve camera snapshots or configurations.",
                    "remediation": "Update camera firmware and place IP cameras on an isolated surveillance VLAN.",
                    "source": "Offline Curated IoT Knowledge Base"
                }
            ],
            "findings": [
                {
                    "category": "Default Credentials (OWASP I1)",
                    "severity": "CRITICAL",
                    "title": "Factory Default Credentials Verified on HTTP (admin:12345)",
                    "description": "The device web management interface accepted factory default credentials: Username 'admin', Password '12345'. This is the exact attack vector exploited by Mirai-style IoT botnets.",
                    "remediation": "Log in immediately and change the default administrative password to a strong, unique passphrase."
                },
                {
                    "category": "Unauthenticated Video Stream (OWASP I3)",
                    "severity": "HIGH",
                    "title": "Unauthenticated RTSP Camera Stream Exposed (Port 554)",
                    "description": "The RTSP surveillance stream is streaming live video without authentication. Any local user can watch live security camera footage.",
                    "remediation": "Enable RTSP Digest Authentication in the camera settings."
                }
            ],
            "risk_score": 98,
            "risk_level": "CRITICAL",
            "risk_color": "#ff4b4b",
            "risk_factors": ["Confirmed default administrative credentials (+35)", "Critical CVE CVE-2021-36260 (CVSS 9.8) (+30)", "Critical CVE CVE-2017-7921 (CVSS 9.8) (+30)"]
        },
        {
            "ip": "192.168.10.72",
            "mac": "B8:27:EB:43:91:DC",
            "vendor": "Raspberry Pi Foundation",
            "device_class": "Single Board Computer",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 22, "state": "open", "protocol": "tcp", "service": "ssh", "banner": "SSH-2.0-OpenSSH_7.4p1 Raspbian", "version": "OpenSSH 7.4p1"},
                {"port": 23, "state": "open", "protocol": "tcp", "service": "telnet", "banner": "BusyBox v1.27.2 telnetd", "version": "BusyBox telnetd"}
            ],
            "cves": [
                {
                    "cve_id": "CVE-2021-42374",
                    "cvss_score": 8.1,
                    "severity": "HIGH",
                    "description": "Out-of-bounds read vulnerability in BusyBox ash shell when handling command evaluation, leading to denial of service or code execution.",
                    "remediation": "Disable legacy Telnet. Migrate remote access to SSH with key-based authentication.",
                    "source": "Offline Curated IoT Knowledge Base"
                },
                {
                    "cve_id": "CVE-2020-15778",
                    "cvss_score": 7.8,
                    "severity": "HIGH",
                    "description": "Command injection vulnerability in OpenSSH scp utility via backtick shell interpolation.",
                    "remediation": "Switch from scp to sftp or rsync, or upgrade to OpenSSH 8.8+.",
                    "source": "Offline Curated IoT Knowledge Base"
                }
            ],
            "findings": [
                {
                    "category": "Insecure Protocol (OWASP I2)",
                    "severity": "HIGH",
                    "title": "Unencrypted Telnet Service Exposed (Port 23)",
                    "description": "Telnet transmits all keystrokes, commands, and passwords in cleartext. Anyone with network access can sniff credentials or hijack the session.",
                    "remediation": "Disable the Telnet daemon immediately. Migrate remote administrative access to SSH with key-based authentication."
                }
            ],
            "risk_score": 75,
            "risk_level": "HIGH",
            "risk_color": "#ffa500",
            "risk_factors": ["Exposed cleartext Telnet service (+25)", "High CVE CVE-2021-42374 (CVSS 8.1) (+20)", "High CVE CVE-2020-15778 (CVSS 7.8) (+20)"]
        },
        {
            "ip": "192.168.10.110",
            "mac": "24:0A:C4:12:89:FE",
            "vendor": "Espressif Inc. (ESP8266/ESP32)",
            "device_class": "IoT Microcontroller / Smart Sensor",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "ESP32 AsyncWebServer", "version": "ESP32 Web Server"},
                {"port": 1883, "state": "open", "protocol": "tcp", "service": "mqtt", "banner": "Mosquitto MQTT 3.1.1 Broker", "version": "Mosquitto"}
            ],
            "cves": [
                {
                    "cve_id": "CVE-2021-34434",
                    "cvss_score": 7.5,
                    "severity": "HIGH",
                    "description": "Denial of service flaw in Eclipse Mosquitto when processing malformed MQTT CONNACK packets.",
                    "remediation": "Upgrade Mosquitto broker to 2.0.12 or newer. Enforce TLS and client certificate authentication.",
                    "source": "Offline Curated IoT Knowledge Base"
                }
            ],
            "findings": [
                {
                    "category": "Insecure IoT Protocol (OWASP I7)",
                    "severity": "MEDIUM",
                    "title": "Unencrypted MQTT Telemetry Broker (Port 1883)",
                    "description": "MQTT data packets are transmitted without TLS encryption, allowing eavesdropping on telemetry data or sensor spoofing.",
                    "remediation": "Migrate MQTT broker to secure port 8883 (MQTTS) with TLS certificate verification."
                }
            ],
            "risk_score": 45,
            "risk_level": "MEDIUM",
            "risk_color": "#f0ad4e",
            "risk_factors": ["Exposed cleartext MQTT broker (+10)", "Unencrypted HTTP web management (+10)", "High CVE CVE-2021-34434 (CVSS 7.5) (+20)"]
        },
        {
            "ip": "192.168.10.150",
            "mac": "00:17:88:45:67:89",
            "vendor": "Philips Lighting (Signify Hue)",
            "device_class": "Smart Lighting Gateway",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "Hue Bridge API", "version": "Hue Bridge"},
                {"port": 443, "state": "open", "protocol": "tcp", "service": "https", "banner": "Hue Bridge TLS", "version": "TLS 1.3"}
            ],
            "cves": [],
            "findings": [],
            "risk_score": 15,
            "risk_level": "LOW",
            "risk_color": "#00c853",
            "risk_factors": ["Standard HTTPS management interface"]
        }
    ]

    return {
        "timestamp": datetime.now().isoformat(),
        "subnet": "192.168.10.0/24 (Demonstration IoT Network)",
        "total_devices": len(demo_devices),
        "devices": demo_devices
    }


@app.post("/api/reports/save")
def api_save_report(request: SaveReportRequest):
    """
    Saves a completed scan report as both JSON and standalone HTML files in reports/.
    """
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_filename = f"scan_report_{timestamp_str}.json"
    html_filename = f"scan_report_{timestamp_str}.html"

    json_path = os.path.join(REPORTS_DIR, json_filename)
    html_path = os.path.join(REPORTS_DIR, html_filename)

    report_payload = {
        "scan_title": request.scan_title,
        "target_network": request.target_network,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "devices": request.devices
    }

    # Save JSON Report
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=2)

    # Save HTML Report
    html_content = generate_html_report(report_payload)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return {
        "status": "success",
        "json_report": json_filename,
        "html_report": html_filename,
        "reports_directory": REPORTS_DIR
    }


@app.get("/api/reports")
def api_list_reports():
    """
    Lists all saved scan reports in the reports/ directory.
    """
    files = []
    if os.path.exists(REPORTS_DIR):
        for fname in sorted(os.listdir(REPORTS_DIR), reverse=True):
            if fname.endswith(".json") or fname.endswith(".html"):
                fpath = os.path.join(REPORTS_DIR, fname)
                files.append({
                    "filename": fname,
                    "size_bytes": os.path.getsize(fpath),
                    "created_at": datetime.fromtimestamp(os.path.getctime(fpath)).strftime("%Y-%m-%d %H:%M:%S")
                })
    return {"reports": files}


# Standalone runner for testing backend directly
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
