"""
==============================================================================
MODULE: backend/main.py
PURPOSE: FastAPI REST API for the IoT Vulnerability Scanner (Upgraded Edition).
UPGRADES IMPLEMENTED:
  #1 Network Discovery (Python + Nmap + IEEE OUI)
  #2 Advanced Vulnerability Intelligence (NVD + CISA KEV + EPSS APIs)
  #3 AI Security Analyst (Gemini API + LangChain + Offline Fallback)
  #4 Network Topology Data Builder (Cytoscape.js nodes & edges)
  #5 Automated Security Alerts (n8n Webhooks + Audit Log)
  #6 Security History & Drift Detection (SQLite + FastAPI)
  #7 Security Hardening & Access Control (FastAPI + Pydantic + JWT + RBAC)
==============================================================================
"""

import os
import json
from contextlib import asynccontextmanager
from datetime import datetime
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, HTTPException, Depends, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

# Scanner Modules
from scanner.discovery import (
    discover_devices,
    get_local_ip,
    get_default_subnet,
)
from scanner.port_scan import scan_device_ports, COMMON_IOT_PORTS, check_nmap_installed
from scanner.cve_lookup import lookup_cves_for_service, enrich_cves_with_threat_intel
from scanner.auditor import run_full_security_audit

# Upgraded Backend Services
from backend.database import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_by_id,
    detect_drift_for_scan,
    ensure_demo_baseline,
    get_alert_history,
)
from backend.auth import (
    LoginRequest,
    UserCreateRequest,
    UserPublic,
    TokenResponse,
    seed_default_users,
    authenticate_user,
    create_user,
    create_access_token,
    get_current_user,
    require_admin,
    check_login_rate_limit,
    record_failed_login,
    clear_failed_logins,
    validate_ip_or_cidr,
    JWT_EXPIRE_MINUTES,
)
from backend.ai_analyst import analyze_device_with_ai, analyze_network_with_ai
from backend.alerts import evaluate_and_send_alerts, send_test_alert

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
N8N_WORKFLOW_PATH = os.path.join(BASE_DIR, "n8n", "iot_alert_workflow.json")
os.makedirs(REPORTS_DIR, exist_ok=True)

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    seed_default_users()
    ensure_demo_baseline()
    yield


app = FastAPI(
    title="IoT Vulnerability Scanner & Threat Intelligence API",
    description=(
        "Defensive Information Security Platform: Nmap/ARP Discovery, "
        "NVD + CISA KEV + EPSS Intelligence, LangChain + Gemini AI Analyst, "
        "Cytoscape Topology, n8n Alerting, SQLite History & JWT RBAC."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

# Restrict CORS safely for local dev / Docker web clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


# Security Hardening Middleware (HTTP Security Headers)
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# ============================================================================
# Pydantic Request Models (With Strict Input Validation)
# ============================================================================

class DiscoverRequest(BaseModel):
    subnet: Optional[str] = None
    perform_sweep: bool = True
    use_nmap: bool = True
    n8n_webhook_url: Optional[str] = None
    alert_threshold: int = Field(default=75, ge=0, le=100)

    @field_validator("subnet")
    @classmethod
    def check_subnet(cls, v: Optional[str]) -> Optional[str]:
        if v:
            return validate_ip_or_cidr(v)
        return v


class PortScanRequest(BaseModel):
    ip: str
    ports: Optional[List[int]] = None
    use_nmap: bool = True

    @field_validator("ip")
    @classmethod
    def check_ip(cls, v: str) -> str:
        return validate_ip_or_cidr(v)


class CVELookupRequest(BaseModel):
    service: str = Field(..., min_length=1, max_length=100)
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

    @field_validator("ip")
    @classmethod
    def check_ip(cls, v: str) -> str:
        return validate_ip_or_cidr(v)


class AIAnalyzeDeviceRequest(BaseModel):
    device: Dict[str, Any]
    gemini_api_key: Optional[str] = None


class AIAnalyzeNetworkRequest(BaseModel):
    devices: List[Dict[str, Any]]
    gemini_api_key: Optional[str] = None


class AlertTestRequest(BaseModel):
    webhook_url: Optional[str] = ""


class SaveReportRequest(BaseModel):
    scan_title: Optional[str] = "IoT Vulnerability Assessment"
    target_network: str
    devices: List[Dict[str, Any]]


# ============================================================================
# Helper: Cytoscape.js Network Topology Graph Builder (Upgrade #4)
# ============================================================================

def build_cytoscape_topology(devices: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Converts scanned devices into Cytoscape.js `nodes` and `edges`.
    Connects every IoT endpoint to the Gateway Router so risky nodes
    and actively exploited CISA KEV paths are immediately visible.
    """
    nodes = []
    edges = []

    if not devices:
        return {"nodes": nodes, "edges": edges}

    # Find gateway node or synthesize a virtual LAN router hub
    gateway = next((d for d in devices if d.get("is_gateway")), None)
    gateway_id = gateway["ip"] if gateway else "virtual-gateway"

    if not gateway:
        nodes.append({
            "data": {
                "id": gateway_id,
                "label": "LAN Router / Gateway\n(Network Hub)",
                "ip": "Gateway",
                "vendor": "Local Network Gateway",
                "device_class": "Router / Gateway",
                "risk_score": 0,
                "risk_level": "LOW",
                "color": "#38bdf8",
                "node_type": "gateway",
                "has_kev": False,
            }
        })

    for dev in devices:
        ip = dev.get("ip", "unknown")
        vendor = dev.get("vendor", "IoT Device")
        short_vendor = vendor.split("(")[0].strip()[:20]
        risk_score = int(dev.get("risk_score", 0))
        risk_level = dev.get("risk_level", "LOW")
        has_kev = any(c.get("is_kev") for c in dev.get("cves", []))
        is_gw = bool(dev.get("is_gateway"))
        is_self = bool(dev.get("is_self"))

        node_type = "gateway" if is_gw else ("scanner" if is_self else "iot")
        node_color = dev.get("risk_color", "#22c55e")
        if is_self and risk_score < 26:
            node_color = "#38bdf8"

        kev_badge = " [KEV!]" if has_kev else ""
        nodes.append({
            "data": {
                "id": ip,
                "label": f"{ip}\n{short_vendor}\nRisk: {risk_score}/100{kev_badge}",
                "ip": ip,
                "mac": dev.get("mac", "N/A"),
                "vendor": vendor,
                "device_class": dev.get("device_class", "IoT Device"),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "color": node_color,
                "node_type": node_type,
                "has_kev": has_kev,
                "open_ports_count": len(dev.get("ports", [])),
                "cve_count": len(dev.get("cves", [])),
            }
        })

        if ip != gateway_id:
            edge_color = "#ef4444" if (risk_level == "CRITICAL" or has_kev) else (
                "#f97316" if risk_level == "HIGH" else "#475569"
            )
            edges.append({
                "data": {
                    "id": f"edge-{gateway_id}-{ip}",
                    "source": gateway_id,
                    "target": ip,
                    "risk_level": risk_level,
                    "color": edge_color,
                    "label": "KEV / CRITICAL" if has_kev else (risk_level if risk_level in ("CRITICAL", "HIGH") else ""),
                }
            })

    return {"nodes": nodes, "edges": edges}


# ============================================================================
# Helper: Executive HTML Report Generator
# ============================================================================

def generate_html_report(report_data: Dict[str, Any]) -> str:
    """Generates a standalone HTML security report with KEV & EPSS threat intel."""
    timestamp = report_data.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    devices = report_data.get("devices", [])
    total_devices = len(devices)
    total_vulns = sum(len(d.get("cves", [])) for d in devices)
    critical_count = sum(1 for d in devices if d.get("risk_level") == "CRITICAL")
    high_count = sum(1 for d in devices if d.get("risk_level") == "HIGH")
    kev_total = sum(1 for d in devices for c in d.get("cves", []) if c.get("is_kev"))

    devices_html = ""
    for d in devices:
        risk_color = d.get("risk_color", "#888")
        ports_badges = "".join(
            f"<span class='badge port-badge'>{p['port']}/{p['service']}</span>"
            for p in d.get("ports", [])
        ) or "<span class='text-muted'>None detected</span>"

        cves_rows = ""
        for cve in d.get("cves", []):
            sev_class = "badge-danger" if cve["severity"] == "CRITICAL" else (
                "badge-warning" if cve["severity"] == "HIGH" else "badge-info"
            )
            kev_html = "<span class='badge badge-danger'>CISA KEV!</span>" if cve.get("is_kev") else "<span class='text-muted'>No</span>"
            epss_pct = cve.get("epss_percent", round(float(cve.get("epss_score", 0)) * 100, 1))
            cves_rows += f"""
            <tr>
                <td><strong>{cve.get('cve_id')}</strong></td>
                <td><span class='badge {sev_class}'>{cve.get('severity')} ({cve.get('cvss_score')})</span></td>
                <td>{kev_html}</td>
                <td>{epss_pct}%</td>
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
            <div class="card-header">
                <div>
                    <h5 style="margin:0;"><strong>{d.get('vendor')}</strong> ({d.get('device_class')})</h5>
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
                {f"<h6>Identified CVE Vulnerabilities (NVD + CISA KEV + EPSS):</h6><table><thead><tr><th>CVE</th><th>CVSS</th><th>CISA KEV</th><th>EPSS</th><th>Description</th><th>Remediation</th></tr></thead><tbody>{cves_rows}</tbody></table>" if cves_rows else "<p class='text-muted'>No CVE vulnerabilities matched for running service banners.</p>"}
            </div>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>IoT Security Assessment Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 30px; margin: 0; }}
        .container {{ max-width: 1150px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 35px; border: 1px solid #334155; }}
        .badge {{ padding: 4px 8px; border-radius: 6px; font-size: 0.8rem; font-weight: 600; display: inline-block; margin: 2px; }}
        .port-badge {{ background: #3b82f6; color: white; }}
        .badge-danger {{ background: #ef4444; color: white; }}
        .badge-warning {{ background: #f59e0b; color: white; }}
        .badge-info {{ background: #06b6d4; color: white; }}
        .risk-pill {{ font-size: 0.95rem; padding: 7px 14px; border-radius: 20px; color: white; font-weight: bold; }}
        .summary-box {{ display: flex; gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ flex: 1; background: #0f172a; padding: 18px; border-radius: 8px; border: 1px solid #334155; text-align: center; }}
        .stat-val {{ font-size: 2rem; font-weight: bold; color: #38bdf8; }}
        .card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; margin-bottom: 22px; }}
        .card-header {{ padding: 14px 20px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; background: #162032; }}
        .card-body {{ padding: 20px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.88rem; }}
        th, td {{ padding: 9px; border: 1px solid #334155; text-align: left; }}
        th {{ background: #1e293b; color: #94a3b8; }}
        code {{ background: #334155; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
        .text-danger {{ color: #f87171; }}
        .text-success {{ color: #4ade80; }}
        .text-muted {{ color: #94a3b8; }}
        .finding-item {{ margin-bottom: 10px; line-height: 1.5; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>IoT Vulnerability & Threat Intelligence Report</h1>
        <p class="text-muted">Target Subnet: <code>{report_data.get('target_network', 'Local Network')}</code> | Generated: {timestamp} | Course: Information Security</p>
        <hr style="border: 0; border-top: 1px solid #334155; margin: 22px 0;">

        <div class="summary-box">
            <div class="stat-card"><div class="stat-val">{total_devices}</div><div class="text-muted">Devices</div></div>
            <div class="stat-card"><div class="stat-val" style="color: #f87171;">{critical_count}</div><div class="text-muted">Critical Assets</div></div>
            <div class="stat-card"><div class="stat-val" style="color: #fbbf24;">{high_count}</div><div class="text-muted">High Risk</div></div>
            <div class="stat-card"><div class="stat-val">{total_vulns}</div><div class="text-muted">Matched CVEs</div></div>
            <div class="stat-card"><div class="stat-val" style="color: #ef4444;">{kev_total}</div><div class="text-muted">CISA KEV Exploited</div></div>
        </div>

        {devices_html}
    </div>
</body>
</html>"""


# ============================================================================
# Public Health & Network Info Endpoints
# ============================================================================

@app.get("/")
def read_root():
    """Health check endpoint."""
    return {
        "status": "online",
        "service": "IoT Vulnerability Scanner API",
        "version": "2.0.0",
        "nmap_installed": check_nmap_installed(),
        "local_ip": get_local_ip(),
        "default_subnet": get_default_subnet(),
        "timestamp": datetime.now().isoformat(),
    }


@app.get("/api/network/info")
def get_network_info():
    """Returns host IP, subnet, and scanning engine availability."""
    return {
        "local_ip": get_local_ip(),
        "default_subnet": get_default_subnet(),
        "nmap_available": check_nmap_installed(),
        "common_ports_count": len(COMMON_IOT_PORTS),
    }


# ============================================================================
# Upgrade #7: Authentication & Access Control Endpoints (FastAPI + Pydantic + JWT)
# ============================================================================

@app.post("/api/auth/login", response_model=TokenResponse)
def api_login(req: LoginRequest, request: Request):
    """Authenticates a user and issues a signed JWT Bearer token."""
    client_ip = request.client.host if request.client else "unknown"
    check_login_rate_limit(client_ip)

    user = authenticate_user(req.username, req.password)
    if not user:
        record_failed_login(client_ip)
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password.",
        )

    clear_failed_logins(client_ip)
    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=JWT_EXPIRE_MINUTES,
        user=user,
    )


@app.get("/api/auth/me", response_model=UserPublic)
def api_me(current_user: UserPublic = Depends(get_current_user)):
    """Returns the currently authenticated user profile from JWT."""
    return current_user


@app.post("/api/auth/users", response_model=UserPublic)
def api_create_user(req: UserCreateRequest, admin: UserPublic = Depends(require_admin)):
    """Admin-only endpoint to register a new analyst or admin user."""
    return create_user(req)


# ============================================================================
# Upgrades #1 & #2: Discovery, Port Scanning & Threat Intelligence Endpoints
# ============================================================================

@app.post("/api/scan/discover")
def api_discover(request: DiscoverRequest, admin: UserPublic = Depends(require_admin)):
    """Admin-only: Runs Python ARP + Nmap + OUI host discovery."""
    devices = discover_devices(
        subnet=request.subnet,
        perform_sweep=request.perform_sweep,
        use_nmap=request.use_nmap,
    )
    return {
        "subnet": request.subnet or get_default_subnet(),
        "device_count": len(devices),
        "devices": devices,
    }


@app.post("/api/scan/ports")
async def api_port_scan(request: PortScanRequest, admin: UserPublic = Depends(require_admin)):
    """Admin-only: Scans a target IP for open ports and grabs service banners."""
    open_ports = await scan_device_ports(
        ip=request.ip,
        ports=request.ports,
        use_nmap=request.use_nmap,
    )
    return {
        "ip": request.ip,
        "open_ports_count": len(open_ports),
        "open_ports": open_ports,
    }


@app.post("/api/scan/cves")
def api_cve_lookup(request: CVELookupRequest, user: UserPublic = Depends(get_current_user)):
    """Queries NVD + CISA KEV + EPSS threat intelligence for a service/version."""
    cves = lookup_cves_for_service(
        service_name=request.service,
        banner=request.banner or "",
        version=request.version or "",
    )
    return {
        "query": f"{request.service} {request.version}",
        "cve_count": len(cves),
        "cves": cves,
    }


@app.post("/api/scan/audit")
def api_security_audit(request: AuditRequest, user: UserPublic = Depends(get_current_user)):
    """Runs OWASP IoT Top 10 checks and computes composite risk score."""
    return run_full_security_audit(
        ip=request.ip,
        open_ports=request.open_ports,
        cves=request.cves,
    )


@app.post("/api/scan/device")
async def api_scan_single_device(request: SingleDeviceScanRequest, admin: UserPublic = Depends(require_admin)):
    """Admin-only: Full vulnerability scan for a single device."""
    open_ports = await scan_device_ports(
        ip=request.ip,
        ports=request.ports,
        use_nmap=request.use_nmap,
    )

    all_cves = []
    seen_cve_ids = set()
    for p in open_ports:
        matched = lookup_cves_for_service(
            service_name=p["service"],
            banner=p["banner"],
            version=p["version"],
        )
        for cve in matched:
            if cve["cve_id"] not in seen_cve_ids:
                seen_cve_ids.add(cve["cve_id"])
                all_cves.append(cve)

    all_cves = enrich_cves_with_threat_intel(all_cves)
    audit_results = run_full_security_audit(
        ip=request.ip,
        open_ports=open_ports,
        cves=all_cves,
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
        "has_kev": audit_results["has_kev"],
        "max_epss": audit_results["max_epss"],
        "risk_factors": audit_results["risk_factors"],
    }


@app.post("/api/scan/full-network")
async def api_full_network_scan(request: DiscoverRequest, admin: UserPublic = Depends(require_admin)):
    """
    Admin-only end-to-end network scan:
      1. Discover live devices (Python + Nmap + OUI)
      2. Scan ports & grab banners
      3. Correlate NVD + CISA KEV + EPSS threat intel
      4. Audit OWASP IoT Top 10 & calculate risk score
      5. Save to SQLite Security History & compute drift diff
      6. Build Cytoscape.js network topology
      7. Trigger n8n automated alerts for critical/KEV devices
    """
    target_subnet = request.subnet or get_default_subnet()
    devices = discover_devices(
        subnet=target_subnet,
        perform_sweep=request.perform_sweep,
        use_nmap=request.use_nmap,
    )
    evaluated_devices = []

    for dev in devices:
        ip = dev["ip"]
        open_ports = await scan_device_ports(ip=ip, use_nmap=request.use_nmap)

        all_cves = []
        seen_cve_ids = set()
        for p in open_ports:
            matched = lookup_cves_for_service(
                service_name=p["service"],
                banner=p["banner"],
                version=p["version"],
            )
            for cve in matched:
                if cve["cve_id"] not in seen_cve_ids:
                    seen_cve_ids.add(cve["cve_id"])
                    all_cves.append(cve)

        all_cves = enrich_cves_with_threat_intel(all_cves)
        audit_results = run_full_security_audit(ip=ip, open_ports=open_ports, cves=all_cves)

        evaluated_devices.append({
            "ip": ip,
            "mac": dev["mac"],
            "vendor": dev["vendor"],
            "device_class": dev["device_class"],
            "discovery_method": dev.get("discovery_method", "Python ARP Sweep + OUI"),
            "is_gateway": dev.get("is_gateway", False),
            "is_self": dev.get("is_self", False),
            "ports": open_ports,
            "cves": all_cves,
            "findings": audit_results["findings"],
            "risk_score": audit_results["risk_score"],
            "risk_level": audit_results["risk_level"],
            "risk_color": audit_results["risk_color"],
            "has_kev": audit_results["has_kev"],
            "max_epss": audit_results["max_epss"],
            "risk_factors": audit_results["risk_factors"],
        })

    scan_id = save_scan(
        subnet=target_subnet,
        devices=evaluated_devices,
        mode="live",
        initiated_by=admin.username,
    )
    drift = detect_drift_for_scan(scan_id)
    topology = build_cytoscape_topology(evaluated_devices)
    alerts_triggered = evaluate_and_send_alerts(
        evaluated_devices,
        scan_id=scan_id,
        webhook_url=request.n8n_webhook_url,
        threshold=request.alert_threshold,
    )

    return {
        "scan_id": scan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": target_subnet,
        "total_devices": len(evaluated_devices),
        "devices": evaluated_devices,
        "topology": topology,
        "drift": drift,
        "alerts_triggered": alerts_triggered,
    }


def build_demo_devices() -> List[Dict[str, Any]]:
    """
    Creates the deterministic Offline Demo Lab dataset enriched with
    CISA KEV active exploitation status, EPSS scores, and priority sorting.
    """
    raw_devices = [
        {
            "ip": "192.168.10.1",
            "mac": "4C:D0:CB:97:22:54",
            "vendor": "TP-Link Technologies",
            "device_class": "Router / Gateway",
            "discovery_method": "Offline Demo Lab (Simulated Nmap + ARP/OUI)",
            "is_gateway": True,
            "is_self": False,
            "ports": [
                {"port": 53, "state": "open", "protocol": "tcp", "service": "domain", "banner": "dnsmasq 2.80", "version": "dnsmasq 2.80"},
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "RomPager/4.07 (Router Web Admin)", "version": "RomPager 4.07"},
                {"port": 1900, "state": "open", "protocol": "tcp", "service": "upnp", "banner": "MiniUPnPd 2.1", "version": "MiniUPnPd"},
            ],
            "cves": [
                {
                    "cve_id": "CVE-2014-9222",
                    "cvss_score": 9.8,
                    "epss_score": 0.918,
                    "epss_percent": 91.8,
                    "epss_percentile": 0.988,
                    "is_kev": False,
                    "priority_label": "P2 - HIGH EXPLOIT PROBABILITY",
                    "severity": "CRITICAL",
                    "description": "Misfortune Cookie: Memory corruption vulnerability in Allegro RomPager web server. Allows remote attackers to gain administrator rights over residential routers.",
                    "remediation": "Update router firmware to replace vulnerable RomPager stack; disable WAN management.",
                    "source": "Offline Curated IoT Knowledge Base",
                },
                {
                    "cve_id": "CVE-2019-12109",
                    "cvss_score": 8.8,
                    "epss_score": 0.214,
                    "epss_percent": 21.4,
                    "epss_percentile": 0.875,
                    "is_kev": False,
                    "priority_label": "P3 - ELEVATED RISK",
                    "severity": "HIGH",
                    "description": "Stack buffer overflow in MiniUPnPd when parsing SOAP HTTP requests, permitting remote denial of service or arbitrary code execution.",
                    "remediation": "Disable UPnP service on router.",
                    "source": "Offline Curated IoT Knowledge Base",
                },
            ],
            "findings": [
                {
                    "category": "Insecure Transport (OWASP I7)",
                    "severity": "MEDIUM",
                    "title": "Cleartext HTTP Web Management (No HTTPS)",
                    "description": "The router web interface operates over unencrypted HTTP. Web login passwords and session cookies are vulnerable to sniffing.",
                    "remediation": "Enable HTTPS with TLS 1.3 encryption and redirect all HTTP traffic to HTTPS.",
                },
                {
                    "category": "Insecure Interface (OWASP I3)",
                    "severity": "LOW",
                    "title": "UPnP / Control Endpoint Exposed",
                    "description": "Universal Plug and Play (UPnP) can allow rogue devices to automatically open port forwarding rules without authentication.",
                    "remediation": "Disable UPnP service unless explicitly required by home automation.",
                },
            ],
            "risk_score": 85,
            "risk_level": "CRITICAL",
            "risk_color": "#ef4444",
            "has_kev": False,
            "max_epss": 0.918,
            "risk_factors": [
                "Unencrypted HTTP web management (+10)",
                "Critical CVE CVE-2014-9222 (CVSS 9.8) (+30)",
                "High CVE CVE-2019-12109 (CVSS 8.8) (+20)",
                "High EPSS exploitation probability (91.8%): CVE-2014-9222 (+10)",
            ],
        },
        {
            "ip": "192.168.10.45",
            "mac": "BC:54:51:88:A1:02",
            "vendor": "Hangzhou Hikvision Digital Technology",
            "device_class": "IP Security Camera / DVR",
            "discovery_method": "Offline Demo Lab (Simulated Nmap + ARP/OUI)",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "Hikvision Web Server", "version": "Hikvision Camera Web"},
                {"port": 554, "state": "open", "protocol": "tcp", "service": "rtsp", "banner": "RTSP/1.0 Streaming Server", "version": "RTSP Server"},
                {"port": 8000, "state": "open", "protocol": "tcp", "service": "http-alt", "banner": "Hikvision Device Management API", "version": "Hikvision DVR"},
            ],
            "cves": [
                {
                    "cve_id": "CVE-2021-36260",
                    "cvss_score": 9.8,
                    "epss_score": 0.972,
                    "epss_percent": 97.2,
                    "epss_percentile": 0.998,
                    "is_kev": True,
                    "kev_date_added": "2022-01-10",
                    "priority_label": "P1 - ACTIVELY EXPLOITED (CISA KEV)",
                    "severity": "CRITICAL",
                    "description": "Critical command injection vulnerability in Hikvision web server. Allows unauthenticated remote attackers to execute arbitrary code with root privileges.",
                    "remediation": "Upgrade Hikvision camera firmware immediately to the latest patched release from the official vendor portal.",
                    "source": "Offline Curated IoT Knowledge Base + CISA KEV",
                },
                {
                    "cve_id": "CVE-2017-7921",
                    "cvss_score": 9.8,
                    "epss_score": 0.964,
                    "epss_percent": 96.4,
                    "epss_percentile": 0.996,
                    "is_kev": True,
                    "kev_date_added": "2021-11-03",
                    "priority_label": "P1 - ACTIVELY EXPLOITED (CISA KEV)",
                    "severity": "CRITICAL",
                    "description": "Improper authentication vulnerability in Hikvision IP cameras. Allows remote attackers to bypass authentication and retrieve camera snapshots or configurations.",
                    "remediation": "Update camera firmware and place IP cameras on an isolated surveillance VLAN.",
                    "source": "Offline Curated IoT Knowledge Base + CISA KEV",
                },
            ],
            "findings": [
                {
                    "category": "Default Credentials (OWASP I1)",
                    "severity": "CRITICAL",
                    "title": "Factory Default Credentials Verified on HTTP (admin:12345)",
                    "description": "The device web management interface accepted factory default credentials: Username 'admin', Password '12345'. This is the exact attack vector exploited by Mirai-style IoT botnets.",
                    "remediation": "Log in immediately and change the default administrative password to a strong, unique passphrase.",
                },
                {
                    "category": "Unauthenticated Video Stream (OWASP I3)",
                    "severity": "HIGH",
                    "title": "Unauthenticated RTSP Camera Stream Exposed (Port 554)",
                    "description": "The RTSP surveillance stream is streaming live video without authentication. Any local user can watch live security camera footage.",
                    "remediation": "Enable RTSP Digest Authentication in the camera settings.",
                },
            ],
            "risk_score": 100,
            "risk_level": "CRITICAL",
            "risk_color": "#ef4444",
            "has_kev": True,
            "max_epss": 0.972,
            "risk_factors": [
                "Confirmed default administrative credentials (+35)",
                "CISA KEV actively exploited vulnerability: CVE-2021-36260 (+15)",
                "CISA KEV actively exploited vulnerability: CVE-2017-7921 (+15)",
                "Critical CVE CVE-2021-36260 (CVSS 9.8, EPSS 97.2%) (+30)",
            ],
        },
        {
            "ip": "192.168.10.72",
            "mac": "B8:27:EB:43:91:DC",
            "vendor": "Raspberry Pi Foundation",
            "device_class": "Single Board Computer",
            "discovery_method": "Offline Demo Lab (Simulated Nmap + ARP/OUI)",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 22, "state": "open", "protocol": "tcp", "service": "ssh", "banner": "SSH-2.0-OpenSSH_7.4p1 Raspbian", "version": "OpenSSH 7.4p1"},
                {"port": 23, "state": "open", "protocol": "tcp", "service": "telnet", "banner": "BusyBox v1.27.2 telnetd", "version": "BusyBox telnetd"},
            ],
            "cves": [
                {
                    "cve_id": "CVE-2020-15778",
                    "cvss_score": 7.8,
                    "epss_score": 0.432,
                    "epss_percent": 43.2,
                    "epss_percentile": 0.942,
                    "is_kev": False,
                    "priority_label": "P3 - ELEVATED RISK",
                    "severity": "HIGH",
                    "description": "Command injection vulnerability in OpenSSH scp utility via backtick shell interpolation.",
                    "remediation": "Switch from scp to sftp or rsync, or upgrade to OpenSSH 8.8+.",
                    "source": "Offline Curated IoT Knowledge Base",
                },
                {
                    "cve_id": "CVE-2021-42374",
                    "cvss_score": 8.1,
                    "epss_score": 0.185,
                    "epss_percent": 18.5,
                    "epss_percentile": 0.855,
                    "is_kev": False,
                    "priority_label": "P3 - ELEVATED RISK",
                    "severity": "HIGH",
                    "description": "Out-of-bounds read vulnerability in BusyBox ash shell when handling command evaluation, leading to denial of service or code execution.",
                    "remediation": "Disable legacy Telnet. Migrate remote access to SSH with key-based authentication.",
                    "source": "Offline Curated IoT Knowledge Base",
                },
            ],
            "findings": [
                {
                    "category": "Insecure Protocol (OWASP I2)",
                    "severity": "HIGH",
                    "title": "Unencrypted Telnet Service Exposed (Port 23)",
                    "description": "Telnet transmits all keystrokes, commands, and passwords in cleartext. Anyone with network access can sniff credentials or hijack the session.",
                    "remediation": "Disable the Telnet daemon immediately. Migrate remote administrative access to SSH with key-based authentication.",
                }
            ],
            "risk_score": 75,
            "risk_level": "HIGH",
            "risk_color": "#f97316",
            "has_kev": False,
            "max_epss": 0.432,
            "risk_factors": [
                "Exposed cleartext Telnet service (+25)",
                "High CVE CVE-2021-42374 (CVSS 8.1) (+20)",
                "High CVE CVE-2020-15778 (CVSS 7.8) (+20)",
            ],
        },
        {
            "ip": "192.168.10.110",
            "mac": "24:0A:C4:12:89:FE",
            "vendor": "Espressif Inc. (ESP8266/ESP32)",
            "device_class": "IoT Microcontroller / Smart Sensor",
            "discovery_method": "Offline Demo Lab (Simulated Nmap + ARP/OUI)",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "ESP32 AsyncWebServer", "version": "ESP32 Web Server"},
                {"port": 1883, "state": "open", "protocol": "tcp", "service": "mqtt", "banner": "Mosquitto MQTT 3.1.1 Broker", "version": "Mosquitto"},
            ],
            "cves": [
                {
                    "cve_id": "CVE-2021-34434",
                    "cvss_score": 7.5,
                    "epss_score": 0.148,
                    "epss_percent": 14.8,
                    "epss_percentile": 0.815,
                    "is_kev": False,
                    "priority_label": "P3 - ELEVATED RISK",
                    "severity": "HIGH",
                    "description": "Denial of service flaw in Eclipse Mosquitto when processing malformed MQTT CONNACK packets.",
                    "remediation": "Upgrade Mosquitto broker to 2.0.12 or newer. Enforce TLS and client certificate authentication.",
                    "source": "Offline Curated IoT Knowledge Base",
                }
            ],
            "findings": [
                {
                    "category": "Insecure IoT Protocol (OWASP I7)",
                    "severity": "MEDIUM",
                    "title": "Unencrypted MQTT Telemetry Broker (Port 1883)",
                    "description": "MQTT data packets are transmitted without TLS encryption, allowing eavesdropping on telemetry data or sensor spoofing.",
                    "remediation": "Migrate MQTT broker to secure port 8883 (MQTTS) with TLS certificate verification.",
                }
            ],
            "risk_score": 45,
            "risk_level": "MEDIUM",
            "risk_color": "#eab308",
            "has_kev": False,
            "max_epss": 0.148,
            "risk_factors": [
                "Exposed cleartext MQTT broker (+10)",
                "Unencrypted HTTP web management (+10)",
                "High CVE CVE-2021-34434 (CVSS 7.5) (+20)",
            ],
        },
        {
            "ip": "192.168.10.150",
            "mac": "00:17:88:45:67:89",
            "vendor": "Philips Lighting (Signify Hue)",
            "device_class": "Smart Lighting Gateway",
            "discovery_method": "Offline Demo Lab (Simulated Nmap + ARP/OUI)",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 80, "state": "open", "protocol": "tcp", "service": "http", "banner": "Hue Bridge API", "version": "Hue Bridge"},
                {"port": 443, "state": "open", "protocol": "tcp", "service": "https", "banner": "Hue Bridge TLS", "version": "TLS 1.3"},
            ],
            "cves": [],
            "findings": [],
            "risk_score": 15,
            "risk_level": "LOW",
            "risk_color": "#22c55e",
            "has_kev": False,
            "max_epss": 0.0,
            "risk_factors": ["Standard HTTPS management interface"],
        },
    ]
    return raw_devices


@app.post("/api/scan/demo")
def api_demo_network(
    persist: bool = True,
    user: UserPublic = Depends(get_current_user),
):
    """
    Runs the full Offline Demo Lab (works without internet, Nmap, or Gemini quota):
      - Loads simulated multi-device IoT environment
      - Saves snapshot in SQLite and runs Drift Detection against baseline
      - Generates Cytoscape.js topology graph
      - Logs/dispatches n8n alerts for critical/KEV devices
    """
    ensure_demo_baseline()
    demo_devices = build_demo_devices()
    subnet = "192.168.10.0/24 (Offline Demo Lab)"

    scan_id = None
    drift = None
    alerts_triggered = []
    if persist:
        scan_id = save_scan(
            subnet=subnet,
            devices=demo_devices,
            mode="demo",
            initiated_by=user.username,
        )
        drift = detect_drift_for_scan(scan_id)
        alerts_triggered = evaluate_and_send_alerts(demo_devices, scan_id=scan_id)

    topology = build_cytoscape_topology(demo_devices)

    return {
        "scan_id": scan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": subnet,
        "total_devices": len(demo_devices),
        "devices": demo_devices,
        "topology": topology,
        "drift": drift,
        "alerts_triggered": alerts_triggered,
    }


def get_demo_payload_for_cli() -> Dict[str, Any]:
    """Helper used by `run.py demo` without needing an HTTP JWT token."""
    demo_devices = build_demo_devices()
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": "192.168.10.0/24 (Offline Demo Lab)",
        "total_devices": len(demo_devices),
        "devices": demo_devices,
    }


# ============================================================================
# Upgrade #3: AI Security Analyst Endpoints (Gemini API + LangChain)
# ============================================================================

@app.post("/api/ai/analyze-device")
def api_ai_analyze_device(req: AIAnalyzeDeviceRequest, user: UserPublic = Depends(get_current_user)):
    """Explains one device's vulnerabilities and fixes in simple English."""
    return analyze_device_with_ai(req.device, api_key=req.gemini_api_key)


@app.post("/api/ai/analyze-network")
def api_ai_analyze_network(req: AIAnalyzeNetworkRequest, user: UserPublic = Depends(get_current_user)):
    """Provides a simple executive security briefing for the scanned network."""
    return analyze_network_with_ai(req.devices, api_key=req.gemini_api_key)


# ============================================================================
# Upgrade #4: Network Topology Endpoint (Cytoscape.js)
# ============================================================================

@app.post("/api/topology")
def api_topology(devices: List[Dict[str, Any]], user: UserPublic = Depends(get_current_user)):
    """Converts a list of device scan results into Cytoscape.js nodes & edges."""
    return build_cytoscape_topology(devices)


# ============================================================================
# Upgrade #5: Automated Security Alerts Endpoints (n8n)
# ============================================================================

@app.get("/api/alerts")
def api_get_alerts(limit: int = 30, user: UserPublic = Depends(get_current_user)):
    """Returns automated alert history from SQLite."""
    return {"alerts": get_alert_history(limit=limit)}


@app.post("/api/alerts/test")
def api_test_alert(req: AlertTestRequest, admin: UserPublic = Depends(require_admin)):
    """Admin-only: Dispatches a test alert payload to n8n webhook (or simulates offline)."""
    return send_test_alert(webhook_url=req.webhook_url or "")


@app.get("/api/alerts/workflow")
def api_get_n8n_workflow(user: UserPublic = Depends(get_current_user)):
    """Returns the ready-to-import n8n Community Edition workflow JSON."""
    if not os.path.exists(N8N_WORKFLOW_PATH):
        raise HTTPException(status_code=404, detail="n8n workflow template not found.")
    with open(N8N_WORKFLOW_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


# ============================================================================
# Upgrade #6: Security History & Drift Detection Endpoints (SQLite + FastAPI)
# ============================================================================

@app.get("/api/history")
def api_list_history(limit: int = 20, user: UserPublic = Depends(get_current_user)):
    """Lists previous network scans stored in SQLite."""
    return {"scans": get_scan_history(limit=limit)}


@app.get("/api/history/{scan_id}")
def api_get_history_detail(scan_id: int, user: UserPublic = Depends(get_current_user)):
    """Loads a previous scan snapshot with topology and drift analysis."""
    record = get_scan_by_id(scan_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    record["drift"] = detect_drift_for_scan(scan_id)
    record["topology"] = build_cytoscape_topology(record["devices"])
    return record


@app.get("/api/history/{scan_id}/diff")
def api_get_history_diff(scan_id: int, user: UserPublic = Depends(get_current_user)):
    """Returns newly discovered devices, ports, CVEs, and risk changes vs previous scan."""
    return detect_drift_for_scan(scan_id)


# ============================================================================
# Report Endpoints
# ============================================================================

@app.post("/api/reports/save")
def api_save_report(request: SaveReportRequest, user: UserPublic = Depends(get_current_user)):
    """Saves scan report as JSON and HTML files in reports/."""
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_filename = f"scan_report_{timestamp_str}.json"
    html_filename = f"scan_report_{timestamp_str}.html"

    json_path = os.path.join(REPORTS_DIR, json_filename)
    html_path = os.path.join(REPORTS_DIR, html_filename)

    report_payload = {
        "scan_title": request.scan_title,
        "target_network": request.target_network,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "devices": request.devices,
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=2)

    html_content = generate_html_report(report_payload)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return {
        "status": "success",
        "json_report": json_filename,
        "html_report": html_filename,
        "reports_directory": REPORTS_DIR,
    }


@app.get("/api/reports")
def api_list_reports(user: UserPublic = Depends(get_current_user)):
    """Lists saved scan reports in reports/."""
    files = []
    if os.path.exists(REPORTS_DIR):
        for fname in sorted(os.listdir(REPORTS_DIR), reverse=True):
            if fname.endswith(".json") or fname.endswith(".html"):
                fpath = os.path.join(REPORTS_DIR, fname)
                files.append({
                    "filename": fname,
                    "size_bytes": os.path.getsize(fpath),
                    "created_at": datetime.fromtimestamp(os.path.getctime(fpath)).strftime("%Y-%m-%d %H:%M:%S"),
                })
    return {"reports": files}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
