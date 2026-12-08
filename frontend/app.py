"""
==============================================================================
MODULE: frontend/app.py
PURPOSE: Flask Web Application serving the Cyber-Security Dashboard UI
         for the IoT Vulnerability Scanner.
SIMPLE LOGIC:
  - Renders the web UI (`templates/index.html`) with Cytoscape.js topology,
    CISA KEV / EPSS threat badges, AI Analyst panel, SQLite history, and
    n8n alert configuration.
  - Enforces JWT Bearer token authentication and RBAC on all protected routes.
  - Connects to the FastAPI backend (`BACKEND_URL`, default 127.0.0.1:8000),
    or falls back seamlessly to the direct Python engine in standalone mode.
==============================================================================
"""

import os
import json
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, jsonify, Response
import requests

from scanner.discovery import discover_devices, get_local_ip, get_default_subnet
from scanner.port_scan import scan_device_ports_sync, check_nmap_installed
from scanner.cve_lookup import lookup_cves_for_service, enrich_cves_with_threat_intel
from scanner.auditor import run_full_security_audit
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
    seed_default_users,
    authenticate_user,
    create_access_token,
    decode_access_token,
    check_login_rate_limit,
    record_failed_login,
    clear_failed_logins,
    validate_ip_or_cidr,
    JWT_EXPIRE_MINUTES,
)
from backend.ai_analyst import analyze_device_with_ai, analyze_network_with_ai
from backend.alerts import evaluate_and_send_alerts, send_test_alert
from backend.main import (
    generate_html_report,
    build_cytoscape_topology,
    build_demo_devices,
    N8N_WORKFLOW_PATH,
)

app = Flask(__name__, template_folder="templates", static_folder="static")

API_BASE_URL = os.environ.get("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")

# In-memory cache of the most recent scan displayed in the dashboard
LATEST_SCAN_DATA = {
    "scan_id": None,
    "timestamp": None,
    "subnet": None,
    "devices": [],
    "topology": {"nodes": [], "edges": []},
    "drift": None,
    "alerts_triggered": [],
}

# Initialize SQLite & default users when Flask starts in standalone mode
init_db()
seed_default_users()
ensure_demo_baseline()


@app.after_request
def add_security_headers(response):
    """Hardens HTTP responses against XSS, clickjacking, and MIME sniffing."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return request.args.get("token", "").strip()


def jwt_required(admin_only: bool = False):
    """Decorator protecting Flask routes with the same JWT & RBAC rules as FastAPI."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _extract_bearer_token()
            if not token:
                return jsonify({"detail": "Authentication required. Please log in first."}), 401
            try:
                user = decode_access_token(token)
            except Exception as exc:
                detail = getattr(exc, "detail", "Invalid or expired session token.")
                return jsonify({"detail": detail}), 401

            if admin_only and user.role != "admin":
                return jsonify({"detail": "Administrator role ('admin') required for this action."}), 403

            request.current_user = user
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def _proxy_headers() -> dict:
    token = _extract_bearer_token()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


@app.route("/")
def index():
    """Renders the main Cyber-Security Dashboard."""
    return render_template(
        "index.html",
        local_ip=get_local_ip(),
        default_subnet=get_default_subnet(),
        nmap_available=check_nmap_installed(),
    )


@app.route("/api/health")
def api_health():
    """Checks if FastAPI backend is reachable."""
    try:
        res = requests.get(f"{API_BASE_URL}/", timeout=1.0)
        if res.status_code == 200:
            return jsonify({"status": "connected", "backend": "FastAPI (:8000)", "nmap": res.json().get("nmap_installed", False)})
    except Exception:
        pass
    return jsonify({"status": "standalone", "backend": "Direct Python Engine", "nmap": check_nmap_installed()})


# ============================================================================
# Authentication Routes (JWT + RBAC)
# ============================================================================

@app.route("/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"detail": "Username and password are required."}), 400

    # Try FastAPI backend first
    try:
        res = requests.post(
            f"{API_BASE_URL}/api/auth/login",
            json={"username": username, "password": password},
            timeout=3,
        )
        return jsonify(res.json()), res.status_code
    except Exception:
        pass

    # Standalone fallback
    client_ip = request.remote_addr or "unknown"
    try:
        check_login_rate_limit(client_ip)
    except Exception as exc:
        return jsonify({"detail": getattr(exc, "detail", "Too many attempts.")}), 429

    user = authenticate_user(username, password)
    if not user:
        record_failed_login(client_ip)
        return jsonify({"detail": "Invalid username or password."}), 401

    clear_failed_logins(client_ip)
    token = create_access_token(user)
    return jsonify({
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": JWT_EXPIRE_MINUTES,
        "user": user.model_dump(),
    })


@app.route("/auth/me", methods=["GET"])
@jwt_required()
def auth_me():
    return jsonify(request.current_user.model_dump())


# ============================================================================
# Scanning Routes (Live + Offline Demo Lab)
# ============================================================================

@app.route("/scan/live", methods=["POST"])
@jwt_required(admin_only=True)
def scan_live():
    """Admin-only: Runs live network discovery, port scan, KEV/EPSS intel, SQLite & n8n alerts."""
    req_data = request.get_json() or {}
    subnet = (req_data.get("subnet") or get_default_subnet()).strip()
    perform_sweep = bool(req_data.get("perform_sweep", True))
    use_nmap = bool(req_data.get("use_nmap", True))
    n8n_url = (req_data.get("n8n_webhook_url") or "").strip() or None
    threshold = int(req_data.get("alert_threshold", 75))

    try:
        validate_ip_or_cidr(subnet)
    except ValueError as exc:
        return jsonify({"detail": str(exc)}), 400

    global LATEST_SCAN_DATA

    # Try FastAPI backend first
    try:
        res = requests.post(
            f"{API_BASE_URL}/api/scan/full-network",
            headers=_proxy_headers(),
            json={
                "subnet": subnet,
                "perform_sweep": perform_sweep,
                "use_nmap": use_nmap,
                "n8n_webhook_url": n8n_url,
                "alert_threshold": threshold,
            },
            timeout=120,
        )
        if res.status_code == 200:
            LATEST_SCAN_DATA = res.json()
            return jsonify(LATEST_SCAN_DATA)
    except Exception:
        pass

    # Standalone Python fallback
    discovered = discover_devices(subnet=subnet, perform_sweep=perform_sweep, use_nmap=use_nmap)
    devices_result = []
    for dev in discovered:
        ip = dev["ip"]
        ports = scan_device_ports_sync(ip)

        all_cves = []
        seen_cves = set()
        for p in ports:
            cves = lookup_cves_for_service(p["service"], banner=p["banner"], version=p["version"])
            for cve in cves:
                if cve["cve_id"] not in seen_cves:
                    seen_cves.add(cve["cve_id"])
                    all_cves.append(cve)

        all_cves = enrich_cves_with_threat_intel(all_cves)
        audit = run_full_security_audit(ip, open_ports=ports, cves=all_cves)

        devices_result.append({
            "ip": ip,
            "mac": dev["mac"],
            "vendor": dev["vendor"],
            "device_class": dev["device_class"],
            "discovery_method": dev.get("discovery_method", "Python ARP Sweep + OUI"),
            "is_gateway": dev.get("is_gateway", False),
            "is_self": dev.get("is_self", False),
            "ports": ports,
            "cves": all_cves,
            "findings": audit["findings"],
            "risk_score": audit["risk_score"],
            "risk_level": audit["risk_level"],
            "risk_color": audit["risk_color"],
            "has_kev": audit["has_kev"],
            "max_epss": audit["max_epss"],
            "risk_factors": audit["risk_factors"],
        })

    scan_id = save_scan(
        subnet=subnet,
        devices=devices_result,
        mode="live",
        initiated_by=request.current_user.username,
    )
    drift = detect_drift_for_scan(scan_id)
    topology = build_cytoscape_topology(devices_result)
    alerts_triggered = evaluate_and_send_alerts(
        devices_result,
        scan_id=scan_id,
        webhook_url=n8n_url,
        threshold=threshold,
    )

    LATEST_SCAN_DATA = {
        "scan_id": scan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": subnet,
        "devices": devices_result,
        "topology": topology,
        "drift": drift,
        "alerts_triggered": alerts_triggered,
    }
    return jsonify(LATEST_SCAN_DATA)


@app.route("/scan/demo", methods=["POST"])
@jwt_required()
def scan_demo():
    """Runs the full Offline Demo Lab simulation (accessible to Admin & Analyst)."""
    req_data = request.get_json(silent=True) or {}
    n8n_url = (req_data.get("n8n_webhook_url") or "").strip() or None
    threshold = int(req_data.get("alert_threshold", 75))

    global LATEST_SCAN_DATA

    ensure_demo_baseline()
    demo_devices = build_demo_devices()
    subnet = "192.168.10.0/24 (Offline Demo Lab)"

    scan_id = save_scan(
        subnet=subnet,
        devices=demo_devices,
        mode="demo",
        initiated_by=request.current_user.username,
    )
    drift = detect_drift_for_scan(scan_id)
    topology = build_cytoscape_topology(demo_devices)
    alerts_triggered = evaluate_and_send_alerts(
        demo_devices,
        scan_id=scan_id,
        webhook_url=n8n_url,
        threshold=threshold,
    )

    LATEST_SCAN_DATA = {
        "scan_id": scan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": subnet,
        "devices": demo_devices,
        "topology": topology,
        "drift": drift,
        "alerts_triggered": alerts_triggered,
    }
    return jsonify(LATEST_SCAN_DATA)


# ============================================================================
# AI Security Analyst Routes (Gemini + LangChain + Offline Fallback)
# ============================================================================

@app.route("/ai/analyze-device", methods=["POST"])
@jwt_required()
def ai_analyze_device():
    data = request.get_json() or {}
    device = data.get("device")
    if not device:
        return jsonify({"detail": "Device payload required."}), 400
    api_key = data.get("gemini_api_key")
    return jsonify(analyze_device_with_ai(device, api_key=api_key))


@app.route("/ai/analyze-network", methods=["POST"])
@jwt_required()
def ai_analyze_network():
    data = request.get_json() or {}
    devices = data.get("devices") or LATEST_SCAN_DATA.get("devices", [])
    api_key = data.get("gemini_api_key")
    return jsonify(analyze_network_with_ai(devices, api_key=api_key))


# ============================================================================
# Security History & Drift Routes (SQLite)
# ============================================================================

@app.route("/history", methods=["GET"])
@jwt_required()
def history_list():
    return jsonify({"scans": get_scan_history(limit=25)})


@app.route("/history/<int:scan_id>", methods=["GET"])
@jwt_required()
def history_detail(scan_id: int):
    record = get_scan_by_id(scan_id)
    if not record:
        return jsonify({"detail": "Scan record not found."}), 404
    record["drift"] = detect_drift_for_scan(scan_id)
    record["topology"] = build_cytoscape_topology(record["devices"])

    global LATEST_SCAN_DATA
    LATEST_SCAN_DATA = record
    return jsonify(record)


# ============================================================================
# n8n Automated Alert Routes
# ============================================================================

@app.route("/alerts", methods=["GET"])
@jwt_required()
def alerts_list():
    return jsonify({"alerts": get_alert_history(limit=30)})


@app.route("/alerts/test", methods=["POST"])
@jwt_required(admin_only=True)
def alerts_test():
    data = request.get_json() or {}
    webhook_url = data.get("webhook_url", "")
    return jsonify(send_test_alert(webhook_url=webhook_url))


@app.route("/alerts/workflow/download", methods=["GET"])
@jwt_required()
def alerts_workflow_download():
    if not os.path.exists(N8N_WORKFLOW_PATH):
        return jsonify({"detail": "Workflow template not found."}), 404
    with open(N8N_WORKFLOW_PATH, "r", encoding="utf-8") as f:
        content = f.read()
    return Response(
        content,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=iot_alert_workflow.json"},
    )


# ============================================================================
# Report Export Routes (HTML & JSON)
# ============================================================================

@app.route("/report/download/html")
@jwt_required()
def download_html_report():
    global LATEST_SCAN_DATA
    devices = LATEST_SCAN_DATA.get("devices") or build_demo_devices()
    report_payload = {
        "scan_title": "IoT Vulnerability & Threat Intelligence Report",
        "target_network": LATEST_SCAN_DATA.get("subnet") or "Local Network",
        "timestamp": LATEST_SCAN_DATA.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "devices": devices,
    }
    html_content = generate_html_report(report_payload)
    filename = f"iot_security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    return Response(
        html_content,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/report/download/json")
@jwt_required()
def download_json_report():
    global LATEST_SCAN_DATA
    payload = LATEST_SCAN_DATA if LATEST_SCAN_DATA.get("devices") else {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": "192.168.10.0/24 (Offline Demo Lab)",
        "devices": build_demo_devices(),
    }
    json_str = json.dumps(payload, indent=2)
    filename = f"iot_security_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        json_str,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
