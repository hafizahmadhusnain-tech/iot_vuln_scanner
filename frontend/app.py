"""
==============================================================================
MODULE: frontend/app.py
PURPOSE: Flask Web Application serving the interactive Cybersecurity Dashboard
         for the IoT Vulnerability Scanner.
CONCEPTS COVERED (Course: Information Security):
  1. Attack Surface Visualization & Asset Management:
     - Real-time visualization of discovered IoT endpoints and their vendors.
  2. Vulnerability & Risk Matrix:
     - Color-coded risk scoring (0-100) combining CVSS and OWASP findings.
  3. Executive & Technical Reporting:
     - Live export to printable HTML executive summaries and structured JSON.
  4. Educational Reference:
     - Built-in explanations of OWASP IoT Top 10 vulnerabilities and defensive measures.
==============================================================================
"""

import os
import json
import io
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, Response
import requests

# Scanner Engine Modules (Direct access ensures full standalone functionality)
from scanner.discovery import (
    discover_devices,
    get_local_ip,
    get_default_subnet
)
from scanner.port_scan import scan_device_ports_sync, COMMON_IOT_PORTS, check_nmap_installed
from scanner.cve_lookup import lookup_cves_for_service
from scanner.auditor import run_full_security_audit
from backend.main import generate_html_report, api_demo_network

# Initialize Flask application
app = Flask(__name__, template_folder="templates", static_folder="static")

# Backend API URL
API_BASE_URL = "http://127.0.0.1:8000"

# In-memory storage for latest scan results
LATEST_SCAN_DATA = {
    "timestamp": None,
    "subnet": None,
    "devices": []
}


@app.route("/")
def index():
    """
    Renders the main cyber-security dashboard.
    """
    local_ip = get_local_ip()
    default_subnet = get_default_subnet()
    return render_template(
        "index.html",
        local_ip=local_ip,
        default_subnet=default_subnet,
        nmap_available=check_nmap_installed()
    )


@app.route("/api/health")
def api_health():
    """
    Checks if the FastAPI backend is running.
    """
    try:
        res = requests.get(f"{API_BASE_URL}/", timeout=1.0)
        if res.status_code == 200:
            return jsonify({"status": "connected", "backend": "FastAPI (:8000)"})
    except Exception:
        pass
    return jsonify({"status": "standalone", "backend": "Direct Python Engine"})


@app.route("/scan/live", methods=["POST"])
def scan_live():
    """
    Initiates live network scan.
    Tries FastAPI backend first; if backend is not running, falls back
    to direct Python scanner modules.
    """
    req_data = request.get_json() or {}
    subnet = req_data.get("subnet") or get_default_subnet()
    perform_sweep = req_data.get("perform_sweep", True)

    devices_result = []

    # Try calling FastAPI backend
    backend_success = False
    try:
        res = requests.post(
            f"{API_BASE_URL}/api/scan/full-network",
            json={"subnet": subnet, "perform_sweep": perform_sweep},
            timeout=120
        )
        if res.status_code == 200:
            data = res.json()
            devices_result = data.get("devices", [])
            backend_success = True
    except Exception:
        pass

    # Direct Python fallback if backend is offline
    if not backend_success:
        discovered = discover_devices(subnet=subnet, perform_sweep=perform_sweep)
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

            audit = run_full_security_audit(ip, open_ports=ports, cves=all_cves)

            devices_result.append({
                "ip": ip,
                "mac": dev["mac"],
                "vendor": dev["vendor"],
                "device_class": dev["device_class"],
                "is_gateway": dev.get("is_gateway", False),
                "is_self": dev.get("is_self", False),
                "ports": ports,
                "cves": all_cves,
                "findings": audit["findings"],
                "risk_score": audit["risk_score"],
                "risk_level": audit["risk_level"],
                "risk_color": audit["risk_color"],
                "risk_factors": audit["risk_factors"]
            })

    # Cache scan data for report downloads
    global LATEST_SCAN_DATA
    LATEST_SCAN_DATA = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": subnet,
        "devices": devices_result
    }

    return jsonify(LATEST_SCAN_DATA)


@app.route("/scan/demo", methods=["POST"])
def scan_demo():
    """
    Loads simulated IoT lab environment with real-world vulnerabilities.
    """
    demo_data = api_demo_network()

    global LATEST_SCAN_DATA
    LATEST_SCAN_DATA = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "subnet": demo_data["subnet"],
        "devices": demo_data["devices"]
    }

    return jsonify(LATEST_SCAN_DATA)


@app.route("/report/download/html")
def download_html_report():
    """
    Generates and downloads the executive HTML security report.
    """
    global LATEST_SCAN_DATA
    if not LATEST_SCAN_DATA["devices"]:
        # Fallback to demo data if no scan executed yet
        demo = api_demo_network()
        LATEST_SCAN_DATA = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "subnet": demo["subnet"],
            "devices": demo["devices"]
        }

    report_payload = {
        "scan_title": "IoT Vulnerability Assessment Report",
        "target_network": LATEST_SCAN_DATA.get("subnet", "Local Network"),
        "timestamp": LATEST_SCAN_DATA.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        "devices": LATEST_SCAN_DATA.get("devices", [])
    }

    html_content = generate_html_report(report_payload)
    filename = f"iot_security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"

    return Response(
        html_content,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.route("/report/download/json")
def download_json_report():
    """
    Downloads structured JSON audit log.
    """
    global LATEST_SCAN_DATA
    if not LATEST_SCAN_DATA["devices"]:
        demo = api_demo_network()
        LATEST_SCAN_DATA = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "subnet": demo["subnet"],
            "devices": demo["devices"]
        }

    json_str = json.dumps(LATEST_SCAN_DATA, indent=2)
    filename = f"iot_security_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    return Response(
        json_str,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
