"""
==============================================================================
PROJECT RUNNER: run.py
IoT Vulnerability Scanner & Security Auditor v2.0 (Course: Information Security)
==============================================================================
Usage:
    python run.py frontend  -> Starts Flask Web Dashboard on http://localhost:5000
    python run.py backend   -> Starts FastAPI server on http://127.0.0.1:8000
    python run.py scan      -> Runs direct terminal scan on local network
    python run.py demo      -> Runs offline demo scan & generates HTML report
    python run.py test      -> Runs pytest suite verifying all 7 upgrades
==============================================================================
"""

import sys
import os


def print_help():
    print("=" * 70)
    print("  IoT Vulnerability Scanner & Threat Intelligence Platform (v2.0)")
    print("=" * 70)
    print("Commands:")
    print("  python run.py frontend  : Launch Flask Web Dashboard (port 5000)")
    print("  python run.py backend   : Launch FastAPI REST API server (port 8000)")
    print("  python run.py scan      : Run live network scan from terminal")
    print("  python run.py demo      : Run offline demo scan & generate HTML report")
    print("  python run.py test      : Run automated pytest verification suite")
    print("=" * 70)


def run_backend():
    print("[*] Starting FastAPI Backend on http://127.0.0.1:8000 ...")
    print("[*] Swagger API Docs: http://127.0.0.1:8000/docs")
    try:
        import uvicorn
        uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
    except ImportError:
        print("[!] Uvicorn not installed. Activate venv or run pip install -r requirements.txt")


def run_frontend():
    print("[*] Starting Flask Web Dashboard on http://localhost:5000 ...")
    try:
        from frontend.app import app
        app.run(host="0.0.0.0", port=5000, debug=True)
    except ImportError as e:
        print(f"[!] Could not import Flask app: {e}")


def run_cli_scan():
    print("[*] Executing Live Network Scan via Terminal...")
    from scanner.discovery import discover_devices, get_default_subnet
    from scanner.port_scan import scan_device_ports_sync
    from scanner.cve_lookup import lookup_cves_for_service, enrich_cves_with_threat_intel
    from scanner.auditor import run_full_security_audit
    from backend.database import init_db, save_scan, detect_drift_for_scan

    init_db()
    subnet = get_default_subnet()
    print(f"[*] Probing Subnet: {subnet}")
    devices = discover_devices(subnet=subnet, perform_sweep=True)
    print(f"[+] Discovered {len(devices)} active devices.")

    evaluated = []
    for d in devices:
        print(f"\n---> Device: {d['ip']} | MAC: {d['mac']} | Vendor: {d['vendor']} ({d.get('discovery_method')})")
        ports = scan_device_ports_sync(d["ip"])
        print(f"     Open Ports: {len(ports)}")
        cves = []
        seen = set()
        for p in ports:
            print(f"       - Port {p['port']}: {p['service']} ({p['banner']})")
            for c in lookup_cves_for_service(p["service"], p["banner"], p["version"]):
                if c["cve_id"] not in seen:
                    seen.add(c["cve_id"])
                    cves.append(c)

        cves = enrich_cves_with_threat_intel(cves)
        audit = run_full_security_audit(d["ip"], ports, cves)
        print(f"     Risk Score: {audit['risk_score']}/100 [{audit['risk_level']}]")
        for f in audit["findings"]:
            print(f"       ! [{f['severity']}] {f['title']}")

        evaluated.append({**d, "ports": ports, "cves": cves, **audit})

    scan_id = save_scan(subnet=subnet, devices=evaluated, mode="cli", initiated_by="cli")
    drift = detect_drift_for_scan(scan_id)
    print(f"\n[+] Saved to SQLite History as Scan #{scan_id} (New problems vs previous: {drift.get('has_new_problems')})")


def run_demo():
    print("[*] Running Offline Demo Lab Scan...")
    from backend.main import get_demo_payload_for_cli, generate_html_report, REPORTS_DIR
    from backend.database import ensure_demo_baseline, save_scan, detect_drift_for_scan

    ensure_demo_baseline()
    demo = get_demo_payload_for_cli()
    scan_id = save_scan(subnet=demo["subnet"], devices=demo["devices"], mode="demo-cli", initiated_by="cli")
    drift = detect_drift_for_scan(scan_id)

    print(f"[+] Loaded {demo['total_devices']} simulated devices (Saved as SQLite Scan #{scan_id}).")
    print(f"[+] Drift vs Baseline: {len(drift.get('new_devices', []))} new devices, {len(drift.get('new_ports', []))} new ports.")

    report_html = generate_html_report(demo)
    out_file = os.path.join(REPORTS_DIR, "demo_scan_report.html")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(report_html)
    print(f"[+] Executive HTML Report written to: {out_file}")


def run_tests():
    import pytest
    sys.exit(pytest.main(["-v", "tests"]))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_help()
    else:
        cmd = sys.argv[1].lower()
        if cmd == "backend":
            run_backend()
        elif cmd == "frontend":
            run_frontend()
        elif cmd == "scan":
            run_cli_scan()
        elif cmd == "demo":
            run_demo()
        elif cmd == "test":
            run_tests()
        else:
            print(f"[!] Unknown command '{cmd}'")
            print_help()
