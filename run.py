"""
==============================================================================
PROJECT RUNNER: run.py
IoT Vulnerability Scanner & Security Auditor (Course: Information Security)
==============================================================================
Usage:
    python run.py frontend  -> Starts Flask Web Dashboard on http://localhost:5000
    python run.py backend   -> Starts FastAPI server on http://127.0.0.1:8000
    python run.py scan      -> Runs direct terminal scan on local network
    python run.py demo      -> Runs demo scan and generates sample HTML report
==============================================================================
"""

import sys
import os

def print_help():
    print("=" * 68)
    print("  🛡️  IoT Vulnerability Scanner & Security Auditor  🛡️")
    print("=" * 68)
    print("Commands:")
    print("  python run.py frontend  : Launch interactive Flask Web Dashboard (port 5000)")
    print("  python run.py backend   : Launch FastAPI REST API server (port 8000)")
    print("  python run.py scan      : Run live network scan from terminal")
    print("  python run.py demo      : Run demo lab scan and generate HTML report")
    print("=" * 68)

def run_backend():
    print("[*] Starting FastAPI Backend on http://127.0.0.1:8000 ...")
    print("[*] Swagger API Documentation available at: http://127.0.0.1:8000/docs")
    try:
        import uvicorn
        uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
    except ImportError:
        print("[!] Uvicorn not installed. Please run: pip install -r requirements.txt")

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
    from scanner.cve_lookup import lookup_cves_for_service
    from scanner.auditor import run_full_security_audit

    subnet = get_default_subnet()
    print(f"[*] Probing Subnet: {subnet}")
    devices = discover_devices(subnet=subnet, perform_sweep=True)
    print(f"[+] Discovered {len(devices)} active devices.")

    for d in devices:
        print(f"\n---> Device: {d['ip']} | MAC: {d['mac']} | Vendor: {d['vendor']}")
        ports = scan_device_ports_sync(d['ip'])
        print(f"     Open Ports: {len(ports)}")
        cves = []
        for p in ports:
            print(f"       - Port {p['port']}: {p['service']} ({p['banner']})")
            cves.extend(lookup_cves_for_service(p['service'], p['banner'], p['version']))

        audit = run_full_security_audit(d['ip'], ports, cves)
        print(f"     Risk Score: {audit['risk_score']}/100 [{audit['risk_level']}]")
        for f in audit['findings']:
            print(f"       ! [{f['severity']}] {f['title']}")

def run_demo():
    print("[*] Running simulated IoT Network Scan...")
    from backend.main import api_demo_network, generate_html_report, REPORTS_DIR
    demo = api_demo_network()
    print(f"[+] Loaded {demo['total_devices']} simulated devices.")
    report_html = generate_html_report(demo)
    out_file = os.path.join(REPORTS_DIR, "demo_scan_report.html")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(report_html)
    print(f"[+] Executive HTML Report written to: {out_file}")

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
        else:
            print(f"[!] Unknown command '{cmd}'")
            print_help()
