"""
Automated Test Suite for IoT Vulnerability Scanner v2.0
Covers all 7 upgrades in offline-safe mode (no external network required).
Run with:
    .\\venv\\Scripts\\python.exe -m pytest -v tests/
"""

import os
import tempfile
import pytest
from fastapi.testclient import TestClient

from scanner.discovery import load_oui_database, lookup_mac_vendor, parse_cidr_hosts
from scanner.cve_lookup import query_offline_cves, enrich_cves_with_threat_intel
from scanner.auditor import calculate_device_risk_score
from backend.database import init_db, save_scan, get_scan_history, compare_scans
from backend.auth import hash_password, verify_password, validate_ip_or_cidr
from backend.ai_analyst import analyze_device_with_ai, analyze_network_with_ai
from backend.alerts import build_n8n_payload, evaluate_and_send_alerts
from backend.main import app, build_cytoscape_topology, build_demo_devices


def test_upgrade1_oui_and_cidr_discovery():
    oui_db = load_oui_database()
    vendor = lookup_mac_vendor("b8:27:eb:11:22:33", oui_db)
    assert "Raspberry Pi" in vendor["vendor"]

    hosts = parse_cidr_hosts("192.168.10.0/29")
    assert len(hosts) == 6
    assert "192.168.10.1" in hosts


def test_upgrade2_kev_and_epss_prioritization():
    cves = query_offline_cves("Hikvision Camera")
    assert len(cves) >= 2

    # Enrich without hitting external network by using cached/offline metadata
    enriched = enrich_cves_with_threat_intel(cves)
    assert enriched[0]["is_kev"] is True
    assert "CISA KEV" in enriched[0]["priority_label"]
    assert enriched[0]["epss_percent"] > 50


def test_upgrade2b_risk_score_includes_kev():
    cves = [
        {"cve_id": "CVE-2021-36260", "cvss_score": 9.8, "epss_score": 0.97, "is_kev": True}
    ]
    ports = [{"port": 23, "service": "telnet"}]
    risk = calculate_device_risk_score(ports, cves, [])
    assert risk["score"] >= 70
    assert risk["has_kev"] is True


def test_upgrade3_ai_analyst_offline_fallback():
    demo_devices = build_demo_devices()
    hikvision = next(d for d in demo_devices if "Hikvision" in d["vendor"])
    result = analyze_device_with_ai(hikvision, api_key="")
    assert "Offline" in result["mode"]
    assert len(result["urgent_actions"]) >= 1
    assert "CRITICAL" in result["plain_english_summary"]

    net_result = analyze_network_with_ai(demo_devices, api_key="")
    assert "CISA" in net_result["plain_english_summary"]


def test_upgrade4_cytoscape_topology_builder():
    demo_devices = build_demo_devices()
    topo = build_cytoscape_topology(demo_devices)
    assert len(topo["nodes"]) == len(demo_devices)
    assert len(topo["edges"]) == len(demo_devices) - 1
    gateway_nodes = [n for n in topo["nodes"] if n["data"]["node_type"] == "gateway"]
    assert len(gateway_nodes) == 1


def test_upgrade5_n8n_alerts_offline_simulation():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test.db")
        init_db(db_path)

        # Monkeypatch DEFAULT_DB_PATH cleanly via env/import or test build_n8n_payload
        demo_devices = build_demo_devices()
        hikvision = next(d for d in demo_devices if "Hikvision" in d["vendor"])
        payload = build_n8n_payload(hikvision, scan_id=1)
        assert payload["event"] == "IOT_CRITICAL_VULNERABILITY_ALERT"
        assert payload["has_kev"] is True
        assert payload["risk_score"] == 100


def test_upgrade6_sqlite_history_and_drift_detection():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "history.db")
        init_db(db_path)

        prev_devices = [
            {
                "ip": "192.168.10.72",
                "mac": "B8:27:EB:43:91:DC",
                "vendor": "Raspberry Pi Foundation",
                "device_class": "SBC",
                "ports": [{"port": 22, "service": "ssh"}],
                "cves": [],
                "risk_score": 20,
                "risk_level": "LOW",
            }
        ]
        curr_devices = [
            {
                "ip": "192.168.10.72",
                "mac": "B8:27:EB:43:91:DC",
                "vendor": "Raspberry Pi Foundation",
                "device_class": "SBC",
                "ports": [{"port": 22, "service": "ssh"}, {"port": 23, "service": "telnet"}],
                "cves": [{"cve_id": "CVE-2021-42374", "severity": "HIGH", "is_kev": False}],
                "risk_score": 75,
                "risk_level": "HIGH",
            },
            {
                "ip": "192.168.10.45",
                "mac": "BC:54:51:88:A1:02",
                "vendor": "Hangzhou Hikvision Digital Technology",
                "device_class": "IP Camera",
                "ports": [{"port": 554, "service": "rtsp"}],
                "cves": [],
                "risk_score": 98,
                "risk_level": "CRITICAL",
            },
        ]

        save_scan("192.168.10.0/24", prev_devices, mode="test", db_path=db_path)
        save_scan("192.168.10.0/24", curr_devices, mode="test", db_path=db_path)

        history = get_scan_history(limit=10, db_path=db_path)
        assert len(history) == 2

        diff = compare_scans(curr_devices, prev_devices)
        assert diff["has_new_problems"] is True
        assert len(diff["new_devices"]) == 1
        assert diff["new_devices"][0]["ip"] == "192.168.10.45"
        assert diff["new_ports"][0]["port"] == 23
        assert diff["risk_changes"][0]["delta"] == 55


def test_upgrade7_password_hashing_input_validation_and_jwt_rbac():
    hashed = hash_password("Secret123!")
    assert verify_password("Secret123!", hashed) is True
    assert verify_password("WrongPass", hashed) is False

    assert validate_ip_or_cidr("192.168.1.0/24") == "192.168.1.0/24"
    with pytest.raises(ValueError):
        validate_ip_or_cidr("192.168.1.1; rm -rf /")

    with TestClient(app) as client:
        # Unauthenticated request must fail with 401
        unauth = client.get("/api/history")
        assert unauth.status_code == 401

        # Analyst login succeeds
        res_analyst = client.post(
            "/api/auth/login",
            json={"username": "analyst", "password": "Viewer@2026!"},
        )
        assert res_analyst.status_code == 200
        analyst_token = res_analyst.json()["access_token"]

        # Analyst can view demo mode & history
        demo_res = client.post(
            "/api/scan/demo?persist=false",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert demo_res.status_code == 200
        assert len(demo_res.json()["topology"]["nodes"]) == 5

        # Analyst CANNOT trigger admin-only live discovery (403 Forbidden)
        forbidden = client.post(
            "/api/scan/discover",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"subnet": "127.0.0.1/32"},
        )
        assert forbidden.status_code == 403

        # Admin login succeeds
        res_admin = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "InfoSec@2026!"},
        )
        assert res_admin.status_code == 200
        admin_token = res_admin.json()["access_token"]

        # Invalid CIDR rejected by Pydantic with 422
        bad_cidr = client.post(
            "/api/scan/discover",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"subnet": "bad_input && calc"},
        )
        assert bad_cidr.status_code == 422


def test_flask_dashboard_end_to_end():
    from frontend.app import app as flask_app

    client = flask_app.test_client()

    # Dashboard page renders with security headers
    home = client.get("/")
    assert home.status_code == 200
    assert home.headers.get("X-Frame-Options") == "DENY"
    assert home.headers.get("X-Content-Type-Options") == "nosniff"

    # Unauthenticated scan rejected (401)
    unauth = client.post("/scan/demo")
    assert unauth.status_code == 401

    # Login as Admin
    login_res = client.post(
        "/auth/login",
        json={"username": "admin", "password": "InfoSec@2026!"},
    )
    assert login_res.status_code == 200
    token = login_res.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Run Offline Demo Lab
    demo = client.post("/scan/demo", headers=headers, json={"alert_threshold": 75})
    assert demo.status_code == 200
    payload = demo.get_json()
    assert len(payload["devices"]) == 5
    assert len(payload["topology"]["nodes"]) == 5
    assert len(payload["alerts_triggered"]) >= 1

    # Run AI Security Analyst (Offline Fallback)
    ai_res = client.post(
        "/ai/analyze-network",
        headers=headers,
        json={"devices": payload["devices"]},
    )
    assert ai_res.status_code == 200
    assert "plain_english_summary" in ai_res.get_json()

    # Check History & Alerts
    hist_res = client.get("/history", headers=headers)
    assert hist_res.status_code == 200
    assert len(hist_res.get_json()["scans"]) >= 1

    alert_res = client.get("/alerts", headers=headers)
    assert alert_res.status_code == 200
    assert len(alert_res.get_json()["alerts"]) >= 1

    # Download HTML report
    html_res = client.get(f"/report/download/html?token={token}")
    assert html_res.status_code == 200
    assert b"CISA KEV" in html_res.data

