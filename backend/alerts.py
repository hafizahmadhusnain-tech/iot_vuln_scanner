"""
==============================================================================
MODULE: backend/alerts.py
PURPOSE: Automated Security Alerting via n8n Community Edition Webhooks.
UPGRADE COVERED: #5 Automated Security Alerts (n8n)
SIMPLE LOGIC:
  - After every network scan, checks if any IoT device exceeds the Risk Threshold
    (default >= 75) or has an actively exploited CISA KEV vulnerability.
  - Sends a structured JSON alert payload to the configured n8n Webhook URL.
  - If n8n is not running (offline demo mode), logs the alert payload safely
    in SQLite with status 'SIMULATED_OFFLINE' so the evaluator can inspect it.
==============================================================================
"""

import os
import requests
from datetime import datetime
from typing import List, Dict, Any, Optional

from backend.database import log_alert, get_alert_history


def get_default_webhook_url() -> str:
    return os.environ.get("N8N_WEBHOOK_URL", "").strip()


def get_default_risk_threshold() -> int:
    try:
        return int(os.environ.get("ALERT_RISK_THRESHOLD", "75"))
    except ValueError:
        return 75


def build_n8n_payload(device: Dict[str, Any], scan_id: Optional[int] = None) -> Dict[str, Any]:
    """Builds a clean JSON payload ready for the n8n workflow webhook trigger."""
    cves = device.get("cves", [])
    has_kev = any(c.get("is_kev") for c in cves)
    findings = device.get("findings", [])

    top_issue = (
        findings[0].get("title")
        if findings
        else (f"{cves[0].get('cve_id')} ({cves[0].get('severity')})" if cves else "High composite risk score")
    )

    ai_summary = (
        f"Device {device.get('ip')} ({device.get('vendor')}) scored "
        f"{device.get('risk_score', 0)}/100 ({device.get('risk_level', 'HIGH')}). "
        f"Primary issue: {top_issue}. Isolate on IoT VLAN and apply vendor patches."
    )

    return {
        "event": "IOT_CRITICAL_VULNERABILITY_ALERT",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_id": scan_id,
        "device_ip": device.get("ip"),
        "mac": device.get("mac"),
        "vendor": device.get("vendor"),
        "device_class": device.get("device_class"),
        "risk_score": device.get("risk_score", 0),
        "risk_level": device.get("risk_level", "HIGH"),
        "has_kev": has_kev,
        "open_ports": [p.get("port") for p in device.get("ports", [])],
        "cves": [
            {
                "cve_id": c.get("cve_id"),
                "cvss_score": c.get("cvss_score"),
                "epss_percent": c.get("epss_percent", 0),
                "is_kev": c.get("is_kev", False),
                "severity": c.get("severity"),
            }
            for c in cves
        ],
        "findings_count": len(findings),
        "top_issue": top_issue,
        "ai_summary": ai_summary,
    }


def dispatch_webhook(webhook_url: str, payload: Dict[str, Any], timeout: int = 3) -> Dict[str, Any]:
    """
    Posts the JSON alert to n8n. Returns delivery_status and response_code.
    Never crashes the scanner if n8n is unreachable.
    """
    if not webhook_url:
        return {
            "delivery_status": "SIMULATED_OFFLINE",
            "response_code": 0,
            "message": "No n8n Webhook URL configured — alert logged in Offline Simulation Mode.",
        }

    try:
        resp = requests.post(webhook_url, json=payload, timeout=timeout)
        if 200 <= resp.status_code < 300:
            return {
                "delivery_status": "SENT",
                "response_code": resp.status_code,
                "message": f"Delivered to n8n webhook (HTTP {resp.status_code}).",
            }
        return {
            "delivery_status": "FAILED",
            "response_code": resp.status_code,
            "message": f"n8n webhook returned HTTP {resp.status_code}.",
        }
    except requests.exceptions.RequestException as exc:
        return {
            "delivery_status": "FAILED",
            "response_code": 0,
            "message": f"Could not reach n8n webhook ({exc}). Logged locally.",
        }


def evaluate_and_send_alerts(
    devices: List[Dict[str, Any]],
    scan_id: Optional[int] = None,
    webhook_url: Optional[str] = None,
    threshold: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Checks all scanned devices against the risk threshold or CISA KEV presence
    and dispatches automated alerts to n8n + logs them in SQLite.
    """
    target_url = (webhook_url if webhook_url is not None else get_default_webhook_url()).strip()
    min_score = threshold if threshold is not None else get_default_risk_threshold()

    triggered_alerts = []
    for dev in devices:
        risk_score = int(dev.get("risk_score", 0))
        has_kev = any(c.get("is_kev") for c in dev.get("cves", []))

        if risk_score >= min_score or has_kev:
            payload = build_n8n_payload(dev, scan_id=scan_id)
            result = dispatch_webhook(target_url, payload)

            alert_id = log_alert(
                scan_id=scan_id,
                device_ip=dev.get("ip", "unknown"),
                vendor=dev.get("vendor", "Unknown"),
                risk_score=risk_score,
                severity=dev.get("risk_level", "HIGH"),
                title=payload["top_issue"],
                webhook_url=target_url or "offline://n8n-simulator",
                delivery_status=result["delivery_status"],
                response_code=result["response_code"],
                payload=payload,
            )

            triggered_alerts.append({
                "alert_id": alert_id,
                "device_ip": dev.get("ip"),
                "vendor": dev.get("vendor"),
                "risk_score": risk_score,
                "severity": dev.get("risk_level"),
                "has_kev": has_kev,
                "title": payload["top_issue"],
                "delivery_status": result["delivery_status"],
                "response_code": result["response_code"],
                "message": result["message"],
                "payload": payload,
            })

    return triggered_alerts


def send_test_alert(webhook_url: str = "") -> Dict[str, Any]:
    """Sends a sample critical test payload to verify n8n webhook connectivity."""
    sample_device = {
        "ip": "192.168.10.45",
        "mac": "BC:54:51:88:A1:02",
        "vendor": "Hangzhou Hikvision Digital Technology",
        "device_class": "IP Security Camera / DVR",
        "risk_score": 98,
        "risk_level": "CRITICAL",
        "ports": [{"port": 80}, {"port": 554}],
        "cves": [
            {
                "cve_id": "CVE-2021-36260",
                "cvss_score": 9.8,
                "epss_percent": 97.2,
                "is_kev": True,
                "severity": "CRITICAL",
            }
        ],
        "findings": [
            {"title": "Test Alert: Factory Default Credentials Verified on HTTP (admin:12345)"}
        ],
    }
    payload = build_n8n_payload(sample_device, scan_id=None)
    payload["event"] = "IOT_SCANNER_TEST_ALERT"
    result = dispatch_webhook(webhook_url.strip(), payload)

    alert_id = log_alert(
        scan_id=None,
        device_ip=sample_device["ip"],
        vendor=sample_device["vendor"],
        risk_score=sample_device["risk_score"],
        severity=sample_device["risk_level"],
        title=payload["top_issue"],
        webhook_url=webhook_url.strip() or "offline://n8n-simulator",
        delivery_status=result["delivery_status"],
        response_code=result["response_code"],
        payload=payload,
    )

    return {
        "alert_id": alert_id,
        "delivery_status": result["delivery_status"],
        "response_code": result["response_code"],
        "message": result["message"],
        "payload": payload,
    }
