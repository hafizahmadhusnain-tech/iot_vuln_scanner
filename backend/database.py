"""
==============================================================================
MODULE: backend/database.py
PURPOSE: SQLite database layer for Security History, Drift/Change Detection,
         User Access Control storage, and n8n Alert Audit Logs.
UPGRADE COVERED: #6 Security History (SQLite + FastAPI)
SIMPLE LOGIC:
  - Stores every scan snapshot in SQLite (`data/scanner_history.db`).
  - Tracks per-device ports, CVEs, and risk scores over time.
  - Compares the latest scan against the previous scan to automatically detect
    NEW devices (rogue IoT), NEW open ports, NEW CVEs, and risk increases.
==============================================================================
"""

import os
import json
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

DEFAULT_DB_PATH = os.environ.get(
    "SCANNER_DB_PATH",
    os.path.join(DATA_DIR, "scanner_history.db")
)


def get_db_path(db_path: Optional[str] = None) -> str:
    """Resolves SQLite database path dynamically so tests & env overrides always work."""
    return db_path or os.environ.get("SCANNER_DB_PATH") or DEFAULT_DB_PATH


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Opens a SQLite connection with dictionary-like row access."""
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """
    Creates the SQLite tables if they do not already exist.
    Safe to call multiple times at startup.
    """
    conn = get_connection(db_path)
    cursor = conn.cursor()

    # 1. Master table of network scan runs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            subnet TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'live',
            total_devices INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            total_cves INTEGER NOT NULL DEFAULT 0,
            kev_count INTEGER NOT NULL DEFAULT 0,
            avg_risk_score REAL NOT NULL DEFAULT 0.0,
            initiated_by TEXT NOT NULL DEFAULT 'system',
            devices_json TEXT NOT NULL
        );
    """)

    # 2. Per-device historical records linked to each scan
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS device_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            mac TEXT NOT NULL,
            vendor TEXT NOT NULL,
            device_class TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            open_ports_json TEXT NOT NULL,
            cves_json TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );
    """)

    # 3. Alert audit log (n8n automated security alerts)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            timestamp TEXT NOT NULL,
            device_ip TEXT NOT NULL,
            vendor TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            webhook_url TEXT NOT NULL,
            delivery_status TEXT NOT NULL,
            response_code INTEGER DEFAULT 0,
            payload_json TEXT NOT NULL
        );
    """)

    # 4. Users table for JWT Access Control (Upgrade #7)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            full_name TEXT NOT NULL DEFAULT 'Security User',
            created_at TEXT NOT NULL
        );
    """)

    conn.commit()
    conn.close()


def _summarize_devices(devices: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculates summary metrics from a list of scanned device dicts."""
    total_devices = len(devices)
    critical = sum(1 for d in devices if d.get("risk_level") == "CRITICAL")
    high = sum(1 for d in devices if d.get("risk_level") == "HIGH")
    medium = sum(1 for d in devices if d.get("risk_level") == "MEDIUM")
    low = sum(1 for d in devices if d.get("risk_level") == "LOW")
    total_cves = sum(len(d.get("cves", [])) for d in devices)

    kev_count = 0
    for d in devices:
        for c in d.get("cves", []):
            if c.get("is_kev"):
                kev_count += 1

    avg_risk = round(
        sum(d.get("risk_score", 0) for d in devices) / total_devices, 1
    ) if total_devices > 0 else 0.0

    return {
        "total_devices": total_devices,
        "critical_count": critical,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "total_cves": total_cves,
        "kev_count": kev_count,
        "avg_risk_score": avg_risk,
    }


def save_scan(
    subnet: str,
    devices: List[Dict[str, Any]],
    mode: str = "live",
    initiated_by: str = "admin",
    timestamp: Optional[str] = None,
    db_path: Optional[str] = None
) -> int:
    """
    Saves a completed network scan and all discovered devices into SQLite.
    Returns the newly created scan_id.
    """
    init_db(db_path)
    ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary = _summarize_devices(devices)

    conn = get_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans (
            timestamp, subnet, mode, total_devices,
            critical_count, high_count, medium_count, low_count,
            total_cves, kev_count, avg_risk_score, initiated_by, devices_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        ts,
        subnet,
        mode,
        summary["total_devices"],
        summary["critical_count"],
        summary["high_count"],
        summary["medium_count"],
        summary["low_count"],
        summary["total_cves"],
        summary["kev_count"],
        summary["avg_risk_score"],
        initiated_by,
        json.dumps(devices),
    ))

    scan_id = cursor.lastrowid

    # Save per-device rows for easy querying and trend charts
    for d in devices:
        cursor.execute("""
            INSERT INTO device_history (
                scan_id, ip, mac, vendor, device_class,
                risk_score, risk_level, open_ports_json, cves_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            d.get("ip", "0.0.0.0"),
            d.get("mac", "UNKNOWN"),
            d.get("vendor", "Unknown Vendor"),
            d.get("device_class", "IoT Device"),
            int(d.get("risk_score", 0)),
            d.get("risk_level", "LOW"),
            json.dumps(d.get("ports", [])),
            json.dumps(d.get("cves", [])),
        ))

    conn.commit()
    conn.close()
    return scan_id


def get_scan_history(limit: int = 20, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns a chronological list of past scans (newest first)."""
    init_db(db_path)
    conn = get_connection(db_path)
    rows = conn.execute("""
        SELECT id, timestamp, subnet, mode, total_devices,
               critical_count, high_count, medium_count, low_count,
               total_cves, kev_count, avg_risk_score, initiated_by
        FROM scans
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetches a full scan record including all device details."""
    init_db(db_path)
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    record = dict(row)
    record["devices"] = json.loads(record.pop("devices_json", "[]"))
    return record


def compare_scans(
    current_devices: List[Dict[str, Any]],
    previous_devices: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Compares two sets of scanned devices to detect security drift:
      - Newly joined devices (potential unauthorized / rogue IoT devices)
      - Disconnected / offline devices
      - Newly opened TCP ports on existing devices (new attack surface)
      - Closed ports (resolved attack surface)
      - Newly discovered CVEs
      - Risk score increases or decreases
    """
    def _device_key(dev: Dict[str, Any]) -> str:
        mac = (dev.get("mac") or "").upper()
        if mac and mac not in ("UNKNOWN", "HOST-LOOPBACK", "N/A"):
            return mac
        return dev.get("ip", "unknown")

    prev_map = {_device_key(d): d for d in previous_devices}
    curr_map = {_device_key(d): d for d in current_devices}

    new_devices = []
    removed_devices = []
    new_ports = []
    closed_ports = []
    new_cves = []
    risk_changes = []

    # Check current devices against previous baseline
    for key, curr_dev in curr_map.items():
        if key not in prev_map:
            new_devices.append({
                "ip": curr_dev.get("ip"),
                "mac": curr_dev.get("mac"),
                "vendor": curr_dev.get("vendor"),
                "risk_score": curr_dev.get("risk_score", 0),
                "risk_level": curr_dev.get("risk_level", "LOW"),
            })
            continue

        prev_dev = prev_map[key]

        # Compare open ports
        prev_port_set = {p["port"] for p in prev_dev.get("ports", [])}
        curr_port_map = {p["port"]: p for p in curr_dev.get("ports", [])}
        for port_num, p_info in curr_port_map.items():
            if port_num not in prev_port_set:
                new_ports.append({
                    "ip": curr_dev.get("ip"),
                    "vendor": curr_dev.get("vendor"),
                    "port": port_num,
                    "service": p_info.get("service", "unknown"),
                })

        for port_num in prev_port_set:
            if port_num not in curr_port_map:
                closed_ports.append({
                    "ip": curr_dev.get("ip"),
                    "vendor": curr_dev.get("vendor"),
                    "port": port_num,
                })

        # Compare CVEs
        prev_cve_ids = {c.get("cve_id") for c in prev_dev.get("cves", [])}
        for c in curr_dev.get("cves", []):
            if c.get("cve_id") not in prev_cve_ids:
                new_cves.append({
                    "ip": curr_dev.get("ip"),
                    "vendor": curr_dev.get("vendor"),
                    "cve_id": c.get("cve_id"),
                    "severity": c.get("severity"),
                    "is_kev": c.get("is_kev", False),
                })

        # Compare risk score delta
        old_score = int(prev_dev.get("risk_score", 0))
        new_score = int(curr_dev.get("risk_score", 0))
        if old_score != new_score:
            risk_changes.append({
                "ip": curr_dev.get("ip"),
                "vendor": curr_dev.get("vendor"),
                "old_score": old_score,
                "new_score": new_score,
                "delta": new_score - old_score,
            })

    # Check devices that went offline
    for key, prev_dev in prev_map.items():
        if key not in curr_map:
            removed_devices.append({
                "ip": prev_dev.get("ip"),
                "mac": prev_dev.get("mac"),
                "vendor": prev_dev.get("vendor"),
            })

    has_new_problems = bool(
        new_devices or new_ports or new_cves
        or any(r["delta"] > 0 for r in risk_changes)
    )

    return {
        "has_baseline": True,
        "has_new_problems": has_new_problems,
        "new_devices": new_devices,
        "removed_devices": removed_devices,
        "new_ports": new_ports,
        "closed_ports": closed_ports,
        "new_cves": new_cves,
        "risk_changes": risk_changes,
    }


def detect_drift_for_scan(scan_id: int, db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Compares a specific scan (scan_id) against the immediately preceding scan
    with the same or any subnet in SQLite.
    """
    init_db(db_path)
    conn = get_connection(db_path)
    curr_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not curr_row:
        conn.close()
        return {"has_baseline": False, "message": "Scan not found."}

    prev_row = conn.execute(
        "SELECT * FROM scans WHERE id < ? ORDER BY id DESC LIMIT 1",
        (scan_id,)
    ).fetchone()
    conn.close()

    if not prev_row:
        return {
            "has_baseline": False,
            "has_new_problems": False,
            "message": "First recorded scan — established as security baseline.",
            "new_devices": [],
            "removed_devices": [],
            "new_ports": [],
            "closed_ports": [],
            "new_cves": [],
            "risk_changes": [],
        }

    curr_devices = json.loads(curr_row["devices_json"])
    prev_devices = json.loads(prev_row["devices_json"])
    diff = compare_scans(curr_devices, prev_devices)
    diff["compared_against_scan_id"] = prev_row["id"]
    diff["compared_against_timestamp"] = prev_row["timestamp"]
    return diff


def ensure_demo_baseline(db_path: Optional[str] = None) -> None:
    """
    Seeds a realistic historical baseline scan ONLY if the database has no scans yet.
    That way, running Demo Mode immediately demonstrates Security History & Drift Detection
    (e.g., detecting a newly connected Hikvision camera and a newly opened Telnet port).
    """
    init_db(db_path)
    conn = get_connection(db_path)
    count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    conn.close()

    if count > 0:
        return

    yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    baseline_devices = [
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
            ],
            "cves": [
                {
                    "cve_id": "CVE-2014-9222",
                    "cvss_score": 9.8,
                    "severity": "CRITICAL",
                    "is_kev": False,
                    "epss_score": 0.918,
                    "description": "Misfortune Cookie: Memory corruption vulnerability in Allegro RomPager web server.",
                    "remediation": "Update router firmware; disable WAN management.",
                    "source": "Offline Curated IoT Knowledge Base",
                }
            ],
            "findings": [],
            "risk_score": 70,
            "risk_level": "HIGH",
            "risk_color": "#ffa500",
            "risk_factors": ["Baseline router scan"]
        },
        {
            "ip": "192.168.10.72",
            "mac": "B8:27:EB:43:91:DC",
            "vendor": "Raspberry Pi Foundation",
            "device_class": "Single Board Computer",
            "is_gateway": False,
            "is_self": False,
            "ports": [
                {"port": 22, "state": "open", "protocol": "tcp", "service": "ssh", "banner": "SSH-2.0-OpenSSH_7.4p1 Raspbian", "version": "OpenSSH 7.4p1"}
            ],
            "cves": [],
            "findings": [],
            "risk_score": 20,
            "risk_level": "LOW",
            "risk_color": "#00c853",
            "risk_factors": ["SSH only in baseline"]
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

    save_scan(
        subnet="192.168.10.0/24 (Baseline Audit)",
        devices=baseline_devices,
        mode="demo-baseline",
        initiated_by="scheduler",
        timestamp=yesterday,
        db_path=db_path,
    )


def log_alert(
    scan_id: Optional[int],
    device_ip: str,
    vendor: str,
    risk_score: int,
    severity: str,
    title: str,
    webhook_url: str,
    delivery_status: str,
    response_code: int,
    payload: Dict[str, Any],
    db_path: Optional[str] = None
) -> int:
    """Logs an n8n automated security alert attempt into SQLite."""
    init_db(db_path)
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO alerts (
            scan_id, timestamp, device_ip, vendor, risk_score,
            severity, title, webhook_url, delivery_status, response_code, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        device_ip,
        vendor,
        risk_score,
        severity,
        title,
        webhook_url,
        delivery_status,
        response_code,
        json.dumps(payload),
    ))
    alert_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return alert_id


def get_alert_history(limit: int = 30, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns recent security alert logs."""
    init_db(db_path)
    conn = get_connection(db_path)
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        item = dict(r)
        item["payload"] = json.loads(item.pop("payload_json", "{}"))
        result.append(item)
    return result
