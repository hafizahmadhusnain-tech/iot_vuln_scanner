"""
==============================================================================
MODULE: scanner/auditor.py
PURPOSE: Security misconfiguration auditing, non-intrusive default credential
         checks, OWASP IoT Top 10 evaluation, and Threat-Intel Risk Scoring.
CONCEPTS COVERED (Course: Information Security):
  1. OWASP IoT Top 10 Framework:
     - I1: Weak, Guessable, or Hardcoded Passwords (factory default credentials).
     - I2: Insecure Network Services (cleartext / vulnerable protocols).
     - I3: Insecure Ecosystem Interfaces (unauthenticated RTSP / UPnP).
     - I7: Insecure Data Transfer (cleartext passwords traveling across LAN).
  2. Non-Intrusive Security Assessment:
     - Verifies vulnerabilities safely without causing Denial of Service (DoS)
       or account lockouts.
  3. Explainable Risk Scoring Engine (CVSS + CISA KEV + EPSS):
     - Combines open dangerous ports, default credentials, CVSS base scores,
       CISA Known Exploited Vulnerabilities (KEV), and EPSS exploit probability
       into a normalized 0-100 Security Risk Index.
==============================================================================
"""

import socket
import requests
from typing import List, Dict, Any

# Top factory default credential pairs for IoT devices (Mirai / OWASP baseline)
COMMON_IOT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "12345"),
    ("admin", "password"),
    ("root", "root"),
    ("root", "admin"),
    ("ubnt", "ubnt"),
]


# ============================================================================
# Audit 1: Insecure Cleartext Protocol Detection (OWASP IoT I2 / I7)
# ============================================================================

def audit_insecure_protocols(open_ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Checks for protocols that transmit credentials or commands unencrypted.
    Cleartext protocols allow passive eavesdropping and MITM credential theft.
    """
    issues = []
    ports_set = {p["port"] for p in open_ports}

    if 23 in ports_set:
        issues.append({
            "category": "Insecure Protocol (OWASP I2)",
            "severity": "HIGH",
            "title": "Unencrypted Telnet Service Exposed (Port 23)",
            "description": "Telnet transmits all keystrokes, commands, and passwords in cleartext. Anyone with network access can sniff credentials or hijack the session.",
            "remediation": "Disable the Telnet daemon immediately. Migrate remote administrative access to SSH with key-based authentication.",
        })

    if 80 in ports_set and 443 not in ports_set:
        issues.append({
            "category": "Insecure Transport (OWASP I7)",
            "severity": "MEDIUM",
            "title": "Cleartext HTTP Web Management (No HTTPS)",
            "description": "The device web interface operates over unencrypted HTTP. Web login passwords and session cookies are vulnerable to sniffing.",
            "remediation": "Enable HTTPS with TLS 1.3 encryption and redirect all HTTP traffic to HTTPS.",
        })

    if 1883 in ports_set and 8883 not in ports_set:
        issues.append({
            "category": "Insecure IoT Protocol (OWASP I7)",
            "severity": "MEDIUM",
            "title": "Unencrypted MQTT Telemetry Broker (Port 1883)",
            "description": "MQTT data packets are transmitted without TLS encryption, allowing eavesdropping on telemetry data or sensor spoofing.",
            "remediation": "Migrate MQTT broker to secure port 8883 (MQTTS) with TLS certificate verification.",
        })

    if 21 in ports_set:
        issues.append({
            "category": "Insecure Protocol (OWASP I2)",
            "severity": "MEDIUM",
            "title": "Legacy FTP Service Exposed (Port 21)",
            "description": "FTP transfers credentials and files in plaintext. Modern environments require SFTP or FTPS.",
            "remediation": "Disable legacy FTP server and use SFTP over SSH instead.",
        })

    if 1900 in ports_set or 5000 in ports_set:
        issues.append({
            "category": "Insecure Interface (OWASP I3)",
            "severity": "LOW",
            "title": "UPnP / Control Endpoint Exposed",
            "description": "Universal Plug and Play (UPnP) can allow rogue devices to automatically open port forwarding rules without authentication.",
            "remediation": "Disable UPnP service unless explicitly required by home automation.",
        })

    return issues


# ============================================================================
# Audit 2: Default Credential Verification (OWASP IoT I1)
# ============================================================================

def test_http_default_credentials(ip: str, port: int = 80, timeout: float = 1.5) -> Dict[str, Any]:
    """Safely tests HTTP Basic Authentication using top factory credentials."""
    url = f"http://{ip}:{port}/"
    headers = {"User-Agent": "IoT-Vuln-Scanner/2.0"}

    for username, password in COMMON_IOT_CREDENTIALS:
        try:
            response = requests.get(url, auth=(username, password), headers=headers, timeout=timeout)
            if response.status_code == 200:
                unauth_res = requests.get(url, headers=headers, timeout=timeout)
                if unauth_res.status_code == 401:
                    return {
                        "vulnerable": True,
                        "protocol": "HTTP",
                        "username": username,
                        "password": password,
                        "url": url,
                    }
        except Exception:
            break

    return {"vulnerable": False}


def test_rtsp_unauthenticated_stream(ip: str, port: int = 554, timeout: float = 1.5) -> Dict[str, Any]:
    """Checks if an IP Camera RTSP video feed is accessible without credentials."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))

        rtsp_req = f"DESCRIBE rtsp://{ip}:{port}/live RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n"
        s.send(rtsp_req.encode("utf-8"))
        data = s.recv(512).decode("utf-8", errors="ignore")
        s.close()

        if "RTSP/1.0 200 OK" in data:
            return {
                "vulnerable": True,
                "protocol": "RTSP",
                "details": "Live video stream is accessible without requiring a password.",
            }
    except Exception:
        pass

    return {"vulnerable": False}


def audit_default_credentials(ip: str, open_ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Orchestrates default credential audits across all open services."""
    findings = []
    ports_set = {p["port"] for p in open_ports}

    if 80 in ports_set or 8080 in ports_set:
        target_port = 80 if 80 in ports_set else 8080
        http_result = test_http_default_credentials(ip, port=target_port)
        if http_result.get("vulnerable"):
            findings.append({
                "category": "Default Credentials (OWASP I1)",
                "severity": "CRITICAL",
                "title": f"Factory Default Credentials Verified on HTTP ({http_result['username']}:{http_result['password']})",
                "description": (
                    f"The device web management interface accepted factory default credentials: "
                    f"Username '{http_result['username']}', Password '{http_result['password']}'. "
                    "This is the exact attack vector exploited by Mirai-style IoT botnets."
                ),
                "remediation": "Log in immediately and change the default administrative password to a strong, unique passphrase.",
            })

    if 554 in ports_set:
        rtsp_result = test_rtsp_unauthenticated_stream(ip, port=554)
        if rtsp_result.get("vulnerable"):
            findings.append({
                "category": "Unauthenticated Video Stream (OWASP I3)",
                "severity": "HIGH",
                "title": "Unauthenticated RTSP Camera Stream Exposed (Port 554)",
                "description": "The RTSP surveillance stream is streaming live video without authentication. Any local user can watch live security camera footage.",
                "remediation": "Enable RTSP Digest Authentication in the camera settings.",
            })

    return findings


# ============================================================================
# Audit 3: Composite Risk Scoring Algorithm (CVSS + KEV + EPSS)
# ============================================================================

def calculate_device_risk_score(
    open_ports: List[Dict[str, Any]],
    cves: List[Dict[str, Any]],
    audit_findings: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Computes an explainable security risk score (0 to 100) based on:
      1. Dangerous Exposed Ports (Telnet +25, HTTP +10, MQTT +10, FTP +10)
      2. Confirmed Default Credentials (+35) or High Audit Findings (+20)
      3. CVEs weighted by CVSS (CRITICAL +30, HIGH +20, MEDIUM +10)
      4. Threat Intelligence Priority:
         - CISA KEV (Actively Exploited in the wild): +15
         - High EPSS Exploit Probability (>= 50%): +10
    """
    score = 0
    factors = []

    # 1. Open Ports Risk
    port_numbers = [p["port"] for p in open_ports]
    if 23 in port_numbers:
        score += 25
        factors.append("Exposed cleartext Telnet service (+25)")
    if 21 in port_numbers:
        score += 10
        factors.append("Exposed unencrypted FTP service (+10)")
    if 1883 in port_numbers:
        score += 10
        factors.append("Exposed cleartext MQTT broker (+10)")
    if 80 in port_numbers and 443 not in port_numbers:
        score += 10
        factors.append("Unencrypted HTTP web management (+10)")

    # 2. Security Audit Findings
    for issue in audit_findings:
        sev = issue.get("severity", "LOW")
        if sev == "CRITICAL":
            score += 35
            factors.append("Confirmed default administrative credentials (+35)")
        elif sev == "HIGH":
            score += 20
            factors.append(f"High-severity security finding: {issue.get('title')} (+20)")

    # 3. CVEs + CISA KEV + EPSS Threat Intelligence
    has_kev = False
    max_epss = 0.0
    for cve in cves:
        cvss = float(cve.get("cvss_score", 5.0))
        cid = cve.get("cve_id", "CVE")
        epss = float(cve.get("epss_score", 0.0))
        max_epss = max(max_epss, epss)

        if cvss >= 9.0:
            score += 30
            factors.append(f"Critical CVE {cid} (CVSS {cvss}) (+30)")
        elif cvss >= 7.0:
            score += 20
            factors.append(f"High CVE {cid} (CVSS {cvss}) (+20)")
        elif cvss >= 4.0:
            score += 10
            factors.append(f"Medium CVE {cid} (CVSS {cvss}) (+10)")

        if cve.get("is_kev"):
            has_kev = True
            score += 15
            factors.append(f"CISA KEV actively exploited vulnerability: {cid} (+15)")
        elif epss >= 0.50:
            score += 10
            factors.append(f"High EPSS exploitation probability ({round(epss * 100, 1)}%): {cid} (+10)")

    final_score = min(score, 100)

    if final_score >= 76:
        risk_level = "CRITICAL"
        color = "#ef4444"
    elif final_score >= 56:
        risk_level = "HIGH"
        color = "#f97316"
    elif final_score >= 26:
        risk_level = "MEDIUM"
        color = "#eab308"
    else:
        risk_level = "LOW"
        color = "#22c55e"

    return {
        "score": final_score,
        "level": risk_level,
        "color": color,
        "has_kev": has_kev,
        "max_epss": round(max_epss, 4),
        "risk_factors": factors,
    }


def run_full_security_audit(
    ip: str,
    open_ports: List[Dict[str, Any]],
    cves: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Unified entry point for device security evaluation."""
    protocol_issues = audit_insecure_protocols(open_ports)
    credential_issues = audit_default_credentials(ip, open_ports)
    all_issues = protocol_issues + credential_issues

    risk_info = calculate_device_risk_score(open_ports, cves, all_issues)

    return {
        "risk_score": risk_info["score"],
        "risk_level": risk_info["level"],
        "risk_color": risk_info["color"],
        "has_kev": risk_info["has_kev"],
        "max_epss": risk_info["max_epss"],
        "risk_factors": risk_info["risk_factors"],
        "findings": all_issues,
    }


if __name__ == "__main__":
    print("=" * 68)
    print("  IoT Vulnerability Scanner - Security Auditor Module")
    print("=" * 68)
    sample_ports = [
        {"port": 23, "service": "telnet", "banner": "BusyBox telnetd", "version": "BusyBox"},
        {"port": 80, "service": "http", "banner": "lighttpd/1.4.35", "version": "lighttpd/1.4.35"},
    ]
    sample_cves = [
        {"cve_id": "CVE-2021-42374", "cvss_score": 8.1, "epss_score": 0.185, "is_kev": False, "severity": "HIGH"}
    ]
    results = run_full_security_audit("127.0.0.1", sample_ports, sample_cves)
    print(f"[+] Risk Score : {results['risk_score']} / 100 ({results['risk_level']})")
    for rf in results["risk_factors"]:
        print(f"    - {rf}")
    print("=" * 68)
