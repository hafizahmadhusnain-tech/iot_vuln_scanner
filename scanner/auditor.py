"""
==============================================================================
MODULE: scanner/auditor.py
PURPOSE: Security misconfiguration auditing, non-intrusive default credential
         checks, and OWASP IoT Top 10 compliance evaluation.
CONCEPTS COVERED (Course: Information Security):
  1. OWASP IoT Top 10 Framework:
     - I1: Weak, Guessable, or Hardcoded Passwords (factory default credentials).
     - I2: Insecure Network Services (cleartext / vulnerable protocols).
     - I3: Insecure Ecosystem Interfaces (unauthenticated RTSP / UPnP).
     - I7: Insecure Data Transfer (cleartext passwords traveling across LAN).
  2. Non-Intrusive Security Assessment:
     - Verifies vulnerabilities safely without causing Denial of Service (DoS)
       or account lockouts.
  3. Explainable Risk Scoring Engine:
     - Formula combines open dangerous ports, default credentials, and CVE CVSS
       scores into a normalized 0-100 Security Risk Index.
==============================================================================
"""

import socket
import base64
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
    In Information Security, cleartext protocols allow passive eavesdropping
    and Man-In-The-Middle (MITM) credential theft.
    """
    issues = []
    ports_set = {p["port"] for p in open_ports}

    # 1. Telnet (Port 23)
    if 23 in ports_set:
        issues.append({
            "category": "Insecure Protocol (OWASP I2)",
            "severity": "HIGH",
            "title": "Unencrypted Telnet Service Exposed (Port 23)",
            "description": "Telnet transmits all keystrokes, commands, and passwords in cleartext. Anyone with network access can sniff credentials or hijack the session.",
            "remediation": "Disable the Telnet daemon immediately. Migrate remote administrative access to SSH with key-based authentication."
        })

    # 2. HTTP without HTTPS (Port 80 open, Port 443 closed)
    if 80 in ports_set and 443 not in ports_set:
        issues.append({
            "category": "Insecure Transport (OWASP I7)",
            "severity": "MEDIUM",
            "title": "Cleartext HTTP Web Management (No HTTPS)",
            "description": "The device web interface operates over unencrypted HTTP. Web login passwords and session cookies are vulnerable to sniffing.",
            "remediation": "Enable HTTPS with TLS 1.3 encryption and redirect all HTTP traffic to HTTPS."
        })

    # 3. Unencrypted MQTT Telemetry (Port 1883 open, 8883 closed)
    if 1883 in ports_set and 8883 not in ports_set:
        issues.append({
            "category": "Insecure IoT Protocol (OWASP I7)",
            "severity": "MEDIUM",
            "title": "Unencrypted MQTT Telemetry Broker (Port 1883)",
            "description": "MQTT data packets are transmitted without TLS encryption, allowing eavesdropping on telemetry data or sensor spoofing.",
            "remediation": "Migrate MQTT broker to secure port 8883 (MQTTS) with TLS certificate verification."
        })

    # 4. Unencrypted FTP (Port 21)
    if 21 in ports_set:
        issues.append({
            "category": "Insecure Protocol (OWASP I2)",
            "severity": "MEDIUM",
            "title": "Legacy FTP Service Exposed (Port 21)",
            "description": "FTP transfers credentials and files in plaintext. Modern environments require SFTP or FTPS.",
            "remediation": "Disable legacy FTP server and use SFTP over SSH instead."
        })

    # 5. UPnP / SSDP (Port 1900 or 5000)
    if 1900 in ports_set or 5000 in ports_set:
        issues.append({
            "category": "Insecure Interface (OWASP I3)",
            "severity": "LOW",
            "title": "UPnP / Control Endpoint Exposed",
            "description": "Universal Plug and Play (UPnP) can allow rogue devices to automatically open port forwarding rules without authentication.",
            "remediation": "Disable UPnP service unless explicitly required by home automation."
        })

    return issues


# ============================================================================
# Audit 2: Default Credential Verification (OWASP IoT I1)
# ============================================================================

def test_http_default_credentials(ip: str, port: int = 80, timeout: float = 1.5) -> Dict[str, Any]:
    """
    Safely tests HTTP Basic Authentication using top factory credentials.
    Returns details if default credentials succeed.
    """
    url = f"http://{ip}:{port}/"
    headers = {"User-Agent": "IoT-Vuln-Scanner/1.0"}

    for username, password in COMMON_IOT_CREDENTIALS:
        try:
            # First check if the page requires authentication (HTTP 401)
            response = requests.get(url, auth=(username, password), headers=headers, timeout=timeout)
            if response.status_code == 200:
                # Need to verify if the page also returned 200 without auth
                unauth_res = requests.get(url, headers=headers, timeout=timeout)
                if unauth_res.status_code == 401:
                    # Verified: 401 without auth, but 200 with default credentials!
                    return {
                        "vulnerable": True,
                        "protocol": "HTTP",
                        "username": username,
                        "password": password,
                        "url": url
                    }
        except Exception:
            break

    return {"vulnerable": False}


def test_rtsp_unauthenticated_stream(ip: str, port: int = 554, timeout: float = 1.5) -> Dict[str, Any]:
    """
    Checks if an IP Camera RTSP video feed is accessible without credentials.
    Sends an RTSP DESCRIBE request; if response is 200 OK instead of 401 Unauthorized,
    the live camera video is publicly exposed on the local network!
    """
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
                "details": "Live video stream is accessible without requiring a password."
            }
    except Exception:
        pass

    return {"vulnerable": False}


def audit_default_credentials(ip: str, open_ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Orchestrates default credential audits across all open services.
    """
    findings = []
    ports_set = {p["port"] for p in open_ports}

    # Test HTTP Web Interface
    if 80 in ports_set or 8080 in ports_set:
        target_port = 80 if 80 in ports_set else 8080
        http_result = test_http_default_credentials(ip, port=target_port)
        if http_result.get("vulnerable"):
            findings.append({
                "category": "Default Credentials (OWASP I1)",
                "severity": "CRITICAL",
                "title": f"Factory Default Credentials Verified on HTTP ({http_result['username']}:{http_result['password']})",
                "description": f"The device web management interface accepted factory default credentials: Username '{http_result['username']}', Password '{http_result['password']}'. This is the exact attack vector exploited by Mirai-style IoT botnets.",
                "remediation": "Log in immediately and change the default administrative password to a strong, unique passphrase."
            })

    # Test RTSP Video Stream
    if 554 in ports_set:
        rtsp_result = test_rtsp_unauthenticated_stream(ip, port=554)
        if rtsp_result.get("vulnerable"):
            findings.append({
                "category": "Unauthenticated Video Stream (OWASP I3)",
                "severity": "HIGH",
                "title": "Unauthenticated RTSP Camera Stream Exposed (Port 554)",
                "description": "The RTSP surveillance stream is streaming live video without authentication. Any local user can watch live security camera footage.",
                "remediation": "Enable RTSP Digest Authentication in the camera settings."
            })

    return findings


# ============================================================================
# Audit 3: Composite Risk Scoring Algorithm (Course: Information Security)
# ============================================================================

def calculate_device_risk_score(
    open_ports: List[Dict[str, Any]],
    cves: List[Dict[str, Any]],
    audit_findings: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Computes an explainable, academic security risk score (0 to 100) based on:
      1. Dangerous Exposed Ports (Telnet +25, HTTP +10, MQTT +10)
      2. Confirmed Default Credentials or Unauthenticated Streams (+35)
      3. Associated CVEs weighted by CVSS base score (CRITICAL +30, HIGH +20, etc.)

    Risk Levels:
      0  - 25  : LOW (Good security posture)
      26 - 55  : MEDIUM (Minor misconfigurations or outdated services)
      56 - 75  : HIGH (Major vulnerabilities or cleartext remote access)
      76 - 100 : CRITICAL (Default credentials or unauthenticated RCE CVEs)
    """
    score = 0
    factors = []

    # 1. Evaluate Open Ports Risk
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

    # 2. Evaluate Security Audit Findings (e.g. Default Credentials)
    for issue in audit_findings:
        sev = issue.get("severity", "LOW")
        if sev == "CRITICAL":
            score += 35
            factors.append("Confirmed default administrative credentials (+35)")
        elif sev == "HIGH":
            score += 20
            factors.append(f"High-severity security finding: {issue.get('title')} (+20)")

    # 3. Evaluate CVEs
    for cve in cves:
        cvss = cve.get("cvss_score", 5.0)
        if cvss >= 9.0:
            score += 30
            factors.append(f"Critical CVE {cve.get('cve_id')} (CVSS {cvss}) (+30)")
        elif cvss >= 7.0:
            score += 20
            factors.append(f"High CVE {cve.get('cve_id')} (CVSS {cvss}) (+20)")
        elif cvss >= 4.0:
            score += 10
            factors.append(f"Medium CVE {cve.get('cve_id')} (CVSS {cvss}) (+10)")

    # Cap score at 100
    final_score = min(score, 100)

    # Classify Risk Level
    if final_score >= 76:
        risk_level = "CRITICAL"
        color = "#ff4b4b"  # Red
    elif final_score >= 56:
        risk_level = "HIGH"
        color = "#ffa500"  # Orange
    elif final_score >= 26:
        risk_level = "MEDIUM"
        color = "#f0ad4e"  # Yellow
    else:
        risk_level = "LOW"
        color = "#00c853"  # Green

    return {
        "score": final_score,
        "level": risk_level,
        "color": color,
        "risk_factors": factors
    }


def run_full_security_audit(
    ip: str,
    open_ports: List[Dict[str, Any]],
    cves: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Unified entry point for device security evaluation:
    Combines protocol checks, credential audits, and risk score calculation.
    """
    # Run protocol auditing
    protocol_issues = audit_insecure_protocols(open_ports)

    # Run default credential auditing
    credential_issues = audit_default_credentials(ip, open_ports)

    all_issues = protocol_issues + credential_issues

    # Compute composite risk score
    risk_info = calculate_device_risk_score(open_ports, cves, all_issues)

    return {
        "risk_score": risk_info["score"],
        "risk_level": risk_info["level"],
        "risk_color": risk_info["color"],
        "risk_factors": risk_info["risk_factors"],
        "findings": all_issues
    }


# ==============================================================================
# Standalone CLI Test Runner
# Allows the student/instructor to test the auditor independently:
#   python scanner/auditor.py
# ==============================================================================
if __name__ == "__main__":
    print("=" * 65)
    print("  IoT Vulnerability Scanner - Security Auditor Module")
    print("=" * 65)

    # Test sample with simulated open ports
    sample_ports = [
        {"port": 23, "service": "telnet", "banner": "BusyBox telnetd", "version": "BusyBox"},
        {"port": 80, "service": "http", "banner": "lighttpd/1.4.35", "version": "lighttpd/1.4.35"}
    ]
    sample_cves = [
        {"cve_id": "CVE-2021-42374", "cvss_score": 8.1, "severity": "HIGH"}
    ]

    print("[*] Running audit on simulated IoT device with Telnet & HTTP...")
    results = run_full_security_audit("127.0.0.1", sample_ports, sample_cves)

    print(f"\n[+] Calculated Risk Score : {results['risk_score']} / 100 ({results['risk_level']})")
    print("[*] Risk Factors Contributing:")
    for rf in results["risk_factors"]:
        print(f"    - {rf}")

    print("\n[*] Audit Findings:")
    for f in results["findings"]:
        print(f"    [{f['severity']}] {f['title']}")
        print(f"      Remediation: {f['remediation']}")
    print("=" * 65)
