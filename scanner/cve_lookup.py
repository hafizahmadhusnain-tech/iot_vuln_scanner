"""
==============================================================================
MODULE: scanner/cve_lookup.py
PURPOSE: Query and correlate identified services/versions with known CVEs
         using the National Vulnerability Database (NVD) REST API and a
         curated offline IoT vulnerability knowledge base.
CONCEPTS COVERED (Course: Information Security):
  1. Vulnerability Management Lifecycle:
     - Identification -> Correlation -> Severity Scoring (CVSS) -> Remediation.
  2. National Vulnerability Database (NVD) & CVEs:
     - CVE: Common Vulnerabilities and Exposures (standardized identifier).
     - CVSS: Common Vulnerability Scoring System (0.0 to 10.0 scale):
       * 9.0 - 10.0: CRITICAL (Unauthenticated Remote Code Execution / Auth Bypass)
       * 7.0 - 8.9 : HIGH (Privilege escalation, remote exploitation)
       * 4.0 - 6.9 : MEDIUM (Denial of Service, information disclosure)
       * 0.1 - 3.9 : LOW (Minor reconnaissance value)
  3. Hybrid API + Offline Resilience:
     - NVD API 2.0 enforces strict rate limits (5 requests per 30s) without an API key.
     - A built-in offline database guarantees instant, dependable results during
       demonstrations, offline evaluations, or when NVD throttles requests.
==============================================================================
"""

import time
import requests
from typing import List, Dict, Any

# NVD REST API 2.0 Endpoint
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# In-memory query cache to avoid redundant network calls
CVE_CACHE: Dict[str, List[Dict[str, Any]]] = {}

# ============================================================================
# Curated Offline IoT Vulnerability Knowledge Base
# High-impact vulnerabilities commonly present in embedded and IoT hardware
# ============================================================================
OFFLINE_IOT_CVE_DATABASE: List[Dict[str, Any]] = [
    # 1. Hikvision IP Cameras
    {
        "cve_id": "CVE-2021-36260",
        "service_keywords": ["hikvision", "hikvision camera", "dvr", "ip camera"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Critical command injection vulnerability in Hikvision web server. Allows unauthenticated remote attackers to execute arbitrary code with root privileges.",
        "remediation": "Upgrade Hikvision camera firmware immediately to the latest patched release from the official vendor portal."
    },
    {
        "cve_id": "CVE-2017-7921",
        "service_keywords": ["hikvision", "hikvision camera"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Improper authentication vulnerability in Hikvision IP cameras. Allows remote attackers to bypass authentication and retrieve camera snapshots or configurations.",
        "remediation": "Update camera firmware and place IP cameras on an isolated surveillance VLAN."
    },

    # 2. Dahua Technology IP Cameras & NVRs
    {
        "cve_id": "CVE-2021-33044",
        "service_keywords": ["dahua", "dahua-dvr", "37777"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Authentication bypass vulnerability in Dahua DVR/NVR network communication module during identity verification process.",
        "remediation": "Apply Dahua security advisory firmware update and disable external port forwarding."
    },

    # 3. BusyBox / Embedded Telnet
    {
        "cve_id": "CVE-2021-42374",
        "service_keywords": ["busybox", "telnet", "telnetd"],
        "cvss_score": 8.1,
        "severity": "HIGH",
        "description": "Out-of-bounds read vulnerability in BusyBox ash shell when handling command evaluation, leading to denial of service or code execution.",
        "remediation": "Disable legacy Telnet. Migrate remote access to SSH with key-based authentication."
    },
    {
        "cve_id": "CVE-2016-6301",
        "service_keywords": ["busybox", "ntp"],
        "cvss_score": 7.5,
        "severity": "HIGH",
        "description": "Denial of service and packet amplification vulnerability in BusyBox NTP server implementation.",
        "remediation": "Update BusyBox package or restrict NTP access to trusted local subnets."
    },

    # 4. Lighttpd Embedded Web Server
    {
        "cve_id": "CVE-2022-22707",
        "service_keywords": ["lighttpd", "lighttpd/1.4"],
        "cvss_score": 7.5,
        "severity": "HIGH",
        "description": "Out-of-bounds memory write flaw in lighttpd mod_auth module, allowing potential denial of service or remote memory corruption.",
        "remediation": "Upgrade lighttpd to version 1.4.64 or higher."
    },

    # 5. OpenSSH Remote Administration
    {
        "cve_id": "CVE-2023-38408",
        "service_keywords": ["openssh", "ssh-2.0-openssh"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Remote code execution flaw in OpenSSH ssh-agent via forwarded PKCS#11 providers.",
        "remediation": "Upgrade OpenSSH to version 9.3p2 or newer and disable agent forwarding for untrusted hosts."
    },
    {
        "cve_id": "CVE-2020-15778",
        "service_keywords": ["openssh", "ssh-2.0-openssh_7", "ssh-2.0-openssh_8"],
        "cvss_score": 7.8,
        "severity": "HIGH",
        "description": "Command injection vulnerability in OpenSSH scp utility via backtick shell interpolation.",
        "remediation": "Switch from scp to sftp or rsync, or upgrade to OpenSSH 8.8+ where scp uses SFTP protocol by default."
    },

    # 6. GoAhead Embedded Web Server (Used in routers, printers, cameras)
    {
        "cve_id": "CVE-2017-17562",
        "service_keywords": ["goahead", "goahead-webs"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Remote code execution flaw in Embedthis GoAhead web server due to untrusted environment variable initialization (LD_PRELOAD).",
        "remediation": "Update GoAhead server to 3.6.5 or 4.0.0 and disable unused CGI endpoints."
    },

    # 7. Mosquitto / HiveMQ MQTT Brokers
    {
        "cve_id": "CVE-2021-34434",
        "service_keywords": ["mqtt", "mosquitto"],
        "cvss_score": 7.5,
        "severity": "HIGH",
        "description": "Denial of service flaw in Eclipse Mosquitto when processing malformed MQTT CONNACK packets.",
        "remediation": "Upgrade Mosquitto broker to 2.0.12 or newer. Enforce TLS and client certificate authentication."
    },

    # 8. RomPager / Allegro (Misfortune Cookie Router Flaw)
    {
        "cve_id": "CVE-2014-9222",
        "service_keywords": ["rompager", "allegro", "zyxel", "tp-link"],
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "description": "Misfortune Cookie: Memory corruption vulnerability in Allegro RomPager web server. Allows remote attackers to gain administrator rights over residential routers.",
        "remediation": "Update router firmware to replace vulnerable RomPager stack; disable WAN management."
    },

    # 9. UPnP / MiniUPnPd Flaws
    {
        "cve_id": "CVE-2019-12109",
        "service_keywords": ["upnp", "miniupnpd", "5000"],
        "cvss_score": 8.8,
        "severity": "HIGH",
        "description": "Stack buffer overflow in MiniUPnPd when parsing SOAP HTTP requests, permitting remote denial of service or arbitrary code execution.",
        "remediation": "Disable UPnP on routers and IoT devices; UPnP frequently punches holes through firewalls without user consent."
    },

    # 10. Apache HTTP Server
    {
        "cve_id": "CVE-2021-41773",
        "service_keywords": ["apache/2.4.49", "apache/2.4.50"],
        "cvss_score": 7.5,
        "severity": "HIGH",
        "description": "Path traversal flaw in Apache HTTP Server 2.4.49 allowing unauthorized file reading and remote code execution if mod_cgi is enabled.",
        "remediation": "Upgrade Apache HTTP Server to version 2.4.51 or later."
    }
]


def score_to_severity(score: float) -> str:
    """
    Translates a numerical CVSS v3.1 score (0.0 - 10.0) into its qualitative rating.
    """
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0.0:
        return "LOW"
    return "INFORMATIONAL"


def query_offline_cves(query: str) -> List[Dict[str, Any]]:
    """
    Searches the internal curated IoT vulnerability knowledge base.
    Simple, instant, and reliable when offline.
    """
    query_lower = query.lower().strip()
    matched_cves = []

    for entry in OFFLINE_IOT_CVE_DATABASE:
        for keyword in entry["service_keywords"]:
            if keyword in query_lower or query_lower in keyword:
                matched_cves.append({
                    "cve_id": entry["cve_id"],
                    "cvss_score": entry["cvss_score"],
                    "severity": entry["severity"],
                    "description": entry["description"],
                    "remediation": entry["remediation"],
                    "source": "Offline Curated IoT Knowledge Base"
                })
                break

    return matched_cves


def query_nvd_api(query: str, max_results: int = 3, timeout: int = 4) -> List[Dict[str, Any]]:
    """
    Queries the live NIST National Vulnerability Database (NVD) REST API 2.0.
    Falls back gracefully if the API is offline, times out, or triggers rate limits.
    """
    cves = []
    # Clean query to concise keywords (e.g. "lighttpd 1.4" or "OpenSSH")
    clean_keyword = query.strip()
    # Filter out generic words that flood NVD with useless results
    if clean_keyword.lower() in ("http", "tcp", "unknown", "open", ""):
        return cves

    params = {
        "keywordSearch": clean_keyword,
        "resultsPerPage": max_results
    }
    headers = {
        "User-Agent": "IoT-Vuln-Scanner/1.0 (Course: Information Security)"
    }

    try:
        response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=timeout)
        if response.status_code == 200:
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])

            for item in vulnerabilities:
                cve_data = item.get("cve", {})
                cve_id = cve_data.get("id", "Unknown-CVE")

                # Extract description
                descriptions = cve_data.get("descriptions", [])
                desc_text = "No description provided."
                for d in descriptions:
                    if d.get("lang") == "en":
                        desc_text = d.get("value", "")
                        break

                # Extract CVSS v3.1 score and severity
                metrics = cve_data.get("metrics", {})
                cvss_metrics = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])

                if cvss_metrics:
                    cvss_data = cvss_metrics[0].get("cvssData", {})
                    base_score = float(cvss_data.get("baseScore", 5.0))
                    severity = cvss_data.get("baseSeverity", score_to_severity(base_score)).upper()
                else:
                    base_score = 5.0
                    severity = "MEDIUM"

                cves.append({
                    "cve_id": cve_id,
                    "cvss_score": base_score,
                    "severity": severity,
                    "description": desc_text[:300] + ("..." if len(desc_text) > 300 else ""),
                    "remediation": f"Review official advisory for {cve_id} and update software to patched vendor release.",
                    "source": "NIST NVD REST API 2.0"
                })

    except requests.exceptions.RequestException as e:
        # Expected if internet is offline, firewall blocks it, or NVD rate limit triggers
        pass

    return cves


def lookup_cves_for_service(service_name: str, banner: str = "", version: str = "") -> List[Dict[str, Any]]:
    """
    Main CVE lookup entry point.
    Combines queries across service name, version, and banner.
    Checks memory cache first, then offline database, then online NVD API.
    """
    # Synthesize search terms
    search_terms = []
    if version and version.lower() not in ("unknown", "open"):
        search_terms.append(version)
    if banner and banner != version:
        search_terms.append(banner)
    if service_name and service_name not in search_terms:
        search_terms.append(service_name)

    combined_key = " ".join(search_terms).lower().strip()
    if not combined_key:
        return []

    # Check cache
    if combined_key in CVE_CACHE:
        return CVE_CACHE[combined_key]

    results = []
    seen_ids = set()

    # Step 1: Check offline curated database (fast, high precision)
    offline_matches = query_offline_cves(combined_key)
    for cve in offline_matches:
        if cve["cve_id"] not in seen_ids:
            seen_ids.add(cve["cve_id"])
            results.append(cve)

    # Step 2: If offline database had no matches or we want additional CVEs, query online NVD
    if len(results) < 2:
        # Choose the best search query for NVD
        best_query = version if version and version.lower() != "unknown" else service_name
        online_matches = query_nvd_api(best_query)
        for cve in online_matches:
            if cve["cve_id"] not in seen_ids:
                seen_ids.add(cve["cve_id"])
                results.append(cve)

    # Sort results by CVSS score descending (highest risk first)
    results.sort(key=lambda x: x["cvss_score"], reverse=True)

    # Store in cache
    CVE_CACHE[combined_key] = results
    return results


# ==============================================================================
# Standalone CLI Test Runner
# Allows the student/instructor to test CVE lookups independently:
#   python scanner/cve_lookup.py "Hikvision Camera"
# ==============================================================================
if __name__ == "__main__":
    import sys
    test_query = sys.argv[1] if len(sys.argv) > 1 else "Hikvision Camera"
    print("=" * 65)
    print("  IoT Vulnerability Scanner - CVE Correlation & NVD Engine")
    print("=" * 65)
    print(f"[*] Querying Vulnerabilities for: '{test_query}'...")

    findings = lookup_cves_for_service(service_name=test_query, banner=test_query)
    print(f"[+] Total Matched CVEs: {len(findings)}\n")

    for f in findings:
        print(f"[{f['severity']}] {f['cve_id']} (CVSS: {f['cvss_score']}) - Source: {f['source']}")
        print(f"    Description: {f['description']}")
        print(f"    Remediation: {f['remediation']}\n")
    print("=" * 65)
