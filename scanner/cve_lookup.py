"""
==============================================================================
MODULE: scanner/cve_lookup.py
PURPOSE: Advanced Vulnerability Intelligence combining:
         1. NIST NVD REST API 2.0 (CVE details & CVSS scores)
         2. CISA KEV API (Known Exploited Vulnerabilities catalog)
         3. FIRST.org EPSS API (Exploit Prediction Scoring System)
         4. Curated Offline IoT Vulnerability Cache (resilient offline/demo mode)
UPGRADE COVERED: #2 Advanced Vulnerability Intelligence (NVD + CISA KEV + EPSS)
SIMPLE LOGIC:
  - Finds known CVEs for each discovered software banner.
  - Checks if CISA lists the CVE as actively exploited in the real world (KEV).
  - Fetches EPSS probability (0% to 100% chance of attack in the next 30 days).
  - Sorts vulnerabilities so actively exploited ones always appear at the top.
==============================================================================
"""

import os
import time
import requests
from typing import List, Dict, Any, Set

# External Threat Intelligence API Endpoints (all free / zero-cost)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

# In-memory caches to keep scans fast and respect API rate limits
CVE_CACHE: Dict[str, List[Dict[str, Any]]] = {}
EPSS_CACHE: Dict[str, Dict[str, float]] = {}
_KEV_CATALOG_CACHE: Dict[str, Any] = {
    "loaded": False,
    "loaded_at": 0.0,
    "entries": {},  # cve_id -> {"date_added": ..., "due_date": ..., "ransomware": ...}
}

# Offline fallback set of well-known IoT CISA KEV entries (used only if internet is offline)
OFFLINE_KEV_FALLBACK: Dict[str, Dict[str, str]] = {
    "CVE-2021-36260": {
        "date_added": "2022-01-10",
        "due_date": "2022-01-24",
        "ransomware": "Unknown",
        "notes": "Hikvision Web Server Command Injection (Actively Exploited)",
    },
    "CVE-2021-41773": {
        "date_added": "2021-11-03",
        "due_date": "2021-11-17",
        "ransomware": "Unknown",
        "notes": "Apache HTTP Server 2.4.49 Path Traversal & RCE",
    },
    "CVE-2017-7921": {
        "date_added": "2021-11-03",
        "due_date": "2022-05-03",
        "ransomware": "Unknown",
        "notes": "Hikvision IP Camera Improper Authentication Bypass",
    },
    "CVE-2021-33044": {
        "date_added": "2022-05-24",
        "due_date": "2022-06-14",
        "ransomware": "Unknown",
        "notes": "Dahua IP Camera / NVR Authentication Bypass",
    },
}

# ============================================================================
# Curated Offline IoT Vulnerability Knowledge Base
# High-impact vulnerabilities commonly present in embedded and IoT hardware
# ============================================================================
OFFLINE_IOT_CVE_DATABASE: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-36260",
        "service_keywords": ["hikvision", "hikvision camera", "dvr", "ip camera"],
        "cvss_score": 9.8,
        "epss_score": 0.972,
        "epss_percentile": 0.998,
        "severity": "CRITICAL",
        "description": "Critical command injection vulnerability in Hikvision web server. Allows unauthenticated remote attackers to execute arbitrary code with root privileges.",
        "remediation": "Upgrade Hikvision camera firmware immediately to the latest patched release from the official vendor portal.",
    },
    {
        "cve_id": "CVE-2017-7921",
        "service_keywords": ["hikvision", "hikvision camera"],
        "cvss_score": 9.8,
        "epss_score": 0.964,
        "epss_percentile": 0.996,
        "severity": "CRITICAL",
        "description": "Improper authentication vulnerability in Hikvision IP cameras. Allows remote attackers to bypass authentication and retrieve camera snapshots or configurations.",
        "remediation": "Update camera firmware and place IP cameras on an isolated surveillance VLAN.",
    },
    {
        "cve_id": "CVE-2021-33044",
        "service_keywords": ["dahua", "dahua-dvr", "37777"],
        "cvss_score": 9.8,
        "epss_score": 0.941,
        "epss_percentile": 0.993,
        "severity": "CRITICAL",
        "description": "Authentication bypass vulnerability in Dahua DVR/NVR network communication module during identity verification process.",
        "remediation": "Apply Dahua security advisory firmware update and disable external port forwarding.",
    },
    {
        "cve_id": "CVE-2021-42374",
        "service_keywords": ["busybox", "telnet", "telnetd"],
        "cvss_score": 8.1,
        "epss_score": 0.185,
        "epss_percentile": 0.855,
        "severity": "HIGH",
        "description": "Out-of-bounds read vulnerability in BusyBox ash shell when handling command evaluation, leading to denial of service or code execution.",
        "remediation": "Disable legacy Telnet. Migrate remote access to SSH with key-based authentication.",
    },
    {
        "cve_id": "CVE-2016-6301",
        "service_keywords": ["busybox", "ntp"],
        "cvss_score": 7.5,
        "epss_score": 0.120,
        "epss_percentile": 0.780,
        "severity": "HIGH",
        "description": "Denial of service and packet amplification vulnerability in BusyBox NTP server implementation.",
        "remediation": "Update BusyBox package or restrict NTP access to trusted local subnets.",
    },
    {
        "cve_id": "CVE-2022-22707",
        "service_keywords": ["lighttpd", "lighttpd/1.4"],
        "cvss_score": 7.5,
        "epss_score": 0.082,
        "epss_percentile": 0.710,
        "severity": "HIGH",
        "description": "Out-of-bounds memory write flaw in lighttpd mod_auth module, allowing potential denial of service or remote memory corruption.",
        "remediation": "Upgrade lighttpd to version 1.4.64 or higher.",
    },
    {
        "cve_id": "CVE-2023-38408",
        "service_keywords": ["openssh", "ssh-2.0-openssh"],
        "cvss_score": 9.8,
        "epss_score": 0.615,
        "epss_percentile": 0.975,
        "severity": "CRITICAL",
        "description": "Remote code execution flaw in OpenSSH ssh-agent via forwarded PKCS#11 providers.",
        "remediation": "Upgrade OpenSSH to version 9.3p2 or newer and disable agent forwarding for untrusted hosts.",
    },
    {
        "cve_id": "CVE-2020-15778",
        "service_keywords": ["openssh", "ssh-2.0-openssh_7", "ssh-2.0-openssh_8"],
        "cvss_score": 7.8,
        "epss_score": 0.432,
        "epss_percentile": 0.942,
        "severity": "HIGH",
        "description": "Command injection vulnerability in OpenSSH scp utility via backtick shell interpolation.",
        "remediation": "Switch from scp to sftp or rsync, or upgrade to OpenSSH 8.8+ where scp uses SFTP protocol by default.",
    },
    {
        "cve_id": "CVE-2017-17562",
        "service_keywords": ["goahead", "goahead-webs"],
        "cvss_score": 9.8,
        "epss_score": 0.931,
        "epss_percentile": 0.990,
        "severity": "CRITICAL",
        "description": "Remote code execution flaw in Embedthis GoAhead web server due to untrusted environment variable initialization (LD_PRELOAD).",
        "remediation": "Update GoAhead server to 3.6.5 or 4.0.0 and disable unused CGI endpoints.",
    },
    {
        "cve_id": "CVE-2021-34434",
        "service_keywords": ["mqtt", "mosquitto"],
        "cvss_score": 7.5,
        "epss_score": 0.148,
        "epss_percentile": 0.815,
        "severity": "HIGH",
        "description": "Denial of service flaw in Eclipse Mosquitto when processing malformed MQTT CONNACK packets.",
        "remediation": "Upgrade Mosquitto broker to 2.0.12 or newer. Enforce TLS and client certificate authentication.",
    },
    {
        "cve_id": "CVE-2014-9222",
        "service_keywords": ["rompager", "allegro", "zyxel", "tp-link"],
        "cvss_score": 9.8,
        "epss_score": 0.918,
        "epss_percentile": 0.988,
        "severity": "CRITICAL",
        "description": "Misfortune Cookie: Memory corruption vulnerability in Allegro RomPager web server. Allows remote attackers to gain administrator rights over residential routers.",
        "remediation": "Update router firmware to replace vulnerable RomPager stack; disable WAN management.",
    },
    {
        "cve_id": "CVE-2019-12109",
        "service_keywords": ["upnp", "miniupnpd", "5000"],
        "cvss_score": 8.8,
        "epss_score": 0.214,
        "epss_percentile": 0.875,
        "severity": "HIGH",
        "description": "Stack buffer overflow in MiniUPnPd when parsing SOAP HTTP requests, permitting remote denial of service or arbitrary code execution.",
        "remediation": "Disable UPnP on routers and IoT devices; UPnP frequently punches holes through firewalls without user consent.",
    },
    {
        "cve_id": "CVE-2021-41773",
        "service_keywords": ["apache/2.4.49", "apache/2.4.50"],
        "cvss_score": 7.5,
        "epss_score": 0.974,
        "epss_percentile": 0.999,
        "severity": "HIGH",
        "description": "Path traversal flaw in Apache HTTP Server 2.4.49 allowing unauthorized file reading and remote code execution if mod_cgi is enabled.",
        "remediation": "Upgrade Apache HTTP Server to version 2.4.51 or later.",
    },
]


def score_to_severity(score: float) -> str:
    """Translates a numerical CVSS v3.1 score (0.0 - 10.0) into its qualitative rating."""
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0.0:
        return "LOW"
    return "INFORMATIONAL"


def load_cisa_kev_catalog(force_refresh: bool = False, timeout: int = 4) -> Dict[str, Dict[str, str]]:
    """
    Loads the CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
    Caches in memory for 6 hours. Falls back to OFFLINE_KEV_FALLBACK if offline.
    """
    now = time.time()
    if (
        not force_refresh
        and _KEV_CATALOG_CACHE["loaded"]
        and (now - _KEV_CATALOG_CACHE["loaded_at"] < 21600)
    ):
        return _KEV_CATALOG_CACHE["entries"]

    entries = dict(OFFLINE_KEV_FALLBACK)
    try:
        resp = requests.get(
            CISA_KEV_URL,
            headers={"User-Agent": "IoT-Vuln-Scanner/2.0"},
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            for item in data.get("vulnerabilities", []):
                cve_id = item.get("cveID")
                if cve_id:
                    entries[cve_id] = {
                        "date_added": item.get("dateAdded", ""),
                        "due_date": item.get("dueDate", ""),
                        "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                        "notes": item.get("vulnerabilityName", ""),
                    }
            _KEV_CATALOG_CACHE["source"] = "CISA KEV Live Feed"
    except requests.exceptions.RequestException:
        _KEV_CATALOG_CACHE["source"] = "Offline Threat Intel Cache"

    _KEV_CATALOG_CACHE["entries"] = entries
    _KEV_CATALOG_CACHE["loaded"] = True
    _KEV_CATALOG_CACHE["loaded_at"] = now
    return entries


def fetch_epss_scores(cve_ids: List[str], timeout: int = 3) -> Dict[str, Dict[str, float]]:
    """
    Queries the FIRST.org EPSS REST API for a list of CVE IDs.
    Returns {cve_id: {"epss": float (0-1), "percentile": float (0-1)}}.
    """
    clean_ids = [c for c in cve_ids if c and c.startswith("CVE-") and c not in EPSS_CACHE]
    if clean_ids:
        try:
            resp = requests.get(
                EPSS_API_URL,
                params={"cve": ",".join(clean_ids[:20])},
                headers={"User-Agent": "IoT-Vuln-Scanner/2.0"},
                timeout=timeout,
            )
            if resp.status_code == 200:
                for row in resp.json().get("data", []):
                    cid = row.get("cve")
                    if cid:
                        EPSS_CACHE[cid] = {
                            "epss": round(float(row.get("epss", 0.0)), 4),
                            "percentile": round(float(row.get("percentile", 0.0)), 4),
                        }
        except requests.exceptions.RequestException:
            pass

    return {cid: EPSS_CACHE[cid] for cid in cve_ids if cid in EPSS_CACHE}


def compute_priority_label(cvss: float, is_kev: bool, epss: float) -> str:
    """Assigns a clear remediation priority label for security analysts."""
    if is_kev:
        return "P1 - ACTIVELY EXPLOITED (CISA KEV)"
    if cvss >= 9.0 or epss >= 0.50:
        return "P2 - HIGH EXPLOIT PROBABILITY"
    if cvss >= 7.0 or epss >= 0.15:
        return "P3 - ELEVATED RISK"
    return "P4 - STANDARD"


def enrich_cves_with_threat_intel(cves: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Enriches a list of CVEs with:
      - CISA KEV active exploitation status (`is_kev`, `kev_date_added`)
      - FIRST.org EPSS probability (`epss_score`, `epss_percentile`)
      - Priority sorting (CISA KEV first, then EPSS, then CVSS)
    """
    if not cves:
        return []

    kev_catalog = load_cisa_kev_catalog()
    cve_ids = [c.get("cve_id", "") for c in cves]
    live_epss = fetch_epss_scores(cve_ids)

    enriched = []
    for cve in cves:
        cid = cve.get("cve_id", "")
        kev_info = kev_catalog.get(cid)
        is_kev = kev_info is not None

        # Use live EPSS if fetched, otherwise fall back to curated offline EPSS
        epss_info = live_epss.get(cid)
        epss_score = epss_info["epss"] if epss_info else float(cve.get("epss_score", 0.05))
        epss_percentile = epss_info["percentile"] if epss_info else float(cve.get("epss_percentile", 0.50))

        cvss = float(cve.get("cvss_score", 5.0))
        priority_label = compute_priority_label(cvss, is_kev, epss_score)

        item = dict(cve)
        item["is_kev"] = is_kev
        item["kev_date_added"] = kev_info.get("date_added") if kev_info else None
        item["kev_ransomware"] = kev_info.get("ransomware") if kev_info else None
        item["epss_score"] = round(epss_score, 4)
        item["epss_percent"] = round(epss_score * 100, 1)
        item["epss_percentile"] = round(epss_percentile, 4)
        item["priority_label"] = priority_label
        enriched.append(item)

    # Sort: Actively exploited (CISA KEV) first, then EPSS score, then CVSS score
    enriched.sort(
        key=lambda x: (1 if x["is_kev"] else 0, x["epss_score"], x["cvss_score"]),
        reverse=True,
    )
    return enriched


def query_offline_cves(query: str) -> List[Dict[str, Any]]:
    """Searches the internal curated IoT vulnerability knowledge base."""
    query_lower = query.lower().strip()
    matched_cves = []

    for entry in OFFLINE_IOT_CVE_DATABASE:
        for keyword in entry["service_keywords"]:
            if keyword in query_lower or query_lower in keyword:
                matched_cves.append({
                    "cve_id": entry["cve_id"],
                    "cvss_score": entry["cvss_score"],
                    "epss_score": entry.get("epss_score", 0.05),
                    "epss_percentile": entry.get("epss_percentile", 0.50),
                    "severity": entry["severity"],
                    "description": entry["description"],
                    "remediation": entry["remediation"],
                    "source": "Offline Curated IoT Knowledge Base",
                })
                break

    return matched_cves


def query_nvd_api(query: str, max_results: int = 3, timeout: int = 4) -> List[Dict[str, Any]]:
    """
    Queries the live NIST National Vulnerability Database (NVD) REST API 2.0.
    Supports optional NVD_API_KEY from environment variables.
    """
    cves = []
    clean_keyword = query.strip()
    if clean_keyword.lower() in ("http", "tcp", "unknown", "open", ""):
        return cves

    params = {"keywordSearch": clean_keyword, "resultsPerPage": max_results}
    headers = {"User-Agent": "IoT-Vuln-Scanner/2.0 (Course: Information Security)"}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    try:
        response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=timeout)
        if response.status_code == 200:
            data = response.json()
            for item in data.get("vulnerabilities", []):
                cve_data = item.get("cve", {})
                cve_id = cve_data.get("id", "Unknown-CVE")

                descriptions = cve_data.get("descriptions", [])
                desc_text = next(
                    (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                    "No description provided.",
                )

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
                    "source": "NIST NVD REST API 2.0",
                })
    except requests.exceptions.RequestException:
        pass

    return cves


def lookup_cves_for_service(service_name: str, banner: str = "", version: str = "") -> List[Dict[str, Any]]:
    """
    Main Vulnerability Intelligence entry point:
      1. Queries Offline IoT Database + Live NVD REST API 2.0
      2. Enriches every match with CISA KEV status & FIRST.org EPSS exploit probability
      3. Prioritizes actively exploited vulnerabilities at the top
    """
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

    if combined_key in CVE_CACHE:
        return CVE_CACHE[combined_key]

    results = []
    seen_ids: Set[str] = set()

    for cve in query_offline_cves(combined_key):
        if cve["cve_id"] not in seen_ids:
            seen_ids.add(cve["cve_id"])
            results.append(cve)

    if len(results) < 2:
        best_query = version if version and version.lower() != "unknown" else service_name
        for cve in query_nvd_api(best_query):
            if cve["cve_id"] not in seen_ids:
                seen_ids.add(cve["cve_id"])
                results.append(cve)

    # Enrich with CISA KEV + EPSS & sort by real-world exploitation priority
    enriched = enrich_cves_with_threat_intel(results)
    CVE_CACHE[combined_key] = enriched
    return enriched


if __name__ == "__main__":
    import sys
    test_query = sys.argv[1] if len(sys.argv) > 1 else "Hikvision Camera"
    print("=" * 72)
    print("  IoT Vulnerability Intelligence Engine (NVD + CISA KEV + EPSS)")
    print("=" * 72)
    print(f"[*] Querying Vulnerabilities for: '{test_query}'...")

    findings = lookup_cves_for_service(service_name=test_query, banner=test_query)
    print(f"[+] Total Matched CVEs: {len(findings)}\n")

    for f in findings:
        kev_tag = " [CISA KEV: ACTIVELY EXPLOITED!]" if f.get("is_kev") else ""
        print(f"[{f['severity']}] {f['cve_id']} | CVSS: {f['cvss_score']} | EPSS: {f.get('epss_percent', 0)}%{kev_tag}")
        print(f"    Priority   : {f.get('priority_label')}")
        print(f"    Description: {f['description']}")
        print(f"    Remediation: {f['remediation']}\n")
    print("=" * 72)
