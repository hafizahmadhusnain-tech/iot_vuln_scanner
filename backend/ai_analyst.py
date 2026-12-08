"""
==============================================================================
MODULE: backend/ai_analyst.py
PURPOSE: AI Security Analyst powered by LangChain + Google Gemini API,
         with a built-in Offline Demo Analyst fallback.
UPGRADE COVERED: #3 AI Security Analyst (Gemini API + LangChain)
SIMPLE LOGIC:
  - Takes technical scan findings (ports, CVEs, CISA KEV, EPSS, default creds).
  - Sends a structured LangChain prompt to Google Gemini (Free Tier) to
    translate security jargon into plain English and step-by-step fixes.
  - If GEMINI_API_KEY is missing, internet is offline, or Gemini free quota
    is hit, automatically switches to the Offline AI Analyst so Demo Mode
    always works reliably.
==============================================================================
"""

import os
from typing import List, Dict, Any, Optional


def get_gemini_api_key(override_key: Optional[str] = None) -> str:
    if override_key and override_key.strip():
        return override_key.strip()
    return os.environ.get("GEMINI_API_KEY", "").strip()


def get_gemini_model() -> str:
    return os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"


def _build_device_context(device: Dict[str, Any]) -> str:
    """Formats device telemetry into a compact, readable prompt context."""
    ports_str = ", ".join(
        f"{p.get('port')}/{p.get('service')} ({p.get('banner', '')})"
        for p in device.get("ports", [])
    ) or "None detected"

    cves_str = "\n".join(
        f"  - {c.get('cve_id')} | CVSS {c.get('cvss_score')} | "
        f"EPSS {c.get('epss_percent', 0)}% | "
        f"CISA_KEV={'YES' if c.get('is_kev') else 'NO'} | {c.get('description', '')}"
        for c in device.get("cves", [])
    ) or "  - None"

    findings_str = "\n".join(
        f"  - [{f.get('severity')}] {f.get('title')}: {f.get('description')}"
        for f in device.get("findings", [])
    ) or "  - None"

    return (
        f"Device Vendor: {device.get('vendor')}\n"
        f"Device Class: {device.get('device_class')}\n"
        f"IP Address: {device.get('ip')} | MAC: {device.get('mac')}\n"
        f"Risk Score: {device.get('risk_score', 0)}/100 ({device.get('risk_level', 'LOW')})\n"
        f"Open Ports: {ports_str}\n"
        f"Security Misconfigurations:\n{findings_str}\n"
        f"Matched CVEs:\n{cves_str}"
    )


def _offline_device_analysis(device: Dict[str, Any], reason: str) -> Dict[str, Any]:
    """
    Deterministic Offline AI Security Analyst fallback.
    Generates simple, clear explanations and prioritized fixes without external API calls.
    """
    ip = device.get("ip", "Unknown IP")
    vendor = device.get("vendor", "IoT Device")
    risk_score = int(device.get("risk_score", 0))
    risk_level = device.get("risk_level", "LOW")
    cves = device.get("cves", [])
    findings = device.get("findings", [])
    ports = device.get("ports", [])

    kev_cves = [c for c in cves if c.get("is_kev")]
    open_port_nums = {p.get("port") for p in ports}

    # Build plain-English summary
    summary_parts = []
    if risk_score >= 76:
        summary_parts.append(
            f"This {vendor} ({ip}) is at CRITICAL risk ({risk_score}/100) and could be taken over by attackers on your network."
        )
    elif risk_score >= 56:
        summary_parts.append(
            f"This {vendor} ({ip}) has HIGH security exposure ({risk_score}/100) due to weak protocols or known software bugs."
        )
    elif risk_score >= 26:
        summary_parts.append(
            f"This {vendor} ({ip}) has MODERATE risk ({risk_score}/100) from unencrypted services that should be hardened."
        )
    else:
        summary_parts.append(
            f"This {vendor} ({ip}) currently looks healthy ({risk_score}/100) with minimal exposed attack surface."
        )

    if kev_cves:
        kev_list = ", ".join(c["cve_id"] for c in kev_cves)
        summary_parts.append(
            f"Urgent warning: {kev_list} is listed in CISA's Known Exploited Vulnerabilities (KEV) catalog — real hackers are actively abusing this flaw."
        )

    if any("Default Credentials" in (f.get("category", "") + f.get("title", "")) for f in findings):
        summary_parts.append(
            "Its admin panel still uses a factory default password, which is the #1 way IoT botnets like Mirai infect cameras and routers."
        )

    if 23 in open_port_nums:
        summary_parts.append(
            "Telnet (port 23) is open, meaning passwords travel across your Wi-Fi/LAN in plain readable text."
        )

    # Build actionable steps
    actions = []
    if any("Default Credentials" in (f.get("category", "") + f.get("title", "")) for f in findings):
        actions.append("1. Change the admin password immediately to a unique 14+ character passphrase.")
    if 23 in open_port_nums:
        actions.append("2. Disable Telnet (Port 23) in device settings and use encrypted SSH (Port 22) instead.")
    if 554 in open_port_nums:
        actions.append("3. Turn on RTSP password authentication so strangers on the LAN cannot view live video.")
    if 80 in open_port_nums and 443 not in open_port_nums:
        actions.append("4. Enable HTTPS (TLS) for the web admin panel and disable unencrypted HTTP.")
    if 1883 in open_port_nums:
        actions.append("5. Switch MQTT telemetry to Port 8883 with TLS encryption and client certificates.")
    if cves:
        top_cve = cves[0]
        actions.append(
            f"Patch {top_cve['cve_id']} (Priority: {top_cve.get('priority_label', 'HIGH')}): {top_cve.get('remediation')}"
        )
    if risk_score >= 50:
        actions.append("Move this device onto a separate Guest / IoT VLAN isolated from laptops and servers.")

    if not actions:
        actions = [
            "Keep device firmware updated automatically.",
            "Periodically re-scan to make sure no new ports open unexpectedly.",
        ]

    plain_summary = " ".join(summary_parts)
    markdown_text = (
        f"### AI Security Analysis for {vendor} (`{ip}`)\n\n"
        f"**What This Means (Simple Language):**\n{plain_summary}\n\n"
        f"**Step-by-Step Fix Plan:**\n"
        + "\n".join(f"- {a}" for a in actions)
    )

    return {
        "mode": "Offline AI Analyst (Demo Mode)",
        "model": "offline-heuristic-synthesizer",
        "device_ip": ip,
        "plain_english_summary": plain_summary,
        "urgent_actions": actions,
        "full_markdown": markdown_text,
        "note": reason,
    }


def _invoke_langchain_gemini(system_prompt: str, user_prompt: str, api_key: str) -> str:
    """
    Runs a LangChain LCEL chain: ChatPromptTemplate | ChatGoogleGenerativeAI | StrOutputParser.
    """
    from langchain_core.prompts import ChatPromptTemplate
    from langchain_core.output_parsers import StrOutputParser
    from langchain_google_genai import ChatGoogleGenerativeAI

    model_name = get_gemini_model()
    llm = ChatGoogleGenerativeAI(
        model=model_name,
        google_api_key=api_key,
        temperature=0.2,
        max_output_tokens=650,
    )
    prompt = ChatPromptTemplate.from_messages([
        ("system", "{system_instruction}"),
        ("human", "{user_input}"),
    ])
    chain = prompt | llm | StrOutputParser()
    return chain.invoke({
        "system_instruction": system_prompt,
        "user_input": user_prompt,
    })


def analyze_device_with_ai(device: Dict[str, Any], api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Explains a single IoT device's vulnerabilities in simple language using
    LangChain + Gemini API, with automatic offline fallback.
    """
    key = get_gemini_api_key(api_key)
    if not key:
        return _offline_device_analysis(
            device,
            reason="GEMINI_API_KEY not configured — using built-in Offline AI Analyst.",
        )

    system_prompt = (
        "You are a friendly Information Security instructor and IoT security analyst. "
        "Explain technical scan findings in very simple, clear English so a student or "
        "home/office administrator can understand the risk and fix it immediately. "
        "Keep the response concise: 1 short paragraph explaining the danger, and 3-5 bulleted fix steps."
    )
    context = _build_device_context(device)
    user_prompt = f"Analyze this scanned IoT device and recommend clear fixes:\n\n{context}"

    try:
        ai_text = _invoke_langchain_gemini(system_prompt, user_prompt, key)
        lines = [ln.strip("-* ").strip() for ln in ai_text.splitlines() if ln.strip().startswith(("-", "*", "1.", "2.", "3.", "4.", "5."))]
        return {
            "mode": "Gemini API + LangChain",
            "model": get_gemini_model(),
            "device_ip": device.get("ip"),
            "plain_english_summary": ai_text.split("\n\n")[0].strip(),
            "urgent_actions": lines[:5] if lines else ["Follow the remediation steps in the AI report below."],
            "full_markdown": ai_text,
            "note": "Generated live via LangChain + Google Gemini API.",
        }
    except Exception as exc:
        return _offline_device_analysis(
            device,
            reason=f"Gemini API unavailable or quota reached ({type(exc).__name__}) — fell back to Offline AI Analyst.",
        )


def analyze_network_with_ai(devices: List[Dict[str, Any]], api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Provides an executive whole-network AI security briefing across all scanned devices.
    """
    if not devices:
        return {
            "mode": "Offline AI Analyst (Demo Mode)",
            "model": "offline-heuristic-synthesizer",
            "plain_english_summary": "No devices have been scanned yet. Run a Live Scan or load the Demo Lab Network first.",
            "urgent_actions": [],
            "full_markdown": "No scan data available.",
            "note": "Empty scan dataset.",
        }

    key = get_gemini_api_key(api_key)
    critical = [d for d in devices if d.get("risk_level") == "CRITICAL"]
    high = [d for d in devices if d.get("risk_level") == "HIGH"]
    kev_devices = [d for d in devices if any(c.get("is_kev") for c in d.get("cves", []))]

    if not key:
        worst = max(devices, key=lambda d: d.get("risk_score", 0))
        summary = (
            f"Scanned {len(devices)} IoT devices: {len(critical)} CRITICAL and {len(high)} HIGH risk. "
            f"{len(kev_devices)} device(s) have vulnerabilities listed on CISA's Known Exploited Vulnerabilities (KEV) catalog. "
            f"The highest-risk device is {worst.get('vendor')} ({worst.get('ip')}) with a score of {worst.get('risk_score')}/100."
        )
        actions = [
            f"Priority 1: Immediately patch or isolate {worst.get('ip')} ({worst.get('vendor')}).",
            "Priority 2: Change all factory default passwords and turn off cleartext Telnet (Port 23).",
            "Priority 3: Segment IoT cameras and sensors onto a separate IoT VLAN.",
        ]
        return {
            "mode": "Offline AI Analyst (Demo Mode)",
            "model": "offline-heuristic-synthesizer",
            "plain_english_summary": summary,
            "urgent_actions": actions,
            "full_markdown": f"### Network Security Briefing\n\n{summary}\n\n" + "\n".join(f"- {a}" for a in actions),
            "note": "GEMINI_API_KEY not configured — using built-in Offline AI Analyst.",
        }

    system_prompt = (
        "You are an IoT Cybersecurity Advisor. Summarize the overall network security posture "
        "in plain English, call out actively exploited CISA KEV threats first, and list the top 4 "
        "prioritized remediation steps for the administrator."
    )
    overview = "\n\n".join(_build_device_context(d) for d in devices[:8])
    user_prompt = f"Provide an executive network security briefing for these {len(devices)} scanned devices:\n\n{overview}"

    try:
        ai_text = _invoke_langchain_gemini(system_prompt, user_prompt, key)
        lines = [ln.strip("-* ").strip() for ln in ai_text.splitlines() if ln.strip().startswith(("-", "*", "1.", "2.", "3.", "4."))]
        return {
            "mode": "Gemini API + LangChain",
            "model": get_gemini_model(),
            "plain_english_summary": ai_text.split("\n\n")[0].strip(),
            "urgent_actions": lines[:5],
            "full_markdown": ai_text,
            "note": "Generated live via LangChain + Google Gemini API.",
        }
    except Exception as exc:
        return analyze_network_with_ai(devices, api_key="")
