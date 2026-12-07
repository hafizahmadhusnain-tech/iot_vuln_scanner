"""
==============================================================================
MODULE: scanner/port_scan.py
PURPOSE: Scan target IoT devices for open network ports, service banners,
         and application versions.
CONCEPTS COVERED (Course: Information Security):
  1. Attack Surface Enumeration:
     - Every exposed network port represents an entry point into the device.
     - Insecure IoT devices often expose unneeded debug or legacy ports (e.g., Telnet).
  2. Banner Grabbing & Service Fingerprinting:
     - Connecting to an open port and reading initial responses reveals exact
       software versions (e.g., "lighttpd/1.4.35", "OpenSSH 7.4", "BusyBox telnetd").
     - Version strings are critical for mapping to known CVE vulnerabilities.
  3. Hybrid Scanning Engine:
     - Async Nmap Wrapper: Uses external Nmap with version detection (-sV) if installed.
     - Async Native Socket Scanner: Pure Python fallback using asyncio to ensure 100%
       portability even if Nmap is not installed on the system.
==============================================================================
"""

import asyncio
import re
import shutil
import socket
import subprocess
from typing import List, Dict, Any

# Top IoT Ports and their well-known functions
COMMON_IOT_PORTS = [
    21,    # FTP (Often cleartext / anonymous login)
    22,    # SSH (Encrypted remote shell)
    23,    # Telnet (Legacy unencrypted remote shell - high IoT risk)
    53,    # DNS (Domain resolution)
    80,    # HTTP (Web management interface)
    443,   # HTTPS (Secure web management interface)
    554,   # RTSP (Real-Time Streaming Protocol - IP Cameras)
    1883,  # MQTT (IoT telemetry protocol - often unauthenticated)
    1900,  # SSDP / UPnP (Simple Service Discovery Protocol)
    5000,  # UPnP / Web Service (Smart device control API)
    8000,  # Alt-HTTP / Hikvision DVR Management
    8080,  # Alt-HTTP (Secondary web interface)
    8443,  # Alt-HTTPS
    8883,  # Secure MQTT over TLS
    37777, # Dahua DVR / NVR proprietary video protocol
]

# Mapping port numbers to standard protocol names
PORT_NAMES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "domain",
    80: "http",
    443: "https",
    554: "rtsp",
    1883: "mqtt",
    1900: "upnp",
    5000: "upnp-http",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8883: "mqtt-tls",
    37777: "dahua-dvr",
}


def check_nmap_installed() -> bool:
    """
    Checks if the Nmap executable is available in the system PATH.
    """
    return shutil.which("nmap") is not None


# ============================================================================
# Engine A: Pure Python Asynchronous TCP Scanner & Banner Grabber
# ============================================================================

async def grab_banner(ip: str, port: int, timeout: float = 1.5) -> Dict[str, str]:
    """
    Connects to an open port, sends protocol-specific probes, and extracts
    the service name, server banner, and version string.
    """
    service = PORT_NAMES.get(port, "unknown")
    banner = ""
    version = ""

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )

        # 1. HTTP / Web Services (Ports 80, 8080, 8000, 5000)
        if port in (80, 8080, 8000, 5000, 443):
            http_request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: IoT-Scanner/1.0\r\nConnection: close\r\n\r\n"
            writer.write(http_request.encode("utf-8", errors="ignore"))
            await writer.drain()

            raw_data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
            text_data = raw_data.decode("utf-8", errors="ignore")

            # Extract Server header: e.g. "Server: lighttpd/1.4.35" or "Server: Apache/2.4.41"
            server_match = re.search(r"Server:\s*([^\r\n]+)", text_data, re.IGNORECASE)
            if server_match:
                banner = server_match.group(1).strip()
                version = banner

            # Extract HTML Page Title if available
            title_match = re.search(r"<title>([^<]+)</title>", text_data, re.IGNORECASE)
            if title_match:
                title = title_match.group(1).strip()
                banner = f"{banner} (Title: {title})" if banner else f"Title: {title}"

        # 2. RTSP Camera Stream (Port 554)
        elif port == 554:
            rtsp_request = f"OPTIONS rtsp://{ip}:554 RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: IoT-Scanner\r\n\r\n"
            writer.write(rtsp_request.encode("utf-8", errors="ignore"))
            await writer.drain()

            raw_data = await asyncio.wait_for(reader.read(512), timeout=1.0)
            text_data = raw_data.decode("utf-8", errors="ignore")
            server_match = re.search(r"Server:\s*([^\r\n]+)", text_data, re.IGNORECASE)
            banner = server_match.group(1).strip() if server_match else "RTSP Streaming Server"
            version = banner

        # 3. SSH (Port 22) - Server automatically sends its version identification string
        elif port == 22:
            raw_data = await asyncio.wait_for(reader.read(256), timeout=1.0)
            text_data = raw_data.decode("utf-8", errors="ignore").strip()
            banner = text_data
            version = text_data.replace("SSH-2.0-", "").strip()

        # 4. Telnet (Port 23) - Banner / Login prompt
        elif port == 23:
            raw_data = await asyncio.wait_for(reader.read(512), timeout=1.0)
            # Filter non-printable IAC negotiation characters
            printable = "".join([c for c in raw_data.decode("latin1", errors="ignore") if 32 <= ord(c) <= 126 or c in "\r\n"])
            banner = printable.strip()
            if not banner:
                banner = "Telnet Service (Awaiting Login)"
            version = "BusyBox / Linux Telnetd" if "busybox" in banner.lower() else "Generic Telnet"

        # 5. FTP (Port 21) - Greeting banner
        elif port == 21:
            raw_data = await asyncio.wait_for(reader.read(512), timeout=1.0)
            banner = raw_data.decode("utf-8", errors="ignore").strip()
            version = banner

        # 6. MQTT (Port 1883)
        elif port == 1883:
            banner = "Mosquitto / HiveMQ Broker"
            version = "MQTT 3.1.1"

        # 7. Generic Fallback
        else:
            try:
                raw_data = await asyncio.wait_for(reader.read(256), timeout=0.5)
                banner = raw_data.decode("latin1", errors="ignore").strip()
            except Exception:
                banner = "Open TCP Service"

        writer.close()
        await writer.wait_closed()

    except Exception:
        pass

    return {
        "service": service,
        "banner": banner or f"{service.upper()} service",
        "version": version or service
    }


async def _scan_single_port(ip: str, port: int, timeout: float = 0.8) -> Dict[str, Any]:
    """
    Tests if a specific TCP port is open. If open, triggers banner grabbing.
    """
    try:
        conn = asyncio.open_connection(ip, port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()

        # Port is open! Perform detailed banner grabbing
        banner_info = await grab_banner(ip, port)

        return {
            "port": port,
            "state": "open",
            "protocol": "tcp",
            "service": banner_info["service"],
            "banner": banner_info["banner"],
            "version": banner_info["version"]
        }
    except Exception:
        return None


async def scan_ports_async(ip: str, ports: List[int] = None, concurrency: int = 50) -> List[Dict[str, Any]]:
    """
    Scans a target IP for open ports using asyncio tasks.
    Non-blocking, fast, and does not require root/admin privileges.
    """
    if ports is None:
        ports = COMMON_IOT_PORTS

    semaphore = asyncio.Semaphore(concurrency)

    async def _bounded_scan(p):
        async with semaphore:
            return await _scan_single_port(ip, p)

    tasks = [_bounded_scan(port) for port in ports]
    results = await asyncio.gather(*tasks)

    # Filter out closed ports (None) and sort by port number
    open_ports = [r for r in results if r is not None]
    open_ports.sort(key=lambda x: x["port"])
    return open_ports


# ============================================================================
# Engine B: Async Nmap Wrapper (When Nmap is installed on the system)
# ============================================================================

async def scan_with_nmap(ip: str, ports: List[int] = None) -> List[Dict[str, Any]]:
    """
    Executes Nmap as an asynchronous subprocess:
      nmap -sV -T4 --open -p <ports> <ip>
    Parses standard Nmap output into structured Python dictionaries.
    """
    if not check_nmap_installed():
        # Fallback to pure Python async scanner
        return await scan_ports_async(ip, ports)

    if ports is None:
        port_arg = ",".join(map(str, COMMON_IOT_PORTS))
    else:
        port_arg = ",".join(map(str, ports))

    cmd = ["nmap", "-sV", "-T4", "--open", "-p", port_arg, ip]

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await process.communicate()
        output_text = stdout.decode("utf-8", errors="ignore")

        open_ports = []
        # Pattern matches lines like: 80/tcp  open  http  Apache httpd 2.4.41 ((Ubuntu))
        pattern = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", re.MULTILINE)

        for match in pattern.finditer(output_text):
            port_num = int(match.group(1))
            service_name = match.group(2).strip()
            version_info = match.group(3).strip()

            open_ports.append({
                "port": port_num,
                "state": "open",
                "protocol": "tcp",
                "service": service_name,
                "banner": f"{service_name}: {version_info}" if version_info else service_name,
                "version": version_info or service_name
            })

        return open_ports

    except Exception as error:
        print(f"[!] Nmap execution encountered an error ({error}). Falling back to native scanner.")
        return await scan_ports_async(ip, ports)


# ============================================================================
# Unified Port Scan Interface
# ============================================================================

async def scan_device_ports(ip: str, ports: List[int] = None, use_nmap: bool = True) -> List[Dict[str, Any]]:
    """
    High-level entry point for port scanning:
    - If use_nmap is True and Nmap is installed -> uses Nmap -sV
    - Otherwise -> uses fast native asyncio TCP scanner with banner grabbing
    """
    if use_nmap and check_nmap_installed():
        return await scan_with_nmap(ip, ports)
    else:
        return await scan_ports_async(ip, ports)


def scan_device_ports_sync(ip: str, ports: List[int] = None) -> List[Dict[str, Any]]:
    """
    Synchronous helper wrapper for simple scripts or synchronous endpoints.
    """
    return asyncio.run(scan_device_ports(ip, ports))


# ==============================================================================
# Standalone CLI Test Runner
# Allows the student/instructor to test port scanning independently:
#   python scanner/port_scan.py
# ==============================================================================
if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    print("=" * 65)
    print("  IoT Vulnerability Scanner - Port Scanning & Banner Grabbing")
    print("=" * 65)
    print(f"[*] Target Host      : {target}")
    print(f"[*] Nmap Available   : {check_nmap_installed()}")
    print(f"[*] Ports to Scan    : {len(COMMON_IOT_PORTS)} common IoT ports")
    print("[*] Initiating scan...")

    results = asyncio.run(scan_device_ports(target))
    print(f"\n[+] Scan Complete. Open Ports Detected: {len(results)}\n")
    print(f"{'Port':<8} {'State':<8} {'Service':<14} {'Banner / Version'}")
    print("-" * 65)
    for p in results:
        print(f"{p['port']:<8} {p['state']:<8} {p['service']:<14} {p['banner']}")
    print("=" * 65)
