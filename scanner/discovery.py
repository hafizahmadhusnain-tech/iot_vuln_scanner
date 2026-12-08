"""
==============================================================================
MODULE: scanner/discovery.py
PURPOSE: Discover active IoT devices on the Local Area Network (LAN).
UPGRADE COVERED: #1 Network Discovery (Python + Nmap + IEEE OUI)
CONCEPTS COVERED (Course: Information Security):
  1. Hybrid Host Discovery (Python + Nmap):
     - Uses Nmap (`nmap -sn`) when installed to run ICMP/ARP host discovery
       and capture MAC addresses + vendor strings directly.
     - Always pairs with Pure Python concurrent subnet probing + OS ARP table
       (`arp -a`) so discovery works even without Nmap installed.
  2. Data Link Layer (Layer 2) vs Network Layer (Layer 3) Mapping:
     - IP addresses identify endpoints logically.
     - MAC addresses identify physical network interfaces.
     - ARP (Address Resolution Protocol) resolves IP -> MAC.
  3. Device Fingerprinting via IEEE OUI (Organizationally Unique Identifier):
     - The first 3 bytes (24 bits) of a MAC address identify the manufacturer
       (e.g., Raspberry Pi, Espressif ESP32, Hikvision IP Camera).
==============================================================================
"""

import os
import re
import csv
import shutil
import socket
import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Any, Optional

# Default path to the OUI database CSV
OUI_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "oui.csv")


def check_nmap_installed() -> bool:
    """Checks if the Nmap CLI binary is available in the system PATH."""
    return shutil.which("nmap") is not None


def load_oui_database(csv_path: str = OUI_FILE_PATH) -> dict:
    """
    Loads the IEEE OUI database from a CSV file into memory.
    Returns a dictionary mapping normalized 6-character hex prefixes to vendor info.
    """
    oui_dict = {}
    if not os.path.exists(csv_path):
        return oui_dict

    try:
        with open(csv_path, mode="r", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            for row in reader:
                raw_prefix = row.get("prefix", "").replace(":", "").replace("-", "").strip().lower()
                if len(raw_prefix) >= 6:
                    oui_dict[raw_prefix[:6]] = {
                        "vendor": row.get("vendor", "Unknown Vendor").strip(),
                        "device_class": row.get("device_class", "Generic Device").strip(),
                    }
    except Exception as error:
        print(f"[!] Warning: Could not parse OUI file ({error})")

    return oui_dict


def lookup_mac_vendor(mac_address: str, oui_db: dict) -> dict:
    """
    Looks up a MAC address in the OUI database.
    Returns vendor name and inferred device classification.
    """
    if not mac_address:
        return {"vendor": "Unknown", "device_class": "Unknown"}

    clean_mac = re.sub(r"[^0-9a-fA-F]", "", mac_address).lower()

    if len(clean_mac) >= 6:
        prefix = clean_mac[:6]
        if prefix in oui_db:
            return oui_db[prefix]

    if clean_mac.startswith("ffffff") or clean_mac.startswith("01005e"):
        return {"vendor": "Network Broadcast/Multicast", "device_class": "Infrastructure"}

    return {"vendor": "Generic / Unregistered Vendor", "device_class": "IoT Endpoint / PC"}


def get_local_ip() -> str:
    """
    Finds the host machine's primary local IP address using a temporary UDP socket.
    Does not send packets across the internet.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"


def get_default_subnet() -> str:
    """Derives the /24 subnet from the local machine's IP (e.g. 192.168.10.0/24)."""
    local_ip = get_local_ip()
    if local_ip != "127.0.0.1":
        parts = local_ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "192.168.1.0/24"


def parse_cidr_hosts(subnet: str, max_hosts: int = 254) -> List[str]:
    """
    Safely parses a CIDR subnet (like 192.168.10.0/24) into a list of host IP strings.
    Limits sweep size to max_hosts so scanning stays fast and non-intrusive.
    """
    try:
        network = ipaddress.ip_network(subnet.strip(), strict=False)
        hosts = [str(ip) for ip in network.hosts()]
        if not hosts and network.num_addresses == 1:
            return [str(network.network_address)]
        return hosts[:max_hosts]
    except ValueError:
        base_match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})", subnet or "")
        base_ip = base_match.group(1) if base_match else "192.168.1"
        return [f"{base_ip}.{i}" for i in range(1, min(max_hosts, 254) + 1)]


def nmap_discover_hosts(subnet: str, timeout: int = 25) -> List[Dict[str, Any]]:
    """
    Runs Nmap Ping/ARP Host Discovery (`nmap -sn <subnet>`) when Nmap is installed.
    Extracts IP addresses, MAC addresses, and Nmap's vendor string.
    """
    if not check_nmap_installed():
        return []

    discovered = []
    try:
        output = subprocess.check_output(
            ["nmap", "-sn", subnet],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        current_ip = None
        for line in output.splitlines():
            line = line.strip()
            ip_match = re.search(r"Nmap scan report for (?:.*\()?(\d{1,3}(?:\.\d{1,3}){3})\)?", line)
            if ip_match:
                if current_ip:
                    discovered.append({"ip": current_ip, "mac": "", "nmap_vendor": ""})
                current_ip = ip_match.group(1)
                continue

            mac_match = re.search(r"MAC Address:\s*([0-9A-Fa-f:]{17})\s*(?:\(([^)]+)\))?", line)
            if mac_match and current_ip:
                discovered.append({
                    "ip": current_ip,
                    "mac": mac_match.group(1).lower(),
                    "nmap_vendor": (mac_match.group(2) or "").strip(),
                })
                current_ip = None

        if current_ip:
            discovered.append({"ip": current_ip, "mac": "", "nmap_vendor": ""})
    except Exception as error:
        print(f"[!] Nmap host discovery warning: {error}")

    return discovered


def parse_arp_table() -> list:
    """
    Reads the operating system's ARP cache (using 'arp -a').
    Works across Windows, Linux, and macOS.
    """
    devices = []
    try:
        output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        for line in output.splitlines():
            line = line.strip()
            match_win = re.search(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
                line,
            )
            match_nix = re.search(
                r"\(?(\d{1,3}(?:\.\d{1,3}){3})\)?\s+at\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})",
                line,
            )
            match = match_win or match_nix
            if match:
                ip_addr = match.group(1)
                mac_addr = match.group(2).replace("-", ":").lower()
                if (
                    ip_addr.endswith(".255")
                    or ip_addr.startswith("224.")
                    or ip_addr.startswith("239.")
                    or ip_addr == "255.255.255.255"
                ):
                    continue
                devices.append({"ip": ip_addr, "mac": mac_addr})
    except Exception as error:
        print(f"[!] Error reading system ARP table: {error}")

    return devices


def _probe_ip(ip: str) -> bool:
    """Fast TCP probe to trigger an OS ARP resolution for the target IP."""
    for port in (80, 443, 22, 53):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.15)
            s.connect((ip, port))
            s.close()
            return True
        except Exception:
            continue
    return False


def sweep_subnet(base_ip_or_cidr: str, start: int = 1, end: int = 254, max_workers: int = 50):
    """
    Concurrently probes IP addresses in the target subnet to populate the ARP cache.
    Accepts either a base IP prefix ('192.168.10') or a CIDR string ('192.168.10.0/24').
    """
    if "/" in base_ip_or_cidr:
        ips = parse_cidr_hosts(base_ip_or_cidr)
    else:
        ips = [f"{base_ip_or_cidr}.{i}" for i in range(start, end + 1)]
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        executor.map(_probe_ip, ips)


def discover_devices(
    subnet: Optional[str] = None,
    perform_sweep: bool = True,
    use_nmap: bool = True,
) -> list:
    """
    Primary discovery function combining Python ARP + Nmap + IEEE OUI lookup:
      1. If use_nmap is True and Nmap is installed, runs `nmap -sn` host discovery.
      2. If perform_sweep is True, sends lightweight Python TCP probes to refresh OS ARP cache.
      3. Reads OS ARP cache and merges with Nmap findings.
      4. Enriches every MAC address with vendor & device_class from `data/oui.csv`.
    """
    local_ip = get_local_ip()
    oui_db = load_oui_database()

    if not subnet:
        subnet = get_default_subnet()

    nmap_used = False
    merged_by_ip: Dict[str, Dict[str, str]] = {}

    # Step 1: Optional Nmap host discovery (-sn)
    if use_nmap and check_nmap_installed():
        nmap_hosts = nmap_discover_hosts(subnet)
        if nmap_hosts:
            nmap_used = True
            for h in nmap_hosts:
                merged_by_ip[h["ip"]] = {
                    "ip": h["ip"],
                    "mac": h.get("mac", ""),
                    "nmap_vendor": h.get("nmap_vendor", ""),
                    "source": "Nmap (-sn)",
                }

    # Step 2: Python concurrent TCP sweep to populate ARP table
    if perform_sweep:
        try:
            sweep_subnet(subnet, max_workers=40)
        except Exception as e:
            print(f"[!] Warning during ARP sweep: {e}")

    # Step 3: Read OS ARP table and merge
    for entry in parse_arp_table():
        ip = entry["ip"]
        mac = entry["mac"]
        if ip not in merged_by_ip:
            merged_by_ip[ip] = {
                "ip": ip,
                "mac": mac,
                "nmap_vendor": "",
                "source": "Python ARP Sweep",
            }
        elif not merged_by_ip[ip].get("mac") and mac:
            merged_by_ip[ip]["mac"] = mac

    discovered = []
    for ip, info in merged_by_ip.items():
        mac = info.get("mac", "")
        vendor_info = lookup_mac_vendor(mac, oui_db)

        # If local OUI CSV didn't know it but Nmap provided a vendor, use Nmap's vendor
        vendor_name = vendor_info["vendor"]
        if vendor_name == "Generic / Unregistered Vendor" and info.get("nmap_vendor"):
            vendor_name = info["nmap_vendor"]

        discovered.append({
            "ip": ip,
            "mac": mac.upper() if mac else "N/A",
            "vendor": vendor_name,
            "device_class": vendor_info["device_class"],
            "is_gateway": ip.endswith(".1"),
            "is_self": (ip == local_ip),
            "discovery_method": "Nmap + Python ARP/OUI" if nmap_used else "Python ARP Sweep + OUI",
            "status": "Online",
        })

    if local_ip not in merged_by_ip and local_ip != "127.0.0.1":
        discovered.append({
            "ip": local_ip,
            "mac": "HOST-LOOPBACK",
            "vendor": "Local Host Machine",
            "device_class": "Host Scanner Station",
            "is_gateway": False,
            "is_self": True,
            "discovery_method": "Local Interface",
            "status": "Online",
        })

    def _ip_sort_key(dev):
        parts = dev["ip"].split(".")
        return [int(p) if p.isdigit() else 0 for p in parts]

    discovered.sort(key=_ip_sort_key)
    return discovered


if __name__ == "__main__":
    print("=" * 72)
    print("  IoT Vulnerability Scanner - Network Discovery (Python + Nmap + OUI)")
    print("=" * 72)
    print(f"[*] Local Host IP   : {get_local_ip()}")
    print(f"[*] Detected Subnet : {get_default_subnet()}")
    print(f"[*] Nmap Available  : {check_nmap_installed()}")
    print("[*] Running host discovery...")

    devices = discover_devices(perform_sweep=True)
    print(f"[+] Total Active Devices Found: {len(devices)}\n")
    print(f"{'IP Address':<20} {'MAC Address':<19} {'Device Class':<24} {'Vendor'}")
    print("-" * 85)
    for d in devices:
        tag = " (Gateway)" if d.get("is_gateway") else (" (Self)" if d.get("is_self") else "")
        print(f"{d['ip'] + tag:<20} {d['mac']:<19} {d['device_class']:<24} {d['vendor']}")
    print("=" * 85)
