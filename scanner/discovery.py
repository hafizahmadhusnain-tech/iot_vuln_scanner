"""
==============================================================================
MODULE: scanner/discovery.py
PURPOSE: Discover active IoT devices on the Local Area Network (LAN).
CONCEPTS COVERED (Course: Information Security):
  1. Data Link Layer (Layer 2) vs Network Layer (Layer 3) Mapping:
     - IP addresses identify endpoints logically.
     - MAC addresses identify physical network interfaces.
     - ARP (Address Resolution Protocol) resolves IP -> MAC.
  2. Device Fingerprinting via IEEE OUI (Organizationally Unique Identifier):
     - The first 3 bytes (24 bits) of a MAC address are assigned to the vendor.
     - Matching prefixes against oui.csv reveals device manufacturers
       (e.g., Raspberry Pi, Espressif ESP32, Hikvision IP Camera).
==============================================================================
"""

import os
import re
import csv
import socket
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor

# Default path to the OUI database CSV
OUI_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "oui.csv")


def load_oui_database(csv_path: str = OUI_FILE_PATH) -> dict:
    """
    Loads the IEEE OUI database from a CSV file into memory.
    Returns a dictionary mapping normalized 6-character hex prefixes to vendor info.
    Example key: 'b827eb' -> {'vendor': 'Raspberry Pi Foundation', 'device_class': 'Single Board Computer'}
    """
    oui_dict = {}
    if not os.path.exists(csv_path):
        return oui_dict

    try:
        with open(csv_path, mode="r", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            for row in reader:
                # Clean prefix: remove colons, hyphens, and make lowercase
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

    # Normalize MAC: "4C-D0-CB-97-22-54" -> "4cd0cb"
    clean_mac = re.sub(r"[^0-9a-fA-F]", "", mac_address).lower()

    if len(clean_mac) >= 6:
        prefix = clean_mac[:6]
        if prefix in oui_db:
            return oui_db[prefix]

    # Special case: Broadcast or Multicast MACs
    if clean_mac.startswith("ffffff") or clean_mac.startswith("01005e"):
        return {"vendor": "Network Broadcast/Multicast", "device_class": "Infrastructure"}

    return {"vendor": "Generic / Unregistered Vendor", "device_class": "IoT Endpoint / PC"}


def get_local_ip() -> str:
    """
    Finds the host machine's primary local IP address by opening a temporary UDP socket.
    Does not send any real packets across the internet.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 8.8.8.8:80 is used as a routing reference
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"


def get_default_subnet() -> str:
    """
    Derives the /24 subnet from the local machine's IP.
    Example: 192.168.10.98 -> 192.168.10.0/24
    """
    local_ip = get_local_ip()
    if local_ip != "127.0.0.1":
        parts = local_ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "192.168.1.0/24"


def parse_arp_table() -> list:
    """
    Reads the operating system's ARP cache (using 'arp -a').
    Returns a list of dictionaries with IP and MAC address.
    Works seamlessly across Windows, Linux, and macOS.
    """
    devices = []
    try:
        output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        lines = output.splitlines()

        for line in lines:
            line = line.strip()
            # Windows arp -a format: 192.168.10.1  4c-d0-cb-97-22-54  dynamic
            match_win = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})", line)
            # Linux arp -a format: ? (192.168.1.1) at 00:11:22:33:44:55 [ether] on eth0
            match_nix = re.search(r"\(?(\d{1,3}(?:\.\d{1,3}){3})\)?\s+at\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})", line)

            match = match_win or match_nix
            if match:
                ip_addr = match.group(1)
                mac_addr = match.group(2).replace("-", ":").lower()

                # Filter out broadcast and multicast IP ranges
                if ip_addr.endswith(".255") or ip_addr.startswith("224.") or ip_addr.startswith("239.") or ip_addr == "255.255.255.255":
                    continue

                devices.append({
                    "ip": ip_addr,
                    "mac": mac_addr
                })
    except Exception as error:
        print(f"[!] Error reading system ARP table: {error}")

    return devices


def _probe_ip(ip: str):
    """
    Fast, non-intrusive probe to trigger an ARP request in the OS network stack.
    Tries a quick TCP handshake to port 80 or 443 with a 150ms timeout.
    """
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


def sweep_subnet(base_ip: str, start: int = 1, end: int = 254, max_workers: int = 50):
    """
    Concurrently probes all IP addresses in the subnet to populate the ARP cache.
    Example: base_ip='192.168.10' will probe 192.168.10.1 to 192.168.10.254.
    """
    ips = [f"{base_ip}.{i}" for i in range(start, end + 1)]
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        executor.map(_probe_ip, ips)


def discover_devices(subnet: str = None, perform_sweep: bool = True) -> list:
    """
    Primary discovery function:
    1. If perform_sweep is True, sends concurrent lightweight probes to refresh the ARP table.
    2. Reads the system ARP table to extract active IP & MAC addresses.
    3. Looks up each MAC in the OUI database to label the vendor & device type.
    4. Marks local host and default gateway.
    """
    local_ip = get_local_ip()
    oui_db = load_oui_database()

    if not subnet:
        subnet = get_default_subnet()

    # Extract base IP from subnet string, e.g. "192.168.10.0/24" -> "192.168.10"
    base_match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})", subnet)
    base_ip = base_match.group(1) if base_match else "192.168.1"

    # Step 1: Probe subnet to refresh OS ARP cache (optional active sweep)
    if perform_sweep:
        try:
            sweep_subnet(base_ip, start=1, end=254, max_workers=40)
        except Exception as e:
            print(f"[!] Warning during ARP sweep: {e}")

    # Step 2: Read refreshed ARP entries
    arp_entries = parse_arp_table()

    discovered = []
    seen_ips = set()

    for entry in arp_entries:
        ip = entry["ip"]
        mac = entry["mac"]

        if ip in seen_ips:
            continue
        seen_ips.add(ip)

        # Step 3: IEEE OUI Vendor Lookup
        vendor_info = lookup_mac_vendor(mac, oui_db)

        # Check if this IP is likely the default gateway (usually ends with .1)
        is_gateway = ip.endswith(".1")

        # Check if this is the host machine itself
        is_self = (ip == local_ip)

        discovered.append({
            "ip": ip,
            "mac": mac.upper(),
            "vendor": vendor_info["vendor"],
            "device_class": vendor_info["device_class"],
            "is_gateway": is_gateway,
            "is_self": is_self,
            "status": "Online"
        })

    # Always ensure local host machine is represented if not already in ARP table
    if local_ip not in seen_ips and local_ip != "127.0.0.1":
        discovered.append({
            "ip": local_ip,
            "mac": "HOST-LOOPBACK",
            "vendor": "Local Host Machine",
            "device_class": "Host Scanner Station",
            "is_gateway": False,
            "is_self": True,
            "status": "Online"
        })

    # Sort devices by IP address for neat display
    def _ip_sort_key(dev):
        parts = dev["ip"].split(".")
        return [int(p) if p.isdigit() else 0 for p in parts]

    discovered.sort(key=_ip_sort_key)
    return discovered


# ==============================================================================
# Standalone CLI Test Runner
# Allows the student/instructor to test device discovery independently:
#   python scanner/discovery.py
# ==============================================================================
if __name__ == "__main__":
    print("=" * 65)
    print("  IoT Vulnerability Scanner - ARP & OUI Discovery Module")
    print("=" * 65)
    print(f"[*] Local Host IP   : {get_local_ip()}")
    print(f"[*] Detected Subnet : {get_default_subnet()}")
    print("[*] Probing local subnet and parsing ARP table...")

    devices = discover_devices(perform_sweep=True)
    print(f"[+] Total Active Devices Found: {len(devices)}\n")
    print(f"{'IP Address':<17} {'MAC Address':<20} {'Device Class':<25} {'Vendor'}")
    print("-" * 80)
    for d in devices:
        gw_tag = " (Gateway)" if d.get("is_gateway") else ""
        self_tag = " (Self)" if d.get("is_self") else ""
        print(f"{d['ip'] + gw_tag + self_tag:<17} {d['mac']:<20} {d['device_class']:<25} {d['vendor']}")
    print("=" * 80)
