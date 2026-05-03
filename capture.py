import socket
import threading
import requests
from urllib.parse import urlparse
from scapy.all import sniff, wrpcap, get_if_list
from scapy.arch.windows import get_windows_if_list


def get_active_iface(target_ip: str) -> str:
    """
    Auto-detect the correct Scapy/Npcap interface by:
    1. Finding which local IP can route to target_ip via socket
    2. Matching that local IP to a Scapy interface
    Falls back to first non-loopback Scapy interface if matching fails.
    """

    # Step 1: Find the local IP used to reach the target
    local_ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target_ip, 80))
        local_ip = s.getsockname()[0]
        s.close()
        print(f"[*] Local IP used for routing: {local_ip}")
    except Exception:
        pass

    # Step 2: Get all interfaces Scapy can actually sniff on
    scapy_ifaces = get_if_list()
    windows_ifaces = get_windows_if_list()

    # Build a map: guid → scapy device string
    guid_to_scapy = {}
    for scapy in scapy_ifaces:
        for win in windows_ifaces:
            guid = win.get('guid', '')
            if guid and guid.upper() in scapy.upper():
                guid_to_scapy[guid.upper()] = scapy

    # Step 3: Match local IP to a Windows interface
    if local_ip:
        for win in windows_ifaces:
            addrs = win.get('ips', [])
            if local_ip in addrs:
                guid = win.get('guid', '').upper()
                if guid in guid_to_scapy:
                    iface = guid_to_scapy[guid]
                    print(f"[*] Auto-detected interface: {win['name']} ({win['description']})")
                    print(f"[*] Scapy device: {iface}")
                    return iface

    # Step 4: Fallback — first Scapy interface that isn't loopback
    for iface in scapy_ifaces:
        if 'Loopback' not in iface and 'NPF_' in iface:
            print(f"[*] Fallback interface: {iface}")
            return iface

    raise RuntimeError(
        "Could not find a usable network interface. "
        "Make sure Npcap is installed and you are running as Administrator."
    )


def generate_traffic(url):
    """Silently visits the website in the background to generate network packets."""
    try:
        import time
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        requests.get(url, headers=headers, timeout=5)  # first request
        time.sleep(2)                                   # wait for follow-up packets
        requests.get(url, headers=headers, timeout=5)  # second request
        print(f"[+] Automated traffic successfully generated for {url}")
    except Exception as e:
        print(f"[-] Failed to reach {url}: {e}")


def capture_traffic(url, duration=10, output_file="temp.pcap"):
    """Captures traffic for a target URL and saves it to a .pcap file."""
    print(f"[*] Initializing capture sequence for: {url}")

    # Step 1: Resolve domain to IP
    domain = urlparse(url).netloc
    if not domain:
        raise ValueError("Invalid URL. Must include http:// or https://")
    try:
        target_ip = socket.gethostbyname(domain)
        print(f"[*] Resolved {domain} to IP: {target_ip}")
    except socket.gaierror:
        raise ValueError(f"Could not resolve domain: {domain}")

    # Step 2: Auto-detect the correct interface for current network
    iface = get_active_iface(target_ip)

    # Step 3: Start traffic generator in background thread
    traffic_thread = threading.Thread(target=generate_traffic, args=(url,))
    traffic_thread.start()

    # Step 4: Sniff packets
    print(f"[*] Sniffing for {duration} seconds... Please wait.")
    bpf_filter = f"host {target_ip} or port 53"
    packets = sniff(iface=iface, filter=bpf_filter, timeout=duration)

    # Step 5: Save to pcap
    wrpcap(output_file, packets)
    print(f"[+] Capture complete! Saved {len(packets)} packets to {output_file}")

    return output_file


if __name__ == "__main__":
    test_url = "https://www.wikipedia.org"
    try:
        capture_traffic(test_url)
    except Exception as err:
        print(f"[!] Error: {err}")