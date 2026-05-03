import socket
import threading
import requests
import json
import time
from urllib.parse import urlparse
from scapy.all import sniff, wrpcap, rdpcap, get_if_list, IP, TCP, UDP, DNS, ICMP, ARP
from scapy.arch.windows import get_windows_if_list
from collections import Counter
import statistics


# ── Interface auto-detection (from your capture.py) ──────────────────────────

def get_active_iface(target_ip):
    local_ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target_ip, 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    scapy_ifaces = get_if_list()
    windows_ifaces = get_windows_if_list()

    guid_to_scapy = {}
    for scapy in scapy_ifaces:
        for win in windows_ifaces:
            guid = win.get('guid', '')
            if guid and guid.upper() in scapy.upper():
                guid_to_scapy[guid.upper()] = scapy

    if local_ip:
        for win in windows_ifaces:
            addrs = win.get('ips', [])
            if local_ip in addrs:
                guid = win.get('guid', '').upper()
                if guid in guid_to_scapy:
                    return guid_to_scapy[guid]

    for iface in scapy_ifaces:
        if 'Loopback' not in iface and 'NPF_' in iface:
            return iface

    raise RuntimeError("No usable network interface found.")


# ── Traffic generator ─────────────────────────────────────────────────────────

def generate_traffic(url):
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        requests.get(url, headers=headers, timeout=5)
        time.sleep(1)
        requests.get(url, headers=headers, timeout=5)
    except Exception:
        pass


# ── Protocol classifier ───────────────────────────────────────────────────────

def _classify_packet_protocol(pkt):
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        if tcp.dport == 443 or tcp.sport == 443:
            return "HTTPS"
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(ARP):
        return "ARP"
    return "OTHER"


# ── Feature extractor ─────────────────────────────────────────────────────────

def extract_features(packets):
    if not packets:
        return {
            "total_packets": 0,
            "protocol_distribution": {},
            "mean_packet_size": 0,
            "max_packet_size": 0,
            "total_bytes": 0,
            "unique_dest_ips": [],
            "dns_queries": [],
            "size_buckets": {"0-100":0,"101-500":0,"501-1000":0,"1001-1500":0,"1500+":0},
        }

    protocol_labels = []
    packet_sizes    = []
    dest_ips        = []
    dns_queries     = []

    for pkt in packets:
        protocol_labels.append(_classify_packet_protocol(pkt))
        packet_sizes.append(len(pkt))
        if pkt.haslayer(IP):
            dest_ips.append(pkt[IP].dst)
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            qd = pkt[DNS].qd
            while qd:
                try:
                    dns_queries.append(qd.qname.decode().rstrip("."))
                except Exception:
                    pass
                qd = qd.payload if hasattr(qd, "payload") else None

    total_packets = len(packets)
    total_bytes   = sum(packet_sizes)
    protocol_counts = dict(Counter(protocol_labels))
    protocol_distribution = {
        p: round((c / total_packets) * 100, 2)
        for p, c in protocol_counts.items()
    }

    size_buckets = {"0-100":0,"101-500":0,"501-1000":0,"1001-1500":0,"1500+":0}
    for s in packet_sizes:
        if s <= 100:       size_buckets["0-100"] += 1
        elif s <= 500:     size_buckets["101-500"] += 1
        elif s <= 1000:    size_buckets["501-1000"] += 1
        elif s <= 1500:    size_buckets["1001-1500"] += 1
        else:              size_buckets["1500+"] += 1

    return {
        "total_packets":         total_packets,
        "protocol_distribution": protocol_distribution,
        "mean_packet_size":      round(statistics.mean(packet_sizes), 2),
        "max_packet_size":       max(packet_sizes),
        "total_bytes":           total_bytes,
        "unique_dest_ips":       list(set(dest_ips)),
        "dns_queries":           list(set(dns_queries)),
        "size_buckets":          size_buckets,
    }


# ── Single URL capture + extract ─────────────────────────────────────────────

def capture_and_extract(url, duration=10):
    print(f"\n{'='*60}")
    print(f"  Testing: {url}")
    print(f"{'='*60}")

    domain = urlparse(url).netloc
    if not domain:
        return {"error": "Invalid URL"}

    try:
        target_ip = socket.gethostbyname(domain)
        print(f"  Resolved: {domain} → {target_ip}")
    except socket.gaierror:
        print(f"  DNS failed for {domain}")
        return {"error": f"DNS failed: {domain}"}

    try:
        iface = get_active_iface(target_ip)
        print(f"  Interface: {iface}")
    except RuntimeError as e:
        return {"error": str(e)}

    # Start traffic in background
    t = threading.Thread(target=generate_traffic, args=(url,))
    t.start()

    print(f"  Sniffing for {duration} seconds...")
    bpf_filter = f"host {target_ip}"
    packets = sniff(iface=iface, filter=bpf_filter, timeout=duration)
    print(f"  Captured: {len(packets)} packets")

    features = extract_features(packets)
    features["site_url"] = url
    return features


# ── Main test runner ──────────────────────────────────────────────────────────

TEST_URLS = [
    # Streaming
    "https://claude.com/product/claude-code",
    "https://www.anthropic.com",
    "https://www.twitch.tv",

    # Social Media
    "https://www.instagram.com",
    "https://www.reddit.com",
    "https://www.linkedin.com",

    # Static Content
    "https://www.wikipedia.org",
    "https://www.bbc.com/news",
    "https://www.python.org",
    "https://www.github.com",
    "https://www.stackoverflow.com",

    # API-Heavy
    "https://api.github.com",
    "https://httpbin.org/get",
    "https://jsonplaceholder.typicode.com/posts",

    # Unknown / blocks requests
    "https://www.youtube.com",
    "https://gemini.google.com",
]

if __name__ == "__main__":
    results = []

    for url in TEST_URLS:
        try:
            data = capture_and_extract(url, duration=10)
            results.append(data)
        except Exception as e:
            print(f"  ERROR: {e}")
            results.append({"site_url": url, "error": str(e)})

    # Save all results to a JSON file
    with open("test_results.json", "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n{'='*60}")
    print(f"  Done! Results saved to test_results.json")
    print(f"  Share that file and I will write accurate classify rules")
    print(f"{'='*60}")