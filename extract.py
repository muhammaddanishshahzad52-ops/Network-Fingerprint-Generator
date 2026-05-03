from scapy.all import rdpcap, IP, TCP, UDP, DNS, ICMP, ARP, Raw
from collections import Counter
import statistics

def _classify_packet_protocol(pkt):
    """Return a protocol label per FR-3: TCP, UDP, DNS, HTTPS, HTTP, ICMP, ARP"""

    # DNS — check before UDP since DNS runs on UDP
    if pkt.haslayer(DNS):
        return "DNS"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]

        # HTTP — port 80
        if tcp.dport == 80 or tcp.sport == 80:
            return "HTTP"

        # HTTPS — port 443 WITH actual payload data
        if tcp.dport == 443 or tcp.sport == 443:
            if pkt.haslayer(Raw):
                return "HTTPS"
            return "TCP"   # SYN, ACK, FIN — control packets, no payload

        return "TCP"

    if pkt.haslayer(UDP):
        return "UDP"

    if pkt.haslayer(ICMP):
        return "ICMP"

    if pkt.haslayer(ARP):
        return "ARP"

    return "OTHER"

def extract_features(pcap_path: str) -> dict:
    """
    Read a .pcap file and return a feature dictionary.
 
    Keys returned
    -------------
    total_packets       : int
    protocol_counts     : dict  {protocol: count}
    protocol_distribution: dict {protocol: percentage}   # sums to 100 %
    packet_sizes        : list[int]   # bytes per packet
    mean_packet_size    : float
    min_packet_size     : int
    max_packet_size     : int
    unique_dest_ips     : list[str]
    dns_queries         : list[str]
    total_bytes         : int
    inter_arrival_times : list[float]  # seconds between consecutive packets
    packet_timestamps   : list[float]  # absolute epoch timestamps
    size_buckets        : dict  # for histogram (FR-7)
    bytes_per_second    : dict  # {second_offset: bytes} for timeline (FR-7)
    """

    packets = rdpcap(pcap_path) # This reads the .pcap file and returns a list of Scapy packet objects that we can analyze
    total_packets = len(packets) # This counts how many packets were captured in total

    protocol_labels = []
    packet_sizes    = []
    dest_ips        = []
    dns_queries     = []
    timestamps      = []

    if not packets:
        return _empty_features()

    for pkt in packets:
        protocol_labels.append(_classify_packet_protocol(pkt)) # This determines the protocol of each packet and stores it in a list
        packet_sizes.append(len(pkt)) # This calculates the size of each packet in bytes and stores
        
        if pkt.haslayer(IP):
            dest_ips.append(pkt[IP].dst) # This extracts the destination IP address from the IP layer of the packet and stores it in a list
        
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0: # DNS query packets have qr=0, while responses have qr=1
            qd = pkt[DNS].qd
            while qd:
                try:
                    dns_queries.append(qd.qname.decode().rstrip("."))
                except Exception:
                    pass
                qd = qd.payload if hasattr(qd, "payload") else None

        timestamps.append(float(pkt.time))

    total_bytes = sum(packet_sizes)

    protocol_counts = dict(Counter(protocol_labels))
    protocol_distribution = {
        proto: round((count / total_packets) * 100, 2)
        for proto, count in protocol_counts.items()
    }

    mean_packet_size = round(statistics.mean(packet_sizes), 2) if packet_sizes else 0.0
    min_packet_size  = min(packet_sizes) if packet_sizes else 0
    max_packet_size  = max(packet_sizes) if packet_sizes else 0

    # Unique destination IPs
    unique_dest_ips = list(set(dest_ips))

     # Unique DNS queries (preserve order)
    seen = set()
    unique_dns = []
    for q in dns_queries:
        if q not in seen:
            seen.add(q)
            unique_dns.append(q)

    # Inter-arrival times
    timestamps_sorted = sorted(timestamps)
    inter_arrival_times = [
        round(timestamps_sorted[i] - timestamps_sorted[i - 1], 6)
        for i in range(1, len(timestamps_sorted))
    ]


    size_buckets = {
        "0-100":    0,
        "101-500":  0,
        "501-1000": 0,
        "1001-1500":0,
        "1500+":    0,
    }

    for s in packet_sizes:
        if s <= 100:
            size_buckets["0-100"] += 1
        elif s <= 500:
            size_buckets["101-500"] += 1
        elif s <= 1000:
            size_buckets["501-1000"] += 1
        elif s <= 1500:
            size_buckets["1001-1500"] += 1
        else:
            size_buckets["1500+"] += 1


    bytes_per_second: dict[int, int] = {}
    if timestamps_sorted:
        t0 = int(timestamps_sorted[0])
        for pkt, ts in zip(packets, timestamps_sorted):
            offset = int(ts) - t0
            bytes_per_second[offset] = bytes_per_second.get(offset, 0) + len(pkt)

    
    return {
        "total_packets":         total_packets,
        "protocol_counts":       protocol_counts,
        "protocol_distribution": protocol_distribution,
        "packet_sizes":          packet_sizes,
        "mean_packet_size":      mean_packet_size,
        "min_packet_size":       min_packet_size,
        "max_packet_size":       max_packet_size,
        "unique_dest_ips":       unique_dest_ips,
        "dns_queries":           unique_dns,
        "total_bytes":           total_bytes,
        "inter_arrival_times":   inter_arrival_times,
        "packet_timestamps":     timestamps_sorted,
        "size_buckets":          size_buckets,
        "bytes_per_second":      bytes_per_second,
    }

def _empty_features() -> dict:
    return {
        "total_packets":         0,
        "protocol_counts":       {},
        "protocol_distribution": {},
        "packet_sizes":          [],
        "mean_packet_size":      0.0,
        "min_packet_size":       0,
        "max_packet_size":       0,
        "unique_dest_ips":       [],
        "dns_queries":           [],
        "total_bytes":           0,
        "inter_arrival_times":   [],
        "packet_timestamps":     [],
        "size_buckets":          {"0-100":0,"101-500":0,"501-1000":0,"1001-1500":0,"1500+":0},
        "bytes_per_second":      {},
    }

 
# ---------------------------------------------------------------------------
# Quick self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import json, sys
 
    pcap = sys.argv[1] if len(sys.argv) > 1 else "temp.pcap"
    print(f"[*] Extracting features from: {pcap}")
    features = extract_features(pcap)
 
    # Pretty-print without the raw lists (too long for console)
    summary = {k: v for k, v in features.items()
               if k not in ("packet_sizes", "inter_arrival_times", "packet_timestamps")}
    print(json.dumps(summary, indent=2))
    print(f"\n[+] Done. {features['total_packets']} packets processed.")