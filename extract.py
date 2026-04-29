# from scapy.all import rdpcap, IP, TCP, UDP, DNS, ICMP, ARP, Raw
# from collections import Counter
# import statistics

# def _classify_packet_protocol(pkt):
#     """Return a single protocol label for a packet (priority order matters)."""
#     if pkt.haslayer(DNS):
#         return "DNS"
#     if pkt.haslayer(TCP):
#         # Port 443 → HTTPS, everything else → TCP
#         tcp = pkt[TCP] # This extracts the TCP layer from the packet so we can inspect its source and destination ports
#         if tcp.dport == 443 or tcp.sport == 443: # If either the source or destination port is 443, we classify it as HTTPS traffic
#             return "HTTPS"
#         return "TCP"
#     if pkt.haslayer(UDP):
#         return "UDP"
#     if pkt.haslayer(ICMP):
#         return "ICMP"
#     if pkt.haslayer(ARP):
#         return "ARP"
#     return "OTHER"

# def extract_features(pcap_path: str) -> dict: