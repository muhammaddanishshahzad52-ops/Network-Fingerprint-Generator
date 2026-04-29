import socket # We need this to resolve domain names to IP addresses
import threading # We use threading to run the traffic generator in the background while we sniff packets
import requests # This is a popular library for making HTTP requests. We'll use it to generate traffic to the target URL.
from urllib.parse import urlparse # This helps us parse the URL to extract the domain name for DNS resolution
from scapy.all import sniff, wrpcap # Scapy is a powerful packet manipulation library. We use it to capture and save network traffic.

def generate_traffic(url):
    """Silently visits the website in the background to generate network packets."""
    try:
        # We use a standard browser User-Agent so websites don't block the automated request
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'} # Pretend to be a normal browser
        requests.get(url, headers=headers, timeout=5) # We set a timeout to avoid hanging if the site is slow or unresponsive
        print(f"[+] Automated traffic successfully generated for {url}")
    except Exception as e:
        print(f"[-] Failed to reach {url}: {e}")

def capture_traffic(url, duration=10, output_file="temp.pcap"):
    """Captures traffic for a target URL and saves it to a .pcap file."""
    print(f"[*] Initializing capture sequence for: {url}")
    
    # Step 1: Parse the URL and resolve it to an IP address
    domain = urlparse(url).netloc # Extract the domain name from the URL (e.g., "www.wikipedia.org") for DNS resolution stripping out the "http://" or "https://" and any path/query parameters
    if not domain:
        raise ValueError("Invalid URL. Must include http:// or https://")
        
    try:
        target_ip = socket.gethostbyname(domain) # This converts the domain name to an IP address (e.g., "www.wikipedia.org" -> "
        print(f"[*] Resolved {domain} to IP: {target_ip}")
    except socket.gaierror:
        raise ValueError(f"Could not resolve domain: {domain}")

    # Step 2: Start the automated traffic generator in a separate thread
    # We do this so the script doesn't "pause" waiting for the website to load
    traffic_thread = threading.Thread(target=generate_traffic, args=(url,)) # This creates a new thread that will run the generate_traffic function with the target URL as an argument
    traffic_thread.start()

    # Step 3: Sniff the network for the specified duration
    print(f"[*] Sniffing active interface for {duration} seconds... Please wait.")
    
    # BPF (Berkeley Packet Filter) ensures we ONLY capture traffic to/from our target IP
    # This prevents background noise from ruining the fingerprint
    bpf_filter = f"host {target_ip}" 
    packets = sniff(filter=bpf_filter, timeout=duration) # This captures packets that match the BPF filter for the specified duration (in seconds). The captured packets are stored in the 'packets' variable as a list of Scapy packet objects.

    # Step 4: Save the raw packets to disk for Day 2 to process
    wrpcap(output_file, packets) # Save all packets in memory to a .pcap file on disk. This file can be opened with Wireshark or processed with Scapy later.
    print(f"[+] Capture complete! Saved {len(packets)} packets to {output_file}")
    
    return output_file

# --- Testing Block ---
# This code only runs if you execute this file directly (not when Flask imports it later)
if __name__ == "__main__":
    test_url = "https://www.wikipedia.org"
    
    # IMPORTANT: You must run this script as Administrator/root!
    try:
        capture_traffic(test_url)
    except Exception as err:
        print(f"[!] Error: {err}")