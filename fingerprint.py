from datetime import datetime

def generate_fingerprint(url, features):
    timestamp = datetime.utcnow().isoformat()
    protocol_distribution = features.get("protocol_distribution", {})

    if protocol_distribution:
        top_protocol = max(protocol_distribution, key=lambda p: protocol_distribution[p])
    else:
        top_protocol = "Unknown"
    
    # Step 3: Assemble the card
    fingerprint = {
        "site_url":             url,
        "capture_timestamp":    timestamp,
        "total_packets":        features.get("total_packets", 0),
        "total_bytes":          features.get("total_bytes", 0),
        "top_protocol":         top_protocol,
        "unique_ips":           features.get("unique_dest_ips", []),
        "dns_queries":          features.get("dns_queries", []),
        "mean_packet_size":     features.get("mean_packet_size", 0.0),
        "max_packet_size":      features.get("max_packet_size", 0),
        "protocol_distribution":protocol_distribution,
        "size_buckets":         features.get("size_buckets", {}),
        "bytes_per_second":     features.get("bytes_per_second", {}),
        "behavior_label":       "Unknown",  # classify.py will overwrite this
        "confidence":           0,          # classify.py will overwrite this
    }
    return fingerprint

if __name__ == "__main__":
    import json
    # Quick test with fake features
    test_features = {
        "total_packets": 32,
        "total_bytes": 30160,
        "protocol_distribution": {"HTTPS": 100.0},
        "unique_dest_ips": ["103.102.166.224"],
        "dns_queries": [],
        "mean_packet_size": 942.5,
        "max_packet_size": 4290,
        "size_buckets": {"0-100": 17, "101-500": 3},
        "bytes_per_second": {"0": 29974, "1": 186},
    }
    fp = generate_fingerprint("https://www.wikipedia.org", test_features)
    print(json.dumps(fp, indent=2))