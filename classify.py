def classify_behavior(fingerprint):
    
    total_bytes      = fingerprint.get("total_bytes", 0)
    total_packets    = fingerprint.get("total_packets", 0)
    mean_packet_size = fingerprint.get("mean_packet_size", 0)
    unique_ips       = len(fingerprint.get("unique_ips", []))
    dns_queries      = len(fingerprint.get("dns_queries", []))
    top_protocol     = fingerprint.get("top_protocol", "Unknown")

    # streaming and media-heavy sites often needs atleast 30 sec to generate enough traffic, so we can be more confident in this rule
    if total_bytes > 100000 and mean_packet_size > 800:
        return {"label": "Streaming", "confidence": 75}

    # Social Media — focus on unique IPs since interaction is limited
    if unique_ips > 3 and mean_packet_size < 600:
        return {"label": "Social Media", "confidence": 70}

    # Static Content — most reliable rule
    if total_packets < 50 and dns_queries < 3:
        return {"label": "Static Content", "confidence": 85}

    # API-Heavy
    if mean_packet_size < 300 and top_protocol == "HTTPS":
        return {"label": "API-Heavy", "confidence": 75}

    return {"label": "Unknown", "confidence": 0}

if __name__ == "__main__":
    import json

    test_fingerprint = {
        "total_bytes": 30160,
        "total_packets": 32,
        "mean_packet_size": 942.5,
        "unique_ips": ["103.102.166.224"],
        "dns_queries": [],
        "top_protocol": "HTTPS",
    }

    result = classify_behavior(test_fingerprint)
    print(json.dumps(result, indent=2))