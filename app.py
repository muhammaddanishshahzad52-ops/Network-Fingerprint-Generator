from flask import Flask, request, jsonify
import uuid
import os
import traceback

from capture     import capture_traffic
from extract     import extract_features
from fingerprint import generate_fingerprint
from classify    import classify_behavior

app = Flask(__name__)

PCAP_DIR = "pcaps"
os.makedirs(PCAP_DIR, exist_ok=True)

def _validate_url(url):
    return isinstance(url, str) and url.startswith(("http://", "https://"))

def _run_pipeline(url):
    """Full pipeline for one URL. Returns completed fingerprint dict."""
    pcap_file = os.path.join(PCAP_DIR, f"capture_{uuid.uuid4().hex[:8]}.pcap")

    # Step 1: Capture
    capture_traffic(url, output_file=pcap_file)

    # Step 2: Extract
    features = extract_features(pcap_file)

    # Step 3: Build fingerprint
    fingerprint = generate_fingerprint(url, features)

    # Step 4: Classify and overwrite defaults
    result = classify_behavior(fingerprint)
    fingerprint["behavior_label"] = result["label"]
    fingerprint["confidence"]     = result["confidence"]

    # Step 5: Clean up pcap
    try:
        os.remove(pcap_file)
    except OSError:
        pass

    return fingerprint

@app.route("/")
def index():
    return "Server is running!"

@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    url  = (data.get("url") or "").strip()

    if not _validate_url(url):
        return jsonify({
            "error": "Invalid URL. Please include http:// or https://"
        }), 400

    try:
        fingerprint = _run_pipeline(url)
        return jsonify({"status": "ok", "fingerprint": fingerprint}), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    except PermissionError:
        return jsonify({"error": "Run Flask as Administrator for packet capture"}), 403

    except Exception:
        traceback.print_exc()
        return jsonify({"error": "Capture failed. Check server console."}), 500

@app.route("/api/health", methods=["GET"])
def health():
    """Quick check to confirm Flask is running."""
    return jsonify({"status": "running"}), 200

if __name__ == "__main__":
    print("=" * 50)
    print(" Network Fingerprint Generator — Flask API")
    print(" Run as Administrator!")
    print("=" * 50)
    app.run(host="0.0.0.0", port=5000, debug=True)