from flask import Flask, request, jsonify, render_template
import uuid
import os
import traceback

from capture     import capture_traffic
from extract     import extract_features
from fingerprint import generate_fingerprint
from classify    import classify_behavior

from flask_cors import CORS 

app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)  # Enable CORS for all routes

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
    return render_template("index.html")
    # return "Server is running!"


@app.route("/api/compare", methods=["POST"])
def compare():
    data  = request.get_json(silent=True) or {}
    url_a = (data.get("url_a") or "").strip()
    url_b = (data.get("url_b") or "").strip()

    # Validate both URLs
    errors = []
    if not _validate_url(url_a):
        errors.append("url_a is invalid.")
    if not _validate_url(url_b):
        errors.append("url_b is invalid.")
    if errors:
        return jsonify({"error": " ".join(errors)}), 400

    try:
        # Run pipeline for both URLs sequentially
        fingerprint_a = _run_pipeline(url_a)
        fingerprint_b = _run_pipeline(url_b)

        # Build diff
        diff = _build_diff(fingerprint_a, fingerprint_b)

        return jsonify({
            "status":        "ok",
            "fingerprint_a": fingerprint_a,
            "fingerprint_b": fingerprint_b,
            "diff":          diff,
        }), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    except PermissionError:
        return jsonify({"error": "Run Flask as Administrator for packet capture"}), 403

    except Exception:
        traceback.print_exc()
        return jsonify({"error": "Capture failed. Check server console."}), 500
    
def _build_diff(fp_a, fp_b):
    """Compare two fingerprints and return a diff object."""
    def cmp(key, lower_is_better=False):
        va = fp_a.get(key, 0)
        vb = fp_b.get(key, 0)
        if va == vb:
            winner = "tie"
        elif lower_is_better:
            winner = "a" if va < vb else "b"
        else:
            winner = "a" if va > vb else "b"
        return {"winner": winner, "a": va, "b": vb}

    return {
        "total_bytes":      cmp("total_bytes"),
        "total_packets":    cmp("total_packets"),
        "unique_ips":       cmp("unique_ips"),
        "mean_packet_size": cmp("mean_packet_size"),
        "behavior_label": {
            "a": fp_a.get("behavior_label", "Unknown"),
            "b": fp_b.get("behavior_label", "Unknown"),
        },
    }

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