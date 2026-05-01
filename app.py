from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def index():
    return "Server is running!"

@app.route("/api/analyze", methods=["POST"])
def analyze():
    # Step 1: Read the JSON body the frontend sends
    data = request.get_json()
    print(data)  # let's see what arrives
    
    # Step 2: Extract the URL from it
    url = data.get("url")
    print(f"Received URL: {url}")
    
    # Step 3: Send something back for now
    return jsonify({"status": "ok", "received": url})

if __name__ == "__main__":
    app.run(port=5000, debug=True)