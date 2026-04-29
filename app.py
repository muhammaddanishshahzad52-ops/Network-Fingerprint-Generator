# from flask import Flask, render_template, jsonify
# from sniffer_logic import run_sniffer

# app = Flask(__name__)

# @app.route('/')
# def index():
#     # This serves your HTML page
#     return render_template('index.html')

# @app.route('/scan')
# def scan():
#     # This triggers the sniffer and returns data as JSON
#     try:
#         data = run_sniffer(packet_count=50) # Smaller count for faster testing
#         return jsonify(data)
#     except Exception as e:
#         return jsonify({"error": str(e)}), 500

# if __name__ == '__main__':
#     # Start the Flask server
#     app.run(debug=True)