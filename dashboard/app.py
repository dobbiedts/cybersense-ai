"""
CyberSense AI - dashboard.

Serves one page and forwards its data requests to the internal services, so
the browser only ever talks to this container:

    browser -> dashboard (127.0.0.1:5004) -> bridge / sql-api / xss-api

Only the endpoints listed below are forwarded (read-only GETs, plus the one
POST that runs an assessment). The POST must carry an X-Requested-With header:
a browser can't add that header to a cross-site request without a CORS
preflight, which this app never allows, so other websites can't trigger it.
"""
import os

import requests
from flask import Flask, Response, abort, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="static")

BRIDGE_URL = os.environ.get("BRIDGE_URL", "http://bridge:5003")
API_CONFIG = {
    "sqli": os.environ.get("SQLI_CONFIG_URL", "http://sql-api:5000/config"),
    "xss":  os.environ.get("XSS_CONFIG_URL",  "http://xss-api:5000/config"),
}

BRIDGE_GET = {"summary", "events", "waf-events", "watchlist", "ce-scores",
              "ce-history", "feedback", "evidence-preview"}

session = requests.Session()


def forward(resp):
    return Response(resp.content, status=resp.status_code,
                    content_type=resp.headers.get("Content-Type", "application/json"))


@app.after_request
def security_headers(resp):
    # The page shows attack payloads as data: make sure nothing on it can execute
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/api/<name>", methods=["GET"])
def bridge_get(name):
    if name not in BRIDGE_GET:
        abort(404)
    try:
        return forward(session.get(f"{BRIDGE_URL}/api/{name}", timeout=10))
    except requests.RequestException as exc:
        return jsonify({"error": f"bridge unreachable: {exc}"}), 502


@app.route("/api/push-evidence", methods=["POST"])
def run_assessment():
    if request.headers.get("X-Requested-With") != "cybersense-dashboard":
        abort(403)
    try:
        return forward(session.post(f"{BRIDGE_URL}/api/push-evidence", timeout=90))
    except requests.RequestException as exc:
        return jsonify({"error": f"bridge unreachable: {exc}"}), 502


@app.route("/api/config/<attack>", methods=["GET"])
def api_config(attack):
    if attack not in API_CONFIG:
        abort(404)
    try:
        return forward(session.get(API_CONFIG[attack], timeout=5))
    except requests.RequestException as exc:
        return jsonify({"error": f"{attack} API unreachable: {exc}"}), 502


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5004)