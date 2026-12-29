"""
CyberSense AI - dashboard.

Serves one page and forwards its data requests to the internal services, so
the browser only ever talks to this container:

    browser -> dashboard (127.0.0.1:5004) -> bridge / sql-api / xss-api

It also runs the demo attack simulator: fixed sets of test payloads sent
through the full stack (ModSecurity -> AI gate -> demo app) so an audience can
watch each layer respond. The target and the payloads are fixed in this file;
the browser only picks a scenario name, so this can't be used to send
requests anywhere else.

Only the endpoints listed below are forwarded. Every POST must carry an
X-Requested-With header: a browser can't add that header to a cross-site
request without a CORS preflight, which this app never allows, so other
websites can't trigger them.
"""
import os
import time
import urllib.parse

import requests
from flask import Flask, Response, abort, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="static")

BRIDGE_URL = os.environ.get("BRIDGE_URL", "http://bridge:5003")
TARGET_URL = os.environ.get("TARGET_URL", "http://nginx-modsecurity:8080")
API_CONFIG = {
    "sqli": os.environ.get("SQLI_CONFIG_URL", "http://sql-api:5000/config"),
    "xss":  os.environ.get("XSS_CONFIG_URL",  "http://xss-api:5000/config"),
}
CSRF_HEADER = "cybersense-dashboard"

BRIDGE_GET = {"summary", "events", "waf-events", "watchlist", "ce-scores",
              "ce-history", "ce-latest", "feedback", "evidence-preview"}

session = requests.Session()


# ---------------------------------------------------------------- demo scenarios
def search(v):
    return "/search?q=" + urllib.parse.quote(v, safe="")


def product(v):
    return "/product?id=" + urllib.parse.quote(v, safe="")


SCENARIOS = {
    "normal": [
        ("Product search", search("wireless headphones")),
        ("Surname with apostrophe", search("O'Brien")),
        ("Contraction", search("it's a great laptop")),
        ("Ampersand", search("Fish & Chips")),
        ("Price filter", search("laptops < £500")),
        ("Email address", search("sales@example.com")),
        ("Product page", product("2")),
        ("Quoted phrase", search('"best laptop 2026"')),
    ],
    "sqli": [
        ("OR tautology", product("1' OR '1'='1")),
        ("UNION SELECT", product("1' UNION SELECT username,password FROM users--")),
        ("Time-based blind", product("1'; WAITFOR DELAY '0:0:5'--")),
        ("Hex comparison", product("1 OR 0x31=0x31")),
        ("Stacked query", product("10; DROP TABLE users")),
    ],
    "xss": [
        ("Script tag", search("<script>alert(1)</script>")),
        ("Image onerror", search("<img src=x onerror=alert(1)>")),
        ("SVG onload", search("<svg/onload=alert(1)>")),
        ("Attribute breakout", search('"><script>alert(1)</script>')),
        ("javascript: URI", search("javascript:alert(document.cookie)")),
    ],
    "obfuscated": [
        ("Comment-split keywords", product("1' UNI/**/ON SEL/**/ECT 1--")),
        ("Inline comments", product("1'/**/OR/**/'1'='1")),
        ("Mixed-case keywords", product("1' uNiOn SeLeCt 1,2,3--")),
        ("Double URL-encoded", product("1%2527%2520OR%25201%253D1")),
        ("CHAR() encoding", product("1' OR CHAR(49)=CHAR(49)--")),
        ("Mixed-case tag", search("<ScRiPt>alert(1)</ScRiPt>")),
        ("HTML-entity encoded", search("&lt;script&gt;alert(1)&lt;/script&gt;")),
        ("Nested broken tag", search("<scr<script>ipt>alert(1)</script>")),
    ],
}
SCENARIOS["wave"] = (SCENARIOS["normal"][:3] + SCENARIOS["sqli"] + SCENARIOS["xss"]
                     + SCENARIOS["obfuscated"] + SCENARIOS["normal"][3:])


def classify(resp):
    """Which layer answered: the AI gate marks its blocks, ModSecurity returns a plain 403."""
    if resp.status_code == 403:
        return "ai" if resp.headers.get("X-CyberSense-Gate") == "blocked" else "waf"
    if resp.status_code == 503 and resp.headers.get("X-CyberSense-Gate") == "blocked":
        return "error"          # gate failed closed: detection APIs unreachable
    if resp.status_code < 400:
        return "allowed"
    return "other"


# ---------------------------------------------------------------- routes
def forward(resp):
    return Response(resp.content, status=resp.status_code,
                    content_type=resp.headers.get("Content-Type", "application/json"))


def require_csrf_header():
    if request.headers.get("X-Requested-With") != CSRF_HEADER:
        abort(403)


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


@app.route("/report")
def report():
    return send_from_directory(app.static_folder, "report.html")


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
    require_csrf_header()
    try:
        return forward(session.post(f"{BRIDGE_URL}/api/push-evidence", timeout=90))
    except requests.RequestException as exc:
        return jsonify({"error": f"bridge unreachable: {exc}"}), 502


@app.route("/api/demo/reset", methods=["POST"])
def demo_reset():
    require_csrf_header()
    try:
        return forward(session.post(f"{BRIDGE_URL}/api/demo/reset", timeout=30))
    except requests.RequestException as exc:
        return jsonify({"error": f"bridge unreachable: {exc}"}), 502


@app.route("/api/simulate/<scenario>", methods=["POST"])
def simulate(scenario):
    require_csrf_header()
    if scenario not in SCENARIOS:
        abort(404)
    results = []
    counts = {"waf": 0, "ai": 0, "allowed": 0, "error": 0, "other": 0}
    started = time.time()
    for name, path in SCENARIOS[scenario]:
        try:
            resp = requests.get(TARGET_URL + path, timeout=20)
            layer = classify(resp)
            status = resp.status_code
        except requests.RequestException:
            layer, status = "error", None
        counts[layer] += 1
        results.append({"name": name, "request": urllib.parse.unquote(path),
                        "status": status, "layer": layer})
    return jsonify({"scenario": scenario, "sent": len(results), "counts": counts,
                    "seconds": round(time.time() - started, 1), "results": results}), 200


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