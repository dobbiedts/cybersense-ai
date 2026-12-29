"""Dashboard: what it forwards, CSRF guard, security headers, attack simulator."""
import pytest

from conftest import FakeResponse, load_service

CSRF = {"X-Requested-With": "cybersense-dashboard"}


@pytest.fixture
def dash(monkeypatch):
    d = load_service("dashboard", {"BRIDGE_URL": "http://bridge:5003",
                                   "TARGET_URL": "http://nginx-modsecurity:8080"})
    d.client = d.app.test_client()
    return d


def test_page_and_report_served_with_security_headers(dash):
    for path in ("/", "/report"):
        r = dash.client.get(path)
        assert r.status_code == 200
        assert "script-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_only_listed_bridge_endpoints_are_forwarded(dash, monkeypatch):
    seen = []
    monkeypatch.setattr(dash.session, "get", lambda url, timeout: seen.append(url) or FakeResponse(200, {}, content=b"{}"))
    assert dash.client.get("/api/summary").status_code == 200
    assert dash.client.get("/api/demo").status_code == 404
    assert dash.client.get("/api/..%2fhealth").status_code == 404
    assert seen == ["http://bridge:5003/api/summary"]


@pytest.mark.parametrize("path", ["/api/push-evidence", "/api/demo/reset", "/api/simulate/sqli"])
def test_posts_require_csrf_header(dash, path):
    assert dash.client.post(path).status_code == 403


def test_unknown_scenario_rejected(dash):
    assert dash.client.post("/api/simulate/evil", headers=CSRF).status_code == 404


def test_classify_layers(dash):
    assert dash.classify(FakeResponse(403, headers={"X-CyberSense-Gate": "blocked"})) == "ai"
    assert dash.classify(FakeResponse(403)) == "waf"
    assert dash.classify(FakeResponse(503, headers={"X-CyberSense-Gate": "blocked"})) == "error"
    assert dash.classify(FakeResponse(200)) == "allowed"
    assert dash.classify(FakeResponse(500)) == "other"


def test_simulator_only_targets_the_configured_stack(dash, monkeypatch):
    targets = []

    def fake_get(url, timeout):
        targets.append(url)
        return FakeResponse(403 if "OR" in url or "%27" in url else 200)

    monkeypatch.setattr(dash.requests, "get", fake_get)
    body = dash.client.post("/api/simulate/sqli", headers=CSRF).get_json()
    assert body["sent"] == len(dash.SCENARIOS["sqli"])
    assert sum(body["counts"].values()) == body["sent"]
    assert all(t.startswith("http://nginx-modsecurity:8080/") for t in targets)


def test_wave_mixes_normal_traffic_and_attacks(dash):
    wave = dash.SCENARIOS["wave"]
    assert set(dash.SCENARIOS["normal"]) <= set(wave)
    assert set(dash.SCENARIOS["obfuscated"]) <= set(wave)