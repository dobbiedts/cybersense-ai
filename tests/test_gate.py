"""AI gate: normalisation, detection decisions, block responses, forwarding."""
import pytest

from conftest import FakeResponse, load_service

BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def verdict(threat, ml=0.0, dl=0.0, **extra):
    return {"is_threat": threat, "ml_confidence": ml, "dl_confidence": dl, "severity": "high", **extra}


@pytest.fixture
def gate(monkeypatch):
    g = load_service("ai-gate")
    calls = {"checked": [], "recorded": []}

    def fake_check(value):
        calls["checked"].append(value)
        sqli = "'" in value and "or" in value.lower() or "union" in value.lower()
        xss = "<script" in value.lower()
        return {"sqli": verdict(sqli, 1.0 if sqli else 0.0, 1.0 if sqli else 0.0),
                "xss": verdict(xss, 1.0 if xss else 0.0, 1.0 if xss else 0.0)}, None

    monkeypatch.setattr(g, "check_value", fake_check)
    monkeypatch.setattr(g, "record", lambda attack, payload, v, kind="threat": calls["recorded"].append((attack, kind)))
    monkeypatch.setattr(g.session, "request",
                        lambda **kw: FakeResponse(200, headers={"Content-Type": "text/html"}, content=b"shop page"))
    g.calls = calls
    return g


# ---------------------------------------------------------------- normalisation
def test_variants_decode_double_url_encoding(gate):
    forms = dict(gate.variants_of("1%2527%2520OR%25201%253D1"))
    assert forms["decoded"] == "1' OR 1=1"


def test_variants_strip_sql_inline_comments(gate):
    forms = dict(gate.variants_of("1' UNI/**/ON SEL/**/ECT 1--"))
    assert forms["no-comments"] == "1' UNION SELECT 1--"


def test_variants_decode_html_entities(gate):
    forms = dict(gate.variants_of("&lt;script&gt;alert(1)&lt;/script&gt;"))
    assert forms["decoded"] == "<script>alert(1)</script>"


def test_plain_value_has_single_variant(gate):
    assert gate.variants_of("wireless headphones") == [("raw", "wireless headphones")]


# ---------------------------------------------------------------- attribution
def test_attribute_single_hit(gate):
    assert gate.attribute({"sqli": verdict(True, 0.9, 0.9)}) == {"sqli"}


def test_attribute_prefers_type_whose_rf_agrees(gate):
    hits = {"sqli": verdict(True, 0.98, 1.0), "xss": verdict(True, 0.02, 1.0)}
    assert gate.attribute(hits) == {"sqli"}


def test_attribute_tie_keeps_both(gate):
    hits = {"sqli": verdict(True, 0.2, 0.9), "xss": verdict(True, 0.2, 0.9)}
    assert gate.attribute(hits) == {"sqli", "xss"}


# ---------------------------------------------------------------- decisions
def test_numeric_values_skip_the_models(gate):
    r = gate.app.test_client().get("/product?id=10")
    assert r.status_code == 200
    assert gate.calls["checked"] == []


def test_benign_request_is_forwarded(gate):
    r = gate.app.test_client().get("/search?q=O'Brien")
    assert r.status_code == 200
    assert r.data == b"shop page"
    assert r.headers["X-CyberSense-Gate"].startswith("allowed")


def test_attack_blocked_with_json_for_scripts(gate):
    r = gate.app.test_client().get("/search?q=1' OR '1'='1", headers={"Accept": "*/*"})
    assert r.status_code == 403
    assert r.headers["X-CyberSense-Gate"] == "blocked"
    assert r.get_json()["blocked_by"] == "CyberSense AI gate"


def test_attack_blocked_with_html_page_for_browsers(gate):
    r = gate.app.test_client().get("/search?q=1' OR '1'='1", headers=BROWSER)
    body = r.get_data(as_text=True)
    assert r.status_code == 403
    assert r.mimetype == "text/html"
    assert "CyberSense AI gate" in body and "SQL injection" in body
    assert "1' OR" not in body          # the payload is never echoed back


def test_comment_split_attack_caught_via_normalisation(gate):
    r = gate.app.test_client().get("/product?id=1' UNI/**/ON SEL/**/ECT 1--")
    assert r.status_code == 403


def test_only_primary_attack_type_is_recorded(gate):
    gate.app.test_client().get("/search?q=1' OR '1'='1")
    assert gate.calls["recorded"] == [("sqli", "threat")]


def test_fail_closed_when_detection_unavailable(gate, monkeypatch):
    monkeypatch.setattr(gate, "check_value", lambda v: ({}, "sqli API error: down"))
    r = gate.app.test_client().get("/search?q=hello")
    assert r.status_code == 503
    assert r.headers["X-CyberSense-Gate"] == "blocked"


def test_fail_open_allows_when_configured(gate, monkeypatch):
    monkeypatch.setattr(gate, "check_value", lambda v: ({}, "sqli API error: down"))
    monkeypatch.setattr(gate, "FAIL_MODE", "open")
    r = gate.app.test_client().get("/search?q=hello")
    assert r.status_code == 200