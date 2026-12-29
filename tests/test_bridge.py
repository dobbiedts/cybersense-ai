"""Bridge: evidence report, risk feedback, dashboard endpoints, demo reset."""
import json
import re
import sqlite3
from datetime import datetime, timedelta

import pytest

from conftest import FakeResponse, load_service

CE_RESULT = {
    "ce_scores": {"CE1_firewalls": 0.23, "CE2_secure_config": 0.41, "CE3_user_access": 0.53,
                  "CE4_malware_protection": 0.71, "CE5_patch_management": 0.76},
    "status": {"CE1": "fail", "CE2": "fail", "CE3": "warn", "CE4": "pass", "CE5": "pass"},
    "remediation": {"CE1": "Deploy a WAF.", "CE2": "Harden config.", "CE3": "Least privilege."},
    "engine": "rules-v1",
}


def now(minutes_ago=0):
    return (datetime.utcnow() - timedelta(minutes=minutes_ago)).isoformat() + "Z"


@pytest.fixture
def bridge(tmp_path, monkeypatch):
    db_path = tmp_path / "data" / "events.db"
    b = load_service("bridge", {"DB_PATH": db_path, "BRIDGE_AUTO_LOOP": "false", "DEMO_MODE": "true"})
    posted = []

    def fake_post(url, json=None, timeout=None):
        posted.append((url, json))
        if url.endswith("/api/assess-evidence"):
            return FakeResponse(200, CE_RESULT)
        return FakeResponse(200, {"status": "updated"})

    monkeypatch.setattr(b.requests, "post", fake_post)
    b.posted = posted

    # threat_events and waf_events are normally created by the APIs and waf-logger
    conn = sqlite3.connect(db_path)
    conn.execute("""CREATE TABLE threat_events (event_id TEXT PRIMARY KEY, timestamp TEXT, attack_type TEXT,
                    ml_verdict TEXT, dl_verdict TEXT, final_verdict TEXT, ml_confidence REAL,
                    dl_confidence REAL, payload TEXT, severity TEXT)""")
    conn.execute("""CREATE TABLE waf_events (event_id TEXT PRIMARY KEY, timestamp TEXT, attack_type TEXT,
                    rule_ids TEXT, messages TEXT, method TEXT, uri TEXT, client_ip TEXT, unique_id TEXT)""")
    rows = [("a1", now(1), "sqli", "threat", "threat", 0.97, 0.99, "high"),
            ("a2", now(2), "xss", "threat", "threat", 0.95, 0.99, "high"),
            ("w1", now(3), "sqli", "waf", "waf", None, None, "critical"),
            ("w2", now(4), "xss", "waf", "waf", None, None, "high"),
            ("old", now(60 * 48), "sqli", "threat", "threat", 0.9, 0.9, "high")]   # outside the 24h window
    for eid, ts, attack, ml, dl, mlc, dlc, sev in rows:
        conn.execute("INSERT INTO threat_events VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (eid, ts, attack, ml, dl, "threat", mlc, dlc, "payload", sev))
    conn.execute("INSERT INTO waf_events VALUES ('w1', ?, 'sqli', '942100', '[]', 'GET', '/x', '', 'u1')", (now(3),))
    conn.execute("INSERT INTO waf_events VALUES ('w2', ?, 'xss', '941100,941110', '[]', 'GET', '/y', '', 'u2')", (now(4),))
    conn.commit()
    conn.close()
    b.client = b.app.test_client()
    return b


def test_summary_splits_waf_and_ai(bridge):
    s = bridge.client.get("/api/summary").get_json()
    assert s["total"] == 4                      # the 48-hour-old event is excluded
    assert (s["waf"], s["ai"]) == (2, 2)
    assert s["sqli"] == {"total": 2, "waf": 1, "ai": 1, "rules": {"942100": 1}}
    assert s["xss"]["rules"] == {"941100": 1, "941110": 1}


def test_evidence_summary_lines_match_compliance_engine_parser(bridge):
    # The rule-based engine reads these exact lines with regexes: keep the contract
    doc = bridge.build_evidence_document(bridge.get_recent_threats())
    for pattern, expected in [(r"Total threats detected:\s*(\d+)", 4), (r"SQL Injection attempts:\s*(\d+)", 2),
                              (r"XSS attempts:\s*(\d+)", 2), (r"High severity events:\s*(\d+)", 4)]:
        assert int(re.search(pattern, doc).group(1)) == expected


def test_boundary_wording_follows_which_layer_stopped_attacks(bridge):
    waf_only = [{"ml_verdict": "waf"}] * 3
    ai_only = [{"ml_verdict": "threat"}] * 3
    assert bridge.boundary_line("SQL injection", waf_only).endswith("PASS.")
    assert bridge.boundary_line("SQL injection", ai_only).endswith("FAIL.")
    assert bridge.boundary_line("SQL injection", waf_only + ai_only).endswith("WARN.")


def test_feedback_uses_per_attack_watch_thresholds(bridge):
    plan = bridge.apply_risk_feedback(CE_RESULT["ce_scores"], "test", 4)["plan"]
    assert plan["sqli"]["risk_level"] == plan["xss"]["risk_level"] == "critical"
    assert plan["sqli"]["watch_threshold"] == 0.25
    assert plan["xss"]["watch_threshold"] == 0.15
    pushed = {url: body for url, body in bridge.posted}
    assert pushed["http://sql-api:5000/config/risk"]["watch_threshold"] == 0.25


def test_risk_levels(bridge):
    assert bridge.risk_level_for(0.8) == "normal"
    assert bridge.risk_level_for(0.6) == "elevated"
    assert bridge.risk_level_for(0.3) == "critical"


def test_assessment_stores_full_result_for_report(bridge):
    body = bridge.client.post("/api/push-evidence").get_json()
    assert body["status"] == "assessed" and body["events_processed"] == 4
    latest = bridge.client.get("/api/ce-latest").get_json()
    assert latest["events_assessed"] == 4
    assert latest["result"]["remediation"]["CE1"] == "Deploy a WAF."
    history = bridge.client.get("/api/ce-history").get_json()
    assert history["total"] == 1


def test_assessment_error_changes_nothing(bridge, monkeypatch):
    monkeypatch.setattr(bridge.requests, "post", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("engine down")))
    r = bridge.client.post("/api/push-evidence")
    assert r.status_code == 502
    assert bridge.client.get("/api/feedback").get_json()["risk_log"] == []


def test_ce_history_skips_unreadable_rows(bridge):
    conn = sqlite3.connect(bridge.DB_PATH)
    conn.execute("INSERT INTO ce_scores VALUES ('2026-09-01T00:00:00Z', NULL)")
    conn.execute("INSERT INTO ce_scores VALUES ('2026-09-02T00:00:00Z', 'mock')")
    conn.execute("INSERT INTO ce_scores VALUES ('2026-09-03T00:00:00Z', '{}')")
    conn.execute("INSERT INTO ce_scores VALUES ('2026-09-04T00:00:00Z', ?)", (json.dumps({"CE1_firewalls": 0.2}),))
    conn.commit()
    conn.close()
    history = bridge.client.get("/api/ce-history").get_json()
    assert history["total"] == 1


def test_events_endpoint_labels_source(bridge):
    events = bridge.client.get("/api/events").get_json()["events"]
    assert {e["source"] for e in events} == {"waf", "ai"}


def test_demo_reset_clears_data_and_restores_normal(bridge):
    bridge.client.post("/api/push-evidence")
    body = bridge.client.post("/api/demo/reset").get_json()
    assert body["status"] == "reset"
    assert bridge.client.get("/api/summary").get_json()["total"] == 0
    assert bridge.client.get("/api/ce-latest").get_json() == {"status": "no assessment yet"}
    normal = [b for u, b in bridge.posted if u.endswith("/config/risk")][-2:]
    assert all(b["risk_level"] == "normal" and b["watch_threshold"] is None for b in normal)


def test_demo_reset_refused_unless_enabled(bridge, monkeypatch):
    monkeypatch.setattr(bridge, "DEMO_MODE", False)
    assert bridge.client.post("/api/demo/reset").status_code == 403
    assert bridge.client.get("/api/summary").get_json()["total"] == 4