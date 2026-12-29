"""WAF logger: which ModSecurity audit entries count as WAF blocks, and storage."""
import json
import sqlite3

import pytest

from conftest import load_service


def message(rule_id, tags=None, severity="2", data=""):
    return {"message": f"rule {rule_id}",
            "details": {"ruleId": rule_id, "tags": tags if tags is not None else [], "severity": severity, "data": data}}


def entry(uid, messages, headers=None, uri="/product?id=1%27%20OR%201%3D1"):
    return {"transaction": {"unique_id": uid, "time_stamp": "Mon Oct 26 22:01:02 2026", "client_ip": "172.18.0.1",
                            "request": {"method": "GET", "uri": uri},
                            "response": {"http_code": 403, "headers": headers or {}},
                            "messages": messages}}


@pytest.fixture
def logger(tmp_path, monkeypatch):
    w = load_service("waf-logger", {"DB_PATH": tmp_path / "data" / "events.db",
                                    "AUDIT_LOG": tmp_path / "audit.log"})
    monkeypatch.setattr(w, "DB_PATH", str(tmp_path / "data" / "events.db"))
    monkeypatch.setattr(w, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(w, "escalation_for", lambda attack: 0)
    w.init_db()
    return w


def rows(w, sql):
    conn = sqlite3.connect(w.DB_PATH)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def test_libinjection_rule_without_tags_is_still_sqli(logger):
    # Regression: CRS 3.3.5 sends rule 942100 with an empty tag list
    events = logger.blocked_events(entry("A1", [message("942100", tags=[]), message("949110")]))
    assert [e["attack_type"] for e in events] == ["sqli"]
    assert events[0]["rule_ids"] == ["942100"]


def test_xss_rules_grouped_into_one_event(logger):
    events = logger.blocked_events(entry("B2", [message("941100", ["attack-xss"]), message("941110", ["attack-xss"]),
                                               message("949110")]))
    assert len(events) == 1 and events[0]["attack_type"] == "xss"
    assert events[0]["rule_ids"] == ["941100", "941110"]


def test_not_recorded_without_blocking_rule(logger):
    assert logger.blocked_events(entry("C3", [message("942100")])) == []


def test_gate_blocked_requests_are_skipped(logger):
    e = entry("D4", [message("942100"), message("949110")], headers={"X-CyberSense-Gate": "blocked"})
    assert logger.blocked_events(e) == []


def test_matched_value_used_as_payload(logger):
    data = "Matched Data: s&sos found within ARGS:id: 1' OR '1'='1"
    events = logger.blocked_events(entry("E5", [message("942100", data=data), message("949110")]))
    assert events[0]["payload"] == "1' OR '1'='1"


def test_severity_mapping(logger):
    assert logger.base_severity([2]) == "high"
    assert logger.base_severity([4]) == "medium"
    assert logger.base_severity([]) == "low"
    assert logger.escalate("high", 2) == "critical"


def test_store_is_idempotent(logger):
    events = logger.blocked_events(entry("F6", [message("942100"), message("949110")]))
    assert logger.store(events) == 1
    assert logger.store(events) == 0            # same unique_id: no duplicate
    assert rows(logger, "SELECT COUNT(*) FROM threat_events")[0][0] == 1
    assert rows(logger, "SELECT ml_verdict, severity FROM threat_events")[0] == ("waf", "high")


def test_process_lines_handles_partial_and_bad_lines(logger):
    good = json.dumps(entry("G7", [message("941100", ["attack-xss"]), message("949110")]))
    # newline="\n": keep Unix line endings on Windows too, like the real audit log
    with open(logger.AUDIT_LOG, "w", newline="\n") as f:
        f.write(good + "\n" + "not json\n" + '{"partial":')
    offset = logger.process_new_lines(0)
    assert offset == len(good) + 1 + len("not json\n")      # stops before the unfinished line
    assert rows(logger, "SELECT attack_type FROM threat_events") == [("xss",)]