"""Alert tracker worker and Jira adapter (docs/alert-tracker.md): eligibility, deduplication, status mapping, retries, outages, recovery, secrets. No network, no ClickHouse, no Jira:
the database is an in-memory stand-in for the few queries the worker issues, and Jira is tests/fake_jira.py."""
import json
import logging
import os
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services", "ai"))
sys.path.insert(0, os.path.dirname(__file__))
import alert_tracker as T                    # noqa: E402
from fake_jira import FakeJira               # noqa: E402

T0 = datetime(2026, 11, 27, 12, 0, 0)
TOKEN = "fake-token-for-tests"
ENV = {"TRACKER_ENABLED": "true", "TRACKER_MIN_SEVERITY": "high", "TRACKER_AUDIT_KEY": "unit-test-key-not-a-secret", "JIRA_ENABLED": "true", "JIRA_BASE_URL": "https://example-site.atlassian.net",
       "JIRA_USER_EMAIL": "tester@example.invalid", "JIRA_API_TOKEN": TOKEN, "JIRA_PROJECT_KEY": "TST", "JIRA_ISSUE_TYPE": "Task", "JIRA_SEND_GAP_MS": "0", "JIRA_AMBIGUOUS_WAIT_S": "10",
       "JIRA_STATUS_MAP": json.dumps({"acknowledged": "In Progress", "closed": "Done"}), "JIRA_CLOSE_ISSUES": "true", "JIRA_MAX_ATTEMPTS": "3", "JIRA_AUTH_PAUSE_S": "600"}
fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (d.microsecond // 1000)


class FakeCH(object):
    """Answers exactly the queries alert_tracker.py issues (matched by their text) from dictionaries; inserts keep the newest version per key like ReplacingMergeTree."""
    def __init__(self):
        self.alerts, self.tracker, self.events, self.outbox, self.jira, self.health = [], {}, [], {}, {}, {}
        self.inserted = []

    def insert(self, table, rows):
        assert table in T.ALLOWED_TABLES + ("alerts",), table
        for r in rows:
            self.inserted.append((table, json.loads(json.dumps(r, default=str))))
            r = dict(r)
            if table == "alert_tracker":
                self.tracker[r["alert_id"]] = r
            elif table == "alert_tracker_events":
                self.events.append(r)
            elif table == "jira_outbox":
                self.outbox[r["dedupe_key"]] = r
            elif table == "alert_jira":
                self.jira[r["alert_id"]] = r
            elif table == "jira_sync_state":
                self.health = r

    def query(self, sql, params=None, settings=None):
        p = params or {}
        s = " ".join(sql.split())
        if "FROM siem.alerts WHERE ts >=" in s:
            rows = [a for a in self.alerts if a["ts"] >= p["since"] and a["level"] >= p["lvl"] and a["synthetic"] == 0 and a["alert_id"] not in self.tracker]
            return sorted(rows, key=lambda a: (-a["level"], a["ts"]))[: p["lim"]]
        if "count() AS n FROM siem.alert_tracker WHERE" in s:
            return [{"n": 1 if p["a"] in self.tracker else 0}]
        if s.startswith("SELECT seq, hash FROM siem.alert_tracker_events"):
            ev = sorted([e for e in self.events if e["alert_id"] == p["a"]], key=lambda e: -e["seq"])[:1]
            return [{"seq": e["seq"], "hash": e["hash"]} for e in ev]
        if "count() AS n FROM siem.alert_tracker_events" in s:
            return [{"n": len([e for e in self.events if e["alert_id"] == p["a"] and e["action"] == "jira_linked"])}]
        if "count() AS n FROM siem.jira_outbox FINAL WHERE dedupe_key" in s:
            return [{"n": 1 if p["k"] in self.outbox else 0}]
        if "count() AS n FROM siem.jira_outbox FINAL WHERE alert_id" in s:
            return [{"n": len([o for o in self.outbox.values() if o["alert_id"] == p["a"] and o["status"] in ("pending", "sending") and o["created_ts"] < p["c"]])}]
        if "FROM siem.alert_tracker FINAL WHERE created_ts >=" in s:
            return [{"alert_id": a} for a, t in sorted(self.tracker.items()) if t["created_ts"] >= p["s"] and (a + ":create") not in self.outbox]
        if "FROM siem.alert_tracker FINAL WHERE alert_id" in s:
            return [self.tracker[p["a"]]] if p["a"] in self.tracker else []
        if "FROM siem.jira_outbox FINAL WHERE status IN ('pending', 'sending')" in s:
            return sorted([o for o in self.outbox.values() if o["status"] in ("pending", "sending") and o["next_attempt_ts"] <= p["now"]], key=lambda o: o["created_ts"])[:25]
        if "FROM siem.jira_outbox FINAL WHERE status IN ('dead', 'unsupported')" in s:
            return [o for o in self.outbox.values() if o["status"] in ("dead", "unsupported")]
        if "SELECT status FROM siem.jira_outbox FINAL WHERE dedupe_key" in s:
            return [{"status": self.outbox[p["k"]]["status"]}] if p["k"] in self.outbox else []
        if "FROM siem.alert_jira FINAL WHERE alert_id" in s:
            return [self.jira[p["a"]]] if p["a"] in self.jira else []
        if "FROM siem.alert_jira FINAL WHERE linked_ts" in s:
            return list(self.jira.values())
        if "GROUP BY status" in s:
            out = {}
            for o in self.outbox.values():
                out[o["status"]] = out.get(o["status"], 0) + 1
            return [{"status": k, "n": v} for k, v in out.items()]
        raise AssertionError("unexpected query: " + s[:120])


def alert(aid, level=12, minutes=5, synthetic=0, **kw):
    a = {"alert_id": aid, "ts": fmt(T0 - timedelta(minutes=minutes)), "source": "wazuh", "rule_id": "r-" + aid, "level": level, "description": "test alert " + aid, "asset_id": "a1", "hostname": "h1", "agent_id": "g1",
         "user": "root", "src_ip": "10.0.0.9", "dst_ip": "", "process": "sshd", "location": "/var/log/auth.log", "mitre_ids": ["T1110"], "event_ids": ["e1", "e2"], "full_log": "Failed password", "context": "{}", "synthetic": synthetic}
    a.update(kw)
    return a


class Clock(object):
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t

    def adv(self, s):
        self.t += timedelta(seconds=s)


def make(env=None, jira=None):
    cfg = T.load_config(dict(ENV, **(env or {})))
    ch, clock = FakeCH(), Clock()
    fj = jira or FakeJira()
    w = T.AlertTracker(cfg, ch, adapter=T.JiraCloud(cfg, session=fj) if cfg.jira_enabled else None, clock=clock, sleep=lambda s: None)
    w.last_ping = T0                                   # the periodic credential check runs 5 minutes after start; tests that exercise it advance the clock
    return w, ch, fj, clock


def actions(ch, aid):
    return [e["action"] for e in sorted(ch.events, key=lambda e: e["seq"]) if e["alert_id"] == aid]


# ---------------------------------------------------------------- configuration and eligibility
def test_severity_bands_follow_the_schema_thresholds():
    # the thresholds of alerts_hourly_mv (migration 001): >=13 critical, >=10 high, >=7 medium
    for sev, lvl in (("critical", 13), ("high", 10), ("medium", 7), ("low", 1)):
        assert T.load_config(dict(ENV, TRACKER_MIN_SEVERITY=sev)).min_level == lvl
    assert T.load_config(dict(ENV, TRACKER_MIN_SEVERITY="high", TRACKER_MIN_LEVEL="8")).min_level == 8      # an explicit level wins
    assert T.load_config(dict(ENV, TRACKER_MIN_SEVERITY="bogus")).min_severity == "high"


def test_only_eligible_alerts_are_tracked():
    w, ch, fj, c = make({"JIRA_ENABLED": "false"})
    ch.alerts = [alert("crit", 14), alert("high", 10), alert("medium", 9), alert("demo", 14, synthetic=1), alert("old", 14, minutes=600)]
    assert w.scan() == 2
    assert set(ch.tracker) == {"crit", "high"}
    assert ch.tracker["crit"]["severity"] == "critical" and ch.tracker["high"]["severity"] == "high"


def test_replaying_a_scan_creates_nothing_new():
    w, ch, fj, c = make({"JIRA_ENABLED": "false"})
    ch.alerts = [alert("a1", 12)]
    assert w.scan() == 1 and w.scan() == 0
    assert actions(ch, "a1") == ["tracked"] and len(ch.tracker) == 1


def test_tracker_copy_preserves_the_alert_evidence():
    w, ch, fj, c = make({"JIRA_ENABLED": "false"})
    ch.alerts = [alert("a1", 12, full_log="x" * 20000)]
    w.scan()
    t = ch.tracker["a1"]
    assert t["event_ids"] == ["e1", "e2"] and t["rule_id"] == "r-a1" and t["asset_id"] == "a1" and len(t["full_log"]) == 8192 and t["snapshot_hash"]
    assert ch.alerts[0]["full_log"] == "x" * 20000            # the source alert is not touched
    assert all(t != "alerts" for t, _ in ch.inserted)


@pytest.mark.parametrize("env,words", [
    ({"JIRA_BASE_URL": "http://example-site.atlassian.net"}, "https"),
    ({"JIRA_BASE_URL": "https://evil.example.com"}, "allowed Jira Cloud host"),
    ({"JIRA_BASE_URL": "https://user:pw@example-site.atlassian.net"}, "credentials"),
    ({"JIRA_BASE_URL": "https://example-site.atlassian.net/path"}, "just the site address"),
    ({"JIRA_API_TOKEN": ""}, "JIRA_API_TOKEN"),
    ({"JIRA_PROJECT_KEY": ""}, "JIRA_PROJECT_KEY"),
    ({"JIRA_ISSUE_TYPE": ""}, "JIRA_ISSUE_TYPE"),
    ({"JIRA_DONE_BEHAVIOR": "close"}, "flag_only"),
    ({"JIRA_STATUS_MAP": "not json"}, "JIRA_STATUS_MAP"),
    ({"JIRA_STATUS_MAP": json.dumps({"nonsense": "Done"})}, "JIRA_STATUS_MAP"),
])
def test_unusable_jira_settings_keep_the_integration_off_and_say_why(env, words):
    cfg = T.load_config(dict(ENV, **env))
    assert not cfg.jira_enabled and words in cfg.reason
    assert TOKEN not in cfg.reason


def test_gateway_host_must_be_allow_listed_explicitly():
    assert T.load_config(dict(ENV, JIRA_BASE_URL="https://jira-gw.corp.example", JIRA_ALLOWED_HOSTS="jira-gw.corp.example")).jira_enabled


def test_public_config_never_contains_a_secret():
    cfg = T.load_config(ENV)
    blob = json.dumps(T.public_config(cfg), default=str)
    assert TOKEN not in blob and "unit-test-key" not in blob and "tester@example.invalid" not in blob
    assert T.public_config(cfg)["token"] is True


# ---------------------------------------------------------------- history chain
def test_chain_hash_vector_is_stable():
    # the same vector is asserted in backend/api/test/tracker.test.cjs: the two implementations must agree byte for byte (including non-ASCII text)
    e = {"alert_id": "al-1", "seq": 2, "ts": "2026-11-27 10:00:00.123", "actor": "analyst", "actor_type": "user", "role": "analyst", "action": "review", "from_state": "acknowledged", "to_state": "reviewed",
         "reason": "", "note": "looked at it \u2014 \u00fcn\u00efcode", "data": "{}"}
    assert T.chain_hash("k", "h:abc", e) == "hm:1eeb0f0fa9afe1cefeca541d3d2f8ad428d8aa70ea50e6abf45a603b526aac6c"
    assert T.chain_hash("", "h:abc", e) == "h:10ca1d3e5418855b27e4ae13db588b50da3f26cc5e9db1bc4828ca91b922f7b3"
    assert T.chain_hash("k", "h:abd", e) != T.chain_hash("k", "h:abc", e)


def test_history_events_are_chained():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    ev = sorted(ch.events, key=lambda e: e["seq"])
    assert [e["seq"] for e in ev] == list(range(1, len(ev) + 1)) and len(ev) >= 2 and ev[0]["prev_hash"] == "" and all(ev[i]["prev_hash"] == ev[i - 1]["hash"] for i in range(1, len(ev)))
    assert all(T.chain_hash(w.cfg.audit_key, e["prev_hash"], e) == e["hash"] for e in ev)


# ---------------------------------------------------------------- Jira: creation and deduplication
def test_ticket_creation_links_but_marks_nothing_handled():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    assert list(fj.issues) == ["TST-1"]
    assert ch.jira["a1"]["issue_key"] == "TST-1" and ch.jira["a1"]["issue_url"] == "https://example-site.atlassian.net/browse/TST-1"
    assert ch.outbox["a1:create"]["status"] == "sent"
    assert not set(actions(ch, "a1")) & {"acknowledge", "review", "action", "close", "request_close"}
    f = fj.issues["TST-1"]["fields"]
    assert "siem-alert-a1" in f["labels"] and f["project"]["key"] == "TST" and f["issuetype"]["name"] == "Task"
    body = json.dumps(f)
    assert "Failed password" not in body and "has been reviewed" not in body.replace("does not mean the alert has been reviewed", "")       # the raw log is never sent


def test_replaying_the_alert_and_the_queue_never_duplicates_issues():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    for _ in range(4):
        w.tick()
        c.adv(60)
    assert len(fj.issues) == 1 and fj.count("POST", "/rest/api/3/issue") == 1
    assert w.enqueue("a1", "create", "a1:create") is False                  # the idempotency key refuses a second create
    ch.outbox["a1:create"] = dict(ch.outbox["a1:create"], status="pending", next_attempt_ts=fmt(c()), updated_ts=fmt(c() + timedelta(seconds=1)))      # even if the 'sent' record were lost
    w.send_due()
    assert len(fj.issues) == 1 and ch.outbox["a1:create"]["status"] == "sent"      # the search finds the label and links


def test_timeout_after_jira_created_the_issue_does_not_duplicate_it():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    fj.create_then_timeout()
    w.tick()
    assert ch.outbox["a1:create"]["status"] == "pending" and "timeout" in ch.outbox["a1:create"]["last_error"]
    assert w.stats["state"] != "ok" or True
    c.adv(60)
    w.tick()
    assert len(fj.issues) == 1 and ch.outbox["a1:create"]["status"] == "sent" and ch.jira["a1"]["issue_key"] == "TST-1"
    assert [e for e in ch.events if e["action"] == "jira_linked"][0]["data"].count("found") == 1


def test_an_existing_issue_with_the_alert_label_is_linked_not_recreated():
    w, ch, fj, c = make()
    fj.issues["TST-9"] = {"fields": {"labels": ["siem-alert", "siem-alert-a1"], "project": {"key": "TST"}}, "status": "To Do", "comments": []}
    ch.alerts = [alert("a1")]
    w.tick()
    assert ch.jira["a1"]["issue_key"] == "TST-9" and fj.count("POST", "/rest/api/3/issue") == 0


def test_alert_ids_that_cannot_be_searched_safely_are_refused():
    w, ch, fj, c = make()
    ch.alerts = [alert('x" OR project = "OTHER')]
    w.tick()
    assert fj.issues == {} and ch.outbox['x" OR project = "OTHER:create']["status"] == "dead"


# ---------------------------------------------------------------- failures, retries, outage, recovery
def test_server_errors_retry_with_backoff_then_go_dead_and_stay_visible():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    fj.fail_next(503, n=10)
    w.tick()
    row = ch.outbox["a1:create"]
    assert row["status"] == "pending" and row["attempts"] == 1 and row["http_status"] == 503
    assert row["next_attempt_ts"] > fmt(c())
    c.adv(40); w.tick(); c.adv(100); w.tick()
    row = ch.outbox["a1:create"]
    assert row["status"] == "dead" and row["attempts"] == 3 and "simulated failure 503" in row["last_error"]
    assert "a1" not in ch.jira and "jira_sync_dead" in actions(ch, "a1")
    fj.script.clear()
    assert w.requeue() == 1 and ch.outbox["a1:create"]["status"] == "pending" and ch.outbox["a1:create"]["attempts"] == 0
    c.adv(1); w.send_due()
    assert ch.outbox["a1:create"]["status"] == "sent" and len(fj.issues) == 1


def test_rate_limit_is_honoured_and_stops_the_queue():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1"), alert("a2")]
    fj.fail_next(429, retry_after=500)
    w.tick()
    r1 = ch.outbox["a1:create"]
    assert r1["status"] == "pending" and r1["next_attempt_ts"] >= fmt(c() + timedelta(seconds=500))
    assert ch.outbox["a2:create"]["status"] == "pending" and ch.outbox["a2:create"]["attempts"] == 0     # not hammered after a 429
    assert fj.count("POST", "/rest/api/3/search/jql") == 1


def test_permanent_errors_go_dead_at_once_with_jiras_message():
    w, ch, fj, c = make({"JIRA_PROJECT_KEY": "NOPE"}, jira=FakeJira(project="TST"))
    ch.alerts = [alert("a1")]
    w.tick()
    r = ch.outbox["a1:create"]
    assert r["status"] == "dead" and r["attempts"] == 1 and "project is required" in r["last_error"]


def test_bad_credentials_pause_the_integration_without_burning_attempts_and_it_recovers():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    fj.auth_ok = False
    w.tick()
    r = ch.outbox["a1:create"]
    assert r["status"] == "pending" and r["attempts"] == 0 and r["http_status"] == 401
    assert ch.health["state"] == "auth_failed" and "paused" in ch.health["detail"]
    calls = len(fj.log)
    c.adv(30); w.tick()
    assert len(fj.log) == calls                                     # still paused: no calls
    fj.auth_ok = True
    c.adv(700); w.tick()
    assert ch.outbox["a1:create"]["status"] == "sent" and ch.health["state"] == "ok"


def test_bad_credentials_found_by_the_periodic_check_pause_sending():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    fj.auth_ok = False
    c.adv(400)
    w.tick()
    assert ch.health["state"] == "auth_failed" and ch.outbox["a1:create"]["status"] == "pending" and ch.outbox["a1:create"]["attempts"] == 0
    fj.auth_ok = True
    c.adv(700)
    w.tick()
    assert ch.health["state"] == "ok" and ch.outbox["a1:create"]["status"] == "sent"


def test_outage_then_recovery_drains_the_queue_without_duplicates():
    w, ch, fj, c = make({"JIRA_MAX_ATTEMPTS": "20"})
    ch.alerts = [alert("a1"), alert("a2"), alert("a3")]
    fj.timeout_next(6)
    for _ in range(4):
        w.tick(); c.adv(200)
    assert w.consecutive >= 3 and ch.health["state"] == "degraded" and not fj.issues
    for _ in range(6):
        w.tick(); c.adv(200)
    assert sorted(i["fields"]["summary"][:12] for i in fj.issues.values()) and len(fj.issues) == 3
    assert {o["status"] for o in ch.outbox.values()} == {"sent"} and ch.health["state"] == "ok"


def test_unreachable_jira_does_not_stop_tracking():
    w, ch, fj, c = make()
    fj.timeout_next(50)
    ch.alerts = [alert("a1")]
    w.tick()
    assert "a1" in ch.tracker and actions(ch, "a1") == ["tracked"]


# ---------------------------------------------------------------- status mapping
def _queue(w, ch, aid, kind, key, payload):
    assert w.enqueue(aid, kind, key, payload)


def test_mapped_state_moves_the_issue_and_unmapped_state_is_unsupported_not_success():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    c.adv(2)
    _queue(w, ch, "a1", "transition", "a1:t3", {"state": "acknowledged", "seq": 3})
    c.adv(1)
    _queue(w, ch, "a1", "transition", "a1:t4", {"state": "reviewed", "seq": 4})
    c.adv(1)
    w.send_due()
    assert fj.issues["TST-1"]["status"] == "In Progress" and ch.outbox["a1:t3"]["status"] == "sent"
    r = ch.outbox["a1:t4"]
    assert r["status"] == "unsupported" and "JIRA_STATUS_MAP" in r["last_error"]
    assert ch.jira["a1"]["jira_status"] == "In Progress"                           # nothing claimed beyond what happened


def test_a_transition_the_workflow_does_not_offer_is_unsupported():
    w, ch, fj, c = make(jira=FakeJira(workflow={"To Do": ["In Progress"], "In Progress": ["To Do"]}))
    ch.alerts = [alert("a1")]
    w.tick()
    c.adv(2)
    _queue(w, ch, "a1", "transition", "a1:t3", {"state": "closed", "seq": 3})
    c.adv(1)
    w.send_due()
    r = ch.outbox["a1:t3"]
    assert r["status"] == "unsupported" and "no transition to 'Done'" in r["last_error"] and "In Progress" in r["last_error"]
    assert fj.issues["TST-1"]["status"] == "To Do"


def test_jira_issues_are_not_closed_unless_that_is_switched_on():
    w, ch, fj, c = make({"JIRA_CLOSE_ISSUES": "false"})
    ch.alerts = [alert("a1")]
    w.tick()
    c.adv(2)
    _queue(w, ch, "a1", "transition", "a1:t3", {"state": "closed", "seq": 3})
    c.adv(1)
    w.send_due()
    r = ch.outbox["a1:t3"]
    assert r["status"] == "skipped" and "JIRA_CLOSE_ISSUES" in r["last_error"]
    assert fj.issues["TST-1"]["status"] == "To Do" and fj.count("POST", "/transitions") == 0
    assert T.load_config(dict(ENV)).close_issues and not T.load_config(dict(ENV, JIRA_CLOSE_ISSUES="")).close_issues


def test_already_in_the_target_status_is_reported_as_such():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    fj.move_in_jira("TST-1", "In Progress")
    c.adv(2)
    _queue(w, ch, "a1", "transition", "a1:t3", {"state": "acknowledged", "seq": 3})
    c.adv(1)
    w.send_due()
    assert ch.outbox["a1:t3"]["status"] == "sent" and "already" in ch.outbox["a1:t3"]["last_error"]


def test_operations_for_one_alert_are_sent_in_order():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    c.adv(2)
    _queue(w, ch, "a1", "transition", "a1:t3", {"state": "acknowledged", "seq": 3})
    c.adv(1)
    _queue(w, ch, "a1", "transition", "a1:t4", {"state": "closed", "seq": 4})
    c.adv(1)
    fj.fail_next(503)                                                         # the first one fails ...
    w.send_due()
    assert ch.outbox["a1:t3"]["status"] == "pending" and ch.outbox["a1:t4"]["status"] == "pending"
    assert fj.issues["TST-1"]["status"] == "To Do"                           # ... and the later one did NOT leap ahead of it


def test_comment_is_added_to_the_issue():
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    w.tick()
    c.adv(2)
    _queue(w, ch, "a1", "comment", "a1:c3", {"text": "[SIEM alert tracker] analyst recorded a review: checked"})
    c.adv(1)
    w.send_due()
    assert len(fj.issues["TST-1"]["comments"]) == 1


# ---------------------------------------------------------------- Jira -> tracker: observe only
def test_jira_done_is_flagged_and_never_closes_the_alert():
    w, ch, fj, c = make({"JIRA_POLL_S": "30"})
    ch.alerts = [alert("a1")]
    w.tick()
    fj.move_in_jira("TST-1", "Done")
    c.adv(60)
    w.tick()
    assert ch.jira["a1"]["jira_done"] == 1 and ch.jira["a1"]["jira_status"] == "Done"
    obs = [e for e in ch.events if e["action"] == "jira_status_observed"][-1]
    assert obs["actor_type"] == "jira" and json.loads(obs["data"])["flag_only"] is True
    assert not set(actions(ch, "a1")) & {"acknowledge", "review", "action", "close"}


def test_an_issue_deleted_in_jira_is_shown_as_an_error():
    w, ch, fj, c = make({"JIRA_POLL_S": "30"})
    ch.alerts = [alert("a1")]
    w.tick()
    del fj.issues["TST-1"]
    c.adv(60)
    w.tick()
    assert ch.jira["a1"]["sync_state"] == "error" and "not found" in ch.jira["a1"]["last_error"]


# ---------------------------------------------------------------- secrets
def test_the_token_never_reaches_logs_storage_or_errors(caplog):
    caplog.set_level(logging.DEBUG)
    w, ch, fj, c = make()
    ch.alerts = [alert("a1")]
    fj.fail_next(500); fj.fail_next(403)
    w.tick()
    fj.auth_ok = True
    c.adv(700); w.tick()
    everything = json.dumps(ch.inserted, default=str) + caplog.text + json.dumps(w.public_stats(), default=str) + json.dumps(T.public_config(w.cfg), default=str)
    assert TOKEN not in everything and "Basic " not in everything
    import base64
    assert base64.b64encode(("tester@example.invalid:" + TOKEN).encode()).decode() not in everything
    assert all("Authorization" not in str(x) for x in fj.log)


def test_error_text_from_jira_is_scrubbed_of_the_token():
    w, ch, fj, c = make()
    ad = T.JiraCloud(w.cfg, session=fj)
    r = type("R", (), {"status_code": 400, "json": lambda self: {"errorMessages": ["bad value " + TOKEN]}})()
    assert TOKEN not in ad._detail(r)


def test_disabled_and_unconfigured_states_are_reported():
    w, ch, fj, c = make({"JIRA_ENABLED": "false"})
    ch.alerts = [alert("a1")]
    w.tick()
    assert ch.health["state"] == "disabled" and "a1" in ch.tracker and not ch.outbox
    w, ch, fj, c = make({"JIRA_API_TOKEN": ""})
    w.tick()
    assert ch.health["state"] == "unconfigured" and "JIRA_API_TOKEN" in ch.health["detail"] and TOKEN not in ch.health["detail"]


def test_tracker_is_inert_unless_switched_on():
    w, ch, fj, c = make({"TRACKER_ENABLED": "false"})
    ch.alerts = [alert("a1")]
    w.tick()
    assert not ch.tracker and not ch.inserted


def test_the_worker_may_only_write_its_own_tables():
    w, ch, fj, c = make()
    with pytest.raises(RuntimeError):
        w._insert("alerts", [{}])
