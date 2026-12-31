"""Live check of the alert tracker worker against a REAL ClickHouse that already has migrations 001 and 036 applied (a scratch server: it writes test alerts into siem.alerts).
Jira is the local fake (tests/fake_jira.py): no network, no credentials. Run:  CLICKHOUSE_URL=http://127.0.0.1:19123 CH_USER=default python3 backend/tests/alert_tracker_live.py
Not collected by pytest (the name does not start with test_)."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "backend/services/common"), os.path.join(ROOT, "backend/services/ai"), HERE]
from siemcommon.ch import CH                      # noqa: E402
import alert_tracker as T                         # noqa: E402
from fake_jira import FakeJira                    # noqa: E402

ch = CH(url=os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:19123"), user=os.environ.get("CH_USER", "default"), password=os.environ.get("CH_PASSWORD", ""))
now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S.000")
ch.command("TRUNCATE TABLE IF EXISTS siem.alerts")
for t in ("alert_tracker", "alert_tracker_events", "alert_jira", "jira_outbox", "jira_sync_state"):
    ch.command("TRUNCATE TABLE siem.%s" % t)


def alert(aid, level, synthetic=0, minutes=5):
    return {"alert_id": aid, "ts": fmt(now - timedelta(minutes=minutes)), "ingest_ts": fmt(now), "source": "wazuh", "rule_id": "r-%s" % aid, "level": level, "description": "test alert %s" % aid, "groups": [], "compliance": [],
            "mitre_ids": ["T1110"], "mitre_tactics": [], "asset_id": "asset-1", "hostname": "host-1", "agent_id": "ag1", "user": "root", "src_ip": "10.0.0.9", "dst_ip": "", "process": "sshd", "location": "/var/log/auth.log",
            "event_ids": ["ev-%s-1" % aid, "ev-%s-2" % aid], "full_log": "Failed password for root", "context": "{}", "synthetic": synthetic}


ch.insert("alerts", [alert("al-crit", 14), alert("al-high", 11), alert("al-med", 8), alert("al-synth", 12, synthetic=1)])
env = {"TRACKER_ENABLED": "true", "TRACKER_MIN_SEVERITY": "high", "TRACKER_AUDIT_KEY": "live-check-key-not-a-secret", "JIRA_ENABLED": "true", "JIRA_BASE_URL": "https://example-site.atlassian.net", "JIRA_USER_EMAIL": "tester@example.invalid",
       "JIRA_API_TOKEN": "fake-token-for-tests", "JIRA_PROJECT_KEY": "TST", "JIRA_ISSUE_TYPE": "Task", "JIRA_STATUS_MAP": json.dumps({"acknowledged": "In Progress", "closed": "Done"}), "JIRA_SEND_GAP_MS": "0", "JIRA_AMBIGUOUS_WAIT_S": "10"}
cfg = T.load_config(env)
assert cfg.jira_enabled, cfg.reason
fj = FakeJira()
tick_clock = [now]
w = T.AlertTracker(cfg, ch, adapter=T.JiraCloud(cfg, session=fj), clock=lambda: tick_clock[0], sleep=lambda s: None)
fails = []


def check(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + str(extra) if extra and not ok else ""))
    if not ok:
        fails.append(name)


w.tick(); w.tick()
tracked = {r["alert_id"] for r in ch.query("SELECT alert_id FROM siem.alert_tracker FINAL")}
check("only eligible alerts are tracked (high and critical, not medium, not synthetic)", tracked == {"al-crit", "al-high"}, tracked)
check("replaying the scan adds no second record or tracked event", ch.query("SELECT count() AS n FROM siem.alert_tracker_events WHERE action = 'tracked'")[0]["n"] in (2, "2"))
check("one Jira issue per alert after two ticks", len(fj.issues) == 2 and fj.count("POST", "/rest/api/3/issue") == 2, fj.log)
acts = {r["action"] for r in ch.query("SELECT action FROM siem.alert_tracker_events")}
check("a Jira issue creates no handling event (no acknowledge / review / action / close)", not (acts & {"acknowledge", "review", "action", "close", "request_close"}), acts)
check("the original alert is untouched", ch.query("SELECT count() AS n FROM siem.alerts WHERE alert_id = 'al-crit'")[0]["n"] in (1, "1"))
check("health recorded as ok", ch.query("SELECT state FROM siem.jira_sync_state FINAL")[0]["state"] == "ok")

# an alert whose create times out AFTER Jira made the issue: the retry must link it, not create a second
ch.insert("alerts", [alert("al-late", 12)])
fj.create_then_timeout()
w.tick()
st = ch.query("SELECT status, last_error FROM siem.jira_outbox FINAL WHERE dedupe_key = 'al-late:create'")[0]
check("timeout after create leaves the item pending, not sent", st["status"] == "pending", st)
tick_clock[0] += timedelta(seconds=45)
w.tick()
st = ch.query("SELECT status FROM siem.jira_outbox FINAL WHERE dedupe_key = 'al-late:create'")[0]
late = [k for k, i in fj.issues.items() if "siem-alert-al-late" in i["fields"]["labels"]]
check("the retry linked the existing issue; still exactly one", st["status"] == "sent" and len(late) == 1, (st, late))

print("FAILED: %s" % fails if fails else "all live checks passed")
sys.exit(1 if fails else 0)
