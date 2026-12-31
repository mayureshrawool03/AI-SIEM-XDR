"""LIVE storage check of sensor and tamper health (NOT part of the unit suite), Phase 3f: migration 037 on a SCRATCH ClickHouse, the rows the REAL processor produces for real heartbeats inserted
into it, and read back. Refuses a ClickHouse that is not on this machine. It writes and deletes rows of asset a-shlive-* only.

  SENSOR_LIVE=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 PYTHONPATH=backend/services/common:backend/services/processor python3 backend/tests/sensor_health_live.py
"""
import json
import os
import re
import sys
import types
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend")
CH = os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:19123")
if os.environ.get("SENSOR_LIVE") != "scratch" or urllib.parse.urlparse(CH).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit("refusing: set SENSOR_LIVE=scratch and use a ClickHouse on this machine (it writes and deletes rows)")
ok = bad = 0


def check(name, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("  ok   " + name)
    else:
        bad += 1
        print("  FAIL " + name + "  -> " + str(detail)[:500])


def chq(sql, data=None):
    req = urllib.request.Request(CH + "/?" + urllib.parse.urlencode({"query": sql, "user": "default"}), data=data if data is not None else b"")
    try:
        return urllib.request.urlopen(req, timeout=60).read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError("ClickHouse said: " + e.read()[:300].decode("utf-8", "replace"))


def rows(sql):
    return [json.loads(x) for x in chq(sql + " FORMAT JSONEachRow").splitlines() if x]


def apply(path):
    sql = open(os.path.join(ROOT, path)).read().replace("{{RETENTION_DAYS}}", "365")
    sql = "\n".join(l for l in sql.splitlines() if not l.strip().startswith("--"))
    for st in [x.strip() for x in re.split(r";\s*\n|;\s*$", sql) if x.strip()]:
        chq(st)


def cleanup():
    for t in ("agent_health_events", "agent_status", "events", "alerts", "assets"):
        try:
            chq("ALTER TABLE siem.%s DELETE WHERE asset_id LIKE 'a-shlive-%%' SETTINGS mutations_sync = 2" % t)
        except RuntimeError:
            pass


print("migration")
apply("db/clickhouse/migrations/037_sensor_health.sql")
apply("db/clickhouse/migrations/037_sensor_health.sql")
check("migration 037 applies twice without error (idempotent)", True)
cols = {r["name"] for r in rows("SELECT name FROM system.columns WHERE database='siem' AND table='agent_status'")}
check("agent_status has the sensors column", "sensors" in cols)
hcols = {r["name"]: r["type"] for r in rows("SELECT name, type FROM system.columns WHERE database='siem' AND table='agent_health_events'")}
check("agent_health_events exists with the documented columns", set(hcols) == {"event_id", "ts", "ingest_ts", "asset_id", "hostname", "agent_id", "kind", "severity", "confidence", "title", "detail", "alerted", "synthetic"}, hcols)
cleanup()

# the REAL processor and the real schema (Kafka and the rule database are not needed)
k = types.ModuleType("siemcommon.kafkautil")
k.dumps, k.make_consumer, k.make_producer, k.wait_for_kafka = json.dumps, None, None, None
sys.modules["siemcommon.kafkautil"] = k
os.environ.update(CH_PROCESSOR_PASSWORD="unused-password", WAZUH_RULESET_DIR=os.path.join(BACKEND, "ruleset", "wazuh-4.14"), SCHEMA_DIR=os.path.join(BACKEND, "schemas"), HEALTH_ALERT_MODE="alerts")
from siemcommon import schema  # noqa: E402
schema.SCHEMA_DIR = os.path.join(BACKEND, "schemas")
schema._validator = None
import main as PM  # noqa: E402
import time  # noqa: E402

p = PM.Processor()
NOW = int(time.time())


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def beat(asset, t, uptime, auditd_running, keys, version="1.6.0", skew=1, host="shlive-host", agent=None):
    ev = {"schema_version": "1.0", "event_id": "hb-%s-%d" % (asset, t), "family": "heartbeat", "timestamp": iso(t), "agent": {"id": agent or asset, "version": version, "type": "agent"},
          "asset": {"id": asset, "hostname": host, "kind": "host"}, "provenance": {"collector": "siem-agent-py"},
          "payload": {"uptime_s": uptime, "collectors": ["logs"], "sensors": {"auditd": {"state": "ok", "auditd_running": auditd_running, "keys_configured": keys, "lag_bytes": 0, "last_read": iso(t)}}}}
    okev, err = schema.validate(ev)
    assert err is None, err
    okev["provenance"]["received_at"] = schema.ch_ts(schema.utcnow().__class__.fromtimestamp(t + skew, tz=schema.utcnow().tzinfo))
    return p.handle(okev, schema.utcnow())


def store(out):
    by = {}
    for _, table, row in out:
        by.setdefault(table, []).append(row)
    for table in ("agent_status", "agent_health_events", "events", "alerts", "assets"):
        if by.get(table):
            chq("INSERT INTO siem.%s SETTINGS input_format_skip_unknown_fields=0, date_time_input_format='best_effort' FORMAT JSONEachRow" % table, "\n".join(json.dumps(dict(r, synthetic=1)) for r in by[table]).encode())
    return by


print("rows from real heartbeats")
A = "a-shlive-1"
b1 = store(beat(A, NOW - 600, 1000, True, {"kavach_exec": True, "kavach_net": True}))
b2 = store(beat(A, NOW - 540, 1060, False, {"kavach_exec": False, "kavach_net": True}, version="1.2.0", skew=-400))
b3 = store(beat(A, NOW - 480, 5, False, {"kavach_exec": False, "kavach_net": True}, version="1.2.0", skew=-400))
check("the first heartbeat only stores status (baseline): no health rows", "agent_health_events" not in b1 and len(b1["agent_status"]) == 1)
check("the real processor's rows were accepted by ClickHouse with every key known (unknown keys would fail the insert)", True)
hs = rows("SELECT kind, severity, confidence, alerted FROM siem.agent_health_events WHERE asset_id = '%s' ORDER BY ts, kind" % A)
want = {"audit_stopped", "audit_rules_missing", "agent_version_downgrade", "agent_restarted", "clock_ahead"}          # two heartbeats stamped 400 s ahead of ingest are a clock change too
check("the timeline holds the changes that really happened and nothing else", {h["kind"] for h in hs} == want, hs)
check("the two audit changes are marked observed and alerted, the others not", all(h["alerted"] in (1, "1") for h in hs if h["kind"].startswith("audit_")) and all(h["alerted"] in (0, "0") for h in hs if not h["kind"].startswith("audit_")), hs)
al = rows("SELECT rule_id, level, source, mitre_ids, hostname FROM siem.alerts WHERE asset_id = '%s' ORDER BY rule_id" % A)
check("exactly two alerts, T1562.001, level 10, from the native source", [(a["rule_id"], int(a["level"]), a["source"], a["mitre_ids"]) for a in al] == [("sx-hlth-100", 10, "native", ["T1562.001"]), ("sx-hlth-101", 10, "native", ["T1562.001"])], al)
evs = rows("SELECT event_id, family, collector, message FROM siem.events WHERE asset_id = '%s' AND family = 'agent.health'" % A)
alerts_ev = rows("SELECT arrayJoin(event_ids) AS e FROM siem.alerts WHERE asset_id = '%s'" % A)
check("every health change is also an events row, and each alert's evidence resolves to one", len(evs) == len(hs) and all(a["e"] in {e["event_id"] for e in evs} for a in alerts_ev), (len(evs), alerts_ev))
st = rows("SELECT sensors FROM siem.agent_status FINAL WHERE asset_id = '%s'" % A)
check("agent_status keeps the LATEST heartbeat's sensors as JSON", len(st) == 1 and json.loads(st[0]["sensors"])["auditd"]["auditd_running"] is False and json.loads(st[0]["sensors"])["auditd"]["keys_configured"] == {"kavach_exec": False, "kavach_net": True}, st)

print("redelivery")
b2b = beat(A, NOW - 540, 1060, False, {"kavach_exec": False, "kavach_net": True}, version="1.2.0", skew=-400)
check("the same heartbeat delivered again to the same processor is not a second change", not [r for _, t, r in b2b if t == "agent_health_events"])
p2 = PM.Processor()
p_saved, p = p, p2
beat(A, NOW - 600, 1000, True, {"kavach_exec": True, "kavach_net": True})
again = beat(A, NOW - 540, 1060, False, {"kavach_exec": False, "kavach_net": True}, version="1.2.0", skew=-400)
p = p_saved
store(again)
n = rows("SELECT count() AS n FROM siem.agent_health_events WHERE asset_id = '%s'" % A)[0]["n"]
n_final = rows("SELECT count() AS n FROM siem.agent_health_events FINAL WHERE asset_id = '%s'" % A)[0]["n"]
check("a redelivery to ANOTHER processor writes the same ids, and FINAL collapses them to the same timeline", int(n_final) == len(hs), (n, n_final, len(hs)))

print("rollback")
apply("db/clickhouse/rollback/037_sensor_health.down.sql")
check("the rollback removes the table and the column", chq("EXISTS TABLE siem.agent_health_events").strip() == "0" and "sensors" not in {r["name"] for r in rows("SELECT name FROM system.columns WHERE database='siem' AND table='agent_status'")})
apply("db/clickhouse/migrations/037_sensor_health.sql")
check("and the migration applies again afterwards", chq("EXISTS TABLE siem.agent_health_events").strip() == "1")
cleanup()
print("\n%d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
