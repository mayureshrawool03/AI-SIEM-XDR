"""LIVE check of the endpoint telemetry tables on a REAL ClickHouse (NOT part of the unit suite): rows produced by the real processor handlers are inserted as the real siem_writer user and read back as
siem_api. SCRATCH ONLY: it seeds rows whose ids start with 'pchk-' and deletes them; it refuses anything but a local ClickHouse.

  PROCESS_CHECKS=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 CH_ADMIN_USER=admin CH_ADMIN_PASSWORD=... CH_WRITER_PASSWORD=... CH_API_PASSWORD=... \
  PYTHONPATH=backend/services/common:backend/services/processor python3 backend/tests/process_checks.py

Needs migrations through 032."""
import json
import os
import sys
import types
import urllib.parse

URL = os.environ.get("CLICKHOUSE_URL", "")
if os.environ.get("PROCESS_CHECKS") != "scratch" or urllib.parse.urlparse(URL).hostname not in ("127.0.0.1", "localhost"):
    sys.exit("refusing to run: this check seeds and deletes data. Set PROCESS_CHECKS=scratch and use a LOCAL scratch ClickHouse.")
HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(HERE, "..")
stub = types.ModuleType("siemcommon.kafkautil")
stub.dumps, stub.make_consumer, stub.make_producer, stub.wait_for_kafka = json.dumps, None, None, None
sys.modules["siemcommon.kafkautil"] = stub                     # this script is its own process: the Kafka client is not needed to run the handlers
os.environ.update(CH_PROCESSOR_PASSWORD="unused-password", WAZUH_RULESET_DIR=os.path.join(BACKEND, "ruleset", "wazuh-4.14"), SCHEMA_DIR=os.path.join(BACKEND, "schemas"))
from siemcommon import schema  # noqa: E402
from siemcommon.ch import CH  # noqa: E402
import main as processor  # noqa: E402

admin = CH(user=os.environ["CH_ADMIN_USER"], password=os.environ["CH_ADMIN_PASSWORD"], database="siem")
writer = CH(user="siem_writer", password=os.environ["CH_WRITER_PASSWORD"], database="siem")
api = CH(user="siem_api", password=os.environ["CH_API_PASSWORD"], database="siem")
ok_n = bad_n = 0


def check(name, cond, detail=""):
    global ok_n, bad_n
    if cond:
        ok_n += 1
        print("  ok   " + name)
    else:
        bad_n += 1
        print("  FAIL " + name + ("  -> " + str(detail)[:400] if detail else ""))


def event(i, family, payload, ts="2026-11-27T10:00:00Z"):
    return {"schema_version": "1.0", "event_id": "pchk-%s-00000" % i, "family": family, "timestamp": ts, "agent": {"id": "ag-pchk", "version": "1.6.0"},
            "asset": {"id": "a-pchk1", "hostname": "pchk-host-1", "kind": "host"}, "provenance": {"collector": "auditd"}, "payload": payload}


def run(p, ev):
    ok, err = schema.validate(ev)
    assert err is None, err
    return p.handle(ok, schema.utcnow())


def cleanup():
    for t in ("process_events", "network_events"):
        admin.command("ALTER TABLE siem.%s DELETE WHERE startsWith(event_id, 'pchk-')" % t, settings={"mutations_sync": 2})
    admin.command("ALTER TABLE siem.events DELETE WHERE startsWith(event_id, 'pchk-')", settings={"mutations_sync": 2})
    admin.command("ALTER TABLE siem.alerts DELETE WHERE startsWith(alert_id, 'pchk-')", settings={"mutations_sync": 2})


def main():
    cleanup()
    p = processor.Processor()
    evs = [event("a", "process", {"action": "start", "pid": 100, "ppid": 1, "exe": "/usr/sbin/sshd", "cmdline": "sshd: alice [priv]", "user": "root", "uid": 0, "auid": 4294967295, "source": "auditd", "process_guid": "g-sshd"}),
           event("b", "process", {"action": "start", "pid": 200, "ppid": 100, "exe": "/bin/bash", "cmdline": "-bash", "user": "alice", "uid": 1001, "auid": 1001, "login_user": "alice", "source": "auditd",
                                  "process_guid": "g-bash", "parent_guid": "g-sshd", "sha256": "A" * 64}),
           event("c", "process", {"action": "start", "pid": 300, "ppid": 200, "exe": "/usr/bin/curl", "cmdline": "curl -s -u admin:s3cret http://198.51.100.4/x.sh | mysql -pHunter2", "user": "alice", "uid": 1001,
                                  "auid": 1001, "process_guid": "g-curl", "parent_guid": "g-bash", "parent_exe": "/bin/bash", "source": "auditd", "source_ref": "audit(1795000000.100:77)"}),
           event("d", "process", {"action": "end", "pid": 300, "exit_code": 0, "process_guid": "g-curl", "source": "auditd"}),
           event("e", "network.connection", {"action": "connect", "direction": "outbound", "proto": "tcp", "src_ip": "10.0.0.5", "src_port": 51234, "dst_ip": "198.51.100.4", "dst_port": 443, "pid": 300,
                                             "process_guid": "g-curl", "name": "curl", "user": "alice", "source": "auditd"}),
           event("f", "network.connection", {"direction": "inbound", "proto": "tcp", "src_ip": "203.0.113.50", "src_port": 40000, "dst_ip": "10.0.0.5", "dst_port": 22, "source": "auditd"})]
    batches = {}
    for e in evs:
        for _, table, row in run(p, e):
            batches.setdefault(table, []).append(row)
    print("insert as the real writer user")
    for t in ("process_events", "network_events", "events"):
        try:
            writer.insert(t, batches[t])
            check("siem_writer can insert into siem.%s (%d rows)" % (t, len(batches[t])), True)
        except RuntimeError as ex:
            check("siem_writer can insert into siem.%s" % t, False, ex)

    print("read back as the API user")
    pe = {r["event_id"]: r for r in api.query("SELECT * FROM siem.process_events FINAL WHERE startsWith(event_id, 'pchk-') ORDER BY ts, pid")}
    check("four process rows and two connection rows were stored", len(pe) == 4 and int(api.query("SELECT count() AS n FROM siem.network_events FINAL WHERE startsWith(event_id, 'pchk-')")[0]["n"]) == 2, len(pe))
    c = pe["pchk-c-00000"]
    check("typed values survive: ids, pids, guids, source, source_ref", (c["pid"], c["ppid"], c["process_guid"], c["parent_guid"], c["source"], c["source_ref"], c["name"], c["parent_name"]) == (300, 200, "g-curl", "g-bash", "auditd", "audit(1795000000.100:77)", "curl", "bash"), c)
    check("secrets are gone from the stored command line, the rest is intact", "s3cret" not in c["cmdline"] and "Hunter2" not in c["cmdline"] and c["cmdline"] == "curl -s -u admin:[REDACTED] http://198.51.100.4/x.sh | mysql -p[REDACTED]", c["cmdline"])
    check("'not reported' defaults: uid / auid 4294967295, exit_code -1", pe["pchk-a-00000"]["auid"] == 4294967295 and c["exit_code"] == -1 and pe["pchk-d-00000"]["exit_code"] == 0 and pe["pchk-d-00000"]["uid"] == 4294967295)
    check("sha256 is stored lower case", pe["pchk-b-00000"]["sha256"] == "a" * 64)
    ne = {r["event_id"]: r for r in api.query("SELECT * FROM siem.network_events FINAL WHERE startsWith(event_id, 'pchk-')")}
    check("connections: addresses, ports, direction, process link", (ne["pchk-e-00000"]["dst_ip"], ne["pchk-e-00000"]["dst_port"], ne["pchk-e-00000"]["src_port"], ne["pchk-e-00000"]["direction"], ne["pchk-e-00000"]["process_guid"]) == ("198.51.100.4", 443, 51234, "outbound", "g-curl"))
    ev = api.query("SELECT family, process, `user`, src_ip, dst_ip, message FROM siem.events WHERE startsWith(event_id, 'pchk-c')")[0]
    check("the same record is a normal events row: hunting, rules and the ECS views can see it", ev["family"] == "process" and ev["process"] == "curl" and ev["user"] == "alice" and "Hunter2" not in ev["message"], ev)

    print("storage behaviour")
    writer.insert("process_events", batches["process_events"])                       # at-least-once delivery: the same rows again
    n_raw = int(api.query("SELECT count() AS n FROM siem.process_events WHERE startsWith(event_id, 'pchk-')")[0]["n"])
    n_final = int(api.query("SELECT count() AS n FROM siem.process_events FINAL WHERE startsWith(event_id, 'pchk-')")[0]["n"])
    check("a re-delivered row is replaced, not duplicated (FINAL)", n_final == 4 and n_raw >= 4, (n_raw, n_final))
    ddl = admin.command("SHOW CREATE TABLE siem.process_events")
    check("retention: the TTL uses the endpoint retention (30 days by default; ClickHouse prints it as toIntervalDay(30))", ("toIntervalDay(30)" in ddl or "INTERVAL 30 DAY" in ddl) and "ReplacingMergeTree" in ddl, ddl[-300:])
    r = api.query("SELECT event_id FROM siem.process_events FINAL WHERE process_guid = 'g-curl' ORDER BY ts")
    check("lookup by process guid (bloom index)", len(r) == 2, r)
    r = api.query("SELECT event_id FROM siem.process_events FINAL WHERE hasToken(cmdline, 'mysql') AND startsWith(event_id, 'pchk-')")
    check("search inside command lines (token index)", [x["event_id"] for x in r] == ["pchk-c-00000"], r)
    tree = api.query("""SELECT c.name AS child, b.name AS parent, s.name AS grandparent FROM siem.process_events AS c FINAL
                         INNER JOIN siem.process_events AS b FINAL ON b.process_guid = c.parent_guid AND b.asset_id = c.asset_id
                         INNER JOIN siem.process_events AS s FINAL ON s.process_guid = b.parent_guid AND s.asset_id = b.asset_id
                         WHERE c.action = 'start' AND c.process_guid = 'g-curl' AND startsWith(c.event_id, 'pchk-')""")
    check("ancestry can be followed by guid: curl <- bash <- sshd", tree == [{"child": "curl", "parent": "bash", "grandparent": "sshd"}], tree)

    print("a misspelt column is dropped silently by the insert settings (why the unit test checks keys)")
    row = dict(batches["process_events"][0], event_id="pchk-typo-00000", nmae="oops")
    writer.insert("process_events", [row])
    got = api.query("SELECT name FROM siem.process_events FINAL WHERE event_id = 'pchk-typo-00000'")
    check("the unknown key was ignored and the row stored without it", len(got) == 1 and "nmae" not in got[0])

    print("privileges")
    for who, cl, sql, label in ((api, "siem_api", "INSERT INTO siem.process_events (event_id) VALUES ('pchk-x')", "the API user cannot insert"), (writer, "siem_writer", "ALTER TABLE siem.process_events DELETE WHERE 1", "the writer cannot delete")):
        try:
            who.command(sql)
            check(label, False, "it was allowed")
        except RuntimeError as ex:
            check(label, "ACCESS_DENIED" in str(ex) or "Not enough privileges" in str(ex), ex)
    cleanup()
    print("\n%d passed, %d failed" % (ok_n, bad_n))
    return 1 if bad_n else 0


if __name__ == "__main__":
    sys.exit(main())
