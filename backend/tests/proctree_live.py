"""LIVE check of the process tree on a REAL ClickHouse (NOT part of the unit suite): hand-written audit records -> the real agent reader -> the real processor handlers -> the real tables (migrations 032 + 034)
-> the real route handlers (routes/processes.js). SCRATCH ONLY: it writes rows of host a-plive1 and deletes them; it refuses anything but a local ClickHouse.

  PROCTREE_LIVE=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 PYTHONPATH=backend/services/common:backend/services/processor python3 backend/tests/proctree_live.py

The audit records are synthetic (documented format); the point is the storage and query path, not the realism of the data."""
import json
import os
import subprocess
import sys
import tempfile
import types
import urllib.parse

URL = os.environ.get("CLICKHOUSE_URL", "")
if os.environ.get("PROCTREE_LIVE") != "scratch" or urllib.parse.urlparse(URL).hostname not in ("127.0.0.1", "localhost"):
    sys.exit("refusing to run: this check writes and deletes data. Set PROCTREE_LIVE=scratch and use a LOCAL scratch ClickHouse.")
HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(HERE, "..")
stub = types.ModuleType("siemcommon.kafkautil")
stub.dumps, stub.make_consumer, stub.make_producer, stub.wait_for_kafka = json.dumps, None, None, None
sys.modules["siemcommon.kafkautil"] = stub
os.environ.update(CH_PROCESSOR_PASSWORD="unused-password", WAZUH_RULESET_DIR=os.path.join(BACKEND, "ruleset", "wazuh-4.14"), SCHEMA_DIR=os.path.join(BACKEND, "schemas"))
sys.path.insert(0, HERE)
import test_agent_auditd as T  # noqa: E402  (the hand-written record builders and the agent module)
from siemcommon import schema  # noqa: E402
from siemcommon.ch import CH  # noqa: E402
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location("processor_main_live", os.path.join(BACKEND, "services", "processor", "main.py"))   # by path: another service also has a main.py
processor = importlib.util.module_from_spec(_spec)
sys.path.insert(0, os.path.join(BACKEND, "services", "processor"))
_spec.loader.exec_module(processor)

A = T.A
ch = CH(user=os.environ.get("CH_ADMIN_USER", "default"), password=os.environ.get("CH_ADMIN_PASSWORD", ""), database="siem")
ok_n = bad_n = 0
ASSET = "a-plive1"


def check(name, cond, detail=""):
    global ok_n, bad_n
    if cond:
        ok_n += 1
        print("  ok   " + name)
    else:
        bad_n += 1
        print("  FAIL " + name + ("  -> " + str(detail)[:500] if detail else ""))


def cleanup():
    for t in ("process_events", "network_events", "events"):
        ch.command("ALTER TABLE siem.%s DELETE WHERE asset_id = '%s'" % (t, ASSET), settings={"mutations_sync": 2})


def call(route, **query):
    out = subprocess.run(["node", os.path.join(HERE, "proctree_live_call.cjs"), route, json.dumps(query)], capture_output=True, text=True, env=dict(os.environ, CH_API_USER=os.environ.get("CH_ADMIN_USER", "default"), CH_API_PASSWORD=os.environ.get("CH_ADMIN_PASSWORD", "")))
    return json.loads(out.stdout.strip().splitlines()[-1])


def scenario():
    t = T.T
    L = []
    L += T.exec_event(1, ["/usr/sbin/sshd", "-D"], pid=100, ppid=1, exe="/usr/sbin/sshd", ms=1, euid=0, auid=A.AUDIT_UNSET, tty="(none)", ses="4294967295")
    L += T.exec_event(2, ["-bash"], pid=200, ppid=100, exe="/bin/bash", ms=2, euid=1001)
    for s in (list(T.exec_event(3, ["curl", "-s", "-u", "admin:s3cret", "http://198.51.100.4/x.sh"], pid=300, ppid=200, ms=3, euid=1001)),):
        L += [x.replace("(%d." % t, "(%d." % (t + 20)) for x in s]            # curl 20 s after sshd
    L += [x.replace("(%d." % t, "(%d." % (t + 21)) for x in T.connect_event(4, pid=300, success="yes", exit_code=0, euid=1001)]
    L += [x.replace("(%d." % t, "(%d." % (t + 22)) for x in T.exec_event(5, ["sh", "-c", "id"], pid=301, ppid=300, exe="/bin/sh", euid=1001)]
    # an hour later pid 200 is used again by python3 (parent 150, never seen), and it starts pid 400
    L += [x.replace("(%d." % t, "(%d." % (t + 3600)) for x in T.exec_event(6, ["python3", "-m", "http.server"], pid=200, ppid=150, exe="/usr/bin/python3", euid=1001)]
    L += [x.replace("(%d." % t, "(%d." % (t + 3601)) for x in T.exec_event(7, ["whoami"], pid=400, ppid=200, exe="/usr/bin/whoami", euid=1001)]
    return L


def main():
    cleanup()
    tmp = tempfile.mkdtemp()
    log = os.path.join(tmp, "audit.log")
    open(log, "w").write("\n".join(scenario()) + "\n")
    cfg = A.platform_defaults("Linux")
    cfg["state_dir"] = tmp
    cfg["spool"]["max_events_per_batch"] = 10 ** 6
    A._owner = T.users
    ag = A.Agent(cfg, {"agent_id": "ag-plive-0001", "key": "k"}, None)
    acfg = ag._auditd_setup(dict(cfg["collectors"]["auditd"], path=log, keys=[], from_beginning=True, skip_self=False))
    ag.auditd_cycle({"off": {}, "asm": A.AuditAssembler(3.0), "counters": {}, "emitted": 0}, acfg, 9e9)
    check("the agent produced 6 process starts and 1 connection", [e["family"] for e in ag.buf].count("process") == 6 and [e["family"] for e in ag.buf].count("network.connection") == 1, [e["family"] for e in ag.buf])
    p = processor.Processor()
    batches = {}
    for e in ag.buf:
        w = json.loads(json.dumps(e)); w["asset"]["id"] = ASSET; w["asset"]["hostname"] = "plive-host-1"
        ok, err = schema.validate(w)
        assert err is None, err
        for _, table, row in p.handle(ok, schema.utcnow()):
            batches.setdefault(table, []).append(row)
    for table in ("events", "process_events", "network_events"):
        if batches.get(table):
            ch.insert(table, batches[table])
    n = int(ch.query("SELECT count() AS n FROM siem.process_events WHERE asset_id = '%s'" % ASSET)[0]["n"])
    check("the typed rows are stored", n == 6, n)
    ids = {r["name"]: r["event_id"] for r in ch.query("SELECT event_id, name, pid FROM siem.process_events WHERE asset_id = '%s' ORDER BY ts" % ASSET)}
    r = call("/process/tree", asset=ASSET, id=ids["curl"])
    check("route answered", "__error" not in r and "focus" in r, r)
    if "focus" in r:
        check("focus is curl and its secret is redacted", r["focus"]["name"] == "curl" and "s3cret" not in json.dumps(r) and "admin:[REDACTED]" in r["focus"]["cmdline"], r["focus"]["cmdline"])
        check("ancestors root first: sshd, bash", [a["name"] for a in r["ancestors"]] == ["sshd", "bash"], [a["name"] for a in r["ancestors"]])
        check("both links matched, gaps in seconds", [a["link"]["confidence"] for a in r["ancestors"]] == ["matched", "matched"], [a["link"] for a in r["ancestors"]])
        check("the stop above sshd is 'parent not seen' (pid 1 never exec'd)", r["ancestors_stop"]["confidence"] == "unseen" and r["ancestors_stop"]["ppid"] == 1, r["ancestors_stop"])
        check("child sh found", [c["name"] for c in r["tree"]] == ["sh"], [c["name"] for c in r["tree"]])
        check("the connection is on curl, with NO protocol", r["focus"]["connections"]["total"] == 1 and r["focus"]["connections"]["rows"][0]["dst_ip"] == "198.51.100.4" and r["focus"]["connections"]["rows"][0]["proto"] == "", r["focus"]["connections"])
        check("the missing exit data is stated", any("No process exits are recorded" in x for x in r["notes"]), r["notes"])
    r2 = call("/process/tree", asset=ASSET, id=ids["whoami"], lookback_h="3")
    if "focus" in r2:
        check("pid reuse: whoami's parent is the python3 on pid 200, not the old bash", [a["name"] for a in r2["ancestors"]] == ["python3"], [a["name"] for a in r2["ancestors"]])
        check("and that link is called ambiguous", r2["ancestors"][0]["link"]["confidence"] == "ambiguous", r2["ancestors"][0]["link"])
        check("python3's own parent (pid 150) was never seen", r2["ancestors_stop"]["confidence"] == "unseen" and r2["ancestors_stop"]["ppid"] == 150, r2["ancestors_stop"])
    else:
        check("whoami tree answered", False, r2)
    r3 = call("/process/tree", asset=ASSET, id=ids["bash"])
    if "focus" in r3:
        check("the old bash's descendants do not include the reused pid's child", "whoami" not in json.dumps(r3["tree"]) and [c["name"] for c in r3["tree"]] == ["curl"], [c["name"] for c in r3["tree"]])
    else:
        check("old bash tree answered", False, r3)
    check("an unknown id is a 404", call("/process/tree", asset=ASSET, id="nope").get("__status") == 404)
    check("another host's process is not found with this host's id", call("/process/tree", asset="other-host", id=ids["curl"]).get("__status") == 404)
    lst = call("/processes", asset=ASSET, from_="x", range="7d") if False else call("/processes", asset=ASSET, **{"from": "2026-11-17T00:00:00Z", "to": "2026-11-20T00:00:00Z"})
    check("the list shows 6 starts, newest first", lst.get("total") == 6 and lst["rows"][0]["name"] == "whoami", lst if "rows" not in lst else [x["name"] for x in lst["rows"]])
    q = call("/processes", asset=ASSET, q="curl", **{"from": "2026-11-17T00:00:00Z", "to": "2026-11-20T00:00:00Z"})
    check("search finds curl by name and by command line", q.get("total") == 1 and "[REDACTED]" in q["rows"][0]["cmdline"], q)
    idx = ch.query("SELECT name FROM system.data_skipping_indices WHERE database='siem' AND table='process_events' AND name IN ('idx_pid','idx_ppid')")
    check("migration 034 indexes exist", len(idx) == 2, idx)
    if os.environ.get("PROCTREE_KEEP") != "1":          # PROCTREE_KEEP=1 leaves the rows for the browser check (frontend/test/live/process_browser.cjs)
        cleanup()
    print("\n%d ok, %d failed" % (ok_n, bad_n))
    return 1 if bad_n else 0


if __name__ == "__main__":
    sys.exit(main())
