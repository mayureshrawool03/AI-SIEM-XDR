"""LIVE end-to-end check of the ECS API (NOT part of the unit suite): the real API reading the real ClickHouse views, as an administrator and as a viewer (who may not read raw logs).

SCRATCH ONLY (it seeds rows 'ecs-*' through ecs_checks.py, which refuses anything but a local ClickHouse). Needs the scratch ClickHouse with migrations through 031 and the API running against it with
ADMIN_PASSWORD and VIEWER_PASSWORD set; both are read from the environment.

  ECS_CHECKS=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 CH_ADMIN_USER=admin CH_ADMIN_PASSWORD=... CH_API_PASSWORD=... ADMIN_PASSWORD=... VIEWER_PASSWORD=... \\
  PYTHONPATH=backend/services/common python3 backend/tests/ecs_e2e.py          (API at E2E_API, default http://127.0.0.1:19481/api)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ecs_checks as K          # noqa: E402  (also enforces: scratch ClickHouse only)
import requests                 # noqa: E402

B = os.environ.get("E2E_API", "http://127.0.0.1:19481/api")
H = {"x-requested-with": "siem-ui", "content-type": "application/json"}
ok = bad = 0


def check(name, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("  ok   " + name)
    else:
        bad += 1
        print("  FAIL " + name + "  -> " + str(detail)[:400])


def session(user, pw):
    s = requests.Session()
    r = s.post(B + "/auth/login", data=json.dumps({"username": user, "password": pw}), headers=H)
    assert r.status_code == 200, "login failed for %s: %s" % (user, r.text)
    return s


def audited(sql, want=1, wait=8.0):
    """the API flushes its audit log every 2 s: poll for the rows instead of reading too early"""
    import time
    end = time.time() + wait
    n = 0
    while time.time() < end:
        n = int(K.admin.query(sql)[0]["n"])
        if n >= want:
            return n
        time.sleep(0.5)
    return n


def get(s, path, **q):
    return s.get(B + path, params=q, headers=H)


def main():
    START = K.admin.query("SELECT toString(now64(3, 'UTC')) AS t")[0]["t"]             # the audit log keeps earlier runs: only count what this run wrote
    K.cleanup()
    K.admin.insert("events", K.EVENTS)
    K.admin.insert("alerts", K.ALERTS)
    admin, viewer = session("admin", os.environ["ADMIN_PASSWORD"]), session("viewer", os.environ["VIEWER_PASSWORD"])
    print("schema")
    r = get(admin, "/ecs/schema"); d = r.json()
    check("200, ECS 8.17.0, both views applied, nothing to set up", r.status_code == 200 and d["ecs_version"] == "8.17.0" and d["applied"] == {"events": True, "alerts": True} and d["setup"] == "", d.get("setup"))
    ev = {f["ecs"]: f for f in d["views"]["events"]["fields"]}
    check("events: 73 ECS fields; file.hash.sha256 says where it comes from; custom fields are labelled", len(ev) == 73 and "data.new.sha256 or data.old.sha256" in ev["file.hash.sha256"]["sources"][0]["how"] and ev["kavach.family"]["level"] == "custom", len(ev))
    check("classification, unmapped reasons and provenance are present", d["views"]["events"]["classify"] and any(u["name"] == "decoder" for u in d["views"]["events"]["unmapped"]) and len(d["source_sha256"]) == 64)
    check("unauthenticated is refused", requests.get(B + "/ecs/schema", headers=H).status_code == 401)

    print("one record")
    r = get(admin, "/ecs/event", index="events", id="ecs-ssh-fail"); e = r.json()
    check("administrator: nested ECS document with the exact values", r.status_code == 200 and e["ecs"]["event"]["category"] == ["authentication"] and e["ecs"]["event"]["outcome"] == "failure" and e["ecs"]["source"] == {"ip": "203.0.113.9", "port": 51234}
          and e["ecs"]["threat"]["technique"]["id"] == ["T1110"] and e["ecs"]["threat"]["technique"]["subtechnique"]["id"] == ["T1110.001"] and e["ecs"]["host"]["name"] == "ecs-host-1" and e["ecs"]["@timestamp"].endswith("Z"), e.get("ecs"))
    check("administrator may read raw logs: event.original is included", e["original_included"] is True and e["ecs"]["event"]["original"] == "Failed password for alice")
    check("absent values are omitted (no file.*, no container.*, no nulls anywhere)", "file" not in e["ecs"] and "container" not in e["ecs"] and None not in json.dumps(e["ecs"]).count("null") * [None], e["ecs"])
    v = get(viewer, "/ecs/event", index="events", id="ecs-ssh-fail").json()
    check("viewer: the same record WITHOUT event.original, and told why", v["original_included"] is False and "original" not in v["ecs"]["event"] and "raw logs" in v["note"], v)
    check("viewer: everything else is identical", {k: x for k, x in e["flat"].items() if k != "event.original"} == v["flat"])
    check("an alert as ECS: kind alert, tags = groups + compliance", get(admin, "/ecs/event", index="alerts", id="ecs-al-auth").json()["ecs"]["tags"] == ["syslog", "authentication_failed", "pci_dss_10.2.4"])
    check("unknown id: 404; injection attempt: 404, nothing leaks", get(admin, "/ecs/event", index="events", id="nope").status_code == 404 and get(admin, "/ecs/event", index="events", id="x' OR 1=1 --").status_code == 404)
    check("bad index: 400", get(admin, "/ecs/event", index="syslogs", id="x").status_code == 400)
    r = get(admin, "/ecs/event", index="events", id="ecs-fim-mod", download="1")
    check("download: a file attachment with the nested document", r.status_code == 200 and "attachment" in r.headers.get("Content-Disposition", "") and json.loads(r.text)["file"]["name"] == "passwd", r.headers)
    n = audited("SELECT count() AS n FROM siem.audit_log WHERE action = 'export.ecs' AND resource = 'events:ecs-fim-mod' AND ts >= toDateTime64('%s', 3, 'UTC')" % START)
    get(admin, "/ecs/event", index="events", id="ecs-fim-mod")                     # viewing is not an export
    import time
    time.sleep(2.6)
    check("the download is in the audit log exactly once; merely viewing a record is not an export", n == 1 and int(K.admin.query("SELECT count() AS n FROM siem.audit_log WHERE action = 'export.ecs' AND resource = 'events:ecs-fim-mod' AND ts >= toDateTime64('%s', 3, 'UTC')" % START)[0]["n"]) == 1, n)

    print("export")
    r = get(admin, "/ecs/export", index="events", range="1h", family="fim")
    lines = [json.loads(x) for x in r.text.splitlines()]
    mine = [x for x in lines if x["event"]["id"].startswith("ecs-fim")]               # the scratch database may hold other FIM rows from earlier scenarios
    check("NDJSON: the 4 file-integrity fixtures are there, nested, every document is family fim", r.status_code == 200 and len(mine) == 4 and all(x["kavach"]["family"] == "fim" for x in lines) and "ndjson" in r.headers["Content-Type"], (len(lines), len(mine)))
    check("newest first", [x["@timestamp"] for x in lines] == sorted((x["@timestamp"] for x in lines), reverse=True))
    check("headers say how many rows and that nothing was cut", r.headers["X-Export-Rows"] == str(len(lines)) and r.headers["X-Export-Truncated"] == "false", dict(r.headers))
    r2 = get(admin, "/ecs/export", index="events", range="1h", family="fim", limit="2")
    check("a limit cuts the file and says so", len(r2.text.splitlines()) == 2 and r2.headers["X-Export-Truncated"] == "true")
    rv = get(viewer, "/ecs/export", index="events", range="1h")
    check("viewer export has no event.original in any document", rv.status_code == 200 and rv.text and all("original" not in json.loads(x).get("event", {}) for x in rv.text.splitlines()))
    ra = get(admin, "/ecs/export", index="events", range="1h", rule="5710")
    check("admin export includes event.original where the record has one", any(json.loads(x).get("event", {}).get("original") for x in ra.text.splitlines()))
    check("filters: host id and rule id narrow the result", len(get(admin, "/ecs/export", index="events", range="1h", asset="a-nothing").text.splitlines()) == 0 and len(ra.text.splitlines()) == 1)
    al = get(admin, "/ecs/export", index="alerts", range="1h")
    check("alerts export", al.status_code == 200 and {json.loads(x)["event"]["id"] for x in al.text.splitlines()} >= {"ecs-al-auth", "ecs-al-cor"} and all(json.loads(x)["event"]["kind"] == "alert" for x in al.text.splitlines()))
    check("more than 7 days is refused; a bad index is refused", get(admin, "/ecs/export", index="events", range="30d").status_code == 400 and get(admin, "/ecs/export", index="nope").status_code == 400)
    n = audited("SELECT count() AS n FROM siem.audit_log WHERE action = 'export.ecs' AND resource IN ('events','alerts') AND ts >= toDateTime64('%s', 3, 'UTC')" % START, want=6)
    check("every export is in the audit log (6 successful exports above)", n >= 6, n)

    print("existing features are unaffected")
    check("the stored-record view of the same event still works", get(admin, "/discover/doc", index="events", id="ecs-ssh-fail").status_code == 200)
    check("storage is as seeded (the views changed nothing)", int(K.admin.query("SELECT count() AS n FROM siem.events WHERE startsWith(event_id, 'ecs-')")[0]["n"]) == len(K.EVENTS))
    K.cleanup()
    print("\n%d passed, %d failed" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
