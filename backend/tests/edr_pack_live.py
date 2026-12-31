"""LIVE check of the Linux EDR rule pack import (NOT part of the unit suite): the real API, the real rule-engine code (rules_engine.run -> rules_cli.py, the code the ai service runs) and a SCRATCH ClickHouse.

What it shows: the pack imports as DRAFTS only, a second import skips every rule (no duplicates), nothing is enabled by importing, a draft can be tested on STORED events (the preview) and finds
exactly the synthetic cases it was written for, and enabling is a separate explicit step. What it does not show: real hosts, real auditd output, fleet volume.

SCRATCH ONLY: it seeds and deletes rows (asset a-edrlive1 and the pack's rule ids). It refuses a ClickHouse that is not on this machine.

  EDR_PACK_LIVE=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 ADMIN_PASSWORD=... python3 backend/tests/edr_pack_live.py       (API at E2E_API, default http://127.0.0.1:19481/api; its AI_GATEWAY_URL
  must point at a rule engine: the ai service, or a shim that calls rules_engine.run)
"""
import json
import os
import sys
import tempfile
import time
import urllib.parse

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
CH = os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:19123")
if os.environ.get("EDR_PACK_LIVE") != "scratch" or urllib.parse.urlparse(CH).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit("refusing: set EDR_PACK_LIVE=scratch and use a ClickHouse on this machine (it writes and deletes rows)")
import test_edr_pack as T  # noqa: E402  (the same cases the unit tests use)

B = os.environ.get("E2E_API", "http://127.0.0.1:19481/api")
ASSET = "a-edrlive1"
UIDS = [i["uid"] for i in T.BUNDLE["rules"]]
s = requests.Session()
H = {"x-requested-with": "siem-ui", "content-type": "application/json"}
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
    r = requests.post(CH, params={"query": sql, "user": "default"}, data=data)
    if r.status_code != 200:
        raise RuntimeError(r.text[:300])
    return r.text


def rows(sql):
    return [json.loads(x) for x in chq(sql + " FORMAT JSONEachRow").splitlines() if x]


def post(path, body):
    return s.post(B + path, data=json.dumps(body), headers=H)


def cleanup():
    quoted = ",".join("'%s'" % u for u in UIDS)
    chq("ALTER TABLE siem.events DELETE WHERE asset_id = '%s' SETTINGS mutations_sync = 2" % ASSET)
    chq("ALTER TABLE siem.detection_rules DELETE WHERE rule_uid IN (%s) SETTINGS mutations_sync = 2" % quoted)


def latest():
    q = ",".join("'%s'" % u for u in UIDS)
    return rows("SELECT rule_uid, status, active_version, version FROM siem.detection_rules WHERE rule_uid IN (%s) ORDER BY revision DESC, ts DESC, change_id DESC LIMIT 1 BY rule_uid" % q)


cleanup()
bundle_text = open(T.PACK).read()
r = post("/auth/login", {"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
check("login", r.status_code == 200, r.text)

print("import: dry run, then for real")
r = post("/rules/import", {"content": bundle_text, "filename": "kavach-edr-linux.json"})
d = r.json()
check("dry run: every rule would be created, none rejected", r.status_code == 200 and d["dry_run"] and d["tally"] == {"create": len(UIDS)} and d["importable"], d.get("tally") or d)
check("dry run reports no warnings (the rules were written without any)", all(not x["issues"] for x in d["rules"]), [x for x in d["rules"] if x["issues"]][:2])
check("a dry run stores nothing", latest() == [])
r = post("/rules/import", {"content": bundle_text, "filename": "kavach-edr-linux.json", "dry_run": False})
check("import needs confirm: true", r.status_code == 400, r.text[:200])
r = post("/rules/import", {"content": bundle_text, "filename": "kavach-edr-linux.json", "dry_run": False, "confirm": True})
d = r.json()
check("imported all rules", r.status_code == 200 and d["ok"] and sorted(d["saved"]) == sorted(UIDS) and d["tally"] == {"create": len(UIDS)}, d.get("tally") or d)
st = latest()
check("every stored rule is a DRAFT and none is active", len(st) == len(UIDS) and all(x["status"] == "draft" and int(x["active_version"]) == 0 for x in st), st[:3])
check("the response says nothing was enabled", "Nothing was enabled" in d["note"])
r = post("/rules/import", {"content": bundle_text, "filename": "kavach-edr-linux.json", "dry_run": False, "confirm": True})
d = r.json()
check("a second import skips every rule", r.status_code == 200 and d["saved"] == [] and d["tally"] == {"skipped_exists": len(UIDS)}, d.get("tally") or d)
check("and stored nothing new", len(rows("SELECT rule_uid FROM siem.detection_rules WHERE rule_uid IN (%s)" % ",".join("'%s'" % u for u in UIDS))) == len(UIDS))

lst = s.get(B + "/rules", params={"source": "custom"}, headers=H).json()
mine = [x for x in lst["rows"] if x["uid"] in UIDS]
check("the console list shows them as drafts, in folder 'EDR pack (Linux)'", len(mine) == len(UIDS) and all(x["status"] == "draft" and x.get("folder") == "EDR pack (Linux)" for x in mine), mine[:1])

print("test the drafts on stored events (preview)")
with tempfile.TemporaryDirectory() as tmp:
    chain = T.build_chain(__import__("pathlib").Path(tmp))
now = time.time()
body = []
n = 0
for i in sorted(chain):
    for e in chain[i]:
        e = dict(e, asset_id=ASSET, hostname="edr-live-host", synthetic=1)
        e["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now - 600 + n)) + ".%03d" % (n % 1000)
        n += 1
        body.append(json.dumps(e))
chq("INSERT INTO siem.events SETTINGS input_format_skip_unknown_fields = 1 FORMAT JSONEachRow", data="\n".join(body).encode())
check("synthetic events stored", int(rows("SELECT count() AS n FROM siem.events WHERE asset_id = '%s'" % ASSET)[0]["n"]) == n, n)

want = {}
for _, _, w in T.POSITIVE:
    for g in w:
        want["edr-lin-" + g] = want.get("edr-lin-" + g, 0) + 1
want["edr-lin-015"] = want.get("edr-lin-015", 0) + 1            # the documented benign look-alike in the unit corpus (a user appending their OWN key through a shell)
problems = []
for item in T.BUNDLE["rules"]:
    gid = next(g for g in item["rule"]["groups"] if g.startswith("edr-lin-"))
    r = post("/rules/preview", {"kind": "custom", "content": json.dumps(item["rule"]), "range": "24h", "asset": ASSET})
    p = r.json()
    if r.status_code != 200 or not p.get("ok"):
        problems.append((gid, "preview failed", r.text[:200]))
        continue
    expect = sum(1 for i in chain for e in chain[i] if T.RULES[gid].applies(e) and T.RULES[gid].quick(e))      # what the in-process engine says about the same rows
    if gid == "edr-lin-018":
        if not (p["matches"] == expect == 2 and p["alerts"] == 0):
            problems.append((gid, "matches", p["matches"], "expected", expect, "alerts", p["alerts"]))
    elif not (p["matches"] == expect == want.get(gid, 0) and p["alerts"] == p["matches"]):
        problems.append((gid, "matches", p["matches"], "in-process", expect, "written for", want.get(gid, 0)))
check("each of the pack's rules, previewed on stored events through the API, finds exactly its own synthetic cases (and the preview agrees with the in-process engine)", not problems, problems[:5])

print("enabling is separate and explicit")
uid5 = next(i["uid"] for i in T.BUNDLE["rules"] if "edr-lin-005" in i["rule"]["groups"])
head = next(x for x in s.get(B + "/rules", params={"source": "custom"}, headers=H).json()["rows"] if x["uid"] == uid5)
r = post("/rules/%s/enable" % uid5, {"expected_revision": head["revision"]})
check("enable without confirm is refused", r.status_code == 400, r.text[:200])
r = post("/rules/%s/enable" % uid5, {"expected_revision": head["revision"], "confirm": True, "note": "live check"})
check("enable with confirm works for ONE rule", r.status_code == 200 and r.json().get("active_version") == 1, r.text[:200])
st = latest()
check("exactly one rule is enabled, 28 stay drafts", sum(1 for x in st if x["status"] == "enabled") == 1 and sum(1 for x in st if x["status"] == "draft") == len(UIDS) - 1, [x["status"] for x in st])
head = next(x for x in s.get(B + "/rules", params={"source": "custom"}, headers=H).json()["rows"] if x["uid"] == uid5)
r = post("/rules/%s/disable" % uid5, {"expected_revision": head["revision"], "confirm": True, "note": "live check"})
check("and it can be switched off again", r.status_code == 200, r.text[:200])

cleanup()
check("cleanup left nothing behind", latest() == [] and int(rows("SELECT count() AS n FROM siem.events WHERE asset_id = '%s'" % ASSET)[0]["n"]) == 0)
print("\n%d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
