"""LIVE end-to-end check of the response-command path (NOT part of the unit suite), Phase 3e-2. It starts the REAL ingest app (both listeners, a stand-in only for Kafka), the REAL signer and the REAL
API as subprocesses against a SCRATCH ClickHouse, and drives: an approved action -> dispatch (API) -> signature (signer) -> record (ClickHouse) -> queue (ingest) -> a responder polls and verifies the
command with the HOST-side code -> reports -> the record and the action follow. It also drives the refusals.

What it does not show: a real responder program (3e-3: the "responder" here is a few lines of this script using the host-side verifier), a real host, TLS between the parts (the scratch stack is
plain HTTP on 127.0.0.1), a multi-replica deployment. The approval rows are seeded the way the existing decide route writes them (that route is covered by its own tests).

SCRATCH ONLY: it writes and deletes rows (assets a-live-*, actions RA-0000A0000*). It refuses a ClickHouse that is not on this machine. Needs the migrations through 035 and the user siem_signer
(SELECT on siem.response_actions), the `cryptography` and `uvicorn` Python packages, and express for node.

  RESPONSE_LIVE=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 CH_SIGNER_PASSWORD=... NODE_PATH=/tmp/kvch/node/node_modules PYTHONPATH=/tmp/pylibs python3 backend/tests/response_dispatch_live.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.abspath(os.path.join(HERE, ".."))
CH = os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:19123")
if os.environ.get("RESPONSE_LIVE") != "scratch" or urllib.parse.urlparse(CH).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit("refusing: set RESPONSE_LIVE=scratch and use a ClickHouse on this machine (it writes and deletes rows)")
sys.path[:0] = [os.path.join(BACKEND, "services", "common"), os.path.join(BACKEND, "services", "signer")]
from siemcommon import cmdenv as E  # noqa: E402
import signer_core as S  # noqa: E402

P_AGENT, P_ADMIN, P_SIGNER, P_API = 19482, 19483, 19495, 19481
ADMIN_TOKEN, SIGNER_TOKEN, INGEST_SIGNER_TOKEN = "a" * 40, "s" * 40, "i" * 40
API = "http://127.0.0.1:%d/api" % P_API
ok = bad = 0
procs = []


def check(name, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("  ok   " + name)
    else:
        bad += 1
        print("  FAIL " + name + "  -> " + str(detail)[:600])


def chq(sql, data=None, user="default", password=None):
    params = {"query": sql, "user": user}
    if password:
        params["password"] = password
    req = urllib.request.Request(CH + "/?" + urllib.parse.urlencode(params), data=data if data is not None else b"")          # always POST: a GET is read-only
    try:
        return urllib.request.urlopen(req, timeout=30).read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError("ClickHouse said: " + e.read()[:300].decode("utf-8", "replace"))


def rows(sql):
    return [json.loads(x) for x in chq(sql + " FORMAT JSONEachRow").splitlines() if x]


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method, headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


def wait(url, tries=60):
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.5)
    return False


INGEST_LAUNCHER = r'''
import asyncio, os, sys, time, types
fake = types.ModuleType("confluent_kafka")
import json as _json
class _Any(object):
    def __init__(self, *a, **k): pass
    def poll(self, t=0): time.sleep(t or 0.1)
    def produce(self, topic, value=None, key=None, callback=None, **kw):
        cap = os.environ.get("KAFKA_CAPTURE")
        if cap:
            with open(cap, "a") as f: f.write(_json.dumps({"topic": topic, "key": key, "value": value.decode("utf-8") if isinstance(value, bytes) else value}) + "\n")
        if callback: callback(None, None)
    def __getattr__(self, n): return lambda *a, **k: None
fake.Consumer = fake.Producer = fake.KafkaError = _Any; fake.KafkaException = Exception
admin = types.ModuleType("confluent_kafka.admin"); admin.AdminClient = admin.NewTopic = _Any
sys.modules.update({"confluent_kafka": fake, "confluent_kafka.admin": admin})
sys.path[:0] = [sys.argv[1], sys.argv[2]]
import uvicorn
from app import app
async def main():
    a = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=int(sys.argv[3]), log_level="warning", access_log=False))
    b = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=int(sys.argv[4]), log_level="warning", access_log=False))
    await asyncio.gather(a.serve(), b.serve())
asyncio.run(main())
'''


def start(cmd, env, name, cwd=None):
    log = open(os.path.join(tempfile.gettempdir(), "resp_live_%s.log" % name), "w")
    p = subprocess.Popen(cmd, env=dict(os.environ, **env), stdout=log, stderr=subprocess.STDOUT, cwd=cwd)
    procs.append(p)
    return p


def cleanup():
    chq("ALTER TABLE siem.response_actions DELETE WHERE action_id LIKE 'RA-0000A0000%' SETTINGS mutations_sync = 2")
    chq("ALTER TABLE siem.response_commands DELETE WHERE action_id LIKE 'RA-0000A0000%' SETTINGS mutations_sync = 2")
    chq("ALTER TABLE siem.assets DELETE WHERE asset_id LIKE 'a-live-%' SETTINGS mutations_sync = 2")
    chq("ALTER TABLE siem.events DELETE WHERE asset_id LIKE 'a-live-%' SETTINGS mutations_sync = 2")


def action(aid, host, status="approved", requested="analyst", decided="approver1", kind="collect_triage"):
    now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    return json.dumps({"action_id": aid, "created_ts": now + ".000", "updated_ts": now + ".000", "alert_id": "", "investigation_id": "", "asset_id": host, "hostname": "live-" + host, "action": kind, "target": host, "impact": "high",
                       "status": status, "requested_by": requested, "reason": "live check of the response channel", "decided_by": decided, "decision_note": "", "completed_by": "", "outcome_note": "", "synthetic": 1})


try:
    cleanup()
    tmp = tempfile.mkdtemp()
    key = os.path.join(tmp, "signer.key")
    pub = S.generate_key_file(key)
    PINNED = {pub["key_id"]: __import__("base64").b64decode(pub["public_b64"])}
    # ---------------------------------------------------------------- the stack
    start([sys.executable, "-c", INGEST_LAUNCHER, os.path.join(BACKEND, "services", "ingest"), os.path.join(BACKEND, "services", "common"), str(P_AGENT), str(P_ADMIN)],
          {"INGEST_ADMIN_TOKEN": ADMIN_TOKEN, "INGEST_SIGNER_TOKEN": INGEST_SIGNER_TOKEN, "INGEST_DB": os.path.join(tmp, "ingest.db"), "SCHEMA_DIR": os.path.join(BACKEND, "schemas"), "INGEST_ADMIN_PORT": str(P_ADMIN), "KAFKA_CAPTURE": os.path.join(tmp, "kafka.jsonl")}, "ingest")
    start([sys.executable, os.path.join(BACKEND, "services", "signer", "signer_app.py")],
          {"SIGNER_TOKEN": SIGNER_TOKEN, "SIGNER_KEY_FILE": key, "SIGNER_LEDGER": os.path.join(tmp, "ledger.db"), "RESPONSE_DISPATCH_ENABLED": "true", "CLICKHOUSE_URL": CH, "CH_SIGNER_USER": "siem_signer",
           "CH_SIGNER_PASSWORD": os.environ["CH_SIGNER_PASSWORD"], "SIGNER_INGEST_URL": "http://127.0.0.1:%d" % P_ADMIN, "SIGNER_INGEST_TOKEN": INGEST_SIGNER_TOKEN, "SIGNER_PORT": str(P_SIGNER),
           "PYTHONPATH": os.path.join(BACKEND, "services", "common") + os.pathsep + os.environ.get("PYTHONPATH", "")}, "signer")
    start(["node", "src/server.js"], {"JWT_SECRET": "scratch-secret-scratch-secret-scratch-1234", "ADMIN_PASSWORD": "Scratch-Admin-pass-1!", "ANALYST_PASSWORD": "Scratch-Analyst-pass-1!", "VIEWER_PASSWORD": "Scratch-Viewer-pass-1!", "CLICKHOUSE_URL": CH, "CH_API_USER": "default",
                                     "API_PORT": str(P_API), "WAZUH_RULESET_DIR": os.path.join(BACKEND, "ruleset", "wazuh-4.14"), "SIGNER_URL": "http://127.0.0.1:%d" % P_SIGNER, "SIGNER_TOKEN": SIGNER_TOKEN,
                                     "INGEST_ADMIN_URL": "http://127.0.0.1:%d" % P_ADMIN, "INGEST_ADMIN_TOKEN": ADMIN_TOKEN, "RESPONSE_DISPATCH_ENABLED": "true"}, "api", cwd=os.path.join(BACKEND, "api"))
    check("ingest, signer and API came up", wait("http://127.0.0.1:%d/healthz" % P_ADMIN) and wait("http://127.0.0.1:%d/healthz" % P_SIGNER) and wait(API + "/health"),
          [open(os.path.join(tempfile.gettempdir(), "resp_live_%s.log" % n)).read()[-300:] for n in ("ingest", "signer", "api")])

    def login(user, pw):
        st, b = http("POST", API + "/auth/login", {"username": user, "password": pw}, {"x-requested-with": "siem-ui"})
        return st
    jar = {}

    def session(user, pw):
        import http.cookiejar
        cj = http.cookiejar.CookieJar()
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

        def call(method, path, body=None):
            req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers={"Content-Type": "application/json", "x-requested-with": "siem-ui"})
            try:
                with op.open(req, timeout=30) as r:
                    return r.status, json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read() or b"{}")
                except ValueError:
                    return e.code, {}
        st, _ = call("POST", "/auth/login", {"username": user, "password": pw})
        assert st == 200, (user, st)
        return call
    admin, analyst = session("admin", "Scratch-Admin-pass-1!"), session("analyst", "Scratch-Analyst-pass-1!")

    # ---------------------------------------------------------------- hosts and approvals
    chq("INSERT INTO siem.assets (asset_id, hostname, kind, synthetic) FORMAT JSONEachRow", json.dumps([{"asset_id": "a-live-h1", "hostname": "live-h1", "kind": "host", "synthetic": 1}][0]).encode())
    chq("INSERT INTO siem.assets (asset_id, hostname, kind, synthetic) FORMAT JSONEachRow", json.dumps({"asset_id": "a-live-h2", "hostname": "live-h2", "kind": "host", "synthetic": 1}).encode())
    chq("INSERT INTO siem.assets (asset_id, hostname, kind, agent_id, agent_version, synthetic) FORMAT JSONEachRow", json.dumps({"asset_id": "a-live-h3", "hostname": "live-h3", "kind": "host", "agent_id": "a-live-h3", "agent_version": "1.6.0", "synthetic": 1}).encode())
    chq("INSERT INTO siem.response_actions SETTINGS input_format_skip_unknown_fields=1 FORMAT JSONEachRow", "\n".join([
        action("RA-0000A00001", "a-live-h1"),                                                       # the good one: requested by analyst, approved by approver1
        action("RA-0000A00002", "a-live-h1", decided="admin"),                                      # approved by the very person who will dispatch
        action("RA-0000A00003", "a-live-h1", requested="approver1", decided="approver1"),           # approved by its own requester
        action("RA-0000A00004", "a-live-h1", decided="auto (low impact)"),                          # automatic approval is not a person
        action("RA-0000A00005", "a-live-h1", status="requested", decided=""),                       # not approved yet
        action("RA-0000A00006", "a-live-h2"),                                                       # host without a responder
        action("RA-0000A00007", "a-live-h1", kind="kill_process"),                                  # an action this release cannot send
        action("RA-0000A00008", "a-live-h1"),                                                       # properly approved: used after the responder is revoked
        action("RA-0000A00009", "a-live-h3"),                                                       # the full triage run below
    ]).encode())

    # ---------------------------------------------------------------- the channel and the responder identity
    st, c = admin("GET", "/response/channel")
    check("channel status: dispatch on, signer reachable, no responders yet", st == 200 and c["dispatch_enabled"] and c["signer"]["reachable"] and c["responders"] == 0, c)
    st, r = analyst("POST", "/response/responders/token", {"asset_id": "a-live-h1", "confirm": "a-live-h1"})
    check("an analyst cannot create a responder token", st == 403, (st, r))
    st, r = admin("POST", "/response/responders/token", {"asset_id": "a-live-h1", "confirm": "wrong"})
    check("a responder token needs the typed host id", st == 400 and r["code"] == "bad_confirm", r)
    st, r = admin("POST", "/response/responders/token", {"asset_id": "a-live-h1", "confirm": "a-live-h1"})
    check("super_admin gets a single-use responder token for the host", st == 200 and r["token"].startswith("enr_") and r["asset_id"] == "a-live-h1", r)
    audit_text = json.dumps(rows("SELECT detail FROM siem.audit_log WHERE action = 'response.responder_token'"))
    tok = r["token"]
    st, e = http("POST", "http://127.0.0.1:%d/v1/enroll" % P_AGENT, {"token": tok, "hostname": "live-h1", "agent_version": "live", "runtime": "py"})
    check("the responder enrols with it, once", st == 200 and e["agent_id"].startswith("ag-"), e)
    check("the token cannot be used a second time", http("POST", "http://127.0.0.1:%d/v1/enroll" % P_AGENT, {"token": tok, "hostname": "again"})[0] == 401)
    RID, RH = e["agent_id"], {"Authorization": "Bearer %s.%s" % (e["agent_id"], e["api_key"])}
    time.sleep(2.5)                                                                                   # the API writes its audit log in batches
    check("the token itself is not in the audit log", tok not in json.dumps(rows("SELECT detail FROM siem.audit_log WHERE action = 'response.responder_token'")) and tok not in audit_text)

    # ---------------------------------------------------------------- the good path
    st, r = analyst("POST", "/response/actions/RA-0000A00001/dispatch", {"confirm": "a-live-h1"})
    check("an analyst cannot dispatch", st == 403, (st, r))
    st, r = admin("POST", "/response/actions/RA-0000A00001/dispatch", {"confirm": "wrong"})
    check("dispatch needs the typed host id", st == 400 and r["code"] == "bad_confirm", r)
    st, r = admin("POST", "/response/actions/RA-0000A00001/dispatch", {"confirm": "a-live-h1", "sections": ["processes", "sockets"]})
    check("an approved triage is dispatched", st == 200 and r["ok"] and r["command"]["state"] == "queued", (st, r))
    cmd_id = r.get("command", {}).get("cmd_id", "")
    rec = rows("SELECT state, approved_by, dispatched_by, requested_by, agent_id, asset_id, key_id FROM siem.response_commands FINAL WHERE action_id = 'RA-0000A00001'")
    check("the command is recorded: who requested, approved and dispatched, for which responder", rec and rec[0] == {"state": "queued", "approved_by": "approver1", "dispatched_by": "admin", "requested_by": "analyst", "agent_id": RID, "asset_id": "a-live-h1", "key_id": pub["key_id"]}, rec)
    check("the action shows as dispatched", rows("SELECT status FROM siem.response_actions FINAL WHERE action_id = 'RA-0000A00001'")[0]["status"] == "dispatched")
    st, r2 = admin("POST", "/response/actions/RA-0000A00001/dispatch", {"confirm": "a-live-h1"})
    check("a second dispatch of the same action is refused", st == 409 and r2["code"] == "already_dispatched", (st, r2))
    st, d = admin("GET", "/response/actions/RA-0000A00001/command")
    check("the command route shows it queued and never contains the signed command", st == 200 and d["command"]["state"] == "queued" and "wire" not in d["command"] and "sig" not in json.dumps(d), d)

    st, got = http("GET", "http://127.0.0.1:%d/v1/responder/commands" % P_AGENT, headers=RH)
    cmds = got.get("commands", [])
    check("the responder fetches exactly that command", st == 200 and len(cmds) == 1 and cmds[0]["envelope"]["cmd_id"] == cmd_id, got)
    wire = cmds[0]

    class Seen(object):
        ids = set()

        def claim(self, c, n):
            if c in self.ids:
                return False
            self.ids.add(c)
            return True
    seen = Seen()
    v = E.verify_command(wire, PINNED, RID, int(time.time()), ("collect_triage",), seen)
    check("the HOST-side verifier accepts it (signature, agent, clock, parameters)", v.ok and v.envelope["params"] == {"sections": ["processes", "sockets"]} and v.envelope["not_after"] - v.envelope["issued_at"] == 300, v)
    check("the same command is refused as a replay the second time", E.verify_command(wire, PINNED, RID, int(time.time()), ("collect_triage",), seen).reason == "replay")
    check("another host's responder would refuse it", E.verify_command(wire, PINNED, "ag-someone-else", int(time.time()), ("collect_triage",), Seen()).reason == "wrong_agent")
    check("a host where the action is not enabled refuses it", E.verify_command(wire, PINNED, RID, int(time.time()), (), Seen()).reason == "action_disabled")
    bent = json.loads(json.dumps(wire))
    bent["envelope"]["params"]["sections"] = ["accounts"]
    check("a changed command fails its signature", E.verify_command(bent, PINNED, RID, int(time.time()), ("collect_triage",), Seen()).reason == "bad_signature")
    check("a wrong public key fails it too", E.verify_command(wire, {pub["key_id"]: S.Signer(os.urandom(32)).public}, RID, int(time.time()), ("collect_triage",), Seen()).reason == "bad_signature")
    time.sleep(0.2)
    st, again = http("GET", "http://127.0.0.1:%d/v1/responder/commands" % P_AGENT, headers=RH)
    check("polling again returns nothing: a command is handed out once", st == 200 and again["commands"] == [], again)
    st, d = admin("GET", "/response/actions/RA-0000A00001/command")
    check("the console now sees it as delivered", d["command"]["state"] == "delivered" and d["action_status"] == "dispatched", d)
    st, rr = http("POST", "http://127.0.0.1:%d/v1/responder/results" % P_AGENT, {"cmd_id": cmd_id, "status": "completed", "detail": "2 sections"}, RH)
    check("the responder reports completion", st == 200 and rr["state"] == "completed", rr)
    st, d = admin("GET", "/response/actions/RA-0000A00001/command")
    a = rows("SELECT status, completed_by, outcome_note FROM siem.response_actions FINAL WHERE action_id = 'RA-0000A00001'")[0]
    check("the command record and the action follow: completed, with the responder's note", d["command"]["state"] == "completed" and a["status"] == "completed" and a["completed_by"] == "responder" and "2 sections" in a["outcome_note"], (d, a))
    st, d = admin("POST", "/response/actions/RA-0000A00001/dispatch", {"confirm": "a-live-h1"})
    check("a finished action cannot be dispatched again", st == 409 and d["code"] == "already_dispatched", d)

    # ---------------------------------------------------------------- the refusals (all by the real signer or the API)
    for aid, host, st_want, code, label in (
            ("RA-0000A00002", "a-live-h1", 403, "dispatcher_is_approver", "the approver cannot dispatch their own approval"),
            ("RA-0000A00003", "a-live-h1", 403, "self_approved", "an action approved by its own requester is refused"),
            ("RA-0000A00004", "a-live-h1", 403, "no_human_approval", "an automatic approval is not a person's approval"),
            ("RA-0000A00005", "a-live-h1", 409, "not_approved", "an action nobody approved is refused"),
            ("RA-0000A00006", "a-live-h2", 409, "no_responder", "a host with no responder is refused"),
            ("RA-0000A00007", "a-live-h1", 409, "action_not_supported", "kill_process cannot be sent in this release")):
        st, r = admin("POST", "/response/actions/%s/dispatch" % aid, {"confirm": host})
        check(label, st == st_want and r.get("code") == code, (st, r))
    check("none of the refusals left a command record", rows("SELECT count() AS n FROM siem.response_commands FINAL WHERE action_id IN ('RA-0000A00002','RA-0000A00003','RA-0000A00004','RA-0000A00005','RA-0000A00006','RA-0000A00007')")[0]["n"] in (0, "0"))
    check("a refused action is still dispatchable once it is fixed (nothing was consumed)", S.Ledger(os.path.join(tmp, "ledger.db")).get("RA-0000A00002") is None)
    check("the ledger holds exactly the one command that was signed", S.Ledger(os.path.join(tmp, "ledger.db")).get("RA-0000A00001")["cmd_id"] == cmd_id)
    time.sleep(2.5)
    log = rows("SELECT outcome, detail FROM siem.audit_log WHERE action = 'response.dispatch' AND resource LIKE 'RA-0000A0000%' ORDER BY ts")
    check("every dispatch attempt is audited, refusals as 'denied', and no signature is in the log", any(x["outcome"] == "ok" for x in log) and sum(1 for x in log if x["outcome"] == "denied") >= 3 and "AAAA" not in json.dumps(log) and cmd_id in json.dumps(log), log[:3])

    # ---------------------------------------------------------------- the signer directly
    st, b = http("POST", "http://127.0.0.1:%d/v1/sign" % P_SIGNER, {"action_id": "RA-0000A00002", "dispatcher": "x"})
    check("the signer refuses a caller without its token", st == 401, (st, b))
    time.sleep(1.1)
    chq("INSERT INTO siem.response_actions SETTINGS input_format_skip_unknown_fields=1 FORMAT JSONEachRow", action("RA-0000A00001", "a-live-h1").encode())          # someone rewrites the finished action back to "approved"
    st, b = http("POST", "http://127.0.0.1:%d/v1/sign" % P_SIGNER, {"action_id": "RA-0000A00001", "dispatcher": "someone"}, {"X-Service-Token": SIGNER_TOKEN})
    check("even with the record rewritten to 'approved', the signer's own ledger refuses a second signature for the action", st == 409 and b["code"] == "already_dispatched", (st, b))
    st, b = http("GET", "http://127.0.0.1:%d/v1/admin/agents" % P_ADMIN, headers={"X-Admin-Token": INGEST_SIGNER_TOKEN})
    check("the signer's token opens nothing else on ingest", st == 401, (st, b))

    # ---------------------------------------------------------------- triage end to end: the BUILT responder file, real HTTP, ingest, the real processor, ClickHouse
    import base64, importlib.util, types
    sys.path.insert(0, HERE)
    from test_responder import w, proc, utmp_record, KEYB64, FP
    out = os.path.join(tmp, "kavach_responder.py")
    subprocess.run([sys.executable, os.path.join(BACKEND, "..", "scripts", "build-responder.py"), out], check=True, capture_output=True)
    spec = importlib.util.spec_from_file_location("kavach_responder_live", out)
    RM = importlib.util.module_from_spec(spec)
    sys.modules["kavach_responder_live"] = RM
    spec.loader.exec_module(RM)
    fs = os.path.join(tmp, "fs")
    w(fs, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
    w(fs, "/etc/group", "sudo:x:27:alice\n")
    w(fs, "/etc/shadow", "root:LIVEHASHMARK:19000::::::\n", 0o600)
    w(fs, "/proc/stat", "btime 1794990000\n")
    proc(fs, 1, "systemd", 0, 0, "/sbin/init", "/usr/lib/systemd/systemd", start=10)
    proc(fs, 4242, "curl", 1, 1000, "curl -s -u admin:LIVEPASSWORD http://198.51.100.4/x.sh", "/usr/bin/curl", start=90000)
    w(fs, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 %s alice@laptop\n" % KEYB64, 0o600)
    w(fs, "/etc/crontab", "*/5 * * * * root /usr/bin/backup --password=LIVECRONSECRET\n")
    cfgp = os.path.join(tmp, "responder.json")
    json.dump({"server": "http://127.0.0.1:%d" % P_AGENT, "allow_insecure_http": True, "state_dir": os.path.join(tmp, "rstate"), "enabled_actions": ["collect_triage"],
               "pinned_keys": [{"key_id": pub["key_id"], "public_b64": pub["public_b64"]}], "hostname": "live-h3"}, open(cfgp, "w"))
    st, tk = admin("POST", "/response/responders/token", {"asset_id": "a-live-h3", "confirm": "a-live-h3"})
    check("a responder token for the third host", st == 200, tk)
    cfg = RM.load_config(cfgp)
    rid3 = RM.enroll(cfg, tk["token"])
    check("the BUILT responder enrols itself over real HTTP and stores its credential privately", rid3.startswith("ag-") and oct(os.stat(os.path.join(cfg["state_dir"], "identity.json")).st_mode & 0o777) == "0o600")
    ident = RM.load_identity(cfg)
    r3 = RM.Responder(cfg, ident, RM.Transport(cfg, ident), host=RM.Host(root=fs, clk_tck=100), platform_ok=True)
    check("with nothing queued it polls and finds nothing", r3.poll_once() == "idle")
    st, d = admin("POST", "/response/actions/RA-0000A00009/dispatch", {"confirm": "a-live-h3", "sections": ["processes", "accounts", "ssh_keys", "scheduled"]})
    check("triage is dispatched to the third host", st == 200 and d["command"]["state"] == "queued", (st, d))
    c3 = d["command"]["cmd_id"]
    check("the built responder obeys it: verified, collected, sent, reported", r3.poll_once() == "completed" and r3.stats["completed"] == 1, r3.stats)
    st, d = admin("GET", "/response/actions/RA-0000A00009/command")
    a9 = rows("SELECT status, completed_by, outcome_note FROM siem.response_actions FINAL WHERE action_id = 'RA-0000A00009'")[0]
    check("the console record and the action show it completed with the row count", d["command"]["state"] == "completed" and a9["status"] == "completed" and "4 section(s)" in a9["outcome_note"], (d, a9))
    cap = [json.loads(x) for x in open(os.path.join(tmp, "kafka.jsonl")).read().splitlines() if x]
    raw = [c for c in cap if c["topic"] == "siem-raw-endpoint"]
    check("ingest published exactly the four result events to the endpoint topic, keyed by the host", len(raw) == 4 and all(c["key"] == "a-live-h3" for c in raw), [(c["topic"], c["key"]) for c in cap])
    wire_text = json.dumps(raw)
    check("nothing secret left the host: not the password, the cron secret, the key itself or the shadow hash",
          not any(x in wire_text for x in ("LIVEPASSWORD", "LIVECRONSECRET", KEYB64, "LIVEHASHMARK")) and FP in wire_text, [x for x in ("LIVEPASSWORD", "LIVECRONSECRET", KEYB64, "LIVEHASHMARK") if x in wire_text])
    # the real processor, then ClickHouse
    k = types.ModuleType("siemcommon.kafkautil")
    k.dumps, k.make_consumer, k.make_producer, k.wait_for_kafka = json.dumps, None, None, None
    sys.modules["siemcommon.kafkautil"] = k
    os.environ.update(CH_PROCESSOR_PASSWORD="unused-password", WAZUH_RULESET_DIR=os.path.join(BACKEND, "ruleset", "wazuh-4.14"), SCHEMA_DIR=os.path.join(BACKEND, "schemas"))
    from siemcommon import schema
    schema.SCHEMA_DIR = os.path.join(BACKEND, "schemas")
    schema._validator = None
    sys.path.insert(0, os.path.join(BACKEND, "services", "processor"))
    import main as PM
    proc_ = PM.Processor()
    kafka_file = os.path.join(tmp, "kafka.jsonl")

    def pump(skip=0):
        """what ingest published since line `skip` -> the real processor -> ClickHouse (the stand-in for the processor and writer services). -> (lines seen, event rows stored)"""
        lines = [json.loads(x) for x in open(kafka_file).read().splitlines() if x]
        out_rows = []
        for c in lines[skip:]:
            if c["topic"] != "siem-raw-endpoint":
                continue
            ev, err = schema.validate(json.loads(c["value"]))
            assert err is None, err
            for _, table, row in proc_.handle(ev, schema.utcnow()):
                if table == "events":
                    out_rows.append(row)
        if out_rows:
            chq("INSERT INTO siem.events SETTINGS input_format_skip_unknown_fields=1, date_time_input_format='best_effort' FORMAT JSONEachRow", "\n".join(json.dumps(dict(r, synthetic=1)) for r in out_rows).encode())
        return len(lines), out_rows
    evrows, assets_out = [], 0
    for c in raw:
        ev, err = schema.validate(json.loads(c["value"]))
        assert err is None, err
        for _, table, row in proc_.handle(ev, schema.utcnow()):
            if table == "events":
                evrows.append(row)
            if table == "assets":
                assets_out += 1
    check("the real processor turns them into four event rows and NO asset row", len(evrows) == 4 and assets_out == 0, (len(evrows), assets_out))
    chq("INSERT INTO siem.events SETTINGS input_format_skip_unknown_fields=1, date_time_input_format='best_effort' FORMAT JSONEachRow", "\n".join(json.dumps(dict(r, synthetic=1)) for r in evrows).encode())
    got = rows("SELECT family, message, data FROM siem.events WHERE asset_id = 'a-live-h3' AND family = 'response.result' ORDER BY ts")
    sections = sorted(json.loads(g["data"])["section"] for g in got)
    check("the results are stored in ClickHouse and readable by command id", sections == ["accounts", "processes", "scheduled", "ssh_keys"] and all(json.loads(g["data"])["cmd_id"] == c3 for g in got), sections)
    proc_rows = json.loads(next(g["data"] for g in got if '"processes"' in g["data"]))["rows"]
    check("the stored process rows are what the synthetic host had, with the secret removed", any(r["pid"] == 4242 and r["cmdline"] == "curl -s -u admin:[REDACTED] http://198.51.100.4/x.sh" and r["user"] == "alice" for r in proc_rows), proc_rows)
    h3 = rows("SELECT anyLast(agent_id) AS agent_id, anyLast(agent_version) AS v FROM siem.assets WHERE asset_id = 'a-live-h3'")[0]
    check("the host's own asset record is untouched by the responder", h3 == {"agent_id": "a-live-h3", "v": "1.6.0"}, h3)
    check("a second poll finds nothing and replaying the same command is refused", r3.poll_once() == "idle")

    # ---------------------------------------------------------------- the console in a real browser: dispatch through the pages, the real responder, the results in the pages
    import glob, shutil
    pw = os.environ.get("PLAYWRIGHT_DIR") or next(iter(sorted(glob.glob(os.path.expanduser("~/.npm/_npx/*/node_modules/playwright")))), "")
    if not pw or not shutil.which("node"):
        print("  SKIP the browser steps: no Playwright found (set PLAYWRIGHT_DIR); nothing was claimed for the console pages")
    else:
        chq("INSERT INTO siem.assets (asset_id, hostname, kind, synthetic) FORMAT JSONEachRow", json.dumps({"asset_id": "a-live-h4", "hostname": "live-h4", "kind": "host", "synthetic": 1}).encode())
        chq("INSERT INTO siem.response_actions SETTINGS input_format_skip_unknown_fields=1 FORMAT JSONEachRow", action("RA-0000A0000A", "a-live-h4").encode())
        fs4 = os.path.join(tmp, "fs4")
        w(fs4, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\ntoor:x:0:0::/home/toor:/bin/sh\n")
        w(fs4, "/etc/group", "sudo:x:27:alice\n")
        w(fs4, "/etc/shadow", "root:LIVEHASHMARK:19000::::::\n", 0o600)
        w(fs4, "/proc/stat", "btime 1794990000\n")
        proc(fs4, 1, "systemd", 0, 0, "/sbin/init", "/usr/lib/systemd/systemd", start=10)
        proc(fs4, 4242, "curl", 1, 1000, "curl -s -u admin:LIVEPASSWORD http://198.51.100.4/x.sh --token=XYZSECRET123456789012", "/usr/bin/curl", start=90000)
        proc(fs4, 777, "<img src=x onerror=alert(1)>", 1, 0, "/opt/odd/runner", "/opt/odd/runner", start=500)
        w(fs4, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 %s alice@laptop\n" % KEYB64, 0o600)
        w(fs4, "/tmp/payload", "CONTENTSNOTSENT", 0o755)
        st, tk4 = admin("POST", "/response/responders/token", {"asset_id": "a-live-h4", "confirm": "a-live-h4"})
        cfg4 = dict(cfg, state_dir=os.path.join(tmp, "rstate4"), hostname="live-h4")
        rid4 = RM.enroll(cfg4, tk4["token"])
        ident4 = RM.load_identity(cfg4)
        r4 = RM.Responder(cfg4, ident4, RM.Transport(cfg4, ident4), host=RM.Host(root=fs4, clk_tck=100), platform_ok=True)
        check("a fourth host's responder is enrolled and polls (so the console shows it online)", st == 200 and r4.poll_once() == "idle")
        ui = start(["node", "frontend/server.js"], {"API_URL": "http://127.0.0.1:%d" % P_API, "UI_PORT": "19480"}, "ui", cwd=ROOT)
        check("the console is served", wait("http://127.0.0.1:19480/healthz"))
        benv = dict(os.environ, PLAYWRIGHT_DIR=pw, UI_URL="http://127.0.0.1:19480", ADMIN_PASSWORD="Scratch-Admin-pass-1!", ANALYST_PASSWORD="Scratch-Analyst-pass-1!", VIEWER_PASSWORD="Scratch-Viewer-pass-1!",
                    ACTION="RA-0000A0000A", HOST="a-live-h4", FP=FP, KEYB64=KEYB64, SECRETS="LIVEPASSWORD,LIVEHASHMARK,XYZSECRET,CONTENTSNOTSENT", SHOTS=tmp)
        def browser(step):
            r = subprocess.run(["node", os.path.join(ROOT, "frontend", "test", "live", "response_browser.cjs")], env=dict(benv, STEP=step), capture_output=True, text=True, timeout=240, cwd=ROOT)
            lines = [x for x in r.stdout.splitlines() if x.startswith("  ok") or x.startswith("  FAIL")]
            for x in lines:
                check("[browser " + step + "] " + x[7:].split("  ->")[0], x.startswith("  ok"), x.split("  ->")[1] if "  ->" in x else "")
            if r.returncode not in (0, 1) or not lines:
                check("[browser %s] the script ran" % step, False, (r.stderr or r.stdout)[-400:])
            return r
        n0 = pump()[0]                                                                              # everything published so far is already stored: only what the console's command produces is new
        browser("dispatch")
        check("the command made from the console is in the queue and the responder obeys it", r4.poll_once() == "completed", r4.stats)
        n1, stored4 = pump(n0)
        check("its three result events reached ClickHouse through the real processor", len(stored4) == 3, len(stored4))
        browser("results")
        for n in ("resp-1-panel", "resp-2-dispatch", "resp-3-queued", "resp-4-results"):
            if os.path.exists(os.path.join(tmp, n + ".png")):
                shutil.copy(os.path.join(tmp, n + ".png"), os.path.join("/tmp", n + ".png"))

    # ---------------------------------------------------------------- a revoked responder gets nothing; the lists
    st, lst = admin("GET", "/response/responders")
    check("the responder list shows the host's responder as online", st == 200 and any(x["agent_id"] == RID and x["online"] and x["asset_id"] == "a-live-h1" for x in lst["responders"]), lst)
    http("POST", "http://127.0.0.1:%d/v1/admin/agents/%s/revoke" % (P_ADMIN, RID), headers={"X-Admin-Token": ADMIN_TOKEN})
    check("a revoked responder can no longer poll", http("GET", "http://127.0.0.1:%d/v1/responder/commands" % P_AGENT, headers=RH)[0] == 401)
    st, r = admin("POST", "/response/actions/RA-0000A00008/dispatch", {"confirm": "a-live-h1"})
    check("and the signer no longer finds a responder for the host", st == 409 and r.get("code") == "no_responder", (st, r))
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except Exception:
            p.kill()
    try:
        cleanup()
    except Exception as ex:
        print("cleanup failed:", ex)
print("\n%d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
