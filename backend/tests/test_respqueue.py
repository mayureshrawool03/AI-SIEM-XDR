"""The response-command queue (services/ingest/respqueue.py) and its endpoints in the real ingest app (Phase 3e-2). Ingest is untrusted by design: these tests check that it stores, hands out
once and reports, and that it never grants a responder anything beyond its own host."""
import base64
import json
import os
import sqlite3
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
sys.path.insert(0, HERE)
from siemcommon import cmdenv as E  # noqa: E402
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location("kavach_respqueue", os.path.join(BACKEND, "services", "ingest", "respqueue.py"))       # by path: services/ingest has an app.py that must never shadow another service's
Q = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(Q)
from test_enrollment_tokens import ingest, client, make, enroll, H, ADMIN  # noqa: E402,F401

NOW = 1795000000
SIG = base64.b64encode(bytes(64)).decode()            # the queue does not verify signatures (the responder does): a well-formed one is enough here


def wire(cmd="ab" * 16, action_id="RA-0123456789", agent="ag-resp1", asset="a-host1", issued=NOW, ttl=300, params=None, **over):
    env = {"v": 1, "cmd_id": cmd, "action": "collect_triage", "params": params or {"sections": ["processes"]}, "agent_id": agent, "asset_id": asset, "action_id": action_id, "issued_at": issued,
           "not_after": issued + ttl, "nonce": "cd" * 16, "requested_by": "alice", "approved_by": "bob", "dispatched_by": "carol", "key_id": "0123456789abcdef"}
    env.update(over)
    return {"v": 1, "envelope": env, "key_id": env["key_id"], "sig": SIG}


@pytest.fixture
def db():
    d = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
    d.execute("CREATE TABLE agents(agent_id TEXT PRIMARY KEY, key_hash TEXT, kind TEXT, scope TEXT, hostname TEXT, token_id TEXT, created REAL, last_seen REAL, revoked INTEGER DEFAULT 0, version TEXT, runtime TEXT)")
    Q.init_schema(d)
    for aid, kind, scope, revoked in (("ag-resp1", "responder", "a-host1", 0), ("ag-resp2", "responder", "a-host2", 0), ("ag-revoked", "responder", "a-host3", 1), ("ag-plain", "agent", "a-host1", 0)):
        d.execute("INSERT INTO agents(agent_id,key_hash,kind,scope,created,revoked) VALUES(?,?,?,?,?,?)", (aid, "x", kind, scope, 1.0, revoked))
    return d, threading.Lock()


def enq(db, w, now=NOW):
    return Q.enqueue(db[0], db[1], w, now)


def err(fn, *a, **k):
    with pytest.raises(Q.QueueError) as e:
        fn(*a, **k)
    return e.value


# ------------------------------------------------------------------ queue
def test_a_command_for_an_existing_responder_is_queued_and_a_retry_is_accepted_without_duplicating(db):
    assert enq(db, wire()) == {"state": "queued", "cmd_id": "ab" * 16, "created": True}
    assert enq(db, wire()) == {"state": "queued", "cmd_id": "ab" * 16, "created": False}
    assert db[0].execute("SELECT count(*) FROM commands").fetchone()[0] == 1


@pytest.mark.parametrize("over,code", [
    ({"agent": "ag-nobody"}, "no_responder"), ({"agent": "ag-revoked", "asset": "a-host3"}, "no_responder"), ({"agent": "ag-plain"}, "no_responder"),
    ({"agent": "ag-resp2"}, "no_responder"),                                  # a responder that serves ANOTHER host
    ({"asset": "a-host2"}, "no_responder"),                                   # a command naming another host than the responder serves
])
def test_a_command_can_only_be_queued_for_a_live_responder_of_exactly_that_host(db, over, code):
    assert err(enq, db, wire(**over)).code == code


def test_one_action_one_command_and_one_command_id_one_command(db):
    enq(db, wire())
    assert err(enq, db, wire(cmd="cd" * 16)).code == "already_queued"              # same action, another command
    assert err(enq, db, wire(action_id="RA-AAAAAAAAAA")).code == "already_queued"  # same command id for another action
    assert err(enq, db, wire(nonce="ee" * 16)).code == "already_queued"            # the same ids with different content are not "a retry"


@pytest.mark.parametrize("mutate,code", [
    (lambda w: w.pop("sig"), "malformed"), (lambda w: w.update(extra=1), "malformed"), (lambda w: w.update(v=2), "malformed"), (lambda w: w["envelope"].pop("nonce"), "malformed"),
    (lambda w: w["envelope"].update(cmd_id="zz"), "malformed"), (lambda w: w.update(key_id="ffffffffffffffff"), "malformed"), (lambda w: w.update(sig="AAAA"), "malformed"),
    (lambda w: w.update(sig=SIG[:-1] + "!"), "malformed"), (lambda w: w["envelope"].update(action="wipe_disk"), "unsupported"),
    (lambda w: w["envelope"].update(params={"sections": ["shadow"]}), "bad_params"), (lambda w: w["envelope"].update(params={"sections": ["processes"], "cmd": "id"}), "bad_params"),
    (lambda w: w["envelope"].update(not_after=NOW + 301), "bad_lifetime"), (lambda w: w["envelope"].update(not_after=NOW), "bad_lifetime"),
    (lambda w: w["envelope"].update(issued_at=NOW + 500, not_after=NOW + 600), "bad_lifetime"),
])
def test_a_malformed_command_never_reaches_the_queue(db, mutate, code):
    w = wire()
    mutate(w)
    assert err(enq, db, w).code == code
    assert db[0].execute("SELECT count(*) FROM commands").fetchone()[0] == 0
    for junk in (None, [], "x", 5):
        assert err(enq, db, junk).code == "malformed"


def test_an_expired_command_is_refused(db):
    assert err(enq, db, wire(), now=NOW + 301).code == "expired"
    assert enq(db, wire(), now=NOW + 300)["created"], "valid up to its last second"


# ------------------------------------------------------------------ hand-out
def test_a_command_is_handed_out_once_and_only_to_its_responder(db):
    enq(db, wire())
    assert Q.claim_for(*db, "ag-resp2", NOW + 1) == [], "another responder gets nothing"
    got = Q.claim_for(*db, "ag-resp1", NOW + 1)
    assert [g["envelope"]["cmd_id"] for g in got] == ["ab" * 16] and got[0]["sig"] == SIG
    assert Q.claim_for(*db, "ag-resp1", NOW + 2) == [], "never handed out twice, even if the reply was lost"
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 3)["state"] == "delivered"


def test_racing_polls_get_a_command_exactly_once(db):
    enq(db, wire())
    out = []
    ts = [threading.Thread(target=lambda: out.append(len(Q.claim_for(*db, "ag-resp1", NOW + 1)))) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(out) == [0] * 7 + [1]


def test_two_processes_sharing_the_file_still_hand_a_command_out_exactly_once(tmp_path):
    """separate connections and separate locks (as two ingest processes on one volume would have): only the database's own conditional UPDATE can decide"""
    path = str(tmp_path / "q.db")
    conns = []
    for i in range(6):
        c = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        c.execute("PRAGMA journal_mode=WAL")
        conns.append((c, threading.Lock()))
    conns[0][0].execute("CREATE TABLE agents(agent_id TEXT PRIMARY KEY, key_hash TEXT, kind TEXT, scope TEXT, hostname TEXT, token_id TEXT, created REAL, last_seen REAL, revoked INTEGER DEFAULT 0, version TEXT, runtime TEXT)")
    conns[0][0].execute("INSERT INTO agents(agent_id,key_hash,kind,scope,created) VALUES('ag-resp1','x','responder','a-host1',1.0)")
    Q.init_schema(conns[0][0])
    Q.enqueue(*conns[0], wire(), NOW)
    barrier, out = threading.Barrier(len(conns)), []

    def go(c):
        barrier.wait()
        out.append(len(Q.claim_for(*c, "ag-resp1", NOW + 1)))
    ts = [threading.Thread(target=go, args=(c,)) for c in conns]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(out) == [0] * 5 + [1]


def test_a_command_nobody_fetched_in_time_expires_and_is_never_handed_out(db):
    enq(db, wire())
    assert Q.claim_for(*db, "ag-resp1", NOW + 300 + 61) == []
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 400)["state"] == "expired"
    assert Q.claim_for(*db, "ag-resp1", NOW + 10) == [], "and stays expired"


def test_the_state_shown_follows_the_clock_before_anything_is_written(db):
    enq(db, wire())
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 10)["state"] == "queued"
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 361)["state"] == "expired"
    Q.claim_for(*db, "ag-resp1", NOW + 5)
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 5 + Q.DELIVERED_NO_RESULT_S)["state"] == "delivered"
    assert Q.lookup(*db, action_id="RA-0123456789", now=NOW + 6 + Q.DELIVERED_NO_RESULT_S)["state"] == "no_result"


def test_the_console_view_never_contains_the_command_itself(db):
    enq(db, wire())
    v = Q.lookup(*db, cmd_id="ab" * 16, now=NOW)
    assert "wire" not in v and SIG not in json.dumps(v) and Q.lookup(*db, action_id="RA-FFFFFFFFFF") is None


# ------------------------------------------------------------------ results
def test_the_responder_reports_once_and_only_for_its_own_delivered_command(db):
    enq(db, wire())
    assert err(Q.record_result, *db, "ag-resp1", "ab" * 16, "completed", now=NOW).code == "not_delivered"
    Q.claim_for(*db, "ag-resp1", NOW + 1)
    assert err(Q.record_result, *db, "ag-resp2", "ab" * 16, "completed").code == "not_found", "another responder learns nothing about it"
    assert Q.record_result(*db, "ag-resp1", "ab" * 16, "completed", detail="7 sections", now=NOW + 9) == {"state": "completed", "recorded": True}
    assert Q.record_result(*db, "ag-resp1", "ab" * 16, "completed", detail="7 sections") == {"state": "completed", "recorded": False}
    assert err(Q.record_result, *db, "ag-resp1", "ab" * 16, "failed").code == "already_reported"
    v = Q.lookup(*db, cmd_id="ab" * 16, now=NOW + 10)
    assert v["state"] == "completed" and v["detail"] == "7 sections" and v["finished_at"] == NOW + 9


def test_a_rejection_must_carry_a_documented_reason_and_the_text_is_cleaned(db):
    enq(db, wire())
    Q.claim_for(*db, "ag-resp1", NOW + 1)
    assert err(Q.record_result, *db, "ag-resp1", "ab" * 16, "rejected", "because").code == "bad_reason"
    assert err(Q.record_result, *db, "ag-resp1", "ab" * 16, "weird").code == "bad_status"
    assert err(Q.record_result, *db, "ag-resp1", "nothex", "completed").code == "bad_request"
    Q.record_result(*db, "ag-resp1", "ab" * 16, "rejected", "action_disabled", "line1\nline2\x00" + "x" * 900)
    v = Q.lookup(*db, cmd_id="ab" * 16)
    assert v["state"] == "rejected" and v["reason"] == "action_disabled" and "\n" not in v["detail"] and "\x00" not in v["detail"] and len(v["detail"]) == 500
    assert set(E.REASONS) <= set(Q.REJECT_REASONS), "every reason the verifier can give is one the queue accepts"


def test_a_completed_report_carries_no_reason(db):
    enq(db, wire())
    Q.claim_for(*db, "ag-resp1", NOW + 1)
    Q.record_result(*db, "ag-resp1", "ab" * 16, "completed", "action_disabled")
    assert Q.lookup(*db, cmd_id="ab" * 16)["reason"] == ""


# ------------------------------------------------------------------ the real ingest app
SIGNER = "s" * 40


def responder(client, host="a-host1", name="resp-host1"):
    t = client.post("/v1/admin/tokens", json={"kind": "responder", "scope": host, "ttl_hours": 1, "max_uses": 1}, headers=H)
    assert t.status_code == 200, t.text
    r = enroll(client, t.json()["token"], name)
    assert r.status_code == 200, r.text
    j = r.json()
    return j["agent_id"], {"Authorization": "Bearer %s.%s" % (j["agent_id"], j["api_key"])}


def test_a_responder_token_is_single_use_short_lived_and_bound_to_one_host(client):
    post = lambda **b: client.post("/v1/admin/tokens", json=dict({"kind": "responder", "ttl_hours": 1, "max_uses": 1}, **b), headers=H)   # noqa: E731
    assert post().status_code == 400 and post(scope="").status_code == 400 and post(scope="a b").status_code == 400
    assert post(scope="a-host1", max_uses=2).status_code == 400 and post(scope="a-host1", ttl_hours=25).status_code == 400
    assert post(scope="a-host1", max_uses="x").status_code == 400, "garbage is a 400, not a crash"
    ok = post(scope="a-host1")
    assert ok.status_code == 200
    assert enroll(client, ok.json()["token"]).status_code == 200 and enroll(client, ok.json()["token"]).status_code == 401


def test_a_responder_can_poll_but_a_plain_agent_cannot_and_nobody_without_a_credential(client):
    agent_token = make(client, max_uses=1)["token"]
    a = enroll(client, agent_token).json()
    assert client.get("/v1/responder/commands", headers={"Authorization": "Bearer %s.%s" % (a["agent_id"], a["api_key"])}).status_code == 403
    assert client.get("/v1/responder/commands").status_code == 401 and client.get("/v1/responder/commands", headers={"Authorization": "Bearer x.y"}).status_code == 401
    rid, rh = responder(client, "a-poll1")
    assert client.get("/v1/responder/commands", headers=rh).json() == {"commands": []}
    assert client.post("/v1/responder/results", json={"cmd_id": "ab" * 16, "status": "completed"}, headers={"Authorization": "Bearer %s.%s" % (a["agent_id"], a["api_key"])}).status_code == 403


def test_the_whole_server_side_path_queue_poll_result(client):
    rid, rh = responder(client, "a-path1")
    w = wire(cmd="01" * 16, action_id="RA-0000000011", agent=rid, asset="a-path1", issued=int(time.time()))
    assert client.post("/v1/admin/commands", json={"command": w}).status_code in (401, 403), "admin only"
    r = client.post("/v1/admin/commands", json={"command": w}, headers=H)
    assert r.status_code == 200 and r.json()["state"] == "queued"
    assert client.get("/v1/admin/commands?action_id=RA-0000000011", headers=H).json()["command"]["state"] == "queued"
    got = client.get("/v1/responder/commands", headers=rh).json()["commands"]
    assert [c["envelope"]["cmd_id"] for c in got] == ["01" * 16]
    time.sleep(0.01)
    assert client.get("/v1/responder/commands", headers=rh).json() == {"commands": []}
    assert client.post("/v1/responder/results", json={"cmd_id": "01" * 16, "status": "completed", "detail": "ok"}, headers=rh).json() == {"state": "completed", "recorded": True}
    assert client.get("/v1/admin/commands?action_id=RA-0000000011", headers=H).json()["command"]["state"] == "completed"
    assert any(c["cmd_id"] == "01" * 16 for c in client.get("/v1/admin/commands?asset=a-path1", headers=H).json()["commands"])


def test_a_responder_cannot_see_or_report_another_responders_command(client):
    r1, h1 = responder(client, "a-iso1")
    r2, h2 = responder(client, "a-iso2")
    client.post("/v1/admin/commands", json={"command": wire(cmd="02" * 16, action_id="RA-0000000012", agent=r1, asset="a-iso1", issued=int(time.time()))}, headers=H)
    assert client.get("/v1/responder/commands", headers=h2).json() == {"commands": []}
    client.get("/v1/responder/commands", headers=h1)
    assert client.post("/v1/responder/results", json={"cmd_id": "02" * 16, "status": "completed"}, headers=h2).status_code == 404


def test_queue_errors_use_the_documented_shape_and_a_revoked_responder_gets_nothing(client):
    rid, rh = responder(client, "a-rev1")
    r = client.post("/v1/admin/commands", json={"command": wire(agent="ag-nobody", issued=int(time.time()))}, headers=H)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "no_responder"
    assert client.post("/v1/admin/commands", json={}, headers=H).status_code == 400 and client.post("/v1/admin/commands", json=[1], headers=H).status_code == 400
    client.post("/v1/admin/agents/%s/revoke" % rid, headers=H)
    assert client.get("/v1/responder/commands", headers=rh).status_code == 401
    assert client.post("/v1/admin/commands", json={"command": wire(cmd="03" * 16, action_id="RA-0000000013", agent=rid, asset="a-rev1", issued=int(time.time()))}, headers=H).status_code == 409


def test_responders_poll_is_rate_limited(client, ingest, monkeypatch):
    """the clock is frozen inside the ingest module, so how long the requests take (a slow machine, a busy test run) cannot refill the bucket"""
    import types
    rid, rh = responder(client, "a-rate1")
    monkeypatch.setattr(ingest, "time", types.SimpleNamespace(time=lambda: 5000.0, sleep=time.sleep))
    codes = [client.get("/v1/responder/commands", headers=rh).status_code for _ in range(14)]
    assert codes == [200] * 10 + [429] * 4, codes
    monkeypatch.setattr(ingest, "time", types.SimpleNamespace(time=lambda: 5000.0 + 4, sleep=time.sleep))
    assert client.get("/v1/responder/commands", headers=rh).status_code == 200, "two seconds' worth of tokens came back after four"


def test_the_signer_token_opens_one_read_only_question_and_nothing_else(client, ingest):
    ingest.SIGNER_TOKEN = SIGNER
    rid, _ = responder(client, "a-sig1")
    sh = {"X-Admin-Token": SIGNER}
    assert client.get("/v1/admin/responders?asset=a-sig1", headers=sh).json() == {"agent_id": rid}
    assert client.get("/v1/admin/responders?asset=a-unknown", headers=sh).json() == {"agent_id": None}
    for path in ("/v1/admin/agents", "/v1/admin/tokens", "/v1/admin/commands", "/v1/admin/responders", "/v1/admin/deployments", "/v1/admin/stats"):
        assert client.get(path, headers=sh).status_code == 401, path
    assert client.post("/v1/admin/commands", json={"command": wire()}, headers=sh).status_code == 401
    assert client.post("/v1/admin/tokens", json={"kind": "agent"}, headers=sh).status_code == 401
    ingest.SIGNER_TOKEN = "short"
    assert client.get("/v1/admin/responders?asset=a-sig1", headers={"X-Admin-Token": "short"}).status_code == 401, "a short signer token is never accepted"
    ingest.SIGNER_TOKEN = ""
    assert client.get("/v1/admin/responders?asset=a-sig1", headers={"X-Admin-Token": ""}).status_code == 401
    listing = client.get("/v1/admin/responders", headers=H).json()["responders"]
    assert any(r["agent_id"] == rid and r["asset_id"] == "a-sig1" for r in listing)


def test_a_responder_may_not_send_other_events_and_the_paths_are_on_the_right_ports(ingest):
    ident = {"agent_id": "ag-r", "kind": "responder", "scope": "a-host1"}
    ev = {"family": "heartbeat", "asset": {"id": "a-host1"}, "agent": {"id": "ag-r"}, "timestamp": "2026-11-27T10:00:00.000Z"}
    assert "may only send" in ingest.enforce_identity(ev, ident, ingest.schema.utcnow())
    assert ingest.RESPONDER_FAMILIES == ("response.result",)
    assert "/v1/admin/commands".startswith("/v1/admin") and not "/v1/responder/commands".startswith("/v1/admin"), "commands are admin-port only; the responder's paths are on the agent port"


# ------------------------------------------------------------------ with a real signature
def test_a_command_from_the_real_signer_survives_the_queue_and_is_accepted_by_the_hosts_verifier(client, tmp_path):
    pytest.importorskip("cryptography")
    sys.path.insert(0, os.path.join(BACKEND, "services", "signer"))
    import signer_core as S
    signer, ledger = S.Signer(os.urandom(32)), S.Ledger(str(tmp_path / "l.db"))
    rid, rh = responder(client, "a-real1")
    now = int(time.time())
    rows = {"RA-00000000EE": {"action_id": "RA-00000000EE", "action": "collect_triage", "target": "a-real1", "asset_id": "a-real1", "status": "approved", "requested_by": "alice", "decided_by": "bob",
                              "updated_epoch": now - 5}}
    cmd = S.authorize_and_sign({"action_id": "RA-00000000EE", "dispatcher": "carol"}, rows.get, lambda a: rid, ledger, signer, now=now)
    assert client.post("/v1/admin/commands", json={"command": cmd}, headers=H).status_code == 200
    got = client.get("/v1/responder/commands", headers=rh).json()["commands"][0]
    assert got == cmd, "the queue returns exactly what it was given"

    class Seen(object):
        ids = set()

        def claim(self, c, n):
            if c in self.ids:
                return False
            self.ids.add(c)
            return True
    v = E.verify_command(got, {signer.key_id: signer.public}, rid, now + 1, ("collect_triage",), Seen())
    assert v.ok, v
    tampered = json.loads(json.dumps(got))
    tampered["envelope"]["dispatched_by"] = "mallory"
    assert E.verify_command(tampered, {signer.key_id: signer.public}, rid, now + 1, ("collect_triage",), Seen()).reason == "bad_signature"
