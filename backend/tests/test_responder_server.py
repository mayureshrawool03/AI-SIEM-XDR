"""Phase 3e-3, the server's side of the responder: that every event family has a route through the system (the guard that was missing when `process` events could not pass ingest), that the real
ingest app takes a responder's triage events only for a command handed to THAT responder, and that the processor stores them without touching the host's asset record."""
import base64
import json
import os
import re
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.abspath(os.path.join(HERE, ".."))
ROOT = os.path.abspath(os.path.join(BACKEND, ".."))
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
sys.path.insert(0, HERE)
from siemcommon import cmdenv as E, config  # noqa: E402
from test_enrollment_tokens import ingest, client, make, enroll, H, ADMIN  # noqa: E402,F401
from test_process_telemetry import handle, processor, rows  # noqa: E402,F401
from test_responder import built, host, lib, HAVE_LIB, cfgfile, w, proc  # noqa: E402,F401
if HAVE_LIB:
    sys.path.insert(0, os.path.join(BACKEND, "services", "signer"))
    import signer_core as S


# ------------------------------------------------------------------ every family has a route
SCHEMA = json.load(open(os.path.join(BACKEND, "schemas", "event.v1.json")))
FAMILIES = SCHEMA["properties"]["family"]["enum"]


def test_every_schema_family_has_a_kafka_topic_that_is_consumed_created_and_a_processor_handler():
    assert set(config.FAMILY_TOPIC) == set(FAMILIES), set(config.FAMILY_TOPIC) ^ set(FAMILIES)
    assert set(config.FAMILY_TOPIC.values()) <= set(config.RAW_TOPICS), "a topic nobody consumes is a black hole"
    script = open(os.path.join(ROOT, "scripts", "kafka-topics.sh")).read()
    created = set(re.findall(r"siem-raw-\$t", script)) and set(re.search(r"for t in ([a-z0-9 ]+); do mk \"siem-raw-\$t\"", script).group(1).split())
    assert {t.replace("siem-raw-", "") for t in config.RAW_TOPICS} <= created, "scripts/kafka-topics.sh must create every raw topic: " + str(created)
    src = open(os.path.join(BACKEND, "services", "processor", "main.py")).read()
    for fam in FAMILIES:
        assert "def h_%s(" % fam.replace(".", "_") in src, "no processor handler for " + fam


def test_every_family_that_can_reach_the_schema_has_a_payload_definition():
    refs = {c["if"]["properties"]["family"]["const"] for c in SCHEMA["allOf"] if "if" in c}
    assert {"process", "network.connection", "response.result"} <= refs
    for c in SCHEMA["allOf"]:
        ref = c.get("then", {}).get("properties", {}).get("payload", {}).get("$ref", "")
        assert not ref or ref.split("/")[-1] in SCHEMA["definitions"], "a family points at a definition that does not exist: " + ref
    assert "response_result" in SCHEMA["definitions"] and "responder" in SCHEMA["properties"]["agent"]["properties"]["type"]["enum"]


@pytest.fixture
def publishes(ingest, monkeypatch):
    got = []
    monkeypatch.setattr(ingest.schema, "SCHEMA_DIR", os.path.join(BACKEND, "schemas"))           # another test may have imported the schema module before the app's directory was set
    monkeypatch.setattr(ingest.schema, "_validator", None)

    def fake(batch, budget=None):
        got.extend(batch)
        return [True] * len(batch)
    monkeypatch.setattr(ingest, "publish", fake)
    return got


def agent_event(agent_id, family, payload, event_id):
    return {"schema_version": "1.0", "event_id": event_id, "family": family, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "agent": {"id": agent_id, "version": "1.6.0", "type": "agent"},
            "asset": {"id": agent_id, "hostname": "h", "kind": "host"}, "provenance": {"collector": "t"}, "payload": payload}


def test_process_and_connection_events_pass_the_real_ingest_to_the_endpoint_topic(client, ingest, publishes):
    """the route that 3a/3b never exercised: agent -> ingest -> topic. Before the fix this was a KeyError (HTTP 500) for every process event."""
    t = make(client, max_uses=1)["token"]
    a = enroll(client, t).json()
    hdr = {"Authorization": "Bearer %s.%s" % (a["agent_id"], a["api_key"])}
    evs = [agent_event(a["agent_id"], "process", {"action": "start", "pid": 10, "name": "curl", "cmdline": "curl x"}, "ev-wiring-proc-1"),
           agent_event(a["agent_id"], "network.connection", {"direction": "outbound", "dst_ip": "198.51.100.4", "dst_port": 80}, "ev-wiring-net-1")]
    r = client.post("/v1/events", json={"events": evs}, headers=hdr)
    assert r.status_code == 202 and r.json()["accepted"] == 2 and r.json()["rejected"] == [], r.text
    assert [b[0] for b in publishes] == ["siem-raw-endpoint", "siem-raw-endpoint"]


# ------------------------------------------------------------------ the real ingest, a responder and a command
class Via(object):
    """the responder's transport, wired straight into the real ingest app"""

    def __init__(self, client, cred):
        self.c, self.h = client, {"Authorization": "Bearer " + cred}

    def get(self, path):
        r = self.c.get(path, headers=self.h)
        return r.status_code, r.json()

    def post(self, path, body, auth=True):
        r = self.c.post(path, json=body, headers=self.h)
        return r.status_code, (r.json() if r.content else {})


def enrol_responder(client, asset):
    t = client.post("/v1/admin/tokens", json={"kind": "responder", "scope": asset, "ttl_hours": 1, "max_uses": 1}, headers=H).json()["token"]
    e = enroll(client, t, "resp-" + asset).json()
    return e["agent_id"], "%s.%s" % (e["agent_id"], e["api_key"])


@pytest.fixture
def stack(client, ingest, built, host, tmp_path, publishes):
    if not HAVE_LIB:
        pytest.skip("needs the cryptography package")
    asset = "a-srv%d" % int(time.time() * 1000 % 100000)
    rid, cred = enrol_responder(client, asset)
    signer = S.Signer(os.urandom(32))
    cfg = built.load_config(cfgfile(tmp_path, server="http://127.0.0.1:1", allow_insecure_http=True, state_dir=str(tmp_path / "state"), enabled_actions=["collect_triage"],
                                    pinned_keys=[{"key_id": signer.key_id, "public_b64": base64.b64encode(signer.public).decode()}]))

    class St(object):
        pass
    o = St()
    o.asset, o.rid, o.cred, o.signer, o.client, o.cfg, o.built, o.host, o.published = asset, rid, cred, signer, client, cfg, built, host, publishes
    n = [int(time.time()) % 100000]

    def command(sections=("processes", "sockets", "accounts"), asset_id=None, rid_=None):
        n[0] += 1
        aid = "RA-%010X" % (0xB00000 + n[0])
        row = {aid: {"action_id": aid, "action": "collect_triage", "target": asset_id or asset, "asset_id": asset_id or asset, "status": "approved", "requested_by": "alice", "decided_by": "bob", "updated_epoch": int(time.time()) - 5}}
        cmd = S.authorize_and_sign({"action_id": aid, "dispatcher": "carol", "params": {"sections": list(sections)}}, row.get, lambda a: rid_ or rid, S.Ledger(":memory:"), signer)
        r = client.post("/v1/admin/commands", json={"command": cmd}, headers=H)
        assert r.status_code == 200, r.text
        return cmd
    o.command = command
    o.responder = lambda: built.Responder(cfg, {"agent_id": rid, "api_key": "x"}, Via(client, cred), host=host, platform_ok=True)
    return o


def state_of(stack, cmd):
    return stack.client.get("/v1/admin/commands?cmd_id=" + cmd["envelope"]["cmd_id"], headers=H).json()["command"]


def test_a_command_travels_queue_to_responder_to_events_to_result_through_the_real_ingest(stack):
    cmd = stack.command()
    assert state_of(stack, cmd)["state"] == "queued"
    assert stack.responder().poll_once() == "completed"
    st = state_of(stack, cmd)
    assert st["state"] == "completed" and "3 section(s)" in st["detail"]
    events = [json.loads(v) for t, k, v in stack.published if json.loads(v)["family"] == "response.result"]
    assert [e["payload"]["section"] for e in events] == ["processes", "sockets", "accounts"]
    assert all(t == "siem-raw-endpoint" for t, k, v in stack.published) and all(k == stack.asset for t, k, v in stack.published), "keyed by the host, so one host's results stay in order"
    assert all(e["provenance"]["authenticated_as"] == stack.rid for e in events), "ingest stamps WHO sent it"


def test_a_second_responder_run_of_the_same_command_does_nothing(stack):
    cmd = stack.command(("tmp",))
    r = stack.responder()
    assert r.poll_once() == "completed"
    assert r.poll_once() == "idle", "a command is handed out once"
    before = len(stack.published)
    assert stack.responder().handle(cmd) == "rejected:replay" and len(stack.published) == before


def event_for(stack, cmd, **over):
    p = {"cmd_id": cmd["envelope"]["cmd_id"], "action_id": cmd["envelope"]["action_id"], "action": "collect_triage", "section": "tmp", "chunk": 1, "chunks": 1, "rows": []}
    ev = {"schema_version": "1.0", "event_id": "resp-test-%d" % time.time_ns(), "family": "response.result", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
          "agent": {"id": stack.rid, "version": "0.1.0", "type": "responder"}, "asset": {"id": stack.asset, "hostname": "h", "kind": "host"}, "provenance": {"collector": "kavach-responder"}, "payload": p}
    for k, v in over.items():
        if k == "payload":
            p.update(v)
        else:
            ev[k] = v
    return ev


def send(stack, ev, cred=None):
    return stack.client.post("/v1/events", json={"events": [ev]}, headers={"Authorization": "Bearer " + (cred or stack.cred)})


def test_results_are_accepted_only_for_a_command_that_was_handed_to_this_responder_and_not_finished(stack):
    cmd = stack.command(("tmp",))
    r = send(stack, event_for(stack, cmd))
    assert r.json()["accepted"] == 0 and "no delivered command" in r.json()["rejected"][0]["error"], "still queued: not delivered yet"
    stack.client.get("/v1/responder/commands", headers={"Authorization": "Bearer " + stack.cred})
    assert send(stack, event_for(stack, cmd)).json()["accepted"] == 1
    assert send(stack, event_for(stack, cmd, payload={"action_id": "RA-FFFFFFFFFF"})).json()["accepted"] == 0, "the action id must match the command"
    assert send(stack, event_for(stack, cmd, payload={"cmd_id": "f" * 32})).json()["accepted"] == 0, "an invented command id"
    stack.client.post("/v1/responder/results", json={"cmd_id": cmd["envelope"]["cmd_id"], "status": "completed"}, headers={"Authorization": "Bearer " + stack.cred})
    assert send(stack, event_for(stack, cmd)).json()["accepted"] == 0, "after the verdict nothing more is accepted for it"


def test_a_responder_cannot_send_for_another_host_another_identity_or_another_family(stack, client):
    cmd = stack.command(("tmp",))
    client.get("/v1/responder/commands", headers={"Authorization": "Bearer " + stack.cred})
    assert send(stack, event_for(stack, cmd, asset={"id": "a-other-host", "hostname": "h", "kind": "host"})).json()["accepted"] == 0
    assert send(stack, event_for(stack, cmd, agent={"id": "ag-someone-else", "version": "1", "type": "responder"})).json()["accepted"] == 0
    hb = event_for(stack, cmd)
    hb["family"], hb["payload"] = "heartbeat", {"uptime_s": 1}
    assert send(stack, hb).json()["accepted"] == 0
    proc_ev = event_for(stack, cmd)
    proc_ev["family"], proc_ev["payload"] = "process", {"action": "start", "pid": 1}
    assert send(stack, proc_ev).json()["accepted"] == 0, "a responder cannot fake process telemetry"
    assert [t for t, k, v in stack.published if t != "siem-dlq"] == [] and any(t == "siem-dlq" for t, k, v in stack.published), "none of those reached a raw topic; each went to the dead-letter topic"


def test_another_responders_command_cannot_be_answered(stack, client):
    other_rid, other_cred = enrol_responder(client, stack.asset + "x")
    cmd = stack.command(("tmp",))
    client.get("/v1/responder/commands", headers={"Authorization": "Bearer " + stack.cred})
    ev = event_for(stack, cmd, agent={"id": other_rid, "version": "1", "type": "responder"}, asset={"id": stack.asset + "x", "hostname": "h", "kind": "host"})
    assert send(stack, ev, other_cred).json()["accepted"] == 0


def test_a_plain_agent_cannot_send_response_results_and_cannot_mark_a_command_done(stack, client):
    cmd = stack.command(("tmp",))
    client.get("/v1/responder/commands", headers={"Authorization": "Bearer " + stack.cred})              # delivered to the responder
    t = make(client, max_uses=1)["token"]
    a = enroll(client, t).json()
    ev = event_for(stack, cmd, agent={"id": a["agent_id"], "version": "1", "type": "agent"}, asset={"id": a["agent_id"], "hostname": "h", "kind": "host"})
    r = send(stack, ev, "%s.%s" % (a["agent_id"], a["api_key"]))
    assert r.json()["accepted"] == 0 and "only from a responder" in r.json()["rejected"][0]["error"]
    assert [t for t, k, v in stack.published if t != "siem-dlq"] == [] and state_of(stack, cmd)["state"] == "delivered"


# ------------------------------------------------------------------ the processor
def result_event(rows_, section="processes", chunk=1, chunks=1, **p):
    pay = {"cmd_id": "ab" * 16, "action_id": "RA-0123456789", "action": "collect_triage", "section": section, "chunk": chunk, "chunks": chunks, "rows": rows_, "total_rows": len(rows_)}
    pay.update(p)
    return {"schema_version": "1.0", "event_id": "resp-%s-%s-%d" % ("ab" * 16, section, chunk), "family": "response.result", "timestamp": "2026-11-27T10:00:00Z",
            "agent": {"id": "ag-resp-9", "version": "0.1.0", "type": "responder"}, "asset": {"id": "a-host9", "hostname": "web-9", "kind": "host"}, "provenance": {"collector": "kavach-responder"}, "payload": pay}


def test_the_processor_stores_a_triage_chunk_as_one_event_row_and_never_touches_the_hosts_asset_record(processor):
    p = processor.Processor()
    p.assets["a-host9"] = {"hostname": "web-9", "kind": "host", "agent_id": "ag-host9", "agent_version": "1.6.0"}
    _, out = handle(processor, result_event([{"pid": 1, "name": "init", "cmdline": "/sbin/init"}]), p)
    assert [tab for _, tab, _ in out] == ["events"]
    (e,) = rows(out, "events")
    assert e["family"] == "response.result" and e["asset_id"] == "a-host9" and e["severity"] == 0 and e["rule_id"] == ""
    assert e["message"] == "response collect_triage: processes (part 1 of 1, 1 rows) for action RA-0123456789"
    assert json.loads(e["data"])["rows"] == [{"pid": 1, "name": "init", "cmdline": "/sbin/init"}]
    assert not rows(out, "assets") and p.assets["a-host9"]["agent_id"] == "ag-host9", "the responder is a second identity ON the host: it must not overwrite the host's own agent record"


def test_secrets_in_triage_rows_are_removed_again_on_the_server(processor):
    _, out = handle(processor, result_event([{"cmdline": "mysql -u root -pHunter2 shop", "command": "curl -u admin:s3cretPW http://x", "password": "abc", "note": "token=abcdef0123456789abcdef"}], section="scheduled"))
    blob = json.dumps(rows(out, "events"))
    for secret in ("Hunter2", "s3cretPW", "abcdef0123456789abcdef"):
        assert secret not in blob, secret
    assert json.loads(rows(out, "events")[0]["data"])["rows"][0]["cmdline"] == "mysql -u root -p[REDACTED] shop"


def test_an_oversized_chunk_is_shortened_by_whole_rows_and_stays_valid_json_with_the_loss_stated(processor):
    big = [{"i": i, "text": "z" * 200} for i in range(100)]
    _, out = handle(processor, result_event(big))
    d = rows(out, "events")[0]["data"]
    j = json.loads(d)
    assert len(d) <= 8000 and j["truncated"] is True and j["dropped_rows"] == 100 - len(j["rows"]) and 0 < len(j["rows"]) < 100
    assert all(r == {"i": r["i"], "text": "z" * 200} for r in j["rows"]), "never a row cut in half"
    small = rows(handle(processor, result_event([{"i": 1}]))[1], "events")[0]["data"]
    assert "dropped_rows" not in small


def test_the_schema_refuses_malformed_triage_events(processor):
    from siemcommon import schema
    good = result_event([{"a": 1}])
    assert schema.validate(json.loads(json.dumps(good)))[1] is None
    for mut in (lambda e: e["payload"].update(cmd_id="XYZ"), lambda e: e["payload"].update(section="shadow"), lambda e: e["payload"].update(action="wipe"), lambda e: e["payload"].update(rows=[{"a": [1]}]),
                lambda e: e["payload"].update(rows=[{"a": {"b": 1}}]), lambda e: e["payload"].update(rows=[{"k%d" % i: 1 for i in range(25)}]), lambda e: e["payload"].update(rows=[{"a": 1}] * 201),
                lambda e: e["payload"].update(rows=[{"a": "x" * 1025}]), lambda e: e["payload"].pop("rows"), lambda e: e["payload"].update(chunk=0), lambda e: e["agent"].update(type="root")):
        e = json.loads(json.dumps(good))
        mut(e)
        assert schema.validate(e)[1] is not None
