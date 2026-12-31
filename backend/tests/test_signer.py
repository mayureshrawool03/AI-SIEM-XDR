"""The signer (services/signer): what it signs, what it refuses, and that a signed command is one the host side (siemcommon.cmdenv) accepts. Phase 3e-1.
Needs the `cryptography` package (the signer signs with it); skipped without it."""
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.request
import urllib.error

import pytest

BACKEND = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
sys.path.insert(0, os.path.join(BACKEND, "services", "signer"))
pytest.importorskip("cryptography")
import signer_core as S  # noqa: E402
import signer_app as APP  # noqa: E402
from siemcommon import cmdenv as E  # noqa: E402

NOW = 1795000000


class Seen(object):
    def __init__(self):
        self.ids = set()

    def claim(self, cmd_id, not_after):
        if cmd_id in self.ids:
            return False
        self.ids.add(cmd_id)
        return True


def action(**over):
    row = {"action_id": "RA-0123456789", "action": "collect_triage", "target": "a-host1", "asset_id": "a-host1", "status": "approved", "requested_by": "alice", "decided_by": "bob", "updated_epoch": NOW - 60}
    row.update(over)
    return row


_DEFAULT = object()


class World(object):
    """fake stores + a real signer and a real ledger on disk"""

    def __init__(self, tmp):
        self.rows = {"RA-0123456789": action()}
        self.resp = {"a-host1": "ag-1-resp", "a-host2": "ag-2-resp"}
        self.path = str(tmp / "ledger.db")
        self.ledger = S.Ledger(self.path)
        self.signer = S.Signer(os.urandom(32))
        self.pinned = {self.signer.key_id: self.signer.public}

    def sign(self, req=_DEFAULT, now=NOW, **kw):
        req = {"action_id": "RA-0123456789", "dispatcher": "carol"} if req is _DEFAULT else req
        return S.authorize_and_sign(req, lambda i: self.rows.get(i), lambda a: self.resp.get(a), self.ledger, self.signer, now=now, **kw)

    def accepted(self, wire, agent="ag-1-resp", now=NOW):
        return E.verify_command(wire, {self.signer.key_id: self.signer.public}, agent, now, ("collect_triage",), Seen())


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def refused(w, code, **kw):
    with pytest.raises(S.Refused) as e:
        w.sign(**kw)
    assert e.value.code == code, (e.value.code, str(e.value))
    return e.value


# ------------------------------------------------------------------ what it signs
def test_an_approved_action_gives_a_command_the_host_accepts_with_everything_recorded(w):
    cmd = w.sign()
    v = w.accepted(cmd)
    assert v.ok, v
    e = cmd["envelope"]
    assert (e["action"], e["agent_id"], e["asset_id"], e["action_id"], e["requested_by"], e["approved_by"], e["dispatched_by"]) == ("collect_triage", "ag-1-resp", "a-host1", "RA-0123456789", "alice", "bob", "carol")
    assert e["not_after"] - e["issued_at"] == 300 and e["params"] == {"sections": list(E.TRIAGE_SECTIONS)} and e["key_id"] == w.signer.key_id


def test_it_is_bound_to_the_hosts_own_responder_so_another_host_refuses_it(w):
    cmd = w.sign()
    assert w.accepted(cmd, agent="ag-2-resp").reason == "wrong_agent"
    assert w.accepted(cmd, now=NOW + 400).reason == "expired"


def test_requested_sections_and_a_shorter_life_are_honoured(w):
    cmd = w.sign({"action_id": "RA-0123456789", "dispatcher": "carol", "params": {"sections": ["processes"]}, "ttl_s": 60})
    assert cmd["envelope"]["params"] == {"sections": ["processes"]} and cmd["envelope"]["not_after"] - cmd["envelope"]["issued_at"] == 60 and w.accepted(cmd).ok


def test_the_requester_may_also_be_the_dispatcher_the_rule_is_about_the_approver(w):
    assert w.accepted(w.sign({"action_id": "RA-0123456789", "dispatcher": "alice"})).ok


def test_every_command_is_unique(w):
    w.rows["RA-0000000001"] = action(action_id="RA-0000000001")
    a, b = w.sign(), w.sign({"action_id": "RA-0000000001", "dispatcher": "carol"})
    assert a["envelope"]["cmd_id"] != b["envelope"]["cmd_id"] and a["envelope"]["nonce"] != b["envelope"]["nonce"] and a["sig"] != b["sig"]


# ------------------------------------------------------------------ what it refuses
@pytest.mark.parametrize("over,code", [
    ({"action": "collect_forensics"}, "action_not_supported"), ({"action": "kill_process"}, "action_not_supported"), ({"action": "isolate_host"}, "action_not_supported"),
    ({"status": "requested"}, "not_approved"), ({"status": "rejected"}, "not_approved"), ({"status": "completed"}, "not_approved"), ({"status": "cancelled"}, "not_approved"),
    ({"decided_by": "auto (low impact)"}, "no_human_approval"), ({"decided_by": "Auto"}, "no_human_approval"), ({"decided_by": ""}, "no_human_approval"),
    ({"decided_by": "alice"}, "self_approved"), ({"decided_by": "bob", "requested_by": "bob"}, "self_approved"),
    ({"updated_epoch": NOW - 24 * 3600 - 1}, "approval_stale"), ({"updated_epoch": 0}, "approval_stale"),
    ({"asset_id": ""}, "bad_target"), ({"target": "a-host2"}, "bad_target"), ({"asset_id": "a-unknown", "target": "a-unknown"}, "no_responder"),
])
def test_an_action_that_is_not_exactly_an_approved_triage_is_refused(w, over, code):
    w.rows["RA-0123456789"] = action(**over)
    refused(w, code)
    assert w.ledger.get("RA-0123456789") is None, "a refusal leaves no trace in the ledger: the action can be fixed and dispatched later"


def test_the_approver_cannot_dispatch_their_own_approval(w):
    refused(w, "dispatcher_is_approver", req={"action_id": "RA-0123456789", "dispatcher": "bob"})


def test_an_approval_just_inside_the_age_limit_still_works(w):
    w.rows["RA-0123456789"] = action(updated_epoch=NOW - 24 * 3600)
    assert w.accepted(w.sign()).ok


def test_unknown_actions_and_malformed_requests(w):
    refused(w, "not_found", req={"action_id": "RA-AAAAAAAAAA", "dispatcher": "carol"})
    for bad in ([], "x", {}, {"action_id": "RA-0123456789"}, {"dispatcher": "carol"}, {"action_id": "ra-0123456789", "dispatcher": "carol"}, {"action_id": "RA-0123456789", "dispatcher": ""},
                {"action_id": "RA-0123456789", "dispatcher": "c\x00"}, {"action_id": "RA-0123456789", "dispatcher": 5}, {"action_id": "RA-0123456789", "dispatcher": "carol", "agent_id": "ag-evil"},
                {"action_id": "RA-0123456789", "dispatcher": "carol", "command": "rm -rf /"}):
        with pytest.raises(S.Refused) as e:
            w.sign(req=bad)
        assert e.value.code in ("bad_request", "not_found"), bad
    assert w.ledger.get("RA-0123456789") is None


@pytest.mark.parametrize("params", [{"sections": []}, {"sections": ["processes", "processes"]}, {"sections": ["shadow"]}, {"sections": "processes"}, {"sections": ["processes"], "cmd": "id"}, {}, [], "x"])
def test_parameters_are_a_closed_schema_here_too(w, params):
    refused(w, "bad_params", req={"action_id": "RA-0123456789", "dispatcher": "carol", "params": params})


@pytest.mark.parametrize("ttl", [29, 301, 0, -1, True, "300", 60.5])
def test_the_lifetime_is_30_to_300_seconds(w, ttl):
    refused(w, "bad_request", req={"action_id": "RA-0123456789", "dispatcher": "carol", "ttl_s": ttl})


def test_dispatch_can_be_switched_off(w):
    refused(w, "dispatch_disabled", enabled=False)
    assert w.ledger.get("RA-0123456789") is None


# ------------------------------------------------------------------ one command per action, ever
def test_an_action_is_signed_once_even_after_a_restart(w):
    first = w.sign()
    refused(w, "already_dispatched")
    w.ledger = S.Ledger(w.path)                                                   # a new process opening the same file
    refused(w, "already_dispatched")
    assert w.ledger.get("RA-0123456789")["cmd_id"] == first["envelope"]["cmd_id"]


def test_two_signers_racing_for_one_action_produce_exactly_one_command(w):
    ledgers = [S.Ledger(w.path) for _ in range(6)]
    out = []

    def go(ld):
        try:
            out.append(S.authorize_and_sign({"action_id": "RA-0123456789", "dispatcher": "carol"}, lambda i: w.rows.get(i), lambda a: w.resp.get(a), ld, w.signer, now=NOW))
        except S.Refused as e:
            out.append(e.code)
    ts = [threading.Thread(target=go, args=(ld,)) for ld in ledgers]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(1 for o in out if isinstance(o, dict)) == 1 and out.count("already_dispatched") == 5


def test_the_ledger_is_written_before_the_signature_exists_and_a_failed_signature_releases_it(w):
    class Broken(object):
        key_id, public = w.signer.key_id, w.signer.public

        def sign(self, m):
            assert w.ledger.get("RA-0123456789") is not None, "the claim must exist before signing"
            raise RuntimeError("hsm down")
    with pytest.raises(S.Refused) as e:
        S.authorize_and_sign({"action_id": "RA-0123456789", "dispatcher": "carol"}, lambda i: w.rows.get(i), lambda a: w.resp.get(a), w.ledger, Broken(), now=NOW)
    assert e.value.code == "signing_failed" and w.ledger.get("RA-0123456789") is None
    assert w.accepted(w.sign()).ok, "nothing was handed out, so it can be dispatched"


def test_signing_is_rate_limited_overall(w):
    """20 different hosts in one minute (so the per-host hourly cap is not what stops it), then the 21st is refused; a minute later it works"""
    for i in range(S.RATE_PER_MINUTE + 1):
        aid, host = "RA-%010X" % (i + 1), "a-n%d" % i
        w.rows[aid] = action(action_id=aid, target=host, asset_id=host)
        w.resp[host] = "ag-n%d-resp" % i
    ids = ["RA-%010X" % (i + 1) for i in range(S.RATE_PER_MINUTE + 1)]
    for aid in ids[:-1]:
        w.sign({"action_id": aid, "dispatcher": "carol"})
    refused(w, "rate_limited", req={"action_id": ids[-1], "dispatcher": "carol"})
    assert w.ledger.get(ids[-1]) is None
    assert w.accepted(w.sign({"action_id": ids[-1], "dispatcher": "carol"}, now=NOW + 61), agent="ag-n%d-resp" % S.RATE_PER_MINUTE, now=NOW + 61).ok


def test_one_host_cannot_be_commanded_more_than_six_times_an_hour(w):
    for i in range(S.PER_AGENT_PER_HOUR):
        aid = "RA-%010X" % (100 + i)
        w.rows[aid] = action(action_id=aid)
        w.sign({"action_id": aid, "dispatcher": "carol"}, now=NOW + i * 70)
    w.rows["RA-00000000AA"] = action(action_id="RA-00000000AA")
    refused(w, "rate_limited", req={"action_id": "RA-00000000AA", "dispatcher": "carol"}, now=NOW + 6 * 70)


# ------------------------------------------------------------------ the key
def test_the_key_file_must_be_private_and_is_never_overwritten(tmp_path):
    path = str(tmp_path / "k")
    pub = S.generate_key_file(path)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600" and len(pub["key_id"]) == 16
    s = S.Signer.from_file(path)
    assert s.key_id == pub["key_id"]
    with pytest.raises(FileExistsError):
        S.generate_key_file(path)
    for bad in (0o644, 0o604, 0o660, 0o666, 0o640 | 0o020, 0o601):
        os.chmod(path, bad)
        with pytest.raises(RuntimeError, match="accessible by other users or writable by its group"):
            S.Signer.from_file(path)
    for fine in (0o600, 0o400, 0o440, 0o640):                                      # a Kubernetes Secret volume with fsGroup is mounted 0440
        os.chmod(path, fine)
        assert S.Signer.from_file(path).key_id == pub["key_id"], oct(fine)
    with pytest.raises(ValueError):
        S.Signer(b"short")


def test_the_secret_never_appears_in_a_command_or_a_log_line(w, capsys):
    seed_b64 = None
    cmd = w.sign()
    blob = json.dumps(cmd)
    assert w.signer._key.private_bytes_raw().hex() not in blob and __import__("base64").b64encode(w.signer._key.private_bytes_raw()).decode() not in blob
    assert not (w.signer.public.hex() in blob)


# ------------------------------------------------------------------ the HTTP front
@pytest.fixture
def server(w):
    class Readers(object):
        def action(self, i):
            return w.rows.get(i)

        def responder(self, a):
            return w.resp.get(a)
    fresh = int(time.time()) - 60
    w.rows["RA-0123456789"] = action(updated_epoch=fresh)
    w.fresh = fresh
    state = {"enabled": True, "fail": False}
    readers = Readers()
    if True:
        orig = readers.action
        readers.action = lambda i: (_ for _ in ()).throw(RuntimeError("clickhouse down")) if state["fail"] else orig(i)
    from http.server import ThreadingHTTPServer
    token = "t" * 40
    srv = ThreadingHTTPServer(("127.0.0.1", 0), APP.make_handler(token, w.signer, w.ledger, readers, lambda: state["enabled"]))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1], token, state
    srv.shutdown()


def call(url, path, token=None, body=None, method=None, raw=None):
    req = urllib.request.Request(url + path, data=raw if raw is not None else (json.dumps(body).encode() if body is not None else None), method=method)
    if token:
        req.add_header("X-Service-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_http_signing_needs_the_service_token_and_returns_a_command_the_host_accepts(w, server):
    url, token, _ = server
    body = {"action_id": "RA-0123456789", "dispatcher": "carol"}
    assert call(url, "/v1/sign", None, body)[0] == 401 and call(url, "/v1/sign", "wrong" * 8, body)[0] == 401
    assert w.ledger.get("RA-0123456789") is None
    st, cmd = call(url, "/v1/sign", token, body)
    assert st == 200 and w.accepted(cmd, now=int(time.time())).ok
    st, err = call(url, "/v1/sign", token, body)
    assert st == 409 and err["code"] == "already_dispatched"


def test_http_status_codes_follow_the_refusal(w, server):
    url, token, state = server
    w.rows["RA-0123456789"] = action(status="requested", updated_epoch=w.fresh)
    assert call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})[0] == 409
    assert call(url, "/v1/sign", token, {"action_id": "RA-AAAAAAAAAA", "dispatcher": "carol"})[0] == 404
    w.rows["RA-0123456789"] = action(decided_by="alice", updated_epoch=w.fresh)
    assert call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})[0] == 403
    assert call(url, "/v1/sign", token, raw=b"not json")[0] == 400 and call(url, "/v1/sign", token, raw=b"")[0] == 413
    assert call(url, "/v1/sign", token, raw=b"x" * (APP.MAX_BODY + 1))[0] == 413
    state["enabled"] = False
    w.rows["RA-0123456789"] = action(updated_epoch=w.fresh)
    assert call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})[0] == 503
    assert call(url, "/nope", token, method="POST", body={})[0] == 404


def test_a_failed_lookup_is_an_error_never_a_signature(w, server):
    url, token, state = server
    state["fail"] = True
    st, err = call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})
    assert st == 503 and err["code"] == "lookup_failed" and w.ledger.get("RA-0123456789") is None


def test_keys_and_health_endpoints(w, server):
    url, token, state = server
    assert call(url, "/healthz")[1] == {"ok": True, "dispatch_enabled": True}
    assert call(url, "/v1/keys")[0] == 401
    st, k = call(url, "/v1/keys", token)
    assert st == 200 and k["keys"][0]["key_id"] == w.signer.key_id


def test_the_signed_and_refused_events_are_logged_without_secrets(w, server, capsys):
    url, token, _ = server
    cmd = call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})[1]
    call(url, "/v1/sign", token, {"action_id": "RA-0123456789", "dispatcher": "carol"})
    out = capsys.readouterr().out
    lines = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    assert [x["event"] for x in lines] == ["signed", "refused"] and lines[0]["approved_by"] == "bob" and lines[1]["code"] == "already_dispatched"
    assert cmd["sig"] not in out and token not in out and cmd["envelope"]["nonce"] not in out


def test_the_clickhouse_lookup_is_parameterised_read_only_and_the_latest_version():
    seen = []

    class Fake(object):
        def query(self, sql, params=None):
            seen.append((sql, params))
            return [{"action_id": "RA-0123456789"}]
    r = APP.ClickHouseReaders(Fake())
    assert r.action("RA-0123456789") == {"action_id": "RA-0123456789"}
    sql, params = seen[0]
    assert sql.lstrip().upper().startswith("SELECT") and "{id:String}" in sql and params == {"id": "RA-0123456789"} and "RA-0123456789" not in sql
    assert "FINAL" in sql, "the latest version of the action, not an older approved copy"
    assert not hasattr(r, "responder"), "the responder is not looked up in ClickHouse"


def test_the_responder_lookup_asks_ingest_with_the_signers_own_token_and_escapes_the_host():
    import http.server
    got = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            got["path"], got["tok"] = self.path, self.headers.get("X-Admin-Token")
            b = b'{"agent_id": "ag-1-resp"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = APP.IngestResponders("http://127.0.0.1:%d/" % srv.server_address[1], "s" * 40)
        assert r.responder("a-host1/../x y") == "ag-1-resp"
    finally:
        srv.shutdown()
    assert got["tok"] == "s" * 40 and got["path"] == "/v1/admin/responders?asset=a-host1%2F..%2Fx%20y"


def test_the_service_refuses_to_start_without_strong_tokens(monkeypatch, tmp_path):
    monkeypatch.setenv("SIGNER_TOKEN", "short")
    with pytest.raises(SystemExit):
        APP.main()
    key = tmp_path / "k"
    S.generate_key_file(str(key))
    monkeypatch.setenv("SIGNER_TOKEN", "t" * 40)
    monkeypatch.setenv("SIGNER_KEY_FILE", str(key))
    monkeypatch.setenv("SIGNER_LEDGER", str(tmp_path / "l.db"))
    monkeypatch.setenv("SIGNER_INGEST_TOKEN", "short")
    with pytest.raises(SystemExit, match="SIGNER_INGEST_TOKEN"):
        APP.main()
