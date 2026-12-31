"""Benchmark for the response command path (Phase 3e-1). Synthetic, this machine only: PYTHONPATH=/tmp/pylibs python3 backend/tests/cmdsign_bench.py"""
import json, os, sys, tempfile, threading, time, urllib.request
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "services", p) for p in ("common", "signer")]
import signer_core as S, signer_app as APP
from siemcommon import cmdenv as E
from http.server import ThreadingHTTPServer

def t(fn, n):
    a = time.perf_counter()
    for i in range(n): fn(i)
    return (time.perf_counter() - a) / n * 1000

tmp = tempfile.mkdtemp(); signer = S.Signer(os.urandom(32)); ledger = S.Ledger(os.path.join(tmp, "l.db"))
rows = {}; resp = {}
def prep(i):
    aid = "RA-%010X" % i; host = "a-b%d" % i
    rows[aid] = {"action_id": aid, "action": "collect_triage", "target": host, "asset_id": host, "status": "approved", "requested_by": "a", "decided_by": "b", "updated_epoch": int(time.time())}
    resp[host] = "ag-b%d-resp" % i
    return aid
S.RATE_PER_MINUTE = 10 ** 9; S.PER_AGENT_PER_HOUR = 10 ** 9
N = 300; ids = [prep(i + 1) for i in range(N)]
cmds = []
ms = t(lambda i: cmds.append(S.authorize_and_sign({"action_id": ids[i], "dispatcher": "c"}, lambda x: rows.get(x), lambda h: resp.get(h), ledger, signer)), N)
print("signer: authorize + ledger write (synchronous=FULL; a laptop disk may not really flush) + sign: %.2f ms per command" % ms)
pinned = {signer.key_id: signer.public}
class Seen:
    def __init__(s): s.d = set()
    def claim(s, c, n):
        if c in s.d: return False
        s.d.add(c); return True
seen = Seen(); agent_of = {c["envelope"]["cmd_id"]: c["envelope"]["agent_id"] for c in cmds}
ms = t(lambda i: E.verify_command(cmds[i], pinned, cmds[i]["envelope"]["agent_id"], int(time.time()), ("collect_triage",), seen), N)
print("host: full verification (pure-Python Ed25519 + every check): %.2f ms per command" % ms)
import base64
good = base64.b64decode(cmds[0]["sig"]); forged = good[:40] + bytes([good[40] ^ 1]) + good[41:]; msg = E.signed_bytes(cmds[0]["envelope"])
ms = t(lambda i: E.ed25519_verify(signer.public, forged, msg), 100)
print("host: a REJECTED forged signature costs %.2f ms (the cost an attacker can impose per poll)" % ms)
class R:
    def action(s, i): return rows.get(i)
    def responder(s, a): return resp.get(a)
srv = ThreadingHTTPServer(("127.0.0.1", 0), APP.make_handler("t" * 40, signer, S.Ledger(os.path.join(tmp, "l2.db")), R(), lambda: True)); threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
def http(i):
    rq = urllib.request.Request("http://127.0.0.1:%d/v1/sign" % port, data=json.dumps({"action_id": ids[i], "dispatcher": "c"}).encode(), headers={"X-Service-Token": "t" * 40}); urllib.request.urlopen(rq).read()
sys.stdout = open(os.devnull, "w"); ms = t(http, 100); sys.stdout = sys.__stdout__
print("signer over HTTP, one request at a time: %.2f ms per command" % ms)
