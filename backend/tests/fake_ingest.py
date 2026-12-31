"""A stand-in for the ingest service's agent endpoints (enroll, events), over real TLS, for testing the agent and its installers. NOT the real ingest service:
it mirrors only the behaviour the agent depends on (single-use tokens, bearer credential, 202 with a rejected list, 401 for a revoked agent, 503 for back-pressure).

  as a library:  srv = FakeIngest(cert, key, tokens={"enr_x"}); srv.start(); ... srv.stop()
  as a program:  python3 fake_ingest.py --cert srv.pem --key srv.key --port 8482 --token enr_x [--events-log events.jsonl]
"""
import argparse
import json
import ssl
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gzip


class FakeIngest(object):
    def __init__(self, cert, key, port=0, tokens=(), host="127.0.0.1", events_log=None, state_file=None):
        self.tokens = set(tokens)
        self.agents = {}                 # agent_id -> api_key
        self.revoked = set()
        self.events = []                 # every event accepted, in arrival order
        self.requests = []               # (path, status, authorization present)
        self.fail_next = []              # statuses to answer before behaving normally, e.g. [503, 503]
        self.lock = threading.RLock()
        self.events_log = events_log
        self.state_file = state_file     # enrolled agents survive a restart of this process, like the real ingest's database
        if state_file:
            try:
                with open(state_file) as f:
                    self.agents = json.load(f)
            except (IOError, OSError, ValueError):
                pass
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _read(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n)
                if self.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return json.loads(raw.decode("utf-8") or "{}")

            def _send(self, code, obj, headers=None):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
                with outer.lock:
                    outer.requests.append((self.path, code, bool(self.headers.get("Authorization"))))

            def do_GET(self):
                if self.path == "/healthz":
                    return self._send(200, {"status": "ok"})
                self._send(404, {"detail": "not found"})

            def do_POST(self):
                try:
                    body = self._read()
                except Exception:
                    return self._send(400, {"detail": "bad body"})
                if self.path == "/v1/enroll":
                    with outer.lock:
                        tok = str(body.get("token", ""))
                        if tok not in outer.tokens:
                            return self._send(401, {"detail": "invalid, used or expired token"})
                        outer.tokens.discard(tok)
                        aid, key = "ag-" + uuid.uuid4().hex[:12], uuid.uuid4().hex
                        outer.agents[aid] = key
                        if outer.state_file:
                            with open(outer.state_file, "w") as f:
                                json.dump(outer.agents, f)
                    return self._send(200, {"agent_id": aid, "asset_id": aid, "api_key": key, "schema_version": "1.0"})
                if self.path == "/v1/events":
                    cred = (self.headers.get("Authorization") or "")[7:]
                    aid, _, key = cred.partition(".")
                    with outer.lock:
                        if outer.agents.get(aid) != key or aid in outer.revoked:
                            return self._send(401, {"detail": "invalid or revoked credential"})
                        if outer.fail_next:
                            return self._send(outer.fail_next.pop(0), {"detail": "injected"}, {"Retry-After": "1"})
                    evs = body.get("events") if isinstance(body, dict) else None
                    if not isinstance(evs, list):
                        return self._send(400, {"detail": "expected {events:[...]}"})
                    with outer.lock:
                        outer.events.extend(evs)
                        if outer.events_log:
                            with open(outer.events_log, "a") as f:
                                for e in evs:
                                    f.write(json.dumps(e) + "\n")
                    return self._send(202, {"accepted": len(evs), "rejected": []})
                self._send(404, {"detail": "not found"})

        self.httpd = ThreadingHTTPServer((host, port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def event_ids(self):
        with self.lock:
            return [e.get("event_id") for e in self.events]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--port", type=int, default=8482)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--token", action="append", default=[])
    ap.add_argument("--events-log")
    ap.add_argument("--state-file", help="keep enrolled agents here, so a restart of this process does not forget them")
    a = ap.parse_args()
    s = FakeIngest(a.cert, a.key, a.port, a.token, a.host, a.events_log, a.state_file)
    print("fake ingest on %s:%d" % (a.host, s.port), flush=True)
    s.httpd.serve_forever()


if __name__ == "__main__":
    main()
