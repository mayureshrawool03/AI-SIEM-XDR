"""HTTP front of the signer (standard library only). Internal: reachable by the API only (network policy in k8s/kavach), authenticated by a service token.

  POST /v1/sign   {action_id, dispatcher, params?, ttl_s?}  ->  the signed command, or {error, code}
  GET  /v1/keys   the public key(s) responders must pin
  GET  /healthz

Environment: SIGNER_TOKEN (>= 32 characters, required), SIGNER_KEY_FILE, SIGNER_LEDGER (default /var/lib/signer/ledger.db), RESPONSE_DISPATCH_ENABLED (default false),
CLICKHOUSE_URL, CH_SIGNER_USER / CH_SIGNER_PASSWORD (a user with SELECT on siem.response_actions ONLY), SIGNER_INGEST_URL (ingest's internal admin port) and SIGNER_INGEST_TOKEN (= ingest's INGEST_SIGNER_TOKEN, which opens one read-only question), SIGNER_PORT (default 8095)."""
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import signer_core as S

MAX_BODY = 8 * 1024


def log(**kw):
    kw["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    kw["svc"] = "signer"
    sys.stdout.write(json.dumps(kw, sort_keys=True) + "\n")
    sys.stdout.flush()


class ClickHouseReaders(object):
    """read-only lookups. The ClickHouse user has SELECT on two tables and nothing else."""

    def __init__(self, ch):
        self.ch = ch

    def action(self, action_id):
        rows = self.ch.query("SELECT action_id, action, target, status, requested_by, decided_by, asset_id, toUnixTimestamp(updated_ts) AS updated_epoch FROM siem.response_actions FINAL "
                             "WHERE action_id = {id:String}", {"id": action_id})
        return rows[0] if rows else None


class IngestResponders(object):
    """which responder serves a host: asked of ingest with the signer's own narrow token (it opens this one read-only question and nothing else)"""

    def __init__(self, url, token):
        self.url, self.token = url.rstrip("/"), token

    def responder(self, asset_id):
        import urllib.parse
        import urllib.request
        req = urllib.request.Request(self.url + "/v1/admin/responders?asset=" + urllib.parse.quote(asset_id, safe=""), headers={"X-Admin-Token": self.token})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8")).get("agent_id")


class Readers(object):
    def __init__(self, actions, responders):
        self.action, self.responder = actions.action, responders.responder


def make_handler(token, signer, ledger, readers, enabled):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            b = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _authed(self):
            got = self.headers.get("X-Service-Token") or ""
            return hmac.compare_digest(got.encode("utf-8", "replace"), token.encode("utf-8"))

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "dispatch_enabled": bool(enabled())})
            if not self._authed():
                return self._send(401, {"error": "token", "code": "unauthorized"})
            if self.path == "/v1/keys":
                import base64
                return self._send(200, {"keys": [{"key_id": signer.key_id, "public_b64": base64.b64encode(signer.public).decode("ascii")}]})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/sign":
                return self._send(404, {"error": "not found"})
            if not self._authed():
                log(event="refused", code="unauthorized")
                return self._send(401, {"error": "token", "code": "unauthorized"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_BODY:
                    return self._send(413, {"error": "body size", "code": "bad_request"})
                req = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "not JSON", "code": "bad_request"})
            try:
                cmd = S.authorize_and_sign(req, readers.action, readers.responder, ledger, signer, enabled=enabled())
            except S.Refused as e:
                log(event="refused", code=e.code, action_id=str(req.get("action_id"))[:20] if isinstance(req, dict) else "", dispatcher=str(req.get("dispatcher"))[:60] if isinstance(req, dict) else "")
                return self._send(e.status, {"error": str(e), "code": e.code})
            except Exception as e:           # a failed lookup is a refusal, never a signature
                log(event="error", error=str(e)[:200])
                return self._send(503, {"error": "the approval could not be checked", "code": "lookup_failed"})
            env = cmd["envelope"]
            log(event="signed", action_id=env["action_id"], cmd_id=env["cmd_id"], agent_id=env["agent_id"], approved_by=env["approved_by"], dispatched_by=env["dispatched_by"], not_after=env["not_after"])
            self._send(200, cmd)
    return H


def main():
    token = os.environ.get("SIGNER_TOKEN", "")
    if len(token) < 32:
        sys.exit("SIGNER_TOKEN must be at least 32 characters")
    signer = S.Signer.from_file(os.environ["SIGNER_KEY_FILE"])
    ledger = S.Ledger(os.environ.get("SIGNER_LEDGER", "/var/lib/signer/ledger.db"))
    from siemcommon.ch import CH
    ingest_token = os.environ.get("SIGNER_INGEST_TOKEN", "")
    if len(ingest_token) < 32:
        sys.exit("SIGNER_INGEST_TOKEN must be at least 32 characters (the same value as INGEST_SIGNER_TOKEN of ingest)")
    readers = Readers(ClickHouseReaders(CH(os.environ.get("CLICKHOUSE_URL"), os.environ.get("CH_SIGNER_USER"), os.environ.get("CH_SIGNER_PASSWORD"))), IngestResponders(os.environ.get("SIGNER_INGEST_URL", "http://ingest:8483"), ingest_token))
    on = os.environ.get("RESPONSE_DISPATCH_ENABLED", "false").strip().lower() in ("1", "true", "yes")      # decided at start: changing it means restarting the signer (roll the deployment)
    enabled = lambda: on      # noqa: E731
    log(event="start", key_id=signer.key_id, dispatch_enabled=enabled())
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("SIGNER_PORT", "8095"))), make_handler(token, signer, ledger, readers, enabled)).serve_forever()


if __name__ == "__main__":
    main()
