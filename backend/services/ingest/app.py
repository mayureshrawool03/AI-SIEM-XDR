"""Authenticated ingestion API: enrollment, schema validation, Kafka publishing, DLQ, back-pressure."""
import gzip
import hashlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
import uuid
import zlib

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.concurrency import run_in_threadpool

from siemcommon import metrics, schema
from siemcommon.config import FAMILY_TOPIC, T_DLQ, env, env_int
from siemcommon.kafkautil import dumps, make_producer
from siemcommon.logutil import get_logger
from siemcommon.redact import redact_text

import adapters
import deploy
import respqueue

log = get_logger("ingest")
app = FastAPI(title="SIEM ingest", docs_url=None, redoc_url=None, openapi_url=None)

MAX_BODY = env_int("INGEST_MAX_BODY_BYTES", 8 * 1024 * 1024)
# endpoints that accept a caller who has not proven anything yet get a far smaller body and their own, much tighter, per-address limit
MAX_UNAUTH_BODY = 64 * 1024
UNAUTH_BURST = 60.0                                      # attempts one address may make at once (a mass roll-out behind one NAT address)
UNAUTH_RATE = 1.0                                        # then attempts per second
MAX_BATCH = env_int("INGEST_MAX_BATCH", 500)
MAX_INFLIGHT = env_int("INGEST_MAX_INFLIGHT_EVENTS", 5000)
RATE = float(env("INGEST_RATE_PER_AGENT", "300"))      # events / second / identity
BURST = float(env("INGEST_BURST_PER_AGENT", "6000"))
PUBLISH_RETRIES = 3
ADMIN_TOKEN = env("INGEST_ADMIN_TOKEN", required=True)
SIGNER_TOKEN = env("INGEST_SIGNER_TOKEN", "")            # optional, 32+ characters: lets the signer ask ONE read-only question (which responder serves a host); it is not an admin token
DB_PATH = env("INGEST_DB", "/data/ingest.db")
NODE = socket.gethostname()

_db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
_db_lock = threading.Lock()
_db.executescript("""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, token_hash TEXT UNIQUE, label TEXT, kind TEXT, scope TEXT,
  created REAL, expires REAL, max_uses INTEGER, uses INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS agents(agent_id TEXT PRIMARY KEY, key_hash TEXT, kind TEXT, scope TEXT, hostname TEXT,
  token_id TEXT, created REAL, last_seen REAL, revoked INTEGER DEFAULT 0, version TEXT, runtime TEXT);
""")
respqueue.init_schema(_db)         # the queue of signed response commands (docs/response-channel-design.md)
deploy.init_schema(_db)          # deployments, their event log, and the purpose / deployment columns on tokens (docs/agent-deployment.md)

_producer = make_producer("ingest-" + NODE)
_stop = threading.Event()
_stats = {"received": 0, "accepted": 0, "rejected": 0, "dlq": 0, "backpressure": 0, "rate_limited": 0, "auth_failed": 0,
          "publish_retries": 0}
_inflight = 0
_inflight_lock = threading.Lock()
_buckets = {}
_bucket_lock = threading.Lock()


def _poller():
    while not _stop.is_set():
        _producer.poll(0.2)


threading.Thread(target=_poller, daemon=True).start()


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def q(sql, args=(), one=False):
    with _db_lock:
        cur = _db.execute(sql, args)
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    with _db_lock:
        _db.execute(sql, args)


# ---------------------------------------------------------------- auth helpers
def require_admin(tok):
    # bytes comparison: compare_digest raises TypeError (HTTP 500) on non-ASCII str, which a header can carry
    if not tok or not hmac.compare_digest(tok.encode("utf-8", "replace"), ADMIN_TOKEN.encode("utf-8")):
        _stats["auth_failed"] += 1
        raise HTTPException(401, "admin token required")


def require_admin_or_signer(tok):
    """the signer's token opens only the endpoints that call this, never the rest of /v1/admin"""
    if tok and len(SIGNER_TOKEN) >= 32 and hmac.compare_digest(tok.encode("utf-8", "replace"), SIGNER_TOKEN.encode("utf-8")):
        return
    require_admin(tok)


def authenticate(authorization):
    if not authorization or not authorization.lower().startswith("bearer "):
        _stats["auth_failed"] += 1
        raise HTTPException(401, "bearer credential required")
    cred = authorization.split(" ", 1)[1].strip()
    if "." not in cred:
        _stats["auth_failed"] += 1
        raise HTTPException(401, "invalid credential")
    aid, key = cred.split(".", 1)
    row = q("SELECT key_hash, kind, scope, revoked, last_seen FROM agents WHERE agent_id=?", (aid,), one=True)
    if not row or row[3] or not hmac.compare_digest(row[0], sha(key)):
        _stats["auth_failed"] += 1
        raise HTTPException(401, "invalid or revoked credential")
    now = time.time()
    if not row[4] or now - row[4] > 30:
        x("UPDATE agents SET last_seen=? WHERE agent_id=?", (now, aid))
    return {"agent_id": aid, "kind": row[1], "scope": row[2]}


def rate_check(ident, n, burst=None, rate=None):
    burst, rate = BURST if burst is None else burst, RATE if rate is None else rate
    now = time.time()
    with _bucket_lock:
        tokens, last = _buckets.get(ident, (burst, now))
        tokens = min(burst, tokens + (now - last) * rate)
        if tokens < n:
            _buckets[ident] = (tokens, now)
            return False, max(1, int((n - tokens) / rate) + 1)
        _buckets[ident] = (tokens - n, now)
        return True, 0


def unauth_rate_check(request, kind):
    """Per source address, BEFORE the body of an unauthenticated request is read."""
    ip = request.client.host if request.client else "?"
    ok, retry = rate_check(kind + ":" + ip, 1, burst=UNAUTH_BURST, rate=UNAUTH_RATE)
    if not ok:
        _stats["rate_limited"] += 1
        raise HTTPException(429, "too many requests", headers={"Retry-After": str(retry)})


async def read_body(request, limit=None):
    wire_limit = MAX_BODY if limit is None else limit
    unpacked_limit = MAX_BODY * 4 if limit is None else limit
    enc = (request.headers.get("content-encoding") or "").lower()
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > wire_limit:
        raise HTTPException(413, "body too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > wire_limit:
            raise HTTPException(413, "body too large")
    data = bytes(buf)
    if enc == "gzip":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            data = d.decompress(data, unpacked_limit)
        except Exception:
            raise HTTPException(400, "bad gzip body")
        if d.unconsumed_tail:
            raise HTTPException(413, "decompressed body too large")
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:
        raise HTTPException(400, "body is not valid JSON")


# ---------------------------------------------------------------- publishing
PUBLISH_BUDGET_S = float(env("INGEST_PUBLISH_BUDGET_S", "10"))


def publish(batch, budget=None):
    """batch: list of (topic, key, value_bytes). Returns list[bool] 'acknowledged by Kafka'.
    Bounded: local-queue-full is retried a few times with backoff; the whole call never waits longer than the budget.
    Messages still unacknowledged at the deadline count as failed (the caller answers 503 and the client retries; the
    deterministic event_id makes a late duplicate harmless)."""
    n = len(batch)
    results = [None] * n
    lock = threading.Lock()
    done = threading.Event()
    left = [n]

    def cb(err, msg, i):
        with lock:
            results[i] = err is None
            left[0] -= 1
            if left[0] == 0:
                done.set()

    for i, (t, k, v) in enumerate(batch):
        for attempt in range(PUBLISH_RETRIES):
            try:
                _producer.produce(t, value=v, key=k, callback=lambda e, m, i=i: cb(e, m, i))
                break
            except BufferError:             # local queue full: let the poller drain, back off, retry (bounded)
                _stats["publish_retries"] += 1
                time.sleep(0.05 * (2 ** attempt))
        else:
            with lock:
                results[i] = False
                left[0] -= 1
                if left[0] == 0:
                    done.set()
    if n:
        done.wait(budget if budget is not None else PUBLISH_BUDGET_S)
    return [r is True for r in results]


def to_dlq(reason, raw, aid):
    body = redact_text(json.dumps(raw, default=str)[:8192])[0]
    msg = {"received_at": time.time(), "reason": reason, "agent_id": aid, "node": NODE, "raw": body}
    _stats["dlq"] += 1
    return (T_DLQ, aid or "unknown", dumps(msg))


def process_events(events, ident):
    global _inflight
    n = len(events)
    if n == 0:
        return {"accepted": 0, "rejected": []}
    if n > MAX_BATCH:
        raise HTTPException(413, "batch too large (max %d events)" % MAX_BATCH)
    ok, retry = rate_check(ident["agent_id"], n)
    if not ok:
        _stats["rate_limited"] += 1
        raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": str(retry)})
    with _inflight_lock:
        if _inflight + n > MAX_INFLIGHT:
            _stats["backpressure"] += 1
            raise HTTPException(503, "ingest saturated, retry later", headers={"Retry-After": "5"})
        _inflight += n
    try:
        _stats["received"] += n
        now = schema.utcnow()
        batch, idx_map, rejected, dlq = [], [], [], []
        for i, ev in enumerate(events):
            ev2, err = schema.validate(ev)
            if not err:
                err = enforce_identity(ev2, ident, now)
            if err:
                rejected.append({"index": i, "error": err})
                dlq.append(to_dlq("validation: " + err, ev, ident["agent_id"]))
                continue
            prov = ev2["provenance"]
            prov["received_at"] = schema.ch_ts(now)
            prov["ingest_node"] = NODE
            prov["transport"] = "https"
            prov["authenticated_as"] = ident["agent_id"]
            if ident["kind"] == "generator":
                prov["synthetic"] = True
            batch.append((FAMILY_TOPIC[ev2["family"]], ev2["asset"]["id"], dumps(ev2)))
            idx_map.append(i)
        res = publish(batch) if batch else []
        failed = [idx_map[j] for j, okk in enumerate(res) if not okk]
        if dlq:
            publish(dlq, budget=2)   # best effort: DLQ loss is logged, not fatal
        if failed:
            _stats["backpressure"] += 1
            # nothing is lost: the client retries the whole batch; event_id makes replays idempotent
            raise HTTPException(503, "kafka unavailable for %d events, retry later" % len(failed),
                                headers={"Retry-After": "5"})
        _stats["accepted"] += len(batch)
        _stats["rejected"] += len(rejected)
        return {"accepted": len(batch), "rejected": rejected}
    finally:
        with _inflight_lock:
            _inflight -= n


RESPONDER_FAMILIES = ("response.result",)


def enforce_identity(ev, ident, now):
    """Server-side provenance: callers cannot claim to be another agent or asset."""
    kind = ident["kind"]
    if ev["family"] == "response.result" and kind != "responder":
        return "response results come only from a responder identity"       # an agent (or anything else) must not be able to forge what a command "found"
    if kind == "responder":
        # the responder reports its verdict through /v1/responder/results, and its read-only triage data as response.result events: nothing else, for the one host it serves, from its own identity
        if ev["family"] not in RESPONDER_FAMILIES or ev["asset"]["id"] != ident["scope"] or ev["agent"]["id"] != ident["agent_id"]:
            return "a responder may only send its own permitted event families for the one host it serves"
        # ...and only for a command that was handed to THIS responder and has not been reported on yet: it cannot invent results for commands it never received
        c = respqueue.lookup(_db, _db_lock, cmd_id=str(ev["payload"].get("cmd_id", ""))[:40])
        if not c or c["agent_id"] != ident["agent_id"] or c["state"] != "delivered" or c["action_id"] != ev["payload"].get("action_id"):
            return "no delivered command of this responder matches that result"
    elif kind == "agent":
        if ev["agent"]["id"] != ident["agent_id"]:
            return "agent.id does not match authenticated identity"
        if ev["asset"]["id"] != ident["agent_id"]:
            return "asset.id must equal the enrolled agent id for host agents"
    else:
        scope = ident["scope"] or ""
        if scope and not ev["asset"]["id"].startswith(scope):
            return "asset.id outside collector scope '%s'" % scope
    try:
        ts = schema.parse_ts(ev["timestamp"])
    except Exception:
        return "bad timestamp"
    if (ts - now).total_seconds() > 86400:
        return "timestamp more than 24h in the future"
    return None


# ---------------------------------------------------------------- endpoints
ADMIN_PORT = env_int("INGEST_ADMIN_PORT", 8483)
_ADMIN_PATHS = ("/v1/admin", "/healthz", "/readyz", "/metrics")


@app.middleware("http")
async def port_separation(request: Request, call_next):
    """Agent port (TLS) never serves /v1/admin; the internal admin port (plain HTTP, not published) serves ONLY admin/health."""
    port = (request.scope.get("server") or (None, None))[1]
    # scope["path"] is the path the router matches. request.url is rebuilt from the client's Host header, which must never decide what a port may serve (CVE-2026-48710)
    path = request.scope.get("path", "")
    if port == ADMIN_PORT and not path.startswith(_ADMIN_PATHS):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if port != ADMIN_PORT and (path.startswith("/v1/admin") or path == "/metrics"):
        return JSONResponse({"detail": "not found"}, status_code=404)
    return await call_next(request)


@app.get("/healthz")
def healthz():
    return {"status": "ok", "node": NODE}


@app.get("/metrics")
def metrics_endpoint(request: Request):
    """Prometheus metrics, ONLY on the internal admin port (agents never reach it) and only when METRICS_TOKEN is set (docs/metrics.md). Counters since process start plus the in-flight gauge."""
    token = os.environ.get("METRICS_TOKEN", "")
    if not metrics.enabled(token):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not metrics.authorised(request.headers.get("authorization"), token):
        return JSONResponse({"detail": "unauthorised"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
    with _inflight_lock:
        inflight = _inflight
    groups = [("kavach_ingest_events_total", "counter", "Ingest batches and events by outcome since the process started", [({"outcome": k}, v) for k, v in sorted(_stats.items())]),
              ("kavach_ingest_inflight_requests", "gauge", "Requests being processed right now", [(None, inflight)]),
              ("kavach_ingest_up", "gauge", "1 while the ingest process is serving", [(None, 1)])]
    return PlainTextResponse(metrics.render(groups), media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/readyz")
def readyz():
    try:
        _producer.list_topics(timeout=3)
        return {"status": "ready"}
    except Exception as e:
        return JSONResponse({"status": "kafka_unavailable", "error": str(e)[:100]}, status_code=503)


@app.post("/v1/enroll")
async def enroll(request: Request):
    unauth_rate_check(request, "enroll")
    body = await read_body(request, limit=MAX_UNAUTH_BODY)
    if not isinstance(body, dict):
        raise HTTPException(400, "expected a JSON object")
    tok = str(body.get("token", ""))
    try:
        # ONE conditional UPDATE decides whether this token may still be used: two simultaneous enrollments with a single-use token cannot both succeed
        tid, kind, scope, dep_id = deploy.consume_enroll_token(_db, _db_lock, sha(tok))
    except deploy.DeployError as e:
        _stats["auth_failed"] += 1
        raise HTTPException(e.status, e.message)
    hostname = str(body.get("hostname", ""))[:253]
    aid = "ag-" + uuid.uuid4().hex[:12]
    key = secrets.token_urlsafe(32)
    x("INSERT INTO agents(agent_id,key_hash,kind,scope,hostname,token_id,created,version,runtime) VALUES(?,?,?,?,?,?,?,?,?)",
      (aid, sha(key), kind, scope, hostname, tid, time.time(), str(body.get("agent_version", ""))[:64],
       str(body.get("runtime", ""))[:64]))
    deploy.link_enrollment(_db, _db_lock, dep_id, aid)
    log.info("enrolled %s kind=%s host=%s%s", aid, kind, hostname, " deployment=" + dep_id if dep_id else "")
    return {"agent_id": aid, "asset_id": aid if kind == "agent" else None, "api_key": key, "schema_version": "1.0"}


@app.post("/v1/deploy/progress")
async def deploy_progress(request: Request):
    """Status reports from the host-side deployment script, authenticated by the deployment's short-lived token (never logged, only its hash is stored)."""
    unauth_rate_check(request, "deploy")
    body = await read_body(request, limit=MAX_UNAUTH_BODY)
    if not isinstance(body, dict):
        raise HTTPException(400, "expected a JSON object")
    try:
        return await run_in_threadpool(deploy.progress, _db, _db_lock, str(body.get("token", "")), body)
    except deploy.DeployError as e:
        _stats["auth_failed"] += 1 if e.status == 401 else 0
        raise HTTPException(e.status, e.message)


def _deployment_checkin(ident, evs):
    """The first heartbeat of an agent that enrolled through a deployment decides whether that deployment succeeded."""
    if ident.get("kind") != "agent":
        return
    now = time.time()
    if now - _pending_cache["t"] > 5:
        _pending_cache.update(t=now, ids=deploy.pending_agents(_db, _db_lock))
    if ident["agent_id"] not in _pending_cache["ids"]:
        return
    for e in evs:
        if isinstance(e, dict) and e.get("family") == "heartbeat":
            if deploy.checkin(_db, _db_lock, ident["agent_id"], e):
                _pending_cache["ids"].discard(ident["agent_id"])
            break


_pending_cache = {"t": 0.0, "ids": set()}


@app.post("/v1/events", status_code=202)
async def events(request: Request, authorization: str = Header(None)):
    ident = authenticate(authorization)
    body = await read_body(request)
    evs = body.get("events") if isinstance(body, dict) else body
    if not isinstance(evs, list):
        evs = [body] if isinstance(body, dict) and "family" in body else None
    if evs is None:
        raise HTTPException(400, "expected {\"events\":[...]} or a single event")
    try:
        await run_in_threadpool(_deployment_checkin, ident, evs)
    except Exception as e:                      # deployment bookkeeping must never block event ingestion
        log.warning("deployment check-in handling failed: %s", str(e)[:120])
    return await run_in_threadpool(process_events, evs, ident)


@app.post("/v1/adapters/wazuh", status_code=202)
async def wazuh(request: Request, authorization: str = Header(None)):
    ident = authenticate(authorization)
    body = await read_body(request)
    alerts = body if isinstance(body, list) else (body.get("alerts", [body]) if isinstance(body, dict) else None)
    if not isinstance(alerts, list):
        raise HTTPException(400, "expected an alert object, a list, or {\"alerts\":[...]}")
    evs = [e for e in (adapters.safe_adapt(adapters.wazuh_alert_to_event, a, ident["agent_id"]) for a in alerts) if e]
    return await run_in_threadpool(process_events, evs, ident)


@app.post("/v1/k8s/audit/{cluster}", status_code=202)
async def k8s_audit(cluster: str, request: Request, authorization: str = Header(None)):
    """Kubernetes audit webhook backend (audit.k8s.io/v1 EventList)."""
    ident = authenticate(authorization)
    body = await read_body(request)
    items = body.get("items", []) if isinstance(body, dict) else []
    if not isinstance(items, list):
        raise HTTPException(400, "items must be a list")
    evs = [adapters.safe_adapt(adapters.k8s_audit_to_event, cluster[:63], it, ident["agent_id"]) for it in items]
    return await run_in_threadpool(process_events, [e for e in evs if e], ident)


# ---- admin (called by the Node API with a service token; never exposed to browsers)
@app.post("/v1/admin/tokens")
async def create_token(request: Request, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    b = await read_body(request)
    if not isinstance(b, dict):
        raise HTTPException(400, "expected a JSON object")
    kind = b.get("kind", "agent")
    if kind not in ("agent", "collector", "generator", "responder"):
        raise HTTPException(400, "kind must be agent|collector|generator|responder")
    if kind == "responder":
        # a responder serves exactly ONE host (its scope is that host's asset id) and its token is single-use and short-lived: it is a root-level identity
        if not respqueue.E._ID.match(str(b.get("scope", ""))):
            raise HTTPException(400, "a responder token needs the asset id of the one host it will serve as scope")
        try:
            single, short = int(b.get("max_uses", 1) or 1) == 1, int(b.get("ttl_hours", 24) or 24) <= 24
        except (TypeError, ValueError):
            single = short = False
        if not (single and short):
            raise HTTPException(400, "a responder token is single-use and valid for at most 24 hours")
    try:
        ttl = int(b.get("ttl_hours", 24))
        max_uses = int(b.get("max_uses", 1))
    except (TypeError, ValueError):
        raise HTTPException(400, "ttl_hours and max_uses must be integers")
    # max_uses 0 would mean "unlimited" in the enrollment check and a negative ttl an already-expired token: refuse both
    if not 1 <= ttl <= 24 * 30:
        raise HTTPException(400, "ttl_hours must be 1..720")
    if not 1 <= max_uses <= 10000:
        raise HTTPException(400, "max_uses must be 1..10000")
    tok = "enr_" + secrets.token_urlsafe(24)
    tid = "t-" + uuid.uuid4().hex[:8]
    expires = time.time() + ttl * 3600
    x("INSERT INTO tokens(id,token_hash,label,kind,scope,created,expires,max_uses) VALUES(?,?,?,?,?,?,?,?)",
      (tid, sha(tok), str(b.get("label", ""))[:80], kind, str(b.get("scope", ""))[:64], time.time(), expires, max_uses))
    return {"token": tok, "id": tid, "kind": kind, "expires_in_hours": ttl, "expires": expires, "max_uses": max_uses, "note": "shown once; only a hash is stored"}


# Tokens made by a person or a script (not the single-use tokens of an agent deployment, which that feature manages itself). Neither the token nor its hash is ever returned.
_OWN_TOKENS = "(deployment_id IS NULL OR deployment_id='')"
TOKEN_LIST_LIMIT = 100


def token_state(revoked, expires, max_uses, uses, now):
    if revoked:
        return "revoked"
    if max_uses and uses >= max_uses:
        return "used_up"
    if expires is not None and expires < now:
        return "expired"
    return "active"


@app.get("/v1/admin/tokens")
def list_tokens(x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    now = time.time()
    rows = q("SELECT id,label,kind,scope,created,expires,max_uses,uses,revoked FROM tokens WHERE " + _OWN_TOKENS + " ORDER BY created DESC LIMIT ?", (TOKEN_LIST_LIMIT + 1,))
    out = []
    for tid, label, kind, scope, created, expires, max_uses, uses, revoked in rows[:TOKEN_LIST_LIMIT]:
        devices = q("SELECT agent_id,hostname,created,revoked FROM agents WHERE token_id=? ORDER BY created LIMIT 100", (tid,))
        out.append({"id": tid, "label": label, "kind": kind, "scope": scope, "created": created, "expires": expires, "max_uses": max_uses, "uses": uses,
                    "state": token_state(revoked, expires, max_uses, uses, now),
                    "devices": [{"agent_id": a, "hostname": hn, "enrolled": c, "revoked": bool(r)} for a, hn, c, r in devices]})
    return {"tokens": out, "more": len(rows) > TOKEN_LIST_LIMIT}


@app.post("/v1/admin/tokens/{tid}/revoke")
def revoke_token(tid: str, x_admin_token: str = Header(None)):
    """Stops NEW registrations with this token. Devices that already enrolled keep working: revoke those one by one as agents."""
    require_admin(x_admin_token)
    row = q("SELECT uses,revoked FROM tokens WHERE id=? AND " + _OWN_TOKENS, (tid[:40],), one=True)
    if not row:
        raise HTTPException(404, "no such enrollment token")
    x("UPDATE tokens SET revoked=1 WHERE id=?", (tid[:40],))
    log.info("enrollment token %s revoked after %d use(s)", tid[:40], row[0])
    return {"ok": True, "id": tid[:40], "uses": row[0], "already_revoked": bool(row[1])}


# ---------------------------------------------------------------- response commands (docs/response-channel-design.md)
def _queue_http(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except respqueue.QueueError as e:
        raise HTTPException(e.status, {"error": e.message, "code": e.code})


@app.post("/v1/admin/commands")
async def queue_command(request: Request, x_admin_token: str = Header(None)):
    """the API hands over a command the SIGNER signed. Ingest checks its shape and that a matching responder exists; it cannot and does not vouch for the signature."""
    require_admin(x_admin_token)
    b = await read_body(request, limit=64 * 1024)
    if not isinstance(b, dict):
        raise HTTPException(400, "expected a JSON object")
    r = _queue_http(respqueue.enqueue, _db, _db_lock, b.get("command"))
    log.info("response command queued cmd=%s created=%s", r["cmd_id"], r["created"])
    return r


@app.get("/v1/admin/commands")
def get_commands(action_id: str = "", cmd_id: str = "", asset: str = "", x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    if action_id or cmd_id:
        r = respqueue.lookup(_db, _db_lock, action_id=action_id[:20] or None, cmd_id=cmd_id[:40] or None)
        return {"command": r}
    return {"commands": respqueue.recent(_db, _db_lock, asset[:128] or None)}


@app.get("/v1/admin/responders")
def get_responder(asset: str = "", x_admin_token: str = Header(None)):
    """which responder identity serves a host (the signer asks this); with no asset: every responder identity (the API lists them)"""
    require_admin_or_signer(x_admin_token)
    if asset:
        return {"agent_id": respqueue.responder_for(_db, _db_lock, asset[:128])}
    require_admin(x_admin_token)
    rows = q("SELECT agent_id,scope,hostname,created,last_seen,revoked,version FROM agents WHERE kind='responder' ORDER BY created DESC LIMIT 500")
    return {"responders": [dict(zip(("agent_id", "asset_id", "hostname", "created", "last_seen", "revoked", "version"), r)) for r in rows]}


@app.get("/v1/responder/commands")
def responder_poll(authorization: str = Header(None)):
    """the responder asks for work (outbound from the host). Each command is handed out at most once."""
    ident = authenticate(authorization)
    if ident["kind"] != "responder":
        raise HTTPException(403, "responders only")
    ok, retry = rate_check("poll:" + ident["agent_id"], 1, burst=10, rate=0.5)
    if not ok:
        raise HTTPException(429, "polling too fast", headers={"Retry-After": str(retry)})
    return {"commands": respqueue.claim_for(_db, _db_lock, ident["agent_id"], limit=1)}


@app.post("/v1/responder/results")
async def responder_result(request: Request, authorization: str = Header(None)):
    ident = authenticate(authorization)
    if ident["kind"] != "responder":
        raise HTTPException(403, "responders only")
    b = await read_body(request, limit=64 * 1024)
    if not isinstance(b, dict):
        raise HTTPException(400, "expected a JSON object")
    r = _queue_http(respqueue.record_result, _db, _db_lock, ident["agent_id"], b.get("cmd_id"), b.get("status"), b.get("reason", ""), b.get("detail", ""))
    log.info("response command result cmd=%s state=%s", str(b.get("cmd_id"))[:32], r["state"])
    return r


@app.get("/v1/admin/agents")
def list_agents(x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    rows = q("SELECT agent_id,kind,scope,hostname,created,last_seen,revoked,version,runtime FROM agents ORDER BY created DESC LIMIT 500")
    keys = ["agent_id", "kind", "scope", "hostname", "created", "last_seen", "revoked", "version", "runtime"]
    return {"agents": [dict(zip(keys, r)) for r in rows]}


@app.post("/v1/admin/agents/{agent_id}/revoke")
def revoke(agent_id: str, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    x("UPDATE agents SET revoked=1 WHERE agent_id=?", (agent_id,))
    return {"revoked": agent_id}


def _dep_http(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except deploy.DeployError as e:
        raise HTTPException(e.status, {"error": e.message, "code": e.code})


@app.post("/v1/admin/deployments")
async def deployment_create(request: Request, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    b = await read_body(request)
    if not isinstance(b, dict):
        raise HTTPException(400, "expected a JSON object")
    d, token, created = _dep_http(deploy.create, _db, _db_lock, b)
    return {"deployment": d, "token": token, "created": created, "note": "the token is shown once; only its hash is stored" if token else "existing deployment (idempotent repeat): no new token"}


@app.get("/v1/admin/deployments")
def deployment_list(status: str = "", asset_id: str = "", limit: int = 100, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    return {"deployments": deploy.list_(_db, _db_lock, status or None, asset_id or None, limit)}


@app.get("/v1/admin/deployments/{dep_id}")
def deployment_get(dep_id: str, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    d = deploy.get(_db, _db_lock, dep_id)
    if not d:
        raise HTTPException(404, {"error": "deployment not found", "code": "not_found"})
    return {"deployment": d, "events": deploy.events(_db, _db_lock, dep_id)}


@app.post("/v1/admin/deployments/{dep_id}/cancel")
async def deployment_cancel(dep_id: str, request: Request, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    b = await read_body(request)
    d, revoked = _dep_http(deploy.cancel, _db, _db_lock, dep_id, str((b or {}).get("by", "admin")) if isinstance(b, dict) else "admin")
    return {"deployment": d, "revoked_agent": revoked}


@app.post("/v1/admin/deployments/{dep_id}/retry")
async def deployment_retry(dep_id: str, request: Request, x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    b = await read_body(request)
    b = b if isinstance(b, dict) else {}
    ov = {k: b[k] for k in ("ttl_min", "checkin_timeout_min", "stall_min") if k in b}
    d, token, created = _dep_http(deploy.retry, _db, _db_lock, dep_id, str(b.get("by", "admin")), ov)
    return {"deployment": d, "token": token, "created": created}


def _reconciler():
    while not _stop.wait(30):
        try:
            n = deploy.reconcile(_db, _db_lock)
            if n:
                log.info("deployment reconciler closed %d deployment(s)", n)
        except Exception as e:
            log.warning("deployment reconciler failed: %s", str(e)[:120])


threading.Thread(target=_reconciler, daemon=True).start()


@app.get("/v1/admin/stats")
def stats(x_admin_token: str = Header(None)):
    require_admin(x_admin_token)
    return dict(_stats, inflight=_inflight, max_inflight=MAX_INFLIGHT, rate_per_agent=RATE)
