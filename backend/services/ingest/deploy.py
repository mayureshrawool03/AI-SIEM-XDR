"""Agent deployment tracking (docs/agent-deployment.md).

This repository has NO remote-execution or device-management integration, so a "deployment" here is a tracked, short-lived ENROLLMENT: an administrator creates one in the
console, runs the generated command ON THE HOST, and this module follows what the host reports and what the enrolled agent does afterwards. Nothing here connects to a host.

State machine
    queued            created, command issued, the host has not contacted the server yet
    connecting        the host-side script started (and, in check mode, is running its prerequisite checks)
    installing        package verified, installation running on the host
    awaiting_checkin  the agent enrolled with this deployment's token; waiting for its first heartbeat
    succeeded         install mode: the agent checked in, reported the expected version and a healthy transport. check mode: prerequisites met (nothing installed)
    failed | timed_out | cancelled   terminal. The token is revoked; an agent that enrolled but never became healthy is revoked on cancel.

Everything is idempotent and transactional (one SQLite connection, one lock, BEGIN IMMEDIATE): two requests can never both consume a single-use token, and only one active
deployment can exist per target (partial unique index). No token is stored, only its SHA-256. Pure functions over a sqlite connection, so they are tested without a server.
"""
import hashlib
import json
import re
import secrets
import time
import uuid

ACTIVE = ("queued", "connecting", "installing", "awaiting_checkin")
TERMINAL = ("succeeded", "failed", "timed_out", "cancelled")
PLATFORMS = {"linux": ("x86_64", "aarch64", "armv7l"), "macos": ("arm64", "x86_64"), "windows": ("amd64",)}
MODES = ("check", "install")
FAIL_CODES = ("unsupported_os", "unsupported_arch", "python_too_old", "tls_unsupported", "not_root", "package_download_failed", "package_checksum_mismatch", "server_unreachable",
              "disk_space", "install_failed", "enroll_failed", "service_start_failed", "version_mismatch", "agent_unhealthy", "cancelled_by_server", "other")
# what a host may report, and the states each report is legal in
PHASE_RULES = {
    "started": (("queued", "connecting"), "connecting"),
    "preflight_ok": (("connecting",), None),                      # check mode -> succeeded; install mode stays connecting
    "package_verified": (("connecting", "installing"), "installing"),
    "installing": (("connecting", "installing"), "installing"),
    "installed": (("installing", "awaiting_checkin"), None),
    "failed": (ACTIVE, "failed"),
    "cleanup_done": (("failed", "timed_out", "cancelled"), None),
}
_TOKEN_RX = re.compile(r"(?i)(enr_[A-Za-z0-9_-]+|dpl_[A-Za-z0-9_-]+|(api[_-]?key|token|password|secret)(['\"]?\s*[:=]\s*['\"]?)[^\s'\",}]+)")


class DeployError(Exception):
    def __init__(self, status, message, code=""):
        Exception.__init__(self, message)
        self.status, self.message, self.code = status, message, code


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def clean_text(s, n=300):
    """Free text from a host or a request: control characters removed, anything that looks like a token or secret masked, bounded."""
    s = "".join(ch for ch in str(s if s is not None else "") if ch == " " or (ch.isprintable() and ch not in "\r\n\t"))
    return _TOKEN_RX.sub("[REDACTED]", s)[:n]


SCHEMA = """
CREATE TABLE IF NOT EXISTS deployments(id TEXT PRIMARY KEY, created REAL, updated REAL, requested_by TEXT, target_kind TEXT, target_key TEXT, target_label TEXT, asset_id TEXT,
  platform TEXT, arch TEXT, mode TEXT, version TEXT, package_sha256 TEXT, profile TEXT, status TEXT, detail TEXT, error_code TEXT, token_id TEXT, expires REAL, stall_s INTEGER,
  checkin_s INTEGER, last_progress REAL, agent_id TEXT, enrolled_at REAL, confirmed_at REAL, parent_id TEXT, idem TEXT, attempt INTEGER, host_info TEXT, health TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dep_active ON deployments(target_key) WHERE status IN ('queued','connecting','installing','awaiting_checkin');
CREATE UNIQUE INDEX IF NOT EXISTS uq_dep_idem ON deployments(requested_by, idem) WHERE idem != '';
CREATE TABLE IF NOT EXISTS deployment_events(id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT, ts REAL, phase TEXT, status TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_dep_events ON deployment_events(deployment_id, id);
"""


def init_schema(db):
    db.executescript(SCHEMA)
    cols = [r[1] for r in db.execute("PRAGMA table_info(tokens)").fetchall()]
    for name, ddl in (("purpose", "ALTER TABLE tokens ADD COLUMN purpose TEXT DEFAULT 'enroll'"), ("deployment_id", "ALTER TABLE tokens ADD COLUMN deployment_id TEXT DEFAULT ''")):
        if name not in cols:
            db.execute(ddl)


KEYS = ["id", "created", "updated", "requested_by", "target_kind", "target_key", "target_label", "asset_id", "platform", "arch", "mode", "version", "package_sha256", "profile", "status", "detail",
        "error_code", "token_id", "expires", "stall_s", "checkin_s", "last_progress", "agent_id", "enrolled_at", "confirmed_at", "parent_id", "idem", "attempt", "host_info", "health"]
_COLS = ",".join(KEYS)


def _view(r):
    d = dict(zip(KEYS, r))
    for k in ("host_info", "health"):
        try:
            d[k] = json.loads(d[k]) if d[k] else None
        except ValueError:
            d[k] = None
    d.pop("token_id", None)
    d.pop("idem", None)
    return d


def _event(db, dep_id, now, phase, status, detail=""):
    db.execute("INSERT INTO deployment_events(deployment_id,ts,phase,status,detail) VALUES(?,?,?,?,?)", (dep_id, now, phase[:40], status, clean_text(detail)))


class Tx(object):
    """BEGIN IMMEDIATE ... COMMIT under the caller's lock (the sqlite connection is in autocommit mode)."""
    def __init__(self, db, lock):
        self.db, self.lock = db, lock

    def __enter__(self):
        self.lock.acquire()
        self.db.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, et, ev, tb):
        try:
            self.db.execute("ROLLBACK" if et else "COMMIT")
        finally:
            self.lock.release()
        return False


def _row(db, dep_id):
    return db.execute("SELECT %s FROM deployments WHERE id=?" % _COLS, (dep_id,)).fetchone()


def get(db, lock, dep_id):
    with lock:
        r = _row(db, dep_id)
    return _view(r) if r else None


def events(db, lock, dep_id, limit=100):
    with lock:
        rows = db.execute("SELECT ts,phase,status,detail FROM deployment_events WHERE deployment_id=? ORDER BY id LIMIT ?", (dep_id, limit)).fetchall()
    return [{"ts": r[0], "phase": r[1], "status": r[2], "detail": r[3]} for r in rows]


def list_(db, lock, status=None, asset_id=None, limit=100):
    sql, args = "SELECT %s FROM deployments" % _COLS, []
    conds = []
    if status in ACTIVE + TERMINAL:
        conds.append("status=?")
        args.append(status)
    if asset_id:
        conds.append("asset_id=?")
        args.append(str(asset_id)[:200])
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    with lock:
        rows = db.execute(sql + " ORDER BY created DESC LIMIT ?", args + [max(1, min(int(limit), 500))]).fetchall()
    return [_view(r) for r in rows]


def _bounded(v, default, lo, hi):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(v, hi))


def _validate(p):
    t = p.get("target_kind")
    if t not in ("existing", "new", "address"):
        raise DeployError(400, "target_kind must be existing, new or address", "bad_target")
    label = clean_text(p.get("target_label"), 80).strip()
    if not label:
        raise DeployError(400, "a target label is required", "bad_target")
    plat, arch = p.get("platform"), p.get("arch")
    if plat not in PLATFORMS:
        raise DeployError(400, "platform must be one of: %s" % ", ".join(PLATFORMS), "unsupported_platform")
    if arch not in PLATFORMS[plat]:
        raise DeployError(400, "architecture %s is not supported on %s (supported: %s)" % (clean_text(arch, 20), plat, ", ".join(PLATFORMS[plat])), "unsupported_arch")
    if p.get("mode") not in MODES:
        raise DeployError(400, "mode must be check or install", "bad_mode")
    if not re.match(r"^[0-9A-Za-z.+_-]{1,32}$", str(p.get("version", ""))):
        raise DeployError(400, "invalid package version", "bad_version")
    if not re.match(r"^[0-9a-f]{64}$", str(p.get("package_sha256", ""))):
        raise DeployError(400, "package_sha256 must be 64 hex characters", "bad_checksum")
    if not re.match(r"^[a-z0-9_-]{1,32}$", str(p.get("profile", "default"))):
        raise DeployError(400, "invalid profile id", "bad_profile")
    by = clean_text(p.get("requested_by"), 64)
    if not by:
        raise DeployError(400, "requested_by is required", "bad_request")
    asset = clean_text(p.get("asset_id"), 200)
    if t == "existing" and not asset:
        raise DeployError(400, "an existing-host deployment needs the host's asset id", "bad_target")
    return label, asset, by


def create(db, lock, p, now=None):
    """-> (deployment dict, token or None, created). `token` is returned ONCE and only for a newly created deployment (an idempotent repeat returns the existing record, no token)."""
    now = time.time() if now is None else now
    label, asset, by = _validate(p)
    idem = clean_text(p.get("idempotency_key"), 64)
    ttl = _bounded(p.get("ttl_min"), 30, 5, 240) * 60
    checkin = _bounded(p.get("checkin_timeout_min"), 15, 5, 120) * 60
    stall = _bounded(p.get("stall_min"), 15, 5, 120) * 60
    # one key per HOST however it was entered: an inventory host and the same host typed as an address cannot be deployed to at the same time
    key = ("asset:" + asset) if asset else ("host:%s:%s" % (label.lower(), p["platform"]))
    with Tx(db, lock):
        if idem:
            r = db.execute("SELECT %s FROM deployments WHERE requested_by=? AND idem=?" % _COLS, (by, idem)).fetchone()
            if r:
                return _view(r), None, False
        busy = db.execute("SELECT id,status FROM deployments WHERE target_key=? AND status IN ('queued','connecting','installing','awaiting_checkin')", (key,)).fetchone()
        if busy:
            raise DeployError(409, "a deployment for this target is already in progress (%s, %s): cancel it or wait for it to finish" % (busy[0], busy[1]), "duplicate_active")
        dep_id = "dp-" + uuid.uuid4().hex[:12]
        token = "enr_" + secrets.token_urlsafe(24)
        tid = "t-" + uuid.uuid4().hex[:8]
        purpose = "check" if p["mode"] == "check" else "enroll"
        db.execute("INSERT INTO tokens(id,token_hash,label,kind,scope,created,expires,max_uses,purpose,deployment_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (tid, sha(token), "deployment " + dep_id, "agent", "", now, now + ttl, 1, purpose, dep_id))
        db.execute("INSERT INTO deployments(%s) VALUES(%s)" % (_COLS, ",".join("?" * len(KEYS))),
                   (dep_id, now, now, by, p["target_kind"], key, label, asset, p["platform"], p["arch"], p["mode"], p["version"], p["package_sha256"], p.get("profile", "default"), "queued",
                    "waiting for the command to be run on the host", "", tid, now + ttl, stall, checkin, now, "", 0, 0, clean_text(p.get("parent_id"), 20), idem, int(p.get("attempt", 1)), "", ""))
        _event(db, dep_id, now, "created", "queued", "%s %s %s on %s/%s (profile %s)" % (p["mode"], "agent", p["version"], p["platform"], p["arch"], p.get("profile", "default")))
        r = _row(db, dep_id)
    return _view(r), token, True


def _set(db, dep_id, now, status, detail, code="", **extra):
    sets, args = ["status=?", "detail=?", "error_code=?", "updated=?"], [status, clean_text(detail), code, now]
    for k, v in extra.items():
        sets.append(k + "=?")
        args.append(v)
    db.execute("UPDATE deployments SET %s WHERE id=?" % ",".join(sets), args + [dep_id])


def _revoke_token(db, tid):
    db.execute("UPDATE tokens SET revoked=1 WHERE id=?", (tid,))


def _host_info(h):
    if not isinstance(h, dict):
        return ""
    out = {}
    for k, n in (("hostname", 253), ("os", 64), ("os_version", 64), ("arch", 16), ("python", 32), ("service_manager", 32)):
        if isinstance(h.get(k), str):
            out[k] = clean_text(h[k], n)
    if isinstance(h.get("is_root"), bool):
        out["is_root"] = h["is_root"]
    if isinstance(h.get("checks"), list):
        out["checks"] = [{"name": clean_text(c.get("name"), 40), "ok": bool(c.get("ok")), "detail": clean_text(c.get("detail"), 160)} for c in h["checks"][:20] if isinstance(c, dict)]
    return json.dumps(out)[:4000]


def progress(db, lock, token, body, now=None):
    """A report from the host-side script, authenticated by the deployment's token. -> {ok, status, next}. `next` is 'abort' once the deployment is cancelled or over,
    so cancelling in the console is observable on the host."""
    now = time.time() if now is None else now
    phase = str(body.get("phase", ""))
    if phase not in PHASE_RULES:
        raise DeployError(400, "unknown phase", "bad_phase")
    with Tx(db, lock):
        t = db.execute("SELECT id,revoked,expires,deployment_id FROM tokens WHERE token_hash=?", (sha(str(token)),)).fetchone()
        if not t or not t[3]:
            raise DeployError(401, "invalid deployment credential", "bad_token")
        r = _row(db, t[3])
        d = dict(zip(KEYS, r))
        if t[1] or t[2] < now:
            if d["status"] in TERMINAL:                    # e.g. a late "installed" after the check-in already succeeded, or a report after a cancel: told to stop, not an error
                if phase == "cleanup_done" and d["status"] != "succeeded" and now - d["updated"] < 86400:
                    _event(db, d["id"], now, phase, d["status"], clean_text(body.get("detail", "")) or "cleanup reported by the host")     # event only: a revoked token can still say "I cleaned up"
                    return {"ok": True, "status": d["status"], "next": "abort"}
                return {"ok": False, "status": d["status"], "next": "abort"}
            raise DeployError(401, "deployment credential revoked or expired", "bad_token")
        allowed, to = PHASE_RULES[phase]
        if d["status"] not in allowed:
            if d["status"] in TERMINAL and phase != "cleanup_done":
                return {"ok": False, "status": d["status"], "next": "abort"}
            raise DeployError(409, "phase %s is not allowed while the deployment is %s" % (phase, d["status"]), "bad_transition")
        seen = db.execute("SELECT 1 FROM deployment_events WHERE deployment_id=? AND phase=? AND status=?", (d["id"], phase, d["status"])).fetchone()
        info = _host_info(body.get("host"))
        extra = {"last_progress": now}
        if info:
            extra["host_info"] = info
        detail, code = clean_text(body.get("detail", "")), ""
        status = d["status"]
        if phase == "failed":
            code = body.get("code") if body.get("code") in FAIL_CODES else "other"
            status = "failed"
            _revoke_token(db, d["token_id"])
        elif phase == "preflight_ok" and d["mode"] == "check":
            status = "succeeded"
            extra["confirmed_at"] = now
            detail = detail or "prerequisites met; nothing was installed"
            _revoke_token(db, d["token_id"])
        elif to:
            status = to
        if phase == "installed" and d["status"] == "installing" and not d["agent_id"] and d["asset_id"] and db.execute("SELECT 1 FROM agents WHERE agent_id=? AND revoked=0", (d["asset_id"],)).fetchone():
            # an upgrade of an already-enrolled host: the agent keeps its identity, so there is no new enrolment to link. It is the host's EXISTING agent that must now check in with the new version.
            status = "awaiting_checkin"
            extra["agent_id"] = d["asset_id"]
            detail = detail or "installer finished; waiting for the existing agent to report the new version"
        if phase == "cleanup_done":
            _event(db, d["id"], now, phase, d["status"], detail or "cleanup reported by the host")
            db.execute("UPDATE deployments SET updated=? WHERE id=?", (now, d["id"]))
        elif not seen or status != d["status"]:
            _set(db, d["id"], now, status, detail or phase.replace("_", " "), code, **extra)
            _event(db, d["id"], now, phase, status, detail or code)
        else:
            db.execute("UPDATE deployments SET last_progress=? WHERE id=?", (now, d["id"]))
        out_status = status
    return {"ok": True, "status": out_status, "next": "abort" if out_status in ("failed", "cancelled", "timed_out") else "continue"}


def consume_enroll_token(db, lock, token_hash, now=None):
    """Atomically use one enrollment. -> (token id, kind, scope, deployment_id) or raises DeployError. A deployment token that is a prerequisite-check token, is for a cancelled or
    finished deployment, or was already used cannot enroll anything. The single UPDATE ... WHERE is the replay barrier: two simultaneous requests cannot both pass it."""
    now = time.time() if now is None else now
    with Tx(db, lock):
        r = db.execute("SELECT id,kind,scope,purpose,deployment_id FROM tokens WHERE token_hash=?", (token_hash,)).fetchone()
        if not r:
            raise DeployError(401, "invalid, expired or exhausted enrollment token", "bad_token")
        if r[3] == "check":
            raise DeployError(403, "this token is for a prerequisite check and cannot enroll an agent", "check_token")
        if r[4]:
            d = db.execute("SELECT status FROM deployments WHERE id=?", (r[4],)).fetchone()
            if not d or d[0] not in ("queued", "connecting", "installing"):
                raise DeployError(401, "invalid, expired or exhausted enrollment token", "bad_token")
        cur = db.execute("UPDATE tokens SET uses=uses+1 WHERE id=? AND revoked=0 AND (expires IS NULL OR expires>=?) AND (max_uses IS NULL OR max_uses=0 OR uses<max_uses)", (r[0], now))
        if cur.rowcount != 1:
            raise DeployError(401, "invalid, expired or exhausted enrollment token", "bad_token")
    return r[0], r[1], r[2], r[4] or ""


def link_enrollment(db, lock, dep_id, agent_id, now=None):
    now = time.time() if now is None else now
    if not dep_id:
        return
    with Tx(db, lock):
        r = db.execute("SELECT status,checkin_s FROM deployments WHERE id=?", (dep_id,)).fetchone()
        if r and r[0] in ("queued", "connecting", "installing"):
            _set(db, dep_id, now, "awaiting_checkin", "the agent enrolled; waiting for its first heartbeat", "", agent_id=agent_id, enrolled_at=now, last_progress=now)
            _event(db, dep_id, now, "enrolled", "awaiting_checkin", "agent %s enrolled" % agent_id)


def checkin(db, lock, agent_id, heartbeat, now=None):
    """Called with the first authenticated heartbeat of an agent that enrolled through a deployment. Success is declared ONLY here: the agent must report the version the
    deployment installed and a working secure transport. -> new status or None."""
    now = time.time() if now is None else now
    with Tx(db, lock):
        r = db.execute("SELECT id,version,status,token_id,enrolled_at FROM deployments WHERE agent_id=? AND status='awaiting_checkin'", (agent_id,)).fetchone()
        if not r:
            return None
        ver = clean_text(((heartbeat.get("agent") or {}).get("version")), 64)
        p = heartbeat.get("payload") or {}
        tls = bool((p.get("tls") or {}).get("enabled"))
        collectors = [clean_text(c, 40) for c in (p.get("collectors") or [])[:30] if isinstance(c, str)]
        stats = p.get("stats") or {}
        health = {"version": ver, "tls": tls, "collectors": collectors, "uptime_s": p.get("uptime_s") if isinstance(p.get("uptime_s"), int) else None,
                  "spool_batches": stats.get("spool_batches") if isinstance(stats.get("spool_batches"), int) else None, "last_error": clean_text(stats.get("last_error", ""), 80)}
        if ver != r[1] and not r[4]:
            # the host's EXISTING agent (upgrade path) may still send heartbeats before the restart: wait for the new version, say what it reports now, and let the timeout decide
            _set(db, r[0], now, "awaiting_checkin", "the agent still reports version %s; waiting for %s" % (ver or "unknown", r[1]), "", health=json.dumps(health))
            return None
        if ver != r[1]:
            _set(db, r[0], now, "failed", "the agent checked in with version %s but %s was deployed" % (ver or "unknown", r[1]), "version_mismatch", health=json.dumps(health), last_progress=now)
            _event(db, r[0], now, "checkin", "failed", "version %s, expected %s" % (ver, r[1]))
            return "failed"
        if not tls or not collectors:
            why = "the agent runs without a secure transport (spool-only)" if not tls else "the agent reports no enabled collectors"
            _set(db, r[0], now, "failed", why, "agent_unhealthy", health=json.dumps(health), last_progress=now)
            _event(db, r[0], now, "checkin", "failed", why)
            return "failed"
        _set(db, r[0], now, "succeeded", "the agent checked in: version %s, secure transport, %d collector(s)" % (ver, len(collectors)), "", confirmed_at=now, health=json.dumps(health), last_progress=now)
        _event(db, r[0], now, "checkin", "succeeded", "version %s, %d collector(s)" % (ver, len(collectors)))
        _revoke_token(db, r[3])
        return "succeeded"


def pending_agents(db, lock):
    with lock:
        return set(r[0] for r in db.execute("SELECT agent_id FROM deployments WHERE status='awaiting_checkin' AND agent_id!=''").fetchall())


def cancel(db, lock, dep_id, by, now=None):
    """Stops an open deployment: the token is revoked (nothing can enroll or report with it any more) and an agent that enrolled but was never confirmed is revoked too.
    Files the script already put on the host are NOT touched: the console offers the matching uninstall command (docs/agent-deployment.md). -> (deployment, revoked agent id or '')"""
    now = time.time() if now is None else now
    with Tx(db, lock):
        r = _row(db, dep_id)
        if not r:
            raise DeployError(404, "deployment not found", "not_found")
        d = dict(zip(KEYS, r))
        if d["status"] not in ACTIVE:
            raise DeployError(409, "the deployment is already %s" % d["status"], "bad_transition")
        _revoke_token(db, d["token_id"])
        revoked = ""
        if d["agent_id"] and d["enrolled_at"]:                  # never revoke a working agent that was only being upgraded
            db.execute("UPDATE agents SET revoked=1 WHERE agent_id=?", (d["agent_id"],))
            revoked = d["agent_id"]
        _set(db, dep_id, now, "cancelled", "cancelled by %s" % clean_text(by, 64), "")
        _event(db, dep_id, now, "cancelled", "cancelled", "by %s%s" % (clean_text(by, 64), "; agent %s revoked" % revoked if revoked else ""))
        return _view(_row(db, dep_id)), revoked


def reconcile(db, lock, now=None):
    """Closes deployments nobody is progressing: the command was never run, the host went quiet half way, or the agent enrolled but never checked in. Safe to run repeatedly
    and from several processes (every change is conditional on the state it read). -> number of deployments closed."""
    now = time.time() if now is None else now
    n = 0
    with Tx(db, lock):
        rows = db.execute("SELECT id,status,expires,stall_s,checkin_s,last_progress,enrolled_at,token_id FROM deployments WHERE status IN ('queued','connecting','installing','awaiting_checkin')").fetchall()
        for dep_id, st, expires, stall, checkin_s, last, enrolled, tid in rows:
            why = code = ""
            if st == "queued" and expires < now:
                why, code = "the command was not run on the host before the token expired", "other"
            elif st in ("connecting", "installing") and now - last > stall:
                why, code = "the host stopped reporting; the installation may be partial: run the cleanup command on the host and retry", "other"
            elif st == "awaiting_checkin" and now - (enrolled or last) > checkin_s:
                why, code = "the agent enrolled but never checked in (offline, blocked outbound traffic or crashed): check its log, then retry or cancel", "agent_unhealthy"
            if why:
                _set(db, dep_id, now, "timed_out", why, code)
                _event(db, dep_id, now, "timed_out", "timed_out", why)
                _revoke_token(db, tid)
                n += 1
    return n


def retry(db, lock, dep_id, by, overrides=None, now=None):
    """A new attempt for a failed, timed-out or cancelled deployment: new id, new single-use token, same target and package unless overridden. -> create() result."""
    now = time.time() if now is None else now
    with lock:
        r = _row(db, dep_id)
    if not r:
        raise DeployError(404, "deployment not found", "not_found")
    d = _view(r)
    if d["status"] not in ("failed", "timed_out", "cancelled"):
        raise DeployError(409, "only a failed, timed-out or cancelled deployment can be retried (this one is %s)" % d["status"], "bad_transition")
    if d["attempt"] >= 5:
        raise DeployError(409, "retry limit reached (5 attempts): create a new deployment after fixing the cause", "retry_limit")
    p = {"target_kind": d["target_kind"], "target_label": d["target_label"], "asset_id": d["asset_id"], "platform": d["platform"], "arch": d["arch"], "mode": d["mode"],
         "version": d["version"], "package_sha256": d["package_sha256"], "profile": d["profile"], "requested_by": by, "parent_id": d["id"], "attempt": d["attempt"] + 1}
    p.update(overrides or {})
    return create(db, lock, p, now)
