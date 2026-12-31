"""The queue of signed response commands (docs/response-channel-design.md, Phase 3e-2). It lives in ingest's own SQLite file, beside the agents and tokens it depends on.

Ingest is NOT trusted by the design: it stores and hands out commands, nothing more. It does not sign, and a command it holds can be used only if the responder's own check of the signature,
its own agent id, the clock and its local allow-list passes. The shape and lifetime are still checked here so that junk never sits in the queue, and a command can only be queued for a
RESPONDER identity that exists, is not revoked and serves exactly the host the command names.

States: queued -> delivered (handed to the responder once) -> completed | failed | rejected (the responder's own report). queued -> expired when nobody fetched it in time.
A command is handed out at most once (one conditional UPDATE decides it); a lost reply is not retried, the action must be requested again."""
import json
import time

from siemcommon import cmdenv as E

DELIVERED_NO_RESULT_S = 1800                  # a delivered command with no report after this is shown as "no result" (the responder may have died)
RESULT_STATUSES = ("completed", "failed", "rejected")
REJECT_REASONS = tuple(E.REASONS) + ("unsupported", "error")
LIST_LIMIT = 100


class QueueError(Exception):
    def __init__(self, status, code, message):
        Exception.__init__(self, message)
        self.status, self.code, self.message = status, code, message


SCHEMA = """
CREATE TABLE IF NOT EXISTS commands(cmd_id TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL, agent_id TEXT NOT NULL, asset_id TEXT NOT NULL, wire TEXT NOT NULL,
  issued INTEGER NOT NULL, not_after INTEGER NOT NULL, state TEXT NOT NULL, queued_at REAL NOT NULL, delivered_at REAL, finished_at REAL, reason TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS commands_agent_state ON commands(agent_id, state);
"""


def init_schema(db):
    db.executescript(SCHEMA)


KEYS = ("cmd_id", "action_id", "agent_id", "asset_id", "wire", "issued", "not_after", "state", "queued_at", "delivered_at", "finished_at", "reason", "detail")


def _row(r):
    return dict(zip(KEYS, r)) if r else None


def view(row, now):
    """what the console is shown: the wire is left out, and 'queued' / 'delivered' are refined by the clock"""
    state = row["state"]
    if state == "queued" and now > row["not_after"] + E.CLOCK_SKEW_S:
        state = "expired"
    elif state == "delivered" and now > row["delivered_at"] + DELIVERED_NO_RESULT_S:
        state = "no_result"
    return {"cmd_id": row["cmd_id"], "action_id": row["action_id"], "agent_id": row["agent_id"], "asset_id": row["asset_id"], "state": state, "issued": row["issued"], "not_after": row["not_after"],
            "queued_at": row["queued_at"], "delivered_at": row["delivered_at"], "finished_at": row["finished_at"], "reason": row["reason"] or "", "detail": row["detail"] or ""}


def responder_for(db, lock, asset_id):
    """the newest responder identity that serves this host and is not revoked -> agent id or None"""
    with lock:
        r = db.execute("SELECT agent_id FROM agents WHERE kind='responder' AND scope=? AND revoked=0 ORDER BY created DESC LIMIT 1", (asset_id,)).fetchone()
    return r[0] if r else None


def enqueue(db, lock, wire, now=None):
    """-> {state, cmd_id, created: bool}. Raises QueueError. Idempotent for the very same command (a retry after a lost reply)."""
    now = time.time() if now is None else now
    if not isinstance(wire, dict) or set(wire) != set(("v", "envelope", "key_id", "sig")) or wire.get("v") != E.FORMAT_VERSION:
        raise QueueError(400, "malformed", "not a command")
    env = wire["envelope"]
    bad = E.check_envelope(env)
    if bad:
        raise QueueError(400, "malformed", bad)
    if wire["key_id"] != env["key_id"] or not isinstance(wire["sig"], str) or not E._B64.match(wire["sig"]):
        raise QueueError(400, "malformed", "key id or signature is not in the documented form")
    if env["action"] not in E.ACTIONS:
        raise QueueError(400, "unsupported", "unknown action")
    bad = E.check_params(env["action"], env["params"])
    if bad:
        raise QueueError(400, "bad_params", bad)
    if not 0 < env["not_after"] - env["issued_at"] <= E.MAX_LIFETIME_S:
        raise QueueError(400, "bad_lifetime", "a command lives at most %d seconds" % E.MAX_LIFETIME_S)
    if now > env["not_after"]:
        raise QueueError(409, "expired", "the command has already expired")
    if env["issued_at"] > now + E.CLOCK_SKEW_S:
        raise QueueError(400, "bad_lifetime", "issued in the future")
    text = E.canonical(wire).decode("ascii")
    with lock:
        agent = db.execute("SELECT kind, scope, revoked FROM agents WHERE agent_id=?", (env["agent_id"],)).fetchone()
        if not agent or agent[0] != "responder" or agent[2] or agent[1] != env["asset_id"]:
            raise QueueError(409, "no_responder", "no active responder identity serves that host with that id")
        same = db.execute("SELECT %s FROM commands WHERE cmd_id=? OR action_id=?" % ",".join(KEYS), (env["cmd_id"], env["action_id"])).fetchall()
        if same:
            old = _row(same[0])
            if len(same) == 1 and old["cmd_id"] == env["cmd_id"] and old["wire"] == text:
                return {"state": view(old, now)["state"], "cmd_id": old["cmd_id"], "created": False}
            raise QueueError(409, "already_queued", "this action or command id already has a different command")
        db.execute("INSERT INTO commands(cmd_id,action_id,agent_id,asset_id,wire,issued,not_after,state,queued_at) VALUES(?,?,?,?,?,?,?,?,?)",
                   (env["cmd_id"], env["action_id"], env["agent_id"], env["asset_id"], text, env["issued_at"], env["not_after"], "queued", now))
    return {"state": "queued", "cmd_id": env["cmd_id"], "created": True}


def claim_for(db, lock, agent_id, now=None, limit=1):
    """hand out this responder's waiting commands, each AT MOST ONCE -> [wire dict]. Commands that nobody fetched in time are marked expired instead."""
    now = time.time() if now is None else now
    out = []
    with lock:
        db.execute("UPDATE commands SET state='expired', finished_at=? WHERE state='queued' AND not_after + ? < ?", (now, E.CLOCK_SKEW_S, now))
        for r in db.execute("SELECT cmd_id, wire FROM commands WHERE agent_id=? AND state='queued' ORDER BY issued LIMIT ?", (agent_id, int(limit))).fetchall():
            cur = db.execute("UPDATE commands SET state='delivered', delivered_at=? WHERE cmd_id=? AND state='queued'", (now, r[0]))
            if cur.rowcount == 1:
                out.append(json.loads(r[1]))
    return out


def record_result(db, lock, agent_id, cmd_id, status, reason="", detail="", now=None):
    """the responder's own report. Only the responder the command was handed to may report, only once; the same report again is accepted (a retry), a different one is not."""
    now = time.time() if now is None else now
    if status not in RESULT_STATUSES:
        raise QueueError(400, "bad_status", "status must be one of " + ", ".join(RESULT_STATUSES))
    if not isinstance(cmd_id, str) or not E._HEX32.match(cmd_id):
        raise QueueError(400, "bad_request", "cmd_id is not valid")
    reason = reason if isinstance(reason, str) else ""
    if status == "rejected" and reason not in REJECT_REASONS:
        raise QueueError(400, "bad_reason", "a rejection needs one of the documented reasons")
    if status != "rejected":
        reason = ""
    detail = detail if isinstance(detail, str) else ""
    detail = "".join(c for c in detail if c >= " " and c != "\x7f")[:500]
    with lock:
        r = _row(db.execute("SELECT %s FROM commands WHERE cmd_id=?" % ",".join(KEYS), (cmd_id,)).fetchone())
        if not r or r["agent_id"] != agent_id:
            raise QueueError(404, "not_found", "no such command for this responder")          # the same answer for 'not yours': nothing is revealed about other hosts
        if r["state"] in RESULT_STATUSES:
            if r["state"] == status and (r["reason"] or "") == reason:
                return {"state": status, "recorded": False}
            raise QueueError(409, "already_reported", "a result was already recorded")
        if r["state"] != "delivered":
            raise QueueError(409, "not_delivered", "the command was not handed to this responder")
        db.execute("UPDATE commands SET state=?, finished_at=?, reason=?, detail=? WHERE cmd_id=? AND state='delivered'", (status, now, reason, detail, cmd_id))
    return {"state": status, "recorded": True}


def lookup(db, lock, action_id=None, cmd_id=None, now=None):
    now = time.time() if now is None else now
    with lock:
        if cmd_id:
            r = db.execute("SELECT %s FROM commands WHERE cmd_id=?" % ",".join(KEYS), (cmd_id,)).fetchone()
        else:
            r = db.execute("SELECT %s FROM commands WHERE action_id=?" % ",".join(KEYS), (action_id,)).fetchone()
    return view(_row(r), now) if r else None


def recent(db, lock, asset_id=None, now=None):
    now = time.time() if now is None else now
    with lock:
        if asset_id:
            rows = db.execute("SELECT %s FROM commands WHERE asset_id=? ORDER BY queued_at DESC LIMIT ?" % ",".join(KEYS), (asset_id, LIST_LIMIT)).fetchall()
        else:
            rows = db.execute("SELECT %s FROM commands ORDER BY queued_at DESC LIMIT ?" % ",".join(KEYS), (LIST_LIMIT,)).fetchall()
    return [view(_row(r), now) for r in rows]
