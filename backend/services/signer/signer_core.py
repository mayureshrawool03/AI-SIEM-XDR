"""The signer (docs/response-channel-design.md): the ONLY place that can make a command a host will obey. It signs one command for one approved action, and refuses everything else.

What it checks itself (it does not just trust the API): the action exists and is read from the stored record, the action is one this release can run, a real person other than the requester
approved it (a low-impact auto-approval is not enough), the dispatcher is a third party relative to the approver, the approval is recent, the target host has a registered responder, the action
has not been signed before (a durable ledger: one command per action, ever), and the signing rate is under the limit.

What it cannot protect against, stated plainly: an attacker who controls BOTH the API and the response_actions table can write a convincing approval. Protection against that needs approvers to
sign with keys the server never holds (a later option, see the design). The signer's checks defeat API bugs, stolen user tokens and accidents, not a full compromise of the API's database rights.

Pure logic: the stores are injected, so the rules are tested without a database or a network."""
import base64
import binascii
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.join(HERE, ".."), os.path.join(HERE, "..", "common")):
    if p not in sys.path:
        sys.path.insert(0, p)
from siemcommon import cmdenv as E  # noqa: E402

SUPPORTED = "collect_triage"
APPROVAL_MAX_AGE_S = 24 * 3600
DEFAULT_TTL_S = 300
RATE_PER_MINUTE = 20
PER_AGENT_PER_HOUR = 6
_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,100}$")


def _rand_hex():
    return binascii.hexlify(os.urandom(16)).decode("ascii")


class Refused(Exception):
    """a refusal the caller is told about (code is stable, message is for people)"""

    def __init__(self, code, message, status=403):
        Exception.__init__(self, message)
        self.code, self.status = code, status


# ------------------------------------------------------------------ key
class Signer(object):
    """Ed25519 signing through the `cryptography` package (constant-time, maintained): never hand-rolled code for the SECRET key."""

    def __init__(self, seed32):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            raise RuntimeError("the signer needs the 'cryptography' package (pip install cryptography)")
        if len(seed32) != 32:
            raise ValueError("the key must be a 32-byte Ed25519 seed")
        self._key = Ed25519PrivateKey.from_private_bytes(bytes(seed32))
        self.public = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = E.key_id_of(self.public)

    def sign(self, message):
        return self._key.sign(bytes(message))

    @classmethod
    def from_file(cls, path):
        """the key file holds the 32-byte seed as base64 (one line). It must not be accessible by others, nor writable by its group."""
        st = os.stat(path)
        if st.st_mode & 0o027:         # any access for "others", or write access for the group, is refused. Group READ is allowed: Kubernetes mounts a Secret group-readable (fsGroup), and the group is the service's own
            raise RuntimeError("the signing key file %s is accessible by other users or writable by its group (mode %o): use mode 600, or 440 for a group the service runs as" % (path, st.st_mode & 0o777))
        with open(path, "rb") as f:
            return cls(base64.b64decode(f.read().strip()))


def generate_key_file(path):
    """new random key -> file (mode 0600, refuses to overwrite). Returns the PUBLIC part to give to responders: {key_id, public_b64}"""
    seed = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64encode(seed) + b"\n")
    s = Signer(seed)
    return {"key_id": s.key_id, "public_b64": base64.b64encode(s.public).decode("ascii")}


# ------------------------------------------------------------------ ledger: one command per action, ever
class Ledger(object):
    """SQLite on the signer's own volume. The UNIQUE action_id is what makes a second signature for the same action impossible, even after a restart or from two signer processes."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")             # a claim survives a crash or power loss: the ledger is what keeps an action from being signed twice
        self.db.execute("CREATE TABLE IF NOT EXISTS issued (action_id TEXT PRIMARY KEY, cmd_id TEXT NOT NULL, agent_id TEXT NOT NULL, issued_at INTEGER NOT NULL, not_after INTEGER NOT NULL, "
                        "approved_by TEXT NOT NULL, dispatched_by TEXT NOT NULL, key_id TEXT NOT NULL)")

    def recent(self, since, agent_id=None):
        with self.lock:
            if agent_id is None:
                return self.db.execute("SELECT count(*) FROM issued WHERE issued_at >= ?", (since,)).fetchone()[0]
            return self.db.execute("SELECT count(*) FROM issued WHERE issued_at >= ? AND agent_id = ?", (since, agent_id)).fetchone()[0]

    def claim(self, env):
        """record the issue BEFORE the signature leaves: -> False when this action already has a command"""
        with self.lock:
            try:
                self.db.execute("INSERT INTO issued VALUES (?,?,?,?,?,?,?,?)", (env["action_id"], env["cmd_id"], env["agent_id"], env["issued_at"], env["not_after"], env["approved_by"], env["dispatched_by"], env["key_id"]))
                return True
            except sqlite3.IntegrityError:
                return False

    def release(self, action_id, cmd_id):
        """signing itself failed: let the action be dispatched again (nothing was handed out)"""
        with self.lock:
            self.db.execute("DELETE FROM issued WHERE action_id = ? AND cmd_id = ?", (action_id, cmd_id))

    def get(self, action_id):
        with self.lock:
            r = self.db.execute("SELECT cmd_id, agent_id, issued_at, not_after, approved_by, dispatched_by FROM issued WHERE action_id = ?", (action_id,)).fetchone()
        return dict(zip(("cmd_id", "agent_id", "issued_at", "not_after", "approved_by", "dispatched_by"), r)) if r else None


# ------------------------------------------------------------------ the decision
def authorize_and_sign(req, actions, responders, ledger, signer, now=None, enabled=True):
    """req = {action_id, dispatcher, params?, ttl_s?}.  actions(action_id) -> the stored response_actions row as a dict (with updated_epoch) or None.
    responders(asset_id) -> the agent id of the responder registered for that host, or None.   -> the wire command, or raises Refused."""
    now = int(time.time() if now is None else now)
    if not enabled:
        raise Refused("dispatch_disabled", "response dispatch is switched off (RESPONSE_DISPATCH_ENABLED)", 503)
    if not isinstance(req, dict) or set(req) - {"action_id", "dispatcher", "params", "ttl_s"}:
        raise Refused("bad_request", "unexpected fields", 400)
    action_id, dispatcher = req.get("action_id"), req.get("dispatcher")
    if not isinstance(action_id, str) or not E._ACTION_ID.match(action_id):
        raise Refused("bad_request", "action_id is not valid", 400)
    if not isinstance(dispatcher, str) or not _NAME.match(dispatcher):
        raise Refused("bad_request", "dispatcher is not valid", 400)
    row = actions(action_id)
    if not row:
        raise Refused("not_found", "no such action", 404)
    if row.get("action") != SUPPORTED:
        raise Refused("action_not_supported", "this release can only dispatch %s" % SUPPORTED)
    if row.get("status") != "approved":
        raise Refused("not_approved", "the action is %s, not approved" % row.get("status"), 409)
    approver, requester = str(row.get("decided_by") or ""), str(row.get("requested_by") or "")
    if not approver or approver.lower().startswith("auto") or not _NAME.match(approver):
        raise Refused("no_human_approval", "the action was not approved by a person")
    if approver == requester:
        raise Refused("self_approved", "the requester approved their own action")
    if dispatcher == approver:
        raise Refused("dispatcher_is_approver", "the dispatcher must be a different person from the approver")
    if now - int(row.get("updated_epoch") or 0) > APPROVAL_MAX_AGE_S:
        raise Refused("approval_stale", "the approval is older than %d hours: request it again" % (APPROVAL_MAX_AGE_S // 3600), 409)
    asset = str(row.get("asset_id") or "")
    if not E._ID.match(asset) or str(row.get("target")) != asset:
        raise Refused("bad_target", "the action does not name one host")
    agent = responders(asset)
    if not agent or not E._ID.match(agent):
        raise Refused("no_responder", "no responder is registered for this host", 409)
    params = req.get("params")
    params = {"sections": list(E.TRIAGE_SECTIONS)} if params is None else params
    bad = E.check_params(SUPPORTED, params)
    if bad:
        raise Refused("bad_params", bad, 400)
    ttl = req.get("ttl_s", DEFAULT_TTL_S)
    if not E._is_int(ttl) or not 30 <= ttl <= E.MAX_LIFETIME_S:
        raise Refused("bad_request", "ttl_s must be 30..%d" % E.MAX_LIFETIME_S, 400)
    if ledger.recent(now - 60) >= RATE_PER_MINUTE:
        raise Refused("rate_limited", "too many commands signed in the last minute", 429)
    if ledger.recent(now - 3600, agent) >= PER_AGENT_PER_HOUR:
        raise Refused("rate_limited", "too many commands for this host in the last hour", 429)
    env = {"v": E.FORMAT_VERSION, "cmd_id": _rand_hex(), "action": SUPPORTED, "params": params,
           "agent_id": agent, "asset_id": asset, "action_id": action_id, "issued_at": now, "not_after": now + ttl, "nonce": _rand_hex(), "requested_by": requester, "approved_by": approver,
           "dispatched_by": dispatcher, "key_id": signer.key_id}
    bad = E.check_envelope(env)
    if bad:
        raise Refused("bad_request", bad, 400)
    if not ledger.claim(env):
        raise Refused("already_dispatched", "this action already has a command: an action is dispatched once", 409)
    try:
        sig = signer.sign(E.signed_bytes(env))
    except Exception:
        ledger.release(action_id, env["cmd_id"])
        raise Refused("signing_failed", "the signature could not be made", 500)
    return E.encode_command(env, signer.key_id, sig)
