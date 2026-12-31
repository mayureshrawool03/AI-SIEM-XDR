"""Signed response commands (docs/response-channel-design.md): the command format and everything a HOST needs to decide whether to obey one.

Standard library only, and written without Python-3-only syntax, because the responder (a single file that runs as root on a host) embeds this code. Python 2.7 is NOT verified (no interpreter
here), like the agent. The signer side (services/signer) imports this too, so both sides use ONE definition of the format.

Format. A command is {"v": 1, "envelope": {...}, "key_id": "<16 hex>", "sig": "<base64 Ed25519>"}. The signature is over  DOMAIN + canonical(envelope):
  * DOMAIN is b"KAVACH-CMD-v1\\n": a signature made for a command can never be a valid signature for anything else (agent packages use another key and another domain);
  * canonical = JSON, keys sorted, no spaces, ASCII only: both sides produce the same bytes.
The envelope has exactly these keys (anything else is refused): v, cmd_id, action, params, agent_id, asset_id, action_id, issued_at, not_after (epoch seconds, integers), nonce,
requested_by, approved_by, dispatched_by, key_id. The action and its parameters are a CLOSED list: nothing the server sends is ever run as text.

The Ed25519 verification below follows RFC 8032 section 5.1.7 and is STRICT: it rejects a signature whose S is not below the group order (malleability), a point encoding that is not
canonical, and a public key of small order. It only verifies; the secret key is never handled here, so timing of this code reveals nothing secret."""
import base64
import binascii
import hashlib
import json
import re

DOMAIN = b"KAVACH-CMD-v1\n"
MAX_LIFETIME_S = 300                 # a command lives at most five minutes
CLOCK_SKEW_S = 60                    # how far a host's clock may differ from the signer's
FORMAT_VERSION = 1

# the closed list of actions and their parameters. First release: one read-only action.
TRIAGE_SECTIONS = ("processes", "sockets", "logins", "scheduled", "accounts", "ssh_keys", "tmp")
ACTIONS = {"collect_triage": {"sections": TRIAGE_SECTIONS}}

_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ACTION_ID = re.compile(r"^RA-[0-9A-F]{10}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_B64 = re.compile(r"^[A-Za-z0-9+/]{86}==$")                   # a 64-byte signature is exactly 88 characters of base64
_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,100}$")
ENVELOPE_KEYS = ("v", "cmd_id", "action", "params", "agent_id", "asset_id", "action_id", "issued_at", "not_after", "nonce", "requested_by", "approved_by", "dispatched_by", "key_id")

REASONS = ("malformed", "unknown_key", "bad_signature", "wrong_agent", "expired", "not_yet_valid", "too_long_lived", "action_disabled", "bad_params", "replay")


# ------------------------------------------------------------------ Ed25519 (verify only)
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)                                      # sqrt(-1)


def _le_int(b):
    return int(binascii.hexlify(bytes(b)[::-1]), 16) if len(b) else 0


def _le_bytes(n, length):
    return binascii.unhexlify(("%0" + str(length * 2) + "x") % n)[::-1]


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _I % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decode_point(b):
    """32 bytes -> extended point (X, Y, Z, T), or None when it is not a canonical encoding of a point on the curve"""
    if len(b) != 32:
        return None
    n = _le_int(b)
    sign, y = n >> 255, n & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    C, D = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, pt):
    r, q = (0, 1, 1, 0), pt
    while s > 0:
        if s & 1:
            r = _add(r, q)
        q = _add(q, q)
        s >>= 1
    return r


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_recover_x(_BY, 0), _BY, 1, _recover_x(_BY, 0) * _BY % _P)


def _small_order(pt):
    return _equal(_mul(8, pt), (0, 1, 1, 0))


def ed25519_verify(public, signature, message):
    """True only for a valid, canonical signature by this public key. Never raises."""
    try:
        public, signature, message = bytes(public), bytes(signature), bytes(message)
        if len(public) != 32 or len(signature) != 64:
            return False
        A, R = _decode_point(public), _decode_point(signature[:32])
        if A is None or R is None or _small_order(A):
            return False
        s = _le_int(signature[32:])
        if s >= _Q:
            return False
        k = _le_int(hashlib.sha512(signature[:32] + public + message).digest()) % _Q
        return _equal(_mul(s, _B), _add(R, _mul(k, A)))
    except Exception:
        return False


# ------------------------------------------------------------------ format
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def signed_bytes(envelope):
    return DOMAIN + canonical(envelope)


def key_id_of(public):
    return hashlib.sha256(bytes(public)).hexdigest()[:16]


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def check_params(action, params):
    """-> error text or ''. Parameters are a closed schema: nothing else is accepted."""
    spec = ACTIONS.get(action)
    if spec is None:
        return "unknown action"
    if not isinstance(params, dict) or set(params) != set(spec):
        return "parameters must be exactly: " + ", ".join(sorted(spec))
    if action == "collect_triage":
        s = params["sections"]
        if not isinstance(s, list) or not 1 <= len(s) <= len(TRIAGE_SECTIONS) or len(set(s)) != len(s) or any(x not in TRIAGE_SECTIONS for x in s):
            return "sections must be a non-empty list of distinct names from: " + ", ".join(TRIAGE_SECTIONS)
    return ""


def check_envelope(env):
    """structure only (no signature, no clock): -> error text or ''"""
    if not isinstance(env, dict) or set(env) != set(ENVELOPE_KEYS):
        return "the envelope must have exactly the documented keys"
    if env["v"] != FORMAT_VERSION or not _is_int(env["v"]):
        return "unsupported format version"
    for k, rx in (("cmd_id", _HEX32), ("nonce", _HEX32), ("key_id", _HEX16)):
        if not isinstance(env[k], str) or not rx.match(env[k]):
            return "%s is not valid" % k
    for k in ("agent_id", "asset_id"):
        if not isinstance(env[k], str) or not _ID.match(env[k]):
            return "%s is not valid" % k
    if not isinstance(env["action_id"], str) or not _ACTION_ID.match(env["action_id"]):
        return "action_id is not valid"
    for k in ("requested_by", "approved_by", "dispatched_by"):
        if not isinstance(env[k], str) or not _NAME.match(env[k]):
            return "%s is not valid" % k
    if not isinstance(env["action"], str):
        return "action is not valid"
    if not _is_int(env["issued_at"]) or not _is_int(env["not_after"]) or env["issued_at"] <= 0:
        return "times must be whole epoch seconds"
    if not isinstance(env["params"], dict):
        return "params must be an object"
    return ""


def encode_command(envelope, key_id, signature):
    """the wire form (the signer calls this)"""
    return {"v": FORMAT_VERSION, "envelope": envelope, "key_id": key_id, "sig": base64.b64encode(signature).decode("ascii")}


class Verdict(object):
    def __init__(self, ok, reason="", detail="", envelope=None):
        self.ok, self.reason, self.detail, self.envelope = ok, reason, detail, envelope

    def __repr__(self):
        return "Verdict(%s%s)" % ("ok" if self.ok else self.reason, "" if self.ok else ": " + self.detail)


def verify_command(wire, pinned, own_agent_id, now, enabled_actions, seen=None):
    """Decide whether a host may obey this command. pinned: {key_id: 32-byte public key} (the host's OWN configuration, never fetched from the server). enabled_actions: what this host's
    local configuration allows (empty by default). seen: an object with claim(cmd_id, not_after) -> True the first time, False for a replay; it is asked LAST, so a command that fails any
    other check is not consumed. Order: shape, key, signature, and only then (the content is now trusted) agent, time, lifetime, action, parameters, replay."""
    def no(reason, detail=""):
        return Verdict(False, reason, detail)
    if not isinstance(wire, dict) or set(wire) != set(("v", "envelope", "key_id", "sig")) or wire.get("v") != FORMAT_VERSION:
        return no("malformed", "not a command")
    env, kid, sig_b64 = wire["envelope"], wire["key_id"], wire["sig"]
    if not isinstance(kid, str) or not isinstance(sig_b64, str) or len(sig_b64) > 200:
        return no("malformed", "key_id or sig")
    bad = check_envelope(env)
    if bad:
        return no("malformed", bad)
    if env["key_id"] != kid:
        return no("malformed", "key_id differs between command and envelope")
    pub = pinned.get(kid)
    if pub is None:
        return no("unknown_key", kid)
    if not _B64.match(sig_b64):
        return no("malformed", "signature encoding")
    try:
        sig = base64.b64decode(sig_b64.encode("ascii"))
    except Exception:
        return no("malformed", "signature encoding")
    if not ed25519_verify(pub, sig, signed_bytes(env)):
        return no("bad_signature")
    if env["agent_id"] != own_agent_id:
        return no("wrong_agent", env["agent_id"])
    if env["not_after"] - env["issued_at"] > MAX_LIFETIME_S or env["not_after"] <= env["issued_at"]:
        return no("too_long_lived", "%ds" % (env["not_after"] - env["issued_at"]))
    if now > env["not_after"] + CLOCK_SKEW_S:
        return no("expired")
    if now < env["issued_at"] - CLOCK_SKEW_S:
        return no("not_yet_valid")
    if env["action"] not in ACTIONS or env["action"] not in enabled_actions:
        return no("action_disabled", env["action"][:40])
    bad = check_params(env["action"], env["params"])
    if bad:
        return no("bad_params", bad)
    if seen is not None and not seen.claim(env["cmd_id"], env["not_after"]):
        return no("replay")
    return Verdict(True, "", "", env)

