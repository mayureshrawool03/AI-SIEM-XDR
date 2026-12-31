"""Signed response commands, the HOST side (services/common/siemcommon/cmdenv.py): the pure-Python Ed25519 verifier and the rules a responder applies. Phase 3e-1.
Real-library and Node cross-checks need the `cryptography` package and `node`; without them those tests are skipped (and the RFC vectors and the matrix still run)."""
import ast
import base64
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time

import pytest

BACKEND = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
from siemcommon import cmdenv as E  # noqa: E402

CRYPTO = pytest.importorskip.__name__ and None
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    HAVE_LIB = True
except ImportError:
    HAVE_LIB = False
lib = pytest.mark.skipif(not HAVE_LIB, reason="needs the cryptography package")
NODE = shutil.which("node")

# RFC 8032 section 7.1, TEST 1 and TEST 2 (secret key, public key, message, signature)
RFC = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]
H = bytes.fromhex


def keypair(seed=None):
    k = Ed25519PrivateKey.from_private_bytes(seed or os.urandom(32))
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ------------------------------------------------------------------ Ed25519
@pytest.mark.parametrize("sk,pk,msg,sig", RFC)
def test_rfc_8032_vectors_verify_and_any_change_fails(sk, pk, msg, sig):
    assert E.ed25519_verify(H(pk), H(sig), H(msg))
    assert not E.ed25519_verify(H(pk), H(sig), H(msg) + b"x")
    flipped = bytearray(H(sig))
    flipped[10] ^= 1
    assert not E.ed25519_verify(H(pk), bytes(flipped), H(msg))
    assert not E.ed25519_verify(bytes([H(pk)[0] ^ 1]) + H(pk)[1:], H(sig), H(msg))


@lib
@pytest.mark.parametrize("sk,pk,msg,sig", RFC)
def test_the_rfc_vectors_are_what_the_real_library_produces(sk, pk, msg, sig):
    """guards the vectors themselves (typed by hand): an independent implementation must agree with them"""
    k, pub = keypair(H(sk))
    assert pub == H(pk) and k.sign(H(msg)) == H(sig)


def test_a_signature_with_a_non_canonical_S_is_refused_even_though_it_is_arithmetically_valid():
    """S and S+q verify the same equation; accepting both makes a signature malleable. RFC 8032 requires S < q."""
    sk, pk, msg, sig = RFC[0]
    s = int.from_bytes(H(sig)[32:], "little")
    mall = H(sig)[:32] + (s + E._Q).to_bytes(32, "little")
    assert not E.ed25519_verify(H(pk), mall, H(msg))


def test_small_order_public_keys_and_non_canonical_points_are_refused():
    identity = (1).to_bytes(32, "little")                                         # the neutral element: every "signature" R=identity, S=0 verifies for it in a lax verifier
    assert not E.ed25519_verify(identity, identity + bytes(32), b"anything")
    assert E._decode_point((E._P + 1).to_bytes(32, "little")) is None             # y >= p: a second encoding of y=1
    assert E._decode_point(b"\x01" * 31) is None and E._decode_point(b"") is None
    sk, pk, msg, sig = RFC[0]
    assert not E.ed25519_verify(H(pk), H(sig)[:32] + bytes(32), H(msg))
    for bad in (None, 5, "str", [1]):
        assert E.ed25519_verify(bad, H(sig), b"") is False and E.ed25519_verify(H(pk), bad, b"") is False        # never raises
    assert not E.ed25519_verify(H(pk)[:31], H(sig), b"") and not E.ed25519_verify(H(pk), H(sig)[:63], b"")


@lib
def test_random_signatures_by_the_real_library_verify_and_every_single_bit_change_fails():
    rnd = random.Random(8032)
    for _ in range(60):
        k, pub = keypair()
        msg = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(0, 200)))
        sig = k.sign(msg)
        assert E.ed25519_verify(pub, sig, msg)
        i = rnd.randrange(64)
        bad = bytearray(sig)
        bad[i] ^= 1 << rnd.randrange(8)
        assert not E.ed25519_verify(pub, bytes(bad), msg)
        if msg:
            m2 = bytearray(msg)
            m2[rnd.randrange(len(m2))] ^= 1 << rnd.randrange(8)
            assert not E.ed25519_verify(pub, sig, bytes(m2))
        assert not E.ed25519_verify(keypair()[1], sig, msg)


@pytest.mark.skipif(not NODE, reason="needs node")
def test_both_directions_against_nodes_crypto_an_independent_implementation(tmp_path):
    """Node signs, Python verifies; (with the library) Python signs, Node verifies"""
    js = r'''
const c = require('crypto'); const out = []; const given = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
for (let i = 0; i < 25; i++) { const { publicKey, privateKey } = c.generateKeyPairSync('ed25519'); const msg = c.randomBytes(i * 7); const sig = c.sign(null, msg, privateKey);
  out.push({ pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex'), msg: msg.toString('hex'), sig: sig.toString('hex') }); }
const checks = given.map((g) => { const pub = c.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(g.pub, 'hex')]), format: 'der', type: 'spki' }); return c.verify(null, Buffer.from(g.msg, 'hex'), pub, Buffer.from(g.sig, 'hex')); });
console.log(JSON.stringify({ out, checks }));'''
    given = []
    if HAVE_LIB:
        for i in range(25):
            k, pub = keypair()
            m = os.urandom(i * 5)
            given.append({"pub": pub.hex(), "msg": m.hex(), "sig": k.sign(m).hex()})
    (tmp_path / "x.js").write_text(js)
    (tmp_path / "g.json").write_text(json.dumps(given))
    r = subprocess.run([NODE, str(tmp_path / "x.js"), str(tmp_path / "g.json")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    res = json.loads(r.stdout)
    assert len(res["out"]) == 25
    for o in res["out"]:
        assert E.ed25519_verify(H(o["pub"]), H(o["sig"]), H(o["msg"])), "a Node signature must verify"
        assert not E.ed25519_verify(H(o["pub"]), H(o["sig"]), H(o["msg"]) + b"!")
    assert all(res["checks"]) and len(res["checks"]) == len(given), "a signature made in Python must verify in Node"


def test_verification_is_fast_enough_for_a_host_that_polls():
    sk, pk, msg, sig = RFC[1]
    t = time.time()
    for _ in range(20):
        assert E.ed25519_verify(H(pk), H(sig), H(msg))
    per = (time.time() - t) / 20
    print("pure-Python Ed25519 verify: %.1f ms" % (per * 1000))
    assert per < 0.25


def test_the_verifier_uses_no_python3_only_syntax_or_calls():
    """the responder embeds this code and must run where the agent does (Python 2.7 is not verified: no interpreter here; this is the check that CAN be made)"""
    src = open(E.__file__).read()
    tree = ast.parse(src)
    kinds = {type(n).__name__ for n in ast.walk(tree)}
    assert not kinds & {"JoinedStr", "AnnAssign", "Nonlocal", "YieldFrom", "AsyncFunctionDef", "Await", "NamedExpr", "Starred", "MatMult"}, kinds
    assert not any(a.annotation or getattr(a, "kwonlyargs", None) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) for a in n.args.args + n.args.kwonlyargs)
    assert not re.search(r"\.hex\(|from_bytes|to_bytes|bytes\.fromhex|raise .* from ", src), "py3-only calls"


# ------------------------------------------------------------------ commands
NOW = 1795000000


class Seen(object):
    def __init__(self):
        self.ids = {}

    def claim(self, cmd_id, not_after):
        if cmd_id in self.ids:
            return False
        self.ids[cmd_id] = not_after
        return True


def make(env_over=None, key=None, ttl=300, issued=NOW, sign_domain=True):
    """a correctly signed command (by `key`), with optional changes to the envelope BEFORE signing"""
    k, pub = key or KEY
    env = {"v": 1, "cmd_id": "ab" * 16, "action": "collect_triage", "params": {"sections": ["processes", "sockets"]}, "agent_id": "ag-resp-0001", "asset_id": "a-host1", "action_id": "RA-0123456789",
           "issued_at": issued, "not_after": issued + ttl, "nonce": "cd" * 16, "requested_by": "alice", "approved_by": "bob", "dispatched_by": "carol", "key_id": E.key_id_of(pub)}
    env.update(env_over or {})
    msg = E.signed_bytes(env) if sign_domain else E.canonical(env)
    return E.encode_command(env, env["key_id"], k.sign(msg))


def verify(wire, now=NOW, **kw):
    args = dict(pinned={E.key_id_of(KEY[1]): KEY[1]}, own_agent_id="ag-resp-0001", now=now, enabled_actions=("collect_triage",), seen=Seen())
    args.update(kw)
    return E.verify_command(wire, **args)


KEY = keypair() if HAVE_LIB else None
needs_lib = lib


@needs_lib
def test_a_correct_command_is_accepted_and_returns_what_it_says():
    v = verify(make())
    assert v.ok and v.envelope["action"] == "collect_triage" and v.envelope["params"] == {"sections": ["processes", "sockets"]} and v.envelope["approved_by"] == "bob"


@needs_lib
def test_every_refusal_reason_is_reachable_and_named():
    other = keypair()
    cases = {
        "malformed": verify({"v": 1}),
        "unknown_key": verify(make(key=other)),
        "bad_signature": verify(dict(make(), sig=base64.b64encode(bytes(64)).decode())),
        "wrong_agent": verify(make({"agent_id": "ag-resp-0002"})),
        "expired": verify(make(), now=NOW + 300 + E.CLOCK_SKEW_S + 1),
        "not_yet_valid": verify(make(), now=NOW - E.CLOCK_SKEW_S - 1),
        "too_long_lived": verify(make(ttl=301)),
        "action_disabled": verify(make(), enabled_actions=()),
        "bad_params": verify(make({"params": {"sections": ["processes", "shadow"]}})),
    }
    for want, got in cases.items():
        assert not got.ok and got.reason == want, (want, got)
    s = Seen()
    assert verify(make(), seen=s).ok
    assert verify(make(), seen=s).reason == "replay"
    assert set(cases) | {"replay"} == set(E.REASONS)


@needs_lib
def test_a_changed_envelope_never_verifies_whatever_part_changes():
    good = make()
    for path, value in (("action_id", "RA-FFFFFFFFFF"), ("asset_id", "a-host2"), ("approved_by", "mallory"), ("dispatched_by", "mallory"), ("not_after", NOW + 301), ("nonce", "ee" * 16), ("cmd_id", "ee" * 16)):
        wire = json.loads(json.dumps(good))
        wire["envelope"][path] = value
        assert verify(wire).reason == "bad_signature", path
    wire = json.loads(json.dumps(good))
    wire["envelope"]["params"]["sections"].append("tmp")
    assert verify(wire).reason == "bad_signature"


@needs_lib
def test_the_signature_is_bound_to_this_format_a_signature_over_the_bare_envelope_is_not_a_command():
    assert verify(make(sign_domain=False)).reason == "bad_signature"


@needs_lib
def test_the_signature_is_checked_before_anything_in_the_command_is_believed():
    """an unsigned command naming ANOTHER host, an expired time and a disabled action reports the signature, not those: nothing in a forged command is trusted"""
    wire = make({"agent_id": "ag-resp-0002", "issued_at": 5, "not_after": 9, "action": "wipe"}, key=keypair())
    wire2 = dict(wire, key_id=E.key_id_of(KEY[1]))
    wire2["envelope"] = dict(wire["envelope"], key_id=E.key_id_of(KEY[1]))
    assert verify(wire2).reason == "bad_signature"
    assert verify(wire).reason == "unknown_key"


@needs_lib
def test_a_command_that_fails_any_other_check_is_not_consumed_so_a_replay_check_cannot_be_used_to_burn_it():
    s = Seen()
    assert verify(make(), now=NOW - 500, seen=s).reason == "not_yet_valid" and not s.ids
    assert verify(make(), enabled_actions=(), seen=s).reason == "action_disabled" and not s.ids
    assert verify(make(), seen=s).ok and len(s.ids) == 1


@needs_lib
def test_the_clock_tolerance_is_exactly_sixty_seconds():
    """literal numbers on purpose: the constant must not be able to move without this test noticing"""
    assert E.CLOCK_SKEW_S == 60 and E.MAX_LIFETIME_S == 300
    w = make()
    assert verify(w, now=NOW + 300 + 60).ok
    assert verify(w, now=NOW + 300 + 61).reason == "expired"
    assert verify(w, now=NOW - 60).ok
    assert verify(w, now=NOW - 61).reason == "not_yet_valid"


@needs_lib
def test_lifetime_is_capped_at_five_minutes_and_a_non_positive_lifetime_is_refused():
    assert verify(make(ttl=300)).ok and verify(make(ttl=301)).reason == "too_long_lived"
    assert verify(make(ttl=0)).reason == "too_long_lived" and verify(make(ttl=-5)).reason == "too_long_lived"


@needs_lib
def test_key_rotation_several_pinned_keys_work_and_a_removed_key_stops_working():
    old, new = KEY, keypair()
    pinned = {E.key_id_of(old[1]): old[1], E.key_id_of(new[1]): new[1]}
    assert verify(make(key=old), pinned=pinned).ok and verify(make(key=new, env_over={"cmd_id": "11" * 16}), pinned=pinned).ok
    del pinned[E.key_id_of(old[1])]
    assert verify(make(key=old), pinned=pinned).reason == "unknown_key"


@needs_lib
def test_a_command_signed_by_one_key_cannot_be_presented_under_another_pinned_key_id():
    other = keypair()
    pinned = {E.key_id_of(KEY[1]): KEY[1], E.key_id_of(other[1]): other[1]}
    w = make(key=other)
    w["key_id"] = w["envelope"]["key_id"] = E.key_id_of(KEY[1])
    assert verify(w, pinned=pinned).reason == "bad_signature"
    w2 = make()
    w2["key_id"] = E.key_id_of(other[1])
    assert verify(w2, pinned=pinned).reason == "malformed"


@needs_lib
@pytest.mark.parametrize("over,why", [
    ({"extra": 1}, "extra key"), ({"v": 2}, "version"), ({"v": True}, "bool version"), ({"cmd_id": "xyz"}, "cmd_id"), ({"nonce": "AB" * 16}, "upper-case nonce"), ({"agent_id": "bad agent"}, "agent id"),
    ({"asset_id": ""}, "asset id"), ({"action_id": "RA-12"}, "action id"), ({"requested_by": ""}, "name"), ({"approved_by": "a\nb"}, "control char"), ({"issued_at": 1.5}, "float time"),
    ({"issued_at": True}, "bool time"), ({"not_after": "x"}, "text time"), ({"params": []}, "params type"), ({"action": 7}, "action type"), ({"issued_at": 0, "not_after": 5}, "zero time")])
def test_structure_errors_are_malformed_before_any_cryptography(over, why):
    k, pub = KEY
    env = json.loads(json.dumps(make()["envelope"]))
    if "extra" in over:
        env["extra"] = 1
    else:
        env.update(over)
    wire = {"v": 1, "envelope": env, "key_id": env["key_id"], "sig": base64.b64encode(k.sign(E.signed_bytes(env))).decode()}
    assert verify(wire).reason == "malformed", why


@needs_lib
def test_params_are_a_closed_schema():
    for bad in ({"sections": []}, {"sections": ["processes", "processes"]}, {"sections": "processes"}, {"sections": ["processes"], "cmd": "id"}, {}, {"sections": [1]}, {"sections": list(E.TRIAGE_SECTIONS) + ["x"]}):
        assert E.check_params("collect_triage", bad), bad
    assert E.check_params("collect_triage", {"sections": list(E.TRIAGE_SECTIONS)}) == "" and E.check_params("kill_process", {"pid": 1})
    assert E.ACTIONS.keys() == {"collect_triage"}, "the first release has ONE action, and it is read-only"


@needs_lib
def test_malformed_wire_shapes_never_raise():
    for w in (None, 5, "x", [], {}, {"v": 1}, {"v": 1, "envelope": None, "key_id": "x", "sig": "y"}, dict(make(), sig=5), dict(make(), sig="!" * 88), dict(make(), sig="A" * 300), dict(make(), v=2),
              dict(make(), extra=1), dict(make(), key_id=None)):
        v = verify(w)
        assert not v.ok and v.reason in E.REASONS, w


@needs_lib
@pytest.mark.parametrize("missing", E.ENVELOPE_KEYS)
def test_an_envelope_missing_any_one_key_is_malformed_even_when_correctly_signed(missing):
    k, pub = KEY
    env = json.loads(json.dumps(make()["envelope"]))
    del env[missing]
    wire = {"v": 1, "envelope": env, "key_id": env.get("key_id", E.key_id_of(pub)), "sig": base64.b64encode(k.sign(E.signed_bytes(env))).decode()}
    v = verify(wire)
    assert not v.ok and v.reason == "malformed", missing


# ------------------------------------------------------------------ found by automatic mutation testing (every comparison and boolean flipped in turn)
def test_point_equality_needs_both_coordinates_so_a_point_is_never_equal_to_its_negation():
    B = E._B
    neg = ((-B[0]) % E._P, B[1], B[2], (-B[3]) % E._P)           # same y, opposite x
    assert E._equal(B, B) and not E._equal(B, neg), "a check that accepted a matching y alone would treat P and -P as the same point"
    other = E._mul(2, B)
    assert not E._equal(B, other) and E._equal(E._mul(2, B), E._add(B, B))


def test_a_signature_with_extra_bytes_is_refused_not_read_as_the_same_signature():
    sk, pk, msg, sig = RFC[0]
    assert E.ed25519_verify(H(pk), H(sig), H(msg))
    for longer in (H(sig) + b"\\x00", b"\\x00" + H(sig), H(sig) + bytes(32), H(sig)[:63]):
        assert not E.ed25519_verify(H(pk), longer, H(msg)), len(longer)
    for longer in (H(pk) + b"\\x00", H(pk)[:31], b""):
        assert not E.ed25519_verify(longer, H(sig), H(msg)), len(longer)


def test_the_canonical_form_is_ascii_only_and_independent_of_the_order_keys_were_added():
    assert E.canonical({"b": 1, "a": {"z": 1, "y": 2}}) == E.canonical({"a": {"y": 2, "z": 1}, "b": 1}) == b'{"a":{"y":2,"z":1},"b":1}'
    assert E.canonical({"n": "Zo\\u00eb \\u4e2d"}) == b'{"n":"Zo\\\\u00eb \\\\u4e2d"}', "non-ASCII text is escaped the same way on both sides, never sent as raw bytes"
    assert E.canonical({"q": 'a"b\\c'}) == b'{"q":"a\\"b\\\\c"}'
