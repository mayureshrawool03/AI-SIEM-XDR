"""Enrollment tokens on the ingest service (create, limit, list, cancel) with the real app and a temporary database. Only the Kafka library is replaced by a stand-in."""
import importlib.util
import os
import sys
import tempfile
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
INGEST = os.path.join(HERE, "..", "services", "ingest")
ADMIN = "unit-test-admin-token"


@pytest.fixture(scope="module")
def ingest():
    """The real ingest app under its own module name. Everything this adds (the Kafka stand-in, the import path, the modules) is taken away again afterwards, so that
    other tests, which import their own `app` and need the real or no Kafka library, are not affected."""
    before_modules, before_path = set(sys.modules), list(sys.path)
    if "confluent_kafka" not in sys.modules:
        fake = types.ModuleType("confluent_kafka")

        class _Any(object):
            def __init__(self, *a, **k):
                pass

            def __getattr__(self, name):
                return lambda *a, **k: None
        fake.Consumer = fake.Producer = fake.KafkaError = _Any
        fake.KafkaException = Exception
        admin = types.ModuleType("confluent_kafka.admin")
        admin.AdminClient = admin.NewTopic = _Any
        sys.modules.update({"confluent_kafka": fake, "confluent_kafka.admin": admin})
    sys.path[:0] = [INGEST, os.path.join(HERE, "..", "services", "common")]
    saved = {k: os.environ.get(k) for k in ("INGEST_ADMIN_TOKEN", "INGEST_DB", "SCHEMA_DIR")}
    os.environ.update(INGEST_ADMIN_TOKEN=ADMIN, INGEST_DB=os.path.join(tempfile.mkdtemp(), "ingest.db"), SCHEMA_DIR=os.path.join(HERE, "..", "schemas"))
    try:
        spec = importlib.util.spec_from_file_location("kavach_ingest_app", os.path.join(INGEST, "app.py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules["kavach_ingest_app"] = module
        spec.loader.exec_module(module)
        module.UNAUTH_BURST, module.UNAUTH_RATE = 1000.0, 1000.0
        module.ADMIN_PORT = 80                # the test client calls on port 80: treat it as the internal admin port for the admin calls
        module._ADMIN_PATHS = ("/v1", "/healthz")
        yield module
    finally:
        sys.path[:] = before_path
        for name in set(sys.modules) - before_modules:
            if name.split(".")[0] in ("confluent_kafka", "kavach_ingest_app", "adapters", "deploy", "siemcommon"):
                del sys.modules[name]
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture(scope="module")
def client(ingest):
    from fastapi.testclient import TestClient
    return TestClient(ingest.app)


H = {"X-Admin-Token": ADMIN}


def make(client, **over):
    body = dict({"kind": "agent", "label": "t", "ttl_hours": 1, "max_uses": 2}, **over)
    r = client.post("/v1/admin/tokens", json=body, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def enroll(client, token, host="dev-1"):
    return client.post("/v1/enroll", json={"token": token, "hostname": host, "agent_version": "1.3.0", "runtime": "py"})


def listed(client, tid):
    return next(t for t in client.get("/v1/admin/tokens", headers=H).json()["tokens"] if t["id"] == tid)


def test_a_group_token_registers_only_as_many_devices_as_allowed_and_lists_them(client):
    made = make(client)
    assert made["id"].startswith("t-") and made["max_uses"] == 2
    assert [enroll(client, made["token"], h).status_code for h in ("dev-a", "dev-b", "dev-c")] == [200, 200, 401]
    t = listed(client, made["id"])
    assert (t["uses"], t["max_uses"], t["state"]) == (2, 2, "used_up")
    assert [d["hostname"] for d in t["devices"]] == ["dev-a", "dev-b"]


def test_cancelling_stops_new_devices_but_not_registered_ones(client):
    made = make(client, max_uses=5)
    first = enroll(client, made["token"], "kept").json()
    r = client.post("/v1/admin/tokens/%s/revoke" % made["id"], headers=H)
    assert r.json() == {"ok": True, "id": made["id"], "uses": 1, "already_revoked": False}
    assert enroll(client, made["token"], "late").status_code == 401
    t = listed(client, made["id"])
    assert t["state"] == "revoked" and t["devices"][0]["revoked"] is False and t["devices"][0]["agent_id"] == first["agent_id"]
    assert client.post("/v1/admin/tokens/%s/revoke" % made["id"], headers=H).json()["already_revoked"] is True
    assert client.post("/v1/admin/tokens/t-00000000/revoke", headers=H).status_code == 404


def test_the_list_never_contains_a_token_or_its_hash_and_needs_the_admin_secret(client):
    made = make(client)
    body = client.get("/v1/admin/tokens", headers=H).text
    import hashlib
    assert made["token"] not in body and hashlib.sha256(made["token"].encode()).hexdigest() not in body and "token_hash" not in body
    assert client.get("/v1/admin/tokens").status_code in (401, 403)
    assert client.post("/v1/admin/tokens/%s/revoke" % made["id"]).status_code in (401, 403)


def test_state_and_limits(client, ingest):
    assert [ingest.token_state(0, 100, 2, 0, 50), ingest.token_state(0, 40, 2, 0, 50), ingest.token_state(0, 100, 2, 2, 50), ingest.token_state(1, 100, 2, 0, 50)] == ["active", "expired", "used_up", "revoked"]
    for bad in ({"max_uses": 0}, {"max_uses": 10001}, {"ttl_hours": 0}, {"ttl_hours": -1}):
        assert client.post("/v1/admin/tokens", json=dict({"kind": "agent"}, **bad), headers=H).status_code == 400
