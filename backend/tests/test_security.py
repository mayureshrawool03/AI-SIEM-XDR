"""Security regressions in the ingest service, the agent, the installers and the image builds.
Run from the repository root:  python3 -m pytest backend/tests/test_security.py   (needs backend/services/requirements.txt installed; no Kafka, no network)"""
import asyncio
import gzip
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

ROOT = os.environ.get("SIEM_ROOT") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


@pytest.fixture(scope="module")
def ingest():
    os.environ.update(INGEST_ADMIN_TOKEN="test-admin-token", INGEST_DB=os.path.join(tempfile.mkdtemp(), "i.db"), INGEST_ADMIN_PORT="8483")
    sys.path[:0] = [os.path.join(ROOT, "backend", "services", "common"), os.path.join(ROOT, "backend", "services", "ingest")]
    stubbed = []
    try:
        import confluent_kafka  # noqa: F401
    except ImportError:
        # The CI image does not install the Kafka client (see scripts/ci.sh): without this the fixture errored and every test using it ERRORED instead of running. The ingest app only needs the names to exist;
        # nothing here talks to Kafka (the producer is replaced below). Removed again afterwards so other tests see the real library or none.
        import types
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
        stubbed = ["confluent_kafka", "confluent_kafka.admin", "siemcommon.kafkautil"]
    import siemcommon.kafkautil as k

    class Producer(object):
        def poll(self, t):
            import time
            time.sleep(t)
    k.make_producer = lambda *a, **kw: Producer()
    cwd = os.getcwd()
    os.chdir(os.path.join(ROOT, "backend", "services"))
    try:
        import app
    finally:
        os.chdir(cwd)
    yield app
    for name in stubbed:
        sys.modules.pop(name, None)


def call(app, port, method, path, host=b"x", headers=(), body=b"", ip="203.0.113.5"):
    """Drive the ASGI app exactly as a server does: `server` is the listener's real port, Host is whatever the client sent."""
    out = {"status": None, "body": b""}
    sent = {"done": False}

    async def receive():
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(m):
        if m["type"] == "http.response.start":
            out["status"] = m["status"]
        elif m["type"] == "http.response.body":
            out["body"] += m.get("body", b"")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", host)] + list(headers), "client": (ip, 5000), "server": ("127.0.0.1", port)}
    asyncio.run(app(scope, receive, send))
    return out["status"], out["body"]


ADMIN = [(b"x-admin-token", b"test-admin-token")]


@pytest.mark.parametrize("host", [b"x", b"x/healthz?", b"x/y?", b"x#", b"x/v1/events?", b"x?"])
@pytest.mark.parametrize("path", ["/v1/admin/agents", "/metrics"])
def test_agent_port_never_serves_admin_routes_whatever_the_host_header_says(ingest, host, path):
    assert call(ingest.app, 8482, "GET", path, host=host, headers=ADMIN)[0] == 404


def test_admin_port_still_serves_admin_and_health(ingest):
    assert call(ingest.app, 8483, "GET", "/v1/admin/agents", headers=ADMIN)[0] == 200
    assert call(ingest.app, 8483, "GET", "/healthz")[0] == 200


@pytest.mark.parametrize("path", ["/v1/enroll", "/v1/deploy/progress"])
def test_unauthenticated_bodies_are_small(ingest, path):
    big = json.dumps({"token": "x", "pad": "A" * (1024 * 1024)}).encode()
    assert call(ingest.app, 8482, "POST", path, body=big, ip="203.0.113.10")[0] == 413
    packed = gzip.compress(big)
    assert len(packed) < 64 * 1024
    assert call(ingest.app, 8482, "POST", path, body=packed, headers=[(b"content-encoding", b"gzip")], ip="203.0.113.11")[0] == 413


def test_guessing_enrollment_tokens_is_rate_limited(ingest, monkeypatch):
    # the limiter refills 1 token/s, so the count below must not depend on how fast the host runs 90 requests (they took 12 s in the full suite): freeze the clock
    import time
    frozen = time.time()
    monkeypatch.setattr(ingest.time, "time", lambda: frozen)
    codes = [call(ingest.app, 8482, "POST", "/v1/enroll", body=b'{"token":"guess"}', ip="203.0.113.20")[0] for _ in range(90)]
    assert codes[0] == 401 and 429 in codes and codes.count(401) <= 65
    assert call(ingest.app, 8482, "POST", "/v1/enroll", body=b'{"token":"guess"}', ip="203.0.113.21")[0] == 401      # another address is not affected


def load_agent():
    spec = importlib.util.spec_from_file_location("agent_under_test", os.path.join(ROOT, "backend", "agent", "siem_agent.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_agent_does_not_follow_redirects_so_its_credential_goes_nowhere_else():
    agent = load_agent()
    seen = []

    class Elsewhere(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    class Redirects(Elsewhere):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/steal" % other.server_port)
            self.end_headers()
    other, first = HTTPServer(("127.0.0.1", 0), Elsewhere), HTTPServer(("127.0.0.1", 0), Redirects)
    for s in (other, first):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        t = agent.Transport.__new__(agent.Transport)                      # the real post() and opener, over local plain http
        t.base, t.identity = "http://127.0.0.1:%d" % first.server_port, {"agent_id": "ag-test", "api_key": "not-a-real-key"}
        source = read("backend", "agent", "siem_agent.py")
        handlers = re.search(r"self\.opener = build_opener\((.*)\)\n", source).group(1)
        t.opener = eval("agent.build_opener(%s)" % handlers.replace("HTTPSHandler(context=self.ctx)", "").lstrip(", ").replace("NoRedirect", "agent.NoRedirect"))
        assert t.post("/v1/events", {"events": []})[0] == 302
        assert seen == []
    finally:
        other.shutdown()
        first.shutdown()


@pytest.mark.parametrize("script", ["install-macos.sh", "enroll.sh"])
def test_installers_never_run_python_dash_c_from_the_callers_folder(script):
    """`python -c` imports from the current folder; these scripts run as root."""
    lines = [l for l in read("backend", "agent", script).splitlines() if re.search(r'"\$PY"( -B)? -c|/usr/bin/python3 -c', l)]
    assert lines
    for l in lines:
        assert "(cd / && " in l, l


def test_windows_installer_probes_python_in_isolated_mode():
    probes = [l for l in read("backend", "agent", "install-windows.ps1").splitlines() if re.search(r'\s-c "import', l)]
    assert probes and all(" -I -c " in l for l in probes)


@pytest.mark.skipif(not os.path.exists("/usr/bin/python3"), reason="needs a system python")
def test_running_from_root_directory_ignores_a_planted_module():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "ssl.py"), "w") as f:
        f.write("open('PWNED', 'w').close()\n")
    subprocess.run(["sh", "-c", "(cd / && /usr/bin/python3 -B -c 'import ssl')"], cwd=d, check=True)
    assert not os.path.exists(os.path.join(d, "PWNED"))


@pytest.mark.parametrize("dockerfile", [("backend", "Dockerfile"), ("backend", "Dockerfile.api"), ("backend", "Dockerfile.ai"), ("frontend", "Dockerfile.git")])
def test_no_ssh_key_is_copied_into_an_image(dockerfile):
    text = read(*dockerfile)
    assert not re.search(r"(?m)^\s*(COPY|ADD)\s.*(id_rsa|id_ed25519|\.ssh/)", text)
    assert "--mount=type=secret,id=gitkey" in text


def test_dependency_pins_are_at_or_above_the_patched_versions():
    ver = lambda s: tuple(int(x) for x in s.split("."))
    for req in (("backend", "services", "requirements.txt"), ("backend", "dev-files", "requirements.txt")):
        pins = dict(l.split("==") for l in read(*req).split() if "==" in l)
        assert ver(pins["starlette"]) >= (1, 3, 1) and ver(pins["requests"]) >= (2, 33, 0)
    assert ver(json.loads(read("backend", "api", "package.json"))["dependencies"]["express"]) >= (4, 22, 3)
