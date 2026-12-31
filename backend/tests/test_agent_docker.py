"""The agent's read-only Docker collector (backend/agent/siem_agent.py).

IMPORTANT: the "Docker daemon" below is a small FAKE that speaks HTTP on a unix socket and answers with hand-written JSON in the documented Docker Engine API shape.
No real Docker daemon was used. These tests prove the agent only sends GET requests, builds schema-valid events, redacts exec command lines and reports a missing or
unreadable socket; they cannot prove that every Docker version answers in exactly this shape. Check on a lab host (docs/agent-docker.md)."""
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
BACKEND = os.path.join(ROOT, "backend")
spec = importlib.util.spec_from_file_location("siem_agent_docker", os.path.join(BACKEND, "agent", "siem_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
from siemcommon import schema  # noqa: E402

CID = "a" * 64
CID2 = "b" * 64


class FakeDocker(object):
    def __init__(self, path, events=()):
        self.path, self.requests, self.events = path, [], list(events)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        self.t = threading.Thread(target=self.loop)
        self.t.daemon = True
        self.t.start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            data = c.recv(65536).decode()
            line = data.split("\r\n")[0]
            self.requests.append(line)
            method, path = line.split(" ")[:2]
            if path.startswith("/containers/json"):
                body = [{"Id": CID, "ImageID": "sha256:img1"}, {"Id": CID2, "ImageID": "sha256:img1"}]
            elif path == "/containers/%s/json" % CID:
                body = {"Name": "/web", "Config": {"Image": "nginx:1.21", "User": "", "Env": ["DB_PASSWORD=hunter2"]},
                        "HostConfig": {"Privileged": True, "NetworkMode": "host", "PidMode": "", "ReadonlyRootfs": False, "CapAdd": ["NET_ADMIN"]},
                        "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}], "State": {"Status": "running"}}
            elif path == "/containers/%s/json" % CID2:
                body = {"Name": "/skipme", "Config": {"Image": "redis"}, "HostConfig": {}, "Mounts": [], "State": {"Status": "exited"}}
            elif path == "/images/json":
                body = [{"Id": "sha256:img1", "RepoTags": ["nginx:1.21", "nginx:latest"], "RepoDigests": ["nginx@sha256:" + "c" * 64], "Size": 1234}]
            elif path.startswith("/events"):
                payload = "".join(json.dumps(e) + "\n" for e in self.events).encode()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n" + payload)
                c.close()
                continue
            else:
                body = {}
            raw = json.dumps(body).encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(raw) + raw)
            c.close()

    def close(self):
        self.srv.close()


@pytest.fixture
def sockpath():
    d = tempfile.mkdtemp(prefix="dk")                 # AF_UNIX paths are short-limited: do not use the long pytest tmp_path
    return os.path.join(d, "d.sock")


@pytest.fixture
def agent(tmp_path, monkeypatch):
    cfg = A.platform_defaults("Linux")
    cfg["state_dir"] = str(tmp_path / "state")
    os.makedirs(cfg["state_dir"])
    cfg["spool"]["max_events_per_batch"] = 100000
    ag = A.Agent(cfg, {"agent_id": "ag-test-0001", "key": "k"}, None)
    ag.sent = []
    monkeypatch.setattr(ag, "emit", lambda fam, payload, source="", event_id=None, ts=None: ag.sent.append((fam, payload, ts)))
    monkeypatch.setattr(schema, "SCHEMA_DIR", os.path.join(BACKEND, "schemas"))
    monkeypatch.setattr(schema, "_validator", None)
    return ag


def valid(ag, fam, payload):
    assert schema.validate(ag.event(fam, json.loads(json.dumps(payload))))[1] is None, (fam, payload)


def test_off_by_default():
    assert A.platform_defaults("Linux")["collectors"]["docker"]["enabled"] is False


def test_inventory_is_read_only_schema_valid_and_leaves_environment_out(agent, sockpath):
    d = FakeDocker(sockpath)
    c = dict(agent.cfg["collectors"]["docker"], socket=sockpath)
    agent.docker_inventory(sockpath, c, [A.re.compile("^skipme$")])
    d.close()
    assert all(r.startswith("GET ") for r in d.requests) and len(d.requests) == 4
    fams = [f for f, _, _ in agent.sent]
    assert fams.count("container.config") == 1 and fams.count("container.image") == 2          # skipme excluded; two tags
    cfg = [p for f, p, _ in agent.sent if f == "container.config"][0]
    assert cfg["name"] == "web" and cfg["privileged"] is True and cfg["host_network"] is True and cfg["cap_add"] == ["NET_ADMIN"]
    assert "hunter2" not in json.dumps(agent.sent) and "Env" not in json.dumps(agent.sent)
    for f, p, _ in agent.sent:
        valid(agent, f, p)
    snap = agent.sensor_snapshot()["docker"]
    assert snap["state"] == "ok" and snap["containers"] == 1


def test_only_get_to_known_paths(sockpath):
    d = FakeDocker(sockpath)
    conn = A.DockerConn(sockpath)
    for method, path in (("POST", "/containers/%s/start" % CID), ("GET", "/containers/%s/exec" % CID), ("DELETE", "/containers/%s" % CID), ("GET", "/info")):
        with pytest.raises(ValueError):
            conn.request(method, path)
    d.close()
    assert d.requests == []


def test_event_payloads_redact_exec_and_validate(agent):
    ev = {"Type": "container", "Action": "exec_create: sh -c curl -u admin:s3cret http://x --password=hunter2", "Actor": {"ID": CID, "Attributes": {"name": "web", "image": "nginx:1.21"}}, "time": 100}
    p = A.docker_event_payload(ev, {CID: {"privileged": True}})
    assert p["action"] == "exec_create" and p["privileged"] is True and "hunter2" not in p["command"]
    valid(agent, "container.runtime", p)
    die = A.docker_event_payload({"Action": "die", "Actor": {"ID": CID, "Attributes": {"name": "web", "exitCode": "137"}}, "time": 101}, {})
    assert die["exit_code"] == 137 and "privileged" not in die
    valid(agent, "container.runtime", die)
    assert A.docker_event_payload({"Action": "attach", "Actor": {"ID": CID}}, {}) is None


def test_event_stream_sends_runtime_events_once(agent, sockpath):
    now = int(time.time())
    evs = [{"Action": "start", "Actor": {"ID": CID, "Attributes": {"name": "web", "image": "nginx"}}, "time": now},
           {"Action": "start", "Actor": {"ID": CID, "Attributes": {"name": "web", "image": "nginx"}}, "time": now},      # same event again (a reconnect): sent once
           {"Action": "attach", "Actor": {"ID": CID}, "time": now}]
    d = FakeDocker(sockpath, evs)
    agent.docker_cfg_cache = {}
    t = threading.Thread(target=agent.docker_events, args=(sockpath, []))
    t.daemon = True
    t.start()
    end = time.time() + 5
    while time.time() < end and not agent.sent:
        time.sleep(0.05)
    time.sleep(0.3)
    agent.stop.set()
    d.close()
    assert [f for f, _, _ in agent.sent] == ["container.runtime"] and agent.sent[0][1]["action"] == "start"


def test_missing_and_unreadable_socket_are_reported(agent, sockpath):
    c = dict(agent.cfg["collectors"]["docker"], socket=sockpath)
    with pytest.raises(A.DockerUnavailable) as e:
        agent.docker_inventory(sockpath, c, [])
    assert e.value.state == "not_found"
    open(sockpath, "w").close()
    os.chmod(sockpath, 0)
    if os.geteuid() != 0:                                                   # root ignores file modes; a plain file also gives ECONNREFUSED, which is "not reachable"
        with pytest.raises(A.DockerUnavailable) as e:
            agent.docker_inventory(sockpath, c, [])
        assert e.value.state in ("permission_denied", "not_found")
