"""The whole model path for recommendation hypotheses: the real gateway (services/ai/app.py) and the real Ollama client against a stand-in model server over real HTTP.
Each way it can fail must be reported as what it is: server offline, model missing, or request failed. No real model is used."""
import importlib.util
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "services", "ai"), os.path.join(HERE, "..", "services", "common")]

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

import recommend_llm as R  # noqa: E402
from aiclient import OllamaClient  # noqa: E402
from aiconfig import load_config  # noqa: E402

EV = json.dumps({"title": "Repeated credential-access alerts on web-01", "entities": {"known_hosts": ["web-01"], "users": ["alice"]},
                 "evidence": [{"ref": "E1", "text": "Recorded: 14 credential-access alerts on web-01 for alice"}]})
GOOD = {"summary": "web-01 may be seeing password guessing against alice.", "hypotheses": [{"text": "A stale saved password may cause this.", "refs": ["E1"]}], "potential_impact": [],
        "checks": ["Look for a successful sign-in by alice on web-01."], "uncertainty": "The evidence does not show any successful sign-in."}
TAGS = {"models": [{"name": "qwen2.5:3b", "model": "qwen2.5:3b", "digest": "357c53fb659c5076"}]}


class Stub(object):
    """what the stand-in model server answers: (status, body) for each of the two calls the client makes"""
    def __init__(self):
        self.tags, self.chat, self.delay, self.requests = (200, TAGS), (200, {"message": {"content": json.dumps(GOOD)}, "done_reason": "stop"}), 0, []
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, pair):
                body = pair[1] if isinstance(pair[1], bytes) else json.dumps(pair[1]).encode()
                try:
                    self.send_response(pair[0])
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:          # the client stopped waiting (the timeout case)
                    pass

            def do_GET(self):
                self.answer(stub.tags if self.path == "/api/tags" else (404, b"404 page not found"))

            def do_POST(self):
                stub.requests.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                time.sleep(stub.delay)
                self.answer(stub.chat if self.path == "/api/chat" else (404, b"404 page not found"))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]


@pytest.fixture
def stub():
    s = Stub()
    yield s
    s.server.shutdown()
    s.server.server_close()


def client_for(monkeypatch, url, **env):
    for k, v in dict({"OLLAMA_URL": url, "OLLAMA_MODEL": "qwen2.5:3b", "AI_ENABLED": "true", "AI_MAX_RETRIES": "0", "AI_TIMEOUT_S": "3"}, **env).items():
        monkeypatch.setenv(k, v)
    return OllamaClient(load_config())


def ask(monkeypatch, client):
    monkeypatch.setenv("AI_SERVICE_TOKEN", "unit-test-token")
    spec = importlib.util.spec_from_file_location("kavach_ai_app_f", os.path.join(HERE, "..", "services", "ai", "app.py"))      # other services also have an app.py
    gateway = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gateway)
    worker = type("Worker", (), {})()
    worker.client = client
    monkeypatch.setattr(gateway, "RT", worker)
    monkeypatch.setattr(gateway, "ENABLED", True)
    monkeypatch.setattr(gateway, "TOKEN", "unit-test-token")
    r = TestClient(gateway.app).post("/v1/recommendation", json={"evidence": EV, "refs": ["E1"]}, headers={"X-Service-Token": "unit-test-token"})
    return r.status_code, r.json()


def test_successful_generation_and_the_request_ollama_receives(monkeypatch, stub):
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url))
    assert code == 200 and out["status"] == "ok" and out["model"] == "qwen2.5:3b" and out["model_digest"] == "357c53fb659c5076"
    assert out["result"]["hypotheses"] == GOOD["hypotheses"] and out["result"]["checks"] == GOOD["checks"]
    path, sent = stub.requests[0]
    assert path == "/api/chat" and sent["model"] == "qwen2.5:3b" and sent["stream"] is False and sent["format"] == R.JSON_SCHEMA
    assert sent["options"]["num_ctx"] == 6144 and sent["options"]["num_predict"] == 1400 and [m["role"] for m in sent["messages"]] == ["system", "user"]

    assert "num_thread" not in sent["options"]       # unset: Ollama chooses


def test_thread_count_is_sent_only_when_set(monkeypatch, stub):
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url, AI_NUM_THREAD="6"))
    assert code == 200 and out["status"] == "ok" and stub.requests[0][1]["options"]["num_thread"] == 6


def test_server_offline(monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    code, out = ask(monkeypatch, client_for(monkeypatch, "http://127.0.0.1:%d" % port))
    assert code == 502 and out["kind"] == "offline" and "not reachable" in out["error"]


def test_model_missing_names_what_is_installed(monkeypatch, stub):
    stub.tags = (200, {"models": [{"name": "llama3:8b"}]})
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url))
    assert out["kind"] == "model_missing" and "qwen2.5:3b is not installed" in out["error"] and "llama3:8b" in out["error"] and not stub.requests


def test_a_different_tag_is_not_the_configured_model(monkeypatch, stub):
    assert not client_for(monkeypatch, stub.url, OLLAMA_MODEL="qwen2.5").health()["model"]["present"]      # Ollama reads this as qwen2.5:latest
    stub.tags = (200, {"models": [{"name": "qwen2.5:latest"}]})
    assert client_for(monkeypatch, stub.url, OLLAMA_MODEL="qwen2.5").health()["model"]["present"]


def test_model_removed_between_the_check_and_the_request(monkeypatch, stub):
    stub.chat = (404, {"error": 'model "qwen2.5:3b" not found, try pulling it first'})
    assert ask(monkeypatch, client_for(monkeypatch, stub.url))[1]["kind"] == "model_missing"


@pytest.mark.parametrize("status,error,expect", [
    (500, "model requires more system memory (3.5 GiB) than is available (2.0 GiB)", "more system memory"),
    (400, "json: cannot unmarshal object into Go struct field ChatRequest.format of type string", "0.5.0 or newer"),
])
def test_request_failed_keeps_the_reason_the_server_gave(monkeypatch, stub, status, error, expect):
    stub.chat = (status, {"error": error})
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url))
    assert code == 502 and out["kind"] == "request_failed" and "HTTP %d" % status in out["error"] and expect in out["error"]


def test_a_wrong_address_is_a_failed_request_not_offline_or_missing(monkeypatch, stub):
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url + "/v1"))
    assert out["kind"] == "request_failed" and "404" in out["error"]


def test_slow_model_is_a_timeout(monkeypatch, stub):
    stub.delay = 4
    code, out = ask(monkeypatch, client_for(monkeypatch, stub.url))
    assert code == 504 and out["kind"] == "timeout"


def test_unreadable_replies(monkeypatch, stub):
    stub.chat = (200, b"<html>proxy error</html>")
    assert ask(monkeypatch, client_for(monkeypatch, stub.url))[1]["kind"] == "bad_response"
    stub.chat = (200, {"message": {"content": "{\"summary\": \"cut"}, "done_reason": "length"})
    out = ask(monkeypatch, client_for(monkeypatch, stub.url))[1]
    assert out["kind"] == "invalid" and "AI_NUM_PREDICT" in out["error"] and "result" not in out


def test_after_repeated_failures_requests_are_paused_and_say_why(monkeypatch, stub):
    stub.chat = (500, {"error": "llama runner process has terminated"})
    client = client_for(monkeypatch, stub.url, AI_BREAKER_FAILS="2")
    assert [ask(monkeypatch, client)[1]["kind"] for _ in range(2)] == ["request_failed", "request_failed"]
    out = ask(monkeypatch, client)[1]
    assert out["kind"] == "paused" and "llama runner process has terminated" in out["error"] and len(stub.requests) == 2


def test_a_client_error_is_not_retried(monkeypatch, stub):
    stub.chat = (400, {"error": "bad request"})
    ask(monkeypatch, client_for(monkeypatch, stub.url, AI_MAX_RETRIES="3"))
    assert len(stub.requests) == 1
