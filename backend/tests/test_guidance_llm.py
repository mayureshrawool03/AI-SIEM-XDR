"""Remediation and integrity guidance: what a model may not say, and the model-status check, against a stand-in Ollama over real HTTP. No real model is used."""
import json

import pytest

from test_recommend_ai_failures import Stub, client_for          # the same stand-in server and client set-up

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
import importlib.util
import os

import guidance_llm as G  # noqa: E402

EV = json.dumps({"subject": "Vulnerability CVE-2026-1111 in openssl", "evidence": [{"ref": "E1", "text": "Component and installed version: openssl 3.0.2-0ubuntu1.10"}, {"ref": "E2", "text": "Fixed version listed by the feed: 3.0.2-0ubuntu1.15"}]})
REFS = {"E1", "E2"}


def reply(**over):
    base = {"explanation": "openssl 3.0.2-0ubuntu1.10 is the recorded version.", "steps": [{"text": "Plan an update to 3.0.2-0ubuntu1.15 after testing it.", "refs": ["E2"]}], "missing_context": ["Which services load the library is not shown."], "uncertainty": "Reachability is not shown."}
    base.update(over)
    return json.dumps(base)


def test_grounded_guidance_is_kept():
    out = G.validate(reply(), REFS, EV)
    assert out["ok"] and out["dropped"] == [] and out["value"]["steps"] and out["value"]["missing_context"]


@pytest.mark.parametrize("text,why", [
    ("Upgrade to 3.0.13 to fix it.", "version that is not in the evidence"),
    ("Install package version 3.0.2-0ubuntu1.99.", "version that is not in the evidence"),
    ("Run sudo apt-get install openssl.", "command"),
    ("Use apt install openssl && reboot.", "command"),
    ("See https://example.com/fix for details.", "link"),
    ("The host is now safe.", "safe"),
    ("The package has been patched.", "safe"),
    ("No further action is needed.", "safe"),
    ("This also relates to CVE-2025-9999.", "not in the evidence"),
    ("The attacker successfully compromised the host.", "attack"),
])
def test_invented_or_unsafe_statements_are_removed(text, why):
    out = G.validate(reply(steps=[{"text": text, "refs": ["E1"]}]), REFS, EV)
    assert out["value"] is None or out["value"]["steps"] == [], text
    assert any(why in d for d in out["dropped"]), (text, out["dropped"])


def test_uncertainty_may_say_what_is_not_known():
    out = G.validate(reply(uncertainty="The evidence cannot show whether the host is safe.", missing_context=["Check whether the library is in use."]), REFS, EV)
    assert out["value"]["uncertainty"] and out["value"]["missing_context"], out["dropped"]


def test_uncited_steps_and_useless_replies_are_refused():
    assert G.validate(reply(explanation="", steps=[{"text": "Check the version.", "refs": ["E9"]}]), REFS, EV)["ok"] is False
    for raw in ("", "no json", "[]", "{}", "x" * 30000):
        assert G.validate(raw, REFS, EV)["ok"] is False


def gateway(monkeypatch, client):
    monkeypatch.setenv("AI_SERVICE_TOKEN", "unit-test-token")
    spec = importlib.util.spec_from_file_location("kavach_ai_app_g", os.path.join(os.path.dirname(__file__), "..", "services", "ai", "app.py"))
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    worker = type("W", (), {})()
    worker.client = client
    monkeypatch.setattr(app, "RT", worker)
    monkeypatch.setattr(app, "ENABLED", True)
    monkeypatch.setattr(app, "TOKEN", "unit-test-token")
    return TestClient(app.app), {"X-Service-Token": "unit-test-token"}


@pytest.fixture
def stub():
    s = Stub()
    yield s
    s.server.shutdown()
    s.server.server_close()


def test_the_guidance_endpoint_asks_the_configured_model_with_its_own_rules(monkeypatch, stub):
    stub.chat = (200, {"message": {"content": reply()}, "done_reason": "stop"})
    c, h = gateway(monkeypatch, client_for(monkeypatch, stub.url))
    out = c.post("/v1/guidance", json={"kind": "remediation", "evidence": EV, "refs": sorted(REFS)}, headers=h).json()
    assert out["status"] == "ok" and out["model"] == "qwen2.5:3b" and out["prompt_version"] == "guidance/2"
    sent = stub.requests[0][1]
    assert sent["model"] == "qwen2.5:3b" and sent["format"] == G.JSON_SCHEMA and sent["messages"][0]["content"] == G.SYSTEM_PROMPTS["remediation"]
    assert c.post("/v1/guidance", json={"kind": "exploit", "evidence": EV, "refs": []}, headers=h).status_code == 400
    assert c.post("/v1/guidance", json={"kind": "remediation", "evidence": EV, "refs": []}).status_code == 401


@pytest.mark.parametrize("tags,expect", [((200, {"models": [{"name": "qwen2.5:3b", "digest": "357c53fb659c5076"}]}), "ready"), ((200, {"models": [{"name": "qwen2.5:7b"}]}), "model_missing"), ((500, {"error": "boom"}), "request_failed"), (None, "offline")])
def test_model_status_tells_ready_missing_failed_and_offline_apart(monkeypatch, stub, tags, expect):
    url = stub.url if tags else "http://127.0.0.1:9"
    if tags:
        stub.tags = tags
    c, h = gateway(monkeypatch, client_for(monkeypatch, url))
    out = c.get("/v1/model-status", headers=h).json()
    assert out["state"] == expect and out["model"] == "qwen2.5:3b", out
    assert not stub.requests          # checking never runs the model


# ------------------------------------------------------------------ plan phases, quoted sources and platform separation (guidance/2)
def _plan_check(steps, subject="Docker configuration finding CTR-001", evidence=None, **top):
    doc = json.dumps({"subject": subject, "evidence": evidence or [{"ref": "E1", "text": "privileged=true on container api"}, {"ref": "S1", "text": "Official source excerpt: fixed in release 9.9.9"}]})
    reply = dict({"explanation": "The container runs privileged.", "steps": steps, "missing_context": [], "uncertainty": "Only this setting was observed."}, **top)
    return G.validate(json.dumps(reply), {"E1", "S1"}, doc)


def test_phases_are_kept_and_unknown_ones_are_flagged():
    out = _plan_check([{"phase": "assess", "text": "Check which workload depends on privileged access.", "refs": ["E1"]}, {"phase": "deploy", "text": "Ask the owner about a maintenance window.", "refs": ["E1"]}])
    assert out["ok"] and out["value"]["steps"][0]["phase"] == "assess" and "phase" not in out["value"]["steps"][1] and any("unknown plan phase" in d for d in out["dropped"])


def test_unsupported_claims_commands_links_and_other_platforms_are_removed():
    out = _plan_check([{"phase": "assess", "text": "This container is exploitable by anyone.", "refs": ["E1"]},
                       {"phase": "apply", "text": "Use kubectl to edit the pod.", "refs": ["E1"]},
                       {"phase": "apply", "text": "Upgrade to 9.9.9 as the page says.", "refs": ["S1"]},
                       {"phase": "apply", "text": "See https://example.com for steps.", "refs": ["E1"]},
                       {"phase": "verify", "text": "The container has been fixed.", "refs": ["E1"]},
                       {"phase": "prepare", "text": "Agree a restart window with the owner.", "refs": ["E9"]},
                       {"phase": "prepare", "text": "Keep the current definition for rollback.", "refs": ["E1"]}])
    assert [x["text"] for x in out["value"]["steps"]] == ["Keep the current definition for rollback."], out
    assert len(out["dropped"]) == 6


@pytest.mark.parametrize("raw", ["", "not json", "[]", '{"explanation": "x"}', json.dumps({"steps": "x", "missing_context": []})])
def test_malformed_replies_are_refused(raw):
    assert G.validate(raw, {"E1"}, "{}")["ok"] is False
