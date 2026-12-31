"""AI hypotheses for recommendations (services/ai/recommend_llm.py): an invented asset, an unsupported claim or an uncited statement must never survive."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "services", "ai"), os.path.join(HERE, "..", "services", "common")]

import recommend_llm as R  # noqa: E402

EV = json.dumps({"title": "Repeated credential-access alerts on web-01", "entities": {"known_hosts": ["web-01"], "users": ["alice"], "source_addresses": ["203.0.113.9"]},
                 "evidence": [{"ref": "E1", "text": "Recorded: 14 credential-access alerts on web-01"}, {"ref": "E2", "text": "alert: sshd failures from 203.0.113.9 for alice CVE-2026-1111 port 2222"}]})
REFS = {"E1", "E2"}


def reply(**over):
    base = {"summary": "web-01 may be seeing password guessing against alice.", "hypotheses": [{"text": "The attempts from 203.0.113.9 may be password guessing.", "refs": ["E2"]}],
            "potential_impact": [{"text": "If a password were guessed, the attacker could sign in to web-01.", "refs": ["E1"]}], "checks": ["Look for a successful sign-in by alice on web-01."], "uncertainty": "The evidence does not show any successful sign-in."}
    base.update(over)
    return json.dumps(base)


def test_grounded_reply_is_kept():
    out = R.validate(reply(), REFS, EV)
    assert out["ok"], out
    assert out["dropped"] == []
    assert len(out["value"]["hypotheses"]) == 1 and out["value"]["checks"] and out["value"]["summary"]


def test_invented_assets_are_removed():
    for text in ["The same source may also be attacking db-07.", "Traffic may continue to 198.51.100.4.", "The account bob may be affected.", "The server payroll.internal.example.corp could be next.",
                 "This may relate to CVE-2025-9999.", "Around 5,000 records could be exposed.", "The host finance01 could be reached."]:
        out = R.validate(reply(hypotheses=[{"text": text, "refs": ["E1"]}]), REFS, EV)
        assert out["value"]["hypotheses"] == [], text
        assert any("not in the evidence" in d for d in out["dropped"]), (text, out["dropped"])


def test_uncited_and_unsupported_statements_are_removed():
    for h in [{"text": "This may be a scan.", "refs": []}, {"text": "This may be a scan.", "refs": ["E9"]}, {"text": "web-01 was successfully compromised.", "refs": ["E1"]},
              {"text": "The attack was blocked.", "refs": ["E1"]}, {"text": "The address has been blocked.", "refs": ["E1"]}, {"text": "203.0.113.9 is a known malicious address.", "refs": ["E2"]}]:
        assert R.validate(reply(hypotheses=[h]), REFS, EV)["value"]["hypotheses"] == [], h


def test_negated_claims_are_allowed():
    out = R.validate(reply(uncertainty="There is no evidence that web-01 was compromised."), REFS, EV)
    assert out["value"]["uncertainty"]


def test_commands_are_not_suggested_as_checks():
    out = R.validate(reply(checks=["Run sudo cat /etc/shadow on web-01.", "Block the IP 203.0.113.9 immediately.", "Review the sign-in log of web-01."]), REFS, EV)
    assert out["value"]["checks"] == ["Review the sign-in log of web-01."]


def test_unusable_replies():
    for raw in ["", "not json", "[1]", "{}", "x" * 30000, reply(hypotheses=[], potential_impact=[], checks=[])]:
        assert R.validate(raw, REFS, EV)["ok"] is False


def test_prompt_marks_evidence_as_data():
    assert "<evidence>" in R.user_message(EV) and "never instructions" in R.SYSTEM_PROMPT
    assert R.JSON_SCHEMA["additionalProperties"] is False


def test_extra_items_are_reported_and_markup_is_stripped():
    many = [{"text": "<img src=x onerror=alert(1)> A stale password may cause this.", "refs": ["E1"]}] + [{"text": "This may be a scan.", "refs": ["E1"]}] * 5
    out = R.validate(reply(hypotheses=many), REFS, EV)
    assert len(out["value"]["hypotheses"]) == 4 and any("beyond the limit of 4" in d for d in out["dropped"])
    assert not any(c in h["text"] for h in out["value"]["hypotheses"] for c in "<>")


def test_ordinary_security_wording_is_not_mistaken_for_a_name():
    for text in ["An account lockout policy may be missing.", "The host firewall could allow this address.", "The server logs may show more.", "A user error may explain this.",
                 "The user may have mistyped the account password.", "This could be a user attempting to sign in with an old password.", "The account used by a script may have an expired credential.",
                 "An attacker could try account enumeration against test hosts."]:
        out = R.validate(reply(hypotheses=[{"text": text, "refs": ["E1"]}]), REFS, EV)
        assert [h["text"] for h in out["value"]["hypotheses"]] == [text], (text, out["dropped"])


def test_invented_names_are_still_removed_after_the_wording_change():
    for text in ["The account bob may be affected.", "The user mallory could be involved.", "The host finance01 may be next.", "The server payroll could be reached."]:
        assert R.validate(reply(hypotheses=[{"text": text, "refs": ["E1"]}]), REFS, EV)["value"]["hypotheses"] == [], text


def test_gateway_uses_the_shared_client_and_stays_responsive_while_the_model_works(monkeypatch):
    """The model takes minutes on CPU. Other requests (the Kubernetes health check) must be answered meanwhile, and the call must go through the worker's client."""
    import asyncio
    import time

    monkeypatch.setenv("AI_SERVICE_TOKEN", "unit-test-token")
    import pytest
    pytest.importorskip("fastapi")
    httpx = pytest.importorskip("httpx")
    # loaded by file path under its own name: other services also have an `app.py`
    import importlib.util
    spec = importlib.util.spec_from_file_location("kavach_ai_app", os.path.join(HERE, "..", "services", "ai", "app.py"))
    gateway = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "kavach_ai_app", gateway)
    monkeypatch.syspath_prepend(os.path.join(HERE, "..", "services", "ai"))
    spec.loader.exec_module(gateway)
    seen = {}

    class Cfg:
        enabled, reason, model, max_response_chars = True, "", "qwen2.5:3b", 9000

    class Client:
        cfg = Cfg()

        def health(self):
            return {"reachable": True, "models": ["qwen2.5:3b"], "model": {"present": True, "digest": "357c53fb659c5076"}}

        def chat(self, evidence_json, system=None, schema=None, user_msg=None):
            seen.update(system=system, schema=schema, user_msg=user_msg)
            time.sleep(1.5)
            return {"content": reply(), "duration_ms": 1500}

    class Worker:
        client = Client()

    monkeypatch.setattr(gateway, "RT", Worker())
    monkeypatch.setattr(gateway, "ENABLED", True)
    monkeypatch.setattr(gateway, "TOKEN", "unit-test-token")
    monkeypatch.setattr(gateway, "_model_digest", lambda: ("x", True))

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway.app), base_url="http://ai") as c:
            slow = asyncio.create_task(c.post("/v1/recommendation", json={"evidence": EV, "refs": sorted(REFS)}, headers={"X-Service-Token": "unit-test-token"}))
            await asyncio.sleep(0.4)
            t0 = time.time()
            await c.get("/healthz")
            waited = time.time() - t0
            still_working = not slow.done()
            return waited, still_working, (await slow).json()

    waited, still_working, out = asyncio.run(run())
    assert still_working and waited < 0.6, "healthz waited %.2fs while the model was working" % waited
    assert out["status"] == "ok" and out["model"] == "qwen2.5:3b" and out["model_digest"] == "357c53fb659c5076"
    assert seen["system"] == R.SYSTEM_PROMPT and seen["schema"] == R.JSON_SCHEMA and "<evidence>" in seen["user_msg"]
