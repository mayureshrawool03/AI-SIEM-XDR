"""An analyst asks for an AI analysis of one incident (services/ai/incident_engine.py analyse(force=True), POST /v1/incident/analyze): the outcome, including a failure, is always recorded,
the reply goes through the same validation as the automatic path, and the new questions / evidence_gaps fields are kept only when they do not read as actions."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "services", "ai"), os.path.join(HERE, "..", "services", "common")]
os.environ.setdefault("OLLAMA_URL", "http://127.0.0.1:11434")
os.environ.setdefault("OLLAMA_MODEL", "qwen2.5:3b")

import incident_llm as L  # noqa: E402
from aiclient import OllamaError  # noqa: E402
from aiconfig import load_config  # noqa: E402
from incident_engine import IncidentEngine  # noqa: E402

DETAIL = {"entities": {"hosts": [{"asset_id": "a1", "hostname": "web-01"}], "users": ["root"], "src_ips": ["203.0.113.5"], "dst_ips": ["10.0.0.1"], "processes": []}, "categories": ["identity"], "tactics": ["credential-access"],
          "severity_reasons": ["highest alert level 10 (high)"], "confidence_reasons": ["a single alert (reduces confidence)"]}
INCIDENT = {"incident_id": "inc-1", "first_ts": "2026-11-26 11:00:00.000", "last_ts": "2026-11-26 11:30:00.000", "title": "t", "severity": "high", "confidence": "medium", "stage": "credential-access", "alert_count": 1,
            "detail": json.dumps(DETAIL), "evidence_hash": "h1"}
MEMBER = {"alert_id": "al-1", "ts": "2026-11-26 11:00:00.000", "rule_id": "wazuh-5712", "level": 10, "source": "wazuh-ruleset", "categories": ["identity"], "asset_id": "a1", "hostname": "web-01", "user": "root",
          "src_ip": "203.0.113.5", "dst_ip": "10.0.0.1", "description": "sshd: brute force", "mitre_tactics": ["credential-access"]}


class Client(object):
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.calls = reply, error, 0

    def chat(self, evidence, system=None, schema=None, user_msg=None):
        self.calls += 1
        if self.error:
            raise self.error
        return {"model": "qwen2.5:3b", "duration_ms": 900, "content": json.dumps(self.reply)}


def engine(client):
    e = IncidentEngine(load_config(), None, client)
    e.inserted = []
    e._q = lambda sql, params=None: [dict(INCIDENT)] if "FROM siem.incidents FINAL" in sql else [dict(MEMBER)] if "FROM siem.incident_members" in sql else []
    e._insert = lambda table, rows: e.inserted.extend((table, r) for r in rows)
    return e


def reply(**over):
    base = {"summary": "Failed sign-ins from 203.0.113.5 against web-01.", "attack_stage": "credential-access", "claims": [{"text": "Failed sign-ins from 203.0.113.5 were recorded on web-01.", "kind": "observed", "refs": ["E1"]}],
            "impact": "If real, an account could be guessed.", "benign_explanations": ["A misconfigured service."], "uncertainty": "The alerts do not show a successful sign-in.",
            "next_steps": {"investigate": ["Review the sign-in records."], "contain": [], "remediate": [], "verify": []}, "questions": ["Did any sign-in succeed?"], "evidence_gaps": ["No firewall action is recorded."]}
    base.update(over)
    return base


def test_a_good_reply_is_stored_with_questions_and_gaps_and_the_call_reports_ok():
    e = engine(Client(reply()))
    out = e.analyse("inc-1", force=True)
    assert out["status"] == "ok" and out["analysis_id"].startswith("an-")
    table, row = e.inserted[0]
    result = json.loads(row["result"])
    assert table == "incident_analyses" and row["status"] == "ok" and row["prompt_version"] == "incident-analysis/2" and row["evidence_hash"] == "h1" and json.loads(row["evidence_refs"]) == {"E1": ["al-1"]}
    assert result["questions"] == ["Did any sign-in succeed?"] and result["evidence_gaps"] == ["No firewall action is recorded."]


def test_a_failure_is_recorded_every_time_when_a_person_asks_and_only_once_for_the_automatic_path():
    for force, rows in ((True, 2), (False, 1)):
        e = engine(Client(error=OllamaError("unavailable", "connection refused")))
        first, second = e.analyse("inc-1", force=force), e.analyse("inc-1", force=force)
        assert first["status"] == "unavailable" and "connection refused" in first["error"] and second["status"] == "unavailable"
        assert len(e.inserted) == rows and all(r["status"] == "unavailable" for _, r in e.inserted), force
    e = engine(Client(error=OllamaError("bad_response", "the reply could not be read")))
    assert e.analyse("inc-1", force=True)["status"] == "failed"


def test_invalid_output_is_recorded_as_invalid_and_nothing_is_stored_as_a_result():
    e = engine(Client(reply(claims=[{"text": "x", "kind": "observed", "refs": []}])))
    out = e.analyse("inc-1", force=True)
    assert out["status"] == "invalid" and e.inserted[0][1]["status"] == "invalid" and e.inserted[0][1]["result"] == ""


def test_questions_and_gaps_that_read_as_actions_are_dropped_and_an_unknown_incident_is_reported():
    ev = json.dumps({"incident": {"tactics_mapped_by_rules": ["credential-access"]}, "alert_groups": [{"ref": "E1", "src_ip": "203.0.113.5"}]})
    v = L.validate(json.dumps(reply(questions=["Should we block the address now?", "Did the account sign in?"], evidence_gaps=["No process data."])), {"E1"}, ev, 9000)
    assert v["ok"] and "Did the account sign in?" in v["value"]["questions"] and v["value"]["evidence_gaps"] == ["No process data."]
    assert any("automatic or immediate action" in d["reason"] for d in v["dropped"]) and "Should we block the address now?" not in v["value"]["questions"]
    legacy = reply(); del legacy["questions"], legacy["evidence_gaps"]                          # an older (/1) reply has neither and stays valid
    assert L.validate(json.dumps(legacy), {"E1"}, ev, 9000)["value"]["questions"] == []
    e = engine(Client(reply()))
    e._q = lambda sql, params=None: []
    assert e.analyse("nope", force=True)["status"] == "not_found"
