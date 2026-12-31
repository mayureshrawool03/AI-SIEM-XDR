"""AI anomaly detector (services/ai/aidetect.py): history requirements, the baseline, model outages, validation outcomes, deduplication and the run record.
Plain stubs: no database and no Ollama. (backend/tests/ai_detect_pipeline_check.py runs the same detector against a real ClickHouse.)"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "services", "ai"), os.path.join(HERE, "..", "services", "common")]
os.environ.setdefault("OLLAMA_URL", "http://127.0.0.1:11434")
os.environ.setdefault("OLLAMA_MODEL", "qwen2.5:3b")

import aidetect as D  # noqa: E402
from aiclient import OllamaError  # noqa: E402
from aiconfig import load_config  # noqa: E402


def cfg(**over):
    c = load_config()
    for k, v in over.items():
        setattr(c, k, v)
    return c


class FakeCH(object):
    def __init__(self, fail_tables=()):
        self.inserted, self.fail_tables = [], set(fail_tables)

    def insert(self, table, rows):
        if table in self.fail_tables:
            raise RuntimeError("Code: 60. UNKNOWN_TABLE siem.%s" % table)
        self.inserted.append((table, rows))

    def query(self, *a, **k):
        return []

    def rows(self, table):
        return [r for t, rs in self.inserted for r in rs if t == table]


def features(asset, hour=12, n=300, hours_with_data=170, base_events=5000, cold=False, novel=True):
    """A window that is clearly unusual (volume spike, never-seen patterns, a new address and user) unless novel=False."""
    return {"asset_id": asset, "hostname": asset, "window_minutes": 30, "window_start": "2026-11-26 11:30:00.000", "window_end": "2026-11-26 12:00:00.000", "window_events": n, "window_hour": hour,
            "templates": [{"tpl": "auth failure <n>", "n": n, "base_n": 0 if novel else 50, "eid": "e1"}], "novel": {"src_ip": [{"v": "203.0.113.5", "n": 9, "eid": "e1"}] if novel else [], "user": [{"v": "mallory", "n": 4, "eid": "e1"}] if novel else [], "process": []},
            "baseline": {"days": 7, "hours_with_data": hours_with_data, "span_hours": 168, "events": base_events, "hourly_mean": 6.0, "hourly_std": 2.0, "hour_hist": [200] * 24, "cold_start": cold}}


class Client(object):
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.calls = reply, error, 0
        self.cfg = None

    def chat(self, evidence, system=None, schema=None, user_msg=None):
        self.calls += 1
        if self.error:
            raise self.error
        return {"model": "qwen2.5:3b", "duration_ms": 1500, "content": json.dumps(self.reply)}


def finding(title="Burst of authentication failures", category="credential_access", refs=("STATS",)):
    return {"title": title, "category": category, "risk": "medium", "confidence": "medium", "explanation": "The rate is far above this host's normal.", "evidence_refs": list(refs), "mitre_ids": ["T1110"],
            "what_would_confirm": ["Look at the sign-in records."], "benign_explanations": ["A deployment."], "missing_telemetry": ["Network flows."]}


def reply(findings, verdict="suspicious"):
    return {"verdict": verdict, "summary": "The window is unusual for this host.", "findings": findings, "uncertainty": "Only a sample of events was provided."}


def detector(hosts, client, ch=None, dup=None, **over):
    """A detector whose database reads are replaced: `hosts` is {asset_id: features}."""
    d = D.Detector(cfg(**over), ch or FakeCH(), client)
    d.candidates = lambda ws, we: [{"asset_id": a, "hostname": a, "n": f["window_events"], "synthetic": 0} for a, f in hosts.items()]
    d.collect = lambda a, ws, we: (hosts[a["asset_id"]], [], [], [])
    d.in_backoff = lambda asset: False
    d.recently_analysed = lambda asset, score: False
    d.duplicate_of = lambda asset, category, own, ws: (dup or {}).get(category, "")
    return d


# ------------------------------------------------------------------ history requirements
def test_baseline_uses_the_history_the_host_has_not_the_configured_maximum():
    ws = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
    young = [{"h": "2026-11-26 02:00:00"}, {"h": "2026-11-26 03:00:00"}, {"h": "2026-11-26 09:00:00"}]
    assert D.baseline_span_hours(young, ws, 7, 3) == 10          # first data 10 hours before the window, not 168
    old = [{"h": "2026-11-10 00:00:00"}]
    assert D.baseline_span_hours(old, ws, 7, 1) == 168           # capped at the configured baseline
    assert D.baseline_span_hours([], ws, 7, 0) == 168
    assert D.baseline_span_hours([{"h": "garbage"}], ws, 7, 1) == 168
    mean_young, _ = D.hourly_stats([20] * 10, D.baseline_span_hours([{"h": "2026-11-26 02:00:00"}] * 10, ws, 7, 10))
    mean_diluted, _ = D.hourly_stats([20] * 10, 168)
    assert mean_young == 20.0 and mean_diluted < 2, "dividing by 168 hours would call a steady 20 events/hour host quiet and every normal hour a spike"


def test_cold_start_damps_the_score_and_is_configurable():
    hot, cold = D.score_features(features("a", cold=False)), D.score_features(features("a", cold=True))
    assert cold["cold_start"] and not hot["cold_start"] and cold["score"] == round(hot["score"] * D.COLD_FACTOR, 3)
    c = load_config()
    assert (c.detect_min_history_hours, c.detect_min_history_events) == (24, 200)
    os.environ["AI_DETECT_MIN_HISTORY_HOURS"], os.environ["AI_DETECT_MIN_HISTORY_EVENTS"] = "48", "1000"
    try:
        c2 = load_config()
        assert (c2.detect_min_history_hours, c2.detect_min_history_events) == (48, 1000) and c2.public()["detect_min_history_hours"] == 48
    finally:
        del os.environ["AI_DETECT_MIN_HISTORY_HOURS"], os.environ["AI_DETECT_MIN_HISTORY_EVENTS"]


# ------------------------------------------------------------------ the full path for an eligible host
def test_eligible_host_reaches_the_model_and_the_finding_is_persisted_and_the_run_recorded():
    ch, client = FakeCH(), Client(reply([finding()]))
    d = detector({"web": features("web"), "quiet": features("quiet", n=6, novel=False)}, client, ch)
    assert d.tick() == 2
    scans = {r["asset_id"]: r for r in ch.rows("ai_detect_scans")}
    assert scans["web"]["outcome"] == "suspicious" and scans["web"]["findings"] == 1 and scans["web"]["model"] == "qwen2.5:3b" and scans["quiet"]["outcome"] == "below_threshold"
    f = ch.rows("ai_findings")
    assert len(f) == 1 and f[0]["asset_id"] == "web" and f[0]["mode"] == "shadow" and json.loads(f[0]["validation"])["ok"] and "STATS" in f[0]["evidence_refs"]
    assert not ch.rows("alerts"), "shadow mode writes no alert"
    run = ch.rows("ai_detect_runs")[0]
    assert (run["outcome"], run["candidates"], run["scans"], run["model_calls"], run["findings"], run["below_threshold"]) == ("ok", 2, 2, 1, 1, 1)
    assert d.public_stats()["last_run"]["outcome"] == "ok" and d.public_stats()["config"]["min_history_hours"] == 24


def test_a_cold_start_host_is_recorded_as_such_even_with_a_real_spike():
    ch = FakeCH(); d = detector({"new": features("new", hours_with_data=3, base_events=40, cold=True)}, Client(reply([finding()])), ch)
    d.tick()
    row = ch.rows("ai_detect_scans")[0]
    assert row["cold_start"] == 1 and row["outcome"] in ("below_threshold", "suspicious")
    assert ch.rows("ai_detect_runs")[0]["cold_start"] == 1


# ------------------------------------------------------------------ the model cannot be used
def test_a_model_outage_does_not_blind_the_scan_to_the_other_hosts():
    ch = FakeCH(); client = Client(error=OllamaError("unavailable", "connection refused"))
    d = detector({"a": features("a"), "b": features("b"), "c": features("c", n=6, novel=False)}, client, ch)
    d.tick()
    out = {r["asset_id"]: (r["outcome"], r["error_kind"]) for r in ch.rows("ai_detect_scans")}
    assert out["a"] == ("model_error", "unavailable")
    assert out["b"] == ("deferred_model_unavailable", "unavailable"), "an unusual window that could not be judged is not 'nothing found'"
    assert out["c"][0] == "below_threshold", "the statistical stage needs no model, so the quiet host is still recorded"
    assert client.calls == 1, "no further model calls once the server proved unreachable in this scan"
    run = ch.rows("ai_detect_runs")[0]
    assert run["outcome"] == "model_unavailable" and run["error_kind"] == "unavailable" and run["deferred"] == 1 and run["model_errors"] == 1 and "connection refused" in run["error"]
    assert not ch.rows("ai_findings")


def test_each_model_failure_has_its_own_recorded_reason():
    for kind in ("timeout", "model_missing", "circuit_open"):
        ch = FakeCH(); detector({"a": features("a"), "b": features("b")}, Client(error=OllamaError(kind, "x")), ch).tick()
        assert ch.rows("ai_detect_scans")[0]["error_kind"] == kind and ch.rows("ai_detect_runs")[0]["outcome"] == "model_unavailable"
    ch = FakeCH(); detector({"a": features("a"), "b": features("b")}, Client(error=OllamaError("bad_response", "garbled")), ch).tick()      # the server answered: other hosts still get their turn
    assert [r["outcome"] for r in ch.rows("ai_detect_scans")] == ["model_error", "model_error"] and ch.rows("ai_detect_runs")[0]["outcome"] == "ok"


def test_malformed_and_unciteable_output_is_not_a_silent_no_finding():
    ch = FakeCH(); d = detector({"a": features("a")}, type("C", (), {"calls": 0, "chat": lambda self, *a, **k: {"model": "m", "duration_ms": 1, "content": "I think it is suspicious!"}})(), ch); d.tick()
    row = ch.rows("ai_detect_scans")[0]
    assert (row["outcome"], row["error_kind"]) == ("invalid_response", "validation") and ch.rows("ai_detect_runs")[0]["invalid_responses"] == 1 and not ch.rows("ai_findings")
    ch = FakeCH(); detector({"a": features("a")}, Client(reply([finding(refs=("E99",))])), ch).tick()
    row = ch.rows("ai_detect_scans")[0]
    assert (row["outcome"], row["error_kind"]) == ("insufficient_evidence", "findings_dropped"), "the model said suspicious and the checks discarded it: say so"
    ch = FakeCH(); detector({"a": features("a")}, Client(reply([], "benign_likely")), ch).tick()
    row = ch.rows("ai_detect_scans")[0]
    assert (row["outcome"], row["error_kind"]) == ("benign_likely", "")


def test_the_run_history_table_missing_never_stops_the_detector():
    ch = FakeCH(fail_tables=("ai_detect_runs",)); d = detector({"a": features("a")}, Client(reply([finding()])), ch)
    assert d.tick() == 1 and len(ch.rows("ai_findings")) == 1 and d._warned_runs
    d.tick()      # still works, and does not warn again


def test_the_detector_writes_only_its_own_tables():
    d = D.Detector(cfg(), FakeCH(), Client())
    for table in ("ai_findings", "ai_detect_scans", "ai_detect_runs", "ai_alert_log"):
        d._insert(table, [])
    for table in ("assets", "alert_status", "ai_finding_reviews", "response_actions"):
        try:
            d._insert(table, [{}]); assert False, table
        except RuntimeError:
            pass
    try:
        d._insert("alerts", [{"source": "ai-detector", "alert_id": "al-ai-1", "level": 5}]); assert False, "shadow mode never writes alerts"
    except RuntimeError as e:
        assert "AI_DETECT_MODE=alerts" in str(e)


# ------------------------------------------------------------------ deduplication
def test_a_finding_id_is_stable_across_the_models_wording_and_differs_by_behaviour_and_bucket():
    t = datetime(2026, 11, 26, 12, 14, tzinfo=timezone.utc)
    a = D.finding_id("h", t, 30, "credential_access", "Burst of failures")
    assert a == D.finding_id("h", t, 30, "credential_access", "Repeated login errors") == D.finding_id("h", t + timedelta(minutes=10), 30, "credential_access")
    assert a != D.finding_id("h", t, 30, "persistence", "Burst of failures") and a != D.finding_id("h", t + timedelta(minutes=40), 30, "credential_access") and a != D.finding_id("h2", t, 30, "credential_access")


def test_one_behaviour_is_reported_once_per_scan_and_not_again_for_an_overlapping_window():
    ch = FakeCH(); two = [finding("Burst of failures"), dict(finding("Repeated login errors"), risk="high")]
    d = detector({"a": features("a")}, Client(reply(two)), ch); d.tick()
    rows = ch.rows("ai_findings")
    assert len(rows) == 1 and rows[0]["title"] == "Repeated login errors", "same behaviour, two wordings: one finding, the higher-risk one"
    assert d.stats["deduplicated"] == 1
    ch = FakeCH(); d = detector({"a": features("a")}, Client(reply([finding()])), ch, dup={"credential_access": "af-earlier"}); d.tick()
    assert not ch.rows("ai_findings") and ch.rows("ai_detect_scans")[0]["error_kind"] == "duplicate_finding" and ch.rows("ai_detect_runs")[0]["deduplicated"] == 1
    ch = FakeCH(); d = detector({"a": features("a")}, Client(reply([finding(), finding("Odd persistence", "persistence")])), ch, dup={"credential_access": "af-earlier"}); d.tick()
    assert [r["category"] for r in ch.rows("ai_findings")] == ["persistence"], "only the behaviour already reported is dropped"


def test_the_budget_defers_extra_windows_and_says_so():
    ch = FakeCH(); hosts = {k: features(k) for k in "abcd"}
    d = detector(hosts, Client(reply([], "benign_likely")), ch, detect_max_per_scan=2); d.tick()
    outcomes = [r["outcome"] for r in ch.rows("ai_detect_scans")]
    assert outcomes.count("benign_likely") == 2 and outcomes.count("deferred_budget") == 2 and ch.rows("ai_detect_runs")[0]["deferred"] == 2


def test_an_idle_scan_and_a_disabled_detector_are_recorded_or_silent_as_they_should():
    ch = FakeCH(); d = detector({}, Client(), ch); assert d.tick() == 0 and ch.rows("ai_detect_runs")[0]["outcome"] == "idle"
    off = D.Detector(cfg(detect_mode="off", detect_enabled=False), FakeCH(), Client())
    assert off.tick() == 0 and off.public_stats()["enabled"] is False
