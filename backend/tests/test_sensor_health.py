"""Sensor and tamper health, the processor's side (Phase 3f-1, docs/sensor-health.md): the agent's sensor report is cleaned and stored, changes between heartbeats are detected, and at most two of
them can raise an alert. Pure logic first (no database, no Kafka), then the real processor with the real schema."""
import importlib.util
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(BACKEND, "services", "common"))
sys.path.insert(0, HERE)
from siemcommon import schema  # noqa: E402
from siemcommon.redact import redact_text  # noqa: E402


def load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(BACKEND, *path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


H = load("kavach_health", "services", "processor", "health.py")
AS = load("kavach_agent_status", "services", "processor", "agent_status.py")
NATIVE_SRC = open(os.path.join(BACKEND, "services", "processor", "native.py")).read()
T0 = 1795000000


def iso(t):
    return schema.ch_ts(schema.utcnow().__class__.fromtimestamp(t, tz=schema.utcnow().tzinfo)).replace(" ", "T") + "Z"


def hb(asset="a-1", t=T0, version="1.6.0", uptime=1000, sensors=None, recv=None, hostname="web-1", agent="ag-1", has_uptime=True):
    """(event, row, cleaned sensors) as the processor would hand them to the tracker. recv: seconds after t that ingest received it (default 1)"""
    ev = {"event_id": "hb-%s-%d" % (asset, t), "timestamp": iso(t), "asset": {"id": asset, "hostname": hostname}, "provenance": {"received_at": schema.ch_ts(schema.utcnow().__class__.fromtimestamp(t + (1 if recv is None else recv), tz=schema.utcnow().tzinfo))}}
    row = {"agent_id": agent, "agent_version": version, "uptime_s": uptime, "has_uptime": 1 if has_uptime else 0}
    return ev, row, sensors or {}


def aud(running=True, keys=None, state="ok", **kw):
    s = {"state": state, "auditd_running": running}
    if keys is not None:
        s["keys_configured"] = keys
    s.update(kw)
    return {"auditd": s}


def feed(tr, *beats):
    out = []
    for b in beats:
        out.append(tr.observe(*b))
    return out


kinds = lambda evs: [e["kind"] for e in evs]  # noqa: E731


# ------------------------------------------------------------------ the sensor report
def test_the_sensor_report_is_reduced_to_whitelisted_bounded_fields():
    raw = {"auditd": {"state": "ok", "detail": "x" * 900, "events": 12, "lag_bytes": 5, "skipped_bytes": 0, "unparsed_lines": 3, "evicted": 0, "last_read": "2026-11-27T10:00:00Z", "auditd_running": True,
                      "log": "/var/log/audit/audit.log", "keys_configured": {"kavach_exec": True, "kavach_net": False, "Bad Key": True, "x": "yes"}, "dropped": {"filtered": 4, "bad": -1, "ok_": 2.5},
                      "evil": "x" * 9000, "nested": {"a": 1}},
           "Bad Name": {"state": "ok"}, "3x": {"state": "ok"}, "notadict": 5}
    c = AS.clean_sensors(raw, redact_text)
    assert set(c) == {"auditd"}
    a = c["auditd"]
    assert len(a["detail"]) == 200 and a["events"] == 12 and a["auditd_running"] is True and a["keys_configured"] == {"kavach_exec": True, "kavach_net": False} and a["dropped"] == {"filtered": 4}
    assert "evil" not in a and "nested" not in a and len(json.dumps(c)) < 1500


@pytest.mark.parametrize("bad", [None, [], "x", 5, True])
def test_a_sensor_report_that_is_not_an_object_gives_nothing(bad):
    assert AS.clean_sensors(bad, redact_text) == {}


def test_values_of_the_wrong_type_are_dropped_not_converted():
    c = AS.clean_sensors({"auditd": {"state": "great", "events": "12", "lag_bytes": -5, "skipped_bytes": True, "auditd_running": "yes", "last_read": 5, "keys_configured": "all"}}, redact_text)
    assert c == {"auditd": {"state": "unknown"}}, "an unknown state is labelled unknown, never trusted"


def test_secrets_in_a_sensor_detail_are_redacted_and_control_characters_removed():
    c = AS.clean_sensors({"auditd": {"state": "error", "detail": "cannot read: password=hunter2\x00 token=abcdef0123456789abcdef", "log": "/var/log/a\x00udit"}}, redact_text)
    assert "hunter2" not in json.dumps(c) and "abcdef0123456789abcdef" not in json.dumps(c) and "\x00" not in json.dumps(c)


def test_at_most_eight_sensors_are_kept():
    c = AS.clean_sensors({"s%d" % i: {"state": "ok"} for i in range(30)}, redact_text)
    assert len(c) == 8


def test_the_status_row_carries_the_sensors_as_json_and_empty_text_when_there_are_none():
    base = {"timestamp": "2026-11-27T10:00:00Z", "family": "heartbeat", "agent": {"id": "a", "version": "1.6.0"}, "asset": {"id": "a", "hostname": "h"}, "provenance": {"collector": "x"}}
    row = AS.status_row(dict(base, payload={"sensors": aud(True, {"kavach_exec": True})}), schema.utcnow(), redact_text)
    assert json.loads(row["sensors"]) == {"auditd": {"state": "ok", "auditd_running": True, "keys_configured": {"kavach_exec": True}}}
    assert AS.status_row(dict(base, payload={}), schema.utcnow(), redact_text)["sensors"] == "", "nothing reported: nothing stored, nothing filled in"


# ------------------------------------------------------------------ the first heartbeat, duplicates, memory
def test_the_first_heartbeat_of_a_host_only_sets_the_baseline():
    assert H.HealthTracker().observe(*hb(sensors=aud(False))) == []


def test_a_copy_or_an_older_heartbeat_changes_nothing():
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, uptime=1000, sensors=aud(True)))
    assert tr.observe(*hb(t=T0, uptime=5, sensors=aud(False))) == [] and tr.observe(*hb(t=T0 - 60, uptime=5, sensors=aud(False))) == []
    assert kinds(tr.observe(*hb(t=T0 + 60, uptime=1060, sensors=aud(False)))) == ["audit_stopped"], "the baseline was not disturbed by the ignored ones"


def test_memory_is_bounded_and_the_oldest_host_is_forgotten_first():
    tr = H.HealthTracker(max_assets=3)
    for i in range(6):
        tr.observe(*hb(asset="a-%d" % i, t=T0 + i, hostname="h%d" % i))
    assert list(tr.last) == ["a-3", "a-4", "a-5"] and set(tr.flags) == {"a-3", "a-4", "a-5"}
    assert tr.observe(*hb(asset="a-0", t=T0 + 99, sensors=aud(False))) == [], "a forgotten host is a new baseline, not a false change"


# ------------------------------------------------------------------ restarts
def test_a_restart_is_an_uptime_that_is_lower_than_it_should_be():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, uptime=5000), hb(t=T0 + 60, uptime=5060), hb(t=T0 + 120, uptime=20))
    assert out[0] == [] and out[1] == [] and kinds(out[2]) == ["agent_restarted"]
    d = out[2][0]
    assert d["severity"] == "info" and d["confidence"] == "observed" and d["alert"] is False and d["detail"]["uptime_before_s"] == 5060 and d["detail"]["uptime_now_s"] == 20 and "normal" not in d["title"].lower()
    assert "look the same" in d["detail"]["note"], "updates and reboots are said to look the same as a kill"


def test_the_restart_slack_is_exactly_thirty_seconds():
    for uptime, restarted in ((1060 - 30, False), (1060 - 31, True)):
        tr = H.HealthTracker()
        tr.observe(*hb(t=T0, uptime=1000))
        assert (kinds(tr.observe(*hb(t=T0 + 60, uptime=uptime))) == ["agent_restarted"]) is restarted, uptime


def test_no_restart_without_uptime_or_across_identities():
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, uptime=5000, has_uptime=False))
    assert tr.observe(*hb(t=T0 + 60, uptime=1)) == []
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, uptime=5000, agent="ag-1"))
    assert tr.observe(*hb(t=T0 + 60, uptime=1, agent="ag-2")) == [], "another agent identity is not a restart of this one"


def test_three_restarts_within_an_hour_are_a_restart_loop_and_a_slow_pattern_is_not():
    tr = H.HealthTracker()
    beats, t, up = [hb(t=T0, uptime=9000)], T0, 9000
    for i in range(3):
        t += 100
        beats.append(hb(t=t, uptime=5))
        t += 100
        beats.append(hb(t=t, uptime=105))
    out = feed(tr, *beats)
    flat = [k for o in out for k in kinds(o)]
    assert flat.count("agent_restarted") == 3 and flat.count("agent_restart_loop") == 1 and "3 times" in [e["title"] for o in out for e in o if e["kind"] == "agent_restart_loop"][0]
    tr = H.HealthTracker()
    slow = [hb(t=T0, uptime=9000)]
    t = T0
    for i in range(3):
        t += 3700
        slow.append(hb(t=t, uptime=5))
        t += 3700
        slow.append(hb(t=t, uptime=3705))
    assert "agent_restart_loop" not in [k for o in feed(tr, *slow) for k in kinds(o)]


# ------------------------------------------------------------------ versions
def test_a_lower_version_is_a_downgrade_a_higher_one_a_change_and_the_same_is_nothing():
    for new, want in (("1.5.0", ["agent_version_downgrade"]), ("1.6.1", ["agent_version_changed"]), ("1.6.0", []), ("2.0", ["agent_version_changed"]), ("weird", ["agent_version_changed"]), ("1.5.9", ["agent_version_downgrade"])):
        tr = H.HealthTracker()
        tr.observe(*hb(t=T0, version="1.6.0"))
        got = tr.observe(*hb(t=T0 + 60, version=new, uptime=1060))
        assert kinds(got) == want, new
        if "agent_version_downgrade" in want:
            assert got[0]["severity"] == "warning" and got[0]["detail"] == {"from": "1.6.0", "to": new, "note": got[0]["detail"]["note"]} and "rollback" in got[0]["detail"]["note"]


def test_a_version_tuple_reads_the_usual_shapes():
    assert [H.version_tuple(v) for v in ("1.6.0", "v1.6", "1.6.0-rc1", " 2.0.3", "x", "", None)] == [(1, 6, 0), (1, 6, 0), (1, 6, 0), (2, 0, 3), None, None, None]


def test_no_version_event_when_the_identity_changed_or_a_version_is_missing():
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, version="1.6.0", agent="ag-1"))
    assert tr.observe(*hb(t=T0 + 60, version="1.2.0", agent="ag-2")) == []
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, version="", uptime=1000))
    assert tr.observe(*hb(t=T0 + 60, version="1.6.0", uptime=1060)) == []


# ------------------------------------------------------------------ the same host name under two identities
def test_two_identities_with_one_host_name_are_reported_once_with_both_explanations():
    tr = H.HealthTracker()
    tr.observe(*hb(asset="a-old", t=T0, hostname="web-1", agent="ag-old"))
    out = tr.observe(*hb(asset="a-new", t=T0 + 600, hostname="web-1", agent="ag-new"))
    assert kinds(out) == ["agent_identity_overlap"] and out[0]["confidence"] == "indicator" and out[0]["alert"] is False
    assert out[0]["detail"]["other_asset_id"] == "a-old" and out[0]["detail"]["other_seen_s_ago"] == 600 and "re-enrolled" in out[0]["detail"]["note"] and "share a name" in out[0]["detail"]["note"]
    assert tr.observe(*hb(asset="a-new", t=T0 + 660, hostname="web-1", agent="ag-new", uptime=1660)) == [], "reported once for the pair"


def test_two_identities_alternating_on_one_host_name_are_reported_once_each_not_on_every_heartbeat():
    tr = H.HealthTracker()
    out = []
    for i in range(8):
        a = "a-old" if i % 2 == 0 else "a-new"
        out += tr.observe(*hb(asset=a, t=T0 + 60 * i, hostname="web-1", agent=a, uptime=100 + 60 * i))
    assert [e["kind"] for e in out] == ["agent_identity_overlap", "agent_identity_overlap"] and {e["detail"]["other_asset_id"] for e in out} == {"a-old", "a-new"}


def test_the_overlap_needs_the_other_identity_to_be_recent_and_a_real_host_name():
    tr = H.HealthTracker()
    tr.observe(*hb(asset="a-old", t=T0, hostname="web-1"))
    assert tr.observe(*hb(asset="a-new", t=T0 + 24 * 3600, hostname="web-1")) == [], "a day later the old one is history"
    tr = H.HealthTracker()
    tr.observe(*hb(asset="a-1", t=T0, hostname=""))
    assert tr.observe(*hb(asset="a-2", t=T0 + 5, hostname="")) == []
    tr = H.HealthTracker()
    tr.observe(*hb(asset="a-1", t=T0, hostname="web-1"))
    assert tr.observe(*hb(asset="a-2", t=T0 + 5, hostname="web-2")) == []


# ------------------------------------------------------------------ the clock
def test_a_clock_that_is_ahead_needs_two_heartbeats_in_a_row_and_is_reported_once():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, recv=-300, uptime=1), hb(t=T0 + 60, recv=-300, uptime=61), hb(t=T0 + 120, recv=-300, uptime=121))
    assert out[0] == [] and kinds(out[1]) == ["clock_ahead"] and out[2] == []
    assert out[1][0]["severity"] == "warning" and out[1][0]["detail"]["skew_s"] == 300 and "5 minutes" in out[1][0]["title"] and "cannot be stamped in the future by delay" in out[1][0]["detail"]["note"]
    assert "more than a minute" in out[1][0]["detail"]["note"], "the consequence for the responder is stated"


def test_one_early_heartbeat_is_not_a_clock_problem_and_a_big_skew_is_an_error():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, recv=-500, uptime=1), hb(t=T0 + 60, recv=1, uptime=61), hb(t=T0 + 120, recv=1, uptime=121))
    assert all(o == [] for o in out)
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, recv=-3600, uptime=1), hb(t=T0 + 60, recv=-3600, uptime=61))
    assert out[1][0]["severity"] == "error"
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, recv=-601, uptime=1), hb(t=T0 + 60, recv=-601, uptime=61))
    assert out[1][0]["severity"] == "error"
    tr = H.HealthTracker()
    assert feed(tr, hb(t=T0, recv=-600, uptime=1), hb(t=T0 + 60, recv=-600, uptime=61))[1][0]["severity"] == "warning", "exactly 600 is still a warning"


def test_a_clock_that_is_behind_is_only_reported_when_the_lag_does_not_shrink():
    tr = H.HealthTracker()
    out = feed(tr, *[hb(t=T0 + 60 * i, recv=400 + (i % 2) * 20, uptime=1 + 60 * i) for i in range(6)])
    flat = [e for o in out for e in o]
    assert [e["kind"] for e in flat] == ["clock_behind"] and "7 minutes" in flat[0]["title"] and "backlog" in flat[0]["detail"]["note"]
    tr = H.HealthTracker()
    drain = feed(tr, *[hb(t=T0 + 60 * i, recv=2000 - 330 * i, uptime=1 + 60 * i) for i in range(6)])
    assert [e for o in drain for e in o] == [], "a spool backlog draining (shrinking lag) is not a wrong clock"
    tr = H.HealthTracker()
    assert [e for o in feed(tr, *[hb(t=T0 + 60 * i, recv=400 + 100 * (i % 2), uptime=1 + 60 * i) for i in range(6)]) for e in o] == [], "a lag that varies by more than a minute is delay"
    tr = H.HealthTracker()
    assert [e for o in feed(tr, *[hb(t=T0 + 60 * i, recv=250, uptime=1 + 60 * i) for i in range(8)]) for e in o] == [], "under five minutes behind is not reported"


def test_a_constant_lag_needs_five_heartbeats_before_it_is_called_a_wrong_clock():
    tr = H.HealthTracker()
    out = feed(tr, *[hb(t=T0 + 60 * i, recv=400, uptime=1 + 60 * i) for i in range(5)])
    assert [k for o in out[:4] for k in kinds(o)] == [] and kinds(out[4]) == ["clock_behind"], "four are not enough, the fifth is"


def test_the_clock_is_reported_correct_again_after_two_good_heartbeats_and_not_before():
    tr = H.HealthTracker()
    beats = [hb(t=T0, recv=-300, uptime=1), hb(t=T0 + 60, recv=-300, uptime=61), hb(t=T0 + 120, recv=1, uptime=121), hb(t=T0 + 180, recv=1, uptime=181), hb(t=T0 + 240, recv=1, uptime=241)]
    out = feed(tr, *beats)
    assert kinds(out[1]) == ["clock_ahead"] and out[2] == [] and kinds(out[3]) == ["clock_ok"] and out[4] == []
    assert [e["kind"] for o in out for e in o] == ["clock_ahead", "clock_ok"]


def test_without_an_ingest_time_the_clock_is_not_judged():
    tr = H.HealthTracker()
    e1, r1, s1 = hb(t=T0)
    e1["provenance"] = {}
    e2, r2, s2 = hb(t=T0 + 60, uptime=1060)
    e2["provenance"] = {}
    assert tr.observe(e1, r1, s1) == [] and tr.observe(e2, r2, s2) == []


# ------------------------------------------------------------------ sensors
def test_a_sensor_that_stops_collecting_is_a_warning_and_when_it_recovers_that_is_said():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, sensors=aud(True, state="ok")), hb(t=T0 + 60, uptime=1060, sensors=aud(True, state="permission_denied", detail="permission denied: the agent must run as root")),
               hb(t=T0 + 120, uptime=1120, sensors=aud(True, state="ok")))
    assert kinds(out[1]) == ["sensor_state_changed"] and out[1][0]["severity"] == "warning" and out[1][0]["title"] == "The auditd sensor changed from ok to permission denied" and "root" in out[1][0]["detail"]["reason"]
    assert kinds(out[2]) == ["sensor_recovered"] and out[2][0]["severity"] == "info"


def test_starting_and_unsupported_are_information_and_a_sensor_seen_for_the_first_time_is_a_baseline():
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, sensors={}))
    assert tr.observe(*hb(t=T0 + 60, uptime=1060, sensors=aud(True, state="ok"))) == [], "no earlier report: nothing changed"
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, sensors=aud(True, state="starting")))
    out = tr.observe(*hb(t=T0 + 60, uptime=1060, sensors=aud(True, state="unsupported")))
    assert out[0]["severity"] == "info"


def test_auditd_stopping_while_the_agent_keeps_running_is_the_alert_eligible_finding():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, sensors=aud(True, {"kavach_exec": True})), hb(t=T0 + 60, uptime=1060, sensors=aud(False, {"kavach_exec": True})))
    e = out[1][0]
    assert kinds(out[1]) == ["audit_stopped"] and e["severity"] == "error" and e["confidence"] == "observed" and e["alert"] is True
    assert "kept reporting" in e["detail"]["note"] and "crash" in e["detail"]["note"]


def test_the_same_change_during_an_agent_restart_is_only_an_indicator_and_never_an_alert():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, uptime=9000, sensors=aud(True, {"kavach_exec": True})), hb(t=T0 + 60, uptime=3, sensors=aud(False, {"kavach_exec": False})))
    by = {e["kind"]: e for e in out[1]}
    assert set(by) == {"agent_restarted", "audit_stopped", "audit_rules_missing"}
    assert by["audit_stopped"]["alert"] is False and by["audit_stopped"]["confidence"] == "indicator" and "artefact of the restart" in by["audit_stopped"]["detail"]["note"]
    assert by["audit_rules_missing"]["alert"] is False and by["audit_rules_missing"]["confidence"] == "indicator"


def test_lost_audit_rules_are_named_and_only_keys_that_were_present_count():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, sensors=aud(True, {"kavach_exec": True, "kavach_net": True, "other": False})),
               hb(t=T0 + 60, uptime=1060, sensors=aud(True, {"kavach_exec": False, "kavach_net": False, "other": False})))
    e = out[1][0]
    assert kinds(out[1]) == ["audit_rules_missing"] and e["detail"]["keys"] == ["kavach_exec", "kavach_net"] and e["alert"] is True and "kavach_exec, kavach_net" in e["title"]
    tr = H.HealthTracker()
    assert feed(tr, hb(t=T0, sensors=aud(True, {"kavach_exec": True})), hb(t=T0 + 60, uptime=1060, sensors=aud(True, {})))[1] == [], "a key that is no longer REPORTED is not 'gone'"
    tr = H.HealthTracker()
    assert feed(tr, hb(t=T0, sensors=aud(True, {"a": False})), hb(t=T0 + 60, uptime=1060, sensors=aud(True, {"a": False})))[1] == [], "a rule that was never loaded did not go missing"


def test_auditd_coming_back_is_information_and_a_host_that_never_ran_it_raises_nothing():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, sensors=aud(False)), hb(t=T0 + 60, uptime=1060, sensors=aud(False)), hb(t=T0 + 120, uptime=1120, sensors=aud(True)))
    assert out[1] == [] and kinds(out[2]) == ["audit_started"] and out[2][0]["alert"] is False
    assert "audit_stopped" not in [k for o in out for k in kinds(o)], "a host whose auditd runs under another name looks 'not running' from the start: only a CHANGE counts"


def test_a_lagging_sensor_and_skipped_records_are_reported_when_they_happen():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, sensors=aud(True, lag_bytes=1000)), hb(t=T0 + 60, uptime=1060, sensors=aud(True, lag_bytes=H.LAG_WARN_BYTES)), hb(t=T0 + 120, uptime=1120, sensors=aud(True, lag_bytes=H.LAG_WARN_BYTES * 2)),
               hb(t=T0 + 180, uptime=1180, sensors=aud(True, lag_bytes=10, skipped_bytes=5000)))
    assert kinds(out[1]) == ["sensor_lagging"] and out[2] == [], "reported when it crosses the line, not on every heartbeat"
    assert kinds(out[3]) == ["sensor_skipped_records"] and "never turned into events" in out[3][0]["detail"]["note"]
    tr = H.HealthTracker()
    assert feed(tr, hb(t=T0, sensors=aud(True, lag_bytes=H.LAG_WARN_BYTES - 1)), hb(t=T0 + 60, uptime=1060, sensors=aud(True, lag_bytes=H.LAG_WARN_BYTES - 1)))[1] == []


def test_nothing_carries_over_between_agent_identities():
    tr = H.HealthTracker()
    tr.observe(*hb(t=T0, agent="ag-1", sensors=aud(True, {"kavach_exec": True})))
    assert tr.observe(*hb(t=T0 + 60, agent="ag-2", sensors=aud(False, {"kavach_exec": False}))) == []


def test_every_event_has_the_fields_the_table_needs():
    tr = H.HealthTracker()
    out = feed(tr, hb(t=T0, uptime=9000, version="1.6.0", sensors=aud(True, {"k": True}), recv=-300), hb(t=T0 + 60, uptime=3, version="1.2.0", sensors=aud(False, {"k": False}), recv=-300, hostname="web-1"))
    evs = [e for o in out for e in o]
    assert len(evs) >= 5
    for e in evs:
        assert set(e) == {"kind", "severity", "confidence", "title", "detail", "alert"} and e["severity"] in ("info", "warning", "error") and e["confidence"] in ("observed", "indicator") and e["title"] and isinstance(e["detail"], dict)
        assert json.dumps(e["detail"]) and len(json.dumps(e["detail"])) < 1500


# ------------------------------------------------------------------ alert limits
def test_an_alert_is_allowed_once_per_host_and_kind_per_cooldown_and_the_hourly_cap_holds():
    clock = [1000.0]
    g = H.AlertGate(per_host_s=100, per_hour=3, now=lambda: clock[0])
    assert g.allow("a", "audit_stopped") and not g.allow("a", "audit_stopped") and g.allow("a", "audit_rules_missing") and g.allow("b", "audit_stopped")
    assert not g.allow("c", "audit_stopped"), "the hourly cap of 3 is reached"
    clock[0] += 3601
    assert g.allow("c", "audit_stopped") and g.allow("a", "audit_stopped"), "an hour later the cap and the cooldown have both passed"


def test_the_event_id_is_stable_per_heartbeat_and_differs_by_kind_and_heartbeat():
    a = H.event_id("a-1", "audit_stopped", "hb-1")
    assert a == H.event_id("a-1", "audit_stopped", "hb-1") and a.startswith("hl-") and len(a) == 27
    assert len({a, H.event_id("a-1", "audit_started", "hb-1"), H.event_id("a-1", "audit_stopped", "hb-2"), H.event_id("a-2", "audit_stopped", "hb-1")}) == 4


def test_the_only_detections_are_the_two_audit_ones_and_they_live_where_the_catalog_test_reads_them():
    n = load("kavach_native_h", "services", "processor", "native.py")
    assert set(n.HEALTH_DETECTIONS) == {"audit_stopped", "audit_rules_missing"} and {d["rule_id"] for d in n.HEALTH_DETECTIONS.values()} == {"sx-hlth-100", "sx-hlth-101"}
    for d in n.HEALTH_DETECTIONS.values():
        assert d["level"] == 10 and d["mitre"] == ["T1562.001"] and "agent kept reporting" in d["description"] or "kept reporting" in d["description"]
        assert '"%s"' % d["rule_id"] in NATIVE_SRC
    assert all(e["alert"] is False for e in [x for b in [feed(H.HealthTracker(), hb(t=T0, uptime=9000, version="1.6.0", recv=-300), hb(t=T0 + 60, uptime=3, version="1.2.0", recv=-300))] for o in b for x in o] if e["kind"] not in n.HEALTH_DETECTIONS)


# ------------------------------------------------------------------ the real processor
from test_process_telemetry import processor, rows  # noqa: E402,F401

PT0 = 1795000000


def beat(processor_, p, t, uptime, sensors, asset="a-host1", version="1.6.0", received=None, agent="ag-host1", host="web-1"):
    """a heartbeat through the real schema and the real processor -> its outputs"""
    ev = {"schema_version": "1.0", "event_id": "hb-%s-%d" % (asset, t), "family": "heartbeat", "timestamp": iso(t), "agent": {"id": agent, "version": version, "type": "agent"},
          "asset": {"id": asset, "hostname": host, "kind": "host"}, "provenance": {"collector": "siem-agent-py"}, "payload": {"uptime_s": uptime, "collectors": ["logs"], "sensors": sensors}}
    ok, err = schema.validate(ev)
    assert err is None, err
    ok["provenance"]["received_at"] = schema.ch_ts(schema.utcnow().__class__.fromtimestamp(t + (1 if received is None else received), tz=schema.utcnow().tzinfo))
    return p.handle(ok, schema.utcnow())


def stopped_pair(processor_, p, t=PT0):
    beat(processor_, p, t, 1000, aud(True, {"kavach_exec": True}))
    return beat(processor_, p, t + 60, 1060, aud(False, {"kavach_exec": True}))


def test_the_status_row_of_a_real_heartbeat_carries_the_sensors(processor):
    p = processor.Processor()
    out = beat(processor, p, PT0, 1000, aud(True, {"kavach_exec": True}, lag_bytes=5))
    (row,) = rows(out, "agent_status")
    assert json.loads(row["sensors"])["auditd"]["keys_configured"] == {"kavach_exec": True} and rows(out, "agent_health_events") == [], "the first heartbeat is a baseline"


def test_a_change_gives_a_timeline_row_and_an_events_row_and_in_shadow_mode_no_alert(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "shadow")
    p = processor.Processor()
    out = stopped_pair(processor, p)
    (h,) = rows(out, "agent_health_events")
    assert (h["kind"], h["severity"], h["confidence"], h["alerted"], h["asset_id"], h["hostname"], h["agent_id"]) == ("audit_stopped", "error", "observed", 0, "a-host1", "web-1", "ag-host1")
    assert h["event_id"].startswith("hl-") and json.loads(h["detail"])["sensor"] == "auditd" and h["title"] == "auditd was running and no longer is"
    (e,) = rows(out, "events")
    assert e["family"] == "agent.health" and e["event_id"] == h["event_id"] and e["collector"] == "kavach-platform" and e["message"] == h["title"] and e["severity"] == 0
    assert json.loads(e["data"])["kind"] == "audit_stopped" and rows(out, "alerts") == [], "shadow mode raises no alert"
    assert len(rows(out, "agent_status")) == 1 and rows(out, "assets"), "the heartbeat's own outputs are unchanged"


def test_in_alerts_mode_audit_stopped_raises_one_alert_with_evidence(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    p = processor.Processor()
    out = stopped_pair(processor, p)
    (a,) = rows(out, "alerts")
    (e,) = rows(out, "events")
    (h,) = rows(out, "agent_health_events")
    assert (a["rule_id"], a["level"], a["source"], a["mitre_ids"], a["asset_id"], a["hostname"]) == ("sx-hlth-100", 10, "native", ["T1562.001"], "a-host1", "web-1") and "kept reporting" in a["description"]
    assert a["event_ids"] == [e["event_id"]] == [h["event_id"]], "the alert's evidence is a stored events row"
    assert (e["severity"], e["rule_id"]) == (10, "sx-hlth-100") and h["alerted"] == 1
    assert json.loads(a["context"])["health"]["kind"] == "audit_stopped" and json.loads(a["context"])["health"]["confidence"] == "observed"


def test_lost_rules_raise_their_own_alert_and_other_changes_never_do(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    p = processor.Processor()
    beat(processor, p, PT0, 9000, aud(True, {"kavach_exec": True, "kavach_net": True}), version="1.6.0")
    out = beat(processor, p, PT0 + 60, 9060, aud(True, {"kavach_exec": False, "kavach_net": True}), version="1.2.0", received=-400)
    assert [a["rule_id"] for a in rows(out, "alerts")] == ["sx-hlth-101"]
    kinds_ = sorted(h["kind"] for h in rows(out, "agent_health_events"))
    assert kinds_ == ["agent_version_downgrade", "audit_rules_missing"], kinds_
    out = beat(processor, p, PT0 + 120, 5, aud(True, {"kavach_exec": False, "kavach_net": True}), version="1.2.0", received=-400)
    assert "agent_restarted" in [h["kind"] for h in rows(out, "agent_health_events")] and rows(out, "alerts") == []


def test_alerts_are_rate_limited_per_host_and_cannot_repeat_within_the_cooldown(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    p = processor.Processor()
    first = stopped_pair(processor, p, PT0)
    assert len(rows(first, "alerts")) == 1
    beat(processor, p, PT0 + 120, 1120, aud(True, {"kavach_exec": True}))
    again = beat(processor, p, PT0 + 180, 1180, aud(False, {"kavach_exec": True}))
    assert len(rows(again, "agent_health_events")) == 1 and rows(again, "alerts") == [], "the change is recorded; the alert is held back by the cooldown"
    assert rows(again, "agent_health_events")[0]["alerted"] == 0


def test_mode_off_stores_the_sensors_but_evaluates_nothing(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "off")
    p = processor.Processor()
    out = stopped_pair(processor, p)
    assert rows(out, "agent_health_events") == [] and rows(out, "alerts") == [] and rows(out, "events") == []
    assert json.loads(rows(out, "agent_status")[0]["sensors"])["auditd"]["auditd_running"] is False


def test_an_unknown_mode_is_shadow_never_alerts():
    src = open(os.path.join(BACKEND, "services", "processor", "main.py")).read()
    assert 'HEALTH_MODE = env("HEALTH_ALERT_MODE", "shadow")' in src and 'if HEALTH_MODE not in ("off", "shadow", "alerts"):\n    HEALTH_MODE = "shadow"' in src


def test_a_failing_health_check_never_stops_the_heartbeat(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    p = processor.Processor()

    def boom(*a, **k):
        raise RuntimeError("bug in a check")
    monkeypatch.setattr(p.health, "observe", boom)
    out = beat(processor, p, PT0, 1000, aud(True))
    assert rows(out, "agent_status") and rows(out, "assets") and rows(out, "agent_health_events") == []


def test_the_same_heartbeat_delivered_twice_gives_the_same_row_and_only_one_change(processor, monkeypatch):
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    p = processor.Processor()
    beat(processor, p, PT0, 1000, aud(True, {"kavach_exec": True}))
    a = beat(processor, p, PT0 + 60, 1060, aud(False, {"kavach_exec": True}))
    b = beat(processor, p, PT0 + 60, 1060, aud(False, {"kavach_exec": True}))
    assert len(rows(a, "agent_health_events")) == 1 and rows(b, "agent_health_events") == [], "the copy is not a second change"
    p2 = processor.Processor()
    beat(processor, p2, PT0, 1000, aud(True, {"kavach_exec": True}))
    c = beat(processor, p2, PT0 + 60, 1060, aud(False, {"kavach_exec": True}))
    assert rows(c, "agent_health_events")[0]["event_id"] == rows(a, "agent_health_events")[0]["event_id"], "a redelivery to another processor gives the SAME id: the table collapses it"


def test_health_rows_match_the_migration_columns_exactly_and_the_writer_may_store_them(processor, monkeypatch):
    import re as _re
    mig = open(os.path.join(BACKEND, "..", "db", "clickhouse", "migrations", "037_sensor_health.sql")).read()
    body = mig[mig.index("CREATE TABLE IF NOT EXISTS siem.agent_health_events"):mig.index("ENGINE")]
    cols = set(_re.findall(r"^\s{4}(\w+)\s", body, _re.M))
    monkeypatch.setattr(processor, "HEALTH_MODE", "alerts")
    (row,) = rows(stopped_pair(processor, processor.Processor()), "agent_health_events")
    assert set(row) == cols, set(row) ^ cols            # ClickHouse inserts silently DROP unknown keys: a renamed key would lose data without an error
    sts = rows(beat(processor, processor.Processor(), PT0, 1000, aud(True)), "agent_status")[0]
    assert "sensors" in sts and "ALTER TABLE siem.agent_status ADD COLUMN IF NOT EXISTS sensors String" in mig
    w = open(os.path.join(BACKEND, "services", "writer", "main.py")).read()
    assert w.count('"agent_health_events"') == 2, "in ALLOWED and in OPTIONAL: a missing table must never stall ingestion"
    down = open(os.path.join(BACKEND, "..", "db", "clickhouse", "rollback", "037_sensor_health.down.sql")).read()
    assert "DROP TABLE IF EXISTS siem.agent_health_events" in down and "DROP COLUMN IF EXISTS sensors" in down
