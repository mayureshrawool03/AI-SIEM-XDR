"""The agent's real macOS unified-log loop with `log show` replaced, and when the processor saves a source's health. Real `log show` is not run here."""
import importlib.util
import json
import os
import sys

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "services", "common"), os.path.join(ROOT, "services", "processor")]
spec = importlib.util.spec_from_file_location("siem_agent_mac", os.path.join(ROOT, "agent", "siem_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
import syslog_norm  # noqa: E402
from siemcommon import schema  # noqa: E402


def run(tmp_path, monkeypatch, total, cap, passes, per_second=7, backlog_s=300, with_ts=True):
    """`total` records spread over the last few minutes; the stand-in returns those from the (whole) second the agent asks for, oldest first"""
    import time
    start = time.time() - backlog_s
    stamps = [int(start) + i // per_second + (i % per_second) / float(per_second) for i in range(total)]
    asked, waits, sent = [], [], []
    (tmp_path / "cur.json").write_text(json.dumps({"last": start - 1}))
    monkeypatch.setattr(A, "_fmt_local", lambda t: str(int(t)))
    monkeypatch.setattr(A, "mac_log_args", lambda a, b, predicate: [a, b])
    monkeypatch.setattr(A, "run_cmd_ex", lambda args, timeout=60: (asked.append(int(args[0])), (0, json.dumps([i for i, t in enumerate(stamps) if t >= int(args[0])]), ""))[1])
    monkeypatch.setattr(A, "parse_mac_log_records", lambda out, host, category: ([("line %d" % i, dict({"ref": "r%d" % i}, **({"ts": A.epoch_iso(stamps[i])} if with_ts else {}))) for i in json.loads(out)], 0))
    a = A.Agent.__new__(A.Agent)
    a.state_dir, a.identity, a.hostname = str(tmp_path), {"agent_id": "ag-test"}, "mac"
    a.cfg = {"collectors": {"macos_log": {"enabled": True, "interval_s": 60, "predicate": "x", "max_events_per_cycle": cap}}}
    a.health = A.SourceHealth()
    a.health.declare("macos:unified_security", "macos_security", "unified", "ok")
    a.emit = lambda family, payload, source="", event_id=None: sent.append(int(payload["full_log"].split()[1]))
    states = []

    class Stop(object):
        def wait(self, seconds):
            if waits:
                states.append(a.health.snapshot()["macos:unified_security"]["state"])
            waits.append(seconds)
            return len(waits) > passes
    a.stop = Stop()
    a._mac_poll("macos_log", "cur.json", "macos:unified_security", "macos_security", "x")
    return sent, waits, states, asked


@pytest.mark.parametrize("cap", [10, 50, 999])
def test_a_capped_pass_sends_everything_once_and_nothing_is_skipped(tmp_path, monkeypatch, cap):
    sent, waits, states, _ = run(tmp_path, monkeypatch, total=1000, cap=cap, passes=130)
    assert sent == list(range(1000))


def test_while_behind_it_says_so_and_continues_soon_then_returns_to_normal(tmp_path, monkeypatch):
    sent, waits, states, _ = run(tmp_path, monkeypatch, total=250, cap=100, passes=4)
    assert states[:3] == ["limited", "limited", "ok"] and waits[:4] == [60, 5, 5, 60] and len(sent) == 250


def test_more_records_in_one_second_than_the_cap_still_move_forward(tmp_path, monkeypatch):
    sent, _, _, _ = run(tmp_path, monkeypatch, total=120, cap=10, passes=20, per_second=120)
    assert sent == list(range(120))


def test_without_record_times_it_does_not_loop_on_the_same_window(tmp_path, monkeypatch):
    _, waits, states, asked = run(tmp_path, monkeypatch, total=30, cap=10, passes=2, with_ts=False)
    assert asked[1] > asked[0] and waits[:3] == [60, 60, 60]


def test_a_first_successful_poll_is_saved_at_once_and_quiet_ones_are_still_limited():
    health, memo = A.SourceHealth(), {}
    health.declare("windows:Security", "windows_security", "Security", "ok")

    def beat(t):
        ev = {"asset": {"id": "a1", "hostname": "h"}, "agent": {"id": "ag1"}, "payload": {"system_logs": {"os": "windows", "sources": health.snapshot()}}}
        return syslog_norm.health_rows(ev, schema.utcnow(), memo, 120, clock=lambda: t)
    assert beat(0)[0]["last_poll_ts"] == syslog_norm.EPOCH
    health.poll("windows:Security")
    assert beat(60)[0]["last_poll_ts"] != syslog_norm.EPOCH
    health.poll("windows:Security")
    assert beat(120) == [] and len(beat(181)) == 1


def test_a_second_too_large_to_remember_is_passed_without_looping_forever(tmp_path, monkeypatch):
    sent, _, _, asked = run(tmp_path, monkeypatch, total=3500, cap=500, passes=20, per_second=3200)
    assert len(sent) == len(set(sent)), "no record is sent twice"
    assert set(range(3200, 3500)) <= set(sent), "the following second is still collected"
