"""The agent's real Windows event loop against a stand-in `wevtutil` that behaves like a log: it applies the query, the count limit and the direction, and refuses oversized
queries. Windows itself is NOT exercised here (the query-size limit of real Windows is an assumption)."""
import importlib.util
import json
import os
import re

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
spec = importlib.util.spec_from_file_location("siem_agent_win", os.path.join(ROOT, "agent", "siem_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

SECURITY = A.WIN_CHANNELS["Security"]


def xml(rid, eid, when, extra="alice"):
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='p'/><EventID>%d</EventID><Level>0</Level><TimeCreated SystemTime='%s'/>"
            "<EventRecordID>%d</EventRecordID><Channel>Security</Channel><Computer>WIN-TEST</Computer></System><EventData><Data Name='TargetUserName'>%s</Data></EventData></Event>") % (eid, when, rid, extra)


class Log(object):
    def __init__(self):
        self.records, self.epoch, self.queries, self.hook, self.fail = [], 1, [], None, None

    def add(self, eid=4625, extra="alice", raw=None):
        rid = (self.records[-1][0] + 1) if self.records else 1
        when = "2026-11-%02dT10:%02d:%02d.0000000Z" % (self.epoch, rid // 60 % 60, rid % 60)
        self.records.append((rid, eid, when, raw(rid, eid, when) if raw else xml(rid, eid, when, extra)))
        return rid

    def clear(self):
        self.records, self.epoch = [], self.epoch + 1

    def run(self, args, timeout=60):
        q = next((a[3:] for a in args if a.startswith("/q:")), "")
        self.queries.append(q)
        if self.fail:
            return 5, "", self.fail
        if len(re.findall(r"EventID=|EventRecordID|TimeCreated", q)) > 22:
            return 15001, "", "The specified query is invalid."
        if self.hook:
            self.hook(self, q)
        rows = self.records
        ids = [int(x) for x in re.findall(r"EventID=(\d+)", q)]
        if ids:
            rows = [r for r in rows if r[1] in ids]
        for op, n in re.findall(r"EventRecordID(<=|>|=)(\d+)", q):
            rows = [r for r in rows if {"<=": r[0] <= int(n), ">": r[0] > int(n), "=": r[0] == int(n)}[op]]
        if "/rd:true" in args:
            rows = rows[::-1]
        count = next((int(a[3:]) for a in args if a.startswith("/c:")), None)
        return 0, "\r\n".join(r[3] for r in rows[:count]), ""


class Collector(object):
    def __init__(self, tmp_path, log, monkeypatch, ids=None, limit=500):
        self.log, self.sent = log, []
        a = self.agent = A.Agent.__new__(A.Agent)
        a.state_dir, a.identity = str(tmp_path), {"agent_id": "ag-test"}
        a.cfg = {"collectors": {"windows_events": {"enabled": True, "interval_s": 30, "channels": {"Security": ids or SECURITY}, "max_events_per_cycle": limit}}}
        a.health = A.SourceHealth()
        a.health.declare("windows:Security", "windows_security", "Security", "ok")
        a.emit = lambda family, payload, source="", event_id=None: self.sent.append((payload["windows"]["record_id"], event_id))
        monkeypatch.setattr(A, "run_cmd_ex", log.run)

    def cycles(self, n=1):
        """one run of the real loop for n passes (state is reloaded from disk, like after an agent restart)"""
        left = [n]

        class Stop(object):
            def wait(self, seconds):
                left[0] -= 1
                return left[0] < 0
        self.agent.stop = Stop()
        self.agent.windows_event_collector()
        return self

    @property
    def rids(self):
        return [r for r, _ in self.sent]

    @property
    def health(self):
        return self.agent.health.snapshot()["windows:Security"]

    @property
    def cursor(self):
        with open(os.path.join(self.agent.state_dir, "win_event_cursor.json")) as f:
            return json.load(f)


@pytest.fixture
def log():
    return Log()


def seeded(tmp_path, cursor):
    (tmp_path / "win_event_cursor.json").write_text(json.dumps(cursor))


def test_a_long_id_list_is_split_into_small_queries_and_every_id_is_collected(tmp_path, log, monkeypatch):
    for eid in SECURITY:
        log.add(eid)
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.rids == list(range(1, len(SECURITY) + 1)) and c.health["state"] == "ok"
    assert max(len(re.findall(r"EventID=|EventRecordID|TimeCreated", q)) for q in log.queries) == A.WIN_IDS_PER_QUERY + 2


@pytest.mark.parametrize("limit", [1, 2, 3, 7, 50])
def test_nothing_is_skipped_or_repeated_when_the_batch_limit_is_reached(tmp_path, log, monkeypatch, limit):
    # the two queries fill at different speeds: many events of the first id group, a few of the second spread between them
    wanted = [log.add(SECURITY[-1] if n % 9 == 4 else SECURITY[0]) for n in range(40)]
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch, limit=limit).cycles(60)
    assert c.rids == wanted and c.cursor["Security"] == 40


def test_a_record_written_between_two_queries_is_not_jumped_over(tmp_path, log, monkeypatch):
    log.add(SECURITY[0])
    seeded(tmp_path, {"Security": 0})
    done = []

    def late(lg, q):
        if "EventID=%d" % SECURITY[-1] in q and not done:     # just before the second query: one record for each query arrives
            done.append(1)
            lg.add(SECURITY[0])
            lg.add(SECURITY[-1])
    log.hook = late
    c = Collector(tmp_path, log, monkeypatch).cycles(3)
    assert sorted(c.rids) == [1, 2, 3] and len(c.rids) == 3


def test_characters_xml_does_not_allow_do_not_lose_any_event(tmp_path, log, monkeypatch):
    log.add()
    log.add(extra="x\x01y")
    log.add(extra="x&#x1;y&#0;")
    log.add()
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.rids == [1, 2, 3, 4] and c.health["state"] == "ok" and c.health["parse_failures"] == 0


def broken(rid, eid, when):
    return xml(rid, eid, when).replace("<Data Name='TargetUserName'>", "<Data Name='TargetUserName'><unclosed>")


def test_one_unreadable_event_is_recorded_and_the_others_arrive(tmp_path, log, monkeypatch):
    log.add()
    log.add(raw=broken)
    log.add()
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles(4)
    assert c.rids == [1, 3] and c.cursor["Security"] == 3
    assert c.health["parse_failures"] == 1, "counted once, not on every pass"
    assert c.health["state"] == "limited" and "record 2" in c.health["detail"], "stays visible on later quiet passes"


def test_a_pass_with_only_unreadable_events_is_an_error_and_still_moves_on(tmp_path, log, monkeypatch):
    log.add(raw=broken)
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.sent == [] and c.health["state"] == "error" and c.cursor["Security"] == 1
    log.add()
    c.cycles()
    assert c.rids == [2] and c.health["state"] in ("ok", "limited")


def test_a_full_batch_nothing_can_be_read_from_does_not_move_the_position(tmp_path, log, monkeypatch):
    log.add(raw=lambda *a: "<Event garbled")
    log.add()
    seeded(tmp_path, {"Security": 0})
    log.records[0] = (1, 4625, log.records[0][2], "<Event garbled</Event>")
    c = Collector(tmp_path, log, monkeypatch, limit=1)
    original = log.run
    monkeypatch.setattr(A, "run_cmd_ex", lambda args, timeout=60: original(args, timeout) if "/rd:true" in args else (0, "<Event garbled</Event>", ""))
    c.cycles()
    assert c.health["state"] == "error" and c.cursor["Security"] == 0


@pytest.mark.parametrize("after", [2, 80], ids=["new log still shorter than the old position", "new log already longer than the old position"])
def test_a_reset_log_is_read_again_and_new_records_get_new_ids(tmp_path, log, monkeypatch, after):
    for _ in range(50):
        log.add()
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    before = dict(c.sent)
    log.clear()
    log.add(1102)
    for _ in range(after - 1):
        log.add()
    c.sent[:] = []
    c.cycles(2)
    assert c.rids == list(range(1, after + 1)) and c.cursor["Security"] == after
    assert all(eid != before.get(rid) for rid, eid in c.sent), "same record number, different event: must not replace the stored one"
    assert c.health["state"] == "limited" and "reset or cleared" in c.health["detail"]


def test_a_cleared_empty_log_is_noticed_and_its_next_records_are_collected(tmp_path, log, monkeypatch):
    for _ in range(5):
        log.add()
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    log.clear()
    c.sent[:] = []
    c.cycles()
    assert c.cursor["Security"] == 0 and "reset or cleared" in c.health["detail"]
    log.add()
    c.cycles()
    assert c.rids == [1]


def test_a_position_saved_by_an_older_agent_still_works_and_a_stuck_reset_one_recovers(tmp_path, log, monkeypatch):
    for _ in range(3):
        log.add()
    seeded(tmp_path, {"Security": 2})                  # 1.4.0 and earlier: only the number
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.rids == [3] and c.health["state"] == "ok" and c.cursor["_anchor"]["Security"]
    seeded(tmp_path, {"Security": 50000})
    c.sent[:] = []
    c.cycles()
    assert c.rids == [1, 2, 3]


def test_an_idle_log_costs_one_query_and_unwanted_events_still_advance_the_position(tmp_path, log, monkeypatch):
    log.add(9999)
    seeded(tmp_path, {"Security": 0})
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.sent == [] and c.cursor["Security"] == 1 and c.health["state"] == "ok"
    del log.queries[:]
    c.cycles()
    assert log.queries == [""]


def test_a_failed_query_is_shown_and_does_not_move_the_position(tmp_path, log, monkeypatch):
    log.add()
    seeded(tmp_path, {"Security": 0})
    log.fail = "Access is denied."
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert c.health["state"] == "permission_denied" and c.cursor["Security"] == 0 and c.sent == []
    log.fail = None
    c.cycles()
    assert c.rids == [1] and c.health["state"] == "ok"


def test_the_first_run_still_looks_back_only_five_minutes(tmp_path, log, monkeypatch):
    log.add()
    c = Collector(tmp_path, log, monkeypatch).cycles()
    assert any("timediff(@SystemTime) <= 300000" in q and "EventRecordID<=1" in q for q in log.queries) and c.cursor["Security"] == 1
