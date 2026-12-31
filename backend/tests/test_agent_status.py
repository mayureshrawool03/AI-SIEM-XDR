"""Host Overview storage (migration 022). Run: python3 -m pytest backend/tests/test_agent_status.py   (no Kafka, no ClickHouse, no network)"""
import importlib.util
import json
import os
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVICES = os.path.join(ROOT, "backend", "services")
sys.path[:0] = [os.path.join(SERVICES, "common")]


def load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


agent_status = load("agent_status", "backend", "services", "processor", "agent_status.py")


def redact(s):
    from siemcommon.redact import redact_text
    return redact_text(s)


def heartbeat(payload, **asset):
    return {"timestamp": "2026-11-25T10:00:00.000Z", "family": "heartbeat", "agent": {"id": "ag-1", "version": "1.2.0", "runtime": "CPython 3.9", "type": "agent"},
            "asset": dict({"id": "ag-1", "hostname": "web-01", "os": {"family": "linux", "arch": "x86_64"}}, **asset), "provenance": {"collector": "siem-agent-py"}, "payload": payload}


def now():
    from siemcommon import schema
    return schema.utcnow()


def test_row_keeps_what_the_agent_sent():
    row = agent_status.status_row(heartbeat({"uptime_s": 3700, "collectors": ["logs", "fim"], "tls": {"enabled": True},
                                             "stats": {"sent_events": 10, "send_failures": 2, "spool_batches": 0, "last_error": "HTTP 503"}}), now(), redact)
    assert (row["uptime_s"], row["has_uptime"], row["collectors"], row["has_collectors"], row["tls_enabled"], row["os_arch"]) == (3700, 1, ["logs", "fim"], 1, 1, "x86_64")
    assert json.loads(row["stats"]) == {"sent_events": 10, "send_failures": 2, "spool_batches": 0, "last_error": "HTTP 503"}


def test_missing_fields_stay_missing_not_zero_or_false():
    row = agent_status.status_row(heartbeat({}, os=None), now(), redact)
    assert (row["has_uptime"], row["has_collectors"], row["has_tls"], row["collectors"], row["os_arch"]) == (0, 0, 0, [], "")
    assert json.loads(row["stats"]) == {}


def test_malformed_and_unknown_values_are_not_stored():
    row = agent_status.status_row(heartbeat({"uptime_s": "soon", "collectors": "all", "tls": "yes",
                                             "stats": {"sent_events": -1, "dropped_events": True, "evil": "x" * 9000, "last_error": "password=hunter2 refused\x00"}}), now(), redact)
    assert (row["has_uptime"], row["has_collectors"], row["has_tls"]) == (0, 0, 0)
    stats = json.loads(row["stats"])
    assert set(stats) == {"last_error"} and "hunter2" not in stats["last_error"] and "\x00" not in stats["last_error"]


def test_row_from_the_real_agent_heartbeat():
    """The counter names must be the ones the agent really sends."""
    src = open(os.path.join(ROOT, "backend", "agent", "siem_agent.py")).read()
    for name in agent_status.COUNTERS:
        assert name in src, name
    sa = load("siem_agent_t", "backend", "agent", "siem_agent.py")
    sent = []

    class Stop(object):
        def wait(self, s):
            return True

    class Fake(object):
        cfg = {"heartbeat_interval_s": 60, "collectors": {"logs": {"enabled": True}, "fim": {"enabled": False}, "inventory": {"enabled": True}}}
        started, stop, transport = 0, Stop(), object()
        stats = {"sent_events": 4, "dropped_events": 0, "rejected_events": 1, "send_failures": 0, "last_error": ""}
        health = sa.SourceHealth()

        class spool(object):
            @staticmethod
            def pending_files():
                return 3

        def emit(self, family, payload, source=""):
            sent.append(payload)

    sa.Agent.heartbeat(Fake())
    row = agent_status.status_row(heartbeat(sent[0]), now(), redact)
    assert row["collectors"] == ["logs", "inventory"] and row["tls_enabled"] == 1 and row["has_uptime"] == 1
    assert json.loads(row["stats"]) == {"sent_events": 4, "dropped_events": 0, "rejected_events": 1, "send_failures": 0, "spool_batches": 3, "last_error": ""}


# ---------------------------------------------------------------- the writer must keep ingesting when the optional table is not there
@pytest.fixture()
def writer(monkeypatch):
    kafka = types.ModuleType("siemcommon.kafkautil")
    kafka.dumps = lambda o: json.dumps(o).encode()
    kafka.make_consumer = kafka.make_producer = kafka.wait_for_kafka = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "siemcommon.kafkautil", kafka)
    mod = load("writer_main_t", "backend", "services", "writer", "main.py")
    mod.slept = []
    monkeypatch.setattr(mod.time, "sleep", lambda s: mod.slept.append(s))
    return mod


class DB(object):
    def __init__(self, *errors):
        self.errors, self.calls = list(errors), []

    def insert(self, table, rows):
        self.calls.append(table)
        if self.errors:
            raise RuntimeError(self.errors.pop(0))


class Producer(object):
    def __init__(self):
        self.sent = []

    def produce(self, *a, **k):
        self.sent.append(a)


@pytest.mark.parametrize("code", [60, 81, 497])
def test_missing_optional_table_is_skipped_without_blocking_or_dead_letters(writer, code):
    db, prod, stats = DB("clickhouse insert failed 404: Code: %d. not there" % code), Producer(), {"rows": 0, "dlq": 0, "retries": 0}
    writer.write_rows(db, prod, "agent_status", [{"asset_id": "a"}], stats)
    assert db.calls == ["siem.agent_status"] and writer.slept == [] and prod.sent == [] and stats["skipped"] == 1
    assert "agent_status" in writer.ALLOWED


def test_other_tables_still_wait_and_retry_when_missing(writer):
    db, stats = DB("Code: 60. unknown table"), {"rows": 0, "dlq": 0, "retries": 0}
    writer.write_rows(db, Producer(), "log_source_health", [{"asset_id": "a"}], stats)
    assert db.calls == ["siem.log_source_health"] * 2 and writer.slept == [3] and stats["rows"] == 1


def test_optional_table_still_retries_when_clickhouse_is_busy(writer):
    db, stats = DB("Code: 241. memory limit"), {"rows": 0, "dlq": 0, "retries": 0}
    writer.write_rows(db, Producer(), "agent_status", [{"asset_id": "a"}], stats)
    assert writer.slept == [3] and stats["rows"] == 1
