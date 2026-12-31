"""Look-back over recent stored events for NEW threat indicators (processor/ioc_rescan.py), the processor wiring that finds the new indicators, the grants it needs and the default feeds of
migration 040. No database and no Kafka: the database is a stand-in that returns the rows a prefilter would. The SQL itself was run against a real ClickHouse (26.9) when it was written:
see docs/threat-intel.md. Run: python3 -m pytest backend/tests/test_ioc_rescan.py"""
import importlib.util
import logging
import os
import re
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
for p in ("../services/processor", "../services/common"):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import ioc_rescan as R  # noqa: E402


@pytest.fixture(scope="module")
def pm():
    for n in ("confluent_kafka", "confluent_kafka.admin"):
        sys.modules.setdefault(n, mock.MagicMock())
    spec = importlib.util.spec_from_file_location("processor_main_rescan", os.path.join(REPO, "backend/services/processor/main.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def ind(typ, value, feed="feodo", conf=90, tags=("c2",)):
    return {"ioc_type": typ, "value": value, "feed": feed, "confidence": conf, "tags": list(tags), "feed_ts": "2026-12-02 10:00:00"}


class FakeCH(object):
    """Returns canned rows by table, the way a prefilter would: a SUPERSET of the real matches (the matcher decides)."""
    def __init__(self, events=(), connections=(), fim=(), processes=(), hosts=None, fail=None):
        self.t = {"events": list(events), "connections": list(connections), "fim": list(fim), "processes": list(processes)}
        self.hosts, self.fail, self.sql = hosts or {}, fail, []

    def query(self, sql, params=None, timeout=60, settings=None):
        self.sql.append((sql, dict(params or {}), dict(settings or {})))
        if self.fail:
            raise RuntimeError(self.fail)
        if "argMax(hostname" in sql:
            return [{"asset_id": a, "hostname": self.hosts[a]} for a in params["a"] if a in self.hosts]
        for key, name in (("FROM siem.connections", "connections"), ("FROM siem.fim_events", "fim"), ("FROM siem.processes", "processes"), ("FROM siem.events", "events")):
            if key in sql:
                return list(self.t[name])
        raise AssertionError(sql[:80])


def rescanner(pm, ch, env=None, **kw):
    return R.Rescanner(lambda: ch, pm.IOCStore.from_rows, pm.redact_text, pm.sha, logging.getLogger("t"), env=env if env is not None else {}, threaded=False, **kw)


def ev(i, message="x", src="10.0.0.5", dst="", asset="a1", host="web-1"):
    return {"event_id": i, "tsx": "2026-12-02 09:00:00.000", "asset_id": asset, "hostname": host, "src_ip": src, "dst_ip": dst, "message": message, "synthetic": 0}


# ------------------------------------------------------------------ which indicators are new
class LoadCH(object):
    def __init__(self, rows):
        self.rows = rows

    def query(self, sql, params=None):
        return [] if "ioc_allowlist" in sql else list(self.rows)


def test_the_first_load_has_nothing_new_so_a_restart_never_triggers_a_rescan(pm):
    s = pm.IOCStore()
    s.load(LoadCH([ind("ip", "198.51.100.7"), ind("domain", "evil.example.com")]))
    assert s.added == [] and s.loaded == 2


def test_only_indicators_missing_from_the_previous_load_are_new(pm):
    s = pm.IOCStore()
    s.load(LoadCH([ind("ip", "198.51.100.7")]))
    s.load(LoadCH([ind("ip", "198.51.100.7"), ind("ip", "198.51.100.8"), ind("domain", "Evil.Example.com"), ind("url", "http://x"), ind("hash", "a" * 64)]))
    assert sorted(r["value"] for r in s.added) == ["198.51.100.8", "Evil.Example.com", "a" * 64]            # a type the matcher does not support is not "new"
    s.load(LoadCH([ind("ip", "198.51.100.7"), ind("ip", "198.51.100.8"), ind("domain", "Evil.Example.com"), ind("hash", "a" * 64)]))
    assert s.added == []                                                                                    # nothing changed: nothing to look back for


def test_an_indicator_withdrawn_and_added_again_is_new_again(pm):
    s = pm.IOCStore()
    s.load(LoadCH([ind("ip", "198.51.100.7")]))
    s.load(LoadCH([]))
    s.load(LoadCH([ind("ip", "198.51.100.7")]))
    assert [r["value"] for r in s.added] == ["198.51.100.7"]


# ------------------------------------------------------------------ what a rescan records
def test_matches_are_found_in_every_source_and_carry_the_indicator_asset_and_evidence(pm):
    ch = FakeCH(events=[ev("e1", dst="198.51.100.7", message="connect"), ev("e2", message="beacon to Login.Evil.Example.com"), ev("e3", message="dropped " + "A" * 64)],
                connections=[{"asset_id": "a2", "remote_ip": "198.51.100.9", "process": "curl", "tsx": "2026-12-02 08:00:00.000"}],
                fim=[{"event_id": "f1", "tsx": "2026-12-02 08:30:00.000", "asset_id": "a1", "hostname": "web-1", "path": "/tmp/x", "new_sha256": "b" * 64, "synthetic": 0}],
                processes=[{"asset_id": "a3", "pid": 11, "cmdline": "curl http://evil.example.com/x", "tsx": "2026-12-02 08:10:00.000"}], hosts={"a2": "db-2", "a3": "app-3"})
    rows = [ind("ip", "198.51.100.7"), ind("ip", "198.51.100.9", conf=60), ind("domain", "evil.example.com", "et", 40), ind("hash", "a" * 64), ind("hash", "b" * 64)]
    r = rescanner(pm, ch)
    assert r.run(rows) == 6
    out = dict((m["field"] + ":" + m["ioc_value"][:12], m) for t, m in r.drain())
    assert set(out) == {"history:full_log:198.51.100.7", "history:full_log:evil.example", "history:full_log:" + "a" * 12, "history:remote_ip:198.51.100.9", "history:new_sha256:" + "b" * 12, "history:command:evil.example"}
    m = out["history:full_log:198.51.100.7"]
    assert (m["feed"], m["confidence"], m["severity"], m["hostname"], m["asset_id"], m["event_id"], m["tags"], m["synthetic"]) == ("feodo", 90, 12, "web-1", "a1", "e1", ["c2"], 0)
    assert out["history:remote_ip:198.51.100.9"]["hostname"] == "db-2" and out["history:remote_ip:198.51.100.9"]["severity"] == 10      # a connection row has no host name: taken from the events
    assert out["history:command:evil.example"]["hostname"] == "app-3" and out["history:command:evil.example"]["severity"] == 7
    assert "curl" in out["history:remote_ip:198.51.100.9"]["evidence"]


def test_the_matcher_decides_not_the_prefilter(pm):
    """The prefilter returns a superset: '198.51.100.70' contains the needle '198.51.100.7'. Only a real match is recorded; an allowlisted indicator never is."""
    ch = FakeCH(events=[ev("near", message="seen 198.51.100.70 today"), ev("notevil", message="visit notevil.example.com"), ev("allow", dst="198.51.100.99"), ev("clean", message="nothing"), ev("real", dst="198.51.100.7")])
    r = rescanner(pm, ch)
    assert r.run([ind("ip", "198.51.100.7"), ind("domain", "evil.example.com"), ind("ip", "198.51.100.99")], allow={("ip", "198.51.100.99")}) == 1
    assert [m["event_id"] for _, m in r.drain()] == ["real"]


def test_a_match_has_the_same_id_as_the_live_one_so_the_two_are_one_row(pm):
    ne = {"event_id": "e1", "ts": "2026-12-02 09:00:00.000", "asset_id": "a1", "hostname": "web-1", "synthetic": 0, "severity": 0}
    live = []
    fake = mock.MagicMock(ioc=pm.IOCStore.from_rows([ind("ip", "198.51.100.7")]))
    fake.mk_alert = lambda *a, **k: {}
    pm.Processor.ioc_scan(fake, ne, "198.51.100.7", [], live)
    r = rescanner(pm, FakeCH(events=[ev("e1", dst="198.51.100.7")]))
    r.run([ind("ip", "198.51.100.7")])
    assert [m["match_id"] for t, _, m in live if t == pm.T_FINDINGS] == [m["match_id"] for _, m in r.drain()]


def test_a_rescan_records_matches_only_never_an_alert(pm):
    r = rescanner(pm, FakeCH(events=[ev("e1", dst="198.51.100.7")]))
    r.run([ind("ip", "198.51.100.7")])
    assert {t for t, _ in r.drain()} == {"ioc_matches"}


def test_evidence_is_redacted_and_cut(pm):
    r = rescanner(pm, FakeCH(events=[ev("e1", message="curl -H 'Authorization: Bearer SECRETTOKEN12345' http://198.51.100.7/ " + "x" * 600)]))
    r.run([ind("ip", "198.51.100.7")])
    m = r.drain()[0][1]
    assert "SECRETTOKEN12345" not in m["evidence"] and len(m["evidence"]) <= 300


# ------------------------------------------------------------------ the queries and their limits
def test_queries_are_bounded_by_window_rows_time_and_needle_count(pm):
    ch = FakeCH()
    r = rescanner(pm, ch, env={"TI_RESCAN_HOURS": "6", "TI_RESCAN_CHUNK": "50", "TI_RESCAN_MAX_ROWS": "777", "TI_RESCAN_TIMEOUT_S": "30"})
    r.run([ind("domain", "d%d.example.com" % i) for i in range(120)])
    sqls = [s for s in ch.sql if "FROM siem.events" in s[0] and "argMax" not in s[0]]
    assert len(sqls) == 3 and all(len(p["n"]) <= 50 for _, p, _ in sqls)                       # 120 needles in chunks of 50
    for sql, p, st in ch.sql:
        assert p["lim"] == 777 and st == {"max_execution_time": 30} and "{since:DateTime64(3)}" in sql and "LIMIT" in sql
    assert all(s[0].lstrip().startswith("SELECT") for s in ch.sql)                              # the look-back only ever reads


def test_the_window_is_the_configured_hours(pm):
    import time
    ch = FakeCH()
    r = rescanner(pm, ch, env={"TI_RESCAN_HOURS": "48"}, clock=lambda: 1_800_000_000.0)
    r.run([ind("ip", "198.51.100.7")])
    assert ch.sql[0][1]["since"] == time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(1_800_000_000.0 - 48 * 3600)) + ".000"


def test_settings_are_clamped_and_it_can_be_switched_off():
    c = R.settings({"TI_RESCAN_HOURS": "99999", "TI_RESCAN_MAX_INDICATORS": "-5", "TI_RESCAN_CHUNK": "abc", "TI_RESCAN_MAX_ROWS": "1"})
    assert (c["hours"], c["max_indicators"], c["chunk"], c["max_rows"], c["enabled"]) == (168, 1, 1000, 100, True)
    assert R.settings({})["hours"] == 24 and R.settings({"TI_RESCAN": "off"})["enabled"] is False and R.settings({"TI_RESCAN": "0"})["enabled"] is False


def test_switched_off_means_no_query_at_all(pm):
    ch = FakeCH()
    r = rescanner(pm, ch, env={"TI_RESCAN": "false"})
    r.submit([ind("ip", "198.51.100.7")])
    assert ch.sql == [] and r.drain() == []


def test_a_batch_over_the_limit_is_skipped_whole_not_partly_searched(pm):
    ch = FakeCH()
    r = rescanner(pm, ch, env={"TI_RESCAN_MAX_INDICATORS": "3"})
    r.submit([ind("ip", "198.51.100.%d" % i) for i in range(1, 6)])
    assert ch.sql == [] and r.stats["skipped"] == 1
    r.submit([ind("ip", "198.51.100.%d" % i) for i in range(1, 4)])
    assert ch.sql and r.stats["skipped"] == 1                                                    # the next, smaller batch is searched normally


def test_a_query_that_hits_the_row_cap_is_counted(pm):
    r = rescanner(pm, FakeCH(events=[ev("e%d" % i, dst="198.51.100.7") for i in range(100)]), env={"TI_RESCAN_MAX_ROWS": "100"})
    r.run([ind("ip", "198.51.100.7")])
    assert r.stats["truncated"] >= 1


def test_without_read_access_it_says_so_once_and_switches_itself_off(pm, caplog):
    ch = FakeCH(fail="clickhouse error 500: Code: 497. DB::Exception: siem_processor: Not enough privileges. (ACCESS_DENIED)")
    r = rescanner(pm, ch)
    with caplog.at_level(logging.WARNING, logger="t"):
        r.submit([ind("ip", "198.51.100.7")])
        n = len(ch.sql)
        r.submit([ind("ip", "198.51.100.8")])
    assert r.denied and len(ch.sql) == n == 1 and sum("switched off" in x.message and "ioc_rescan.grant.sql" in x.message for x in caplog.records) == 1


def test_another_failure_is_logged_and_the_next_batch_still_runs(pm, caplog):
    ch = FakeCH(fail="clickhouse error 500: Code: 159. Timeout exceeded")
    r = rescanner(pm, ch)
    with caplog.at_level(logging.WARNING, logger="t"):
        r.submit([ind("ip", "198.51.100.7")])
    assert not r.denied and r.stats["errors"] == 1 and any("still matched live" in x.message for x in caplog.records)
    ch.fail = None
    ch.t["events"] = [ev("e1", dst="198.51.100.8")]
    r.submit([ind("ip", "198.51.100.8")])
    assert len(r.drain()) == 1


def test_indicators_submitted_while_a_pass_runs_are_merged_and_searched_next(pm):
    ch = FakeCH(events=[ev("e1", dst="198.51.100.7")])
    r = R.Rescanner(lambda: ch, pm.IOCStore.from_rows, pm.redact_text, pm.sha, logging.getLogger("t"), env={}, threaded=True)
    r.submit([ind("ip", "198.51.100.7")])
    r.thread.join(5)
    assert not r.thread.is_alive() and len(r.drain()) == 1
    r.submit([ind("ip", "198.51.100.7"), ind("ip", "198.51.100.7")])                            # the same indicator twice is one
    r.thread.join(5)
    assert len(r.drain()) == 1 and r.stats["indicators"] == 2


def test_drain_hands_out_a_bounded_amount_per_call(pm):
    r = rescanner(pm, FakeCH())
    for i in range(30):
        r.out.append(("ioc_matches", {"i": i}))
    assert len(r.drain(10)) == 10 and len(r.drain(100)) == 20 and r.drain() == []


# ------------------------------------------------------------------ wiring, grants, default feeds
def test_the_processor_hands_new_indicators_to_the_look_back_and_produces_what_it_finds():
    src = open(os.path.join(REPO, "backend/services/processor/main.py")).read()
    assert "self.rescan.submit(self.ioc.added, self.ioc.allow)" in src
    assert "for table, row in proc.rescan.drain():" in src and "producer.produce(T_FINDINGS" in src.split("proc.rescan.drain()")[1][:300]


def test_the_processor_user_may_read_only_the_event_tables_the_look_back_needs():
    mig = open(os.path.join(REPO, "backend/services/common/siemcommon/migrate.py")).read()
    assert re.search(r'for t in \("events", "connections", "fim_events", "processes"\):[^\n]*\n\s+ch\.command\("GRANT SELECT ON siem\.%s TO siem_processor" % t\)', mig)
    grant = open(os.path.join(REPO, "db/clickhouse/grants/ioc_rescan.grant.sql")).read()
    stmts = [l for l in grant.splitlines() if l.startswith("GRANT")]
    assert sorted(stmts) == sorted("GRANT SELECT ON siem.%s TO siem_processor;" % t for t in ("events", "connections", "fim_events", "processes"))
    assert not [l for l in grant.splitlines() if l.startswith("GRANT") and "SELECT" not in l]                  # read-only: nothing else is granted
    revoke = open(os.path.join(REPO, "db/clickhouse/grants/ioc_rescan.revoke.sql")).read()
    assert len([l for l in revoke.splitlines() if l.startswith("REVOKE SELECT")]) == 4


def test_the_feeds_worker_still_cannot_read_events():
    mig = open(os.path.join(REPO, "backend/services/common/siemcommon/migrate.py")).read()
    worker = mig.split("if have_feeds:")[1].split("# UEBA")[0]
    assert "events" not in worker.replace("software_inventory", "").replace("No access to events", "")


MIG40 = open(os.path.join(REPO, "db/clickhouse/migrations/040_default_threat_feeds.sql")).read()


def test_default_feeds_are_the_two_checked_public_lists():
    body = re.sub(r"(?m)^\s*--.*$", "", MIG40)
    assert "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt" in body and "https://rules.emergingthreats.net/blockrules/compromised-ips.txt" in body
    assert len(re.findall(r"INSERT INTO siem\.ioc_feed_sources", body)) == 2
    for name in ("Feodo-Tracker-recommended-IPs", "ET-compromised-IPs"):
        ins = re.search(r"INSERT INTO siem\.ioc_feed_sources .*?SELECT '%s'.*?;" % re.escape(name), body, re.S).group(0)
        assert "WHERE (SELECT count() FROM siem.ioc_feed_sources WHERE feed = '%s') = 0" % name in ins          # never overwrites, never brings back a removed feed
        assert "'text', 'ip', 1," in ins and ", '', '', 0, 'system'" in ins                                     # text, IP only, enabled, no credential, not removed
    assert "'text', 'ip', 1, 1, 5, 1, 90" in body                                                              # Feodo: every 5 minutes, replace mode, confidence 90
    assert "'text', 'ip', 1, 6, 0, 1, 50" in body                                                              # ET: every 6 hours


def test_default_feed_addresses_pass_the_workers_own_address_check():
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, "../services/feeds")))
    import iocfetch
    for u in re.findall(r"'(https://[^']+)'", MIG40):
        assert iocfetch.check_url(u)[0] == "", u
