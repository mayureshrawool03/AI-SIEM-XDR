"""Threat-feed refresh interval in the feeds-worker (services/feeds/iocsync.py): a 5-minute feed is saved as interval_min, scheduled 5 minutes after the last sync with no jitter, downloaded on every pass
that is due, never twice at once, and does not disturb the schedules of the hourly feeds. No network and no database: an in-memory ClickHouse stand-in, a scripted clock and a scripted downloader."""
import datetime
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("../services/feeds", "../services/processor", "../services/common"):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import iocsync as I  # noqa: E402

T0 = datetime.datetime(2026, 12, 2, 10, 0, 0)
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
MIN = datetime.timedelta(minutes=1)


class Clock(object):
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += datetime.timedelta(**kw)


class Store(object):
    """In-memory lock ledger with the interface of siemcommon.joblock.ClickHouseLockStore."""
    def __init__(self, clock):
        self.clock, self.rows = clock, []

    def now(self):
        return (self.clock() - datetime.datetime(1970, 1, 1)).total_seconds()

    def add(self, name, owner, claimed_at, ttl_s, released):
        self.rows.append((name, owner, self.now() if claimed_at is None else claimed_at, self.now() + ttl_s, released))

    def live(self, name):
        last = {}
        for n, o, c, exp, rel in self.rows:
            if n == name:
                last[o] = (c, exp, rel)
        return [(o, c) for o, (c, exp, rel) in last.items() if not rel and exp > self.now()]


class FakeCH(object):
    def __init__(self, sources):
        self.sources, self.imports, self.status, self.items, self.audit = sources, [], [], [], []

    def query(self, sql, params=None):
        p = params or {}
        if sql.rstrip().endswith("LIMIT 0"):
            return []
        if "FROM siem.ioc_feed_sources FINAL" in sql:
            return [dict(s) for s in self.sources]
        if "FROM siem.ioc_feed_imports" in sql:
            rows = [r for r in self.imports if r["feed"] == p["f"]]
            return sorted(rows, key=lambda r: r["started"], reverse=True)
        if "max(requested_at)" in sql:
            return [{"t": "1970-01-01 00:00:00.000"}]
        if "FROM siem.ioc_feed_status FINAL" in sql:
            rows = [r for r in self.status if r["feed"] == p["f"]]
            if not rows:
                return []
            r = max(rows, key=lambda x: x["updated"])
            return [dict(r, n=str(r["next_run"])[:19])]
        if "FROM siem.ioc_feed FINAL" in sql:
            latest = {}
            for r in self.items:                                                   # FINAL: the newest row per indicator wins; a withdrawn one (removed = 1) is gone
                if r["feed"] == p["f"]:
                    latest[(r["ioc_type"], r["value"])] = r
            return [dict(r) for r in latest.values() if not r.get("removed")]
        raise AssertionError("unexpected query: " + sql[:120])

    def insert(self, table, rows):
        {"siem.ioc_feed_imports": self.imports, "siem.ioc_feed_status": self.status, "siem.ioc_feed": self.items, "siem.audit_log": self.audit}[table].extend(rows)


class Fetcher(object):
    def __init__(self, log, text):
        self.log, self.text = log, text

    def get(self, url, headers=None, etag=None, last_modified=None):
        self.log.append(url)
        return {"status": "ok", "etag": "", "last_modified": "", "bytes": len(self.text), "sha256": hashlib.sha256(self.text.encode()).hexdigest(), "text": self.text}


def src(feed, interval_h=24, interval_min=0, url=FEODO):
    return {"feed": feed, "url": url, "format": "text", "ioc_type": "ip", "enabled": 1, "interval_h": interval_h, "interval_min": interval_min, "replace_mode": 0, "default_confidence": 80,
            "expire_days": 0, "tags": [], "description": "", "auth_env": "", "auth_header": ""}


def make(sources, clock=None):
    clock = clock or Clock()
    downloads = []
    ch = FakeCH(sources)
    s = I.IocSync(lambda: ch, I.Config(enabled=True, lock_settle_s=0), lock_store=Store(clock), clock=clock, sleep=lambda x: None, instance="t1",
                  fetcher_factory=lambda deadline: Fetcher(downloads, "# Feodo\n198.51.100.7\n203.0.113.9\n"))
    return s, ch, clock, downloads


def test_interval_seconds_prefers_minutes_and_keeps_hours():
    assert I.interval_s(src("f", interval_h=1, interval_min=5)) == 300
    assert I.interval_s(src("f", interval_h=6)) == 6 * 3600
    assert I.interval_s(src("f", interval_h=24, interval_min=0)) == 86400
    assert I.interval_s({"feed": "old", "interval_h": 12}) == 12 * 3600        # a row read without the column
    assert I.interval_s(src("f", interval_h=1, interval_min=1)) == 300          # the worker never goes below 5 minutes, whatever is stored


def test_five_minute_feed_has_no_jitter_hourly_feeds_keep_theirs():
    five, daily = src("feodo", 1, 5), src("daily", 24)
    assert I.spread(five, 0.2) == 1.0
    assert I.spread(src("hourly", 1), 0.2) != 1.0 or I.stable_jitter("ti-iv:hourly") == 0       # one hour is not "sub-hour": the existing jitter applies
    assert I.spread(daily, 0.2) == 1 + 0.2 * I.stable_jitter("ti-iv:daily")


def test_next_run_is_exactly_five_minutes_after_the_sync_finished():
    s, ch, clock, downloads = make([src("feodo", 1, 5)])
    r = s.tick()
    assert r["ran"][0]["feed"] == "feodo" and r["ran"][0]["status"] == "ok" and len(downloads) == 1
    st = [x for x in ch.status if x["status"] == "ok"][-1]
    assert str(st["next_run"])[:19] == (T0 + 5 * MIN).strftime("%Y-%m-%d %H:%M:%S")
    assert r["next_run"] is None                                                   # it ran: the next tick computes the following one


def test_downloads_every_five_minutes_not_sooner():
    s, ch, clock, downloads = make([src("feodo", 1, 5)])
    s.tick()
    for _ in range(4):                                                             # 1, 2, 3, 4 minutes later: not due
        clock.advance(minutes=1)
        r = s.tick()
        assert r["ran"] == [] and len(downloads) == 1
    assert r["next_run"] == T0 + 5 * MIN
    clock.advance(minutes=1)                                                       # 5 minutes after the first sync
    assert s.tick()["ran"][0]["status"] in ("ok", "not_modified") and len(downloads) == 2
    clock.advance(minutes=5)
    s.tick()
    assert len(downloads) == 3


def test_other_feeds_keep_their_schedule():
    s, ch, clock, downloads = make([src("feodo", 1, 5), src("daily", 24, url="https://example.net/daily.txt"), src("six", 6, url="https://example.net/six.txt")])
    s.tick()
    assert len(downloads) == 3
    clock.advance(minutes=5)
    r = s.tick()
    assert [x["feed"] for x in r["ran"]] == ["feodo"]                              # only the 5-minute feed was due
    nxt = {x["feed"]: x["next_run"] for x in ch.status if x["status"] == "ok"}
    t6 = datetime.datetime.strptime(str(nxt["six"])[:19], "%Y-%m-%d %H:%M:%S")
    assert abs((t6 - T0).total_seconds() - 6 * 3600 * (1 + 0.2 * I.stable_jitter("ti-iv:six"))) < 2
    t24 = datetime.datetime.strptime(str(nxt["daily"])[:19], "%Y-%m-%d %H:%M:%S")
    assert abs((t24 - T0).total_seconds() - 86400 * (1 + 0.2 * I.stable_jitter("ti-iv:daily"))) < 2


def test_no_overlap_while_another_instance_is_syncing():
    s, ch, clock, downloads = make([src("feodo", 1, 5)])
    ch.imports.append({"feed": "feodo", "started": I._ms(T0 - MIN), "finished": I._ms(T0 - MIN), "status": "running", "trigger": "schedule", "content_sha": "", "etag": "", "last_modified": "", "version": 0, "accepted": 0})
    r = s.tick()                                                                   # a `running` row from another instance, newer than any finished one: not started again
    assert r["ran"] == [] and downloads == []
    clock.advance(minutes=20)                                                      # past the lock lifetime (15 min): the crashed holder no longer blocks it
    assert s.tick()["ran"] and len(downloads) == 1


def test_no_overlap_while_the_lease_is_held():
    s, ch, clock, downloads = make([src("feodo", 1, 5)])
    s.lock_store.add("ioc-sync", "other-instance", None, 900, False)
    r = s.tick()
    assert r["ran"] == [] and downloads == [] and "lease" in r["detail"]


def test_failed_sync_retries_with_backoff_not_every_five_minutes():
    clock = Clock()
    s, ch, clock, downloads = make([src("feodo", 1, 5)], clock)
    s.fetcher_factory = lambda deadline: (_ for _ in ()).throw(I.feedlib.FetchError("down"))
    r = s.tick()
    assert r["ran"][0]["status"] == "failed"
    nxt = [x for x in ch.status if x["status"] == "failed"][-1]["next_run"]
    wait = (datetime.datetime.strptime(str(nxt)[:19], "%Y-%m-%d %H:%M:%S") - T0).total_seconds()
    assert 240 <= wait <= 360                                                      # first retry after the 5-minute base (+-20%), then doubling


def test_loop_wakes_when_the_next_feed_is_due_but_never_after_a_pass_length():
    s, ch, clock, downloads = make([src("feodo", 1, 5)])
    waits = []
    n = {"i": 0}

    def sleep(sec):
        waits.append(sec)
        clock.advance(seconds=sec)
        n["i"] += 1
    I.run_loop(s, 60, stop=lambda: n["i"] >= 7, sleep=sleep)
    assert max(waits) <= 60 and min(waits) >= 1
    assert len(downloads) >= 2 and sum(waits[:6]) >= 300                           # the second download came 5 minutes after the first, not an hour later


class ConditionalFetcher(Fetcher):
    """Behaves like abuse.ch: answers 304 when the validator it sent last time is presented again."""
    def get(self, url, headers=None, etag=None, last_modified=None):
        self.log.append((url, etag))
        if etag == "W/old":
            return {"status": "not_modified"}
        return {"status": "ok", "etag": "W/old", "last_modified": "", "bytes": len(self.text), "sha256": "same", "text": self.text}


def _old_history(ch, feed):
    """What a removed feed leaves behind: a successful import with its validator, and a status row carrying the content hash."""
    ch.imports.append({"feed": feed, "started": "2026-12-02 08:00:00.000", "finished": "2026-12-02 08:00:01.000", "status": "ok", "trigger": "schedule", "content_sha": "same", "etag": "W/old",
                       "last_modified": "", "version": 1, "accepted": 2})
    ch.status.append({"feed": feed, "status": "removed", "last_success": "2026-12-02 08:00:01.000", "updated": "2026-12-02 08:41:00.000", "next_run": "1970-01-01 00:00:00", "version": 1,
                      "consecutive_failures": 0, "content_sha": "same", "accepted": 0, "source": "", "format": "text"})


def test_feed_added_again_after_removal_is_downloaded_in_full_not_skipped_as_unchanged():
    clock = Clock()
    s, ch, clock, _ = make([src("feodo", 1, 5)], clock)
    log = []
    s.fetcher_factory = lambda deadline: ConditionalFetcher(log, "# Feodo\n198.51.100.7\n203.0.113.9\n")
    _old_history(ch, "feodo")                                                   # removed earlier: its etag is still in the history, its indicators are gone
    r = s.tick()
    assert r["ran"][0]["status"] == "ok" and r["ran"][0]["accepted"] == 2       # NOT "not_modified": the feed was empty
    assert log[0][1] is None                                                    # no validator was sent
    assert len([i for i in ch.items if i["feed"] == "feodo"]) == 2


def test_unchanged_feed_that_still_holds_indicators_is_skipped_with_a_conditional_request():
    clock = Clock()
    s, ch, clock, _ = make([src("feodo", 1, 5)], clock)
    log = []
    s.fetcher_factory = lambda deadline: ConditionalFetcher(log, "# Feodo\n198.51.100.7\n")
    s.tick()                                                                    # first sync loads the indicator and records the etag
    clock.advance(minutes=5)
    r = s.tick()
    assert r["ran"][0]["status"] == "not_modified" and log[1][1] == "W/old"     # the 5-minute refresh is a cheap 304
