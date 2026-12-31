"""Rescan RECENT stored events when NEW threat-intelligence indicators arrive (docs/threat-intel.md).

Live matching only sees events processed after an indicator is loaded. When the processor notices indicators it did not have a minute ago (a feed synced, an upload, an indicator
added again), this module also looks back over the last TI_RESCAN_HOURS of what is already stored and records the matches it finds, so activity from just before the indicator existed is
not missed.

What it is, and is not:
  * only the NEW indicators are searched for, never the whole feed again; nothing is searched at start-up (everything would look new after a restart);
  * a database prefilter (the new values as needles, over the window) narrows the rows; the decision is made by the SAME matcher the live path uses (IOCStore.lookup), so a rescan and
    live matching agree on what a match is, and an allowlisted indicator never matches;
  * it records matches only (siem.ioc_matches, through the normal Kafka -> writer path). It raises NO alerts and sends NO notifications: a look back must not flood the alert queue;
  * a match id is a hash of the event and the indicator, so a row seen live and again by a rescan is one row;
  * bounded: a window (TI_RESCAN_HOURS, 1-168), a maximum number of new indicators per pass (TI_RESCAN_MAX_INDICATORS: a bigger batch is skipped and logged, never partly searched), a
    row cap per query, a database time limit per query; it runs in its own thread so event processing never waits for it;
  * it only READS events, connections, file-integrity events and process snapshots (grants/ioc_rescan.grant.sql). Without that grant it says so once and switches itself off.
"""
import collections
import threading
import time

TYPES = ("ip", "domain", "hash")
PREFIX = "history:"


def _int(env, name, default, lo, hi):
    try:
        v = int(float(env.get(name, default)))
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def settings(env):
    """Every setting has a safe default; out-of-range values are clamped, never trusted."""
    on = str(env.get("TI_RESCAN", "true")).strip().lower() not in ("0", "false", "no", "off")
    return {"enabled": on, "hours": _int(env, "TI_RESCAN_HOURS", 24, 1, 168), "max_indicators": _int(env, "TI_RESCAN_MAX_INDICATORS", 20000, 1, 100000),
            "max_rows": _int(env, "TI_RESCAN_MAX_ROWS", 50000, 100, 1000000), "chunk": _int(env, "TI_RESCAN_CHUNK", 1000, 50, 5000),
            "timeout_s": _int(env, "TI_RESCAN_TIMEOUT_S", 60, 5, 600)}


def severity(conf):
    return 12 if conf >= 80 else (10 if conf >= 50 else 7)       # the same mapping as live matching


def _chunks(items, n):
    for i in range(0, len(items), n):
        yield items[i:i + n]


class Rescanner(object):
    def __init__(self, ch_factory, store_factory, redact, sha, log, env=None, clock=time.time, threaded=True):
        """ch_factory() -> its OWN database connection (a thread must not share the processor's); store_factory(rows, allow) -> a matcher over just those indicators;
        redact(text) -> text with secrets removed; sha(*parts) -> hex digest."""
        import os
        self.cfg = settings(env if env is not None else os.environ)
        self.ch_factory, self.store_factory, self.redact, self.sha, self.log, self.clock, self.threaded = ch_factory, store_factory, redact, sha, log, clock, threaded
        self.lock = threading.Lock()
        self.pending, self.allow = {}, set()
        self.out = collections.deque()
        self.thread = None
        self.denied = False
        self.ch = None
        self.stats = {"passes": 0, "skipped": 0, "indicators": 0, "matches": 0, "truncated": 0, "errors": 0}

    # ------------------------------------------------------------ called by the processor's main thread
    def submit(self, rows, allow=()):
        """Queue indicators that are new since the previous load. Never blocks, never raises."""
        if not self.cfg["enabled"] or self.denied or not rows:
            return
        with self.lock:
            for r in rows:
                if r.get("ioc_type") in TYPES and r.get("value"):
                    self.pending[(r["ioc_type"], r["value"].lower())] = r
            self.allow = set(allow)
            busy = self.thread is not None and self.thread.is_alive()
        if not busy:
            if self.threaded:
                self.thread = threading.Thread(target=self.work, name="ioc-rescan", daemon=True)
                self.thread.start()
            else:
                self.work()

    def drain(self, limit=5000):
        """[(topic-less) (table, row)] ready to be produced, at most `limit` per call so one call never stalls event processing."""
        out = []
        while self.out and len(out) < limit:
            out.append(self.out.popleft())
        return out

    # ------------------------------------------------------------ the worker
    def work(self):
        while True:
            with self.lock:
                batch, allow = list(self.pending.values()), set(self.allow)
                self.pending = {}
            if not batch:
                return
            try:
                if len(batch) > self.cfg["max_indicators"]:
                    self.stats["skipped"] += 1
                    self.log.warning("ioc rescan skipped: %d new indicators is over the limit of %d (TI_RESCAN_MAX_INDICATORS); live matching still covers every new event", len(batch), self.cfg["max_indicators"])
                    continue
                n = self.run(batch, allow)
                self.log.info("ioc rescan: %d new indicator(s), last %dh: %d match(es) recorded", len(batch), self.cfg["hours"], n)
            except Exception as e:
                self.stats["errors"] += 1
                text = str(e)
                if "ACCESS_DENIED" in text or "Not enough privileges" in text or "code: 497" in text or " 497" in text[:40]:
                    self.denied = True
                    self.log.warning("ioc rescan switched off: the processor's database user cannot read the event tables (apply db/clickhouse/grants/ioc_rescan.grant.sql, or restart migrate): %s", text[:160])
                    return
                self.log.warning("ioc rescan failed (the indicators are still matched live): %s", text[:200])

    def run(self, rows, allow=()):
        """Search the window for these indicators; queue the matches. Returns the number queued."""
        if self.ch is None:
            self.ch = self.ch_factory()
        store = self.store_factory(rows, allow)
        by = {t: sorted({r["value"].lower() for r in rows if r["ioc_type"] == t}) for t in TYPES}
        needles = by["ip"] + by["domain"] + by["hash"]
        since = self.clock() - self.cfg["hours"] * 3600
        params = {"since": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(since)) + ".000", "lim": self.cfg["max_rows"]}
        found = {}                                                  # match_id -> row (a row seen by two queries is one match)

        def add(typ, val, ind, ts, asset_id, hostname, event_id, field, evidence, synthetic=0):
            conf = int(ind["confidence"])
            mid = "ioc-" + self.sha(event_id, typ, val)[:24]
            found[mid] = {"match_id": mid, "ts": ts, "ioc_type": typ, "ioc_value": val, "feed": ind["feed"], "feed_ts": ind["feed_ts"], "confidence": conf, "tags": list(ind.get("tags") or []),
                          "asset_id": asset_id, "hostname": hostname, "event_id": event_id, "field": PREFIX + field, "evidence": self.redact(evidence)[0][:300], "severity": severity(conf),
                          "synthetic": int(synthetic or 0)}

        def query(sql, extra):
            p = dict(params)
            p.update(extra)
            got = self.ch.query(sql, p, timeout=self.cfg["timeout_s"] + 15, settings={"max_execution_time": self.cfg["timeout_s"]})
            if len(got) >= self.cfg["max_rows"]:
                self.stats["truncated"] += 1
                self.log.warning("ioc rescan: a query hit the row cap (%d); older rows of the window were not searched (TI_RESCAN_MAX_ROWS)", self.cfg["max_rows"])
            return got

        for chunk in _chunks(needles, self.cfg["chunk"]):                                   # events: address columns, and the message text (domains, hashes, addresses)
            for r in query("SELECT event_id, toString(ts) AS tsx, asset_id, hostname, src_ip, dst_ip, message, synthetic FROM siem.events WHERE ts >= {since:DateTime64(3)} AND "
                           "(src_ip IN {n:Array(String)} OR dst_ip IN {n:Array(String)} OR multiSearchAnyCaseInsensitive(message, {n:Array(String)})) ORDER BY ts DESC LIMIT {lim:UInt32}", {"n": chunk}):
                for typ, val, ind in store.lookup(r["message"], [r["src_ip"], r["dst_ip"]]):
                    add(typ, val, ind, r["tsx"], r["asset_id"], r["hostname"], r["event_id"], "full_log", r["message"] if val in r["message"].lower() else "%s -> %s" % (r["src_ip"], r["dst_ip"]), r["synthetic"])
        if by["ip"]:
            for chunk in _chunks(by["ip"], self.cfg["chunk"]):                              # network connections: the remote address (one row per host, address and process)
                for r in query("SELECT asset_id, remote_ip, process, toString(min(ts)) AS tsx FROM siem.connections WHERE ts >= {since:DateTime64(3)} AND remote_ip IN {n:Array(String)} "
                               "GROUP BY asset_id, remote_ip, process LIMIT {lim:UInt32}", {"n": chunk}):
                    for typ, val, ind in store.lookup(r["remote_ip"], [r["remote_ip"]]):
                        add(typ, val, ind, r["tsx"], r["asset_id"], "", "hist-cn-" + self.sha(r["asset_id"], r["remote_ip"], r["process"])[:24], "remote_ip", "connection to %s by %s" % (r["remote_ip"], r["process"] or "unknown process"))
        if by["hash"]:
            for chunk in _chunks(by["hash"], self.cfg["chunk"]):                            # file integrity: the new content hash
                for r in query("SELECT event_id, toString(ts) AS tsx, asset_id, hostname, path, new_sha256, synthetic FROM siem.fim_events WHERE ts >= {since:DateTime64(3)} AND "
                               "new_sha256 IN {n:Array(String)} LIMIT {lim:UInt32}", {"n": chunk}):
                    for typ, val, ind in store.lookup(r["new_sha256"], []):
                        add(typ, val, ind, r["tsx"], r["asset_id"], r["hostname"], r["event_id"], "new_sha256", "%s sha256 %s" % (r["path"], r["new_sha256"]), r["synthetic"])
        for chunk in _chunks(needles, self.cfg["chunk"]):                                   # process snapshots: the command line (one row per process, not per snapshot)
            for r in query("SELECT asset_id, pid, cmdline, toString(min(ts)) AS tsx FROM siem.processes WHERE ts >= {since:DateTime64(3)} AND "
                           "multiSearchAnyCaseInsensitive(cmdline, {n:Array(String)}) GROUP BY asset_id, pid, cmdline LIMIT {lim:UInt32}", {"n": chunk}):
                for typ, val, ind in store.lookup(r["cmdline"], []):
                    add(typ, val, ind, r["tsx"], r["asset_id"], "", "hist-ps-" + self.sha(r["asset_id"], r["pid"], r["cmdline"])[:24], "command", r["cmdline"])
        names = sorted({m["asset_id"] for m in found.values() if not m["hostname"] and m["asset_id"]})
        if names:                                                                           # connections and processes carry no host name: take the newest one the events have
            host = {r["asset_id"]: r["hostname"] for r in self.ch.query(
                "SELECT asset_id, argMax(hostname, ts) AS hostname FROM siem.events WHERE ts >= {since:DateTime64(3)} AND asset_id IN {a:Array(String)} GROUP BY asset_id", dict(params, a=names),
                timeout=self.cfg["timeout_s"] + 15, settings={"max_execution_time": self.cfg["timeout_s"]})}
            for m in found.values():
                if not m["hostname"]:
                    m["hostname"] = host.get(m["asset_id"], "")
        for m in found.values():
            self.out.append(("ioc_matches", m))
        self.stats["passes"] += 1
        self.stats["indicators"] += len(rows)
        self.stats["matches"] += len(found)
        return len(found)
