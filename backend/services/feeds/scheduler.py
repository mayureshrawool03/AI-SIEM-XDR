"""Automatic vulnerability-data import: a managed background worker (the `feeds-worker` service) that keeps siem.cve_feed and siem.package_latest current.

What it does, every FEEDS_TICK_S seconds:
  1. writes a heartbeat row (siem.feed_scheduler) so the console can say whether automatic import is running;
  2. waits until the schema is complete (migrations 010-012; applied by the `migrate` service, never by this worker);
  3. works out what to import: the distributions of the enrolled hosts (or FEED_DISTROS), restricted to the ecosystems that have an importer;
  4. decides per feed whether it is DUE from the shared history in siem.feed_imports (so a restart or a second instance never re-downloads what is fresh):
       never imported -> due now;  last attempt failed -> due after an exponential backoff;  otherwise -> due FEEDS_*_INTERVAL_H after the last success, spread by jitter;
  5. takes the database lease "feeds-import" (siem.job_locks) so only one instance imports at a time, re-checks, writes a `running` row, runs the importer with a job deadline,
     and keeps renewing the lease and heartbeat while it works. The importers record their own result row (ok / partial / not_modified / failed).
A failed import never removes data: the importers delete superseded rows only after a COMPLETE import.

Nothing here downloads or writes unless FEEDS_ENABLED is true AND the worker has database credentials; see docs/vulnerability-feed.md.
"""
import datetime
import hashlib
import os
import random
import socket
import sys
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "processor"))
import feedlib  # noqa: E402
import sources  # noqa: E402
from siemcommon.config import env  # noqa: E402
from siemcommon.joblock import ClickHouseLockStore, Lease  # noqa: E402
from siemcommon.logutil import get_logger  # noqa: E402
from siemcommon.migrate import scheduler_problems  # noqa: E402

log = get_logger("feeds-worker")
OK_STATUS = ("ok", "partial", "not_modified")
LOCK_NAME = "feeds-import"


def _f(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return float(default)


def _b(name, default):
    v = os.environ.get(name)
    return default if v is None or v.strip() == "" else v.strip().lower() in ("1", "true", "yes", "on")


class Config(object):
    """Every setting has a safe default; see docs/vulnerability-feed.md for the table."""
    def __init__(self, **kw):
        self.enabled = _b("FEEDS_ENABLED", True)
        self.cve_interval_s = _f("FEEDS_CVE_INTERVAL_H", 24) * 3600
        self.index_interval_s = _f("FEEDS_INDEX_INTERVAL_H", 24) * 3600
        self.startup_delay_s = _f("FEEDS_STARTUP_DELAY_S", 30)
        self.tick_s = max(1.0, _f("FEEDS_TICK_S", 60))
        self.jitter = min(max(_f("FEEDS_JITTER", 0.2), 0.0), 0.9)                 # fraction of an interval / backoff that is randomised
        self.job_timeout_s = _f("FEEDS_JOB_TIMEOUT_S", 3600)                        # network time budget of ONE feed import
        self.retry_base_s = _f("FEEDS_RETRY_BASE_S", 300)                           # first retry after a failed import; doubles per consecutive failure
        self.retry_max_s = _f("FEEDS_RETRY_MAX_S", 6 * 3600)
        self.lock_ttl_s = int(_f("FEEDS_LOCK_TTL_S", 900))                          # a crashed holder blocks the others for at most this long
        self.lock_settle_s = _f("FEEDS_LOCK_SETTLE_S", 2)
        self.distros = [d.strip() for d in os.environ.get("FEED_DISTROS", "").split(",") if d.strip()]
        self.arches = {a.strip() for a in os.environ.get("FEED_ARCHES", "").split(",") if a.strip()}
        self.only = None                                                             # run-once: restrict to these feed names
        self.force = False                                                           # run-once: ignore the schedule (and conditional downloads)
        for k, v in kw.items():
            setattr(self, k, v)


def _parse(t):
    try:
        return datetime.datetime.strptime(str(t)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def stable_jitter(key):
    """A repeatable number in [-1, 1] for a key, so every instance computes the same schedule for a feed (no flip-flopping between ticks)."""
    return int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF * 2 - 1


class Scheduler(object):
    def __init__(self, ch_factory, cfg=None, lock_store=None, instance=None, clock=None, sleep=time.sleep):
        self.ch_factory, self.cfg = ch_factory, cfg or Config()
        self.ch = ch_factory()
        self.lock_store = lock_store
        self.instance = instance or "%s-%s" % (socket.gethostname()[:20], uuid.uuid4().hex[:6])
        self.sleep = sleep
        self.clock = clock or feedlib.utcnow
        self.started = self.clock()
        self.last_error = ""
        self.cancel = False
        self._fetcher = None
        self.lease_busy = False
        self.hooks = []                    # extra passes run after every tick (threat-intelligence feed sync): each is a callable that must never raise

    # ------------------------------------------------------------ schedule
    def backoff_s(self, fails, key=""):
        base = min(self.cfg.retry_base_s * (2 ** max(0, fails - 1)), self.cfg.retry_max_s)
        return base * (1 + self.cfg.jitter * stable_jitter("retry:" + key))

    def interval_s(self, kind):
        return self.cfg.cve_interval_s if kind == "cve" else self.cfg.index_interval_s

    def history(self, feed):
        return self.ch.query("SELECT status, toString(started) AS started, toString(finished) AS finished FROM siem.feed_imports WHERE feed = {f:String} ORDER BY finished DESC LIMIT 30", {"f": feed})

    def next_due(self, feed, kind, rows=None):
        """(datetime when the feed is next due, reason). A `running` row is not an attempt: see `busy`."""
        rows = [r for r in (self.history(feed) if rows is None else rows) if r["status"] != "running"]
        if not rows:
            return self.started, "never imported"
        fails = 0
        for r in rows:
            if r["status"] in OK_STATUS:
                break
            fails += 1
        last = _parse(rows[0]["finished"]) or self.started
        if fails:
            return last + datetime.timedelta(seconds=self.backoff_s(fails, feed + str(rows[0]["finished"]))), "retry %d after a failed import" % fails
        iv = self.interval_s(kind)
        return last + datetime.timedelta(seconds=iv * (1 + self.cfg.jitter * stable_jitter("iv:" + feed))), "scheduled refresh"

    def busy(self, feed, rows=None):
        """Another instance is importing this feed right now: a recent `running` row that no finished row has followed (a finished row has finished >= the running row's start)."""
        rows = self.history(feed) if rows is None else rows
        run = [_parse(r["started"]) for r in rows if r["status"] == "running"]
        if not run or not run[0]:
            return False
        newest = max(x for x in run if x)
        if any(r["status"] != "running" and (_parse(r["finished"]) or newest) >= newest for r in rows):
            return False
        return (self.clock() - newest).total_seconds() < self.cfg.lock_ttl_s

    # ------------------------------------------------------------ what to import
    def plan(self):
        """([(feed, kind, spec)], notes, {distro: arches}). Only sources that have an importer; the rest is shown by the console as unsupported, never guessed.
        spec: {'eco': OSV ecosystem, 'distro': host distro} | {'index': distro} | {'msrc': True} | {'nvd': True}."""
        found, unknown = feedlib.discover_hosts(self.ch)
        fams, srcs = sources.discover_extra(self.ch)
        notes = []
        if unknown:
            notes.append("%d host(s) reported no usable OS name/version and are not covered" % len(unknown))
        distros = sorted(self.cfg.distros or found)
        feeds, seen = [], set()

        def add(feed, kind, spec):
            if feed not in seen and (not self.cfg.only or feed in self.cfg.only):
                seen.add(feed)
                feeds.append((feed, kind, spec))
        for d in distros:
            eco = feedlib.osv_ecosystem(d)
            if eco:
                add("osv:" + eco, "cve", {"eco": eco, "distro": d})        # RHEL and CentOS hosts of one major release share one feed
            if not feedlib.index_unsupported_reason(d):
                add("index:" + d, "package_index", {"index": d, "distro": d})
        for src, eco in (("pip", "PyPI"), ("npm", "npm")):                 # language packages: only when an agent actually reports them
            if src in srcs:
                add("osv:" + eco, "cve", {"eco": eco})
        if "windows" in fams:
            add("msrc:windows", "cve", {"msrc": True})
        if "macos" in fams:
            add("nvd:macos", "cve", {"nvd": True})
        return feeds, notes, {d: (self.cfg.arches or found.get(d) or {"amd64"}) for d in distros}

    # ------------------------------------------------------------ heartbeat
    def heartbeat(self, ch, state, detail="", next_run=None):
        row = {"instance": self.instance, "state": state, "detail": feedlib.safe_text(detail)[:500], "started": feedlib.ts(self.started), "heartbeat": feedlib.ts(self.clock()),
               "next_run": feedlib.ts(next_run) if next_run else feedlib.EPOCH, "enabled": 1 if self.cfg.enabled else 0, "tick_s": int(self.cfg.tick_s)}
        try:
            ch.insert("siem.feed_scheduler", [row])
        except Exception as e:     # a heartbeat must never stop the importer
            log.warning("heartbeat failed: %s", feedlib.safe_text(str(e)[:150]))
        return row

    # ------------------------------------------------------------ one pass
    def tick(self):
        """One scheduling pass. Returns {state, detail, ran: [rows], due: [...], next_run}. Never raises."""
        out = {"state": "idle", "detail": "", "ran": [], "due": [], "next_run": None}
        try:
            if not self.cfg.enabled:
                out.update(state="disabled", detail="automatic import is switched off (FEEDS_ENABLED=false); nothing is downloaded")
                self._note(out["state"], out["detail"])
                self.heartbeat(self.ch, "disabled", out["detail"])
                return out
            problems = scheduler_problems(self.ch)
            if problems:
                out.update(state="waiting_schema", detail="waiting for database migrations: " + "; ".join(problems)[:300])
                self._note(out["state"], out["detail"])
                self.heartbeat(self.ch, "waiting_schema", out["detail"])
                return out
            feeds, notes, arches = self.plan()
            now = self.clock()
            due, nexts = [], []
            for feed, kind, spec in feeds:
                rows = self.history(feed)
                when, why = self.next_due(feed, kind, rows)
                if self.cfg.force or (when <= now and not self.busy(feed, rows)):
                    due.append((feed, kind, spec, why))
                else:
                    nexts.append(when)
            out["due"] = [d[0] for d in due]
            out["next_run"] = min(nexts) if nexts else None
            if not feeds:
                out["detail"] = "no host has reported a supported distribution yet; nothing to import" + ("; " + "; ".join(notes) if notes else "")
            if due:
                out["ran"] = self.run_due(due, arches)
                if not out["ran"] and self.lease_busy:
                    out.update(state="idle", detail="%d feed(s) due (%s) but another instance holds the import lease; waiting for it to finish or expire" % (len(due), ", ".join(d[0] for d in due)[:200]))
                    self._note(out["state"], out["detail"])
                    self.heartbeat(self.ch, out["state"], out["detail"], out["next_run"])
                    return out
                bad = [r for r in out["ran"] if r.get("status") in ("failed", "partial")]
                out.update(state="error" if bad else "idle", detail=("; ".join("%s: %s" % (r["feed"], r.get("message", "")[:120]) for r in bad)) if bad else "last pass imported %d feed(s)" % len(out["ran"]))
            elif feeds:
                out["detail"] = "all %d feed(s) are up to date; next refresh %s" % (len(feeds), feedlib.ts(out["next_run"]) if out["next_run"] else "unscheduled")
            self.last_error = ""
            self._note(out["state"], out["detail"])
            self.heartbeat(self.ch, out["state"], out["detail"], out["next_run"])
        except Exception as e:                  # the loop must survive anything: record and carry on
            self.last_error = feedlib.safe_text("%s: %s" % (type(e).__name__, str(e)[:200]))
            log.error("scheduling pass failed: %s", self.last_error)
            out.update(state="error", detail=self.last_error)
            self.heartbeat(self.ch, "error", self.last_error)
        return out

    def _note(self, state, detail):
        """One log line when the state or its explanation changes (not every pass), so `kubectl logs` shows what the worker is doing without flooding."""
        key = (state, feedlib.safe_text(detail)[:200])
        if key != getattr(self, "_last_note", None):
            self._last_note = key
            log.info("pass: %s: %s", state, key[1])

    def lease(self):
        store = self.lock_store or ClickHouseLockStore(self.ch)
        return Lease(store, LOCK_NAME, ttl_s=self.cfg.lock_ttl_s, settle_s=self.cfg.lock_settle_s, owner=self.instance, sleep=self.sleep)

    def run_due(self, due, arches):
        lease = self.lease()
        self.lease_busy = False
        if not lease.acquire():
            self.lease_busy = True
            h = lease.holder()
            log.info("another instance holds the import lease (%s); skipping this pass", h[0] if h else "?")
            return []
        ran, cache = [], {}
        stop = threading.Event()
        beat = {"detail": ""}
        self.cancel = False
        hb = threading.Thread(target=self._keepalive, args=(lease, stop, beat), daemon=True)
        hb.start()
        try:
            for feed, kind, spec, why in due:
                rows = self.history(feed)                          # re-check under the lease: another instance may have finished it a moment ago
                if not self.cfg.force and (self.next_due(feed, kind, rows)[0] > self.clock() or self.busy(feed, rows)):
                    continue
                if self.cancel or not lease.held:
                    log.warning("lost the import lease; stopping before %s", feed)
                    break
                beat["detail"] = "importing %s (%s)" % (feed, why)
                self.heartbeat(self.ch, "running", beat["detail"])
                ran.append(self.run_one(feed, kind, spec, arches.get(spec.get("distro")), cache))
        finally:
            stop.set()
            hb.join(timeout=5)
            feedlib.release_cache(cache)
            lease.release()
        return ran

    def _keepalive(self, lease, stop, beat):
        ch = self.ch_factory()                                      # its own connection: the main thread is busy inside an import
        while not stop.wait(self.cfg.tick_s):
            if not lease.renew():
                beat["detail"] = "lost the import lease"
                self.cancel = True
                if self._fetcher is not None:
                    self._fetcher.deadline = 0          # abandon the download in progress: another instance may now be importing
            self.heartbeat(ch, "running", beat["detail"])

    def run_one(self, feed, kind, spec, arches, cache):
        """Run ONE import with a deadline. A `running` row is written first so the console can show it; the importer writes the result row; an unexpected crash is recorded as failed."""
        t0 = self.clock()
        base = {"feed": feed, "kind": kind, "started": feedlib.ts(t0)}
        try:
            feedlib.record_import(self.ch, **base, source="", finished=feedlib.ts(t0), status="running", message="import started by %s" % self.instance)
        except Exception as e:
            log.warning("could not record the running state of %s: %s", feed, feedlib.safe_text(str(e)[:150]))
        fetcher = self._fetcher = feedlib.Fetcher(deadline=time.monotonic() + self.cfg.job_timeout_s)
        mono0 = time.monotonic()
        try:
            if spec.get("msrc"):
                row = sources.import_msrc(self.ch, fetcher=fetcher, force=self.cfg.force)
            elif spec.get("nvd"):
                row = sources.import_nvd_macos(self.ch, fetcher=fetcher, force=self.cfg.force)
            elif kind == "cve":
                row = feedlib.import_cve(self.ch, distro=spec.get("distro"), ecosystem=spec.get("eco"), fetcher=fetcher, force=self.cfg.force, cache=cache)
            else:
                row = feedlib.import_index(self.ch, spec["index"], arches, fetcher=fetcher, force=self.cfg.force)
        except Exception as e:
            msg = "import crashed: %s: %s" % (type(e).__name__, str(e)[:300])
            log.error("%s %s", feed, feedlib.safe_text(msg))
            row = feedlib.record_import_safe(self.ch, base, "failed", msg)
        log.info("%s -> %s in %.1fs: %s", feed, row.get("status"), time.monotonic() - mono0, feedlib.safe_text(row.get("message", ""))[:200])
        return row

    # ------------------------------------------------------------ the loop
    def run_forever(self, stop=lambda: False):
        log.info("feeds worker %s started (enabled=%s, tick=%ss, cve every %sh, index every %sh)", self.instance, self.cfg.enabled, self.cfg.tick_s,
                 self.cfg.cve_interval_s / 3600, self.cfg.index_interval_s / 3600)
        delay = self.cfg.startup_delay_s * (1 + random.uniform(0, self.cfg.jitter))
        waited = 0.0
        while waited < delay and not stop():          # let migrations and the other services settle; keep the heartbeat alive meanwhile
            self.heartbeat(self.ch, "idle", "starting; first pass in %ds" % max(0, delay - waited))
            step = min(self.cfg.tick_s, delay - waited)
            self.sleep(step)
            waited += step
        while not stop():
            self.tick()
            for hook in self.hooks:
                try:
                    hook()
                except Exception as e:     # one extra pass must never stop the vulnerability importer
                    log.error("extra pass failed: %s", feedlib.safe_text("%s: %s" % (type(e).__name__, str(e)[:200])))
            self.sleep(self.cfg.tick_s)


def connect(allow_admin=False):
    """Database connection for the worker: the least-privilege siem_feeds user. The admin account is only used for an explicit manual run (`allow_admin`)."""
    from siemcommon.ch import CH
    from siemcommon.migrate import wait
    if env("CH_FEEDS_PASSWORD", ""):
        ch = CH(user=env("CH_FEEDS_USER", "siem_feeds"), password=env("CH_FEEDS_PASSWORD"), database="default")
    elif allow_admin and env("CH_ADMIN_PASSWORD", ""):
        ch = CH(user=env("CH_ADMIN_USER", "admin"), password=env("CH_ADMIN_PASSWORD"), database="default")
    else:
        return None
    wait(ch)
    return ch


def worker_main():
    cfg = Config()
    if not env("CH_FEEDS_PASSWORD", ""):
        # Without credentials nothing can be recorded. Stay up (a restart loop would only hide this) and say so, rarely.
        while True:
            if cfg.enabled:
                log.error("CH_FEEDS_PASSWORD is not set, so the automatic importer cannot run. Run ./scripts/init-env.sh, re-run the migrate service (it creates the siem_feeds user), "
                          "then restart feeds-worker. Manual import: ./scripts/feeds.sh refresh")
            else:
                log.info("FEEDS_ENABLED=false and no credentials: the importer is idle")
            time.sleep(600)
    sch = Scheduler(lambda: connect(), cfg)
    import iocsync
    # Threat-intelligence feeds (docs/threat-intel.md): their own lease, schedule and history, and their own THREAD with their own database connection. They must not wait behind a
    # vulnerability import (up to FEEDS_JOB_TIMEOUT_S per feed): a feed refreshed every 5 minutes would otherwise miss its schedule for as long as that import runs.
    ti = iocsync.make(lambda: connect())
    threading.Thread(target=iocsync.run_loop, args=(ti, cfg.tick_s), name="ti-feeds", daemon=True).start()
    sch.run_forever()
    return 0


def run_once(feeds=None, force=False):
    """Manual troubleshooting: ONE scheduling pass now (same lease, same importers, same status rows). `force` ignores the schedule and conditional downloads."""
    cfg = Config(enabled=True, force=force, only=set(feeds) if feeds else None)
    if connect(allow_admin=True) is None:
        print("no database credentials: set CH_FEEDS_PASSWORD (or CH_ADMIN_PASSWORD for a manual run)")
        return 2
    sch = Scheduler(lambda: connect(allow_admin=True), cfg, instance="manual-" + uuid.uuid4().hex[:6])
    r = sch.tick()
    print("%s: %s" % (r["state"], r["detail"]))
    for row in r["ran"]:
        print("%-9s %-28s %s" % (row["status"].upper(), row["feed"], row.get("message", "")))
    return 1 if any(x.get("status") in ("failed", "partial") for x in r["ran"]) or r["state"] in ("error", "waiting_schema") else 0
