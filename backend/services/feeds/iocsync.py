"""Automatic threat-intelligence feed sync: a pass of the `feeds-worker` service (docs/threat-intel.md).

Every tick it
  1. checks the schema (migrations 015-016) and says so when it is incomplete, instead of failing;
  2. reads the feeds an administrator configured (siem.ioc_feed_sources) and, for each ENABLED one, decides from the shared history (siem.ioc_feed_imports) whether it is due:
       never synced -> now;  a "sync now" request newer than the last attempt -> now (ignores the backoff);
       the last attempt failed -> after an exponential backoff;  otherwise -> the feed's interval (interval_min minutes, or interval_h hours) after the last success, spread by a stable jitter (none below one hour);
  3. takes the database lease "ioc-sync" (siem.job_locks) so only one worker instance syncs at a time, re-checks each feed under the lease, writes a `running` row (so the console shows
     "sync in progress" and a second instance does not start the same feed), downloads with the SSRF-safe fetcher, validates, de-duplicates and writes;
  4. records the outcome in siem.ioc_feed_imports (history, version, validators), siem.ioc_feed_status (what the console shows) and the audit log.

A failed or suspicious import never removes or changes indicators: nothing is written until the download parsed, enough of it was valid, and (for a replace-mode feed) it would not withdraw
most of the existing indicators. Writing is idempotent (an indicator is keyed by type, value and feed), so an interrupted import is simply repeated by the next attempt.
The credential of a feed is read from the worker's environment variable named in the feed settings; its value is never stored, logged or returned.
"""
import datetime
import hashlib
import json
import os
import re
import socket
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "processor"))
import feedlib  # noqa: E402
import iocfeed  # noqa: E402
import iocfetch  # noqa: E402
from siemcommon.config import env  # noqa: E402
from siemcommon.joblock import ClickHouseLockStore, Lease  # noqa: E402
from siemcommon.logutil import get_logger  # noqa: E402

log = get_logger("feeds-worker")
LOCK_NAME = "ioc-sync"
OK_STATUS = ("ok", "partial", "not_modified")
NEEDS = {"ioc_feed_sources": "interval_min", "ioc_sync_requests": "feed", "ioc_feed_imports": "feed", "ioc_feed_status": "next_run", "ioc_feed": "expires_ts"}      # migrations 015-016


def _f(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return float(default)


class Config(object):
    def __init__(self, **kw):
        v = os.environ.get("TI_FEEDS_ENABLED")
        self.enabled = True if v is None or v.strip() == "" else v.strip().lower() in ("1", "true", "yes", "on")
        self.job_timeout_s = _f("TI_JOB_TIMEOUT_S", 300)                  # network time budget of ONE feed
        self.max_bytes = int(_f("TI_MAX_MB", 64) * 1024 * 1024)
        self.retry_base_s = _f("TI_RETRY_BASE_S", 300)                    # first retry after a failed sync; doubles per consecutive failure
        self.retry_max_s = _f("TI_RETRY_MAX_S", 6 * 3600)
        self.jitter = min(max(_f("FEEDS_JITTER", 0.2), 0.0), 0.9)
        self.lock_ttl_s = int(_f("TI_LOCK_TTL_S", 900))
        self.lock_settle_s = _f("FEEDS_LOCK_SETTLE_S", 2)
        self.max_reject_ratio = _f("TI_MAX_REJECT_RATIO", 0.5)            # refuse a download when more than this share of its rows is invalid (the format probably changed)
        self.max_withdraw_ratio = _f("TI_MAX_WITHDRAW_RATIO", 0.5)        # a replace-mode feed may not withdraw more than this share of its indicators in one sync
        self.min_withdraw_guard = int(_f("TI_MIN_WITHDRAW_GUARD", 20))    # ...once it holds at least this many
        self.only = None
        self.force = False
        for k, val in kw.items():
            setattr(self, k, val)


def _parse(t):
    try:
        return datetime.datetime.strptime(str(t)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def stable_jitter(key):
    return int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF * 2 - 1


def interval_s(src):
    """Seconds between refreshes of a source: interval_min (5-59, migration 039) when set, otherwise interval_h hours. Never below 5 minutes."""
    m = int(src.get("interval_min") or 0)
    return max(300, m * 60) if m > 0 else max(1, int(src["interval_h"])) * 3600


def spread(src, jitter):
    """Multiplier that spreads the refreshes of many feeds. A sub-hour feed gets none: a 5-minute feed must not drift to 4 or 6 minutes."""
    return 1.0 if interval_s(src) < 3600 else 1 + jitter * stable_jitter("ti-iv:" + src["feed"])


def _bump(memo, key, d):
    """A strictly increasing timestamp per key: siem.ioc_feed_status keeps the row with the newest `updated`, so two rows of one feed must never share it (the `running` row and its result)."""
    last = memo.get(key)
    if last is not None and d <= last:
        d = last + datetime.timedelta(milliseconds=1)
    memo[key] = d
    return d


def _ms(d):
    return d.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (d.microsecond // 1000)


class IocSync(object):
    def __init__(self, ch_factory, cfg=None, lock_store=None, instance=None, clock=None, fetcher_factory=None, sleep=time.sleep, url_rules=None):
        self.ch_factory, self.cfg = ch_factory, cfg or Config()
        self.ch = ch_factory()
        self.lock_store, self.sleep = lock_store, sleep
        self.instance = instance or "%s-%s" % (socket.gethostname()[:20], uuid.uuid4().hex[:6])
        self.clock = clock or feedlib.utcnow
        self.started = self.clock()
        self.fetcher_factory = fetcher_factory or (lambda deadline: iocfetch.SafeFetcher(max_bytes=self.cfg.max_bytes, deadline=deadline))
        self.lease_busy = False
        self._last_note = None
        self._upd = {}
        self.url_rules = dict(url_rules or {})                      # test-only (a local server): the production worker never passes it, and nothing reads it from the environment

    # ------------------------------------------------------------ schedule
    def backoff_s(self, fails, key=""):
        base = min(self.cfg.retry_base_s * (2 ** max(0, fails - 1)), self.cfg.retry_max_s)
        return base * (1 + self.cfg.jitter * stable_jitter("ti-retry:" + key))

    def history(self, feed):
        return self.ch.query("SELECT status, trigger, toString(started) AS started, toString(finished) AS finished, content_sha, etag, last_modified, version, accepted FROM siem.ioc_feed_imports "
                             "WHERE feed = {f:String} ORDER BY started DESC LIMIT 30", {"f": feed})

    def requested_at(self, feed):
        r = self.ch.query("SELECT toString(max(requested_at)) AS t FROM siem.ioc_sync_requests WHERE feed = {f:String}", {"f": feed})
        t = _parse(r[0]["t"]) if r else None
        return t if t and t.year > 1971 else None

    def next_due(self, src, rows, requested=None):
        """(datetime, why). `rows` = history, newest first; a `running` row is not an attempt (see busy)."""
        done = [r for r in rows if r["status"] != "running"]
        attempts = [_parse(r["started"]) for r in done if _parse(r["started"])]
        if requested and (not attempts or requested > max(attempts)):
            return requested, "sync requested by an administrator"
        if not done:
            return self.started, "never synced"
        fails = 0
        for r in done:
            if r["status"] in OK_STATUS:
                break
            fails += 1
        last = _parse(done[0]["finished"]) or self.started
        if fails:
            return last + datetime.timedelta(seconds=self.backoff_s(fails, src["feed"] + str(done[0]["finished"]))), "retry %d after a failed sync" % fails
        return last + datetime.timedelta(seconds=interval_s(src) * spread(src, self.cfg.jitter)), "scheduled refresh"

    def busy(self, rows):
        """A `running` row that no finished row has followed, started less than a lease ago: another instance is syncing this feed."""
        run = [_parse(r["started"]) for r in rows if r["status"] == "running" and _parse(r["started"])]
        if not run:
            return False
        newest = max(run)
        if any(r["status"] != "running" and (_parse(r["finished"]) or newest) >= newest for r in rows):       # a finished row of that attempt (or a later one)
            return False
        return (self.clock() - newest).total_seconds() < self.cfg.lock_ttl_s

    # ------------------------------------------------------------ schema
    def schema_problems(self):
        out = []
        for table, col in NEEDS.items():
            try:
                self.ch.query("SELECT %s FROM siem.%s LIMIT 0" % (col, table))
            except Exception as e:
                out.append("%s (%s)" % (table, feedlib.safe_text(str(e))[:80]))
        return out

    def sources(self):
        return self.ch.query("SELECT feed, url, format, ioc_type, enabled, interval_h, interval_min, replace_mode, default_confidence, expire_days, tags, description, auth_env, auth_header "
                             "FROM siem.ioc_feed_sources FINAL WHERE removed = 0 ORDER BY feed")

    # ------------------------------------------------------------ one pass
    def tick(self):
        """One scheduling pass. Never raises. Returns {state, detail, ran, due, next_run}."""
        out = {"state": "idle", "detail": "", "ran": [], "due": [], "next_run": None}
        try:
            if not self.cfg.enabled:
                out.update(state="disabled", detail="automatic threat-feed sync is switched off (TI_FEEDS_ENABLED=false); nothing is downloaded")
                self._note(out)
                return out
            problems = self.schema_problems()
            if problems:
                out.update(state="waiting_schema", detail="waiting for database migrations 015, 016 and 039: " + "; ".join(problems)[:300])
                self._note(out)
                return out
            srcs = [s for s in self.sources() if not self.cfg.only or s["feed"] in self.cfg.only]
            now = self.clock()
            due, nexts = [], []
            for s in srcs:
                if not int(s["enabled"]):
                    self.write_status_idle(s, "disabled")
                    continue
                rows = self.history(s["feed"])
                when, why = self.next_due(s, rows, self.requested_at(s["feed"]))
                if self.cfg.force or (when <= now and not self.busy(rows)):
                    due.append((s, why))
                else:
                    nexts.append(when)
                    self.write_next_run(s, rows, when)
            out["due"] = [d[0]["feed"] for d in due]
            out["next_run"] = min(nexts) if nexts else None
            if due:
                out["ran"] = self.run_due(due)
                if not out["ran"] and self.lease_busy:
                    out["detail"] = "%d feed(s) due but another instance holds the sync lease" % len(due)
                else:
                    bad = [r for r in out["ran"] if r.get("status") in ("failed", "partial")]
                    out.update(state="error" if bad else "idle", detail=("; ".join("%s: %s" % (r["feed"], r.get("message", "")[:100]) for r in bad)) if bad else "synced %d feed(s)" % len(out["ran"]))
            elif srcs:
                out["detail"] = "all configured feeds are up to date"
            else:
                out["detail"] = "no automatic feed is configured"
            self._note(out)
        except Exception as e:
            out.update(state="error", detail=feedlib.safe_text("%s: %s" % (type(e).__name__, str(e)[:200])))
            log.error("threat-feed pass failed: %s", out["detail"])
        return out

    def _note(self, out):
        key = (out["state"], feedlib.safe_text(out["detail"])[:200])
        if key != self._last_note:
            self._last_note = key
            log.info("threat-feed pass: %s: %s", *key)

    def lease(self):
        store = self.lock_store or ClickHouseLockStore(self.ch)
        return Lease(store, LOCK_NAME, ttl_s=self.cfg.lock_ttl_s, settle_s=self.cfg.lock_settle_s, owner=self.instance, sleep=self.sleep)

    def run_due(self, due):
        lease = self.lease()
        self.lease_busy = False
        if not lease.acquire():
            self.lease_busy = True
            return []
        ran = []
        try:
            for src, why in due:
                rows = self.history(src["feed"])                              # re-check under the lease: another instance may have finished it a moment ago
                when, why2 = self.next_due(src, rows, self.requested_at(src["feed"]))
                if not self.cfg.force and (when > self.clock() or self.busy(rows)):
                    continue
                if not lease.renew():
                    log.warning("lost the threat-feed lease; stopping before %s", src["feed"])
                    break
                trigger = "manual" if why2.startswith("sync requested") else ("retry" if why2.startswith("retry") else "schedule")
                ran.append(self.sync_one(src, rows, trigger))
        finally:
            lease.release()
        return ran

    # ------------------------------------------------------------ status rows
    def _prev_status(self, feed):
        r = self.ch.query("SELECT toString(last_success) AS last_success, version, consecutive_failures, content_sha, accepted FROM siem.ioc_feed_status FINAL WHERE feed = {f:String}", {"f": feed})
        return r[0] if r else {"last_success": "1970-01-01 00:00:00.000", "version": 0, "consecutive_failures": 0, "content_sha": "", "accepted": 0}

    def write_status(self, src, **kw):
        prev = self._prev_status(src["feed"])
        now = self.clock()
        row = {"feed": src["feed"], "status": "ok", "last_attempt": _ms(now), "last_success": prev["last_success"], "accepted": 0, "rejected": 0, "removed_items": 0, "last_error": "",
               "source": feedlib.safe_url(src["url"]), "format": src["format"], "imported_by": "feeds-worker", "updated": _ms(_bump(self._upd, src["feed"], now)), "next_run": feedlib.EPOCH, "mode": "auto",
               "version": int(prev.get("version") or 0), "consecutive_failures": int(prev.get("consecutive_failures") or 0), "content_sha": prev.get("content_sha") or ""}
        row.update(kw)
        self.ch.insert("siem.ioc_feed_status", [row])

    def write_next_run(self, src, rows, when):
        """Keep the console's "next run" current for a feed that is not due."""
        try:
            prev = self.ch.query("SELECT toString(next_run) AS n, status FROM siem.ioc_feed_status FINAL WHERE feed = {f:String}", {"f": src["feed"]})
            if prev and prev[0]["n"] == feedlib.ts(when) and prev[0]["status"] != "disabled":
                return
            last = self._prev_status(src["feed"])
            st = (prev[0]["status"] if prev else "ok")
            self.ch.insert("siem.ioc_feed_status", [{"feed": src["feed"], "status": st if st not in ("disabled", "removed") else "ok", "last_attempt": _ms(self.clock()), "last_success": last["last_success"],
                           "accepted": int(last.get("accepted") or 0), "rejected": 0, "removed_items": 0, "last_error": "", "source": feedlib.safe_url(src["url"]), "format": src["format"],
                           "imported_by": "feeds-worker", "updated": _ms(_bump(self._upd, src["feed"], self.clock())), "next_run": feedlib.ts(when), "mode": "auto", "version": int(last.get("version") or 0),
                           "consecutive_failures": int(last.get("consecutive_failures") or 0), "content_sha": last.get("content_sha") or ""}])
        except Exception as e:
            log.warning("could not record the next run of %s: %s", src["feed"], feedlib.safe_text(str(e))[:120])

    def write_status_idle(self, src, status):
        try:
            prev = self.ch.query("SELECT status FROM siem.ioc_feed_status FINAL WHERE feed = {f:String}", {"f": src["feed"]})
            if prev and prev[0]["status"] == status:
                return
            self.write_status(src, status=status, next_run=feedlib.EPOCH)
        except Exception as e:
            log.warning("could not record %s for %s: %s", status, src["feed"], feedlib.safe_text(str(e))[:120])

    def audit(self, feed, outcome, detail):
        try:
            self.ch.insert("siem.audit_log", [{"ts": _ms(self.clock()), "request_id": uuid.uuid4().hex, "user": "feeds-worker", "role": "system", "action": "ioc.feed.sync", "resource": feed[:300],
                                               "detail": feedlib.safe_text(detail)[:500], "ip": "", "outcome": outcome}])
        except Exception as e:
            log.warning("audit record not written for %s: %s", feed, feedlib.safe_text(str(e))[:120])

    # ------------------------------------------------------------ one feed
    def sync_one(self, src, rows, trigger):
        feed, t0 = src["feed"], self.clock()
        base = {"feed": feed, "started": _ms(t0), "trigger": trigger, "instance": self.instance}
        prev = self._prev_status(feed)
        imp = {"finished": _ms(t0), "status": "running", "accepted": 0, "rejected": 0, "withdrawn": 0, "bytes": 0, "etag": "", "last_modified": "", "content_sha": "", "version": int(prev.get("version") or 0), "message": "sync started by " + self.instance}
        try:
            self.ch.insert("siem.ioc_feed_imports", [dict(base, **imp)])
            self.write_status(src, status="running", last_error="", next_run=feedlib.EPOCH)
        except Exception as e:
            log.warning("could not record the running state of %s: %s", feed, feedlib.safe_text(str(e))[:120])
        mono0 = time.monotonic()
        try:
            res = self.import_feed(src, rows, prev)
        except Exception as e:                                        # nothing is trusted to be clean: record the crash and carry on with the next feed
            res = {"status": "failed", "message": "sync crashed: %s: %s" % (type(e).__name__, str(e)[:200])}
        res["message"] = feedlib.safe_text(res.get("message", ""))[:900]
        fin = self.clock()
        imp.update({k: res[k] for k in ("accepted", "rejected", "withdrawn", "bytes", "etag", "last_modified", "content_sha", "version") if k in res})
        imp.update(status=res["status"], message=res["message"], finished=_ms(fin))
        ok = res["status"] in OK_STATUS
        fails = 0 if ok else int(prev.get("consecutive_failures") or 0) + 1
        nxt = fin + datetime.timedelta(seconds=(interval_s(src) * spread(src, self.cfg.jitter)) if ok else self.backoff_s(fails, feed + _ms(fin)))
        try:
            self.ch.insert("siem.ioc_feed_imports", [dict(base, **imp)])
            self.write_status(src, status=res["status"], last_success=_ms(fin) if ok else prev["last_success"], accepted=res.get("accepted", int(prev.get("accepted") or 0) if res["status"] == "not_modified" else 0),
                              rejected=res.get("rejected", 0), removed_items=res.get("withdrawn", 0), last_error="" if ok and res["status"] != "partial" else res["message"][:300], next_run=feedlib.ts(nxt),
                              version=res.get("version", int(prev.get("version") or 0)), consecutive_failures=fails, content_sha=res.get("content_sha") or prev.get("content_sha") or "")
        except Exception as e:
            log.error("could not record the result of %s: %s", feed, feedlib.safe_text(str(e))[:150])
        self.audit(feed, res["status"], "%s (%s): %s" % (trigger, res["status"], res["message"]))
        log.info("%s -> %s in %.1fs: %s", feed, res["status"], time.monotonic() - mono0, res["message"][:200])
        res.update(feed=feed, trigger=trigger)
        return res

    def import_feed(self, src, rows, prev):
        """The download-validate-write sequence. Returns {status, message, ...}; raises nothing the caller cannot record."""
        feed = src["feed"]
        err = iocfetch.check_auth(src.get("auth_env"), src.get("auth_header"))
        err = err or iocfetch.check_url(src["url"], **self.url_rules)[0]
        if err:
            return {"status": "failed", "message": "the feed settings are not valid: " + err}
        headers = {}
        if src.get("auth_env"):
            tok = os.environ.get(src["auth_env"], "")
            if not tok:
                return {"status": "failed", "message": "the credential is not available: the environment variable %s is not set in the feeds-worker (add it to the secret siem-ti-feeds)" % src["auth_env"]}
            headers[src["auth_header"]] = ("Bearer " + tok) if src["auth_header"] == "Authorization" and not tok.lower().startswith(("bearer ", "basic ")) else tok
        renew = int(src["expire_days"]) > 0                            # a feed whose indicators expire must be rewritten every time (it renews them), so it is never skipped as unchanged
        cache_ok = not renew and not self.cfg.force
        if cache_ok and not self.has_indicators(feed):
            cache_ok = False        # a feed that was removed and added again keeps its old history (etag, content hash): those describe indicators that no longer exist, so download it in full
        last_ok = next((r for r in rows if r["status"] in ("ok", "partial", "not_modified") and r.get("etag")), None) if cache_ok else None
        fetcher = self.fetcher_factory(time.monotonic() + self.cfg.job_timeout_s)
        try:
            got = fetcher.get(src["url"], headers=headers, etag=last_ok["etag"] if last_ok else None, last_modified=(last_ok or {}).get("last_modified") or None)
        except feedlib.FetchError as e:
            return {"status": "failed", "message": str(e)}
        if got["status"] == "not_modified":
            return {"status": "not_modified", "message": "the feed has not changed since the last sync (HTTP 304)", "etag": last_ok["etag"], "last_modified": (last_ok or {}).get("last_modified", ""), "content_sha": prev.get("content_sha", "")}
        meta = {"bytes": got["bytes"], "etag": got.get("etag") or "", "last_modified": got.get("last_modified") or "", "content_sha": got["sha256"]}
        if cache_ok and got["sha256"] and got["sha256"] == prev.get("content_sha") and prev.get("last_success", "1970")[:4] != "1970":
            return dict(meta, status="not_modified", message="the downloaded content is identical to the last sync; nothing was written")
        items, errors0 = self.parse(src, got["text"])
        if errors0:
            return dict(meta, status="failed", message=errors0)
        if len(items) > iocfeed.LIMITS["feed_total"]:
            return dict(meta, status="failed", message="the feed lists %d indicators, over the %d limit per feed" % (len(items), iocfeed.LIMITS["feed_total"]))
        now = self.clock()
        for it in items:
            if isinstance(it, dict):
                if it.get("confidence") in (None, ""):
                    it["confidence"] = int(src["default_confidence"])
                if src.get("tags"):
                    cur = it.get("tags")
                    cur = [x for x in (cur if isinstance(cur, list) else (re.split(r"[;|]", cur) if isinstance(cur, str) and cur else [])) if isinstance(x, str)]
                    it["tags"] = (cur + [t for t in src["tags"] if t not in cur])[:iocfeed.LIMITS["tags"]]
        out, errs, dup = iocfeed.validate_indicators(items, now=now, force_type=src["ioc_type"] if src["ioc_type"] in iocfeed.TYPES else None)
        if renew:
            stamp = (now + datetime.timedelta(days=int(src["expire_days"]))).strftime("%Y-%m-%d %H:%M:%S")
            for r in out:
                if r["expires_ts"].startswith("1970"):
                    r["expires_ts"] = stamp
        if not out:
            return dict(meta, status="failed", rejected=len(errs), message="no valid indicators in the download (%d rejected%s)" % (len(errs), ("; first: %s: %s" % (errs[0]["at"], errs[0]["error"])) if errs else ""))
        if errs and len(errs) / float(len(items)) > self.cfg.max_reject_ratio:
            return dict(meta, status="failed", rejected=len(errs), message="%d of %d rows were rejected (over %d%%): the feed format may have changed, so nothing was changed. First: %s: %s" % (
                len(errs), len(items), int(self.cfg.max_reject_ratio * 100), errs[0]["at"], errs[0]["error"]))
        have = self.ch.query("SELECT ioc_type, value, confidence, tags, description, toString(feed_ts) AS feed_ts, feed FROM siem.ioc_feed FINAL WHERE feed = {f:String} AND removed = 0 LIMIT " + str(iocfeed.LIMITS["feed_total"] + 1), {"f": feed})
        keys = {(r["ioc_type"], r["value"]) for r in out}
        existing = {(r["ioc_type"], r["value"]) for r in have}
        gone = [r for r in have if (r["ioc_type"], r["value"]) not in keys] if int(src["replace_mode"]) else []
        if gone and len(have) >= self.cfg.min_withdraw_guard and len(gone) > self.cfg.max_withdraw_ratio * len(have):
            return dict(meta, status="failed", rejected=len(errs), message="this sync would withdraw %d of %d indicators (over %d%%): the download looks truncated, so nothing was changed" % (
                len(gone), len(have), int(self.cfg.max_withdraw_ratio * 100)))
        total = len(keys | ({k for k in existing} if not int(src["replace_mode"]) else set()))
        if total > iocfeed.LIMITS["feed_total"]:
            return dict(meta, status="failed", rejected=len(errs), message="the feed would hold %d indicators, over the %d limit per feed" % (total, iocfeed.LIMITS["feed_total"]))
        stamp_ts = feedlib.ts(now)
        for i in range(0, len(out), 5000):
            self.ch.insert("siem.ioc_feed", [dict(r, feed=feed, feed_ts=stamp_ts, removed=0) for r in out[i:i + 5000]])
        for i in range(0, len(gone), 5000):
            self.ch.insert("siem.ioc_feed", [{"ioc_type": r["ioc_type"], "value": r["value"], "feed": feed, "confidence": int(r["confidence"]), "tags": r.get("tags") or [], "description": r.get("description") or "",
                                             "feed_ts": r["feed_ts"], "removed": 1} for r in gone[i:i + 5000]])
        partial = bool(errs)
        msg = "%d indicators imported" % len(out) + (", %d rejected (first: %s: %s)" % (len(errs), errs[0]["at"], errs[0]["error"]) if errs else "") + (", %d duplicate(s) merged" % dup if dup else "") + (", %d withdrawn" % len(gone) if gone else "")
        return dict(meta, status="partial" if partial else "ok", accepted=len(out), rejected=len(errs), withdrawn=len(gone), version=int(prev.get("version") or 0) + 1, message=msg)

    def has_indicators(self, feed):
        """True when the feed currently holds at least one live indicator."""
        return bool(self.ch.query("SELECT value FROM siem.ioc_feed FINAL WHERE feed = {f:String} AND removed = 0 LIMIT 1", {"f": feed}))

    def parse(self, src, text):
        """(items, error). A parse failure is a failed sync, never a partial write."""
        fmt = src["format"]
        if fmt == "json":
            try:
                j = json.loads(text)
            except ValueError:
                return [], "the download is not valid JSON"
            lst = j if isinstance(j, list) else (j.get("indicators") if isinstance(j, dict) else None)
            if not isinstance(lst, list):
                return [], 'expected a JSON list of indicators, or an object with an "indicators" list'
            items = [({"type": iocfeed.detect_type(x), "value": x} if isinstance(x, str) else x) for x in lst]
            return items, ""
        items, errs = iocfeed.parse_upload(text, "csv" if fmt == "csv" else "text")
        return (items, "") if not errs else ([], errs[0]["error"])


def run_loop(sync, tick_s, stop=lambda: False, sleep=time.sleep):
    """The threat-feed loop, run in its OWN thread by the worker: a long vulnerability import (up to an hour) must not delay a 5-minute feed. Sleeps until the next feed is due, but never
    longer than tick_s (so a "sync now" request and a newly saved feed are still picked up within a pass) and never less than one second. A pass never raises."""
    while not stop():
        r = sync.tick()
        wait = tick_s
        nxt = r.get("next_run")
        if nxt:
            wait = min(tick_s, max(1.0, (nxt - sync.clock()).total_seconds()))
        sleep(wait)


def connect():
    from siemcommon.ch import CH
    from siemcommon.migrate import wait
    if not env("CH_FEEDS_PASSWORD", ""):
        return None
    ch = CH(user=env("CH_FEEDS_USER", "siem_feeds"), password=env("CH_FEEDS_PASSWORD"), database="default")
    wait(ch)
    return ch


def make(ch_factory=None):
    return IocSync(ch_factory or connect, Config())


if __name__ == "__main__":                       # manual troubleshooting: python3 /srv/feeds/iocsync.py [feed ...]  (one forced pass; same lease, same rows)
    names = set(sys.argv[1:])
    if connect() is None:
        print("no database credentials: set CH_FEEDS_PASSWORD")
        sys.exit(2)
    s = IocSync(connect, Config(enabled=True, force=bool(names), only=names or None), instance="manual-" + uuid.uuid4().hex[:6])
    r = s.tick()
    print("%s: %s" % (r["state"], r["detail"]))
    for x in r["ran"]:
        print("%-9s %-28s %s" % (x["status"].upper(), x["feed"], x.get("message", "")))
    sys.exit(1 if any(x.get("status") == "failed" for x in r["ran"]) else 0)
