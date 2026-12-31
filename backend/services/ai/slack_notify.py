"""Slack delivery of incident alerts (docs/slack-notifications.md) and of findings (README "Slack notifications for findings"; rules and layout in finding_notify.py).
While finding notifications are switched on in the console, incidents are posted by that path only, so one incident is never posted by both.

What it does: for every incident the correlation engine has ALERTED on (siem.incidents.alert_state = raised | updated, i.e. severity and confidence thresholds already met), it renders
one message (slack_format.py), stores it in the outbox (siem.slack_outbox) under a stable idempotency key, and posts it to the Slack incoming webhook that is configured in the
environment. The webhook IS the destination: a Slack incoming webhook is bound to one channel when it is created, so no channel or user can be addressed from here.

Guarantees (the finding path is tested in backend/tests/test_slack_findings.py):
  * One message per (incident, event): the key `<incident>:raised` / `<incident>:u<n>` is unique in the outbox, so re-running a tick, a restart or a retry never queues a second one.
  * A message is `sent` ONLY when Slack answers HTTP 200 with the body `ok`. Any other answer, a timeout or a network error keeps it pending with back-off (Retry-After honoured)
    until NOTIFY_SLACK_MAX_ATTEMPTS, then `dead` (visible, never silently dropped, re-queued with `requeue`). Nothing is lost in a Slack outage: the outbox is in ClickHouse.
  * At-least-once: if the process dies between Slack accepting a message and the outbox recording it, the message is posted again after its attempt lease expires, and that
    second copy says "possible duplicate". Slack incoming webhooks have no idempotency header, so this window cannot be closed from the sending side.
  * The webhook URL is read from the environment at send time, must be https on hooks.slack.com (or NOTIFY_SLACK_ALLOWED_HOSTS), is never logged, stored, or put in a message,
    and redirects are never followed.
  * It reads incidents and writes ONLY siem.slack_outbox. It never changes an incident, alert, host, account or firewall."""
import json
import re
import sys
import threading
import time
import uuid
from collections import namedtuple
from datetime import datetime, timedelta
from urllib.parse import quote, urlsplit

import requests

from siemcommon.config import env
from siemcommon.logutil import get_logger

import cfgrisk_ai_notify as cfgai_
import finding_notify as findings_
import incidents as inc
import owasp_notify as owasp_
import slack_format as fmt
from incident_enrich import Enricher

log = get_logger("slack-notify")
ALLOWED_TABLES = ("slack_outbox", "slack_finding_state")
DEFAULT_HOSTS = ("hooks.slack.com", "hooks.slack-gov.com")
Result = namedtuple("Result", "ok status detail retry_after")
WEBHOOK_PATH = re.compile(r"^/services/[A-Za-z0-9/_-]{10,200}$")
QUERY_SETTINGS = {"max_execution_time": 30, "max_result_rows": 100000, "result_overflow_mode": "break"}
LEASE_S = 180                    # an attempt that does not finish within this is treated as interrupted
SEND_GAP_S = 1.1                 # Slack allows about one webhook message per second
MAX_FINDINGS = 6000              # per request; the API sends host records in batches of 500. A silent cut would post old ones as new once their order changed, so a longer list is refused
ID_BATCH = 1000                  # ids per lookup: they travel in the query's address, which has a length limit


def _batches(values):
    return (values[i:i + ID_BATCH] for i in range(0, len(values), ID_BATCH))


class SlackConfig(object):
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def public(self):
        """Safe to show: never the webhook."""
        return {k: v for k, v in self.__dict__.items() if k not in ("webhook",)}


def _bounded(environ, name, default, lo, hi):
    try:
        v = int(environ.get(name, default))
    except (TypeError, ValueError):
        raise SystemExit("%s must be a whole number (got %r)" % (name, environ.get(name)))
    if not lo <= v <= hi:
        raise SystemExit("%s must be between %d and %d (got %d)" % (name, lo, hi, v))
    return v


def check_webhook(url, allowed_hosts=DEFAULT_HOSTS):
    """'' when the address may be used, else the reason. The text never contains the address or any part of its token."""
    try:
        u = urlsplit(url)
    except ValueError:
        return "the webhook URL is not a valid URL"
    if u.scheme != "https":
        return "the webhook URL must use https"
    if u.username or u.password or u.query or u.fragment:
        return "the webhook URL must not contain credentials, a query or a fragment"
    if (u.hostname or "").lower() not in allowed_hosts:
        return "the webhook host is not an allowed Slack host (%s); set NOTIFY_SLACK_ALLOWED_HOSTS only for a relay you control" % ", ".join(allowed_hosts)
    if u.port not in (None, 443):
        return "the webhook URL must use port 443"
    if not WEBHOOK_PATH.match(u.path or ""):
        return "the webhook path does not look like a Slack incoming webhook (/services/...)"
    return ""


def load_config(environ=None):
    """Bad numbers stop the service at start-up (like the other settings); a missing or unusable webhook never does: Slack is then simply off, with the reason shown."""
    e = environ if environ is not None else __import__("os").environ
    flag = str(e.get("NOTIFY_SLACK_ENABLED", "true")).strip().lower() not in ("0", "false", "no", "off")
    hosts = tuple(h.strip().lower() for h in str(e.get("NOTIFY_SLACK_ALLOWED_HOSTS", "")).split(",") if h.strip()) or DEFAULT_HOSTS
    webhook = str(e.get("NOTIFY_SLACK_WEBHOOK_URL", "")).strip()
    reason = ""
    if not flag:
        reason = "NOTIFY_SLACK_ENABLED is false"
    elif not webhook:
        reason = "NOTIFY_SLACK_WEBHOOK_URL is not set"
    else:
        reason = check_webhook(webhook, hosts)
    min_sev = str(e.get("NOTIFY_SLACK_MIN_SEVERITY", "high")).strip().lower()
    if min_sev not in inc.SEV:
        raise SystemExit("NOTIFY_SLACK_MIN_SEVERITY must be one of %s (got %r)" % (", ".join(inc.SEV), min_sev))
    tzname = str(e.get("NOTIFY_TIMEZONE", "UTC")).strip() or "UTC"
    tz, tz_note = None, ""
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(tzname)
    except Exception:
        tz_note = "time zone %r is unknown on this host; times are shown in UTC" % tzname
        tzname = "UTC"
    base = str(e.get("PUBLIC_BASE_URL", "")).strip().rstrip("/")
    bu = urlsplit(base) if base else None
    if base and (bu.scheme not in ("http", "https") or not bu.hostname or bu.username or bu.password):
        log.warning("PUBLIC_BASE_URL is not a plain http(s) address; no console link is added to Slack messages")
        base = ""
    return SlackConfig(
        enabled=not reason, reason=reason, webhook=webhook if not reason else "", min_severity=min_sev, interval_s=_bounded(e, "NOTIFY_SLACK_INTERVAL_SEC", 30, 5, 3600),
        max_age_min=_bounded(e, "NOTIFY_SLACK_MAX_AGE_MIN", 360, 5, 10080), max_attempts=_bounded(e, "NOTIFY_SLACK_MAX_ATTEMPTS", 12, 1, 100), max_per_hour=_bounded(e, "NOTIFY_SLACK_MAX_PER_HOUR", 30, 1, 1000),
        timeout_s=_bounded(e, "NOTIFY_SLACK_TIMEOUT_SEC", 10, 2, 60), emoji=str(e.get("NOTIFY_SLACK_EMOJI", "true")).strip().lower() not in ("0", "false", "no", "off"), include_synthetic=str(e.get("NOTIFY_SLACK_INCLUDE_SYNTHETIC", "false")).lower() in ("1", "true", "yes"),
        public_url=base, tz=tz, tz_name=tzname, tz_note=tz_note, allowed_hosts=hosts,
        channel=str(e.get("NOTIFY_SLACK_CHANNEL", "#team-secops")).strip()[:80] or "#team-secops")     # shown in the console and the test message; the webhook decides where messages go


# ------------------------------------------------------------------ sending
def post(webhook, body, timeout_s, session=None):
    """One POST. ok only for HTTP 200 and the body `ok`. Never follows a redirect; the error text never contains the webhook."""
    s = session or requests
    try:
        r = s.post(webhook, data=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "kavach-notify/1"}, timeout=timeout_s, allow_redirects=False)
    except requests.exceptions.Timeout:
        return Result(False, 0, "timed out after %ds" % timeout_s, 0)
    except requests.exceptions.RequestException as ex:
        return Result(False, 0, "network error: %s" % type(ex).__name__, 0)
    text = (r.text or "")[:120].strip()
    ra = 0
    try:
        ra = int(float(r.headers.get("Retry-After", 0)))
    except (TypeError, ValueError):
        pass
    if r.status_code == 200 and text == "ok":
        return Result(True, 200, "accepted by Slack", 0)
    why = {429: "rate limited by Slack", 404: "Slack no longer knows this webhook (revoked or channel removed)", 403: "Slack refused the webhook", 400: "Slack rejected the message", 410: "the Slack channel is archived or the webhook was removed"}.get(r.status_code, "unexpected answer")
    return Result(False, r.status_code, "HTTP %d: %s%s" % (r.status_code, why, (" (%s)" % re.sub(r"[^A-Za-z0-9_ .-]", "", text)[:60]) if text and text != "ok" else ""), max(0, min(3600, ra)))


def backoff_s(attempts):
    return min(3600, 30 * (2 ** max(0, attempts - 1)))


def _now():
    return datetime.utcnow()


class SlackNotifier(object):
    def __init__(self, cfg, ch, engine_cfg=None, lease_factory=None, sender=None, sleep=None, clock=None):
        self.cfg, self.ch, self.ecfg = cfg, ch, engine_cfg
        self.lease_factory, self.lease = lease_factory, None
        self.sender = sender or (lambda body: post(cfg.webhook, body, cfg.timeout_s))
        self.sleep = sleep or time.sleep
        self.clock = clock or _now
        self.stop = threading.Event()
        self.findings_lock = threading.Lock()          # two API replicas send the same list: it is evaluated one at a time
        self.last_evaluation = None
        self.last_owasp = None
        self.last_cfgai = None
        self.stats = {"ticks": 0, "enqueued": 0, "sent": 0, "failed_attempts": 0, "dead": 0, "cancelled": 0, "last_error": "", "last_sent": 0, "last_tick": 0, "rate_limited": False, "pending": 0, "dead_total": 0}

    # ---- the only write path
    def _insert(self, rows):
        if rows:
            self.ch.insert("slack_outbox", rows)

    def _q(self, sql, params=None):
        return self.ch.query(sql, params, settings=QUERY_SETTINGS)

    def _row(self, old, **ch):
        """A new version of an outbox row. updated_ts must strictly increase, or ReplacingMergeTree may keep the older state."""
        now = self.clock()
        now = now.replace(microsecond=now.microsecond // 1000 * 1000)       # the column keeps milliseconds: compare at that resolution or two writes in one millisecond tie
        prev = inc.parse_ts(old["updated_ts"]) if old.get("updated_ts") else None
        if prev and now <= prev:
            now = prev + timedelta(milliseconds=1)
        r = {k: old.get(k) for k in ("dedupe_key", "incident_id", "kind", "severity", "status", "attempts", "next_attempt_ts", "last_error", "http_status", "payload", "created_ts", "sent_ts")}
        r.update(ch)
        r["updated_ts"] = inc.fmt_ts(now)
        for k in ("next_attempt_ts", "created_ts", "sent_ts"):
            if isinstance(r.get(k), datetime):
                r[k] = inc.fmt_ts(r[k])
        return r

    # ---- findings (settings come from the console; README "Slack notifications for findings")
    def finding_settings(self):
        """-> the settings in force, or None when they cannot be read (migration 025 not applied): the earlier incident alerts then carry on unchanged"""
        try:
            rows = self._q("SELECT data FROM siem.slack_settings ORDER BY ts DESC LIMIT 1")
        except Exception as ex:
            log.debug("finding settings not readable: %s", str(ex)[:120])
            return None
        try:
            return findings_.clean_settings(json.loads(rows[0]["data"]) if rows else {})
        except ValueError:
            return findings_.clean_settings({})

    def _finding_states(self, ids):
        rows = [r for part in _batches(ids) for r in self._q("SELECT finding_id, epoch, category, severity, outcome, notify_count, snapshot, toUnixTimestamp64Milli(first_seen_ts) AS first_ms, toUnixTimestamp64Milli(last_notified_ts) AS notified_ms "
                                                             "FROM siem.slack_finding_state FINAL WHERE finding_id IN {ids:Array(String)}", {"ids": part})]
        out = {}
        for r in rows:
            try:
                snap = json.loads(r["snapshot"] or "{}")
            except ValueError:
                snap = {}
            out[r["finding_id"]] = {"epoch": r["epoch"], "outcome": r["outcome"], "notify_count": int(r["notify_count"]), "snapshot": snap, "first_seen_s": int(r["first_ms"]) / 1000.0, "last_notified_s": int(r["notified_ms"]) / 1000.0}
        return out

    def _legacy_sent(self, incident_ids):
        """incidents the earlier incident alerts already posted or queued: not posted again as new findings"""
        return {r["incident_id"] for part in _batches(incident_ids)
                for r in self._q("SELECT DISTINCT incident_id FROM siem.slack_outbox FINAL WHERE incident_id IN {ids:Array(String)} AND kind IN ('raised', 'updated') AND status != 'cancelled'", {"ids": part})}

    def process_findings(self, items, readable_categories, announce=None):
        """Decides which findings need a message, queues them, and records what was seen. Idempotent: the same list a second time queues nothing.
        -> a summary. Raises when the state cannot be read or written (nothing is then assumed to be new)."""
        with self.findings_lock:
            settings = self.finding_settings()
            now = self.clock()
            if settings is None:
                result = {"ok": False, "error": "the notification settings cannot be read: apply migration 025 and its grants"}
            elif not settings["enabled"]:
                result = {"ok": True, "enabled": False, "note": "finding notifications are switched off"}
            elif not self.cfg.enabled:
                result = {"ok": False, "enabled": True, "error": "Slack is not set up: %s. Nothing was recorded, so findings are not lost." % self.cfg.reason}
            else:
                items = [f for f in items if isinstance(f, dict) and f.get("id")]
                if any(not f.get("asset_id") for f in items):          # an API from before one message per host: its combined findings are neither posted nor recorded
                    result = {"ok": False, "enabled": True, "error": "the API sends combined findings, not one record per host: deploy the new API image. Nothing was recorded or posted"}
                    result["at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
                    self.last_evaluation = result
                    return result
                if len(items) > MAX_FINDINGS:
                    raise ValueError("more than %d records in one request" % MAX_FINDINGS)
                ids = [str(f["id"]) for f in items] + [findings_.CATEGORY_MARK + c for c in findings_.CATEGORIES]
                states = self._finding_states(ids)
                now_s = (now - datetime(1970, 1, 1)).total_seconds()
                posted = self._legacy_sent([str(f["incident_id"]) for f in items if f.get("incident_id") and str(f["id"]) not in states])
                for f in items:
                    if f.get("incident_id") in posted and str(f["id"]) not in states:
                        states[str(f["id"])] = {"epoch": settings["epoch"], "outcome": "notified", "notify_count": 1, "snapshot": findings_.snapshot(f), "first_seen_s": now_s, "last_notified_s": now_s}
                announce = findings_.clean_announce(announce)
                messages, rows, summary = findings_.decide(items, states, settings, readable_categories, now_s, announce)
                if announce and announce["dry_run"]:              # a preview: nothing is queued and nothing is recorded, so it can be repeated freely
                    result = dict(summary, ok=True, enabled=True, queued=0, dry_run=True, would_announce=len(messages),
                                  preview=[{"title": str((m["finding"] or {}).get("title") or "")[:160], "host": str(((m["finding"] or {}).get("host") or {}).get("name") or "")[:80], "severity": (m["finding"] or {}).get("severity"),
                                            "category": (m["finding"] or {}).get("category")} for m in messages[:25]])
                    result["at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
                    return result
                made = self._queue_findings(messages, now)
                ms = lambda s: inc.fmt_ts(datetime(1970, 1, 1) + timedelta(seconds=float(s or 0)))
                stamp = now
                self._insert_state([{"finding_id": r["finding_id"], "epoch": r["epoch"], "category": r["category"], "severity": r["severity"], "outcome": r["outcome"], "notify_count": r["notify_count"],
                                     "snapshot": json.dumps(r["snapshot"], separators=(",", ":")), "first_seen_ts": ms(r["first_seen_s"]), "last_notified_ts": ms(r["last_notified_s"]), "updated_ts": inc.fmt_ts(stamp)} for r in rows])
                result = dict(summary, ok=True, enabled=True, queued=made)
                self.stats["enqueued"] += made
            result["at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            self.last_evaluation = result
            return result

    def _insert_state(self, rows):
        if rows:
            self.ch.insert("slack_finding_state", rows)

    def _save_states(self, rows, now):
        ms = lambda s: inc.fmt_ts(datetime(1970, 1, 1) + timedelta(seconds=float(s or 0)))
        self._insert_state([{"finding_id": r["finding_id"], "epoch": r["epoch"], "category": r["category"], "severity": r["severity"], "outcome": r["outcome"], "notify_count": r["notify_count"],
                             "snapshot": json.dumps(r["snapshot"], separators=(",", ":")), "first_seen_ts": ms(r["first_seen_s"]), "last_notified_ts": ms(r["last_notified_s"]), "updated_ts": inc.fmt_ts(now)} for r in rows])

    # ---- OWASP Top 10:2025 findings: their own switch, severities and statuses; the same queue, sender and state table
    def process_owasp(self, items, readable_sources):
        """-> a summary with `need_detail`. Idempotent. Raises when the state cannot be read or written (nothing is then assumed to be new)."""
        with self.findings_lock:
            settings = self.finding_settings()
            now = self.clock()
            if settings is None:
                result = {"ok": False, "error": "the notification settings cannot be read: apply migration 025 and its grants"}
            elif not settings["owasp"]["enabled"]:
                result = {"ok": True, "enabled": False, "note": "OWASP alerts are switched off"}
            elif not self.cfg.enabled:
                result = {"ok": False, "enabled": True, "error": "Slack is not set up: %s. Nothing was recorded, so findings are not lost." % self.cfg.reason}
            else:
                if len(items) > MAX_FINDINGS:
                    raise ValueError("more than %d records in one request" % MAX_FINDINGS)
                items = [f for f in items if isinstance(f, dict) and f.get("id")]
                states = self._finding_states([owasp_.STATE_PREFIX + str(f["id"]) for f in items] + [owasp_.MARK + s for s in owasp_.SOURCES])
                now_s = (now - datetime(1970, 1, 1)).total_seconds()
                messages, rows, summary, need = owasp_.decide(items, states, settings["owasp"], settings["cooldown_hours"], readable_sources, now_s)
                made = self._queue_owasp(messages, now)
                self._save_states(rows, now)
                result = dict(summary, ok=True, enabled=True, queued=made, need_detail=need)
                self.stats["enqueued"] += made
            result["at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            # a call that only supplies detail adds to the check before it, so the console shows one whole check
            if readable_sources or not (self.last_owasp and result.get("ok")):
                self.last_owasp = {k: v for k, v in result.items() if k != "need_detail"}
            else:
                for k in ("queued", "new", "updates"):
                    self.last_owasp[k] = self.last_owasp.get(k, 0) + result.get(k, 0)
            return result

    def _queue_owasp(self, messages, now):
        if not messages:
            return 0
        have = {x["dedupe_key"] for part in _batches([m["key"] for m in messages]) for x in self._q("SELECT dedupe_key FROM siem.slack_outbox FINAL WHERE dedupe_key IN {k:Array(String)}", {"k": part})}
        out = []
        for m in messages:
            if m["key"] in have:
                continue
            f = m["finding"]
            try:
                body = owasp_.render(f, m["kind"], m["changes"], public_url=self.cfg.public_url, tz=self.cfg.tz, emoji=getattr(self.cfg, "emoji", True), now=now, parse=inc.parse_ts)
            except Exception as ex:
                log.warning("rendering OWASP finding %s failed: %s", str(f.get("id"))[:60], str(ex)[:160])
                plain = "[%s] %s: %s (finding %s)" % (str(f.get("severity")).upper(), fmt.esc(f.get("category"), 12), fmt.esc(f.get("title"), 160), fmt.esc(f.get("id"), 40))
                body = {"text": plain, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": plain + "\nThe full layout could not be built; open KAVACH for the details. Nothing was changed automatically."}}]}
            out.append(self._new_row(m["key"], str(f["id"]), "owasp" if m["kind"] == "new" else "owasp_update", str(f.get("severity")), body, now))
        self._insert(out)
        return len(out)

    # ---- Server Configuration Risk findings with their AI-generated suggestion: their own switch and threshold; the same queue, sender and outbox (the key is finding id + evidence version)
    def process_cfgrisk_ai(self, items):
        """-> a summary. Idempotent: a record already in the outbox is not queued again. Raises when the outbox cannot be read or written."""
        with self.findings_lock:
            settings = self.finding_settings()
            now = self.clock()
            if settings is None:
                result = {"ok": False, "error": "the notification settings cannot be read: apply migration 025 and its grants"}
            elif not settings["ai_suggestions"]["enabled"]:
                result = {"ok": True, "enabled": False, "note": "AI suggestion alerts are switched off"}
            elif not self.cfg.enabled:
                result = {"ok": False, "enabled": True, "error": "Slack is not set up: %s" % self.cfg.reason}
            else:
                if len(items) > cfgai_.MAX_RECORDS:
                    raise ValueError("more than %d records in one request" % cfgai_.MAX_RECORDS)
                wanted = cfgai_.decide(items, settings["ai_suggestions"])
                made = self._queue_cfgai(wanted, now)
                result = {"ok": True, "enabled": True, "received": len(items), "eligible": len(wanted), "queued": made, "already_sent": len(wanted) - made}
                self.stats["enqueued"] += made
            result["at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            self.last_cfgai = result
            return result

    def _queue_cfgai(self, wanted, now):
        if not wanted:
            return 0
        keys = [w["key"] for w in wanted]
        have = {x["dedupe_key"] for part in _batches(keys) for x in self._q("SELECT dedupe_key FROM siem.slack_outbox FINAL WHERE dedupe_key IN {k:Array(String)}", {"k": part})}
        out = []
        for w in wanted:
            if w["key"] in have:
                continue
            r = w["record"]
            # an earlier suggestion for the same finding (another evidence version) makes this one a replacement
            replaces = bool(self._q("SELECT dedupe_key FROM siem.slack_outbox FINAL WHERE incident_id = {i:String} AND kind = 'cfgrisk_ai' LIMIT 1", {"i": r["id"]}))
            try:
                body = cfgai_.render(r, replaces, public_url=self.cfg.public_url, tz=self.cfg.tz, emoji=getattr(self.cfg, "emoji", True), now=now)
            except Exception as ex:
                log.warning("rendering AI suggestion alert %s failed: %s", str(r.get("id"))[:40], str(ex)[:160])
                plain = "[%s] Server configuration risk: %s (finding %s). The AI suggestion could not be laid out; open KAVACH for it." % (str(r.get("severity")).upper(), fmt.esc(r.get("title"), 160), fmt.esc(r.get("id"), 40))
                body = {"text": plain, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": plain}}]}
            out.append(self._new_row(w["key"], str(r["id"]), "cfgrisk_ai", str(r.get("severity")), body, now))
        self._insert(out)
        return len(out)

    def _queue_findings(self, messages, now):
        if not messages:
            return 0
        have = {x["dedupe_key"] for part in _batches([m["key"] for m in messages]) for x in self._q("SELECT dedupe_key FROM siem.slack_outbox FINAL WHERE dedupe_key IN {k:Array(String)}", {"k": part})}
        out = []
        for m in messages:
            if m["key"] in have:
                continue                    # queued by an earlier pass whose state write failed: never twice
            f = m["finding"]
            try:
                body = findings_.render(f, m["kind"], m["changes"], public_url=self.cfg.public_url, tz=self.cfg.tz, emoji=getattr(self.cfg, "emoji", True), now=now, parse=inc.parse_ts)
            except Exception as ex:         # a finding that cannot be laid out is still announced, plainly
                log.warning("rendering finding %s failed: %s", str(f.get("id"))[:60], str(ex)[:160])
                plain = "[%s] %s: %s (finding %s)" % (str(f.get("severity")).upper(), fmt.esc((f.get("host") or {}).get("name") if isinstance(f.get("host"), dict) else "Unknown", 80), fmt.esc(f.get("title"), 160), fmt.esc(f.get("finding_id"), 60))
                body = {"text": plain, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": plain + "\nThe full layout could not be built; open KAVACH for the details. Nothing was changed automatically."}}]}
            ref = str(f["id"]) + ("|" + str(f["incident_id"]) if f.get("incident_id") else "")      # finding|asset[|incident]: read again before sending
            out.append(self._new_row(m["key"], ref, "finding" if m["kind"] == "new" else "finding_update", str(f.get("severity")), body, now))
        self._insert(out)
        return len(out)

    @staticmethod
    def _new_row(key, ref, kind, severity, body, now):
        return {"dedupe_key": key, "incident_id": ref, "kind": kind, "severity": severity, "status": "pending", "attempts": 0, "next_attempt_ts": inc.fmt_ts(now), "last_error": "",
                "http_status": 0, "payload": json.dumps(body, separators=(",", ":")), "created_ts": inc.fmt_ts(now), "sent_ts": "1970-01-01 00:00:00.000", "updated_ts": inc.fmt_ts(now)}

    def send_test(self):
        """A labelled test message, sent now (not waiting for the loop). -> {ok, detail, key}. Recorded in the outbox like every delivery."""
        if not self.cfg.enabled:
            return {"ok": False, "detail": "Slack is not set up: %s" % self.cfg.reason}
        now = self.clock()
        key = "TEST-%s:test" % uuid.uuid4().hex[:8]
        body = findings_.render(findings_.test_finding(self.cfg.channel), "new", [], public_url=self.cfg.public_url, tz=self.cfg.tz, emoji=getattr(self.cfg, "emoji", True), now=now, parse=inc.parse_ts, demo=True)
        row = self._new_row(key, key.split(":")[0], "test", "low", body, now)
        claimed = dict(row, status="sending", attempts=1, next_attempt_ts=inc.fmt_ts(now + timedelta(seconds=LEASE_S)))
        res = self.sender(body)
        done = self._row(claimed, status="sent" if res.ok else "failed",       # a failed test is not a stuck alert: never retried
                          last_error="" if res.ok else res.detail[:300], http_status=200 if res.ok else res.status, sent_ts=self.clock() if res.ok else "1970-01-01 00:00:00.000")
        recorded = True
        try:
            self._insert([done])
        except Exception as ex:
            recorded = False
            log.warning("the test delivery could not be recorded: %s", str(ex)[:160])
        return {"ok": res.ok, "detail": res.detail, "http_status": res.status, "key": key, "recorded": recorded}

    # ---- queueing
    def enqueue_new(self):
        """Queue a message for each alerted incident that has none yet. Idempotent: the key decides, so calling it twice queues once."""
        c = self.cfg
        rows = self._q("SELECT incident_id, created_ts, updated_ts, first_ts, last_ts, title, severity, risk_score, confidence, confidence_score, stage, alert_count, detail, evidence_hash, "
                       "alert_state, alert_ts, alert_updates, synthetic FROM siem.incidents FINAL WHERE merged_into = '' AND alert_state != 'none' "
                       "AND alert_ts >= now64(3) - INTERVAL {m:UInt32} MINUTE ORDER BY alert_ts LIMIT 200", {"m": c.max_age_min})
        rows = [r for r in rows if inc.sev_index(r["severity"]) >= inc.sev_index(c.min_severity) and (c.include_synthetic or not int(r.get("synthetic") or 0))]
        if not rows:
            return 0
        have = {x["dedupe_key"] for x in self._q("SELECT dedupe_key FROM siem.slack_outbox FINAL WHERE incident_id IN {ids:Array(String)}", {"ids": [r["incident_id"] for r in rows]})}
        made = 0
        out = []
        for r in rows:
            iid = r["incident_id"]
            if iid + ":raised" not in have:
                key, kind = iid + ":raised", "raised"
            elif r["alert_state"] == "updated" and int(r.get("alert_updates") or 0) >= 1 and "%s:u%d" % (iid, int(r["alert_updates"])) not in have:
                key, kind = "%s:u%d" % (iid, int(r["alert_updates"])), "updated"
            else:
                continue
            try:
                body = fmt.render(self.build_view(r, kind))
            except Exception as ex:           # a message that cannot be rendered must not strand the alert: queue a plain one that says so
                log.warning("rendering incident %s failed: %s", iid, str(ex)[:160])
                body = {"text": "[%s] %s (incident %s)" % (str(r["severity"]).upper(), fmt.esc(r["title"], 180), fmt.esc(iid, 40)),
                        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "*SIEM/XDR ALERT* (compact form: the full layout could not be built)\n*Severity:* %s\n*Incident ID:* %s\n*Title:* %s\n"
                                                                                       "Details are in KAVACH. Nothing was changed automatically." % (fmt.esc(r["severity"], 12).upper(), fmt.code(iid, 64), fmt.esc(r["title"], 200))}}]}
            now = self.clock()
            out.append({"dedupe_key": key, "incident_id": iid, "kind": kind, "severity": r["severity"], "status": "pending", "attempts": 0, "next_attempt_ts": inc.fmt_ts(now), "last_error": "",
                        "http_status": 0, "payload": json.dumps(body, separators=(",", ":")), "created_ts": inc.fmt_ts(now), "sent_ts": "1970-01-01 00:00:00.000", "updated_ts": inc.fmt_ts(now)})
            made += 1
        self._insert(out)
        self.stats["enqueued"] += made
        return made

    def enqueue_test(self):
        """A clearly labelled test message through the same outbox and sender. Used by `slack_notify.py test`; never by the engine."""
        now = self.clock()
        t = {"incident_id": "TEST-" + uuid.uuid4().hex[:8], "title": "Slack delivery test (not a real incident)", "severity": "low", "risk_score": 1, "confidence": "low", "confidence_score": 5, "stage": "",
             "alert_count": 0, "first_ts": now, "last_ts": now, "updated_ts": now, "detail": {"entities": {}, "categories": [], "tactics": [], "rules": [], "detections": [], "severity_reasons": ["this is a test message"],
                                                                                                 "confidence_reasons": ["this is a test message"], "guidance": {}}}
        v = {"incident": t, "kind": "test", "status": {}, "analysis": None, "members": [], "timeline": [], "link": "", "tz": self.cfg.tz, "emoji": getattr(self.cfg, "emoji", True), "ai_state": "unconfigured", "gap_min": 30, "synthetic": False,
             "generated_ts": now, "parse": inc.parse_ts}
        key = t["incident_id"] + ":test"
        self._insert([{"dedupe_key": key, "incident_id": t["incident_id"], "kind": "test", "severity": "low", "status": "pending", "attempts": 0, "next_attempt_ts": inc.fmt_ts(now), "last_error": "",
                       "http_status": 0, "payload": json.dumps(fmt.render(v), separators=(",", ":")), "created_ts": inc.fmt_ts(now), "sent_ts": "1970-01-01 00:00:00.000", "updated_ts": inc.fmt_ts(now)}])
        return key

    # ---- what goes into a message
    def build_view(self, r, kind):
        iid = r["incident_id"]
        members = self._q("SELECT alert_id, ts, rule_id, level, source, categories, asset_id, hostname, user, src_ip, dst_ip, process, description, mitre_ids, event_ids FROM siem.incident_members FINAL "
                          "WHERE incident_id = {i:String} ORDER BY ts LIMIT 400", {"i": iid})
        det = json.loads(r["detail"]) if isinstance(r["detail"], str) else (r["detail"] or {})
        incident = dict(r, detail=det, first_ts=inc.parse_ts(r["first_ts"]), last_ts=inc.parse_ts(r["last_ts"]), updated_ts=inc.parse_ts(r["updated_ts"]))
        act = self._q("SELECT user, ts, action, new_status FROM siem.incident_actions WHERE incident_id = {i:String} AND new_status != '' ORDER BY ts DESC LIMIT 1", {"i": iid})
        status = {"status": act[0]["new_status"], "by": act[0]["user"], "ts": inc.parse_ts(act[0]["ts"]), "action": act[0]["action"]} if act else {"status": "new"}
        own = self._q("SELECT argMaxIf(JSONExtractString(data, 'assignee'), ts, action = 'assign') AS assignee, argMaxIf(JSONExtractString(data, 'due_ts'), ts, action = 'set_due') AS due_raw, "
                      "argMaxIf(user, ts, action = 'assign') AS assigned_by FROM siem.incident_actions WHERE incident_id = {i:String} AND action IN ('assign', 'set_due')", {"i": iid})
        if own and (own[0].get("assignee") or own[0].get("due_raw")):
            status["assignee"], status["assigned_by"] = own[0].get("assignee") or "", own[0].get("assigned_by") or ""
            raw = own[0].get("due_raw") or ""
            try:
                status["due_ts"] = inc.parse_ts(raw) if raw else None
            except ValueError:
                status["due_ts"] = None
            status["overdue"] = bool(status["due_ts"] and status["status"] in ("new", "investigating", "escalated") and status["due_ts"] < self.clock())
        an = self._q("SELECT analysis_ts, status, model, evidence_hash, result FROM siem.incident_analyses WHERE incident_id = {i:String} ORDER BY analysis_ts DESC LIMIT 1", {"i": iid})
        analysis, ai_state = None, self._ai_state(r)
        if an:
            a = an[0]
            ai_state = a["status"]
            if a["status"] == "ok" and a["result"]:
                try:
                    res = json.loads(a["result"])
                    claims = [{"text": c.get("text", ""), "kind": c.get("kind", "hypothesis")} for c in res.get("claims", []) if isinstance(c, dict)]
                    analysis = {"ok": True, "model": a["model"], "ts": inc.parse_ts(a["analysis_ts"]), "summary": res.get("summary", ""), "claims": claims, "stale": a["evidence_hash"] != r.get("evidence_hash"),
                                "hypotheses": [c["text"] for c in claims if c["kind"] == "hypothesis"], "investigate": (res.get("next_steps") or {}).get("investigate", [])}
                except ValueError:
                    ai_state = "invalid"
        try:
            enrich = Enricher(self._q, lambda v: json.loads(v) if isinstance(v, str) and v else (v if isinstance(v, dict) else {}), self.clock).run(incident, members)
        except Exception as ex:                  # enrichment is additive: a failure leaves the message as it was, with the gap stated
            log.warning("incident enrichment failed for %s: %s", iid, str(ex)[:200])
            enrich = None
        link = ("%s/#/incident?id=%s" % (self.cfg.public_url, quote(iid, safe=""))) if self.cfg.public_url else ""
        return {"incident": incident, "kind": kind, "status": status, "analysis": analysis, "members": members, "enrich": enrich, "timeline": det.get("timeline") or [], "link": link, "tz": self.cfg.tz,
                "ai_state": ai_state, "emoji": getattr(self.cfg, "emoji", True), "gap_min": getattr(self.ecfg, "incident_gap_min", 30), "synthetic": bool(int(r.get("synthetic") or 0)), "generated_ts": self.clock(), "parse": inc.parse_ts}

    def _ai_state(self, r):
        e = self.ecfg
        if e is None or not getattr(e, "enabled", False):
            return "unconfigured"
        if inc.sev_index(r["severity"]) < inc.sev_index(getattr(e, "incident_analysis_min_severity", "medium")):
            return "skipped"
        return "pending"

    # ---- sending
    def _still_wanted(self, row):
        if row["kind"] in ("owasp", "owasp_update", "cfgrisk_ai"):
            return True, ""                  # it states the status it had when queued; a status change is its own message when that status is selected
        if row["kind"] == "test":
            return True, ""
        if row["kind"] in ("finding", "finding_update"):
            parts = str(row["incident_id"]).split("|")           # finding id | asset id [| incident id]
            try:
                act = self._q("SELECT argMax(new_status, ts) AS s FROM siem.recommendation_actions WHERE rec_id = {i:String} AND new_status != ''", {"i": parts[0]})
            except Exception as ex:          # the decision history is optional (migration 024): without it nothing can have been resolved there
                log.debug("finding status not readable: %s", str(ex)[:120])
                act = []
            s = (act[0]["s"] if act else "") or ""
            if s in ("dismissed", "resolved"):
                return False, "the finding was %s by an analyst before this message was sent" % s
            if len(parts) < 3:
                return True, ""
            row = dict(row, incident_id=parts[2])                # an incident can also be closed on the incident page
        act = self._q("SELECT argMax(new_status, ts) AS s FROM siem.incident_actions WHERE incident_id = {i:String} AND new_status != ''", {"i": row["incident_id"]})
        s = (act[0]["s"] if act else "") or ""
        if s in ("dismissed", "resolved"):
            return False, "the incident was %s by an analyst before this message was sent" % s
        return True, ""

    def send_due(self, per_hour=None):
        c = self.cfg
        limit = per_hour or c.max_per_hour
        sent_last_hour = int(self._q("SELECT count() AS n FROM siem.slack_outbox FINAL WHERE status = 'sent' AND sent_ts >= now64(3) - INTERVAL 1 HOUR")[0]["n"])
        due = self._q("SELECT dedupe_key, incident_id, kind, severity, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.slack_outbox FINAL "
                      "WHERE status IN ('pending', 'sending') AND next_attempt_ts <= now64(3) ORDER BY indexOf(['low','medium','high','critical'], severity) DESC, created_ts LIMIT 25")      # the most severe first
        self.stats["rate_limited"] = False
        for row in due:
            if self.stop.is_set():
                break
            if sent_last_hour >= limit and row["kind"] != "test":
                self.stats["rate_limited"] = True            # the rest stays queued, it is not dropped
                break
            wanted, why = self._still_wanted(row)
            if not wanted:
                self._insert([self._row(row, status="cancelled", last_error=why)])
                self.stats["cancelled"] += 1
                continue
            interrupted = row["status"] == "sending"          # an earlier attempt never recorded its outcome: Slack may already have the message
            attempts = int(row["attempts"] or 0) + 1
            claimed = self._row(row, status="sending", attempts=attempts, next_attempt_ts=self.clock() + timedelta(seconds=LEASE_S))
            self._insert([claimed])                           # recorded BEFORE the post, so a crash is visible and retried
            body = json.loads(row["payload"])
            if interrupted:
                body = tag_redelivery(body)
            res = self.sender(body)
            if res.ok:
                self._insert([self._row(claimed, status="sent", last_error="", http_status=200, sent_ts=self.clock())])
                self.stats["sent"] += 1
                self.stats["last_sent"] = int(time.time())
                sent_last_hour += 1
                self.sleep(SEND_GAP_S)
                continue
            self.stats["failed_attempts"] += 1
            self.stats["last_error"] = res.detail[:200]
            if attempts >= c.max_attempts:
                self._insert([self._row(claimed, status="dead", last_error=res.detail[:300], http_status=res.status)])
                self.stats["dead"] += 1
                log.error("Slack delivery for %s gave up after %d attempts (%s); it stays in siem.slack_outbox as dead: re-queue with `python slack_notify.py requeue`", row["incident_id"], attempts, res.detail[:120])
            else:
                wait = max(backoff_s(attempts), res.retry_after)
                self._insert([self._row(claimed, status="pending", last_error=res.detail[:300], http_status=res.status, next_attempt_ts=self.clock() + timedelta(seconds=wait))])
                log.warning("Slack delivery for %s failed (%s); retry in %ds (attempt %d of %d)", row["incident_id"], res.detail[:100], wait, attempts, c.max_attempts)
            if res.status == 429 or res.status == 0:
                break                                          # the channel is limited or unreachable: do not hammer it with the rest of the queue

    def requeue_dead(self):
        """Operator action: give every dead message a fresh set of attempts. Returns how many."""
        rows = self._q("SELECT dedupe_key, incident_id, kind, severity, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.slack_outbox FINAL WHERE status = 'dead' AND kind != 'test'")
        self._insert([self._row(r, status="pending", attempts=0, next_attempt_ts=self.clock(), last_error="re-queued by an operator") for r in rows])
        return len(rows)

    def counts(self):
        rows = self._q("SELECT status, count() AS n FROM siem.slack_outbox FINAL GROUP BY status")
        m = {r["status"]: int(r["n"]) for r in rows}
        self.stats["pending"] = m.get("pending", 0) + m.get("sending", 0)
        self.stats["dead_total"] = m.get("dead", 0)
        return m

    # ---- loop
    def tick(self):
        if not self.cfg.enabled:
            return
        if self.lease_factory:
            if self.lease is None:
                self.lease = self.lease_factory("slack-notify", LEASE_S)
            if not self.lease.acquire():
                return                                          # another replica is the sender
        settings = self.finding_settings()
        findings_on = bool(settings and settings["enabled"])
        if not findings_on:
            self.enqueue_new()                                  # the earlier incident alerts; with findings on, incidents come through the findings path only
        owasp_on = bool(settings and settings["owasp"]["enabled"])
        self.send_due(settings["max_per_hour"] if findings_on or owasp_on else None)
        self.counts()
        self.stats["ticks"] += 1
        self.stats["last_tick"] = int(time.time())

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as ex:
                self.stats["last_error"] = str(ex)[:200]
                log.warning("slack tick failed: %s", str(ex)[:200])
            self.stop.wait(self.cfg.interval_s)
        if self.lease:
            self.lease.release()

    def public_stats(self):
        return dict(self.stats, configured=bool(self.cfg.enabled), reason=self.cfg.reason or None, min_severity=self.cfg.min_severity, timezone=self.cfg.tz_name, console_link=bool(self.cfg.public_url),
                    channel=self.cfg.channel, findings=self.last_evaluation, owasp=self.last_owasp, cfgrisk_ai=self.last_cfgai,
                    note="Delivery is at-least-once; a message is sent only when Slack confirms it.")


def tag_redelivery(body):
    """Insert a visible warning after the header block of a message whose earlier attempt never recorded an outcome."""
    b = json.loads(json.dumps(body))
    warn = {"type": "section", "text": {"type": "mrkdwn", "text": ":repeat: *Possible duplicate:* an earlier delivery attempt of this alert was interrupted before its result was recorded, so Slack may already have shown it."}}
    b["blocks"] = b["blocks"][:1] + [warn] + b["blocks"][1:]
    return b


# ------------------------------------------------------------------ operator commands: python slack_notify.py status | test | requeue
def main(argv):
    from siemcommon.ch import CH
    cmd = argv[1] if len(argv) > 1 else "status"
    cfg = load_config()
    pw = env("CH_AI_PASSWORD", "")
    if not pw:
        print("CH_AI_PASSWORD is not set")
        return 2
    n = SlackNotifier(cfg, CH(user="siem_ai", password=pw))
    if cmd == "status":
        print(json.dumps({"config": cfg.public(), "outbox": n.counts()}, indent=2, default=str))
        return 0
    if not cfg.enabled:
        print("Slack is not enabled: %s" % cfg.reason)
        return 1
    if cmd == "test":
        key = n.enqueue_test()
        n.send_due()
        print("test message %s: %s" % (key, n.stats["last_error"] or "sent (check the channel)"))
        return 0 if not n.stats["last_error"] else 1
    if cmd == "requeue":
        print("re-queued %d dead message(s); the running service sends them on its next pass" % n.requeue_dead())
        return 0
    print("usage: python slack_notify.py status|test|requeue")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
