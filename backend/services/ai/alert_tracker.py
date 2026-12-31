"""Alert tracker worker and Jira Cloud adapter (docs/alert-tracker.md).

What it does
  * scan():      every eligible alert (severity at or above TRACKER_MIN_SEVERITY, real data only) gets ONE tracker record in siem.alert_tracker: an immutable copy of the alert and its evidence
                 references, plus the first event of its hash-chained history. siem.alerts is only read. Replaying a scan, or restarting, never creates a second record.
  * outbox:      when Jira is configured, each tracked alert gets a `create` operation in siem.jira_outbox (key `<alert_id>:create`). The worker SEARCHES Jira for the alert's label before it
                 creates anything, so a retry after a timeout links the issue that already exists instead of making another. Transitions and comments requested by analysts (the API queues
                 them) are sent in order per alert.
  * poll():      reads the status of linked issues. A Jira status is only OBSERVED and shown; it never changes the alert's handling state (JIRA_DONE_BEHAVIOR=flag_only is the only supported value).
  * health:      one row in siem.jira_sync_state: ok | degraded | auth_failed | unconfigured | disabled, with the reason in words.

What it never does
  * mark an alert acknowledged, reviewed, acted on or closed. Those are analyst events written by the API. A Jira issue existing is NOT handling.
  * log, store or return the Jira API token or the Authorization header. The token is read from the environment (JIRA_API_TOKEN) at send time only.
  * follow redirects, talk to a host that is not https and allow-listed, or send the raw log to Jira.

Failure handling (every outcome is visible in siem.jira_outbox and siem.jira_sync_state):
  timeout / network error / HTTP 408, 429, 5xx   retry with back-off (Retry-After honoured); after JIRA_MAX_ATTEMPTS the item is `dead` (operator re-queues it)
  HTTP 401 / 403                                  the integration pauses (state auth_failed) for JIRA_AUTH_PAUSE_S, items stay pending and are NOT charged an attempt
  other HTTP 4xx                                  permanent: `dead` at once with Jira's message (bad project, issue type, field, ...)
  no Jira transition to the configured status     `unsupported`: shown as such, never reported as synchronised
  closing an issue (tracker state closed)         `skipped` unless JIRA_CLOSE_ISSUES=true: the SIEM never closes a Jira issue by default; a comment records the closure instead
"""
import hashlib
import hmac
import json
import re
import sys
import threading
import time
from collections import namedtuple
from datetime import datetime, timedelta
from urllib.parse import quote, urlsplit

import requests

from siemcommon.config import env
from siemcommon.logutil import get_logger

import incidents as inc

log = get_logger("alert-tracker")
ALLOWED_TABLES = ("alert_tracker", "alert_tracker_events", "alert_jira", "jira_outbox", "jira_sync_state")     # the ONLY tables this module writes
QUERY_SETTINGS = {"max_execution_time": 30, "max_result_rows": 100000, "result_overflow_mode": "break"}
BANDS = {"low": 1, "medium": 7, "high": 10, "critical": 13}        # same thresholds as the alerts_hourly_mv band expression (migration 001) and incidents.level_band
MAPPABLE_STATES = ("acknowledged", "reviewed", "action_taken", "closed", "reopened")
LEASE_S = 180
SEP = "\x1f"
PROJECT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,19}$")
KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,19}-[0-9]{1,9}$")
ALERT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
HEALTH_EVERY_S = 300


# ------------------------------------------------------------------ tamper-evident history (identical algorithm in backend/api/src/tracker/model.js; shared test vector in both test suites)
def chain_hash(key, prev_hash, e):
    """hash of one history event, covering its content and the previous event's hash. HMAC-SHA256 with TRACKER_AUDIT_KEY when set ('hm:' prefix), plain SHA-256 otherwise ('h:' prefix)."""
    parts = ["v1", e["alert_id"], str(int(e["seq"])), e["ts"], e["actor"], e["actor_type"], e["role"], e["action"], e["from_state"], e["to_state"], e["reason"], e["note"], e["data"], prev_hash]
    msg = SEP.join(parts).encode("utf-8")
    if key:
        return "hm:" + hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return "h:" + hashlib.sha256(msg).hexdigest()


def snapshot_hash(snap):
    return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ configuration (environment only; secrets are read, never echoed)
Config = namedtuple("Config", "tracker_enabled min_level min_severity lookback_min scan_limit interval_s audit_key jira_enabled reason base_url user token project issue_type allowed_hosts status_map "
                              "done_statuses done_behavior close_issues timeout_s max_attempts auth_pause_s poll_s backfill_h send_gap_s ambiguous_wait_s console_url")


def _bounded(environ, name, default, lo, hi):
    try:
        v = int(float(environ.get(name, default)))
    except (TypeError, ValueError):
        v = int(default)
    return max(lo, min(hi, v))


def _truthy(v):
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def public_config(cfg):
    """The settings in force, without any secret: whether a token is set is a yes/no."""
    d = cfg._asdict()
    d["token"] = bool(d["token"])
    d["audit_key"] = bool(d["audit_key"])
    d["user"] = bool(d["user"])
    return d


def load_config(environ=None):
    e = environ if environ is not None else __import__("os").environ
    sev = str(e.get("TRACKER_MIN_SEVERITY", "high") or "high").strip().lower()
    problems = []
    if sev not in BANDS:
        problems.append("TRACKER_MIN_SEVERITY must be one of low, medium, high, critical")
        sev = "high"
    min_level = BANDS[sev]
    if str(e.get("TRACKER_MIN_LEVEL", "")).strip():
        min_level = _bounded(e, "TRACKER_MIN_LEVEL", min_level, 0, 15)     # an explicit rule level overrides the band
    base = str(e.get("JIRA_BASE_URL", "") or "").strip().rstrip("/")
    project = str(e.get("JIRA_PROJECT_KEY", "") or "").strip()
    itype = str(e.get("JIRA_ISSUE_TYPE", "") or "").strip()
    user = str(e.get("JIRA_USER_EMAIL", "") or "").strip()
    token = str(e.get("JIRA_API_TOKEN", "") or "").strip()
    hosts = tuple(h.strip().lower() for h in str(e.get("JIRA_ALLOWED_HOSTS", "") or "").split(",") if h.strip())
    done = tuple(s.strip().lower() for s in str(e.get("JIRA_DONE_STATUSES", "") or "").split(",") if s.strip())
    behavior = str(e.get("JIRA_DONE_BEHAVIOR", "flag_only") or "flag_only").strip().lower()
    smap = {}
    raw_map = str(e.get("JIRA_STATUS_MAP", "") or "").strip()
    if raw_map:
        try:
            m = json.loads(raw_map)
            ok = isinstance(m, dict) and all(k in MAPPABLE_STATES and isinstance(v, str) and 0 < len(v.strip()) <= 100 for k, v in m.items())
            if not ok:
                problems.append("JIRA_STATUS_MAP must be a JSON object whose keys are among %s and whose values are Jira status names" % ", ".join(MAPPABLE_STATES))
            else:
                smap = {k: v.strip() for k, v in m.items()}
        except ValueError:
            problems.append("JIRA_STATUS_MAP is not valid JSON")
    jira_on = _truthy(e.get("JIRA_ENABLED"))
    reason = ""
    if jira_on:
        missing = [n for n, v in (("JIRA_BASE_URL", base), ("JIRA_USER_EMAIL", user), ("JIRA_API_TOKEN", token), ("JIRA_PROJECT_KEY", project), ("JIRA_ISSUE_TYPE", itype)) if not v]
        if missing:
            reason = "not configured yet: set " + ", ".join(missing)
        elif not PROJECT_RE.match(project):
            reason = "JIRA_PROJECT_KEY does not look like a Jira project key"
        elif behavior != "flag_only":
            reason = "JIRA_DONE_BEHAVIOR supports only flag_only (a Jira Done never closes an alert)"
        else:
            reason = check_base_url(base, hosts)
        if not reason and problems:
            reason = problems[0]
    return Config(tracker_enabled=_truthy(e.get("TRACKER_ENABLED")), min_level=min_level, min_severity=sev, lookback_min=_bounded(e, "TRACKER_LOOKBACK_MIN", 60, 5, 10080),
                  scan_limit=_bounded(e, "TRACKER_SCAN_LIMIT", 200, 1, 2000), interval_s=_bounded(e, "TRACKER_INTERVAL_S", 30, 5, 3600), audit_key=str(e.get("TRACKER_AUDIT_KEY", "") or ""),
                  jira_enabled=jira_on and not reason, reason=("Jira integration is switched off (JIRA_ENABLED is not true)" if not jira_on else reason), base_url=base, user=user, token=token,
                  project=project, issue_type=itype, allowed_hosts=hosts, status_map=smap, done_statuses=done, done_behavior=behavior, close_issues=_truthy(e.get("JIRA_CLOSE_ISSUES")), timeout_s=_bounded(e, "JIRA_TIMEOUT_S", 10, 2, 60),
                  max_attempts=_bounded(e, "JIRA_MAX_ATTEMPTS", 8, 1, 50), auth_pause_s=_bounded(e, "JIRA_AUTH_PAUSE_S", 900, 30, 86400), poll_s=_bounded(e, "JIRA_POLL_S", 300, 30, 86400),
                  backfill_h=_bounded(e, "JIRA_BACKFILL_HOURS", 24, 0, 720), send_gap_s=_bounded(e, "JIRA_SEND_GAP_MS", 300, 0, 5000) / 1000.0,
                  ambiguous_wait_s=_bounded(e, "JIRA_AMBIGUOUS_WAIT_S", 120, 10, 3600), console_url=str(e.get("JIRA_CONSOLE_URL", "") or "").strip().rstrip("/"))


def check_base_url(url, allowed_hosts=()):
    """'' when the address may be used, else the reason (never contains the address's credentials: it must not have any)."""
    try:
        u = urlsplit(url)
    except ValueError:
        return "JIRA_BASE_URL is not a valid URL"
    if u.scheme != "https":
        return "JIRA_BASE_URL must use https"
    if u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        return "JIRA_BASE_URL must be just the site address (https://<site>.atlassian.net), without credentials, a path or a query"
    host = (u.hostname or "").lower()
    if not (host.endswith(".atlassian.net") or host in allowed_hosts):
        return "the Jira host is not an allowed Jira Cloud host (*.atlassian.net); add it to JIRA_ALLOWED_HOSTS only for a gateway you control"
    if u.port not in (None, 443):
        return "JIRA_BASE_URL must use port 443"
    return ""


# ------------------------------------------------------------------ Jira Cloud adapter (REST API v3). Everything Jira-specific is here; a Server / Data Center adapter implements the same methods.
class JiraError(Exception):
    """kind: retry | auth | permanent | unsupported | skipped."""
    def __init__(self, kind, status, detail, retry_after=0, ambiguous=False):
        Exception.__init__(self, detail)
        self.kind, self.status, self.detail, self.retry_after, self.ambiguous = kind, int(status or 0), detail, int(retry_after or 0), ambiguous


def classify(status):
    if status in (401, 403):
        return "auth"
    if status in (408, 425, 429) or status >= 500 or status == 0:
        return "retry"
    return "permanent"


def _adf(paragraphs):
    return {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": str(t)[:2000]}]} for t in paragraphs if t]}


def alert_label(alert_id):
    return "siem-alert-" + alert_id


class JiraCloud(object):
    def __init__(self, cfg, session=None):
        self.cfg = cfg
        self.s = session or requests.Session()

    def _headers(self):
        import base64
        cred = base64.b64encode(("%s:%s" % (self.cfg.user, self.cfg.token)).encode("utf-8")).decode("ascii")      # built per request, never stored on the object, never logged
        return {"Authorization": "Basic " + cred, "Accept": "application/json", "Content-Type": "application/json"}

    def _scrub(self, text):
        t = str(text or "")
        for secret in (self.cfg.token, self.cfg.user):
            if secret:
                t = t.replace(secret, "***")
        return t

    def _detail(self, r):
        try:
            j = r.json()
            msgs = list(j.get("errorMessages") or []) + ["%s: %s" % (k, v) for k, v in (j.get("errors") or {}).items()]
            if msgs:
                return self._scrub("; ".join(str(m) for m in msgs))[:300]
        except Exception:
            pass
        return "HTTP %d" % r.status_code

    def _req(self, method, path, body=None, retry_ok=True):
        url = self.cfg.base_url + path
        try:
            r = self.s.request(method, url, headers=self._headers(), data=json.dumps(body) if body is not None else None, timeout=self.cfg.timeout_s, allow_redirects=False)
        except requests.exceptions.Timeout:
            raise JiraError("retry", 0, "Jira did not answer in %ds (timeout)" % self.cfg.timeout_s, ambiguous=method != "GET")
        except requests.exceptions.RequestException as ex:
            raise JiraError("retry", 0, "could not reach Jira (%s)" % self._scrub(type(ex).__name__), ambiguous=method != "GET")
        st = r.status_code
        if 300 <= st < 400:
            raise JiraError("permanent", st, "Jira answered with a redirect, which is never followed; check JIRA_BASE_URL")
        if st >= 400:
            ra = 0
            try:
                ra = int(float(r.headers.get("Retry-After", 0)))
            except (TypeError, ValueError):
                pass
            raise JiraError(classify(st), st, self._detail(r), retry_after=ra, ambiguous=method != "GET" and st >= 500)
        if st == 204 or not (r.content or b""):
            return {}
        try:
            return r.json()
        except ValueError:
            raise JiraError("retry", st, "Jira answered with something that is not JSON", ambiguous=method != "GET")

    def ping(self):
        j = self._req("GET", "/rest/api/3/myself")
        return bool(j.get("accountId"))

    def _search(self, jql, fields, limit):
        j = self._req("POST", "/rest/api/3/search/jql", {"jql": jql, "fields": fields, "maxResults": limit})
        return j.get("issues") or []

    def find_by_alert(self, alert_id):
        """The existing issue for this alert (oldest first), or None. This is what makes a retry safe."""
        if not ALERT_RE.match(alert_id):
            raise JiraError("permanent", 0, "the alert id has characters that cannot be searched safely")
        jql = 'project = "%s" AND labels = "%s" ORDER BY created ASC' % (self.cfg.project, alert_label(alert_id))
        issues = self._search(jql, ["status"], 5)
        if not issues:
            return None
        i = issues[0]
        return {"key": i.get("key", ""), "status": ((i.get("fields") or {}).get("status") or {}).get("name", ""), "count": len(issues)}

    def create_issue(self, summary, paragraphs, alert_id):
        fields = {"project": {"key": self.cfg.project}, "issuetype": {"name": self.cfg.issue_type}, "summary": summary[:250], "description": _adf(paragraphs),
                  "labels": ["siem-alert", alert_label(alert_id)]}
        j = self._req("POST", "/rest/api/3/issue", {"fields": fields, "properties": [{"key": "siem.alert", "value": {"alert_id": alert_id}}]})
        key = j.get("key", "")
        if not KEY_RE.match(key):
            raise JiraError("retry", 0, "Jira created an issue but answered without a usable key", ambiguous=True)
        return key

    def issue_statuses(self, keys):
        """{key: (status name, status category key)} for the keys Jira knows."""
        out = {}
        keys = [k for k in keys if KEY_RE.match(k)]
        if not keys:
            return out
        for i in self._search("key in (%s)" % ",".join(keys), ["status"], len(keys)):
            st = (i.get("fields") or {}).get("status") or {}
            out[i.get("key", "")] = (st.get("name", ""), ((st.get("statusCategory") or {}).get("key", "")))
        return out

    def transition_to(self, key, status_name):
        """Move the issue to the named status. Returns 'moved' or 'already'. Raises unsupported when this workflow offers no transition to that status from here."""
        if not KEY_RE.match(key):
            raise JiraError("permanent", 0, "not a Jira issue key")
        cur = self.issue_statuses([key]).get(key)
        if cur is None:
            raise JiraError("permanent", 404, "the Jira issue %s was not found (deleted, or no permission to see it)" % key)
        if cur[0].lower() == status_name.lower():
            return "already"
        j = self._req("GET", "/rest/api/3/issue/%s/transitions" % quote(key))
        ts = j.get("transitions") or []
        for t in ts:
            if str((t.get("to") or {}).get("name", "")).lower() == status_name.lower():
                self._req("POST", "/rest/api/3/issue/%s/transitions" % quote(key), {"transition": {"id": str(t.get("id"))}})
                return "moved"
        names = sorted({str((t.get("to") or {}).get("name", "")) for t in ts if (t.get("to") or {}).get("name")})
        raise JiraError("unsupported", 0, "no transition to '%s' from '%s' in this workflow (available: %s)" % (status_name, cur[0], ", ".join(names) or "none"))

    def add_comment(self, key, text):
        if not KEY_RE.match(key):
            raise JiraError("permanent", 0, "not a Jira issue key")
        self._req("POST", "/rest/api/3/issue/%s/comment" % quote(key), {"body": _adf([text])})


def _now():
    return datetime.utcnow().replace(microsecond=0)


def backoff_s(attempts):
    return min(3600, 30 * (2 ** max(0, attempts - 1)))


def issue_paragraphs(t, cfg):
    """What goes into the Jira description: identifiers and a short summary. The raw log is NEVER sent."""
    ev = ", ".join(t["event_ids"][:10]) + (" (+%d more)" % (len(t["event_ids"]) - 10) if len(t["event_ids"]) > 10 else "")
    p = ["SIEM alert %s" % t["alert_id"], "Severity: %s (level %s)   Source: %s" % (t["severity"], t["level"], t["source"]), "Rule: %s" % t["rule_id"], "Detected: %s UTC" % str(t["alert_ts"])[:19],
         "Asset: %s%s" % (t["hostname"] or t["asset_id"], (" (" + t["asset_id"] + ")") if t["hostname"] and t["asset_id"] else ""), "Description: %s" % t["description"][:500]]
    if t["user"] or t["src_ip"]:
        p.append("User: %s   Source IP: %s" % (t["user"] or "-", t["src_ip"] or "-"))
    if ev:
        p.append("Evidence (event ids): %s" % ev)
    if cfg.console_url:
        p.append("Console: %s/#/tracker/%s" % (cfg.console_url, quote(t["alert_id"])))
    p.append("Handling (review, action, closure) is recorded in the SIEM alert tracker. The existence of this issue does not mean the alert has been reviewed.")
    return p


class AlertTracker(object):
    def __init__(self, cfg, ch, adapter=None, lease_factory=None, clock=None, sleep=None):
        self.cfg, self.ch = cfg, ch
        self.adapter = adapter or (JiraCloud(cfg) if cfg.jira_enabled else None)
        self.lease_factory, self.lease = lease_factory, None
        self.clock = clock or _now
        self.sleep = sleep or time.sleep
        self.stop = threading.Event()
        self.paused_until = None
        self.consecutive = 0
        self.last_success = None
        self.polled = {}
        self.health_written = (None, None, None, None)
        self.last_ping = None
        self.stats = {"ticks": 0, "tracked": 0, "queued": 0, "sent": 0, "failed_attempts": 0, "dead": 0, "unsupported": 0, "last_error": "", "last_tick": 0, "state": "disabled"}

    # ---- the only write path
    def _insert(self, table, rows):
        if table not in ALLOWED_TABLES:
            raise RuntimeError("the alert tracker may only write %s, not %s" % (", ".join(ALLOWED_TABLES), table))
        if rows:
            self.ch.insert(table, rows)

    def _q(self, sql, params=None):
        return self.ch.query(sql, params, settings=QUERY_SETTINGS)

    def _count(self, sql, params=None):
        return int(self._q(sql, params)[0]["n"])

    def _fmt(self, d):
        return inc.fmt_ts(d)

    # ---- history
    def append_event(self, alert_id, action, actor="system", actor_type="system", role="", from_state="", to_state="", reason="", note="", data=None):
        last = self._q("SELECT seq, hash FROM siem.alert_tracker_events WHERE alert_id = {a:String} ORDER BY seq DESC LIMIT 1", {"a": alert_id})
        seq = int(last[0]["seq"]) + 1 if last else 1
        prev = last[0]["hash"] if last else ""
        e = {"event_id": "te-%s-%d" % (alert_id, seq), "alert_id": alert_id, "seq": seq, "ts": self._fmt(self.clock()), "actor": actor, "actor_type": actor_type, "role": role, "action": action,
             "from_state": from_state, "to_state": to_state, "reason": reason, "note": str(note)[:1000], "data": json.dumps(data or {}, sort_keys=True, separators=(",", ":")), "prev_hash": prev}
        e["hash"] = chain_hash(self.cfg.audit_key, prev, e)
        self._insert("alert_tracker_events", [e])
        return e

    # ---- tracking
    def scan(self):
        """Create the tracker record (and its first history event) for eligible alerts that have none. Idempotent."""
        c = self.cfg
        now = self.clock()
        rows = self._q(
            "SELECT alert_id, ts, source, rule_id, level, description, asset_id, hostname, agent_id, user, src_ip, dst_ip, process, location, mitre_ids, event_ids, full_log, context "
            "FROM siem.alerts WHERE ts >= {since:DateTime64(3)} AND level >= {lvl:UInt8} AND synthetic = 0 AND alert_id NOT IN (SELECT alert_id FROM siem.alert_tracker) "
            "ORDER BY level DESC, ts LIMIT {lim:UInt32}", {"since": self._fmt(now - timedelta(minutes=c.lookback_min)), "lvl": c.min_level, "lim": c.scan_limit * 2})
        made, seen = 0, set()
        for a in rows:
            if made >= c.scan_limit:
                break
            aid = a["alert_id"]
            if aid in seen:
                continue                         # a duplicate row of a ReplacingMergeTree table that is not merged yet
            seen.add(aid)
            if self._count("SELECT count() AS n FROM siem.alert_tracker WHERE alert_id = {a:String}", {"a": aid}):
                continue                         # tracked meanwhile (another replica, or a replay)
            snap = {"alert_id": aid, "alert_ts": str(a["ts"]), "source": a["source"], "rule_id": a["rule_id"], "level": int(a["level"]), "severity": inc.level_band(a["level"]), "description": a["description"],
                    "asset_id": a["asset_id"], "hostname": a["hostname"], "agent_id": a["agent_id"], "user": a["user"], "src_ip": a["src_ip"], "dst_ip": a["dst_ip"], "process": a["process"],
                    "location": a["location"], "mitre_ids": list(a["mitre_ids"] or []), "event_ids": list(a["event_ids"] or []), "full_log": str(a["full_log"] or "")[:8192], "context": str(a["context"] or "")[:8192]}
            row = dict(snap, created_ts=self._fmt(now), snapshot_hash=snapshot_hash(snap))
            self._insert("alert_tracker", [row])
            self.append_event(aid, "tracked", to_state="tracked", data={"min_severity": c.min_severity, "min_level": c.min_level, "snapshot_hash": row["snapshot_hash"]})
            made += 1
        self.stats["tracked"] += made
        return made

    # ---- outbox
    def _row(self, old, **ch):
        """A new version of an outbox row. updated_ts must strictly increase or ReplacingMergeTree may keep the older state."""
        now = self.clock()
        prev = inc.parse_ts(old["updated_ts"]) if old.get("updated_ts") else None
        if prev and now <= prev:
            now = prev + timedelta(milliseconds=1)
        r = {k: old.get(k) for k in ("dedupe_key", "alert_id", "kind", "status", "attempts", "next_attempt_ts", "last_error", "http_status", "payload", "created_ts", "sent_ts")}
        r.update(ch)
        r["updated_ts"] = self._fmt(now)
        for k in ("next_attempt_ts", "created_ts", "sent_ts"):
            if isinstance(r.get(k), datetime):
                r[k] = self._fmt(r[k])
        return r

    def enqueue(self, alert_id, kind, key, payload=None):
        """Queue one operation under its idempotency key. Returns False when the key already exists (a replay)."""
        if self._count("SELECT count() AS n FROM siem.jira_outbox FINAL WHERE dedupe_key = {k:String}", {"k": key}):
            return False
        now = self._fmt(self.clock())
        self._insert("jira_outbox", [{"dedupe_key": key, "alert_id": alert_id, "kind": kind, "status": "pending", "attempts": 0, "next_attempt_ts": now, "last_error": "", "http_status": 0,
                                      "payload": json.dumps(payload or {}, sort_keys=True), "created_ts": now, "sent_ts": "1970-01-01 00:00:00.000", "updated_ts": now}])
        self.stats["queued"] += 1
        return True

    def queue_new(self):
        """Queue a Jira create for tracked alerts that have none yet (recent ones only: JIRA_BACKFILL_HOURS)."""
        if not self.cfg.jira_enabled:
            return 0
        since = self.clock() - timedelta(hours=self.cfg.backfill_h)
        rows = self._q("SELECT alert_id FROM siem.alert_tracker FINAL WHERE created_ts >= {s:DateTime64(3)} AND concat(alert_id, ':create') NOT IN (SELECT dedupe_key FROM siem.jira_outbox) "
                       "ORDER BY created_ts LIMIT 100", {"s": self._fmt(since)})
        return sum(1 for r in rows if self.enqueue(r["alert_id"], "create", r["alert_id"] + ":create"))

    def _link(self, alert_id):
        r = self._q("SELECT alert_id, issue_key, issue_url, jira_status, jira_done, sync_state, linked_ts FROM siem.alert_jira FINAL WHERE alert_id = {a:String}", {"a": alert_id})
        return r[0] if r else None

    def _write_link(self, alert_id, key, status="", done=0, sync_state="synced", err="", old=None):
        now = self._fmt(self.clock())
        self._insert("alert_jira", [{"alert_id": alert_id, "issue_key": key, "issue_url": "%s/browse/%s" % (self.cfg.base_url, key), "sync_state": sync_state, "jira_status": status, "jira_done": int(done),
                                     "last_error": err[:300], "last_poll_ts": now, "linked_ts": (old or {}).get("linked_ts") or now, "updated_ts": now}])

    def _predecessor_open(self, row):
        return self._count("SELECT count() AS n FROM siem.jira_outbox FINAL WHERE alert_id = {a:String} AND status IN ('pending', 'sending') AND created_ts < {c:DateTime64(3)}", {"a": row["alert_id"], "c": str(row["created_ts"])}) > 0

    def _execute(self, row):
        """Perform one outbox item. Returns a short note, or raises JiraError."""
        a = self.adapter
        aid = row["alert_id"]
        payload = json.loads(row["payload"] or "{}")
        if row["kind"] == "create":
            link = self._link(aid)
            if link:
                self._ensure_link_event(aid, link["issue_key"], "already linked")
                return "already linked as %s" % link["issue_key"]
            found = a.find_by_alert(aid)
            if found:
                self._write_link(aid, found["key"], found["status"])
                self.append_event(aid, "jira_linked", data={"issue_key": found["key"], "how": "found"})
                return "linked the existing issue %s" % found["key"]
            t = self._q("SELECT alert_id, alert_ts, source, rule_id, level, severity, description, asset_id, hostname, user, src_ip, event_ids FROM siem.alert_tracker FINAL WHERE alert_id = {a:String}", {"a": aid})
            if not t:
                raise JiraError("permanent", 0, "no tracker record for this alert")
            t = t[0]
            key = a.create_issue("[SIEM][%s] %s" % (t["severity"], t["description"][:180]), issue_paragraphs(t, self.cfg), aid)
            self._write_link(aid, key)
            self.append_event(aid, "jira_linked", data={"issue_key": key, "how": "created"})
            return "created %s" % key
        link = self._link(aid)
        if not link:
            create = self._q("SELECT status FROM siem.jira_outbox FINAL WHERE dedupe_key = {k:String}", {"k": aid + ":create"})
            raise JiraError("permanent", 0, "this alert has no Jira issue (%s)" % ("the create operation is " + create[0]["status"] if create else "it was never queued"))
        if row["kind"] == "transition":
            if payload.get("state") == "closed" and not self.cfg.close_issues:
                raise JiraError("skipped", 0, "closing Jira issues from the tracker is switched off (JIRA_CLOSE_ISSUES is not true): the issue was left open and a comment records the closure; close it in Jira")
            target = self.cfg.status_map.get(payload.get("state", ""))
            if not target:
                raise JiraError("unsupported", 0, "no Jira status is configured for the tracker state '%s' (JIRA_STATUS_MAP)" % payload.get("state", ""))
            res = a.transition_to(link["issue_key"], target)
            self._write_link(aid, link["issue_key"], target, link["jira_done"], old=link)
            return "Jira status already '%s'" % target if res == "already" else "moved to '%s'" % target
        if row["kind"] == "comment":
            a.add_comment(link["issue_key"], str(payload.get("text", ""))[:2000])
            return "comment added"
        raise JiraError("permanent", 0, "unknown operation")

    def _ensure_link_event(self, aid, key, how):
        if not self._count("SELECT count() AS n FROM siem.alert_tracker_events WHERE alert_id = {a:String} AND action = 'jira_linked'", {"a": aid}):
            self.append_event(aid, "jira_linked", data={"issue_key": key, "how": how})

    def send_due(self):
        if not self.adapter:
            return
        now = self.clock()
        if self.paused_until and now < self.paused_until:
            return
        self.paused_until = None
        due = self._q("SELECT dedupe_key, alert_id, kind, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.jira_outbox FINAL "
                      "WHERE status IN ('pending', 'sending') AND next_attempt_ts <= {now:DateTime64(3)} ORDER BY created_ts LIMIT 25", {"now": self._fmt(now)})
        for row in due:
            if self.stop.is_set():
                break
            if self._predecessor_open(row):
                continue                                           # keep each alert's operations in order
            attempts = int(row["attempts"] or 0) + 1
            claimed = self._row(row, status="sending", attempts=attempts, next_attempt_ts=self.clock() + timedelta(seconds=LEASE_S))
            self._insert("jira_outbox", [claimed])                  # recorded BEFORE the call: a crash is visible and the item is retried (the create searches first, so it cannot duplicate)
            try:
                note = self._execute(row)
            except JiraError as ex:
                if self._failed(row, claimed, attempts, ex):
                    break
                continue
            except Exception as ex:                                  # a database or programming error is a retry, never a success
                self._insert("jira_outbox", [self._row(claimed, status="pending", last_error=("internal error: %s" % type(ex).__name__), next_attempt_ts=self.clock() + timedelta(seconds=backoff_s(attempts)))])
                self.stats["last_error"] = "internal error: %s" % type(ex).__name__
                log.warning("alert tracker: internal error on %s: %s", row["dedupe_key"], type(ex).__name__)
                continue
            self._insert("jira_outbox", [self._row(claimed, status="sent", last_error=note[:300], http_status=200, sent_ts=self.clock())])
            self.stats["sent"] += 1
            self.consecutive = 0
            self.last_success = self.clock()
            self.sleep(self.cfg.send_gap_s)

    def _failed(self, row, claimed, attempts, ex):
        """Record a failed attempt. Returns True when the rest of the queue should wait."""
        self.stats["failed_attempts"] += 1
        self.stats["last_error"] = ex.detail[:200]
        now = self.clock()
        if ex.kind == "auth":
            self._insert("jira_outbox", [self._row(claimed, status="pending", attempts=attempts - 1, last_error=ex.detail[:300], http_status=ex.status, next_attempt_ts=now + timedelta(seconds=self.cfg.auth_pause_s))])
            self.paused_until = now + timedelta(seconds=self.cfg.auth_pause_s)
            self.consecutive += 1
            self._health("auth_failed", "Jira refused the credentials or permissions (HTTP %d): %s. Sending is paused until %s UTC." % (ex.status, ex.detail[:150], self._fmt(self.paused_until)[:19]), force=True)
            log.error("Jira refused the credentials or permissions (HTTP %d); sending paused for %ds", ex.status, self.cfg.auth_pause_s)
            return True
        if ex.kind == "permanent":
            self._insert("jira_outbox", [self._row(claimed, status="dead", last_error=ex.detail[:300], http_status=ex.status)])
            self.stats["dead"] += 1
            self.append_event(row["alert_id"], "jira_sync_dead", data={"operation": row["kind"], "error": ex.detail[:200]})
            log.error("Jira rejected %s permanently (%s); it stays in siem.jira_outbox as dead", row["dedupe_key"], ex.detail[:120])
            return False
        if ex.kind == "unsupported":
            self._insert("jira_outbox", [self._row(claimed, status="unsupported", last_error=ex.detail[:300], http_status=0)])
            self.stats["unsupported"] += 1
            return False
        if ex.kind == "skipped":                       # deliberately not sent, by configuration: not a failure, and never counted as synchronised
            self._insert("jira_outbox", [self._row(claimed, status="skipped", last_error=ex.detail[:300], http_status=0)])
            return False
        self.consecutive += 1
        if attempts >= self.cfg.max_attempts:
            self._insert("jira_outbox", [self._row(claimed, status="dead", last_error=ex.detail[:300], http_status=ex.status)])
            self.stats["dead"] += 1
            self.append_event(row["alert_id"], "jira_sync_dead", data={"operation": row["kind"], "error": ex.detail[:200], "attempts": attempts})
            log.error("Jira operation %s gave up after %d attempts (%s)", row["dedupe_key"], attempts, ex.detail[:120])
        else:
            wait = max(backoff_s(attempts), ex.retry_after, self.cfg.ambiguous_wait_s if ex.ambiguous else 0)
            self._insert("jira_outbox", [self._row(claimed, status="pending", last_error=ex.detail[:300], http_status=ex.status, next_attempt_ts=now + timedelta(seconds=wait))])
            log.warning("Jira operation %s failed (%s); retry in %ds (attempt %d of %d)", row["dedupe_key"], ex.detail[:100], wait, attempts, self.cfg.max_attempts)
        return ex.status in (0, 429)                       # the service is limiting or unreachable: do not hammer it with the rest of the queue

    def requeue(self):
        """Operator action: give every dead or unsupported operation a fresh set of attempts. Returns how many."""
        rows = self._q("SELECT dedupe_key, alert_id, kind, status, attempts, next_attempt_ts, last_error, http_status, payload, created_ts, sent_ts, updated_ts FROM siem.jira_outbox FINAL WHERE status IN ('dead', 'unsupported')")
        self._insert("jira_outbox", [self._row(r, status="pending", attempts=0, next_attempt_ts=self.clock(), last_error="re-queued by an operator") for r in rows])
        return len(rows)

    # ---- Jira -> tracker: observe only
    def poll(self):
        if not self.adapter:
            return 0
        now = self.clock()
        rows = self._q("SELECT alert_id, issue_key, jira_status, jira_done, sync_state, linked_ts FROM siem.alert_jira FINAL WHERE linked_ts >= {s:DateTime64(3)} ORDER BY linked_ts DESC LIMIT 500",
                       {"s": self._fmt(now - timedelta(days=30))})
        mono = now
        todo = [r for r in rows if r["alert_id"] not in self.polled or (mono - self.polled[r["alert_id"]]).total_seconds() >= self.cfg.poll_s][:50]
        if not todo:
            return 0
        got = self.adapter.issue_statuses([r["issue_key"] for r in todo])
        changed = 0
        for r in todo:
            self.polled[r["alert_id"]] = mono
            cur = got.get(r["issue_key"])
            if cur is None:
                if r["sync_state"] != "error":
                    self._write_link(r["alert_id"], r["issue_key"], r["jira_status"], r["jira_done"], "error", "the issue was not found in Jira (deleted, or no permission to see it)", old=r)
                    changed += 1
                continue
            done = int(cur[1] == "done" or cur[0].lower() in self.cfg.done_statuses)
            if cur[0] != r["jira_status"] or done != int(r["jira_done"]) or r["sync_state"] != "synced":
                self._write_link(r["alert_id"], r["issue_key"], cur[0], done, "synced", "", old=r)
                self.append_event(r["alert_id"], "jira_status_observed", actor="jira", actor_type="jira", data={"from": r["jira_status"], "to": cur[0], "jira_done": bool(done), "flag_only": True})
                changed += 1
        return changed

    # ---- health
    def _health(self, state, detail, force=False):
        now = self.clock()
        mono = now
        self.stats["state"] = state
        key = (state, detail, self.consecutive)
        if not force and self.health_written[:3] == key and (mono - self.health_written[3]).total_seconds() < HEALTH_EVERY_S:
            return
        stamp = self._fmt(now)
        self._insert("jira_sync_state", [{"sync_key": "jira", "state": state, "detail": detail[:300], "last_success_ts": self._fmt(self.last_success or datetime(1970, 1, 1)), "last_attempt_ts": stamp,
                                          "consecutive_failures": self.consecutive, "paused_until": self._fmt(self.paused_until or datetime(1970, 1, 1)), "updated_ts": stamp}])
        self.health_written = (state, detail, self.consecutive, mono)

    def _state(self):
        c = self.cfg
        if not c.jira_enabled:
            return ("disabled", c.reason) if "switched off" in c.reason else ("unconfigured", c.reason)
        if self.paused_until and self.clock() < self.paused_until:
            return ("auth_failed", "Jira refused the credentials or permissions; sending is paused until %s UTC (latest: %s)" % (self._fmt(self.paused_until)[:19], self.stats["last_error"] or "unknown"))
        if self.consecutive >= 3:
            return ("degraded", "%d consecutive failures talking to Jira (latest: %s)" % (self.consecutive, self.stats["last_error"] or "unknown"))
        return ("ok", "no problem seen")

    def check(self):
        """A live check of the credentials and reach (GET /myself). Never raises; returns (ok, words)."""
        if not self.adapter:
            return False, self.cfg.reason
        try:
            ok = self.adapter.ping()
        except JiraError as ex:
            return False, ex.detail
        return ok, "Jira answered and the credentials are accepted" if ok else "Jira answered but did not identify the account"

    # ---- loop
    def tick(self):
        if not self.cfg.tracker_enabled:
            return
        if self.lease_factory:
            if self.lease is None:
                self.lease = self.lease_factory("alert-tracker", LEASE_S)
            if not self.lease.acquire():
                return
        self.stats["ticks"] += 1
        self.stats["last_tick"] = int(time.time())
        self.scan()
        if self.cfg.jira_enabled:
            self.queue_new()
            if (self.last_ping is None or (self.clock() - self.last_ping).total_seconds() >= HEALTH_EVERY_S) and not (self.paused_until and self.clock() < self.paused_until):
                self.last_ping = self.clock()
                try:
                    self.adapter.ping()
                    self.consecutive = 0
                    self.last_success = self.clock()
                except JiraError as ex:
                    if ex.kind == "auth":
                        self.paused_until = self.clock() + timedelta(seconds=self.cfg.auth_pause_s)
                        self._health("auth_failed", "Jira refused the credentials or permissions (HTTP %d): %s. Sending is paused until %s UTC." % (ex.status, ex.detail[:150], self._fmt(self.paused_until)[:19]), force=True)
                    else:
                        self.consecutive += 1
                        self.stats["last_error"] = ex.detail[:200]
            self.send_due()
            try:
                self.poll()
            except JiraError as ex:
                self.consecutive += 1
                self.stats["last_error"] = ex.detail[:200]
                if ex.kind == "auth":
                    self.paused_until = self.clock() + timedelta(seconds=self.cfg.auth_pause_s)
        st = self._state()
        if st:
            self._health(*st)

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as ex:
                self.stats["last_error"] = str(ex)[:200]
                log.warning("alert tracker tick failed: %s", str(ex)[:200])
            self.stop.wait(self.cfg.interval_s)
        if self.lease:
            self.lease.release()

    def counts(self):
        rows = self._q("SELECT status, count() AS n FROM siem.jira_outbox FINAL GROUP BY status")
        return {r["status"]: int(r["n"]) for r in rows}

    def public_stats(self):
        return dict(self.stats, tracker_enabled=self.cfg.tracker_enabled, jira_enabled=self.cfg.jira_enabled, reason=self.cfg.reason or None, min_severity=self.cfg.min_severity, min_level=self.cfg.min_level,
                    note="A Jira issue existing never marks an alert reviewed, acted on or closed.")


# ------------------------------------------------------------------ operator commands: python alert_tracker.py status | check | requeue
def main(argv):
    from siemcommon.ch import CH
    cmd = argv[1] if len(argv) > 1 else "status"
    cfg = load_config()
    pw = env("CH_AI_PASSWORD", "")
    if not pw:
        print("CH_AI_PASSWORD is not set")
        return 2
    t = AlertTracker(cfg, CH(user="siem_ai", password=pw))
    if cmd == "status":
        print(json.dumps({"config": public_config(cfg), "outbox": t.counts()}, indent=2, default=str))
        return 0
    if cmd == "check":
        ok, words = t.check()
        print(words)
        return 0 if ok else 1
    if cmd == "requeue":
        print("re-queued %d dead / unsupported operation(s); the running service sends them on its next pass" % t.requeue())
        return 0
    print("usage: python alert_tracker.py status|check|requeue")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
