"""UEBA engine (docs/ueba.md): baselines per entity, five explainable detections, findings, and the optional bounded alert path.

Where it fits: it runs inside the `ai` service next to the AI detector and the incident engine (a daemon thread, a stop event, its own tables) and READS telemetry the platform
already stores (siem.events, siem.processes). It never changes an alert, status or notification of another source, never calls the model, and never acts on any system.
  shadow (default)  findings and baselines are stored in the ueba_* tables and shown in the console; nothing is written to siem.alerts
  alerts            a finding that passes every gate ALSO becomes one bounded, UEBA-labelled alert (source 'ueba', level <= 10): the existing queue, triage, assignment and incident
                    correlation then work on it. Analysts' lifecycle changes are written by the API, never here.
  off               idle
Safety: every query has execution / row / memory limits and FAILS rather than returning partial data; a run takes a database lease so replicas do not duplicate it; a run that
finds too little data says so (`insufficient`) instead of concluding "normal"; entities are capped; evidence stores event ids, never command lines or raw logs.
"""
import json
import math
import sys
import threading
import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone

from siemcommon.logutil import get_logger

import ueba_stats as st

log = get_logger("ueba")
SOURCE = "ueba"
PREFIX = "UEBA anomaly (unconfirmed): "
MAX_LEVEL = 10                                     # an anomaly is never 'critical' (13+) on its own
ALLOWED_TABLES = ("ueba_baselines", "ueba_findings", "ueba_runs", "alerts")
DETECTIONS = ("failed_login_burst", "new_login_source", "unusual_login_hour", "rare_process", "privilege_activity_spike")
RATE_GROUPS = {"failed_login_burst": ["authentication_failed", "invalid_login"], "privilege_activity_spike": ["sudo", "su", "adduser", "elevation_of_privilege"]}
LOGIN_GROUP = "authentication_success"
MITRE = {"failed_login_burst": ["T1110"], "new_login_source": ["T1078"], "unusual_login_hour": ["T1078"], "rare_process": ["T1059", "T1036"], "privilege_activity_spike": ["T1548"]}
TITLES = {"failed_login_burst": "Burst of failed logins", "new_login_source": "Login from a source address not seen before", "unusual_login_hour": "Login at an unusual hour",
          "rare_process": "Program new to this host and rare across the fleet", "privilege_activity_spike": "Spike in privilege-related activity"}
QUERY_SETTINGS = {"max_execution_time": 45, "max_rows_to_read": 300000000, "read_overflow_mode": "throw", "max_result_rows": 600000, "result_overflow_mode": "throw", "max_memory_usage": 2000000000}
EVIDENCE_MAX = 20
INGEST_LAG_S = 120                                 # events arrive after they happen; a bucket is "complete" this long after it ends


def fmt_ts(epoch=None):
    d = datetime.fromtimestamp(epoch if epoch is not None else time.time(), tz=timezone.utc)
    return d.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (d.microsecond // 1000)


def parse_ts(s):
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0


def jdump(o):
    return json.dumps(o, separators=(",", ":"), default=str)


# ================================================================== reads (ClickHouse). Tests replace this class with a fixture-backed one.
class Source(object):
    def __init__(self, ch, max_rows=500000):
        self.ch = ch
        self.settings = dict(QUERY_SETTINGS, max_result_rows=int(max_rows) + 1000)      # the engine asks for cap + 1 rows and refuses a result that does not fit (see Engine._capped)

    def q(self, sql, params=None):
        return self.ch.query(sql, params, settings=self.settings)

    def rate_counts(self, groups, ws, we, bucket_s, cap):
        return self.q("SELECT user, asset_id, any(hostname) AS hostname, intDiv(toUnixTimestamp(ts), {s:UInt32}) * {s:UInt32} AS bk, count() AS n, max(synthetic) AS synthetic FROM siem.events "
                      "WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND hasAny(rule_groups, {g:Array(String)}) AND user != '' AND asset_id != '' "
                      "GROUP BY user, asset_id, bk LIMIT {cap:UInt32}", {"g": groups, "ws": fmt_ts(ws), "we": fmt_ts(we), "s": bucket_s, "cap": cap})

    def telemetry_buckets(self, ws, we, bucket_s):
        out = defaultdict(set)
        for r in self.q("SELECT asset_id, intDiv(toUnixTimestamp(ts), {s:UInt32}) * {s:UInt32} AS bk FROM siem.events WHERE family = 'heartbeat' AND ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} "
                        "GROUP BY asset_id, bk", {"ws": fmt_ts(ws), "we": fmt_ts(we), "s": bucket_s}):
            out[r["asset_id"]].add(int(r["bk"]))
        return out

    def login_source_rows(self, ws, we, cap):
        return self.q("SELECT user, asset_id, any(hostname) AS hostname, src_ip, count() AS n, uniqExact(toDate(ts)) AS days, max(synthetic) AS synthetic FROM siem.events "
                      "WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND has(rule_groups, {g:String}) AND user != '' AND src_ip != '' AND asset_id != '' "
                      "GROUP BY user, asset_id, src_ip LIMIT {cap:UInt32}", {"g": LOGIN_GROUP, "ws": fmt_ts(ws), "we": fmt_ts(we), "cap": cap})

    def login_hour_rows(self, ws, we, offset_min, cap):
        return self.q("SELECT user, asset_id, any(hostname) AS hostname, toDayOfWeek(addMinutes(ts, {o:Int32})) >= 6 AS wkend, toHour(addMinutes(ts, {o:Int32})) AS hour, count() AS n, "
                      "uniqExact(toDate(addMinutes(ts, {o:Int32}))) AS days, max(synthetic) AS synthetic FROM siem.events "
                      "WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND has(rule_groups, {g:String}) AND user != '' AND asset_id != '' GROUP BY user, asset_id, wkend, hour LIMIT {cap:UInt32}",
                      {"g": LOGIN_GROUP, "ws": fmt_ts(ws), "we": fmt_ts(we), "o": offset_min, "cap": cap})

    def recent_logins(self, ws, we, cap):
        return self.q("SELECT user, asset_id, hostname, src_ip, toUnixTimestamp(ts) AS ts_epoch, event_id, synthetic FROM siem.events WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} "
                      "AND has(rule_groups, {g:String}) AND user != '' AND asset_id != '' ORDER BY ts LIMIT {cap:UInt32}", {"g": LOGIN_GROUP, "ws": fmt_ts(ws), "we": fmt_ts(we), "cap": cap})

    def process_baseline_rows(self, ws, we, cap):
        return self.q("SELECT asset_id, name, uniqExact(snapshot_id) AS snaps FROM siem.processes WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND name != '' AND asset_id != '' "
                      "GROUP BY asset_id, name LIMIT {cap:UInt32}", {"ws": fmt_ts(ws), "we": fmt_ts(we), "cap": cap})

    def process_host_stats(self, ws, we):
        return self.q("SELECT asset_id, uniqExact(snapshot_id) AS snapshots, uniqExact(toDate(ts)) AS days FROM siem.processes WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND asset_id != '' "
                      "GROUP BY asset_id", {"ws": fmt_ts(ws), "we": fmt_ts(we)})

    def recent_processes(self, ws, we, cap):
        rows = self.q("SELECT asset_id, name, any(exe) AS exe, any(user) AS user, uniqExact(snapshot_id) AS snaps, toUnixTimestamp(min(ts)) AS first_epoch, groupUniqArray(3)(snapshot_id) AS snapshot_ids "
                      "FROM siem.processes WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND name != '' AND asset_id != '' GROUP BY asset_id, name LIMIT {cap:UInt32}",
                      {"ws": fmt_ts(ws), "we": fmt_ts(we), "cap": cap})
        ids = sorted({r["asset_id"] for r in rows})
        names = {r["asset_id"]: r["hostname"] for r in self.q("SELECT asset_id, anyLast(hostname) AS hostname FROM siem.assets WHERE asset_id IN {a:Array(String)} GROUP BY asset_id", {"a": ids})} if ids else {}
        for r in rows:
            r["hostname"] = names.get(r["asset_id"], "")
        return rows

    def fleet_prevalence(self, names, ws, we):
        rows = self.q("SELECT name, uniqExact(asset_id) AS hosts FROM siem.processes WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} AND name IN {n:Array(String)} GROUP BY name",
                      {"n": names, "ws": fmt_ts(ws), "we": fmt_ts(we)}) if names else []
        size = self.q("SELECT uniqExact(asset_id) AS n FROM siem.processes WHERE ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)}", {"ws": fmt_ts(ws), "we": fmt_ts(we)})
        return {r["name"]: int(r["hosts"]) for r in rows}, int(size[0]["n"]) if size else 0

    def evidence_events(self, groups, user, asset_id, ws, we, limit):
        return [r["event_id"] for r in self.q("SELECT event_id FROM siem.events WHERE asset_id = {a:String} AND user = {u:String} AND ts >= {ws:DateTime64(3)} AND ts < {we:DateTime64(3)} "
                                              "AND hasAny(rule_groups, {g:Array(String)}) ORDER BY ts LIMIT {l:UInt32}", {"a": asset_id, "u": user, "g": groups, "ws": fmt_ts(ws), "we": fmt_ts(we), "l": limit})]

    def load_baselines(self, detection, entity_ids):
        if not entity_ids:
            return {}
        return {r["entity_id"]: r for r in self.q("SELECT * FROM siem.ueba_baselines FINAL WHERE detection = {d:String} AND entity_id IN {e:Array(String)}", {"d": detection, "e": list(entity_ids)})}

    def baseline_meta(self, detection):
        r = self.q("SELECT toUnixTimestamp(max(computed_at)) AS at, any(config_hash) AS h, count() AS n FROM siem.ueba_baselines FINAL WHERE detection = {d:String}", {"d": detection})
        return r[0] if r else {"at": 0, "h": "", "n": 0}

    def existing_findings(self, ids):
        if not ids:
            return {}
        return {r["finding_id"]: r for r in self.q("SELECT finding_id, first_seen, alert_state, alert_id, score FROM siem.ueba_findings FINAL WHERE finding_id IN {i:Array(String)}", {"i": list(ids)})}

    def suppressions(self):
        rows = self.q("SELECT suppression_id, detection, entity_id, match_key, removed, toUnixTimestamp(expires_ts) AS expires_epoch FROM siem.ueba_suppressions FINAL WHERE removed = 0 AND expires_ts > now64(3)")
        return [dict(r, removed=int(r["removed"]), expires_epoch=float(r["expires_epoch"])) for r in rows]

    def escalated(self, ids):
        if not ids:
            return set()
        return {r["finding_id"] for r in self.q("SELECT finding_id FROM siem.ueba_finding_status FINAL WHERE status = 'escalated' AND finding_id IN {i:Array(String)}", {"i": list(ids)})}

    def stale_assets(self, now_epoch, minutes):
        r = self.q("SELECT countIf(last < {cut:DateTime64(3)}) AS stale, count() AS total FROM (SELECT asset_id, max(ts) AS last FROM siem.events WHERE ts >= {since:DateTime64(3)} AND family = 'heartbeat' GROUP BY asset_id)",
                   {"cut": fmt_ts(now_epoch - minutes * 60), "since": fmt_ts(now_epoch - 7 * 86400)})
        return (int(r[0]["stale"]), int(r[0]["total"])) if r else (0, 0)

    def last_run(self, detection, kind):
        r = self.q("SELECT toUnixTimestamp(ts) AS at, toUnixTimestamp(data_through) AS through, status FROM siem.ueba_runs WHERE detection = {d:String} AND kind = {k:String} AND status IN ('ok', 'no_data') "
                   "ORDER BY ts DESC LIMIT 1", {"d": detection, "k": kind})
        return r[0] if r else None

    def alert_counts(self, entity_user, asset_id, rule_id, hours):
        a = self.q("SELECT count() AS n FROM siem.alerts WHERE source = 'ueba' AND asset_id = {a:String} AND rule_id = {r:String} AND user = {u:String} AND ts > now64(3) - INTERVAL {h:UInt32} HOUR",
                   {"a": asset_id, "r": rule_id, "u": entity_user, "h": hours})
        b = self.q("SELECT count() AS n FROM siem.alerts WHERE source = 'ueba' AND ingest_ts > now64(3) - INTERVAL 1 HOUR")
        return int(a[0]["n"]), int(b[0]["n"])

    def alert_exists(self, alert_id):
        return int(self.q("SELECT count() AS n FROM siem.alerts WHERE alert_id = {i:String}", {"i": alert_id})[0]["n"]) > 0

    def schema_missing(self):
        have = {r["table"] for r in self.q("SELECT DISTINCT table FROM system.columns WHERE database = 'siem' AND table IN {t:Array(String)}",
                                           {"t": ["ueba_baselines", "ueba_findings", "ueba_runs", "ueba_finding_status", "ueba_feedback", "ueba_suppressions"]})}
        return sorted({"ueba_baselines", "ueba_findings", "ueba_runs", "ueba_finding_status", "ueba_feedback", "ueba_suppressions"} - have)


# ================================================================== the only writer
class Store(object):
    def __init__(self, ch, cfg, dry_run=False):
        self.ch, self.cfg, self.dry_run = ch, cfg, dry_run
        self.written = Counter()

    def insert(self, table, rows):
        if table not in ALLOWED_TABLES:
            raise RuntimeError("ueba may only write %s, not %s" % (", ".join(ALLOWED_TABLES), table))
        if table == "alerts":
            if self.cfg.ueba_mode != "alerts":
                raise RuntimeError("alerts may only be written when UEBA_MODE=alerts (current: %s)" % self.cfg.ueba_mode)
            for r in rows:
                if r.get("source") != SOURCE or not str(r.get("alert_id", "")).startswith("al-ueba-") or int(r.get("level", 99)) > MAX_LEVEL:
                    raise RuntimeError("refusing to write a row that is not a bounded UEBA alert")
        self.written[table] += len(rows)
        if rows and not self.dry_run:
            self.ch.insert(table, rows)


# ================================================================== alert policy (pure)
def alert_level(score, min_score):
    if score < min_score:
        return None
    return 10 if score >= 70 else 8 if score >= 55 else 7


def alert_gate(f, cfg, escalated=False):
    """('would_alert' | reason, level). Escalation by an analyst bypasses the score and confidence gates (a human decided) but never the level cap."""
    if escalated:
        return "would_alert", min(MAX_LEVEL, alert_level(max(int(f["score"]), cfg.ueba_alert_min_score), cfg.ueba_alert_min_score) or 7)
    if json.loads(f.get("baseline") or "{}").get("quality") != "sufficient":
        return "cold_start", None
    if st.CONF_RANK.get(f["confidence"], 0) < st.CONF_RANK[cfg.ueba_alert_min_confidence]:
        return "low_confidence", None
    lvl = alert_level(int(f["score"]), cfg.ueba_alert_min_score)
    return ("below_score", None) if lvl is None else ("would_alert", lvl)


def build_alert(f, level, now_ts, escalated=False):
    obs = json.loads(f.get("observed") or "{}")
    ctx = {"ueba": {"generated": True, "label": "UEBA anomaly, unconfirmed: this entity's behaviour differs from its own history. It is not evidence of compromise or of intent.", "detector": st.DETECTOR,
                    "finding_id": f["finding_id"], "detection": f["detection"], "entity_id": f["entity_id"], "score": int(f["score"]), "severity": f["severity"], "confidence": f["confidence"],
                    "reason": f["reason"][:600], "observed": obs, "baseline": json.loads(f.get("baseline") or "{}"), "components": json.loads(f.get("components") or "[]"),
                    "window_start": f["window_start"], "window_end": f["window_end"], "analyst_escalated": bool(escalated)}}
    return {"alert_id": "al-ueba-" + f["finding_id"].split("-", 1)[-1], "ts": f["window_end"], "ingest_ts": now_ts, "source": SOURCE, "rule_id": "ueba-" + f["detection"], "level": min(int(level), MAX_LEVEL),
            "description": (PREFIX + f["title"])[:300], "groups": ["ueba", "behavioral_anomaly", f["detection"]], "compliance": [], "mitre_ids": list(f.get("mitre_ids") or []),
            "mitre_tactics": [], "asset_id": f["asset_id"], "hostname": f.get("hostname") or "", "agent_id": f["asset_id"], "user": f.get("user") or "", "src_ip": obs.get("src_ip", ""), "dst_ip": "",
            "process": obs.get("process", ""), "location": SOURCE, "event_ids": list(f.get("evidence_ids") or [])[:8], "full_log": f["reason"][:2000], "context": jdump(ctx)[:8000],
            "synthetic": int(f.get("synthetic") or 0)}


# ================================================================== the engine
class Engine(object):
    def __init__(self, cfg, ch, source=None, store=None, now=time.time, lease_factory=None, dry_run=False):
        self.cfg, self.ch, self.now = cfg, ch, now
        self.src = source or Source(ch, cfg.ueba_max_rows)
        self.store = store or Store(ch, cfg, dry_run)
        self.dry_run = dry_run
        self.lease_factory = lease_factory
        self.stop = threading.Event()
        self.weights = cfg.ueba_weights
        self.stats = {"ticks": 0, "last_tick": 0, "last_error": "", "schema": "unchecked", "runs": Counter(), "findings": 0, "alerts": 0, "lock_unavailable": False}
        self.decisions = Counter()
        self.report = {}

    # ---------------------------------------------------------------- locking: one run per (kind, detection) across replicas
    @contextmanager
    def locked(self, name):
        if self.dry_run or self.lease_factory is None:
            yield True
            return
        try:
            lease = self.lease_factory("ueba-" + name, max(900, self.cfg.ueba_interval_s * 2))
            got = lease.acquire()
        except Exception as e:           # job_locks missing or not granted: run unlocked (single replica assumed) and say so
            if not self.stats["lock_unavailable"]:
                log.warning("UEBA lease unavailable (%s): running without cross-replica locking; run one ai replica or apply migration 012", str(e)[:150])
            self.stats["lock_unavailable"] = True
            yield True
            return
        try:
            yield bool(got)
        finally:
            if got:
                lease.release()

    # ---------------------------------------------------------------- helpers
    def _capped(self, rows, what):
        """Every read asks for UEBA_MAX_ROWS + 1 rows. A result that does not fit is an ERROR, never a silently truncated sample: a baseline built from part of the data would be wrong."""
        if len(rows) > self.cfg.ueba_max_rows:
            raise RuntimeError("%s returned more than UEBA_MAX_ROWS=%d rows: raise it, shorten UEBA_BASELINE_DAYS, or narrow the detection (nothing was concluded from partial data)" % (what, self.cfg.ueba_max_rows))
        return rows

    def _run_row(self, detection, kind, status, started, **kw):
        row = {"run_id": "ur-%s-%s-%d" % (kind[:1], detection[:12], int(self.now() * 1000)), "ts": fmt_ts(self.now()), "detection": detection, "kind": kind, "status": status, "candidates": 0, "evaluated": 0,
               "insufficient": 0, "suppressed": 0, "findings": 0, "telemetry_stale": 0, "data_through": fmt_ts(0), "duration_ms": int((time.time() - started) * 1000), "error": "", "detail": ""}
        row.update(kw)
        row["error"] = str(row["error"])[:500]
        return row

    def _window(self):
        """Baseline window [start, end): `lag` before now, so the newest hours (where an incident may be in progress) are not part of what is called normal."""
        end = self.now() - self.cfg.ueba_baseline_lag_h * 3600
        return end - self.cfg.ueba_baseline_days * 86400, end

    def _classify(self, user):
        return st.user_class(user, self.cfg)

    def _entity(self, user, asset_id):
        return st.user_entity_id(user, asset_id, self.cfg.ueba_user_scope)

    def _merge_users(self, rows, key_extra):
        """Merge raw user spellings into one entity (alice, ALICE, CORP\\alice -> alice). Returns {(entity_id, extra...): [rows]} for users that are identities."""
        out = defaultdict(list)
        for r in rows:
            if self._classify(r["user"]) == "ignored":
                continue
            out[(self._entity(r["user"], r["asset_id"]),) + tuple(r[k] for k in key_extra)].append(r)
        return out

    # ================================================================ baselines
    def baseline_due(self, detection, force=False):
        if force:
            return True
        meta = self.src.baseline_meta(detection)
        age = self.now() - float(meta.get("at") or 0)
        return age >= self.cfg.ueba_baseline_refresh_h * 3600 or meta.get("h") != st.config_hash(self.cfg, detection)

    def build_baselines(self, detection):
        """-> list of ueba_baselines rows (also returned in dry-run). Bounded by UEBA_MAX_ENTITIES, newest data excluded by the lag."""
        c = self.cfg
        ws, we = self._window()
        base = {"detection": detection, "window_start": fmt_ts(ws), "window_end": fmt_ts(we), "window_days": c.ueba_baseline_days, "config_hash": st.config_hash(c, detection), "version": st.VERSION,
                "computed_at": fmt_ts(self.now())}
        out = []
        cap = c.ueba_max_rows + 1
        if detection in RATE_GROUPS:
            s = c.ueba_bucket_min * 60
            tele = self.src.telemetry_buckets(ws, we, s)
            per = defaultdict(lambda: defaultdict(int))
            meta = {}
            for key, rows in self._merge_users(self._capped(self.src.rate_counts(RATE_GROUPS[detection], ws, we, s, cap), detection + " baseline"), ()).items():
                for r in rows:
                    per[key[0]][int(r["bk"])] += int(r["n"])
                    meta[key[0]] = (r["asset_id"], r["hostname"], st.norm_user(r["user"]), int(r.get("synthetic") or 0))
            ranked = sorted(per, key=lambda e: -sum(per[e].values()))[:c.ueba_max_entities]
            for eid in ranked:
                asset, host, user, syn = meta[eid]
                b = st.rate_baseline(per[eid], tele.get(asset, set()), c.ueba_bucket_min, c.ueba_local_utc_offset_min, c.ueba_baseline_days, c.ueba_min_buckets, c.ueba_min_active_days)
                out.append(dict(base, entity_id=eid, entity_type="user", asset_id=asset, user=user, samples=b["samples"], events=b["events"], active_days=b["active_days"], quality=b["quality"], stats=jdump(b)))
        elif detection == "new_login_source":
            for key, rows in self._merge_users(self._capped(self.src.login_source_rows(ws, we, cap), "login source baseline"), ()).items():
                merged = defaultdict(lambda: {"n": 0, "days": 0})
                for r in rows:
                    m = merged[r["src_ip"]]
                    m["n"] += int(r["n"])
                    m["days"] = max(m["days"], int(r["days"]))
                b = st.source_baseline([{"src_ip": ip, "n": v["n"], "days": v["days"]} for ip, v in merged.items()], c.ueba_baseline_days, c.ueba_min_logins, c.ueba_min_active_days, c.ueba_max_known_sources)
                r0 = rows[0]
                out.append(dict(base, entity_id=key[0], entity_type="user", asset_id=r0["asset_id"], user=st.norm_user(r0["user"]), samples=b["samples"], events=b["events"], active_days=b["active_days"],
                                quality=b["quality"], stats=jdump(b)))
            out = sorted(out, key=lambda r: -r["samples"])[:c.ueba_max_entities]
        elif detection == "unusual_login_hour":
            for key, rows in self._merge_users(self._capped(self.src.login_hour_rows(ws, we, c.ueba_local_utc_offset_min, cap), "login hour baseline"), ()).items():
                b = st.hour_baseline([{"we": r["wkend"], "hour": r["hour"], "n": r["n"], "days": r["days"]} for r in rows], c.ueba_baseline_days, c.ueba_local_utc_offset_min, c.ueba_min_logins, c.ueba_min_active_days)
                r0 = rows[0]
                out.append(dict(base, entity_id=key[0], entity_type="user", asset_id=r0["asset_id"], user=st.norm_user(r0["user"]), samples=b["samples"], events=b["events"], active_days=b["active_days"],
                                quality=b["quality"], stats=jdump(b)))
            out = sorted(out, key=lambda r: -r["samples"])[:c.ueba_max_entities]
        elif detection == "rare_process":
            names = defaultdict(list)
            for r in self._capped(self.src.process_baseline_rows(ws, we, cap), "process baseline"):
                names[r["asset_id"]].append({"name": r["name"], "snaps": int(r["snaps"])})
            for h_ in self.src.process_host_stats(ws, we)[:c.ueba_max_entities]:
                b = st.process_baseline(names.get(h_["asset_id"], []), int(h_["snapshots"]), int(h_["days"]), c.ueba_baseline_days, c.ueba_host_min_snapshots, c.ueba_min_active_days)
                out.append(dict(base, entity_id=st.host_entity_id(h_["asset_id"]), entity_type="host", asset_id=h_["asset_id"], user="", samples=b["samples"], events=b["events"], active_days=b["active_days"],
                                quality=b["quality"], stats=jdump(b)))
        return out

    def baseline_tick(self, detection, force=False):
        started = time.time()
        if not self.baseline_due(detection, force):
            return None
        with self.locked("baseline-" + detection) as got:
            if not got:
                self.store.insert("ueba_runs", [self._run_row(detection, "baseline", "skipped_locked", started)])
                return None
            try:
                rows = self.build_baselines(detection)
                q = Counter(r["quality"] for r in rows)
                if rows:
                    for i in range(0, len(rows), 500):
                        self.store.insert("ueba_baselines", rows[i:i + 500])
                self.report.setdefault(detection, {})["baselines"] = dict(q, total=len(rows))
                run = self._run_row(detection, "baseline", "ok" if rows else "no_data", started, candidates=len(rows), evaluated=q.get("sufficient", 0), insufficient=len(rows) - q.get("sufficient", 0),
                                    data_through=fmt_ts(self._window()[1]), detail=jdump(dict(q)))
                self.store.insert("ueba_runs", [run])
                return rows
            except Exception as e:
                self.stats["last_error"] = "%s baseline: %s" % (detection, str(e)[:200])
                log.warning("baseline for %s failed: %s", detection, str(e)[:200])
                self.store.insert("ueba_runs", [self._run_row(detection, "baseline", "error", started, error=str(e))])
                return None

    # ================================================================ detections
    def _finding(self, detection, entity_id, entity_type, asset_id, hostname, user, ws, we, comp, observed, baseline, reason, evidence_ids, evidence_kind, key, synthetic, samples, min_samples, bl_row):
        c = self.cfg
        sc = st.compose(comp, self.weights, st.quality_factor(samples, min_samples))
        if sc["score"] < c.ueba_min_score:
            return None, "below_score"
        bstats = bl_row
        conf = st.confidence_for(samples, min_samples, int(bstats.get("active_days", 0)), c.ueba_baseline_days)
        return {"finding_id": st.finding_id(detection, entity_id, key), "ts": fmt_ts(self.now()), "first_seen": fmt_ts(self.now()), "detection": detection, "entity_id": entity_id, "entity_type": entity_type,
                "asset_id": asset_id, "hostname": hostname or "", "user": user, "window_start": fmt_ts(ws), "window_end": fmt_ts(we), "score": sc["score"], "severity": st.severity_for(sc["score"]),
                "confidence": conf, "title": TITLES[detection] + (": " + user if user else ""), "reason": reason, "observed": jdump(observed), "baseline": jdump(baseline), "components": jdump(sc["components"]),
                "evidence_ids": list(evidence_ids)[:EVIDENCE_MAX], "evidence_kind": evidence_kind, "mitre_ids": MITRE[detection], "mode": c.ueba_mode, "alert_state": "", "alert_id": "",
                "detector": st.DETECTOR, "synthetic": int(synthetic or 0)}, "ok"

    def detect_rate(self, detection, sups, counts):
        c = self.cfg
        s = c.ueba_bucket_min * 60
        we = st.bucket_of(self.now() - INGEST_LAG_S, c.ueba_bucket_min)
        last = self.src.last_run(detection, "detect")
        ws = max(float(last["through"]) if last and float(last["through"]) > 0 else we - 3 * s, we - 12 * s, we - 3600 * 2)
        if we <= ws:
            return [], 0
        rows = self._capped(self.src.rate_counts(RATE_GROUPS[detection], ws, we, s, c.ueba_max_rows + 1), detection)
        min_events = c.ueba_failed_min_events if detection == "failed_login_burst" else c.ueba_priv_min_events
        groups = self._merge_users([r for r in rows], ())
        cand = {}
        for key, rs in groups.items():
            per = defaultdict(int)
            for r in rs:
                per[int(r["bk"])] += int(r["n"])
            cand[key[0]] = (rs[0], per)
        bls = self.src.load_baselines(detection, list(cand))
        out, counts_ = [], counts
        success_users = set()
        if detection == "failed_login_burst":
            for l in self._capped(self.src.recent_logins(ws, we, c.ueba_max_rows + 1), "recent logins"):
                success_users.add(self._entity(l["user"], l["asset_id"]))
        for eid, (r0, per) in cand.items():
            if self._classify(r0["user"]) == "ignored":
                continue
            hot = sorted((bk, n) for bk, n in per.items() if n >= min_events)      # only a bucket that reaches the minimum count can be evaluated at all
            if not hot:
                continue
            counts_["candidates"] += 1
            bl = bls.get(eid)
            bstats = json.loads(bl["stats"]) if bl else None
            best = None
            for bk, n in hot:
                ev = st.evaluate_rate(bstats, n, bk, min_events, c.ueba_tail_alpha, c.ueba_local_utc_offset_min)
                if ev["state"] == "anomalous" and (best is None or best[0] != "anomalous" or n > best[3]):
                    best = ("anomalous", ev, bk, n)
                elif ev["state"] == "insufficient" and (best is None or best[0] == "within_baseline"):
                    best = ("insufficient", ev, bk, n)
                elif ev["state"] == "within_baseline" and best is None:
                    best = ("within_baseline", ev, bk, n)
            if best[0] == "insufficient":
                counts_["insufficient"] += 1
                continue
            counts_["evaluated"] += 1
            if best[0] != "anomalous":
                continue
            state, ev, bk, n = best
            if state == "insufficient":
                counts_["insufficient"] += 1
                continue
            sup = st.is_suppressed(sups, detection, eid, "*", self.now())
            if sup:
                counts_["suppressed"] += 1
                continue
            lam, tail = ev["expected"], ev["tail"]
            user = st.norm_user(r0["user"])
            after = detection == "failed_login_burst" and eid in success_users
            ratio = (n + 1.0) / (lam + 1.0)
            comp = [("deviation", st.clamp(math.log2(ratio) / 5.0), "%d events in one %d-minute bucket against about %.2f expected for this account in a bucket like this (%.1fx)" % (n, c.ueba_bucket_min, lam, ratio)),
                    ("rarity", st.clamp(-math.log10(max(tail, 1e-12)) / 8.0), "if the account behaved as usual a count this high would occur with probability about %.2g per bucket" % tail),
                    ("volume", st.clamp(n / float(min_events * 5)), "%d events (the detection needs at least %d)" % (n, min_events)),
                    ("context", 1.0 if after else 0.4, "a successful login by the same account followed in the window" if after else
                     ("no successful login by this account was seen in the window" if detection == "failed_login_burst" else "no further context is available in the telemetry"))]
            bucket_start, bucket_end = bk, bk + s
            ids = self.src.evidence_events(RATE_GROUPS[detection], r0["user"], r0["asset_id"], bucket_start, bucket_end, EVIDENCE_MAX)
            observed = {"count": n, "bucket_minutes": c.ueba_bucket_min, "bucket_start": fmt_ts(bucket_start), "successful_login_followed": bool(after) if detection == "failed_login_burst" else None}
            baseline = {"quality": bstats["quality"], "samples": bstats["samples"], "active_days": bstats["active_days"], "window_days": bstats["window_days"], "expected_per_bucket": ev["expected"],
                        "tail_probability": tail, "reference_p99_or_max": ev["reference"], "seasonality_cell": ev["cell"], "seasonal": ev["seasonal"], "computed_at": bl["computed_at"] if bl else None}
            what = "failed logins" if detection == "failed_login_burst" else "privilege-related events (sudo / su / account changes)"
            reason = ("%s: %d %s in %d minutes (%s UTC). This account normally has about %.2f in a bucket like this, and a count this high would be expected with probability about %.2g. "
                      "This is a deviation from the account's own history, not a finding that anyone was compromised." % (user, n, what, c.ueba_bucket_min, fmt_ts(bucket_start)[:16], lam, tail))
            f, why = self._finding(detection, eid, "user", r0["asset_id"], r0["hostname"], user, bucket_start, bucket_end, comp, observed, baseline, reason, ids, "events",
                                   "%s" % fmt_ts(bucket_start)[:13], r0.get("synthetic"), bstats["samples"], c.ueba_min_buckets, bstats)
            if f:
                out.append(f)
        return out, we

    def detect_new_source(self, sups, counts):
        c = self.cfg
        we = self.now() - INGEST_LAG_S
        last = self.src.last_run("new_login_source", "detect")
        ws = max(float(last["through"]) if last and float(last["through"]) > 0 else we - 900, we - 7200)
        rows = [r for r in self._capped(self.src.recent_logins(ws, we, c.ueba_max_rows + 1), "recent logins") if (r.get("src_ip") or "") not in st.LOOPBACK]
        by = defaultdict(list)
        for r in rows:
            if self._classify(r["user"]) in ("ignored", "service", "shared"):
                continue
            by[(self._entity(r["user"], r["asset_id"]), r["src_ip"])].append(r)
        bls = self.src.load_baselines("new_login_source", list({k[0] for k in by}))
        out = []
        for (eid, ip), rs in by.items():
            counts["candidates"] += 1
            bl = bls.get(eid)
            bstats = json.loads(bl["stats"]) if bl else None
            ev = st.evaluate_new_source(bstats, ip)
            if ev["state"] == "insufficient":
                counts["insufficient"] += 1
                continue
            counts["evaluated"] += 1
            if ev["state"] != "anomalous":
                continue
            key = ev["subnet"] or ip
            if st.is_suppressed(sups, "new_login_source", eid, key, self.now()):
                counts["suppressed"] += 1
                continue
            r0, n = rs[0], len(rs)
            pub = ev["public"]
            comp = [("deviation", 1.0 if ev["new_subnet"] else 0.5, "the address and its network are both new to this account" if ev["new_subnet"] else "a new address inside a network this account has used before (%s)" % key),
                    ("rarity", st.clamp(1.0 - bstats["distinct_sources"] / float(c.ueba_max_known_sources)), "this account normally uses only %d distinct source address(es) (limit for 'predictable': %d)" % (bstats["distinct_sources"], c.ueba_max_known_sources)),
                    ("volume", st.clamp(n / 5.0), "%d successful login(s) from this address in the window" % n),
                    ("context", 1.0 if pub else (0.3 if pub is False else 0.5), "the address is public (internet)" if pub else ("the address is private (internal network)" if pub is False else "the address type could not be determined"))]
            observed = {"src_ip": ip, "subnet": ev["subnet"], "new_subnet": ev["new_subnet"], "public": pub, "logins": n, "first": fmt_ts(min(float(x["ts_epoch"]) for x in rs))}
            baseline = {"quality": bstats["quality"], "samples": bstats["samples"], "active_days": bstats["active_days"], "window_days": bstats["window_days"], "distinct_sources": bstats["distinct_sources"],
                        "known_sources": bstats["sources"][:10], "computed_at": bl["computed_at"]}
            user = st.norm_user(r0["user"])
            reason = ("%s logged in successfully from %s, an address not seen for this account in the last %d days (%d logins from %d address(es) known). This is a NEW ADDRESS, not a location: "
                      "no geolocation is available, and addresses change legitimately (VPN, DHCP, new device). It is not a finding that the login was malicious." %
                      (user, ip, bstats["window_days"], bstats["samples"], bstats["distinct_sources"]))
            f, _ = self._finding("new_login_source", eid, "user", r0["asset_id"], r0["hostname"], user, float(rs[0]["ts_epoch"]), float(rs[-1]["ts_epoch"]) + 1, comp, observed, baseline, reason,
                                 [x["event_id"] for x in rs], "events", key, r0.get("synthetic"), bstats["samples"], c.ueba_min_logins, bstats)
            if f:
                out.append(f)
        return out, we

    def detect_login_hour(self, sups, counts):
        c = self.cfg
        we = self.now() - INGEST_LAG_S
        last = self.src.last_run("unusual_login_hour", "detect")
        ws = max(float(last["through"]) if last and float(last["through"]) > 0 else we - 900, we - 7200)
        by = defaultdict(list)
        for r in self._capped(self.src.recent_logins(ws, we, c.ueba_max_rows + 1), "recent logins"):
            if self._classify(r["user"]) in ("ignored", "service", "shared"):
                continue
            ld = st.local(float(r["ts_epoch"]), c.ueba_local_utc_offset_min)
            by[(self._entity(r["user"], r["asset_id"]), ld.strftime("%Y-%m-%d"), ld.hour)].append(r)
        bls = self.src.load_baselines("unusual_login_hour", list({k[0] for k in by}))
        out = []
        for (eid, day, hour), rs in by.items():
            counts["candidates"] += 1
            bl = bls.get(eid)
            bstats = json.loads(bl["stats"]) if bl else None
            ld = st.local(float(rs[0]["ts_epoch"]), c.ueba_local_utc_offset_min)
            ev = st.evaluate_login_hour(bstats, hour, ld.weekday() >= 5)
            if ev["state"] == "insufficient":
                counts["insufficient"] += 1
                continue
            counts["evaluated"] += 1
            if ev["state"] != "anomalous":
                continue
            key = "%s:%02d" % (day, hour)
            if st.is_suppressed(sups, "unusual_login_hour", eid, "*", self.now()):
                counts["suppressed"] += 1
                continue
            r0, n = rs[0], len(rs)
            pub = any(st.is_public(x.get("src_ip")) for x in rs)
            comp = [("deviation", st.clamp(1.0 - ev["share"] / ev["min_share"]), "%.1f%% of this account's logins fall within an hour of %02d:00 (threshold %.0f%%)" % (100 * ev["share"], hour, 100 * ev["min_share"])),
                    ("rarity", st.clamp(1.0 - ev["share"]), "the account's logins are concentrated in %d hour(s) of the day" % bstats["hours_covering_90pct"]),
                    ("volume", st.clamp(n / 3.0), "%d login(s) in that hour" % n),
                    ("context", st.clamp(0.4 + (0.4 if ev["weekend_unusual"] else 0.0) + (0.2 if pub else 0.0)),
                     "; ".join(x for x in (["weekend login by an account that rarely logs in on weekends (%.1f%% of its logins)" % (100 * ev["weekend_share"]) if ev["weekend_unusual"] else "", "from a public address" if pub else ""]) if x) or "no further context is available")]
            observed = {"local_hour": hour, "local_date": day, "utc_offset_min": c.ueba_local_utc_offset_min, "logins": n, "weekend": ld.weekday() >= 5, "src_ips": sorted({x.get("src_ip") for x in rs if x.get("src_ip")})[:5]}
            baseline = {"quality": bstats["quality"], "samples": bstats["samples"], "active_days": bstats["active_days"], "window_days": bstats["window_days"], "hour_histogram": bstats["hours"],
                        "hours_covering_90pct": bstats["hours_covering_90pct"], "share_near_hour": ev["share"], "computed_at": bl["computed_at"]}
            user = st.norm_user(r0["user"])
            reason = ("%s logged in at %02d:00 local time (UTC%+d:%02d). Only %.1f%% of this account's %d logins in the last %d days were at that hour or an adjacent one. Working hours differ between people "
                      "and over time; this is a deviation from the account's own pattern, not a finding of misuse." % (user, hour, c.ueba_local_utc_offset_min // 60, abs(c.ueba_local_utc_offset_min) % 60,
                                                                                100 * ev["share"], bstats["samples"], bstats["window_days"]))
            f, _ = self._finding("unusual_login_hour", eid, "user", r0["asset_id"], r0["hostname"], user, float(rs[0]["ts_epoch"]), float(rs[-1]["ts_epoch"]) + 1, comp, observed, baseline, reason,
                                 [x["event_id"] for x in rs], "events", key, r0.get("synthetic"), bstats["samples"], c.ueba_min_logins, bstats)
            if f:
                out.append(f)
        return out, we

    def detect_rare_process(self, sups, counts):
        c = self.cfg
        we = self.now()
        ws = we - max(1800, 2 * c.ueba_interval_s)
        rows = [r for r in self._capped(self.src.recent_processes(ws, we, c.ueba_max_rows + 1), "recent processes") if int(r["snaps"]) >= 1]
        bls = self.src.load_baselines("rare_process", list({st.host_entity_id(r["asset_id"]) for r in rows}))
        bws, bwe = self._window()
        names = sorted({r["name"] for r in rows})
        prevalence, fleet = self.src.fleet_prevalence(names[:2000], bws, bwe)
        out = []
        for r in rows:
            eid = st.host_entity_id(r["asset_id"])
            bl = bls.get(eid)
            bstats = json.loads(bl["stats"]) if bl else None
            counts["candidates"] += 1
            ev = st.evaluate_rare_process(bstats, r["name"], int(r["snaps"]), prevalence.get(r["name"], 0), fleet, c.ueba_process_min_snapshots, c.ueba_rare_fleet_pct, c.ueba_min_fleet_hosts)
            if ev["state"] == "insufficient":
                counts["insufficient"] += 1
                continue
            counts["evaluated"] += 1
            if ev["state"] != "anomalous":
                continue
            if st.is_suppressed(sups, "rare_process", eid, r["name"], self.now()):
                counts["suppressed"] += 1
                continue
            susp = st.suspicious_path(r.get("exe"))
            prev = ev["prevalence"]
            comp = [("deviation", 1.0, "'%s' was not seen on this host in the %d-day baseline (%d programs known)" % (r["name"], bstats["window_days"], bstats["distinct_names"])),
                    ("rarity", st.clamp(1.0 - prev) if ev["fleet_known"] and prev is not None else 0.5,
                     "it runs on %d of %d hosts (%.0f%%)" % (ev["fleet_hosts"], ev["fleet_size"], 100 * (prev or 0)) if ev["fleet_known"] else "too few hosts (%d, need %d) to say how common it is across the fleet" % (ev["fleet_size"], c.ueba_min_fleet_hosts)),
                    ("volume", st.clamp(int(r["snaps"]) / 10.0), "present in %d process snapshot(s)" % int(r["snaps"])),
                    ("context", 1.0 if susp else 0.4, "its executable path is in a temporary or user-writable location (%s)" % (r.get("exe") or "")[:120] if susp else "its executable path is not in a temporary location")]
            observed = {"process": r["name"], "exe": (r.get("exe") or "")[:300], "user": r.get("user") or "", "snapshots": int(r["snaps"]), "first_seen_epoch": r["first_epoch"]}
            baseline = {"quality": bstats["quality"], "samples": bstats["samples"], "active_days": bstats["active_days"], "window_days": bstats["window_days"], "distinct_names": bstats["distinct_names"],
                        "fleet_hosts": ev["fleet_hosts"], "fleet_size": ev["fleet_size"], "computed_at": bl["computed_at"]}
            reason = ("A program named '%s' is running on this host that was not seen on it in the last %d days, and %s. New software has many legitimate causes (installs, updates, admin work); "
                      "this is a deviation from the host's own history, not a finding that the program is malicious. The command line is deliberately not read or stored." %
                      (r["name"], bstats["window_days"], ("only %d of %d hosts run it" % (ev["fleet_hosts"], ev["fleet_size"])) if ev["fleet_known"] else "the fleet is too small to say how common it is"))
            f, _ = self._finding("rare_process", eid, "host", r["asset_id"], r.get("hostname") or "", "", float(r["first_epoch"]), we, comp, observed, baseline, reason, list(r.get("snapshot_ids") or []),
                                 "process_snapshot", r["name"], 0, bstats["samples"], c.ueba_host_min_snapshots, bstats)
            if f:
                out.append(f)
        return out, we

    def detect_tick(self, detection):
        started = time.time()
        with self.locked("detect-" + detection) as got:
            if not got:
                self.store.insert("ueba_runs", [self._run_row(detection, "detect", "skipped_locked", started)])
                return None
            counts = {"candidates": 0, "evaluated": 0, "insufficient": 0, "suppressed": 0}
            try:
                sups = self.src.suppressions()
                if detection in RATE_GROUPS:
                    findings, through = self.detect_rate(detection, sups, counts)
                elif detection == "new_login_source":
                    findings, through = self.detect_new_source(sups, counts)
                elif detection == "unusual_login_hour":
                    findings, through = self.detect_login_hour(sups, counts)
                else:
                    findings, through = self.detect_rare_process(sups, counts)
                findings = findings[:self.cfg.ueba_max_findings_per_run]
                self.persist(findings)
                stale, total = (0, 0)
                try:
                    stale, total = self.src.stale_assets(self.now(), self.cfg.ueba_stale_telemetry_min)
                except Exception:
                    pass
                self.report.setdefault(detection, {})["detect"] = dict(counts, findings=len(findings))
                status = "ok" if (counts["candidates"] or through) else "no_data"
                run = self._run_row(detection, "detect", status, started, findings=len(findings), telemetry_stale=stale, data_through=fmt_ts(through or self.now()),
                                    detail=jdump({"assets_reporting": total, "stale_minutes": self.cfg.ueba_stale_telemetry_min}), **counts)
                self.store.insert("ueba_runs", [run])
                self.stats["findings"] += len(findings)
                return findings
            except Exception as e:
                self.stats["last_error"] = "%s detect: %s" % (detection, str(e)[:200])
                log.warning("detection %s failed: %s", detection, str(e)[:200])
                self.store.insert("ueba_runs", [self._run_row(detection, "detect", "error", started, error=str(e), **counts)])
                return None

    # ================================================================ findings and the optional alert path
    def persist(self, findings):
        if not findings:
            return
        old = self.src.existing_findings([f["finding_id"] for f in findings])
        esc = self.src.escalated([f["finding_id"] for f in findings])
        rows = []
        for f in findings:
            o = old.get(f["finding_id"])
            if o:
                f["first_seen"] = o["first_seen"]
                f["alert_state"], f["alert_id"] = o.get("alert_state") or "", o.get("alert_id") or ""
            decision, level = alert_gate(f, self.cfg, escalated=f["finding_id"] in esc)
            if f["alert_state"] != "alerted":
                if decision == "would_alert" and self.cfg.ueba_mode == "alerts":
                    decision, aid = self._try_alert(f, level, f["finding_id"] in esc)
                    f["alert_state"], f["alert_id"] = decision, aid
                else:
                    f["alert_state"] = decision if decision != "would_alert" else "would_alert"
            self.decisions[f["alert_state"] or "none"] += 1
            rows.append(f)
        self.store.insert("ueba_findings", rows)

    def _try_alert(self, f, level, escalated):
        alert = build_alert(f, level, fmt_ts(self.now()), escalated)
        try:
            if self.src.alert_exists(alert["alert_id"]):
                return "alerted", alert["alert_id"]
            same, hourly = self.src.alert_counts(f.get("user") or "", f["asset_id"], "ueba-" + f["detection"], self.cfg.ueba_alert_dedup_hours)
            if same and not escalated:
                return "suppressed_duplicate", ""
            if hourly >= self.cfg.ueba_alert_max_per_hour:
                return "rate_limited", ""
            self.store.insert("alerts", [alert])
            self.stats["alerts"] += 1
            return "alerted", alert["alert_id"]
        except Exception as e:           # the finding stays stored; the state says why there is no alert
            log.warning("UEBA alert not written: %s", str(e)[:150])
            return "alert_write_failed", ""

    # ================================================================ loop
    def enabled_detections(self):
        return [d for d in DETECTIONS if d in self.cfg.ueba_detections]

    def tick(self, force_baselines=False):
        if self.cfg.ueba_mode == "off":
            return 0
        self.stats["ticks"] += 1
        try:
            missing = self.src.schema_missing()
        except Exception as e:
            missing = ["(could not check: %s)" % str(e)[:80]]
        if missing:
            self.stats["schema"] = "missing: " + ", ".join(missing)
            log.warning("UEBA waiting for migration 013 (missing %s)", ", ".join(missing))
            return 0
        self.stats["schema"] = "ok"
        n = 0
        for d in self.enabled_detections():
            if self.stop.is_set():
                break
            self.baseline_tick(d, force_baselines)
            r = self.detect_tick(d)
            n += len(r or [])
        self.stats["last_tick"] = int(time.time())
        return n

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as e:
                self.stats["last_error"] = str(e)[:200]
                log.warning("UEBA tick failed: %s", str(e)[:200])
            self.stop.wait(self.cfg.ueba_interval_s)

    def public_stats(self):
        return dict(self.stats, runs=dict(self.stats["runs"]), mode=self.cfg.ueba_mode, detections=self.enabled_detections(), alert_decisions=dict(self.decisions), version=st.VERSION)


# ================================================================== command line: initialise baselines / run once, with a dry run that writes nothing
def main(argv=None):
    import argparse
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from aiconfig import load_config
    from siemcommon.ch import CH
    from siemcommon.config import env
    ap = argparse.ArgumentParser(description="UEBA: initialise baselines or run the detections once. Findings are never back-filled: only baselines are built from history.")
    ap.add_argument("command", choices=["init-baselines", "run-once", "status"])
    ap.add_argument("--detection", action="append", choices=list(DETECTIONS), help="only these (default: every enabled detection)")
    ap.add_argument("--dry-run", action="store_true", help="read and compute, print what WOULD be written, write nothing")
    ap.add_argument("--days", type=int, help="baseline window in days for this run (default UEBA_BASELINE_DAYS)")
    a = ap.parse_args(argv)
    cfg = load_config()
    if a.days:
        cfg.ueba_baseline_days = max(3, min(a.days, 60))
    ch = CH(user=env("CH_AI_USER", "siem_ai"), password=env("CH_AI_PASSWORD", required=True), database="siem")      # inserts use bare table names: "default" made init-baselines/run-once fail with UNKNOWN_TABLE
    eng = Engine(cfg, ch, dry_run=a.dry_run)
    dets = a.detection or eng.enabled_detections()
    missing = eng.src.schema_missing()
    if missing:
        print("UEBA tables missing: %s. Apply db/clickhouse/migrations/013_ueba.sql first." % ", ".join(missing))
        return 1
    if a.command == "status":
        for d in dets:
            print("%-26s baselines: %s  detect: %s" % (d, eng.src.baseline_meta(d), eng.src.last_run(d, "detect")))
        return 0
    for d in dets:
        if a.command == "init-baselines":
            rows = eng.baseline_tick(d, force=True) or []
            q = Counter(r["quality"] for r in rows)
            print("%-26s %5d entities: %s%s" % (d, len(rows), ", ".join("%s=%d" % kv for kv in sorted(q.items())) or "none", "   (dry run: nothing written)" if a.dry_run else ""))
        else:
            fs = eng.detect_tick(d) or []
            print("%-26s %d finding(s)%s" % (d, len(fs), "   (dry run: nothing written)" if a.dry_run else ""))
            for f in fs[:10]:
                print("    %s score=%s %s: %s" % (f["severity"], f["score"], f["entity_id"], f["reason"][:140]))
    print(("DRY RUN, nothing was written. Would write: %s" if a.dry_run else "written: %s") % (dict(eng.store.written) or "nothing"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
