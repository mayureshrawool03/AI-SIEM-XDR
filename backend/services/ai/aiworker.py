"""AI analysis worker. Detection, correlation and alerting do not depend on any of this: the worker only READS alerts and telemetry and writes an advisory
report next to them. It never changes a severity, status or notification, never lets the model touch the database or any infrastructure, and no API
request ever waits for the model (requests only queue a job)."""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from siemcommon.logutil import get_logger

import aischema
from aiclient import OllamaClient, OllamaError
from aiconfig import level_band
from aidetect import Detector
from ueba import Engine as UebaEngine
from incident_engine import IncidentEngine
from slack_notify import SlackNotifier, load_config as load_slack_config
from alert_tracker import AlertTracker, load_config as load_tracker_config
from aievidence import build, group_key
from aiprompt import PROMPT_VERSION
from aistore import PRIORITY, Store

log = get_logger("ai-worker")
CONN_KINDS = ("unavailable", "timeout", "circuit_open", "model_missing")


def _pct(xs, p):
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, int(p * len(s)))]


class Runtime(object):
    def __init__(self, cfg, ch, client=None):
        self.cfg = cfg
        self.ch = ch
        self.client = client or OllamaClient(cfg)
        self.store = Store(ch)
        self.detect = Detector(cfg, ch, self.client)     # AI anomaly detection: OFF unless AI_DETECT_ENABLED=true; writes only ai_findings/ai_detect_scans
        self.incidents = IncidentEngine(cfg, ch, self.client)   # incident correlation: reads alerts, writes only the incident tables
        self.ueba = UebaEngine(cfg, ch, lease_factory=self._ueba_lease)    # behavioural baselines + detections (docs/ueba.md): reads telemetry, writes only the ueba_* tables; needs no model
        # Slack delivery of incident alerts (docs/slack-notifications.md): reads incidents, writes only siem.slack_outbox; off unless a valid webhook is configured
        self.slack = SlackNotifier(load_slack_config(), ch, cfg, lease_factory=self._ueba_lease)
        # alert tracker + Jira (docs/alert-tracker.md): reads alerts, writes only its own tables; OFF unless TRACKER_ENABLED=true; Jira is a further switch (JIRA_ENABLED)
        self.tracker = AlertTracker(load_tracker_config(), ch, lease_factory=self._ueba_lease)
        self.stop = threading.Event()
        self.detect.stop = self.stop      # one shutdown signal for all loops
        self.incidents.stop = self.stop
        self.ueba.stop = self.stop
        self.slack.stop = self.stop
        self.tracker.stop = self.stop
        self.health = {"reachable": False, "model": {"present": False}, "error": "not checked yet", "models": []}
        self.health_at = 0
        self.errors = {}
        self.m = {"jobs_ok": 0, "jobs_failed": 0, "validation_failures": 0, "injection_flagged": 0, "last_success": 0, "last_error": "", "latencies": [], "scans": 0, "enqueued": 0, "skipped_queue_full": 0}
        self.thread = None
        self.detect_thread = None
        self.incident_thread = None
        self.ueba_thread = None
        self.slack_thread = None
        self.tracker_thread = None

    def _ueba_lease(self, name, ttl_s):
        """A database lease per UEBA job, so several ai replicas do not run the same baseline / detection (siemcommon.joblock, migration 012)."""
        from siemcommon.joblock import ClickHouseLockStore, Lease
        return Lease(ClickHouseLockStore(self.ch), name, ttl_s=ttl_s, settle_s=2.0)

    # ---- which alert groups get analysed: bounded, once per material change, never every event
    def scan_tick(self):
        if not (self.cfg.enabled and self.cfg.auto):
            return 0
        self.m["scans"] += 1
        rows = self.ch.query("SELECT asset_id, rule_id, any(hostname) AS hostname, max(level) AS lvl, count() AS n, argMax(alert_id, ts) AS anchor, any(description) AS description, max(synthetic) AS synthetic FROM siem.alerts "
                             "WHERE ts > now() - INTERVAL 6 HOUR AND level >= {m:UInt8} AND source != 'ai-detector' GROUP BY asset_id, rule_id ORDER BY lvl DESC, n DESC LIMIT {b:UInt32}", {"m": self.cfg.min_level, "b": self.cfg.scan_batch * 4})
        queued = 0
        for r in rows:
            if queued >= self.cfg.scan_batch:
                break
            gk, lvl, n = group_key(r["asset_id"], r["rule_id"]), int(r["lvl"]), int(r["n"])
            if self.store.has_open(gk):
                continue
            st = self.ch.query("SELECT argMax(status, updated_ts) AS s FROM siem.alert_status WHERE alert_id = {a:String}", {"a": r["anchor"]})
            if st and st[0]["s"] in ("resolved", "false_positive"):
                continue
            state_key = "%d:%d" % (lvl, n.bit_length())      # material change = level change or the count doubling
            last = self.store.latest_report(gk)
            if last:
                outdated = last["prompt_version"] != PROMPT_VERSION
                rose = lvl > int(last["level"])
                if last["state_key"] == state_key and not outdated:
                    continue
                if not rose and not outdated and self._age_seconds(last["ts"]) < self.cfg.reanalyze_sec:
                    continue
            pending = self.store.pending_count()
            if pending >= self.cfg.max_queue and lvl < 13:
                self.m["skipped_queue_full"] += 1
                continue
            if pending >= self.cfg.max_queue * 2:
                self.m["skipped_queue_full"] += 1
                continue
            self.store.enqueue(gk, r["anchor"], {"asset_id": r["asset_id"], "hostname": r["hostname"], "rule_id": r["rule_id"], "description": r["description"], "level": lvl, "alert_count": n, "synthetic": int(r["synthetic"])},
                               state_key, PRIORITY[level_band(lvl)], "auto", PROMPT_VERSION, aischema.SCHEMA_VERSION)
            queued += 1
            self.m["enqueued"] += 1
        return queued

    @staticmethod
    def _age_seconds(ts):
        from datetime import datetime, timezone
        try:
            return (datetime.now(timezone.utc) - datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)).total_seconds()
        except ValueError:
            return 0

    def enqueue_manual(self, alert_id, user):
        """An analyst asked for an analysis: insert a queue row and return at once."""
        if not self.cfg.enabled:
            return {"queued": False, "error": self.cfg.reason}
        a = (self.ch.query("SELECT asset_id, rule_id, hostname, description, level, synthetic, ts FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1", {"id": alert_id}) or [None])[0]
        if not a:
            return {"queued": False, "error": "alert not found", "not_found": True}
        gk = group_key(a["asset_id"], a["rule_id"])
        if self.store.has_open(gk):
            return {"queued": False, "note": "An analysis for this alert group is already queued or running.", "group_key": gk}
        g = self.ch.query("SELECT count() AS n, max(level) AS lvl FROM siem.alerts WHERE asset_id = {a:String} AND rule_id = {r:String} AND ts BETWEEN {ts:DateTime64(3)} - INTERVAL 6 HOUR AND {ts:DateTime64(3)} + INTERVAL 1 HOUR",
                          {"a": a["asset_id"], "r": a["rule_id"], "ts": a["ts"]})[0]
        lvl, n = int(g["lvl"] or a["level"]), int(g["n"])
        jid = self.store.enqueue(gk, alert_id, {"asset_id": a["asset_id"], "hostname": a["hostname"], "rule_id": a["rule_id"], "description": a["description"], "level": lvl, "alert_count": n, "synthetic": int(a["synthetic"])},
                                 "manual:%d" % int(time.time()), 90, "manual", PROMPT_VERSION, aischema.SCHEMA_VERSION, user)
        return {"queued": True, "job_id": jid, "group_key": gk, "note": "Queued. The AI worker analyses it in the background; the result appears on the alert. Detection and alerting do not wait for it."}

    def _backoff(self, attempt):
        return min(900, 30 * 2 ** max(0, attempt - 1))

    def run_job(self, job):
        if not self.cfg.enabled:
            return self.store.fail(job, "disabled", self.cfg.reason, None)
        try:
            built = build(self.ch, job["anchor_alert_id"], self.cfg.max_evidence_chars)
        except Exception as e:
            self.m["jobs_failed"] += 1
            return self.store.fail(job, "evidence_error", "evidence could not be prepared: %s" % str(e)[:160], 60)
        if not built:
            self.m["jobs_failed"] += 1
            return self.store.fail(job, "no_evidence", "the alert group has no usable evidence (not found, or larger than the limit after pruning)", None)
        self.m["injection_flagged"] += built["sanitization"]["injection_flagged"]
        try:
            res = self.client.chat(built["json"])
        except OllamaError as e:
            self.m["jobs_failed"] += 1
            self.m["last_error"] = ("%s: %s" % (e.kind, e)).replace("\n", " ")[:200]
            wait = 300 if e.kind == "model_missing" else (self.cfg.breaker_cooldown_s + 5 if e.kind == "circuit_open" else self._backoff(int(job["attempts"])))
            return self.store.fail(job, e.kind, str(e), wait, connection=e.kind in CONN_KINDS)
        v = aischema.validate_assessment(res["content"], self.cfg.max_response_chars)
        if not v["ok"]:
            self.m["validation_failures"] += 1
            self.m["jobs_failed"] += 1
            return self.store.fail(job, "invalid_response", "the model's reply failed validation: %s" % "; ".join(v["errors"][:3]), self._backoff(int(job["attempts"])))
        warnings = aischema.check_claims(v["value"], built["json"])
        dis = aischema.disagreement(v["value"], built["severity"])
        self.store.complete(job, {"model": res["model"], "model_digest": (self.health.get("model") or {}).get("digest", ""), "prompt_version": PROMPT_VERSION, "schema_version": aischema.SCHEMA_VERSION,
                                  "evidence_hash": built["hash"], "evidence": built["evidence"], "refs": built["refs"], "sanitization": built["sanitization"], "result": v["value"],
                                  "validation": {"ok": True, "warnings": warnings}, "disagreement": dis, "duration_ms": res["duration_ms"], "prompt_tokens": res.get("prompt_tokens"), "output_tokens": res.get("output_tokens")})
        self.m["jobs_ok"] += 1
        self.m["last_success"] = int(time.time())
        self.m["latencies"] = (self.m["latencies"] + [res["duration_ms"]])[-100:]
        log.info("analysis done group=%s model=%s dur=%dms warnings=%d", job["group_key"], res["model"], res["duration_ms"], len(warnings))
        return "completed"

    def run_tick(self):
        if not self.cfg.enabled:
            return 0
        jobs = self.store.claim(self.cfg.max_concurrent, self.cfg.timeout_s * (self.cfg.max_retries + 2) + 60)
        if not jobs:
            return 0

        def one(j):
            try:
                self.run_job(j)
            except Exception as e:      # a crashed job must never kill the worker
                log.error("analysis job crashed: %s", str(e)[:200])
                self.store.fail(j, "internal_error", str(e)[:200], 120)
        with ThreadPoolExecutor(max_workers=self.cfg.max_concurrent) as ex:
            list(ex.map(one, jobs))
        return len(jobs)

    def health_tick(self):
        self.health = self.client.health() if self.cfg.enabled else {"reachable": False, "model": {"present": False}, "error": self.cfg.reason, "models": []}
        self.health_at = int(time.time())

    def runtime(self):
        try:
            q = self.store.queue_stats()
        except Exception as e:
            q = None
            self.errors["queue"] = str(e)[:200]
        h = self.health
        return {"enabled": self.cfg.enabled, "reason": None if self.cfg.enabled else self.cfg.reason, "configured_model": self.cfg.model or None, "auto": self.cfg.auto,
                "worker_running": bool(self.thread and self.thread.is_alive()), "last_health_check_age_sec": int(time.time() - self.health_at) if self.health_at else None,
                "ollama": {"endpoint": self.cfg.base_url or None, "reachable": h.get("reachable"), "model": h.get("model"), "models_available": h.get("models", []), "error": h.get("error"), "circuit": self.client.circuit, "in_flight": self.client.active, "stats": self.client.stats},
                "runtime": {"last_success": self.m["last_success"] or None, "p50_ms": _pct(self.m["latencies"], 0.5), "p95_ms": _pct(self.m["latencies"], 0.95), "jobs_ok": self.m["jobs_ok"], "jobs_failed": self.m["jobs_failed"],
                            "validation_failures": self.m["validation_failures"], "injection_flagged": self.m["injection_flagged"], "last_error": self.m["last_error"] or None, "scans": self.m["scans"], "enqueued": self.m["enqueued"], "skipped_queue_full": self.m["skipped_queue_full"]},
                "queue": q, "versions": {"prompt": PROMPT_VERSION, "schema": aischema.SCHEMA_VERSION}, "limits": self.cfg.public(), "errors": self.errors,
                "detect": self.detect.public_stats(), "incidents": self.incidents.public_stats(), "ueba": self.ueba.public_stats(), "slack": self.slack.public_stats(), "tracker": self.tracker.public_stats(),
                "note": "Ollama is optional. When it is unavailable, detection, correlation and alerting continue unchanged; analyses are retried when it returns."}

    # ---- loop
    def _guard(self, name, fn):
        try:
            fn()
            self.errors.pop(name, None)
        except Exception as e:
            self.errors[name] = str(e)[:300]
            log.warning("%s failed: %s", name, str(e)[:200])

    def loop(self):
        last_health = last_scan = 0.0
        while not self.stop.is_set():
            now = time.time()
            if now - last_health > 30:
                last_health = now
                self._guard("health", self.health_tick)
            if now - last_scan > 30:
                last_scan = now
                self._guard("scan", self.scan_tick)
            self._guard("run", self.run_tick)
            self.stop.wait(3)
        try:
            self.store.release_running()
        except Exception:
            pass

    def start(self):
        self.thread = threading.Thread(target=self.loop, name="ai-worker", daemon=True)
        self.thread.start()
        if self.cfg.ueba_mode != "off":
            self.ueba_thread = threading.Thread(target=self.ueba.loop, name="ueba", daemon=True)
            self.ueba_thread.start()
        if self.cfg.incidents_enabled:
            self.incident_thread = threading.Thread(target=self.incidents.loop, name="incidents", daemon=True)
            self.incident_thread.start()
        if self.slack.cfg.enabled:          # also with the incident engine off: findings are delivered by the same loop
            self.slack_thread = threading.Thread(target=self.slack.loop, name="slack-notify", daemon=True)
            self.slack_thread.start()
        if self.tracker.cfg.tracker_enabled:
            self.tracker_thread = threading.Thread(target=self.tracker.loop, name="alert-tracker", daemon=True)
            self.tracker_thread.start()
        if self.cfg.enabled and self.cfg.detect_enabled:
            self.detect_thread = threading.Thread(target=self.detect.loop, name="ai-detect", daemon=True)
            self.detect_thread.start()
