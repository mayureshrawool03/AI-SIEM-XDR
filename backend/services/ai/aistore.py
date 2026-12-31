"""Queue and report storage in ClickHouse. A job is a row keyed by job_id; every state change inserts a full new row and the newest wins
(ReplacingMergeTree, read with FINAL). There is a single worker, so claiming a job needs no cross-process locking."""
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

PRIORITY = {"critical": 100, "high": 60, "medium": 30, "low": 10}


def ts(dt=None):
    dt = dt or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (dt.microsecond // 1000)


def _after(seconds):
    return ts(datetime.now(timezone.utc) + timedelta(seconds=seconds))


class Store(object):
    def __init__(self, ch):
        self.ch = ch

    # ---- queue
    def enqueue(self, group_key, anchor, meta, state_key, priority, trigger, prompt_version, schema_version, requested_by=""):
        jid = uuid.uuid4().hex[:20]
        now = ts()
        self.ch.insert("ai_jobs", [{"job_id": jid, "group_key": group_key, "anchor_alert_id": anchor, "asset_id": meta["asset_id"], "hostname": meta.get("hostname", ""), "rule_id": meta["rule_id"],
                                    "description": meta.get("description", "")[:300], "level": meta["level"], "alert_count": meta["alert_count"], "state_key": state_key, "status": "pending", "priority": priority,
                                    "trigger": trigger, "requested_by": requested_by, "attempts": 0, "next_attempt_ts": now, "locked_until": "1970-01-01 00:00:00.000", "error_kind": "", "error": "",
                                    "prompt_version": prompt_version, "schema_version": schema_version, "created_ts": now, "updated_ts": now, "synthetic": meta.get("synthetic", 0)}])
        return jid

    def has_open(self, group_key):
        r = self.ch.query("SELECT count() AS n FROM siem.ai_jobs FINAL WHERE group_key = {g:String} AND (status = 'pending' OR (status = 'running' AND locked_until > now64(3)))", {"g": group_key})
        return int(r[0]["n"]) > 0

    def pending_count(self):
        return int(self.ch.query("SELECT count() AS n FROM siem.ai_jobs FINAL WHERE status IN ('pending', 'running')")[0]["n"])

    def claim(self, n, lock_s):
        rows = self.ch.query("SELECT * FROM siem.ai_jobs FINAL WHERE (status = 'pending' AND next_attempt_ts <= now64(3)) OR (status = 'running' AND locked_until < now64(3)) ORDER BY priority DESC, created_ts LIMIT {n:UInt32}", {"n": n})
        out = []
        for r in rows:
            r["status"], r["attempts"], r["locked_until"], r["updated_ts"] = "running", int(r["attempts"]) + 1, _after(lock_s), ts()
            out.append(r)
        if out:
            self.ch.insert("ai_jobs", out)
        return out

    def _update(self, job, **kw):
        row = dict(job)
        row.update(kw)
        row["updated_ts"] = ts()
        self.ch.insert("ai_jobs", [row])
        return row

    def fail(self, job, kind, msg, retry_in=None, connection=False, max_attempts=3):
        """connection=True (an outage / missing model) does not consume an attempt and waits up to 24 h; otherwise the job is retried until max_attempts."""
        attempts = int(job["attempts"])
        age = time.time() - datetime.strptime(job["created_ts"][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        if connection and age < 86400 and retry_in is not None:
            self._update(job, status="pending", attempts=max(0, attempts - 1), next_attempt_ts=_after(retry_in), locked_until="1970-01-01 00:00:00.000", error_kind=kind, error=msg[:300])
            return "retry"
        if retry_in is not None and attempts < max_attempts:
            self._update(job, status="pending", next_attempt_ts=_after(retry_in), locked_until="1970-01-01 00:00:00.000", error_kind=kind, error=msg[:300])
            return "retry"
        self._update(job, status="failed", locked_until="1970-01-01 00:00:00.000", error_kind=kind, error=msg[:300])
        return "failed"

    def complete(self, job, rep):
        self._update(job, status="completed", locked_until="1970-01-01 00:00:00.000", error_kind="", error="")
        row = {"report_id": job["job_id"], "group_key": job["group_key"], "anchor_alert_id": job["anchor_alert_id"], "asset_id": job["asset_id"], "hostname": job["hostname"], "rule_id": job["rule_id"], "description": job["description"],
               "level": job["level"], "alert_count": job["alert_count"], "state_key": job["state_key"], "ts": ts(), "trigger": job["trigger"], "synthetic": job.get("synthetic", 0)}
        for k in ("model", "model_digest", "prompt_version", "schema_version", "evidence_hash", "duration_ms", "prompt_tokens", "output_tokens"):
            row[k] = rep.get(k) or ("" if k not in ("duration_ms", "prompt_tokens", "output_tokens") else 0)
        for k in ("evidence", "refs", "sanitization", "result", "validation", "disagreement"):
            row[k] = json.dumps(rep.get(k) if rep.get(k) is not None else {}, separators=(",", ":"), default=str)
        self.ch.insert("ai_reports", [row])

    def release_running(self):
        """Graceful shutdown: running jobs go back to pending without consuming an attempt."""
        for r in self.ch.query("SELECT * FROM siem.ai_jobs FINAL WHERE status = 'running'"):
            self._update(r, status="pending", attempts=max(0, int(r["attempts"]) - 1), locked_until="1970-01-01 00:00:00.000", next_attempt_ts=ts())

    # ---- reads
    def latest_report(self, group_key):
        r = self.ch.query("SELECT report_id, state_key, level, prompt_version, ts FROM siem.ai_reports WHERE group_key = {g:String} ORDER BY ts DESC LIMIT 1", {"g": group_key})
        return r[0] if r else None

    def queue_stats(self):
        r = self.ch.query("SELECT countIf(status = 'pending') AS pending, countIf(status = 'running') AS running, countIf(status = 'failed' AND updated_ts > now() - INTERVAL 1 DAY) AS failed_24h, "
                          "countIf(status = 'completed' AND updated_ts > now() - INTERVAL 1 DAY) AS completed_24h, "
                          "if(countIf(status = 'pending') = 0, 0, dateDiff('second', minIf(created_ts, status = 'pending'), now64(3))) AS oldest_pending_age_sec FROM siem.ai_jobs FINAL")[0]
        return dict((k, int(v)) for k, v in r.items())
