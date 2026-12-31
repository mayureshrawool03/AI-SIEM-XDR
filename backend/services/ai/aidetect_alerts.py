"""Turns AI findings into alerts that the existing queue, severity bands, MITRE view, triage and alert-analysis workflows can use (docs/ai-detection.md).

Everything here is policy and mapping; it never talks to a model. A finding becomes an ALERT only when ALL of these hold (otherwise it stays a finding for review):
  - AI_DETECT_MODE is "alerts" (in "shadow" mode the same gates are evaluated and logged as would_alert / the reason, but nothing is written to alerts);
  - the statistical baseline was long enough (not cold start);
  - validation raised no warnings (no ungrounded claims, success/failure claims, command text, ...);
  - confidence is at least AI_DETECT_ALERT_MIN_CONFIDENCE (medium by default; low never alerts);
  - the risk score reaches AI_DETECT_ALERT_MIN_SCORE;
  - it is not a duplicate (same alert id, or an AI alert for the same host and category inside AI_DETECT_ALERT_DEDUP_HOURS);
  - the hourly cap AI_DETECT_ALERT_MAX_PER_HOUR is not reached.
Bounds: an AI-generated alert never exceeds level 12 (the 'critical' band starts at 13), carries the explicit label source = "ai-detector" + group "ai_generated" +
an "AI (unconfirmed)" description prefix, and its user / source address / process come from the CITED EVENT DATA, never from model text. No compliance tags are
set: the model cannot assert which regulatory requirement an event relates to, so compliance views do not include AI alerts."""
import hashlib
import json
import os
from collections import Counter

SOURCE = "ai-detector"
DETECTOR = "ai-detect/1"
PREFIX = "AI (unconfirmed): "
MAX_LEVEL = 12
LEVEL_STEPS = ((75, 12), (55, 10), (40, 7))     # risk score at least -> alert level (bands: 7-9 medium, 10-12 high)
CONF_RANK = {"low": 1, "medium": 2, "high": 3}
MAX_EVENT_REFS = 8
DECISIONS = ("alerted", "would_alert", "suppressed_duplicate", "rate_limited", "alert_write_failed", "below_score", "low_confidence", "has_warnings", "cold_start")
_MITRE = None


def _mitre():
    global _MITRE
    if _MITRE is None:
        try:
            with open(os.environ.get("MITRE_MAP", "/srv/ruleset/mitre_map.json")) as f:
                _MITRE = json.load(f)
        except (OSError, ValueError):
            _MITRE = {}
    return _MITRE


def tactics_for(ids):
    """Same mapping the processor uses (backend/ruleset/mitre_map.json), so the MITRE view treats AI alerts like rule alerts."""
    out = []
    for i in ids:
        for t in (_mitre().get(i) or {}).get("tactics", []):
            nm = t.replace("-", " ").title()
            if nm not in out:
                out.append(nm)
    return out


def level_for(score, min_score):
    """Alert level for a risk score, or None when the score is below the configured minimum. Always <= MAX_LEVEL."""
    if score < min_score:
        return None
    for floor, lvl in LEVEL_STEPS:
        if score >= floor:
            return min(lvl, MAX_LEVEL)
    return None


def alert_id_for(finding_id):
    return "al-ai-" + finding_id.split("-", 1)[-1]


def gate(finding, cfg):
    """Pure policy check (no database). Returns (decision, reason, level). decision is 'would_alert' when every gate passes."""
    feats = json.loads(finding.get("features") or "{}")
    val = json.loads(finding.get("validation") or "{}")
    if (feats.get("score") or {}).get("cold_start"):
        return "cold_start", "the host's history was too short to call this unusual", None
    if val.get("warnings"):
        return "has_warnings", "; ".join(w.split(":")[0] for w in val["warnings"][:4]), None
    if CONF_RANK.get(finding.get("confidence"), 0) < CONF_RANK[cfg.detect_alert_min_confidence]:
        return "low_confidence", "confidence %s is below %s" % (finding.get("confidence"), cfg.detect_alert_min_confidence), None
    lvl = level_for(int(finding.get("risk_score") or 0), cfg.detect_alert_min_score)
    if lvl is None:
        return "below_score", "risk score %s is below %s" % (finding.get("risk_score"), cfg.detect_alert_min_score), None
    return "would_alert", "", lvl


def _top(values):
    vals = [v for v in values if v]
    return Counter(vals).most_common(1)[0][0] if vals else ""


def build_alert(finding, level, now_ts):
    """The alerts-table row. Columns match siem.alerts exactly (checked by tests against db/clickhouse/migrations/001_core.sql)."""
    evidence = json.loads(finding.get("evidence") or "{}")
    refs = json.loads(finding.get("refs") or "{}")
    cited = [r for r in (finding.get("evidence_refs") or []) if r in refs and refs[r].get("type") == "event"][:MAX_EVENT_REFS]
    ev_by_ref = {e.get("ref"): e for e in evidence.get("events", [])}
    cited_events = [ev_by_ref[r] for r in cited if r in ev_by_ref]
    result = json.loads(finding.get("result") or "{}")
    feats = json.loads(finding.get("features") or "{}")
    mitre = list(finding.get("mitre_ids") or [])
    ctx = {"ai": {"generated": True, "label": "AI-generated, unconfirmed: a statistical comparison with the host's own history plus a language-model judgement; not a rule match",
                  "detector": DETECTOR, "finding_id": finding["finding_id"], "category": finding.get("category"), "risk_score": int(finding.get("risk_score") or 0),
                  "risk_band": finding.get("risk_band"), "confidence": finding.get("confidence"), "anomaly_score": finding.get("anomaly_score"),
                  "model": finding.get("model"), "model_digest": finding.get("model_digest") or "", "prompt_version": finding.get("prompt_version"),
                  "schema_version": finding.get("schema_version"), "evidence_hash": finding.get("evidence_hash"), "evidence_refs": finding.get("evidence_refs"),
                  "window_start": finding.get("window_start"), "window_end": finding.get("window_end"), "explanation": (result.get("finding") or {}).get("explanation", "")[:600],
                  "uncertainty": result.get("uncertainty", "")[:300], "baseline": feats.get("baseline"), "rule_alert_ids": finding.get("rule_alert_ids") or []}}
    return {"alert_id": alert_id_for(finding["finding_id"]), "ts": finding["window_end"], "ingest_ts": now_ts, "source": SOURCE, "rule_id": "ai-" + str(finding.get("category") or "unknown"),
            "level": min(int(level), MAX_LEVEL), "description": (PREFIX + finding["title"])[:300], "groups": ["ai_generated", "ai_detection", str(finding.get("category") or "unknown")],
            "compliance": [], "mitre_ids": mitre, "mitre_tactics": tactics_for(mitre), "asset_id": finding["asset_id"], "hostname": finding.get("hostname") or "",
            "agent_id": finding["asset_id"], "user": _top(e.get("user") for e in cited_events), "src_ip": _top(e.get("src_ip") for e in cited_events), "dst_ip": "",
            "process": _top(e.get("process") for e in cited_events), "location": SOURCE, "event_ids": [refs[r]["id"] for r in cited],
            "full_log": (cited_events[0].get("message") if cited_events else "")[:2000], "context": json.dumps(ctx, separators=(",", ":"), default=str)[:8000],
            "synthetic": int(finding.get("synthetic") or 0)}


class AlertWriter(object):
    """Applies the policy to findings, with database checks for duplicates and the hourly cap. `insert(table, rows)` is the detector's guarded writer and `query`
    its bounded reader, so this class has no database access of its own."""

    def __init__(self, cfg, insert, query, now_ts):
        self.cfg, self.insert, self.query, self.now_ts = cfg, insert, query, now_ts
        self.stats = {"alerted": 0, "would_alert": 0, "suppressed_duplicate": 0, "rate_limited": 0, "alert_write_failed": 0, "below_score": 0, "low_confidence": 0, "has_warnings": 0, "cold_start": 0}

    def _count(self, sql, params):
        return int(self.query(sql, params)[0]["n"])

    def process(self, findings):
        """Returns the decision log rows (one per finding) and writes alerts only in 'alerts' mode."""
        log, mode = [], self.cfg.detect_mode
        for f in findings:
            decision, reason, level = gate(f, self.cfg)
            alert_id = alert_id_for(f["finding_id"])
            if decision == "would_alert" and mode == "alerts":
                try:
                    if self._count("SELECT count() AS n FROM siem.alerts WHERE alert_id = {id:String}", {"id": alert_id}):
                        decision, reason = "suppressed_duplicate", "this finding already produced an alert"
                    elif self._count("SELECT count() AS n FROM siem.alerts WHERE source = {s:String} AND asset_id = {a:String} AND rule_id = {r:String} AND ts > now64(3) - INTERVAL {h:UInt32} HOUR",
                                     {"s": SOURCE, "a": f["asset_id"], "r": "ai-" + str(f.get("category")), "h": self.cfg.detect_alert_dedup_hours}):
                        decision, reason = "suppressed_duplicate", "an AI alert for this host and category exists within %d h" % self.cfg.detect_alert_dedup_hours
                    elif self._count("SELECT count() AS n FROM siem.alerts WHERE source = {s:String} AND ingest_ts > now64(3) - INTERVAL 1 HOUR", {"s": SOURCE}) >= self.cfg.detect_alert_max_per_hour:
                        decision, reason = "rate_limited", "hourly cap of %d AI alerts reached; the finding is kept for review" % self.cfg.detect_alert_max_per_hour
                    else:
                        self.insert("alerts", [build_alert(f, level, self.now_ts())])
                        decision = "alerted"
                except Exception as e:      # a database problem must not lose the finding: it stays stored, and the decision log says why there is no alert
                    decision, reason = "alert_write_failed", "alert not written: %s" % str(e)[:150]
            self.stats[decision] = self.stats.get(decision, 0) + 1
            log.append({"finding_id": f["finding_id"], "ts": self.now_ts(), "asset_id": f["asset_id"], "decision": decision, "reason": reason[:300],
                        "alert_id": alert_id if decision == "alerted" else "", "level": int(level or 0), "risk_score": int(f.get("risk_score") or 0),
                        "confidence": f.get("confidence") or "", "mode": mode, "category": f.get("category") or "", "synthetic": int(f.get("synthetic") or 0)})
        return log
