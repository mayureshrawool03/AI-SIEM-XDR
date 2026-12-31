"""AI anomaly detection stage (docs/ai-detection.md). Runs ALONGSIDE the rule-based detections and never replaces or changes them.

Pipeline per scan (every AI_DETECT_INTERVAL_SEC):
  1. Pick the assets that produced events in the last AI_DETECT_WINDOW_MIN minutes (bounded).
  2. Statistical stage: compare each asset's window with ITS OWN history (event rate, never-before-seen message patterns, sources, users, processes,
     unusual hour). The result is an anomaly score 0..1. Windows below AI_DETECT_MIN_SCORE_PCT are recorded and NOT sent to the model.
  3. Evidence: a bounded, sanitised, redacted, hashed summary (statistics + a few cited events + the rule alerts already raised). The model sees only this.
  4. Model (local Ollama): says suspicious / benign_likely / insufficient_evidence, and for suspicious windows up to 3 findings with citations.
  5. Validation: strict schema, citations checked against the evidence, claims checked (aidetect_llm). Invalid output is discarded.
  6. Findings are stored in siem.ai_findings for an analyst to review. In AI_DETECT_MODE=shadow (default) nothing reaches siem.alerts; in mode alerts a finding that
     passes the gates in aidetect_alerts.py becomes ONE bounded, AI-labelled alert. Nothing in this module acts on a system.

What this stage can and cannot do is stated in docs/ai-detection.md. It detects deviations from a host's own history and lets a model judge whether the
deviation fits an attack pattern; it does not predict future attacks, and with a short history (cold start) it says so instead of guessing."""
import hashlib
import json
import math
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from siemcommon.logutil import get_logger
from siemcommon.redact import redact_obj

from aiclient import OllamaError
from aidetect_alerts import MAX_LEVEL, SOURCE, AlertWriter
from aievidence import Sanitizer
from aidetect_llm import (JSON_SCHEMA, PROMPT_VERSION, SCHEMA_VERSION, SYSTEM_PROMPT, check_claims, fuse, user_message, validate)
from aistore import ts as fmt_ts

log = get_logger("ai-detect")
ALLOWED_TABLES = ("ai_findings", "ai_detect_scans", "ai_detect_runs", "ai_alert_log", "alerts")     # the ONLY tables this module writes; "alerts" only in AI_DETECT_MODE=alerts and only bounded AI rows
FAIL_OUTCOMES = ("model_error", "invalid_response")
UNJUDGED = ("below_threshold", "deferred_budget", "deferred_model_unavailable", "cooldown", "backoff")      # outcomes where no model verdict exists for the window
# Per-query limits for every detector read (sent as ClickHouse settings): a slow or huge query is cut off with an error instead of loading a shared server.
QUERY_SETTINGS = {"max_execution_time": 30, "max_rows_to_read": 400000000, "max_memory_usage": 1500000000, "max_result_rows": 100000, "result_overflow_mode": "throw"}
CONN_KINDS = ("unavailable", "timeout", "circuit_open", "model_missing")
COLD_MIN_HOURS = 24          # DEFAULTS: fewer hours with data than this => the history is too short to call anything "unusual". Configurable: AI_DETECT_MIN_HISTORY_HOURS / _EVENTS
COLD_MIN_EVENTS = 200
COLD_FACTOR = 0.6
MAX_EVENTS_IN_EVIDENCE = 12

# Message-pattern normalisation. The SQL below and template_py() MUST stay identical (a parity check lives in tests/ai_detect_checks.py).
TPL_SQL = r"replaceRegexpAll(replaceRegexpAll(replaceRegexpAll(message, '[0-9]{1,3}(\\.[0-9]{1,3}){3}', '<ip>'), '[0-9a-fA-F]{8,}', '<hex>'), '[0-9]+', '<n>')"
_IP = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
_HEX = re.compile(r"[0-9a-fA-F]{8,}")
_NUM = re.compile(r"[0-9]+")


def template_py(msg):
    return _NUM.sub("<n>", _HEX.sub("<hex>", _IP.sub("<ip>", msg or "")))


# ------------------------------------------------------------------------------------------------- statistical stage (pure functions)
WEIGHTS = {"volume": 0.25, "templates": 0.25, "sources": 0.15, "users": 0.10, "processes": 0.15, "hour": 0.10}   # initial heuristics: tune with evaluation data
AGREE_BONUS = 0.10


def _clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def baseline_span_hours(hour_rows, window_start, baseline_days, hours_with_data):
    """How many hours of history the host really has: from its first hour with data to the start of the window, at most the configured baseline. Dividing a young host's events
    by the full configured baseline (7 days = 168 hours) would count every hour before it existed as a quiet hour, understating its normal rate and overstating every spike."""
    full = int(baseline_days) * 24
    firsts = [str(r["h"])[:19] for r in hour_rows]
    if not firsts:
        return full
    try:
        first = datetime.strptime(min(firsts), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return full
    span = int(math.ceil((window_start - first).total_seconds() / 3600.0))
    return max(int(hours_with_data), min(full, span))


def hourly_stats(hour_counts, hours_total):
    """Mean and standard deviation of events per hour over the baseline, counting hours with no events as zero."""
    n = max(int(hours_total), len(hour_counts), 1)
    xs = list(hour_counts) + [0] * (n - len(hour_counts))
    mean = sum(xs) / float(n)
    var = sum((x - mean) ** 2 for x in xs) / float(n)
    return mean, math.sqrt(var)


def score_features(f):
    """f: {window_minutes, window_events, window_hour, templates:[{tpl,n,base_n}], novel:{src_ip,user,process}, baseline:{hourly_mean,hourly_std,hour_hist,cold_start}}.
    Returns {score 0..1, components, cold_start}. Each component is 0..1; the weights are heuristics, not learned."""
    n = int(f["window_events"])
    b = f["baseline"]
    rate = n * 60.0 / float(f["window_minutes"])
    mean, std = float(b["hourly_mean"]), float(b["hourly_std"])
    if mean <= 0:
        z = 8.0 if n >= 10 else 0.0
    else:
        z = (rate - mean) / max(std, 1.0, 0.1 * mean)
    comp = {"volume": _clamp((z - 2.0) / 6.0)}
    tpls = f.get("templates") or []
    novel_t = [t for t in tpls if int(t["base_n"]) == 0]
    share_events = sum(int(t["n"]) for t in novel_t) / float(max(n, 1))
    share_tpl = len(novel_t) / float(max(len(tpls), 1))
    comp["templates"] = _clamp(0.6 * share_events + 0.4 * share_tpl)
    nv = f.get("novel") or {}
    comp["sources"] = _clamp(len(nv.get("src_ip", [])) / 5.0)
    comp["users"] = _clamp(len(nv.get("user", [])) / 3.0)
    comp["processes"] = _clamp(len(nv.get("process", [])) / 3.0)
    hist = b.get("hour_hist") or []
    tot = sum(hist)
    comp["hour"] = _clamp(1.0 - (hist[int(f["window_hour"]) % 24] / float(tot)) * 24.0) if tot > 0 and len(hist) == 24 and n >= 10 else 0.0
    s = sum(WEIGHTS[k] * comp[k] for k in WEIGHTS)
    if sum(1 for v in comp.values() if v >= 0.3) >= 3:
        s += AGREE_BONUS
    s = _clamp(s)
    cold = bool(b.get("cold_start"))
    if cold:
        s *= COLD_FACTOR
    return {"score": round(s, 3), "components": {k: round(v, 3) for k, v in comp.items()}, "cold_start": cold,
            "z_volume": round(z, 2), "events_per_hour": round(rate, 1)}


# ------------------------------------------------------------------------------------------------- evidence
def build_evidence(f, sc, events, rule_ctx, max_chars):
    """Bounded, sanitised, redacted, hashed. Returns None if it cannot be made to fit. refs maps E1.. to real event ids; STATS cites the statistics."""
    san = Sanitizer()
    s = san.s
    ref_of, refs, ev_rows = {}, {}, []
    for i, e in enumerate(events[:MAX_EVENTS_IN_EVIDENCE]):
        r = "E%d" % (i + 1)
        ref_of[e["event_id"]] = r
        refs[r] = {"type": "event", "id": e["event_id"]}
        ev_rows.append({"ref": r, "ts": e["ts"], "family": e["family"], "severity": int(e.get("severity") or 0), "rule_id": s(e.get("rule_id"), 40), "message": s(e.get("message"), 240),
                        "user": s(e.get("user"), 60), "src_ip": s(e.get("src_ip"), 45), "process": s(e.get("process"), 80)})
    refs["STATS"] = {"type": "statistics"}
    novel_t = sorted([t for t in f["templates"] if int(t["base_n"]) == 0], key=lambda t: -int(t["n"]))[:8]
    busy = sorted(f["templates"], key=lambda t: -int(t["n"]))[:6]
    nv = f["novel"]
    ev = {
        "subject": {"asset_id": s(f["asset_id"], 80), "hostname": s(f["hostname"], 80), "window_minutes": f["window_minutes"], "window_start": f["window_start"], "window_end": f["window_end"]},
        "statistics": {"anomaly_score": sc["score"], "components": sc["components"], "cold_start": sc["cold_start"], "window_events": f["window_events"],
                       "events_per_hour_in_window": sc["events_per_hour"], "z_score_volume": sc["z_volume"],
                       "baseline": {"days": f["baseline"]["days"], "hours_with_data": f["baseline"]["hours_with_data"], "events": f["baseline"]["events"],
                                    "events_per_hour_mean": round(f["baseline"]["hourly_mean"], 2), "events_per_hour_std": round(f["baseline"]["hourly_std"], 2)},
                       "meaning": "scores compare this window with the same host's own history; they are not probabilities and say nothing about intent"},
        "never_seen_in_baseline": {
            "message_patterns": [{"pattern": s(t["tpl"], 200), "count": int(t["n"]), "ref": ref_of.get(t.get("eid"))} for t in novel_t],
            "source_addresses": [{"value": s(x["v"], 45), "count": int(x["n"])} for x in nv.get("src_ip", [])[:6]],
            "users": [{"value": s(x["v"], 60), "count": int(x["n"])} for x in nv.get("user", [])[:6]],
            "processes": [{"value": s(x["v"], 80), "count": int(x["n"])} for x in nv.get("process", [])[:6]]},
        "busiest_patterns": [{"pattern": s(t["tpl"], 200), "count": int(t["n"]), "seen_in_baseline_count": int(t["base_n"]), "ref": ref_of.get(t.get("eid"))} for t in busy],
        "events": ev_rows,
        "rule_alerts_in_window": [{"rule_id": s(r["rule_id"], 40), "max_level": int(r["level"]), "count": int(r["n"]), "description": s(r["description"], 160)} for r in rule_ctx[:8]],
        "note": "rule_alerts_in_window are detections by fixed rules and may be empty; events are examples, not all events",
    }
    ev, redactions = redact_obj(ev)
    dump = lambda: json.dumps(ev, separators=(",", ":"), default=str)
    text = dump()
    for shrink in (lambda: ev.update(events=ev["events"][:8]), lambda: ev.update(events=ev["events"][:5], busiest_patterns=ev["busiest_patterns"][:3]),
                   lambda: ev.update(events=ev["events"][:3], busiest_patterns=[], rule_alerts_in_window=ev["rule_alerts_in_window"][:3])):
        if len(text) <= max_chars:
            break
        shrink()
        text = dump()
    if len(text) > max_chars:
        return None
    keep = {x["ref"] for x in ev["events"]} | {"STATS"}
    refs = {k: v for k, v in refs.items() if k in keep}
    return {"json": text, "hash": hashlib.sha256(text.encode("utf-8")).hexdigest(), "evidence": ev, "refs": refs,
            "sanitization": {"injection_flagged": san.flagged, "truncated_strings": san.truncated, "redactions": redactions}}


def finding_id(asset_id, window_end_dt, window_min, category, title=""):
    """One finding per host, window bucket and behaviour (category). The model's title is NOT part of the id: it words the same behaviour differently from one run to the next,
    and a different title must not create a second finding (title is accepted only so that old callers keep working)."""
    bucket = int(window_end_dt.timestamp() // (window_min * 60))
    return "af-" + hashlib.sha256(("%s|%d|%s" % (asset_id, bucket, category)).encode("utf-8")).hexdigest()[:20]


# ------------------------------------------------------------------------------------------------- detector
class Detector(object):
    def __init__(self, cfg, ch, client):
        self.cfg, self.ch, self.client = cfg, ch, client
        self.stop = threading.Event()
        self.alerts = AlertWriter(cfg, self._insert, self._q, fmt_ts)
        self._warned_runs = False
        self.stats = {"backoff": 0, "unanalysed_windows": 0, "consecutive_model_errors": 0, "last_model_ok": 0, "ticks": 0, "assets_seen": 0, "below_threshold": 0, "cooldown": 0, "model_calls": 0, "suspicious": 0, "benign_likely": 0, "insufficient_evidence": 0,
                      "invalid_response": 0, "model_error": 0, "findings": 0, "dropped_findings": 0, "alerts_created": 0, "would_alert": 0, "alerts_suppressed": 0, "last_tick": 0, "last_error": "", "last_error_ts": 0, "deduplicated": 0, "deferred_model_unavailable": 0, "last_run": {}}

    # ---- the only write path
    def _insert(self, table, rows):
        if table not in ALLOWED_TABLES:
            raise RuntimeError("aidetect may only write %s, not %s" % (", ".join(ALLOWED_TABLES), table))
        if table == "alerts":
            if self.cfg.detect_mode != "alerts":
                raise RuntimeError("alerts may only be written when AI_DETECT_MODE=alerts (current: %s)" % self.cfg.detect_mode)
            for r in rows:
                if r.get("source") != SOURCE or not str(r.get("alert_id", "")).startswith("al-ai-") or int(r.get("level", 99)) > MAX_LEVEL:
                    raise RuntimeError("refusing to write a row that is not a bounded AI alert")
        if rows:
            self.ch.insert(table, rows)

    def _q(self, sql, params=None):
        return self.ch.query(sql, params, settings=QUERY_SETTINGS)

    def in_backoff(self, asset_id):
        """Exponential per-asset backoff after consecutive model failures (120 s, 240 s, ... capped at 30 min), so an outage or a model that keeps
        returning invalid output is not hammered every scan. The events stay stored; the window is simply retried later."""
        rows = self._q("SELECT outcome, ts FROM siem.ai_detect_scans WHERE asset_id = {a:String} ORDER BY ts DESC LIMIT 6", {"a": asset_id})
        n = 0
        for r in rows:
            if r["outcome"] not in FAIL_OUTCOMES:
                break
            n += 1
        if not n:
            return False
        last = datetime.strptime(str(rows[0]["ts"])[:23], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - last).total_seconds() < min(1800, 120 * 2 ** (n - 1))

    # ---- SQL: bounded reads
    def candidates(self, ws, we):
        return self._q("SELECT asset_id, any(hostname) AS hostname, count() AS n, max(synthetic) AS synthetic FROM siem.events "
                             "WHERE ts >= {ws:DateTime64(3,'UTC')} AND ts <= {we:DateTime64(3,'UTC')} GROUP BY asset_id HAVING n >= {m:UInt32} ORDER BY n DESC LIMIT {lim:UInt32}",
                             {"ws": fmt_ts(ws), "we": fmt_ts(we), "m": self.cfg.detect_min_events, "lim": self.cfg.detect_max_assets})

    def collect(self, a, ws, we):
        """Returns (features, events, rule_ctx, rule_alert_ids) for one asset window. Read-only."""
        c, q = self.cfg, self._q
        bs = ws - timedelta(days=c.detect_baseline_days)
        p = {"a": a["asset_id"], "ws": fmt_ts(ws), "we": fmt_ts(we), "bs": fmt_ts(bs)}
        inwin = "asset_id = {a:String} AND ts >= {ws:DateTime64(3,'UTC')} AND ts <= {we:DateTime64(3,'UTC')}"
        inbase = "asset_id = {a:String} AND ts >= {bs:DateTime64(3,'UTC')} AND ts < {ws:DateTime64(3,'UTC')}"
        hrs = q("SELECT toStartOfHour(ts) AS h, count() AS n FROM siem.events WHERE " + inbase + " GROUP BY h", p)
        counts = [int(r["n"]) for r in hrs]
        span = baseline_span_hours(hrs, ws, c.detect_baseline_days, len(counts))
        mean, std = hourly_stats(counts, span)
        hist = [0] * 24
        for r in hrs:
            hist[int(str(r["h"])[11:13])] += int(r["n"])
        base_events = sum(counts)
        wnd = int(a["n"])
        tpls = q("SELECT tpl, count() AS n, any(event_id) AS eid FROM (SELECT " + TPL_SQL + " AS tpl, event_id FROM siem.events WHERE " + inwin + ") GROUP BY tpl ORDER BY n DESC LIMIT 100", p)
        known = {}
        if tpls:
            for r in q("SELECT tpl, count() AS n FROM (SELECT " + TPL_SQL + " AS tpl FROM siem.events WHERE " + inbase + ") WHERE tpl IN {t:Array(String)} GROUP BY tpl",
                       dict(p, t=[t["tpl"] for t in tpls])):
                known[r["tpl"]] = int(r["n"])
        for t in tpls:
            t["base_n"] = known.get(t["tpl"], 0)
        novel = {}
        for fld in ("src_ip", "user", "process"):      # fixed field names, never user input
            rows = q("SELECT %s AS v, count() AS n, any(event_id) AS eid FROM siem.events WHERE %s AND %s != '' GROUP BY v ORDER BY n DESC LIMIT 20" % (fld, inwin, fld), p)
            seen = set()
            if rows:
                seen = {r["v"] for r in q("SELECT DISTINCT %s AS v FROM siem.events WHERE %s AND %s IN {vals:Array(String)}" % (fld, inbase, fld), dict(p, vals=[r["v"] for r in rows]))}
            novel[fld] = [r for r in rows if r["v"] not in seen]
        features = {"asset_id": a["asset_id"], "hostname": a.get("hostname") or "", "window_minutes": c.detect_window_min, "window_start": p["ws"], "window_end": p["we"],
                    "window_events": wnd, "window_hour": we.hour, "templates": tpls, "novel": novel,
                    "baseline": {"days": c.detect_baseline_days, "hours_with_data": len(counts), "span_hours": span, "events": base_events, "hourly_mean": mean, "hourly_std": std, "hour_hist": hist,
                                 "cold_start": len(counts) < c.detect_min_history_hours or base_events < c.detect_min_history_events}}
        # example events to cite: first event of each never-seen pattern / entity, then of the busiest patterns
        eids = []
        for t in sorted([t for t in tpls if t["base_n"] == 0], key=lambda t: -int(t["n"]))[:6]:
            eids.append(t["eid"])
        for fld in ("src_ip", "user", "process"):
            eids += [r["eid"] for r in novel[fld][:3]]
        eids += [t["eid"] for t in tpls[:4]]
        eids = list(dict.fromkeys(eids))[:MAX_EVENTS_IN_EVIDENCE]
        events = q("SELECT event_id, ts, family, severity, rule_id, message, user, src_ip, process FROM siem.events WHERE event_id IN {ids:Array(String)} AND " + inwin + " ORDER BY ts", dict(p, ids=eids)) if eids else []
        rules = q("SELECT rule_id, max(level) AS lvl, count() AS n, any(description) AS description, groupArray(alert_id) AS ids FROM siem.alerts WHERE " + inwin + " GROUP BY rule_id ORDER BY lvl DESC, n DESC LIMIT 20", p)
        for r in rules:
            r["level"] = int(r.pop("lvl"))      # aliased lvl in SQL: an alias equal to the column name breaks ClickHouse aggregates
        rule_ids = [i for r in rules for i in r["ids"]][:20]
        return features, events, rules, rule_ids

    def recently_analysed(self, asset_id, score):
        r = self._q("SELECT count() AS n, max(anomaly_score) AS s FROM siem.ai_detect_scans WHERE asset_id = {a:String} AND ts > now64(3) - INTERVAL {c:UInt32} SECOND "
                          "AND outcome IN ('suspicious','benign_likely','insufficient_evidence','invalid_response')", {"a": asset_id, "c": self.cfg.detect_cooldown_s})[0]
        return int(r["n"]) > 0 and score < float(r["s"] or 0) + 0.15

    def duplicate_of(self, asset_id, category, own_id, ws):
        """The id of a finding that already reports this behaviour on this host for an overlapping window, or ''. Consecutive scans overlap (a 30-minute window every 5 minutes), so
        the same ongoing behaviour must not be reported again as a new finding; a finding of the same id is the same bucket and is simply refreshed."""
        r = self._q("SELECT finding_id FROM siem.ai_findings FINAL WHERE asset_id = {a:String} AND category = {c:String} AND finding_id != {i:String} AND window_end >= {ws:DateTime64(3,'UTC')} LIMIT 1",
                    {"a": asset_id, "c": category, "i": own_id, "ws": fmt_ts(ws)})
        return r[0]["finding_id"] if r else ""

    # ---- one asset window
    def analyse(self, a, ws, we):
        """Returns a scan row (and writes any findings). Never raises for model/validation problems."""
        c = self.cfg
        features, events, rule_ctx, rule_ids = self.collect(a, ws, we)
        sc = score_features(features)
        scan = {"scan_id": "sc-" + hashlib.sha256(("%s|%s" % (a["asset_id"], fmt_ts(we))).encode()).hexdigest()[:20], "ts": fmt_ts(), "asset_id": a["asset_id"], "window_start": fmt_ts(ws),
                "window_end": fmt_ts(we), "window_events": features["window_events"], "anomaly_score": sc["score"], "cold_start": int(sc["cold_start"]), "outcome": "below_threshold",
                "findings": 0, "error_kind": "", "model": "", "prompt_version": PROMPT_VERSION, "duration_ms": 0, "synthetic": int(a.get("synthetic") or 0)}
        if sc["score"] < c.detect_min_score_pct / 100.0:
            self.stats["below_threshold"] += 1
            return scan, False
        if self.in_backoff(a["asset_id"]):
            self.stats["backoff"] += 1
            self.stats["unanalysed_windows"] += 1
            scan["outcome"] = "backoff"
            return scan, False
        if self.recently_analysed(a["asset_id"], sc["score"]):
            self.stats["cooldown"] += 1
            scan["outcome"] = "cooldown"
            return scan, False
        built = build_evidence(features, sc, events, rule_ctx, c.max_evidence_chars)
        if not built:
            scan.update(outcome="model_error", error_kind="evidence_too_large")
            self.stats["model_error"] += 1
            return scan, False
        self.stats["model_calls"] += 1
        try:
            res = self.client.chat(built["json"], system=SYSTEM_PROMPT, schema=JSON_SCHEMA, user_msg=user_message(built["json"]))
        except OllamaError as e:
            self.stats["model_error"] += 1
            self.stats["unanalysed_windows"] += 1
            self.stats["consecutive_model_errors"] += 1
            self.stats["last_error"] = ("%s: %s" % (e.kind, e))[:200]
            self.stats["last_error_ts"] = int(time.time())
            scan.update(outcome="model_error", error_kind=e.kind)
            return scan, e.kind in CONN_KINDS
        scan.update(model=res["model"], duration_ms=res["duration_ms"])
        self.stats["last_model_ok"] = int(time.time())
        self.stats["consecutive_model_errors"] = 0
        v = validate(res["content"], set(built["refs"]), c.max_response_chars)
        if not v["ok"]:
            self.stats["invalid_response"] += 1
            self.stats["unanalysed_windows"] += 1
            scan.update(outcome="invalid_response", error_kind="validation")
            log.warning("detector reply rejected for %s: %s", a["asset_id"], "; ".join(v["errors"][:3]))
            return scan, False
        val = v["value"]
        self.stats["dropped_findings"] += len(v["dropped"])
        scan["outcome"] = val["verdict"]
        self.stats[val["verdict"]] += 1
        rows = []
        for f in val["findings"]:
            warnings = check_claims(f, val["summary"], built["json"]) + list(v.get("warnings", []))
            fz = fuse(sc["score"], f, warnings, sc["cold_start"])
            rows.append({"finding_id": finding_id(a["asset_id"], we, c.detect_window_min, f["category"], f["title"]), "ts": fmt_ts(), "asset_id": a["asset_id"], "hostname": a.get("hostname") or "",
                         "window_start": fmt_ts(ws), "window_end": fmt_ts(we), "anomaly_score": sc["score"], "risk_score": fz["risk_score"], "risk_band": fz["risk_band"],
                         "confidence": fz["confidence"], "category": f["category"], "title": f["title"], "explanation": f["explanation"], "mitre_ids": f["mitre_ids"],
                         "evidence_refs": f["evidence_refs"], "rule_alert_ids": rule_ids, "mode": c.detect_mode, "model": res["model"],
                         "model_digest": "", "prompt_version": PROMPT_VERSION, "schema_version": SCHEMA_VERSION, "evidence_hash": built["hash"], "evidence": built["json"],
                         "refs": json.dumps(built["refs"]), "features": json.dumps({"score": sc, "window_events": features["window_events"], "baseline": {k: features["baseline"][k] for k in ("days", "hours_with_data", "span_hours", "events", "hourly_mean", "hourly_std")}}),
                         "result": json.dumps({"summary": val["summary"], "uncertainty": val["uncertainty"], "finding": f, "dropped": v["dropped"]}),
                         "validation": json.dumps({"ok": True, "warnings": warnings, "capped": fz["capped"]}), "sanitization": json.dumps(built["sanitization"]),
                         "duration_ms": res["duration_ms"], "synthetic": int(a.get("synthetic") or 0)})
        # one finding per behaviour: the model may split one behaviour into several statements. Keep the highest-risk one of each category, then drop what an earlier overlapping window already reported.
        best = {}
        for r in rows:
            if r["finding_id"] not in best or r["risk_score"] > best[r["finding_id"]]["risk_score"]:
                best[r["finding_id"]] = r
        collapsed = len(rows) - len(best)
        rows, dup = [], 0
        for r in best.values():
            if self.duplicate_of(a["asset_id"], r["category"], r["finding_id"], ws):
                dup += 1
            else:
                rows.append(r)
        self.stats["deduplicated"] += dup + collapsed
        if val["verdict"] == "insufficient_evidence" and v["dropped"] and not val["findings"]:
            scan["error_kind"] = "findings_dropped"          # the model reported findings and the checks discarded every one: not the same as "nothing suspicious"
        elif dup and not rows:
            scan["error_kind"] = "duplicate_finding"        # the behaviour was already reported for an overlapping window
        if rows:
            self._insert("ai_findings", rows)
            self.stats["findings"] += len(rows)
            decisions = self.alerts.process(rows)       # applies the alert gates; writes alerts ONLY when AI_DETECT_MODE=alerts, and logs every decision
            self._insert("ai_alert_log", decisions)
            self.stats["alerts_created"] = self.alerts.stats["alerted"]
            self.stats["would_alert"] = self.alerts.stats["would_alert"]
            self.stats["alerts_suppressed"] = self.alerts.stats["suppressed_duplicate"] + self.alerts.stats["rate_limited"]
        scan["findings"] = len(rows)
        return scan, False

    def _scan_row(self, a, ws, we, features, sc, outcome, error_kind=""):
        return {"scan_id": "sc-" + hashlib.sha256(("%s|%s" % (a["asset_id"], fmt_ts(we))).encode()).hexdigest()[:20], "ts": fmt_ts(), "asset_id": a["asset_id"], "window_start": fmt_ts(ws),
                "window_end": fmt_ts(we), "window_events": features["window_events"], "anomaly_score": sc["score"], "cold_start": int(sc["cold_start"]), "outcome": outcome,
                "findings": 0, "error_kind": error_kind, "model": "", "prompt_version": PROMPT_VERSION, "duration_ms": 0, "synthetic": int(a.get("synthetic") or 0)}

    def tick(self):
        """One scan. Every candidate host gets a recorded outcome, even when the model cannot be used: the statistical stage needs no model, so an Ollama outage must not blind the
        scan to the hosts after the first failure. Windows that would have gone to the model are recorded as deferred_model_unavailable, never as "nothing found"."""
        c = self.cfg
        if not (c.enabled and c.detect_enabled):
            return 0
        started = time.time()
        before = dict(self.stats)
        self.stats["ticks"] += 1
        we = datetime.now(timezone.utc)
        ws = we - timedelta(minutes=c.detect_window_min)
        cands = self.candidates(ws, we)
        self.stats["assets_seen"] += len(cands)
        scans, calls, model_down, errors = [], 0, "", 0
        for a in cands:
            if self.stop.is_set():
                break
            if model_down or calls >= c.detect_max_per_scan:
                # still compute and record the cheap statistical outcome for the rest, but make no further model calls
                try:
                    features, _e, _r, _i = self.collect(a, ws, we)
                except Exception as e:
                    errors += 1
                    self.stats["last_error"], self.stats["last_error_ts"] = str(e)[:200], int(time.time())
                    log.warning("detector failed for %s: %s", a.get("asset_id"), str(e)[:200])
                    continue
                sc = score_features(features)
                if sc["score"] < c.detect_min_score_pct / 100.0:
                    scans.append(self._scan_row(a, ws, we, features, sc, "below_threshold"))
                elif model_down:
                    self.stats["deferred_model_unavailable"] += 1
                    scans.append(self._scan_row(a, ws, we, features, sc, "deferred_model_unavailable", model_down))
                else:
                    scans.append(self._scan_row(a, ws, we, features, sc, "deferred_budget"))
                continue
            try:
                scan, down = self.analyse(a, ws, we)
            except Exception as e:     # one bad asset must not stop the scan
                errors += 1
                self.stats["last_error"], self.stats["last_error_ts"] = str(e)[:200], int(time.time())
                log.warning("detector failed for %s: %s", a.get("asset_id"), str(e)[:200])
                continue
            if down:
                model_down = scan["error_kind"] or "unavailable"
            if scan["outcome"] not in ("below_threshold", "cooldown"):
                calls += 1
            scans.append(scan)
        self._insert("ai_detect_scans", scans)
        now = int(time.time())
        self.stats["last_tick"] = now
        count = lambda k: self.stats[k] - before[k]
        outcome = "model_unavailable" if model_down else "error" if errors and not scans else "partial" if errors else "idle" if not cands else "ok"
        run = {"run_id": "run-" + hashlib.sha256(("%f|%d" % (started, self.stats["ticks"])).encode()).hexdigest()[:20], "ts": fmt_ts(datetime.fromtimestamp(started, timezone.utc)), "finished_ts": fmt_ts(),
               "mode": c.detect_mode, "model": c.model or "", "outcome": outcome, "candidates": len(cands), "scans": len(scans), "model_calls": count("model_calls"), "findings": count("findings"),
               "below_threshold": sum(1 for x in scans if x["outcome"] == "below_threshold"), "cold_start": sum(1 for x in scans if x["cold_start"]),
               "deferred": sum(1 for x in scans if x["outcome"].startswith("deferred")), "model_errors": count("model_error"), "invalid_responses": count("invalid_response"),
               "deduplicated": count("deduplicated"), "error_kind": model_down or ("internal" if errors else ""), "error": self.stats["last_error"] if (model_down or errors) else "",
               "duration_ms": int((time.time() - started) * 1000)}
        self.stats["last_run"] = {k: run[k] for k in ("ts", "outcome", "candidates", "scans", "model_calls", "findings", "error_kind")}
        self._record_run(run)
        return len(scans)

    def _record_run(self, run):
        """Best effort: the run history is a record, and its table may not be installed yet (migration 029). Never lets that stop the detector."""
        try:
            self._insert("ai_detect_runs", [run])
        except Exception as e:
            if not self._warned_runs:
                self._warned_runs = True
                log.warning("detector run history not written (apply migration 029 and db/clickhouse/grants/ai_detect_runs.grant.sql): %s", str(e)[:160])

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as e:
                self.stats["last_error"], self.stats["last_error_ts"] = str(e)[:200], int(time.time())
                log.warning("detect tick failed: %s", str(e)[:200])
                self._record_run({"run_id": "run-err-%d" % int(time.time()), "ts": fmt_ts(), "finished_ts": fmt_ts(), "mode": self.cfg.detect_mode, "model": self.cfg.model or "", "outcome": "error", "candidates": 0, "scans": 0,
                                  "model_calls": 0, "findings": 0, "below_threshold": 0, "cold_start": 0, "deferred": 0, "model_errors": 0, "invalid_responses": 0, "deduplicated": 0, "error_kind": "internal",
                                  "error": str(e)[:200], "duration_ms": 0})
            self.stop.wait(self.cfg.detect_interval_s)

    def public_stats(self):
        c = self.cfg
        return dict(self.stats, enabled=bool(c.enabled and c.detect_enabled), mode=c.detect_mode, prompt=PROMPT_VERSION, schema=SCHEMA_VERSION, alert_decisions=dict(self.alerts.stats),
                    reason=None if c.enabled else c.reason,
                    config={"interval_s": c.detect_interval_s, "window_min": c.detect_window_min, "baseline_days": c.detect_baseline_days, "min_score_pct": c.detect_min_score_pct,
                            "min_events": c.detect_min_events, "max_assets": c.detect_max_assets, "max_per_scan": c.detect_max_per_scan, "cooldown_s": c.detect_cooldown_s,
                            "min_history_hours": c.detect_min_history_hours, "min_history_events": c.detect_min_history_events, "cold_factor": COLD_FACTOR})
