"""Incident engine: reads alerts, correlates them (incidents.py), stores versioned incidents, applies the alert policy, optionally asks the local model for a
validated analysis (incident_llm.py) and reads analyst feedback to adjust prioritisation.

Safety properties (all enforced here, tested in test_incidents.py):
  * It only READS alerts, events and analyst actions. It writes ONLY siem.incidents, siem.incident_members and siem.incident_analyses (table allow-list).
  * It never changes an alert, an alert's status or any system. An incident 'alert' is a flag on the incident row plus a payload for analysts.
  * Model output never changes a severity, confidence or status; it is stored beside the deterministic assessment and labelled as AI-generated.
  * Without a model (or when it fails), incidents, timelines, scoring and alerts work unchanged."""
import hashlib
import json
import threading
import time
import uuid
from datetime import datetime, timedelta

from siemcommon.logutil import get_logger

import incident_llm
import incidents as inc
from aiclient import OllamaError
from aievidence import Sanitizer

log = get_logger("incidents")
ALLOWED_TABLES = ("incidents", "incident_members", "incident_analyses")
CONN_KINDS = ("unavailable", "timeout", "circuit_open", "model_missing")
ENGINE_VERSION = "incidents/1"
QUERY_SETTINGS = {"max_execution_time": 30, "max_rows_to_read": 400000000, "max_memory_usage": 1500000000, "max_result_rows": 200000, "result_overflow_mode": "break"}
NEGATIVE = ("false_positive", "benign")        # dismiss reasons that count as "this rule fired on something harmless"


def _now():
    return datetime.utcnow()


def _load(row):
    try:
        return json.loads(row["detail"]) if row else {}
    except Exception:
        return {}


class IncidentEngine(object):
    def __init__(self, cfg, ch, client):
        self.cfg, self.ch, self.client = cfg, ch, client
        self.stop = threading.Event()
        self.retry_after = {}          # incident_id -> (unix time, consecutive failures): backoff for model failures
        self._crit_warned = False
        self.stats = {"ticks": 0, "alerts_read": 0, "incidents": 0, "created": 0, "updated": 0, "merged": 0, "alerts_raised": 0, "alerts_updated": 0, "analyses_ok": 0,
                      "analyses_invalid": 0, "analyses_unavailable": 0, "analyses_failed": 0, "last_tick": 0, "last_error": "", "last_analysis_error": ""}

    # ---- the only write path
    def _insert(self, table, rows):
        if table not in ALLOWED_TABLES:
            raise RuntimeError("the incident engine may only write %s, not %s" % (", ".join(ALLOWED_TABLES), table))
        if rows:
            self.ch.insert(table, rows)

    def _q(self, sql, params=None):
        return self.ch.query(sql, params, settings=QUERY_SETTINGS)

    # ---- inputs
    def asset_context(self):
        """{asset_id: {criticality, environment, owner}} set by administrators (migration 020). Read-only; a missing table or grant simply means no criticality is applied."""
        try:
            rows = self._q("SELECT asset_id, criticality, environment, owner FROM siem.asset_attributes FINAL")
        except Exception as e:
            if not self._crit_warned:
                self._crit_warned = True
                log.info("asset criticality is not applied (migration 020 or its grant is missing): %s", str(e)[:120])
            return {}
        self._crit_warned = False
        return {r["asset_id"]: r for r in rows if r.get("criticality")}

    def read_alerts(self, since):
        rows = self._q("SELECT alert_id, ts, source, rule_id, level, description, groups, mitre_ids, mitre_tactics, asset_id, hostname, user, src_ip, dst_ip, process, event_ids, synthetic "
                       "FROM siem.alerts WHERE ts >= {since:DateTime64(3)} AND level >= {lvl:UInt8} ORDER BY ts LIMIT {lim:UInt32}",
                       {"since": inc.fmt_ts(since), "lvl": self.cfg.incident_min_level, "lim": self.cfg.incident_max_alerts})
        seen, out = set(), []
        for r in rows:
            if r["alert_id"] in seen:
                continue
            seen.add(r["alert_id"])
            r["_ts"] = inc.parse_ts(r["ts"])
            out.append(r)
        return out

    def feedback_stats(self):
        """{rule_id: (confirmed, dismissed)} from how analysts handled past incidents. 'confirmed' = escalated; 'dismissed' = dismissed as false positive or benign.
        Other outcomes (duplicate, accepted risk, resolved) say nothing about whether the rules were right, so they are not counted."""
        acts = self._q("SELECT incident_id, argMax(action, ts) AS a, argMax(reason, ts) AS r FROM siem.incident_actions WHERE action IN ('dismiss', 'escalate') GROUP BY incident_id")
        label = {}
        for x in acts:
            if x["a"] == "escalate":
                label[x["incident_id"]] = 1
            elif x["a"] == "dismiss" and x["r"] in NEGATIVE:
                label[x["incident_id"]] = -1
        if not label:
            return {}
        rules = self._q("SELECT incident_id, groupUniqArray(rule_id) AS rules FROM siem.incident_members FINAL WHERE incident_id IN {ids:Array(String)} GROUP BY incident_id", {"ids": sorted(label)})
        stats = {}
        for x in rules:
            c, d = (1, 0) if label.get(x["incident_id"]) == 1 else (0, 1)
            for r in x["rules"]:
                a, b = stats.get(r, (0, 0))
                stats[r] = (a + c, b + d)
        return stats

    # ---- one pass
    def tick(self):
        cfg = self.cfg
        now = _now()
        since = now - timedelta(hours=cfg.incident_lookback_h)
        alerts = self.read_alerts(since)
        self.stats["alerts_read"] = len(alerts)
        stored = {r["incident_id"]: r for r in self._q(
            "SELECT incident_id, created_ts, updated_ts, first_ts, last_ts, title, severity, risk_score, confidence, confidence_score, stage, alert_count, detail, evidence_hash, merged_into, "
            "alert_state, alert_ts, alert_severity, alert_confidence, alert_updates, synthetic FROM siem.incidents FINAL WHERE last_ts >= {since:DateTime64(3)}", {"since": inc.fmt_ts(since - timedelta(hours=1))})}
        merged = {i: r["merged_into"] for i, r in stored.items() if r["merged_into"]}

        def resolve(i):
            seen = 0
            while i in merged and seen < 10:
                i, seen = merged[i], seen + 1
            return i
        membership = {m["alert_id"]: resolve(m["incident_id"]) for m in self._q(
            "SELECT incident_id, alert_id FROM siem.incident_members FINAL WHERE ts >= {since:DateTime64(3)}", {"since": inc.fmt_ts(since)})}
        fb = self.feedback_stats()
        crit = self.asset_context()
        groups = inc.cluster(alerts, gap_s=cfg.incident_gap_min * 60, hub_limit=cfg.incident_hub_limit)
        member_rows, incident_rows, written = [], [], 0
        # Decide every cluster's incident id FIRST. Clusters are disjoint, but both can resolve to the same stored incident (e.g. one that was merged earlier and has
        # since fallen apart). The cluster holding most of that incident's alerts keeps its identity; the other starts its own, so one never overwrites the other.
        plan = []
        for g in groups:
            ids = [a["alert_id"] for a in g]
            survivor, others = inc.match_existing(ids, membership)
            plan.append({"g": g, "survivor": survivor, "others": others, "overlap": sum(1 for i in ids if survivor and membership.get(i) == survivor)})
        taken = set()
        for p in sorted(plan, key=lambda p: -p["overlap"]):
            if p["survivor"] in taken:
                p["survivor"], p["others"] = None, []
            elif p["survivor"]:
                taken.add(p["survivor"])
        for p in plan:
            p["others"] = [o for o in p["others"] if o not in taken]       # never merge away an incident another cluster is keeping
        for p in plan:
            g, survivor, others = p["g"], p["survivor"], p["others"]
            iid = survivor or inc.incident_id_for(g[0]["alert_id"])
            members = g
            # alerts already stored for this incident that fell out of the current window still belong to it
            row = self.build(iid, members, stored.get(iid), fb, now, crit)
            for o in others:
                old = stored.get(o)
                if old and not old["merged_into"]:
                    incident_rows.append(dict(self._row(old), merged_into=iid, updated_ts=inc.fmt_ts(now)))
                    self.stats["merged"] += 1
            if row is None:
                continue
            incident_rows.append(row["incident"])
            member_rows += row["members"]
            written += 1
            self.stats["created" if iid not in stored else "updated"] += 1
            if row["alert_event"] == "raised":
                self.stats["alerts_raised"] += 1
            elif row["alert_event"] == "updated":
                self.stats["alerts_updated"] += 1
        self._insert("incident_members", member_rows)
        self._insert("incidents", incident_rows)
        self.stats["incidents"] = len(groups)
        self.stats["ticks"] += 1
        self.stats["last_tick"] = int(time.time())
        if self.cfg.enabled:
            self.analyse_one()
        return written

    # ---- build the new version of one incident (None when nothing changed)
    @staticmethod
    def _row(old):
        keep = ("incident_id", "created_ts", "updated_ts", "first_ts", "last_ts", "title", "severity", "risk_score", "confidence", "confidence_score", "stage", "alert_count", "detail",
                "evidence_hash", "merged_into", "alert_state", "alert_ts", "alert_severity", "alert_confidence", "alert_updates", "synthetic")
        return {k: old[k] for k in keep}

    def build(self, iid, members, prior, fb, now, crit=None):
        cfg = self.cfg
        members = sorted({a["alert_id"]: a for a in members}.values(), key=lambda a: (a["_ts"], a["alert_id"]))     # ALL alerts: counts, scoring and the timeline use every one
        sc = inc.score(members)
        ents = inc.entities(members)
        groups = inc.dedupe(members)
        stats = fb
        pr, notes = inc.priority(sc["risk_score"], sc["rules"], stats, cfg.incident_feedback_min_samples)
        known = crit or {}
        actx = []                                                     # the affected hosts an administrator has classified (docs/assets.md); unclassified hosts are simply absent
        for hst in ents["hosts"]:
            a = known.get(hst["asset_id"])
            if a and a.get("criticality"):
                actx.append({"asset_id": hst["asset_id"], "hostname": hst["hostname"], "criticality": a["criticality"], "environment": a.get("environment") or "", "owner": a.get("owner") or ""})
        actx = actx[:10]
        pr, cnotes = inc.apply_criticality(pr, actx)
        notes = list(notes) + cnotes
        first, last = members[0]["_ts"], members[-1]["_ts"]
        ev_hash = hashlib.sha1(("|".join(a["alert_id"] for a in members) + "|%s|%s|%s" % (sc["severity"], sc["confidence"], pr)).encode()).hexdigest()[:16]
        if prior and prior.get("evidence_hash") == ev_hash and not prior.get("merged_into"):
            return None
        prior_state = {"state": (prior or {}).get("alert_state") or "none", "severity": (prior or {}).get("alert_severity") or "", "confidence": (prior or {}).get("alert_confidence") or "",
                       "alert_count": int((prior or {}).get("alert_count") or 0)}
        sc2 = dict(sc, alert_count=len(members))
        state, why = inc.alert_decision(sc2, prior_state, {"min_severity": cfg.incident_alert_min_severity, "min_confidence": cfg.incident_alert_min_confidence,
                                                          "update_min_new": cfg.incident_alert_update_min_new})
        # one alert per incident: 'raised' the first time both thresholds are met, 'updated' only for material new evidence, otherwise no event
        event = "raised" if prior_state["state"] == "none" and state == "raised" else ("updated" if state == "updated" and why.startswith("new evidence") else None)
        title = inc.title_for(members, sc, ents)
        timeline = [{"first": inc.fmt_ts(g["first_ts"]), "last": inc.fmt_ts(g["last_ts"]), "count": g["count"], "rule_id": g["rule_id"], "description": g["description"][:200],
                     "host": g["hostname"], "asset_id": g["asset_id"], "user": g["user"], "src_ip": g["src_ip"], "dst_ip": g["dst_ip"], "level": g["level"], "areas": g["categories"],
                     "detected_by": inc.DETECTION.get(g["source"], g["source"]), "alert_ids": g["alert_ids"], "mitre": g["mitre_ids"][:3]} for g in groups[:80]]
        detail = {"entities": ents, "categories": sc["categories"], "detections": sc["detections"], "tactics": sc["tactics"], "rules": sc["rules"], "severity_reasons": sc["severity_reasons"],
                  "confidence_reasons": sc["confidence_reasons"], "base_severity": sc["base_severity"], "priority": pr, "priority_notes": notes, "asset_context": actx, "criticality": inc.top_criticality(actx),
                  "impact": ("Possible impact if this activity is genuine: " + inc.IMPACT[sc["stage"]]) if sc["stage"] in inc.IMPACT else "",
                  "guidance": inc.guidance(sc["categories"], sc["stage"]), "timeline": timeline, "timeline_truncated": len(groups) > 80,
                  "alert_policy": {"min_severity": cfg.incident_alert_min_severity, "min_confidence": cfg.incident_alert_min_confidence, "decision": state, "reason": why,
                                   "alerted_because": why if event else (_load(prior).get("alert_policy", {}).get("alerted_because") or "")},
                  "engine": ENGINE_VERSION, "stage_note": "Furthest ATT&CK tactic the matching rules map to: rule-mapped, not confirmed activity."}
        d_inc = {"title": title, "severity": sc["severity"], "confidence": sc["confidence"], "stage": sc["stage"], "alert_count": len(members), "first_ts": first, "last_ts": last, "detail": detail}
        if state in ("raised", "updated"):
            detail["alert"] = inc.alert_payload(d_inc, groups)
        n_upd = int((prior or {}).get("alert_updates") or 0) + (1 if event == "updated" else 0)
        alert_ts = inc.fmt_ts(now) if event else ((prior or {}).get("alert_ts") or "1970-01-01 00:00:00.000")
        row = {"incident_id": iid, "created_ts": (prior or {}).get("created_ts") or inc.fmt_ts(now), "updated_ts": inc.fmt_ts(now), "first_ts": inc.fmt_ts(first), "last_ts": inc.fmt_ts(last),
               "title": title, "severity": sc["severity"], "risk_score": sc["risk_score"], "confidence": sc["confidence"], "confidence_score": sc["confidence_score"], "stage": sc["stage"],
               "alert_count": len(members), "detail": json.dumps(detail, separators=(",", ":")), "evidence_hash": ev_hash, "merged_into": "", "alert_state": state,
               "alert_ts": alert_ts, "alert_severity": sc["severity"] if state in ("raised", "updated") else (prior or {}).get("alert_severity") or "",
               "alert_confidence": sc["confidence"] if state in ("raised", "updated") else (prior or {}).get("alert_confidence") or "", "alert_updates": min(65535, n_upd),
               "synthetic": 1 if all(int(a.get("synthetic") or 0) for a in members) else 0}
        # only a bounded sample of member rows is stored (the highest-level and the most recent alerts); alert_count and the deduplicated timeline still reflect all of them
        kept = members if len(members) <= inc.MAX_MEMBERS else sorted(sorted(members, key=lambda a: (-int(a["level"] or 0), a["_ts"]))[:inc.MAX_MEMBERS // 2] + members[-(inc.MAX_MEMBERS // 2):],
                                                                       key=lambda a: (a["_ts"], a["alert_id"]))
        kept = list({a["alert_id"]: a for a in kept}.values())
        mrows = [{"incident_id": iid, "alert_id": a["alert_id"], "ts": inc.fmt_ts(a["_ts"]), "rule_id": a["rule_id"] or "", "level": int(a["level"] or 0), "source": a["source"] or "",
                  "categories": inc.categories(a), "asset_id": a["asset_id"] or "", "hostname": a["hostname"] or "", "user": a["user"] or "", "src_ip": a["src_ip"] or "", "dst_ip": a["dst_ip"] or "",
                  "process": a["process"] or "", "description": (a["description"] or "")[:300], "mitre_ids": a["mitre_ids"] or [], "mitre_tactics": a["mitre_tactics"] or [],
                  "event_ids": (a["event_ids"] or [])[:5], "added_ts": inc.fmt_ts(now)} for a in kept]
        return {"incident": row, "members": mrows, "alert_event": event}

    # ---- optional model analysis: at most one incident per tick
    def analyse_one(self):
        cfg = self.cfg
        if self.client is None:
            return
        cand = self._q("SELECT i.incident_id AS incident_id, i.evidence_hash AS evidence_hash, i.alert_state AS alert_state, i.severity AS severity FROM siem.incidents AS i FINAL "
                       "WHERE i.merged_into = '' AND i.last_ts >= now64(3) - INTERVAL {h:UInt32} HOUR ORDER BY i.risk_score DESC LIMIT 25", {"h": cfg.incident_lookback_h})
        cand = [c for c in cand if inc.sev_index(c["severity"]) >= inc.sev_index(cfg.incident_analysis_min_severity)]
        if not cand:
            return
        ids = [c["incident_id"] for c in cand]
        last = {r["incident_id"]: r for r in self._q("SELECT incident_id, argMax(status, analysis_ts) AS status, argMax(evidence_hash, analysis_ts) AS h, max(analysis_ts) AS t "
                                                     "FROM siem.incident_analyses WHERE incident_id IN {ids:Array(String)} GROUP BY incident_id", {"ids": ids})}
        dismissed = {r["incident_id"] for r in self._q("SELECT incident_id FROM (SELECT incident_id, argMax(new_status, ts) AS s FROM siem.incident_actions WHERE new_status != '' "
                                                       "AND incident_id IN {ids:Array(String)} GROUP BY incident_id) WHERE s = 'dismissed'", {"ids": ids})}
        now = time.time()
        for c in cand:
            i = c["incident_id"]
            if i in dismissed or self.retry_after.get(i, (0, 0))[0] > now:
                continue
            a = last.get(i)
            if a and a["h"] == c["evidence_hash"] and a["status"] == "ok":
                continue
            if a and a["status"] == "ok":
                age_min = (_now() - inc.parse_ts(a["t"])).total_seconds() / 60.0
                if age_min < cfg.incident_reanalyze_min and c["alert_state"] == "none":
                    continue
                if age_min < min(cfg.incident_reanalyze_min, 5):
                    continue
            self.analyse(i)
            return

    def analyse(self, iid, force=False):
        """Analyse one incident with the model. Returns {status, error, analysis_id}. `force` is a person asking: the failure is always recorded (the automatic path records only the first,
        so an outage does not fill the table) and the retry back-off is not applied."""
        cfg = self.cfg
        row = self._q("SELECT incident_id, first_ts, last_ts, title, severity, confidence, stage, alert_count, detail, evidence_hash FROM siem.incidents FINAL WHERE incident_id = {i:String}", {"i": iid})
        if not row:
            return {"status": "not_found", "error": "no such incident", "analysis_id": ""}
        r = row[0]
        d = json.loads(r["detail"])
        mem = self._q("SELECT alert_id, ts, rule_id, level, source, categories, asset_id, hostname, user, src_ip, dst_ip, description, mitre_tactics FROM siem.incident_members FINAL "
                      "WHERE incident_id = {i:String} ORDER BY ts LIMIT 400", {"i": iid})
        for m in mem:
            m["_ts"] = inc.parse_ts(m["ts"])
        groups = inc.dedupe([dict(m) for m in mem])
        san = Sanitizer()
        evidence_json, refs = incident_llm.build_evidence({"first_ts": inc.parse_ts(r["first_ts"]), "last_ts": inc.parse_ts(r["last_ts"]), "alert_count": r["alert_count"], "severity": r["severity"],
                                                          "confidence": r["confidence"], "stage": r["stage"], "detail": d}, groups, san, cfg.max_evidence_chars)
        base = {"analysis_id": "an-" + uuid.uuid4().hex[:12], "incident_id": iid, "analysis_ts": inc.fmt_ts(_now()), "model": cfg.model, "prompt_version": incident_llm.PROMPT_VERSION,
                "schema_version": incident_llm.SCHEMA_VERSION, "evidence_hash": r["evidence_hash"], "evidence_refs": json.dumps(refs, separators=(",", ":")), "result": "", "validation": "{}",
                "duration_ms": 0, "error": ""}
        fails = self.retry_after.get(iid, (0, 0))[1]
        try:
            res = self.client.chat(evidence_json, system=incident_llm.SYSTEM_PROMPT, schema=incident_llm.JSON_SCHEMA, user_msg=incident_llm.user_message(evidence_json))
        except OllamaError as e:
            kind = "unavailable" if e.kind in CONN_KINDS else "failed"
            self.stats["analyses_" + kind] += 1
            self.stats["last_analysis_error"] = str(e)[:200]
            self.retry_after[iid] = (time.time() + min(1800, 120 * (2 ** fails)), fails + 1)
            if fails == 0 or force:       # record the first failure only (every one when a person asked), so an outage does not fill the table
                self._insert("incident_analyses", [dict(base, status=kind, error=str(e)[:300])])
            return {"status": kind, "error": str(e)[:300], "analysis_id": base["analysis_id"]}
        v = incident_llm.validate(res["content"], set(refs), evidence_json, cfg.max_response_chars)
        base["duration_ms"] = int(res.get("duration_ms") or 0)
        base["model"] = res.get("model") or cfg.model
        base["validation"] = json.dumps({"errors": v.get("errors", []), "dropped": v.get("dropped", []), "warnings": v.get("warnings", []), "injection_flagged": san.flagged}, separators=(",", ":"))
        if not v["ok"]:
            self.stats["analyses_invalid"] += 1
            self.retry_after[iid] = (time.time() + min(1800, 300 * (2 ** fails)), fails + 1)
            self._insert("incident_analyses", [dict(base, status="invalid", error="; ".join(v["errors"])[:300])])
            return {"status": "invalid", "error": "; ".join(v["errors"])[:300], "analysis_id": base["analysis_id"]}
        self.retry_after.pop(iid, None)
        self.stats["analyses_ok"] += 1
        self._insert("incident_analyses", [dict(base, status="ok", result=json.dumps(v["value"], separators=(",", ":")))])
        return {"status": "ok", "error": "", "analysis_id": base["analysis_id"]}

    def loop(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as e:
                self.stats["last_error"] = str(e)[:200]
                log.warning("incident tick failed: %s", str(e)[:200])
            self.stop.wait(self.cfg.incident_interval_s)

    def public_stats(self):
        return dict(self.stats, enabled=bool(self.cfg.incidents_enabled), model_analysis=bool(self.cfg.enabled), engine=ENGINE_VERSION, prompt=incident_llm.PROMPT_VERSION,
                    thresholds={"alert_min_severity": self.cfg.incident_alert_min_severity, "alert_min_confidence": self.cfg.incident_alert_min_confidence,
                                "gap_min": self.cfg.incident_gap_min, "lookback_h": self.cfg.incident_lookback_h, "min_level": self.cfg.incident_min_level})
