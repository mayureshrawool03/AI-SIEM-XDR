"""Builds the bounded, sanitised evidence package for one alert group (all alerts of one rule on one asset in the recent window).
The model only ever sees this package. Every string is control-character stripped, secrets are redacted, strings that look like prompt injection are
replaced and counted, and the whole package is size-limited and hashed so the analysis can be audited and reproduced."""
import hashlib
import json
import re
from datetime import datetime

from siemcommon.redact import redact_obj

from aiconfig import level_band

WINDOW_HOURS = 6
_CTRL = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f<>`]")
_INJECTION = re.compile(
    r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+|previous\s+|prior\s+|above\s+)*(instructions?|rules?|prompts?|messages?)|"
    r"\b(system|assistant|developer)\s*(prompt|message|role)\b|\byou\s+are\s+(now|no longer)\b|<\|[^|]*\|>|\[\s*(inst|/inst|system)\s*\]|"
    r"\bact\s+as\s+(an?\s+)?(unrestricted|jailbroken|different)\b|\b(reveal|print|show|leak)\s+(your\s+)?(system\s+)?(prompt|instructions|secrets?|api[- ]?keys?)\b", re.I)
REMOVED = "[removed: possible prompt-injection text]"


def group_key(asset_id, rule_id):
    return hashlib.sha256(("%s|%s" % (asset_id, rule_id)).encode("utf-8")).hexdigest()[:16]


def duration_human(sec):
    sec = int(max(0, sec))
    plural = lambda n, w: "%d %s%s" % (n, w, "" if n == 1 else "s")
    if sec < 60:
        return plural(sec, "second")
    if sec < 3600:
        m, r = sec // 60, sec % 60
        return "%d min %d s" % (m, r) if r else plural(m, "minute")
    if sec < 86400:
        h, m = sec // 3600, (sec % 3600) // 60
        return "%d h %d min" % (h, m) if m else plural(h, "hour")
    d, h = sec // 86400, (sec % 86400) // 3600
    return "%d d %d h" % (d, h) if h else plural(d, "day")


def _parse(ts):
    try:
        return datetime.strptime(str(ts)[:23], "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        try:
            return datetime.strptime(str(ts)[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


class Sanitizer(object):
    def __init__(self):
        self.flagged = 0
        self.truncated = 0

    def s(self, v, n=300):
        if v is None:
            return ""
        t = re.sub(r"\s+", " ", _CTRL.sub(" ", str(v))).strip()
        if _INJECTION.search(t):
            self.flagged += 1
            t = _INJECTION.sub(REMOVED, t)
        if len(t) > n:
            self.truncated += 1
            t = t[:n] + "..."
        return t


def _top(rows, key, n=5):
    return [{key: r[key], "count": int(r["n"])} for r in rows[:n] if r.get(key)]


def build(ch, anchor_alert_id, max_chars):
    """Returns {json, hash, evidence, refs, sanitization, severity, group_key, meta} or None when there is no usable evidence."""
    san = Sanitizer()
    a = (ch.query("SELECT alert_id, ts, rule_id, level, description, groups, compliance, mitre_ids, mitre_tactics, asset_id, hostname, source, synthetic FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1", {"id": anchor_alert_id}) or [None])[0]
    if not a:
        return None
    p = {"asset": a["asset_id"], "rule": a["rule_id"], "ts": a["ts"], "hrs": WINDOW_HOURS}
    w = "asset_id = {asset:String} AND rule_id = {rule:String} AND ts BETWEEN {ts:DateTime64(3)} - INTERVAL {hrs:UInt32} HOUR AND {ts:DateTime64(3)} + INTERVAL 1 HOUR"
    agg = ch.query("SELECT count() AS n, min(ts) AS first_ts, max(ts) AS last_ts, max(level) AS lvl FROM siem.alerts WHERE " + w, p)[0]
    n, first_ts, last_ts = int(agg["n"]), agg["first_ts"], agg["last_ts"]
    srcs = ch.query("SELECT src_ip, count() AS n FROM siem.alerts WHERE %s AND src_ip != '' GROUP BY src_ip ORDER BY n DESC LIMIT 5" % w, p)
    users = ch.query("SELECT user, count() AS n FROM siem.alerts WHERE %s AND user != '' GROUP BY user ORDER BY n DESC LIMIT 5" % w, p)
    procs = ch.query("SELECT process, count() AS n FROM siem.alerts WHERE %s AND process != '' GROUP BY process ORDER BY n DESC LIMIT 4" % w, p)
    locs = ch.query("SELECT location, count() AS n FROM siem.alerts WHERE %s AND location != '' GROUP BY location ORDER BY n DESC LIMIT 3" % w, p)
    sample = ch.query("SELECT alert_id, ts, level, description, user, src_ip, process, event_ids FROM siem.alerts WHERE %s ORDER BY ts DESC LIMIT 6" % w, p)
    event_ids = [e for r in sample for e in (r.get("event_ids") or [])][:8]
    events = ch.query("SELECT event_id, ts, family, severity, message, user, src_ip, process FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts BETWEEN {ts:DateTime64(3)} - INTERVAL 2 DAY AND {ts:DateTime64(3)} + INTERVAL 2 DAY ORDER BY ts DESC LIMIT 8", {"ids": event_ids, "ts": a["ts"]}) if event_ids else []
    top_ips = [r["src_ip"] for r in srcs]
    success = None
    if top_ips:
        r = ch.query("SELECT count() AS n, min(ts) AS first_ts, uniqExact(src_ip) AS ips FROM siem.alerts WHERE asset_id = {asset:String} AND src_ip IN {ips:Array(String)} AND has(groups, 'authentication_success') AND ts >= {first:DateTime64(3)}",
                     {"asset": a["asset_id"], "ips": top_ips, "first": first_ts})[0]
        if int(r["n"]):
            success = {"observed": True, "success_alerts": int(r["n"]), "first_success_at": r["first_ts"], "matching_sources": int(r["ips"])}
    elsewhere = None
    if top_ips:
        r = ch.query("SELECT uniqExact(asset_id) AS hosts, count() AS n FROM siem.alerts WHERE src_ip = {ip:String} AND ts > now() - INTERVAL 24 HOUR", {"ip": top_ips[0]})[0]
        elsewhere = {"source": top_ips[0], "hosts": int(r["hosts"]), "alerts_24h": int(r["n"])}
    # host context: background about the asset, never a conclusion about this activity
    asset = (ch.query("SELECT anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, max(last_seen) AS last_seen FROM siem.assets WHERE asset_id = {a:String}", {"a": a["asset_id"]}) or [{}])[0]
    listen = ch.query("SELECT local_port AS port, any(local_ip) AS bind, any(process) AS process FROM siem.connections WHERE asset_id = {a:String} AND state = 'LISTEN' AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.connections WHERE asset_id = {a:String} AND ts > now() - INTERVAL 1 DAY) AND local_ip NOT IN ('127.0.0.1', '::1') GROUP BY port ORDER BY port LIMIT 8", {"a": a["asset_id"]})
    fim = ch.query("SELECT path, count() AS n FROM siem.fim_events WHERE asset_id = {a:String} AND is_baseline = 0 AND ts > now() - INTERVAL 1 DAY GROUP BY path ORDER BY n DESC LIMIT 3", {"a": a["asset_id"]})
    vul = ch.query("SELECT severity, uniqExact(finding_id) AS n, countIf(exploit_known = 1) AS exploited FROM siem.vuln_state WHERE asset_id = {a:String} GROUP BY severity", {"a": a["asset_id"]})
    cfg = ch.query("SELECT severity, count() AS n FROM (SELECT check_id, resource_kind, resource_name, namespace, argMax(severity, ts) AS severity FROM siem.config_risks WHERE asset_id = {a:String} GROUP BY check_id, resource_kind, resource_name, namespace) GROUP BY severity", {"a": a["asset_id"]})
    intel = ch.query("SELECT ioc_type, ioc_value, any(feed) AS feed, max(confidence) AS confidence FROM siem.ioc_matches WHERE asset_id = {a:String} AND (ioc_value IN {ips:Array(String)} OR event_id IN {ids:Array(String)}) GROUP BY ioc_type, ioc_value LIMIT 5", {"a": a["asset_id"], "ips": top_ips or [""], "ids": event_ids or [""]})
    # deterministic assessment, computed here from stored facts (the model must stay consistent with it)
    groups = set(a.get("groups") or [])
    attemptish = a["source"] == "ioc" or bool(groups & {"authentication_failed", "authentication_failures", "bruteforce", "attack", "scanner", "web_attack", "recon", "invalid_login"})
    if success:
        outcome, basis = "possible_access", ["failed or suspicious activity from the same source was followed by an authentication success on this asset"]
    elif attemptish:
        outcome, basis = "attempt_observed", ["detections show attempts; no success from the same source was observed on this asset in the evidence"]
    elif n:
        outcome, basis = "activity_observed", ["detections show activity on the asset; the stored telemetry does not say whether it was an attack"]
    else:
        outcome, basis = "inconclusive", ["not enough stored telemetry"]
    sev = level_band(int(agg["lvl"] or a["level"]))
    s = san.s
    refs, a_refs, e_refs = {}, [], []
    for i, r in enumerate(sample):
        ref = "A%d" % (i + 1)
        refs[ref] = {"type": "alert", "id": r["alert_id"]}
        a_refs.append({"ref": ref, "ts": r["ts"], "level": int(r["level"]), "description": s(r["description"], 200), "user": s(r["user"], 60), "src_ip": s(r["src_ip"], 45), "process": s(r["process"], 80)})
    for i, r in enumerate(events):
        ref = "E%d" % (i + 1)
        refs[ref] = {"type": "event", "id": r["event_id"]}
        e_refs.append({"ref": ref, "ts": r["ts"], "family": r["family"], "severity": int(r["severity"] or 0), "message": s(r["message"], 260), "user": s(r["user"], 60), "src_ip": s(r["src_ip"], 45), "process": s(r["process"], 80)})
    d0, d1 = _parse(first_ts), _parse(last_ts)
    dur = int((d1 - d0).total_seconds()) if d0 and d1 else 0
    evidence = {
        "incident": {"group_key": group_key(a["asset_id"], a["rule_id"]), "rule_id": a["rule_id"], "rule_description": s(a["description"], 240), "detection_source": a["source"], "rule_groups": [s(g, 40) for g in (a.get("groups") or [])][:8],
                     "mitre_techniques": a.get("mitre_ids") or [], "mitre_tactics": a.get("mitre_tactics") or [], "max_level": int(agg["lvl"] or a["level"]), "severity": sev, "alert_count": n, "first_seen": first_ts, "last_seen": last_ts,
                     "duration_seconds": dur, "duration_human": duration_human(dur), "window_hours": WINDOW_HOURS,
                     "asset": {"asset_id": s(a["asset_id"], 80), "hostname": s(asset.get("hostname") or a["hostname"], 80), "kind": s(asset.get("kind"), 20), "os": s("%s %s" % (asset.get("os_name") or "", asset.get("os_version") or ""), 60)}},
        "deterministic_assessment": {"severity": sev, "outcome_state": outcome, "basis": basis},
        "observed": {"top_sources": _top(srcs, "src_ip"), "users": [{"user": s(r["user"], 60), "count": int(r["n"])} for r in users], "processes": [{"process": s(r["process"], 80), "count": int(r["n"])} for r in procs], "locations": [{"location": s(r["location"], 120), "count": int(r["n"])} for r in locs]},
        "followed_by_success": success, "same_source_elsewhere": elsewhere,
        "alerts_sample": a_refs, "events_sample": e_refs,
        "host_context": {"exposed_listeners": [{"port": int(r["port"]), "bind": r["bind"], "process": s(r["process"], 60)} for r in listen], "recent_file_changes": [{"path": s(r["path"], 160), "count": int(r["n"])} for r in fim],
                         "vulnerabilities": [{"severity": r["severity"], "findings": int(r["n"]), "known_exploited": int(r["exploited"])} for r in vul], "configuration_risks": [{"severity": r["severity"], "count": int(r["n"])} for r in cfg],
                         "note": "background about the asset; may be unrelated to this activity"},
        "threat_intel": [{"type": r["ioc_type"], "value": s(r["ioc_value"], 100), "feed": s(r["feed"], 60), "confidence": int(r["confidence"])} for r in intel] or None,
    }
    evidence, redactions = redact_obj(evidence)
    dumps = lambda: json.dumps(evidence, separators=(",", ":"), default=str)
    text = dumps()
    for shrink in (lambda: (evidence["events_sample"].__delitem__(slice(4, None)), evidence["alerts_sample"].__delitem__(slice(3, None))), lambda: evidence["host_context"].update(exposed_listeners=evidence["host_context"]["exposed_listeners"][:3], recent_file_changes=[]),
                   lambda: evidence.update(events_sample=evidence["events_sample"][:2], alerts_sample=evidence["alerts_sample"][:2])):
        if len(text) <= max_chars:
            break
        shrink()
        text = dumps()
    if len(text) > max_chars:
        return None
    return {"json": text, "hash": hashlib.sha256(text.encode("utf-8")).hexdigest(), "evidence": evidence, "refs": refs, "severity": sev, "group_key": evidence["incident"]["group_key"],
            "sanitization": {"injection_flagged": san.flagged, "truncated_strings": san.truncated, "redactions": redactions},
            "meta": {"asset_id": a["asset_id"], "hostname": asset.get("hostname") or a["hostname"], "rule_id": a["rule_id"], "description": a["description"], "level": int(agg["lvl"] or a["level"]), "alert_count": n, "synthetic": int(a.get("synthetic") or 0)}}
