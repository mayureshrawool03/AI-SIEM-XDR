"""Processing service: parse -> normalise -> enrich -> deduplicate -> evaluate rules -> sink topics."""
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import OrderedDict

from siemcommon import schema
from siemcommon.ch import CH
from siemcommon.config import (RAW_TOPICS, T_ALERTS, T_DLQ, T_FINDINGS, T_NORMALIZED, T_STATE, env, env_bool, env_int)
from siemcommon.kafkautil import dumps, make_consumer, make_producer, wait_for_kafka
from siemcommon.logutil import get_logger
from siemcommon.redact import redact_cmdline, redact_obj, redact_text

import agent_status
import health
import ioc_rescan
import native
import server_checks
import rule_store
import suppress
import syslog_norm
from detect_mode import rules_enabled
from vuln import VulnIndex, distro_key, finding_id, load_aliases, should_reload
from wazuh_engine import WazuhEngine

log = get_logger("processor")
HEALTH_MODE = env("HEALTH_ALERT_MODE", "shadow").strip().lower()   # off | shadow (default: changes are stored and shown, NO alert) | alerts (audit stopped / rules missing also raise an alert). Docs: docs/sensor-health.md
if HEALTH_MODE not in ("off", "shadow", "alerts"):
    HEALTH_MODE = "shadow"
ALERT_MIN_LEVEL = env_int("ALERT_MIN_LEVEL", 3)       # same default as Wazuh's log_alert_level
DEDUP_SIZE = env_int("DEDUP_CACHE_SIZE", 200000)
ASSET_THROTTLE_S = 30
SYSLOG_HEALTH_WRITE_S = env_int("SYSLOG_HEALTH_WRITE_S", 120)       # at most one health row per host and source in this time unless something changed

IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\b")


def json_fit(p, limit=8000, shed=("annotations", "containers", "labels", "rules", "subjects")):
    """Serialise an inventory payload so it fits the events.data column AND stays valid JSON. A plain [:8000] cut leaves an unparseable string, which hides the
    whole record from the Kubernetes views. Detail is shed whole-field at a time (the names listed in "truncated" say what was dropped), never cut mid-value."""
    s = json.dumps(p)
    if len(s) <= limit:
        return s
    q, dropped = dict(p), []
    for k in shed:
        if k in q and q[k]:
            q[k] = [] if isinstance(q[k], list) else {}
            dropped.append(k)
            q["truncated"] = list(dropped)
            s = json.dumps(q)
            if len(s) <= limit:
                return s
    keep = dict((k, q[k]) for k in ("cluster", "kind", "namespace", "name", "role_ref") if k in q)
    keep["truncated"] = dropped + ["other"]
    return json.dumps(keep)


UNSET_ID = 4294967295          # Linux: "no uid / auid reported" (and the audit login uid of a process that never had a login)


def base_name(path):
    return re.split(r"[\\/]", path or "")[-1]


def fit_endpoint(d, limit=8000):
    """an endpoint record (process / connection) as JSON that fits the events.data column AND stays valid: the long text fields are shortened, never the structure, and "truncated" says which"""
    s = json.dumps(d)
    if len(s) <= limit:
        return s
    q, cut = dict(d), []
    for k, n in (("parent_cmdline", 600), ("cmdline", 1500), ("parent_exe", 300), ("exe", 300), ("cwd", 200)):
        if isinstance(q.get(k), str) and len(q[k]) > n:
            q[k] = q[k][:n]
            cut.append(k)
            q["truncated"] = list(cut)
            s = json.dumps(q)
            if len(s) <= limit:
                return s
    return json.dumps({k: q[k] for k in ("action", "pid", "ppid", "name", "source", "direction", "proto", "dst_ip", "dst_port") if k in q} | {"truncated": cut + ["other"]})


def fit_result(rec, limit=8000):
    """a triage chunk as JSON that fits the events.data column AND stays valid: rows are dropped from the end (never cut mid-row), and "dropped_rows" says how many"""
    s = json.dumps(rec)
    if len(s) <= limit:
        return s
    rows = list(rec["rows"])
    while rows:
        rows.pop()
        s = json.dumps(dict(rec, rows=rows, truncated=True, dropped_rows=len(rec["rows"]) - len(rows)))
        if len(s) <= limit:
            return s
    return json.dumps(dict(rec, rows=[], truncated=True, dropped_rows=len(rec["rows"])))


def fit_context(ctx, limit=7900):
    """an alert's context column is cut at 8000 characters, which would break the JSON: shed the match detail instead, and say so"""
    c = dict(ctx)
    if len(json.dumps(c)) <= limit:
        return c
    for m in c.get("matched", []):
        for x in [m] + m.get("conditions", []):
            for k in ("value", "actual", "found", "pattern", "expected"):
                if isinstance(x.get(k), str):
                    x[k] = x[k][:80]
            if "correlation" in x:
                x["correlation"] = dict(x["correlation"], earlier_event_ids=x["correlation"]["earlier_event_ids"][-5:])
    for key in ("fields", "matched", "threshold"):
        if len(json.dumps(c)) <= limit:
            break
        c.pop(key, None)
        c["truncated"] = c.get("truncated", []) + [key]
    return c


def sha(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


class IOCStore(object):
    def __init__(self):
        self.ip, self.domain, self.hash = {}, {}, {}
        self.allow = set()
        self.loaded = 0
        self._keys = None              # (type, value) of the previous load; None until the first one, so a restart never counts everything as new
        self.added = []                # indicators this load has that the previous one did not: the look-back (ioc_rescan.py) searches stored events for exactly these

    @classmethod
    def from_rows(cls, rows, allow=()):
        """A matcher over just these indicators (the look-back's: only the new ones), with the same lookup and the same allowlist as live matching."""
        s = cls()
        for r in rows:
            tgt = {"ip": s.ip, "domain": s.domain, "hash": s.hash}.get(r["ioc_type"])
            if tgt is not None:
                tgt[r["value"].lower()] = r
        s.allow = set(allow)
        s.loaded = len(rows)
        return s

    def load(self, ch):
        base = "SELECT ioc_type, value, feed, confidence, tags, toString(feed_ts) AS feed_ts FROM siem.ioc_feed FINAL WHERE removed = 0"
        try:
            # migration 015: an indicator stops matching when it expires (expires_ts 1970 = never)
            rows = ch.query(base + " AND (expires_ts <= toDateTime(0, 'UTC') OR expires_ts > now())")
        except Exception as e:
            if "expires_ts" not in str(e):
                raise
            rows = ch.query(base)                                   # migration 015 not applied yet: no expiry
        allow = {(r["ioc_type"], r["value"].lower()) for r in
                 ch.query("SELECT ioc_type, value FROM siem.ioc_allowlist FINAL WHERE removed = 0")}
        ip, dom, hh = {}, {}, {}
        for r in rows:
            v = r["value"].lower()
            tgt = {"ip": ip, "domain": dom, "hash": hh}.get(r["ioc_type"])
            if tgt is not None:
                tgt[v] = r
        keys = {(r["ioc_type"], r["value"].lower()) for r in rows if r["ioc_type"] in ("ip", "domain", "hash")}
        self.added = [r for r in rows if r["ioc_type"] in ("ip", "domain", "hash") and (r["ioc_type"], r["value"].lower()) not in self._keys] if self._keys is not None else []
        self._keys = keys
        self.ip, self.domain, self.hash, self.allow = ip, dom, hh, allow
        self.loaded = len(rows)

    def lookup(self, text, extra_ips=()):
        hits = []
        seen = set()
        ips = set(IPV4.findall(text or "")) | set(i for i in extra_ips if i)
        for i in ips:
            r = self.ip.get(i)
            if r and ("ip", i) not in self.allow and ("ip", i) not in seen:
                seen.add(("ip", i))
                hits.append(("ip", i, r))
        for d in set(m.lower() for m in DOMAIN.findall(text or "")):
            parts = d.split(".")
            for k in range(len(parts) - 1):
                cand = ".".join(parts[k:])
                r = self.domain.get(cand)
                if r and ("domain", cand) not in self.allow and ("domain", cand) not in seen:
                    seen.add(("domain", cand))
                    hits.append(("domain", cand, r))
        for h in set(x.lower() for x in HASH.findall(text or "")):
            r = self.hash.get(h)
            if r and ("hash", h) not in self.allow and ("hash", h) not in seen:
                seen.add(("hash", h))
                hits.append(("hash", h, r))
        return hits


class Processor(object):
    def __init__(self):
        self.fail_tracker = native.FailTracker()        # burst detection for repeated authentication failures (Windows 4625, macOS)
        self.rules_on, why = rules_enabled()
        if why:
            (log.info if self.rules_on is False else log.warning)(why)
        self.engine = WazuhEngine(env("WAZUH_RULESET_DIR", "/srv/ruleset/wazuh-4.14"), log, load_rules=self.rules_on)
        log.info("wazuh ruleset loaded (rules %s): %s", "ON" if self.rules_on else "OFF", {k: v for k, v in self.engine.stats.items()})
        self.ch = CH(user="siem_processor", password=env("CH_PROCESSOR_PASSWORD", required=True))
        self.rules = rule_store.RuleStore(self.engine, log, native._MITRE)      # console-managed Wazuh + custom rules (migration 026, docs/detection-rules.md)
        self._rules_report = 0.0
        self.ioc = IOCStore()
        self.rescan = ioc_rescan.Rescanner(lambda: CH(user="siem_processor", password=env("CH_PROCESSOR_PASSWORD", required=True)), IOCStore.from_rows, redact_text, sha, log)   # look-back over recent events for NEW indicators (ioc_rescan.py)
        self.vuln = VulnIndex(load_aliases())
        self.health = health.HealthTracker()               # what changed since this host's previous heartbeat (docs/sensor-health.md)
        self.health_gate = health.AlertGate()
        self.dedup = OrderedDict()
        self.assets = {}
        self.asset_emit = {}
        self.syslog_health_memo = {}
        self.stats = {"in": 0, "dup": 0, "events": 0, "alerts": 0, "findings": 0, "errors": 0, "suppressed": 0}
        self.suppress = suppress.SuppressionStore()          # active rule suppressions (migration 021): matching alerts are not raised, their events are kept and tagged
        self._last_refresh = 0

    # ---------------------------------------------------------------- feeds
    def refresh_feeds(self, force=False):
        if not force and time.time() - self._last_refresh < 60:
            return
        try:
            self.suppress.load(self.ch)                      # its own guard: a failure keeps the previous list and never stops the IOC / vulnerability reload below
            if self.suppress.error and not getattr(self, "_warned_supp", False):
                log.info(self.suppress.error)
                self._warned_supp = True
        except Exception as e:
            log.warning("suppression refresh failed (keeping the previous list): %s", str(e)[:160])
        try:
            if self.rules.load(self.ch):
                self._rules_report = 0.0                    # report a change at once
        except Exception as e:
            log.warning("rule refresh failed (keeping the previous rules): %s", str(e)[:160])
        try:
            self.ioc.load(self.ch)
            if self.ioc.added:
                self.rescan.submit(self.ioc.added, self.ioc.allow)      # never blocks: it runs in its own thread, and only READS stored events
            # What changed? The importers write about once a day; reading the whole feed every minute is waste (and a memory spike). Reload on a changed signature or every 6 h.
            sig = None
            try:
                x = self.ch.query("SELECT count() AS n, toString(max(updated)) AS u FROM siem.cve_feed")[0]
                sig = (str(x["n"]), x["u"])
            except Exception:
                pass                                           # no signature: fall back to reloading
            if sig is not None and not force and not should_reload(sig, getattr(self, "_feed_sig", None), time.time() - getattr(self, "_feed_loaded", 0)):
                self._last_refresh = time.time()
                return
            # only what matching and a finding need; the description and links are cut (see vuln.lean). substringUTF8, NOT substring: substring counts bytes and can split a multi-byte character, and one undecodable row made the whole feed load fail (no finding for any host). Rows are read as a stream, never as one big string.
            cols = ("cve_id, package, version_start, version_end, fixed_version, cvss, severity, "
                    "exploit_known, toString(published) AS published, substringUTF8(description, 1, 240) AS description, arraySlice(refs, 1, 2) AS refs, source")
            try:
                # ecosystem/distro come from migration 010 (distro advisories with backport-aware versions); older databases do not have them yet
                rows = self.ch.query_iter("SELECT %s, ecosystem, distro FROM siem.cve_feed FINAL" % cols)
                self.vuln.load(rows)
            except Exception as e:
                if "ecosystem" not in str(e) and "distro" not in str(e):
                    raise
                if not getattr(self, "_warned_schema", False):       # once, not every 60 s
                    log.warning("SCHEMA INCOMPLETE: siem.cve_feed has no ecosystem/distro columns (apply db/clickhouse/migrations/010 and 011, then run scripts/feeds.sh refresh). "
                                "Matching upstream ranges only: backported fixes cannot be recognised until then.")
                    self._warned_schema = True
                self.vuln.load(self.ch.query_iter("SELECT %s FROM siem.cve_feed FINAL" % cols))
            self._feed_sig, self._feed_loaded = sig, time.time()
            try:
                import resource
                rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                log.info("CVE feed loaded: %d advisory rows for %d packages (peak memory %d MB)", self.vuln.count, len(self.vuln.by_pkg), rss // (1024 * 1024) if sys.platform == "darwin" else rss // 1024)
            except Exception:
                pass
            self._last_refresh = time.time()
        except Exception as e:
            log.warning("feed refresh failed (keeping previous): %s", e)

    # ---------------------------------------------------------------- helpers
    def seen(self, eid):
        if eid in self.dedup:
            self.dedup.move_to_end(eid)
            return True
        self.dedup[eid] = 1
        if len(self.dedup) > DEDUP_SIZE:
            self.dedup.popitem(last=False)
        return False

    def base_event(self, ev, now):
        a, ag, pv = ev["asset"], ev["agent"], ev["provenance"]
        ts = schema.parse_ts(ev["timestamp"])
        return {
            "event_id": ev["event_id"], "ts": schema.ch_ts(ts), "ingest_ts": schema.ch_ts(now),
            "schema_version": ev["schema_version"], "family": ev["family"], "asset_id": a["id"], "hostname": a["hostname"],
            "asset_kind": a.get("kind", "host"), "agent_id": ag["id"], "agent_version": ag.get("version", ""),
            "collector": pv.get("collector", ""), "synthetic": 1 if pv.get("synthetic") else 0, "severity": 0,
            "rule_id": "", "rule_description": "", "rule_groups": [], "mitre_ids": [], "mitre_tactics": [], "user": "",
            "src_ip": "", "dst_ip": "", "process": "", "location": pv.get("source", ""), "decoder": "", "message": "",
            "data": "{}", "raw": "",
        }, ts

    def asset_row(self, ev, now, kind=None):
        a, ag = ev["asset"], ev["agent"]
        aid = a["id"]
        cur = self.assets.setdefault(aid, {})
        os_ = a.get("os", {}) or {}
        cur.update({"hostname": a["hostname"], "kind": a.get("kind", "host"), "agent_id": ag["id"],
                    "agent_version": ag.get("version", ""), "agent_runtime": ag.get("runtime", ""),
                    "collector": ev["provenance"].get("collector", "")})
        if os_.get("name"):
            cur["os_name"] = os_["name"]
        if os_.get("version"):
            cur["os_version"] = os_["version"]
        if a.get("ips"):
            cur["ips"] = a["ips"]
        if ev["provenance"].get("synthetic"):
            cur["synthetic"] = 1
        epoch = "1970-01-01 00:00:00.000"
        t = schema.ch_ts(now)
        if kind == "inventory":
            cur["last_inventory"] = t
        if kind == "heartbeat":
            cur["last_heartbeat"] = t
        last = self.asset_emit.get(aid, 0)
        if kind is None and time.time() - last < ASSET_THROTTLE_S:
            return None
        self.asset_emit[aid] = time.time()
        evt = schema.ch_ts(schema.parse_ts(ev["timestamp"]))
        return {"asset_id": aid, "hostname": cur["hostname"], "kind": cur["kind"], "os_name": cur.get("os_name", ""),
                "os_version": cur.get("os_version", ""), "agent_id": cur["agent_id"], "agent_version": cur["agent_version"],
                "agent_runtime": cur["agent_runtime"], "collector": cur["collector"], "ips": cur.get("ips", []),
                "first_seen": evt, "last_seen": evt, "last_inventory": cur.get("last_inventory", epoch),
                "last_heartbeat": cur.get("last_heartbeat", epoch), "synthetic": cur.get("synthetic", 0)}

    def rules_report(self, now=None):
        """[(topic, table, row)] at most once a minute: which rule versions are really running (shown on the Rules page)"""
        if time.time() - self._rules_report < 60:
            return []
        self._rules_report = time.time()
        return [(T_STATE, "rule_engine_status", self.rules.report(os.environ.get("HOSTNAME", "processor")[:100], schema.ch_ts(now or schema.utcnow())))]

    def custom_rules(self, out, ev):
        """The custom-rule stage: runs over the normalised events this input produced, after the built-in detections, before suppressions."""
        if not self.rules.custom:
            return
        events = [row for _, table, row in out if table == "events"]
        ts = schema.parse_ts(ev["timestamp"]).timestamp()
        for uid, version, rule, ne, why in self.rules.evaluate(events, ts):
            rid = "sx-usr-" + uid.split(":", 1)[1]
            groups = ["custom_rule"] + rule.groups
            ctx = {"custom_rule": uid, "rule_version": version, "matched": why["matched"][:20], "threshold": why["threshold"],
                   "recommendation": rule.recommendation}                  # text for a person; nothing executes it
            al = self.mk_alert(ne, rid, rule.severity, rule.name, groups, rule.mitre, "custom-rule", fit_context(ctx))
            if why["threshold"]:
                al["alert_id"] = "al-" + sha(ne["event_id"], rid, "threshold")[:24]
                al["event_ids"] = [ne["event_id"]] + [x for x in why["threshold"]["event_ids"] if x != ne["event_id"]][-50:]
            al["context"] = json.dumps(fit_context(ctx))
            out.append((T_ALERTS, "alerts", al))
            if not ne.get("rule_id"):                                        # never overwrite what a built-in or Wazuh rule already said about the event
                self.apply_rule(ne, rid, rule.severity, rule.name, groups, rule.mitre)
            else:
                ne["rule_groups"] = list(ne.get("rule_groups") or []) + ["custom:" + rid]

    def mk_alert(self, ne, rule_id, level, desc, groups, mitre, source, ctx=None, full_log=""):
        groups = list(groups or [])
        plain, comp = WazuhEngine.split_groups(groups)
        a = {"alert_id": "al-" + sha(ne["event_id"], rule_id)[:24], "ts": ne["ts"], "ingest_ts": ne["ingest_ts"],
             "source": source, "rule_id": rule_id, "level": level, "description": desc, "groups": plain, "compliance": comp,
             "mitre_ids": mitre, "mitre_tactics": native.tactics_for(mitre), "asset_id": ne["asset_id"],
             "hostname": ne["hostname"], "agent_id": ne["agent_id"], "user": ne["user"], "src_ip": ne["src_ip"],
             "dst_ip": ne["dst_ip"], "process": ne["process"], "location": ne["location"], "event_ids": [ne["event_id"]],
             "full_log": redact_text(full_log or ne["message"])[0][:8000], "context": json.dumps(ctx or {})[:8000],
             "synthetic": ne["synthetic"]}
        self.stats["alerts"] += 1
        return a

    def apply_rule(self, ne, rule_id, level, desc, groups, mitre):
        plain, comp = WazuhEngine.split_groups(groups)
        ne.update(severity=level, rule_id=rule_id, rule_description=desc, rule_groups=plain + comp,
                  mitre_ids=mitre, mitre_tactics=native.tactics_for(mitre))

    def ioc_scan(self, ne, text, extra_ips, out, field_hint="message"):
        for typ, val, r in self.ioc.lookup(text, extra_ips):
            conf = int(r["confidence"])
            lvl = 12 if conf >= 80 else (10 if conf >= 50 else 7)
            m = {"match_id": "ioc-" + sha(ne["event_id"], typ, val)[:24], "ts": ne["ts"], "ioc_type": typ, "ioc_value": val,
                 "feed": r["feed"], "feed_ts": r["feed_ts"], "confidence": conf, "tags": r.get("tags", []),
                 "asset_id": ne["asset_id"], "hostname": ne["hostname"], "event_id": ne["event_id"], "field": field_hint,
                 "evidence": redact_text(text)[0][:300], "severity": lvl, "synthetic": ne["synthetic"]}
            out.append((T_FINDINGS, "ioc_matches", m))
            al = self.mk_alert(ne, "sx-ioc-100", lvl, "Threat intel match: %s %s (%s, confidence %d)" % (typ, val, r["feed"], conf),
                               ["threat_intel", "ioc"] + list(r.get("tags", [])), ["T1071"], "ioc",
                               {"ioc": val, "type": typ, "feed": r["feed"], "confidence": conf})
            out.append((T_ALERTS, "alerts", al))
            if lvl > ne["severity"]:
                ne["severity"] = lvl

    # ---------------------------------------------------------------- family handlers
    def handle(self, ev, now):
        out = self._handle(ev, now)
        self.custom_rules(out, ev)
        if self.suppress.count:
            out, hit = suppress.filter_outputs(out, self.suppress)
            self.stats["suppressed"] += len(hit)
            self.stats["alerts"] -= len(hit)                  # mk_alert counted them; they were not raised
        return out

    def _handle(self, ev, now):
        fam = ev["family"]
        ne, ts = self.base_event(ev, now)
        p = ev["payload"]
        out = []
        ar = None
        if fam == "response.result":
            ar = None                    # the responder is a second identity ON the host: it must never overwrite the host's own asset record (agent id, version, last seen)
        elif fam == "heartbeat":
            ar = self.asset_row(ev, now, "heartbeat")
        elif fam in ("inventory.software", "inventory.process", "inventory.config"):
            ar = self.asset_row(ev, now, "inventory")
        else:
            ar = self.asset_row(ev, now)
        if ar:
            out.append((T_STATE, "assets", ar))
        h = getattr(self, "h_" + fam.replace(".", "_"))
        h(ev, ne, ts, p, out)
        return out

    def h_heartbeat(self, ev, ne, ts, p, out):
        # heartbeats are not stored as events; the asset row is written by handle(). The agent's per-source system-log health is stored separately (docs/system-logs.md),
        # and what the agent says about itself (uptime, enabled collectors, send counters) is kept as one latest row per host (migration 022)
        row = agent_status.status_row(ev, schema.utcnow(), redact_text)
        out.append((T_STATE, "agent_status", row))
        if HEALTH_MODE != "off":
            try:
                for c in self.health.observe(ev, row, json.loads(row["sensors"]) if row.get("sensors") else {}):
                    self.emit_health(ev, ne, c, out)
            except Exception as e:                         # a health check must never stop heartbeats, the asset row or ingestion
                log.warning("health evaluation failed for %s: %s: %s", ev["asset"]["id"], type(e).__name__, str(e)[:120])
        for row in syslog_norm.health_rows(ev, schema.utcnow(), self.syslog_health_memo, SYSLOG_HEALTH_WRITE_S):
            out.append((T_STATE, "log_source_health", row))

    def emit_health(self, ev, ne, c, out):
        """One change (health.HealthTracker) -> an agent_health_events row, an events row (family agent.health, so it is searchable and an alert has evidence) and, only in alerts mode and
        only for the two audit changes seen while the agent kept running, ONE alert (bounded per host and per hour)."""
        eid = health.event_id(ev["asset"]["id"], c["kind"], ev["event_id"])
        alerted = 0
        nrow = dict(ne, event_id=eid, family="agent.health", message=c["title"][:1000], collector="kavach-platform", location="agent heartbeat",
                    data=json.dumps({"kind": c["kind"], "severity": c["severity"], "confidence": c["confidence"], "detail": c["detail"]})[:8000])
        det = native.HEALTH_DETECTIONS.get(c["kind"])
        if c["alert"] and det and HEALTH_MODE == "alerts" and det["level"] >= ALERT_MIN_LEVEL and self.health_gate.allow(ev["asset"]["id"], c["kind"]):
            self.apply_rule(nrow, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
            out.append((T_ALERTS, "alerts", self.mk_alert(nrow, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"], "native",
                                                           ctx={"health": {"kind": c["kind"], "confidence": c["confidence"], "detail": c["detail"]}}, full_log=c["title"])))
            alerted = 1
        out.append((T_NORMALIZED, "events", nrow))
        out.append((T_STATE, "agent_health_events", {
            "event_id": eid, "ts": ne["ts"], "ingest_ts": ne["ingest_ts"], "asset_id": ne["asset_id"], "hostname": ne["hostname"], "agent_id": ne["agent_id"], "kind": c["kind"], "severity": c["severity"],
            "confidence": c["confidence"], "title": c["title"][:300], "detail": json.dumps(c["detail"])[:4000], "alerted": alerted, "synthetic": ne["synthetic"]}))

    def native_log_detection(self, p, full, ts):
        """Windows Event Log events (payload['windows']) and macOS unified-log lines that only native rules understand."""
        w = p.get("windows")
        if isinstance(w, dict) and w.get("event_id"):
            return native.windows_event_detect(w, self.fail_tracker, ts.timestamp()), w
        if p.get("location") == "macos-unified-log":
            return native.macos_log_detect(full, self.fail_tracker, ts.timestamp()), None
        return None, None

    def h_log(self, ev, ne, ts, p, out):
        full = p["full_log"]
        res = self.engine.analyze(full, p.get("location", ""), now=ts.timestamp(), event_id=ne["event_id"])
        f = res["fields"]
        ne.update(message=redact_text(res["message"])[0][:8000], raw=redact_text(full)[0][:16000], decoder=res["decoder"] or "",
                  location=p.get("location", ne["location"]), process=res["program"] or p.get("program", ""),
                  src_ip=f.get("srcip", ""), dst_ip=f.get("dstip", ""),
                  user=f.get("dstuser") or f.get("user") or f.get("srcuser") or "",
                  data=json.dumps({"decoded": {k: v for k, v in f.items() if not re.search(r"(?i)pass|secret|token", k)}}))
        det, win = self.native_log_detection(p, full, ts)
        if win:
            ne.update(data=json.dumps({"decoded": {}, "windows": {k: win[k] for k in ("channel", "event_id", "record_id", "data") if k in win}}))
        if det:
            ne.update(user=det.get("user") or ne["user"], src_ip=det.get("src_ip") or ne["src_ip"])
            self.apply_rule(ne, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
            if det["level"] >= ALERT_MIN_LEVEL:
                out.append((T_ALERTS, "alerts", self.mk_alert(ne, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"], "native",
                                                              {"windows": win.get("data") if win else None}, full)))
        rule = res["rule"]
        if rule is not None and rule.level > 0 and not rule.noalert and not det:
            self.apply_rule(ne, "wazuh-" + rule.id, rule.level, rule.description, rule.groups, rule.mitre)
            if rule.level >= ALERT_MIN_LEVEL:
                chain = self.engine.explain_chain(res)
                al = self.mk_alert(ne, "wazuh-" + rule.id, rule.level, rule.description, rule.groups, rule.mitre, "wazuh-ruleset",
                                   None, full)
                al["context"] = json.dumps(fit_context({"decoder": res["decoder"], "fields": f, "rule_file": rule.file, "rule_version": rule.version, "matched": chain}))
                earlier = [x for c in chain for x in c.get("correlation", {}).get("earlier_event_ids", []) if x != ne["event_id"]]
                al["event_ids"] = [ne["event_id"]] + list(dict.fromkeys(earlier))[-50:]      # a frequency rule: the earlier events it counted
                out.append((T_ALERTS, "alerts", al))
        self.ioc_scan(ne, full, [ne["src_ip"], ne["dst_ip"]], out, "full_log")
        out.append((T_NORMALIZED, "events", ne))
        try:
            row = syslog_norm.build_row(ev, p, ne, ts, schema.utcnow(), redact_text)       # after the rules, so the row carries the detection level
        except Exception as e:                                      # a record that cannot be normalised must never stop the events and alerts above from being stored
            row = None
            self.stats["syslog_errors"] = self.stats.get("syslog_errors", 0) + 1
            log.warning("system-log normalisation failed for %s: %s", ne.get("event_id"), str(e)[:150])
        if row:
            out.append((T_NORMALIZED, "system_logs", row))

    def h_fim(self, ev, ne, ts, p, out):
        old, new = p.get("old") or {}, p.get("new") or {}
        det = native.fim_detect(p)
        path = p["path"]
        row = {"event_id": ne["event_id"], "ts": ne["ts"], "ingest_ts": ne["ingest_ts"], "asset_id": ne["asset_id"],
               "hostname": ne["hostname"], "path": path, "dir": native.dirname(path), "change_type": p["change_type"],
               "is_baseline": 1 if p["change_type"] == "baseline" else 0, "old_sha256": old.get("sha256", ""),
               "new_sha256": new.get("sha256", ""), "old_size": old.get("size", -1) if old else -1,
               "new_size": new.get("size", -1) if new else -1, "old_mode": old.get("mode", ""), "new_mode": new.get("mode", ""),
               "old_owner": old.get("owner", ""), "new_owner": new.get("owner", ""), "file_mtime": new.get("mtime", 0) or 0,
               "user": p.get("user", ""), "process": (p.get("process") or {}).get("name", ""),
               "attribution": p.get("attribution", "unavailable"), "severity": det.get("level", 0),
               "rule_id": det.get("rule_id", ""), "synthetic": ne["synthetic"]}
        out.append((T_NORMALIZED, "fim_events", row))
        ne.update(message="%s %s" % (p["change_type"], path), user=p.get("user", ""),
                  process=row["process"], data=json.dumps({"path": path, "change": p["change_type"], "old": old, "new": new}),
                  raw=json.dumps(p)[:8000])
        if det.get("level", 0) > 0:
            self.apply_rule(ne, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
            if det["level"] >= ALERT_MIN_LEVEL:
                out.append((T_ALERTS, "alerts", self.mk_alert(ne, det["rule_id"], det["level"], det["description"], det["groups"],
                                                              det["mitre"], "native", {"path": path, "old": old, "new": new})))
        for h in (new.get("sha256"),):
            if h:
                self.ioc_scan(ne, h, [], out, "new_sha256")
        out.append((T_NORMALIZED, "events", ne))

    def h_inventory_software(self, ev, ne, ts, p, out):
        pk = p["packages"]
        ne.update(message="software inventory snapshot: %d packages" % len(pk), data=json.dumps({"snapshot_id": p["snapshot_id"], "packages": len(pk)}))
        out.append((T_NORMALIZED, "events", ne))
        aid = ne["asset_id"]
        for k in pk:
            out.append((T_STATE, "software_inventory", {"asset_id": aid, "snapshot_id": p["snapshot_id"], "ts": ne["ts"],
                                                         "name": k["name"], "version": k["version"], "arch": k.get("arch", ""),
                                                         "vendor": k.get("vendor", ""), "source": k.get("source", "")}))
        self.vuln_scan(ne, pk, "host", "", out)

    def vuln_scan(self, ne, pk, scope, image, out):
        a = self.assets.get(ne["asset_id"], {})
        distro = distro_key(a.get("os_name", ""), a.get("os_version", "")) if scope == "host" else ""      # an image's base distro is not known here
        for k in pk:
            for r in self.vuln.match(k["name"], k["version"], k.get("source", ""), distro):
                fid = finding_id(ne["asset_id"], r["cve_id"], k["name"], scope, image)
                out.append((T_FINDINGS, "vuln_detections", {
                    "finding_id": fid, "ts": ne["ts"], "cve_id": r["cve_id"], "severity": r["severity"], "cvss": r["cvss"],
                    "package": k["name"], "installed": k["version"], "fixed_version": r.get("fixed_version", ""),
                    "asset_id": ne["asset_id"], "hostname": ne["hostname"], "scope": scope, "image": image,
                    "exploit_known": r.get("exploit_known", 0), "patch_available": 1 if r.get("fixed_version") else 0,
                    "source": r.get("source", ""), "source_ts": r.get("published", "1970-01-01 00:00:00"),
                    "description": ("[approximate: CentOS matched to the Red Hat advisory] " if r.get("approximate") else "") + r.get("description", ""),
                    "refs": r.get("refs", []), "synthetic": ne["synthetic"]}))
                self.stats["findings"] += 1
                if r["severity"] == "critical" and r.get("exploit_known"):
                    ne["severity"] = max(ne["severity"], 8)

    def h_inventory_process(self, ev, ne, ts, p, out):
        procs, conns = p.get("processes", []), p.get("connections", [])
        ne.update(message="process/network snapshot: %d processes, %d connections" % (len(procs), len(conns)),
                  data=json.dumps({"snapshot_id": p["snapshot_id"], "processes": len(procs), "connections": len(conns)}))
        out.append((T_NORMALIZED, "events", ne))
        aid = ne["asset_id"]
        for pr in procs:
            cmd = redact_text(pr.get("cmdline", ""))[0][:1000]
            out.append((T_STATE, "processes", {"asset_id": aid, "snapshot_id": p["snapshot_id"], "ts": ne["ts"], "pid": pr["pid"],
                                               "ppid": pr.get("ppid", 0), "name": pr["name"], "exe": pr.get("exe", ""),
                                               "user": pr.get("user", ""), "cmdline": cmd}))
            det = native.process_detect(pr)
            if det:
                pe = dict(ne, event_id="pr-" + sha(ne["event_id"], pr["pid"], pr["name"])[:30], family="inventory.process",
                          process=pr["name"], message="process %s (pid %s) %s" % (pr["name"], pr["pid"], pr.get("exe", "")))
                self.apply_rule(pe, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
                out.append((T_NORMALIZED, "events", pe))
                out.append((T_ALERTS, "alerts", self.mk_alert(pe, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"],
                                                              "native", {"pid": pr["pid"], "exe": pr.get("exe", "")})))
        for c in conns:
            out.append((T_STATE, "connections", {"asset_id": aid, "snapshot_id": p["snapshot_id"], "ts": ne["ts"], "proto": c["proto"],
                                                 "local_ip": c.get("local_ip", ""), "local_port": c["local_port"],
                                                 "remote_ip": c.get("remote_ip", ""), "remote_port": c.get("remote_port", 0),
                                                 "state": c.get("state", ""), "pid": c.get("pid", 0), "process": c.get("process", "")}))
            rip = c.get("remote_ip", "")
            if rip:
                ce = dict(ne, event_id="cn-" + sha(ne["event_id"], rip, c.get("remote_port", 0), c["local_port"])[:30],
                          dst_ip=rip, process=c.get("process", ""), message="connection %s -> %s:%s (%s)" % (c.get("local_ip", ""), rip, c.get("remote_port", 0), c.get("state", "")),
                          data=json.dumps(c), severity=0)
                before = len(out)
                self.ioc_scan(ce, rip, [rip], out, "remote_ip")
                if len(out) > before:
                    out.append((T_NORMALIZED, "events", ce))

    def h_inventory_config(self, ev, ne, ts, p, out):
        # every result (pass, fail, not evaluated) goes to siem.host_config_checks; a failure is ALSO a config risk, so it is used by the same pages as Docker and Kubernetes
        got = server_checks.evaluate(p)
        o = p.get("os") or {}
        for r in got["results"]:
            out.append((T_STATE, "host_config_checks", {
                "asset_id": ne["asset_id"], "hostname": ne["hostname"], "check_id": r["check_id"], "ts": ne["ts"], "scan_id": p["scan_id"], "platform": got["platform"],
                "os_name": got["label"][:120], "os_id": str(o.get("id", ""))[:40], "os_version": str(o.get("version_id", ""))[:40], "status": r["status"], "severity": r["severity"],
                "title": r["title"], "setting": r["setting"], "observed": r["observed"], "expected": r["expected"], "source": r["source"], "note": r["note"], "synthetic": ne["synthetic"]}))
            if r["status"] == "fail":
                out.append((T_FINDINGS, "config_risks", {
                    "risk_id": sha("srv", ne["asset_id"], r["check_id"])[:32], "ts": ne["ts"], "scope": "server", "check_id": r["check_id"], "title": r["title"], "severity": r["severity"],
                    "cluster": "", "namespace": "", "resource_kind": "Host", "resource_name": ne["hostname"], "asset_id": ne["asset_id"],
                    "evidence": ("%s: observed %s; expected %s" % (r["setting"], r["observed"], r["expected"]))[:400], "remediation": r["remediation"], "reference": "KAVACH server check", "synthetic": ne["synthetic"]}))
        failed = sum(1 for r in got["results"] if r["status"] == "fail")
        ne.update(message=("server configuration scan: %d checks, %d failed" % (len(got["results"]), failed)) if got["platform"] else "server configuration not assessed: %s" % got["label"],
                  data=json_fit({"scan_id": p["scan_id"], "os": o, "supported": bool(got["platform"]), "results": [[r["check_id"], r["status"]] for r in got["results"]]}))
        out.append((T_NORMALIZED, "events", ne))

    def h_container_runtime(self, ev, ne, ts, p, out):
        ne.update(message="container %s %s (%s)" % (p.get("name") or p["container_id"][:12], p["action"], p.get("image", "")),
                  process=p.get("process", ""), user=p.get("user", ""), data=json.dumps(p)[:8000],
                  raw=redact_text(json.dumps(p))[0][:8000])
        det = native.container_runtime_detect(p)
        if det:
            self.apply_rule(ne, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
            if det["level"] >= ALERT_MIN_LEVEL:
                out.append((T_ALERTS, "alerts", self.mk_alert(ne, det["rule_id"], det["level"], det["description"], det["groups"],
                                                              det["mitre"], "native", {"container": p["container_id"][:12], "image": p.get("image")})))
        self.ioc_scan(ne, p.get("command", ""), [], out, "command")
        out.append((T_NORMALIZED, "events", ne))

    def h_process(self, ev, ne, ts, p, out):
        """One process start/end reported by an endpoint sensor (docs/process-telemetry.md). Stored twice: a normal events row (so hunting, rules, correlation and ECS see it) and a typed
        process_events row (so process trees and ancestry can be queried). Secrets in the command lines are redacted again here. No detection runs in this handler: that is the rule pack's job."""
        cmd = redact_cmdline(p.get("cmdline", ""))[0][:4096]            # command-line rules, not log-text rules (see siemcommon.redact)
        pcmd = redact_cmdline(p.get("parent_cmdline", ""))[0][:4096]
        exe = p.get("exe", "")
        name = p.get("name") or base_name(exe)
        pname = p.get("parent_name") or base_name(p.get("parent_exe", ""))
        rec = dict(p, cmdline=cmd, parent_cmdline=pcmd, name=name)
        if pname:
            rec["parent_name"] = pname
        rec = {k: v for k, v in rec.items() if v not in ("", None)}
        ne.update(message=("process %s %s (pid %d%s)%s" % (p["action"], name or exe or "?", p["pid"], ", parent %s" % pname if pname else "", ": " + " ".join(cmd.split())[:200] if cmd else ""))[:1000],
                  process=name, user=p.get("user", ""), data=fit_endpoint(rec))
        out.append((T_NORMALIZED, "process_events", {
            "event_id": ne["event_id"], "ts": ne["ts"], "ingest_ts": ne["ingest_ts"], "asset_id": ne["asset_id"], "hostname": ne["hostname"], "agent_id": ne["agent_id"],
            "action": p["action"], "pid": p["pid"], "ppid": p.get("ppid", 0), "process_guid": p.get("process_guid", ""), "parent_guid": p.get("parent_guid", ""), "name": name[:256], "exe": exe,
            "cmdline": cmd, "cwd": p.get("cwd", ""), "user": p.get("user", ""), "uid": p.get("uid", UNSET_ID), "auid": p.get("auid", UNSET_ID), "login_user": p.get("login_user", ""),
            "sha256": (p.get("sha256") or "").lower(), "parent_name": pname[:256], "parent_exe": p.get("parent_exe", ""), "parent_cmdline": pcmd, "session": p.get("session", ""), "tty": p.get("tty", ""),
            "integrity": p.get("integrity", ""), "exit_code": p.get("exit_code", -1), "source": p.get("source", "other"), "source_ref": p.get("source_ref", ""), "severity": 0, "rule_id": "",
            "synthetic": ne["synthetic"]}))
        self.ioc_scan(ne, cmd, [], out, "command")
        out.append((T_NORMALIZED, "events", ne))

    def h_network_connection(self, ev, ne, ts, p, out):
        """One network connection attributed to a process by an endpoint sensor (the endpoint's own view; not network detection). The remote address is checked against the threat-intelligence feeds."""
        src, dst = p.get("src_ip", ""), p.get("dst_ip", "")
        name = p.get("name") or base_name(p.get("exe", ""))
        arrow = "%s:%s -> %s:%s" % (src or "?", p.get("src_port", "?"), dst or "?", p.get("dst_port", "?"))
        ne.update(message=("connection %s %s %s%s%s" % (p.get("action", "connect"), p["direction"], p["proto"] + " " if p.get("proto") else "", arrow, " (%s pid %s)" % (name, p["pid"]) if "pid" in p and name else ""))[:1000],
                  process=name, user=p.get("user", ""), src_ip=src, dst_ip=dst, data=fit_endpoint(dict(p, name=name)))
        out.append((T_NORMALIZED, "network_events", {
            "event_id": ne["event_id"], "ts": ne["ts"], "ingest_ts": ne["ingest_ts"], "asset_id": ne["asset_id"], "hostname": ne["hostname"], "agent_id": ne["agent_id"],
            "action": p.get("action", "connect"), "direction": p["direction"], "proto": p.get("proto", ""), "src_ip": src, "src_port": p.get("src_port", 0), "dst_ip": dst, "dst_port": p.get("dst_port", 0),
            "pid": p.get("pid", 0), "process_guid": p.get("process_guid", ""), "name": name[:256], "exe": p.get("exe", ""), "user": p.get("user", ""), "source": p.get("source", "other"),
            "source_ref": p.get("source_ref", ""), "severity": 0, "rule_id": "", "synthetic": ne["synthetic"]}))
        remote = dst if p["direction"] == "outbound" else (src or dst)
        if remote:
            self.ioc_scan(ne, remote, [remote], out, "remote_ip")
        out.append((T_NORMALIZED, "events", ne))

    def h_response_result(self, ev, ne, ts, p, out):
        """One chunk of read-only triage data the host's responder collected for an approved, signed command. Stored as an events row only (no typed table): the console reads it by command id.
        The responder redacts on the host; every text value is redacted again here, and command lines with the command-line rules."""
        rows = []
        for r in p["rows"]:
            r = redact_obj(r)[0]
            for k in ("cmdline", "command"):
                if isinstance(r.get(k), str):
                    r[k] = redact_cmdline(r[k])[0]
            rows.append(r)
        rec = dict(p, rows=rows)
        ne.update(message=("response %s: %s (part %d of %d, %d rows)%s for action %s" % (p["action"], p["section"], p["chunk"], p["chunks"], len(rows), ", truncated on the host" if p.get("truncated") else "", p["action_id"]))[:1000],
                  data=fit_result(rec))
        out.append((T_NORMALIZED, "events", ne))

    def h_container_config(self, ev, ne, ts, p, out):
        user = p.get("user", "")
        out.append((T_STATE, "containers", {
            "asset_id": ne["asset_id"], "container_id": p["container_id"], "name": p.get("name", ""), "image": p["image"],
            "state": p.get("state", ""), "privileged": int(bool(p.get("privileged"))), "user": user,
            "run_as_root": int(user in ("", "root", "0", "0:0")), "host_network": int(bool(p.get("host_network"))),
            "host_pid": int(bool(p.get("host_pid"))), "read_only": int(bool(p.get("read_only_rootfs"))),
            "cap_add": p.get("cap_add", []), "mounts": p.get("mounts", [])[:50], "ts": ne["ts"], "synthetic": ne["synthetic"]}))
        for r in native.container_risks(p):
            out.append((T_FINDINGS, "config_risks", dict(r, risk_id=sha("ctr", ne["asset_id"], p["container_id"], r["check_id"])[:32],
                                                         ts=ne["ts"], scope="container", cluster="", namespace="",
                                                         resource_kind="Container", resource_name=p.get("name") or p["container_id"][:12],
                                                         asset_id=ne["asset_id"], synthetic=ne["synthetic"])))
        ne.update(message="container config %s" % (p.get("name") or p["container_id"][:12]), data=json.dumps(p)[:8000])
        out.append((T_NORMALIZED, "events", ne))

    def h_container_image(self, ev, ne, ts, p, out):
        img = p["image"]
        pk = p.get("packages", [])
        reg = p.get("registry") or (img.split("/")[0] if "/" in img and ("." in img.split("/")[0] or ":" in img.split("/")[0]) else "docker.io")
        out.append((T_STATE, "container_images", {
            "asset_id": ne["asset_id"], "image": img, "registry": reg, "repository": p.get("repository", img.rsplit(":", 1)[0]),
            "tag": p.get("tag", img.rsplit(":", 1)[-1] if ":" in img else ""), "digest": p.get("digest", ""), "size": p.get("size", 0),
            "pkg_count": len(pk), "used_by": p.get("used_by", []), "ts": ne["ts"], "synthetic": ne["synthetic"]}))
        ne.update(message="image %s (%d packages)" % (img, len(pk)), data=json.dumps({"image": img, "digest": p.get("digest", ""), "packages": len(pk)}))
        out.append((T_NORMALIZED, "events", ne))
        if pk:
            self.vuln_scan(ne, pk, "image", img, out)

    def h_k8s_inventory(self, ev, ne, ts, p, out):
        out.append((T_STATE, "k8s_resources", {
            "cluster": p["cluster"], "namespace": p.get("namespace", ""), "kind": p["kind"], "name": p["name"], "uid": p.get("uid", ""),
            "labels": {str(k): str(v) for k, v in (p.get("labels") or {}).items()}, "images": p.get("images", []),
            "privileged": int(bool(p.get("privileged"))), "host_network": int(bool(p.get("host_network"))),
            "host_pid": int(bool(p.get("host_pid"))), "host_path": int(bool(p.get("host_path"))),
            "run_as_root": int(bool(p.get("run_as_root"))), "has_limits": int(bool(p.get("has_limits"))),
            "service_account": p.get("service_account", ""), "node": p.get("node", ""), "replicas": p.get("replicas", 0),
            "ts": ne["ts"], "synthetic": ne["synthetic"]}))
        for r in native.k8s_resource_risks(p):
            out.append((T_FINDINGS, "config_risks", dict(r, risk_id=sha("k8s", p["cluster"], p.get("namespace", ""), p["kind"], p["name"], r["check_id"])[:32],
                                                         ts=ne["ts"], scope="k8s", cluster=p["cluster"], namespace=p.get("namespace", ""),
                                                         resource_kind=p["kind"], resource_name=p["name"], asset_id=ne["asset_id"],
                                                         synthetic=ne["synthetic"])))
        ne.update(message="k8s %s %s/%s" % (p["kind"], p.get("namespace", ""), p["name"]), data=json_fit(p))
        out.append((T_NORMALIZED, "events", ne))

    def h_k8s_rbac(self, ev, ne, ts, p, out):
        for r in native.k8s_rbac_risks(p):
            out.append((T_FINDINGS, "config_risks", dict(r, risk_id=sha("rbac", p["cluster"], p.get("namespace", ""), p["kind"], p["name"], r["check_id"], r["title"])[:32],
                                                         ts=ne["ts"], scope="k8s", cluster=p["cluster"], namespace=p.get("namespace", ""),
                                                         resource_kind=p["kind"], resource_name=p["name"], asset_id=ne["asset_id"],
                                                         synthetic=ne["synthetic"])))
        out.append((T_STATE, "k8s_resources", {
            "cluster": p["cluster"], "namespace": p.get("namespace", ""), "kind": p["kind"], "name": p["name"], "uid": "",
            "labels": {"role_ref": p.get("role_ref", "")}, "images": [], "privileged": 0, "host_network": 0, "host_pid": 0,
            "host_path": 0, "run_as_root": 0, "has_limits": 1, "service_account": "", "node": "", "replicas": 0,
            "ts": ne["ts"], "synthetic": ne["synthetic"]}))
        ne.update(message="k8s rbac %s %s -> %s" % (p["kind"], p["name"], p.get("role_ref", "")), data=json_fit(p))
        out.append((T_NORMALIZED, "events", ne))

    def h_k8s_audit(self, ev, ne, ts, p, out):
        ne.update(message="%s %s%s %s/%s by %s -> %s" % (p["verb"], p.get("resource", ""), "/" + p["subresource"] if p.get("subresource") else "",
                                                          p.get("namespace", ""), p.get("name", ""), p.get("user", ""), p.get("response_code", "")),
                  user=p.get("user", ""), src_ip=(p.get("source_ips") or [""])[0], data=json.dumps(p)[:8000],
                  raw=json.dumps(p)[:8000], location=p.get("cluster", ""))
        det = native.k8s_audit_detect(p)
        if det:
            self.apply_rule(ne, det["rule_id"], det["level"], det["description"], det["groups"], det["mitre"])
            if det["level"] >= ALERT_MIN_LEVEL:
                out.append((T_ALERTS, "alerts", self.mk_alert(ne, det["rule_id"], det["level"], det["description"], det["groups"],
                                                              det["mitre"], "native", {"verb": p["verb"], "resource": p.get("resource"),
                                                                                       "namespace": p.get("namespace"), "code": p.get("response_code")})))
        self.ioc_scan(ne, ne["src_ip"], [ne["src_ip"]], out, "source_ip")
        out.append((T_NORMALIZED, "events", ne))


def main():
    if not wait_for_kafka():
        log.error("kafka not reachable")
        sys.exit(1)
    proc = Processor()
    proc.refresh_feeds(True)
    log.info("feeds: %d IOCs, %d CVE entries", proc.ioc.loaded, proc.vuln.count)
    consumer = make_consumer("siem-processor", RAW_TOPICS)
    producer = make_producer("processor")
    stop = threading.Event()
    last_stat = time.time()
    while not stop.is_set():
        open("/tmp/healthy", "w").write(str(time.time()))
        proc.refresh_feeds()
        for topic, table, row in proc.rules_report():
            producer.produce(topic, value=dumps({"table": table, "row": row}), key=row["instance"])
        for table, row in proc.rescan.drain():                          # matches the look-back found in recent events: the normal path to the writer, no alert
            producer.produce(T_FINDINGS, value=dumps({"table": table, "row": row}), key=row.get("asset_id", ""))
        producer.poll(0)
        msgs = consumer.consume(num_messages=200, timeout=1.0)
        if not msgs:
            continue
        for m in msgs:
            if m.error():
                log.warning("consume error: %s", m.error())
                continue
            proc.stats["in"] += 1
            try:
                ev = json.loads(m.value())
                if proc.seen(ev.get("event_id", "")):
                    proc.stats["dup"] += 1
                    continue
                outs = proc.handle(ev, schema.utcnow())
                for topic, table, row in outs:
                    while True:
                        try:
                            producer.produce(topic, value=dumps({"table": table, "row": row}),
                                             key=row.get("asset_id", "") or row.get("cluster", ""))
                            break
                        except BufferError:
                            producer.poll(0.5)
                    if table == "events":
                        proc.stats["events"] += 1
            except Exception as e:
                proc.stats["errors"] += 1
                log.error("processing failed (sent to DLQ): %s", e)
                producer.produce(T_DLQ, value=dumps({"received_at": time.time(), "reason": "processing: %s" % str(e)[:300],
                                                      "agent_id": "", "raw": redact_text(m.value().decode("utf-8", "replace")[:4000])[0]}))
            producer.poll(0)
        producer.flush(15)
        try:
            consumer.commit(asynchronous=False)
        except Exception as e:  # confluent_kafka.KafkaException; not imported so the unit tests can stub kafkautil
            # a batch of only errors (e.g. a topic not created yet) has no offset to commit: not fatal
            if e.args and getattr(e.args[0], 'code', lambda: None)() == -168:  # KafkaError._NO_OFFSET
                time.sleep(1)
            else:
                raise
        if time.time() - last_stat > 30:
            log.info("stats %s", proc.stats)
            last_stat = time.time()


if __name__ == "__main__":
    main()
