"""Rule suppressions (migration 021, docs/suppressions.md).

A suppression stops the processor from raising an ALERT when the alert's rule_id equals the suppression's rule_id AND every scope field the suppression sets (asset_id, user, src_ip) equals the
alert's. The underlying EVENT is always kept, tagged with the rule groups `suppressed` and `suppressed:<suppression_id>`, so a suppressed detection can still be found in Threat Hunting and counted
on the review page: nothing is lost, only the alert (and so the incident, notification and queue entry) is not created.

Safety properties (covered by backend/tests/test_suppress.py):
  * only rows with status 'active' and a future expires_ts are loaded; one that passes its expiry stops suppressing even if the processor has not reloaded (match() checks the clock);
  * a row with no rule_id never matches; matching is exact on rule_id (no wildcards) and exact on every scope field that is set;
  * a database error while loading keeps the PREVIOUS list (an outage must not silently end or start suppressing); a missing table or missing grant means "no suppressions" and is recorded in `error`;
  * this module only reads and filters in memory. It never writes to the database."""
import re
import time

MISSING = re.compile(r"UNKNOWN_TABLE|doesn't exist|does not exist|ACCESS_DENIED|Not enough privileges", re.I)


class SuppressionStore(object):
    def __init__(self):
        self.by_rule = {}          # rule_id -> [suppression dict]
        self.count = 0
        self.error = ""

    def load(self, ch):
        try:
            rows = ch.query("SELECT suppression_id, rule_id, asset_id, user, src_ip, toUnixTimestamp(expires_ts) AS exp FROM siem.rule_suppressions FINAL "
                            "WHERE status = 'active' AND expires_ts > now64(3)")
        except Exception as e:
            if MISSING.search(str(e)):
                self.by_rule, self.count = {}, 0
                self.error = "rule suppressions are not set up (apply migration 021 and its grants)"
                return
            raise                                                    # any other failure: keep what is loaded and let the caller log it
        self.error = ""
        self.replace(rows)

    def replace(self, rows):
        by = {}
        for r in rows:
            rid = (r.get("rule_id") or "").strip()
            if not rid:
                continue
            by.setdefault(rid, []).append({"id": r["suppression_id"], "asset_id": (r.get("asset_id") or "").strip(), "user": (r.get("user") or "").strip().lower(),
                                           "src_ip": (r.get("src_ip") or "").strip(), "exp": float(r.get("exp") or 0)})
        self.by_rule, self.count = by, sum(len(v) for v in by.values())

    def match(self, alert, now=None):
        """The id of the first active suppression that covers this alert, else None."""
        now = time.time() if now is None else now
        for s in self.by_rule.get(alert.get("rule_id") or "", ()):
            if s["exp"] <= now:
                continue
            if s["asset_id"] and s["asset_id"] != (alert.get("asset_id") or ""):
                continue
            if s["user"] and s["user"] != (alert.get("user") or "").strip().lower():
                continue
            if s["src_ip"] and s["src_ip"] != (alert.get("src_ip") or ""):
                continue
            return s["id"]
        return None


def filter_outputs(out, store, now=None):
    """out: [(topic, table, row)] from Processor.handle. Returns (kept, suppressed) where suppressed is [(suppression_id, alert_row)]. Alerts that match are dropped; the event(s) that raised
    them are tagged. Everything else is returned unchanged and in the same order."""
    if not store.count:
        return out, []
    kept, hit, tag = [], [], {}
    for item in out:
        topic, table, row = item
        if table == "alerts":
            sid = store.match(row, now)
            if sid:
                hit.append((sid, row))
                tag[row.get("rule_id")] = sid
                continue
        kept.append(item)
    if tag:
        for topic, table, row in kept:
            if table == "events" and row.get("rule_id") in tag:
                groups = list(row.get("rule_groups") or [])
                for g in ("suppressed", "suppressed:" + tag[row["rule_id"]]):
                    if g not in groups:
                        groups.append(g)
                row["rule_groups"] = groups
    return kept, hit
