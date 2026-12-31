"""Slack alerts for OWASP Top 10:2025 findings (docs/owasp-mapping.md, "Slack"): which findings are posted, and what the message says. Pure: no network, no database.

The API hands over a small record per finding; nothing here invents a value. The rules:
  * what already exists when OWASP alerts are switched on (or when a data source is first read completely) is recorded, not posted;
  * a finding is posted when its severity AND status are among those the administrator chose;
  * it is posted again only when its severity rises above anything posted, or it moves to a different chosen status. The same severity-and-status pair is never posted twice,
    so a finding that flips back and forth cannot repeat. Updates wait for the cooldown;
  * more events or a newer timestamp are not a change. A false positive is never posted;
  * a message is only queued once its full detail has been supplied (the caller is told which ids need it)."""
import re

from slack_format import EMOJI, _split, code, esc, local

SOURCES = ("alerts", "incidents", "vulnerabilities", "config", "ports", "agent_health", "ueba")
SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("new", "investigating", "escalated", "resolved")
DEFAULTS = {"enabled": False, "severities": ["critical", "high"], "statuses": ["new", "escalated"], "epoch": ""}
STATE_PREFIX = "owasp:"                  # in siem.slack_finding_state, so no new table is needed
MARK = "owasp-source:"
TITLE = "KAVACH ALERT: OWASP TOP 10:2025"
UNKNOWN = "Not recorded"
_ID = re.compile(r"^OWF-[0-9a-f]{20}$")
_PATH = re.compile(r"^#/owasp\?range=30d&finding=OWF-[0-9a-f]{20}$")
_REFERENCE = re.compile(r"^https://(top10\.owasp\.org/2025/A(0[1-9]|10)_2025-[A-Za-z_]+/|nvd\.nist\.gov/vuln/detail/CVE-\d{4}-\d{4,})$")       # only addresses this product builds itself go into a message


def clean(data):
    """stored settings -> a safe set. On only when `enabled` is exactly true"""
    d = data if isinstance(data, dict) else {}
    out = {"enabled": d.get("enabled") is True, "epoch": str(d.get("epoch") or "")[:40]}
    for key, allowed in (("severities", SEVERITIES), ("statuses", STATUSES)):
        out[key] = [v for v in allowed if v in d[key]] if isinstance(d.get(key), list) else list(DEFAULTS[key])
    return out


def rank(sev):
    return SEVERITIES.index(sev) if sev in SEVERITIES else -1


def decide(items, states, cfg, cooldown_hours, readable_sources, now_s):
    """items: records from the API. states: {state id: row}. -> (messages, state rows, summary, ids that need detail)."""
    epoch = cfg["epoch"]
    done = {k[len(MARK):] for k, v in states.items() if k.startswith(MARK) and v.get("epoch") == epoch}
    messages, rows, need, seen = [], [], [], set()
    summary = {"checked": 0, "new": 0, "updates": 0, "recorded_existing": 0, "suppressed_duplicates": 0, "held_by_cooldown": 0, "not_selected": 0, "false_positive": 0}
    for f in items:
        fid = str(f.get("id") or "")
        sev, status = f.get("severity"), f.get("status")
        if not _ID.match(fid) or fid in seen or rank(sev) < 0 or status not in STATUSES + ("false_positive",):
            continue
        seen.add(fid)
        summary["checked"] += 1
        key = STATE_PREFIX + fid
        old = states.get(key)
        known = old is not None and (old.get("epoch") == epoch or old.get("outcome") == "notified")
        snap = (old or {}).get("snapshot") or {}
        posted, count = list(snap.get("posted") or []), int((old or {}).get("notify_count") or 0)
        first = (old or {}).get("first_seen_s") or now_s
        pair = "%s|%s" % (sev, status)
        selected = sev in cfg["severities"] and status in cfg["statuses"]

        def put(outcome, n, new_posted, notified):
            rows.append({"finding_id": key, "epoch": epoch, "category": str(f.get("category") or "")[:20], "severity": sev, "outcome": outcome, "notify_count": n,
                         "snapshot": {"severity": sev, "status": status, "posted": new_posted[-40:]}, "first_seen_s": first, "last_notified_s": notified})

        if not known:
            if f.get("source") not in done:
                summary["recorded_existing"] += 1
                put("baseline", 0, [], 0)
                continue
            changed, kind = True, "new"
        else:
            changed = snap.get("severity") != sev or snap.get("status") != status
            kind = "update" if count else "new"
        if status == "false_positive":
            summary["false_positive"] += 1
        elif not selected:
            summary["not_selected"] += 1
        # news: a chosen pair that was never posted, reached through a rise in severity or a change of status
        news = selected and status != "false_positive" and pair not in posted and changed
        if news and known:
            rose = rank(sev) > rank(snap.get("severity"))
            moved = status != snap.get("status")
            news = rose or moved
        if not news:
            if selected:
                summary["suppressed_duplicates"] += 1
            if not known or changed:
                put((old or {}).get("outcome") if count else "not_selected", count, posted, (old or {}).get("last_notified_s") or 0)
            continue
        if count and now_s - float(old.get("last_notified_s") or 0) < cooldown_hours * 3600:
            summary["held_by_cooldown"] += 1                 # nothing is recorded, so the change is posted once the cooldown has passed
            continue
        if not isinstance(f.get("detail"), dict):
            need.append(fid)                                 # nothing is recorded until the message can be written
            continue
        why = []
        if kind == "update":
            if snap.get("severity") != sev:
                why.append("severity changed from %s to %s" % (snap.get("severity") or "unknown", sev))
            if snap.get("status") != status:
                why.append("status changed from %s to %s" % (snap.get("status") or "unknown", status))
        summary["new" if kind == "new" else "updates"] += 1
        messages.append({"finding": f, "kind": kind, "key": "owasp:%s:%s:%d" % (fid, epoch, count + 1), "changes": why})
        put("notified", count + 1, posted + [pair], now_s)
    for source in sorted(set(readable_sources) & set(SOURCES)):
        if source not in done:
            rows.append({"finding_id": MARK + source, "epoch": epoch, "category": source, "severity": "", "outcome": "category", "notify_count": 0, "snapshot": {}, "first_seen_s": now_s, "last_notified_s": 0})
    return messages, rows, summary, need


# ------------------------------------------------------------------ the message
def link(public_url, path):
    return public_url + "/" + path if public_url and isinstance(path, str) and _PATH.match(path) else ""


def _list(items, none, limit=6, width=300):
    items = [x for x in items or [] if x]
    if not items:
        return "\n   • %s" % none
    more = "\n   • (+%d more in KAVACH)" % (len(items) - limit) if len(items) > limit else ""
    return "".join("\n   • %s" % esc(x, width) for x in items[:limit]) + more


def render(f, kind, why, public_url="", tz=None, emoji=True, now=None, parse=None):
    """-> {text, blocks}. Every value from the data is escaped and secret-redacted; a missing value says so."""
    d = f.get("detail") if isinstance(f.get("detail"), dict) else {}
    sev = str(f.get("severity") or "unknown")
    host = f.get("host") or "No host recorded"
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": TITLE, "emoji": bool(emoji)}}]

    def section(text):
        for chunk in _split(text)[0]:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})

    def when(value):
        if value and parse:
            try:
                return local(parse(value), tz)
            except (ValueError, TypeError):
                pass
        return UNKNOWN

    icon = (EMOJI.get(sev, "") + " ") if emoji and EMOJI.get(sev) else ""
    ids = d.get("alert_ids") or []
    total = d.get("alerts_total") or len(ids)
    alert_ids = ", ".join(code(i, 80) for i in ids[:8]) + (" (latest %d of %d)" % (min(len(ids), 8), total) if total > len(ids[:8]) else "") if ids else "None: this finding is not made of alert records"
    top = ["%s*%s* | *%s %s*" % (icon, sev.upper(), esc(f.get("category"), 12), esc(f.get("category_name"), 60)), "*%s*" % esc(f.get("title"), 180),
           "*Finding ID:* %s" % code(f.get("id"), 40), "*Alert IDs:* %s" % alert_ids, "*Host or asset:* %s" % esc(host, 200),
           "*Status when queued:* %s%s" % (esc(f.get("status"), 20), " (%s)" % esc(d.get("status_text"), 160) if d.get("status_text") else ""),
           "*First observed:* %s" % when(d.get("first_ts")), "*Latest observed:* %s" % when(d.get("last_ts"))]
    if d.get("stale"):
        top.append("*STALE:* the newest data behind this finding is old. Confirm the current state before acting.")
    if kind == "update":
        top.append("*UPDATE. What changed:*" + _list(why, "not recorded"))
    section("\n".join(top))

    rule = d.get("rule") or {}
    section("\n".join(["*WHY IT WAS RAISED*", "*Detection:* %s %s" % (code(rule.get("id"), 80), esc(rule.get("name"), 160)), esc(d.get("why") or "No explanation is recorded.", 500),
                       "*OWASP mapping:* %s, confidence %s. %s" % (esc(d.get("relation") or "not recorded", 10), esc(d.get("confidence") or "not rated", 10), esc(d.get("mapping_basis"), 300)),
                       "*Severity basis:* %s" % esc(d.get("severity_basis") or UNKNOWN, 200)]))

    vulns = ["%s (%s): installed %s, fixed in %s" % (v.get("cve"), v.get("severity"), v.get("installed") or "not recorded", v.get("fixed") or "not listed") for v in d.get("vulnerabilities") or []]
    if (d.get("vulnerabilities_total") or 0) > len(vulns):
        vulns.append("%d vulnerabilities in total" % d["vulnerabilities_total"])
    parts = ["*EVIDENCE*"]
    if vulns:
        parts.append("*Vulnerabilities:*" + _list(vulns, UNKNOWN, 6))
    parts.append("*Source values:*" + _list(["%s: %s" % (v.get("label"), v.get("value")) for v in d.get("values") or []], "None recorded.", 8, 320))
    parts.append("*Records:*" + _list(["%s%s" % (when(e["ts"]) + ": " if e.get("ts") else "", e.get("text") or "") for e in d.get("evidence") or []], "No evidence line is recorded.", 5, 380))
    if d.get("events"):
        parts.append("*Source event IDs (%d):* %s" % (d.get("events_total") or len(d["events"]), ", ".join(code(x, 80) for x in d["events"][:4])))
    section("\n".join(parts))

    known = d.get("known") or {}
    named = ["%s: %s" % (label, ", ".join(known.get(k) or [])) for k, label in (("hosts", "Hosts"), ("users", "Accounts"), ("sources", "Source addresses")) if known.get(k)]
    section("\n".join(["*KNOWN BLAST RADIUS (named in the records)*" + _list(named, "Nothing further is named.", 3, 300),
                       "*POTENTIAL IMPACT (estimate, not evidence of involvement)*" + _list(d.get("potential"), esc(d.get("potential_note"), 200) or "Nothing further was found in the data checked; this does not rule it out.", 7, 260),
                       "*Related incidents:*" + _list(d.get("incidents"), "None is linked in the stored records.", 4, 220),
                       "*Attack success:* %s" % esc(d.get("success") or "Not established.", 260)]))

    refs = ["<%s|%s>" % (r["url"], esc(r.get("label"), 100)) for r in d.get("references") or [] if isinstance(r, dict) and _REFERENCE.match(str(r.get("url") or ""))][:5]
    section("\n".join(["*INVESTIGATE (advisory)*" + _list(d.get("investigate"), "No step is recorded.", 4, 260),
                       "*REMEDIATE (advisory, nothing is done automatically)*" + _list(d.get("remediate"), "No step is recorded.", 4, 320),
                       "*Missing, stale or unavailable:*" + _list(d.get("missing"), "Nothing is listed; this does not mean the data is complete.", 8, 240),
                       "*References:* %s" % (" | ".join(refs) if refs else "None available")]))

    url = link(public_url, f.get("path"))
    if url:
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open this alert in KAVACH"}, "url": url}]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "%sA mapped finding is not proof of exploitation. Nothing was changed automatically.%s" % (
        "" if public_url else "No console link: PUBLIC_BASE_URL is not set. ", " Prepared %s." % esc(local(now, tz), 40) if now else "")}]})
    return {"text": "[%s] %s %s: %s (%s)" % (sev.upper(), esc(f.get("category"), 12), esc(host, 80), esc(f.get("title"), 140), esc(f.get("id"), 40)), "blocks": blocks[:50]}
