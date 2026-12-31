"""Slack notifications for findings (README "Slack notifications for findings"): which (finding, host) pairs are posted, and what the message says. Pure: no network, no database.

The API builds one record per affected host of a finding (api/src/notify/hosts.js), from rows of that host only, and hands them over; nothing here invents a value. A record's id is
"<finding id>|<asset id>", so each host has its own message, history and cooldown. The rules:
  * the same finding on the same host is never posted twice. It is posted again ONLY as an update, when it materially changed on that host: it became more severe, or gained an
    account, a destination address, an affected item (CVE, rule, port, file, resource), a linked host, or its first source address. Updates wait for the cooldown; a change that
    arrives during it is posted when the cooldown has passed;
  * more events, a newer timestamp, or further source addresses are not a change. What was already posted is remembered, so a value that leaves and returns is not new;
  * what already exists when notifications are switched on (or when a data source becomes readable for the first time) is recorded, not posted;
  * findings an analyst resolved or dismissed are not posted;
  * choosing more categories or a lower threshold later does not post everything that already existed."""
import re

import cfgrisk_ai_notify
import owasp_notify
from slack_format import EMOJI, _split, code, esc, local

SEVERITIES = ("low", "medium", "high", "critical")
THRESHOLDS = ("critical", "high", "medium", "low")
CATEGORIES = {"incident": "Open incident", "authentication": "Credential access", "detection": "Repeated detection", "threat_intel": "Threat intelligence match", "vulnerability": "Vulnerability",
              "exposure": "Network exposure", "configuration": "Configuration", "integrity": "File integrity", "agent_health": "Agent health", "response": "Pending response", "behavior": "Unusual behaviour (unconfirmed)"}
DEFAULTS = {"enabled": False, "min_severity": "high", "categories": sorted(CATEGORIES), "cooldown_hours": 12, "max_per_hour": 20, "notify_updates": True, "epoch": ""}
CATEGORY_MARK = "category-host:"      # a new name for per-host tracking: after the upgrade, what already exists is recorded per host first, not posted
TITLE = "KAVACH SECURITY ALERT: CSIRT-FIN THREAT INTEL"
# what makes a finding on a host materially different. Source addresses count only when there was none before: during password guessing new addresses arrive all the time
MATERIAL = (("users", "account"), ("sources", "source address"), ("destinations", "destination address"), ("items", "affected item"), ("linked", "linked host"))
REMEMBER = 2000
_PATH = re.compile(r"^#/(incidents|recommendations)\?[A-Za-z0-9_.=&%-]{1,200}$")
UNKNOWN, NOT_RECORDED, NOT_AVAILABLE = "Unknown", "Not recorded", "Not available"


def clean_settings(data):
    """stored settings -> a complete, safe set. Anything unreadable falls back to the default; notifications are on only when `enabled` is exactly true."""
    d = data if isinstance(data, dict) else {}
    out = dict(DEFAULTS)
    out["enabled"] = d.get("enabled") is True
    if d.get("min_severity") in THRESHOLDS:
        out["min_severity"] = d["min_severity"]
    if isinstance(d.get("categories"), list):
        out["categories"] = sorted(c for c in set(d["categories"]) if c in CATEGORIES)
    for key, lo, hi in (("cooldown_hours", 1, 168), ("max_per_hour", 1, 200)):
        v = d.get(key)
        if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
            out[key] = v
    if isinstance(d.get("notify_updates"), bool):
        out["notify_updates"] = d["notify_updates"]
    out["epoch"] = str(d.get("epoch") or "")[:40]
    out["owasp"] = owasp_notify.clean(d.get("owasp"))
    out["ai_suggestions"] = cfgrisk_ai_notify.clean(d.get("ai_suggestions"))
    return out


def rank(sev):
    return SEVERITIES.index(sev) if sev in SEVERITIES else -1


def eligible(f, settings):
    return f.get("category") in settings["categories"] and rank(f.get("severity")) >= rank(settings["min_severity"])


def snapshot(f, before=None):
    """what has been seen for this pair: the highest severity and every material value, including those of `before`"""
    m, old = f.get("material") or {}, (before or {}).get("seen") or {}
    seen = {}
    for key, _word in MATERIAL:
        kept = [str(x) for x in old.get(key) or []]
        have = set(kept)
        seen[key] = (kept + [x for x in sorted({str(v) for v in m.get(key) or []}) if x not in have])[:REMEMBER]
    sev = max((f.get("severity"), (before or {}).get("severity")), key=rank)
    return {"severity": sev, "seen": seen}


def changes(before, f):
    """what materially changed on this host since `before` -> list of sentences (empty: nothing worth a new message)"""
    out = []
    if rank(f.get("severity")) > rank(before.get("severity")):
        out.append("severity rose from %s to %s" % (before.get("severity") or "unknown", f.get("severity")))
    m, seen = f.get("material") or {}, before.get("seen") or {}
    for key, word in MATERIAL:
        had = set(seen.get(key) or [])
        new = sorted({str(x) for x in m.get(key) or []} - had)
        if not new or (key == "sources" and had):
            continue
        plural = "es" if word.endswith("ss") else "s"
        shown = "" if key == "linked" else ": " + ", ".join(new[:5]) + (" (+%d more)" % (len(new) - 5) if len(new) > 5 else "")       # linked hosts are ids: the message names them below
        out.append("%d new %s%s on this host%s" % (len(new), word, "" if len(new) == 1 else plural, shown))
    return out


ANNOUNCE_MAX = 50
ANNOUNCE_DEFAULT = 20


def clean_announce(d):
    """the body of an "announce existing findings" request -> a safe dict, or None when there is none. Raises ValueError with a message that names what is wrong; nothing is adjusted.
    {min_severity, categories: [...], limit: 1..50, dry_run: bool}"""
    if d is None:
        return None
    if not isinstance(d, dict):
        raise ValueError("announce must be an object")
    sev = d.get("min_severity")
    if sev not in THRESHOLDS:
        raise ValueError("announce: min_severity must be one of %s" % ", ".join(THRESHOLDS))
    cats = d.get("categories")
    if not isinstance(cats, list) or not cats or any(c not in CATEGORIES for c in cats):
        raise ValueError("announce: categories must be a non-empty list of known categories")
    limit = d.get("limit", ANNOUNCE_DEFAULT)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= ANNOUNCE_MAX:
        raise ValueError("announce: limit must be a whole number from 1 to %d" % ANNOUNCE_MAX)
    return {"min_severity": sev, "categories": sorted(set(cats)), "limit": limit, "dry_run": d.get("dry_run") is True}


def decide(findings, states, settings, readable_categories, now_s, announce=None):
    """-> (messages, state_rows, summary).
    announce (clean_announce): a ONE-TIME request to post findings that already existed when notifications were switched on (they were only recorded). It posts, at most `limit` of them, those
    in the chosen categories at or above the chosen severity that were never posted and are not closed; each is posted once (it is then recorded as notified), so repeating the request
    cannot post the same finding twice. Everything else behaves as without it.
    findings: host records from the API, all severities. states: {finding_id: row with epoch, outcome, severity, notify_count, snapshot, last_notified_s, first_seen_s}.
    messages: [{finding, kind: 'new'|'update', key, changes}]. state_rows: only the rows that changed."""
    epoch = settings["epoch"]
    done = {k[len(CATEGORY_MARK):] for k, v in states.items() if k.startswith(CATEGORY_MARK) and v.get("epoch") == epoch}
    messages, rows = [], []
    summary = {"checked": 0, "new": 0, "updates": 0, "recorded_existing": 0, "suppressed_duplicates": 0, "held_by_cooldown": 0, "not_selected": 0, "closed": 0}
    if announce:
        summary.update(announced=0, announce_held=0)
    ann = {"n": 0}

    def announcing(f):
        """True when this existing, never-posted finding is to be announced now; False (and counted as held) when the limit is reached"""
        if not announce or f.get("category") not in announce["categories"] or rank(f.get("severity")) < rank(announce["min_severity"]) or f.get("status") in ("resolved", "dismissed"):
            return False
        if ann["n"] >= announce["limit"]:
            summary["announce_held"] += 1
            return False
        ann["n"] += 1
        summary["announced"] += 1
        return True

    def put(f, outcome, count, snap, first, notified):
        rows.append({"finding_id": f["id"], "epoch": epoch, "category": f.get("category", ""), "severity": f.get("severity", ""), "outcome": outcome, "notify_count": count, "snapshot": snap,
                     "first_seen_s": first, "last_notified_s": notified})

    def send(f, kind, count, why, first, before=None):
        messages.append({"finding": f, "kind": kind, "key": "finding:%s:%s:%s%d" % (f["id"], epoch, "n" if kind == "new" else "u", count), "changes": why})
        put(f, "notified", count, snapshot(f, before), first, now_s)

    seen = set()
    for f in findings:
        fid = f.get("id")
        if not fid or fid in seen or rank(f.get("severity")) < 0:
            continue
        seen.add(fid)
        summary["checked"] += 1
        old = states.get(fid)
        known = old is not None and (old.get("epoch") == epoch or old.get("outcome") == "notified")      # what was posted is remembered across off/on
        closed = f.get("status") in ("resolved", "dismissed")
        if not known:
            if closed:
                summary["closed"] += 1
                put(f, "closed", 0, snapshot(f), now_s, 0)
            elif f.get("category") not in done:
                if announcing(f):
                    send(f, "new", 1, [], now_s)
                    continue
                summary["recorded_existing"] += 1
                put(f, "baseline", 0, snapshot(f), now_s, 0)
            elif eligible(f, settings):
                summary["new"] += 1
                send(f, "new", 1, [], now_s)
            else:
                summary["not_selected"] += 1
                put(f, "not_selected", 0, snapshot(f), now_s, 0)
            continue
        if closed:
            summary["closed"] += 1
            continue
        count, first = int(old.get("notify_count") or 0), old.get("first_seen_s") or now_s
        why = changes(old.get("snapshot") or {}, f)
        if count == 0:
            # never posted (it existed already, or was not selected): only a real escalation in severity makes it news, or an explicit one-time announcement
            if announcing(f):
                send(f, "new", 1, [], first, old.get("snapshot"))
            elif rank(f.get("severity")) > rank((old.get("snapshot") or {}).get("severity")) and eligible(f, settings):
                summary["new"] += 1
                send(f, "new", 1, why, first, old.get("snapshot"))
            else:
                summary["suppressed_duplicates"] += 1
            continue
        if why and settings["notify_updates"] and eligible(f, settings):
            if now_s - float(old.get("last_notified_s") or 0) >= settings["cooldown_hours"] * 3600:
                summary["updates"] += 1
                send(f, "update", count + 1, why, first, old.get("snapshot"))
            else:
                summary["held_by_cooldown"] += 1               # the old snapshot stays, so the change is posted once the cooldown has passed
        else:
            summary["suppressed_duplicates"] += 1
    for category in sorted(set(readable_categories) & set(CATEGORIES)):
        if category not in done:
            rows.append({"finding_id": CATEGORY_MARK + category, "epoch": epoch, "category": category, "severity": "", "outcome": "category", "notify_count": 0, "snapshot": {}, "first_seen_s": now_s, "last_notified_s": 0})
    return messages, rows, summary


# ------------------------------------------------------------------ the message
def console_link(public_url, path):
    """only the two pages of this console, only with the configured address: nothing from data can turn into another link"""
    return public_url + "/" + path if public_url and isinstance(path, str) and _PATH.match(path) else ""


def local(dt, tz):
    """a naive-UTC datetime in the configured zone, to the second (several records can share one minute, so minutes would hide their order)"""
    if dt is None:
        return UNKNOWN
    from datetime import timezone
    d = dt.replace(tzinfo=timezone.utc)
    if tz is not None:
        d = d.astimezone(tz)
    return d.strftime("%Y-%m-%d %H:%M:%S") + " " + (d.tzname() or "UTC")


def _line(label, value):
    return "• *%s:* %s" % (label, value)


def _subs(items, none=None, limit=8, width=300):
    """indented sub-bullets of untrusted text, bounded, saying how many were left out"""
    items = [x for x in items or [] if x]
    if not items:
        return "\n   ◦ %s" % none if none else ""
    more = "\n   ◦ (+%d more in KAVACH)" % (len(items) - limit) if len(items) > limit else ""
    return "".join("\n   ◦ %s" % esc(x, width) for x in items[:limit]) + more


def _values(items, n=8, width=60, more=0):
    items = [x for x in items or [] if x not in (None, "")]
    if not items:
        return UNKNOWN
    extra = max(0, len(items) - n) + (more or 0)
    return ", ".join(esc(x, width) for x in items[:n]) + (" (+%d more)" % extra if extra else "")


def _prov(host):
    """where a host attribute came from: the asset inventory entry an administrator set, with who and when (only what is stored)"""
    who, when = host.get("set_by"), host.get("set_at")
    if not who and not when:
        return ""
    return " _(asset inventory%s%s)_" % (", set by %s" % esc(who, 60) if who else "", " at %s UTC" % esc(when, 20) if when else "")


def _firewall(fw):
    """the firewall outcome only when a record states one; otherwise what telemetry would establish it"""
    fw = fw if isinstance(fw, dict) else {}
    if fw.get("state") in ("blocked", "allowed", "mixed"):
        return "*%s* — %s" % (esc(fw["state"].upper(), 10), esc(fw.get("text") or "", 300))
    return "Not established — %s%s" % (esc(fw.get("text") or "no firewall action is recorded.", 240), (" Needs: %s" % esc(fw["needs"], 260)) if fw.get("needs") else "")


def _dict(v):
    return v if isinstance(v, dict) else {}


def render(f, kind, why, public_url="", tz=None, emoji=True, now=None, parse=None, demo=False):
    """-> a Slack message {text, blocks} about ONE host. Every value from the data is escaped and secret-redacted; a missing value says so."""
    if f.get("layout") == "agent_health":
        return render_health(f, kind, why, public_url, tz, emoji, now, parse, demo)
    host, net, count, blast = _dict(f.get("host")), _dict(f.get("network")), _dict(f.get("count")), _dict(f.get("blast"))
    sev = str(f.get("severity") or "unknown")
    category = f.get("category_label") or CATEGORIES.get(f.get("category"), NOT_RECORDED)
    title = f.get("title") or "Title not recorded"
    hostname = host.get("name") or UNKNOWN
    tag = "[TEST] " if demo else ""
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": (tag + TITLE)[:150], "emoji": bool(emoji)}}]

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

    if demo:
        section("*This is a test message. It is not a real finding: every value in it is a placeholder.*")
    icon = (EMOJI.get(sev, "") + " ") if emoji and EMOJI.get(sev) else ""
    top = ["*Severity:* %s%s: %s" % (icon, sev.upper(), esc(f.get("severity_indicator") or "no supporting indicator is recorded", 260)),
           "*Finding ID:* %s" % code(f.get("incident_id") or f.get("finding_id"), 64), "*Category:* %s" % esc(category, 60)]
    if kind == "update":
        top.append("*UPDATE for this host. What changed:*" + _subs(why, NOT_RECORDED, 6, 260))
    section("\n".join(top))

    unk = _dict(f.get("unknown"))
    source = ["*ATTACK SOURCE*", _line("Destination IP", _values(net.get("destinations"), 5, 45, net.get("more_destinations"))),
              _line("Threat intelligence", "") + _subs(f.get("intel"), "Not checked: no result is recorded.", 8, 280),
              _line("Ownership", "") + _subs(net.get("ownership"), unk.get("ownership") or NOT_AVAILABLE, 4, 260)]
    if unk.get("network"):
        source.append(_line("Why no address", esc(unk["network"], 700)))
    section("\n".join(source))

    ports = _values(net.get("ports"), 8, 8)
    if net.get("ports") and net.get("port_note"):
        ports += " (%s)" % esc(net["port_note"], 100)
    section("\n".join(["*TARGET SERVER*", _line("Hostname", esc(hostname, 120)), _line("Environment", (esc(host["environment"], 30) + _prov(host)) if host.get("environment") else UNKNOWN + (" — " + esc(unk["environment"], 220) if unk.get("environment") else "")),
                       _line("Owner", (esc(host["owner"], 80) + _prov(host)) if host.get("owner") else UNKNOWN + (" — " + esc(unk["owner"], 160) if unk.get("owner") else "")),
                       _line("Internal IP", _values(host.get("internal_ips"), 4, 45) + (" — " + esc(unk["internal_ips"], 160) if unk.get("internal_ips") and not host.get("internal_ips") else "")), _line("Destination port", ports), _line("Protocol", _values(net.get("protocols"), 4, 12))]))

    window = ""
    if f.get("time_basis") == "current":
        window = " in the current state (latest scan or snapshot%s)" % (", " + when(f.get("last_ts")) if f.get("last_ts") else "")
    elif f.get("first_ts") or f.get("last_ts"):
        window = " from %s to %s" % (when(f.get("first_ts")), when(f.get("last_ts")))
    number = "%s %s%s" % (count["n"], esc(count.get("unit") or "events", 80), window) if isinstance(count.get("n"), int) else UNKNOWN
    details = ["*ATTACK DETAILS*",
               _line("What was observed", esc(title, 180)) + _subs((f.get("observed") or []) + [f.get("baseline") or "Baseline: %s." % NOT_AVAILABLE], None, 5, 420),
               _line("Possible interpretation", "") + "\n   ◦ _Unconfirmed hypothesis:_ %s" % esc(f.get("hypothesis") or "none is offered.", 300)]
    if f.get("mitre"):
        details.append("   ◦ MITRE ATT&amp;CK, from the rule's metadata and not confirmed: %s" % _values(f["mitre"], 6, 16))
    linked = ["%s: %s" % (x.get("name") or UNKNOWN, x.get("why") or "link not described") for x in f.get("linked") or []]
    if f.get("linked_more"):
        linked.append("%d further linked host(s)" % f["linked_more"])
    known = ["%s: %s" % (label, ", ".join(str(v) for v in blast.get(key) or [])) for key, label in (("users", "Accounts"), ("sources", "Source addresses"), ("processes", "Processes")) if blast.get(key)]
    possible = ["host %s: %s" % (x.get("name") or UNKNOWN, x.get("why") or "reason not recorded") for x in blast.get("potential") or []]
    if isinstance(blast.get("potential_count"), int) and blast["potential_count"] > len(blast.get("potential") or []):
        possible.append("%d possibly connected host(s) in total" % blast["potential_count"])
    possible += ["service on this host: %s" % x for x in blast.get("services") or []]
    sc = _dict(f.get("scope"))
    scope_lines = []
    if sc:
        ev = "%s distinct source event reference%s" % (sc["distinct_events"], "" if sc["distinct_events"] == 1 else "s") if isinstance(sc.get("distinct_events"), int) else "distinct source events not counted"
        scope_lines.append("%d alert record%s; %s" % (sc.get("records", 0), "" if sc.get("records") == 1 else "s", ev))
        if sc.get("rules"):
            scope_lines.append("By rule: " + ", ".join("%s ×%d" % (esc(r["rule"], 40), r["n"]) for r in sc["rules"]) + (" (+%d more rules)" % sc["rules_more"] if sc.get("rules_more") else ""))
        scope_lines += list(sc.get("notes") or [])
        if sc.get("grouped"):
            scope_lines.append(sc["grouped"])
    details += [_line("Number of attempts/events", number) + _subs(scope_lines, None, 6, 420),
                _line("Other hosts involved", "") + _subs(linked, UNKNOWN, 8, 220),
                _line("Known blast radius (named in this host's records)", "") + _subs(known, "No account, source address or process is named.", 3, 300),
                _line("Possible blast radius (ESTIMATE, not evidence of involvement)", "") + _subs(possible, "Nothing further was found in the data checked; this does not rule it out.", 7, 220) + (("\n   ◦ " + esc(blast["services_note"], 260)) if blast.get("services_note") else ""),
                _line("Firewall action", _firewall(f.get("firewall"))),
                _line("Attack success", esc(f.get("success") or "Unknown: nothing recorded shows the outcome.", 300))]
    section("\n".join(details))

    if f.get("time_basis") == "current":
        timeline = "first seen %s; latest scan or snapshot %s" % (when(f.get("first_ts")), when(f.get("last_ts")))
    else:
        timeline = "first event %s; latest event %s" % (when(f.get("first_ts")), when(f.get("last_ts")))
    evidence = ["%s%s" % (when(e["ts"]) + ": " if e.get("ts") else "", e.get("text") or "") for e in f.get("evidence") or [] if isinstance(e, dict)]
    if isinstance(count.get("n"), int):
        evidence.insert(0, "Measured: %s %s%s" % (count["n"], count.get("unit") or "events", window))
    reason = "%s Confidence: %s%s" % (f.get("why") or "No explanation is recorded.", f.get("confidence") or NOT_RECORDED, " (%s)" % f["confidence_basis"] if f.get("confidence_basis") else "")
    section("\n".join(["*INVESTIGATION*", _line("Timeline", timeline),
                       _line("Evidence", "") + _subs(evidence, "No evidence line is recorded.", 6, 330),
                       _line("Why the alert was generated", esc(reason, 700)),
                       _line("Recommended investigation", "") + _subs(f.get("investigate"), NOT_AVAILABLE, 4, 260),
                       _line("Recommended mitigation (advisory only, nothing is done automatically)", "") + _subs(f.get("mitigate"), NOT_AVAILABLE, 4, 260),
                       _line("Limitations and missing telemetry", "") + _subs(f.get("limitations"), "None is listed; this does not mean the data is complete.", 11, 200)]))

    link = console_link(public_url, f.get("path"))
    if link and not demo:
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open incident in KAVACH" if f.get("incident_id") else "Open finding in KAVACH"}, "url": link}]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "%sThis message is about one host. Nothing was changed automatically.%s" % (
        ("" if public_url else "No console link: PUBLIC_BASE_URL is not set. "), " Sent %s." % esc(local(now, tz), 40) if now else "")}]})
    fallback = "%s[%s] %s: %s (%s)" % (tag, sev.upper(), esc(hostname, 80), esc(title, 160), esc(category, 60))
    return {"text": fallback, "blocks": blocks[:50]}


def _stamp(value, parse, tz):
    """a stored UTC time shown in the display zone, with the original UTC value kept beside it; 'not recorded' only when there is none"""
    if not value:
        return NOT_RECORDED
    try:
        t = parse(value) if parse else None
    except (ValueError, TypeError):
        t = None
    if t is None:
        return "%s UTC (could not be converted to the display zone)" % esc(value, 40)
    return "%s (UTC %s)" % (local(t, tz), esc(str(value), 40))


def render_health(f, kind, why, public_url="", tz=None, emoji=True, now=None, parse=None, demo=False):
    """Agent health: a monitoring gap, not an attack. Host, timing, agent and severity facts only. No source, port, protocol, firewall, attack-success, attempt or blast-radius field is shown,
    because none applies. Possible causes are labelled as possibilities; gaps are listed once, with the action that would fill each."""
    host, hl, sev = _dict(f.get("host")), _dict(f.get("health")), str(f.get("severity") or "unknown")
    hostname = host.get("name") or UNKNOWN
    tag = "[TEST] " if demo else ""
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": (tag + TITLE)[:150], "emoji": bool(emoji)}}]

    def section(text):
        for chunk in _split(text)[0]:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
    icon = (EMOJI.get(sev, "") + " ") if emoji and EMOJI.get(sev) else ""
    sil = hl.get("silence_text")
    top = ["*Severity:* %s%s — %s" % (icon, sev.upper(), esc(f.get("severity_indicator") or "no basis is recorded", 420)), "*Finding ID:* %s · *Category:* %s" % (code(f.get("finding_id"), 64), esc(f.get("category_label") or "Agent health", 40))]
    if kind == "update":
        top.append("*UPDATE for this host. What changed:*" + _subs(why, NOT_RECORDED, 6, 260))
    section("\n".join(top))
    summary = "*%s has stopped reporting.* No data has been stored from this host for %s as of %s (threshold %s h). The cause is not known." % (
        esc(hostname, 100), esc(sil, 20) if sil else "an unknown time", _stamp(hl.get("evaluated_ts"), parse, tz), esc(hl.get("threshold_h") or 24, 6))
    section("*SUMMARY*\n" + summary)
    env = (esc(host["environment"], 30) + _prov(host)) if host.get("environment") else "Not set"
    own = (esc(host["owner"], 80) + _prov(host)) if host.get("owner") else "Not set"
    crit = (esc(host["criticality"], 20) + _prov(host)) if host.get("criticality") else "Not set"
    ips = _values(host.get("internal_ips"), 4, 45) if host.get("internal_ips") else "none reported by the agent"
    ing = _dict(hl.get("ingest"))
    ingest = ("%s of %s hosts delivered data in the last 15 minutes before evaluation, so ingestion is working" % (ing["recent_hosts"], ing["hosts"]) if ing.get("recent_hosts") else
              "no host delivered data in the last 15 minutes, so ingestion itself may be failing" if ing.get("recent_hosts") == 0 else "not determined")
    hb = _stamp(hl.get("last_heartbeat_ts"), parse, tz) if hl.get("last_heartbeat_ts") else "no heartbeat time is stored for this host"
    ver = esc(hl.get("agent_version"), 40) + ((" (%s)" % esc(hl["agent_runtime"], 30)) if hl.get("agent_runtime") else "") if hl.get("agent_version") else "not reported by the agent"
    exp = "not reported by the agent; its default is %s s" % esc(hl.get("default_interval_s"), 6) if hl.get("default_interval_s") else "not reported by the agent"
    section("\n".join(["*OBSERVED*",
                       _line("Host", "%s · OS: %s · Addresses: %s" % (esc(hostname, 100), esc(host.get("os") or "not reported", 60), ips)),
                       _line("Last report", _stamp(hl.get("last_seen_ts"), parse, tz)),
                       _line("Measured from", esc(hl.get("measured_from") or "not recorded", 400)),
                       _line("Silent for", "%s at evaluation (%s)" % (esc(sil or "unknown", 20), _stamp(hl.get("evaluated_ts"), parse, tz))),
                       _line("Last heartbeat", hb), _line("Expected interval", exp), _line("Threshold", "%s h without a stored record" % esc(hl.get("threshold_h") or 24, 6)),
                       _line("Agent version", ver), _line("Environment", env), _line("Owner", own), _line("Criticality", crit), _line("Ingest connectivity", ingest),
                       _line("Message sent", local(now, tz) if now else NOT_RECORDED)]))
    section("\n".join(["*SEVERITY AND CONFIDENCE*", _line("Severity", esc(f.get("severity_indicator") or NOT_RECORDED, 420)),
                       _line("Confidence: %s" % esc(f.get("confidence") or NOT_RECORDED, 12), esc(f.get("confidence_basis") or NOT_RECORDED, 500))]))
    section("\n".join(["*POSSIBLE EXPLANATIONS* _(possibilities only; silence does not show which, if any, applies)_"] + ["   ◦ %s" % esc(x, 220) for x in f.get("explanations") or []]))
    section("\n".join(["*INVESTIGATION* _(advisory; nothing was changed automatically)_"] + ["   %d. %s" % (n, esc(x, 300)) for n, x in enumerate((f.get("investigate") or [])[:5], 1)]))
    need = [x for x in f.get("data_needed") or [] if isinstance(x, dict)]
    if need:
        section("\n".join(["*DATA NEEDED*"] + ["• *%s* — %s. %s" % (esc(x.get("field"), 60), esc(x.get("state"), 40), esc(x.get("action"), 330)) for x in need[:7]]))
    link = console_link(public_url, f.get("path"))
    if link and not demo:
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open finding in KAVACH"}, "url": link}]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "%sThis message is about one host. Nothing was changed automatically.%s" % (
        ("" if public_url else "No console link: PUBLIC_BASE_URL is not set. "), " Times are shown in %s; UTC originals are in brackets." % esc(getattr(tz, "key", None) or "UTC", 40))}]})
    return {"text": "%s[%s] %s: %s" % (tag, sev.upper(), esc(hostname, 80), esc(f.get("title") or "Agent health", 160)), "blocks": blocks[:50]}


def test_finding(channel):
    """placeholders only, labelled as such: a test never looks like a real finding"""
    return {"id": "TEST", "finding_id": "TEST", "category": "incident", "category_label": "Test notification", "severity": "low", "severity_indicator": "not a real severity", "title": "Slack delivery test (not a real finding)",
            "observed": ["If you can read this in %s, delivery works. If it appeared in another channel, the webhook belongs to that channel: create one for %s." % (channel, channel)],
            "hypothesis": "none: this is a test.", "success": "Not applicable: this is a test.", "why": "This message was requested from the console.", "evidence": [], "intel": ["Not checked: this is a test message."],
            "limitations": ["No host, network or event data is attached to a test message."], "first_ts": "", "last_ts": "", "path": ""}
