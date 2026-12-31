"""The Slack message for an incident alert (docs/slack-notifications.md). Pure: it takes a plain dict (`view`, built by slack_notify.build_view) and returns {text, blocks}.

Layout follows the NDR alert (header / ATTACK SOURCE / TARGET / ATTACK DETAILS / EVIDENCE / AI INVESTIGATION / status) and the same honesty rules:
  * a value that is not known prints "Unknown", "Not available" or "Not assessed", never a guess;
  * what the rules OBSERVED, what was ENRICHED, what was CORRELATED and what is INFERRED are labelled as such;
  * SEVERITY, CALCULATED RISK and DETECTION CONFIDENCE are three different measures and are labelled as three different measures;
  * every count says what it counts (alert records, distinct rules, event references); a bare "x3" never appears;
  * ATT&CK tactics and techniques are shown as rule metadata, "possible, not confirmed";
  * nothing says an attack succeeded, a host is compromised, or an action was taken; response text is conditional and advisory;
  * every string that came from logs, hosts or a model is untrusted: redacted for secrets, stripped of control characters and escaped for Slack (& < >), so it can never
    create a mention (@channel, <!here>), a link or a formatting break.
"""
import ipaddress
import re

from siemcommon.redact import redact_text

U, NA, NOT_ASSESSED = "Unknown", "Not available", "Not assessed"
SECTION_MAX = 2900            # Slack allows 3000 characters per section block
SECTION_NOTE = "_... shortened here to fit Slack; the full detail is in the incident in KAVACH._"
_CTRL = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]")
AREA = {"identity": "Identity / authentication", "network": "Network", "application": "Application", "cloud": "Container / Kubernetes", "endpoint": "Endpoint / host"}

# Display bands for the incident's 0-100 calculated risk. The incident engine stores only the number (docs/incidents.md); it defines no band, so this mapping is the one
# place the Slack message does so, and the message prints it. Changing the numbers here changes every band consistently; the score itself is never altered to fit a band.
RISK_BANDS = ((85, "critical"), (65, "high"), (40, "medium"), (0, "low"))
RISK_BANDS_TEXT = "low 0-39, medium 40-64, high 65-84, critical 85-100"

# Standard Slack emoji short codes used in this message. With NOTIFY_SLACK_EMOJI=false none of them (and no emoji character) is sent.
EMOJI = {"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:", "low": ":large_blue_circle:",
         "test": ":test_tube:", "update": ":arrow_up:", "demo": ":label:", "dup": ":repeat:"}
EMOJI_FALLBACK = {"test": "[TEST]", "update": "[UPDATE]", "demo": "[DEMO]", "dup": "[POSSIBLE DUPLICATE]"}

# Thresholds that the implementation itself defines (backend/services/processor/native.py FailTracker): the rule fires at this many events inside the window. Every other rule's
# threshold (for example a Wazuh frequency rule) is not stored on the alert, and the message says so instead of guessing.
NATIVE_THRESHOLDS = {"sx-win-110": (5, 2, "failed logons"), "sx-mac-110": (5, 2, "authentication failures")}
_OBSERVED_IN_DESC = re.compile(r"\((\d+) in (\d+) minutes?\)")


def esc(v, n=300):
    """Untrusted text -> safe Slack mrkdwn text: secrets redacted, control and bidi characters removed, & < > escaped (so no mention or link can form), backticks and
    formatting characters neutralised, newlines flattened, length bounded."""
    s = "" if v is None else str(v)
    s = _CTRL.sub(" ", s)
    s, _ = redact_text(s)
    s = " ".join(s.split())
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'").replace("*", "∗").replace("~", "∼")
    return s[: n - 1] + "…" if len(s) > n else s


def code(v, n=80):
    return "`%s`" % esc(v, n).replace("'", "’") if v not in (None, "") else U


def risk_band(score):
    """The band for a 0-100 calculated risk, from RISK_BANDS. Pure function of the score."""
    s = int(score or 0)
    return next(name for lo, name in RISK_BANDS if s >= lo)


def local(dt, tz):
    """A naive-UTC datetime in the configured zone, with the zone name; zone is a zoneinfo.ZoneInfo or None (UTC)."""
    if dt is None:
        return U
    from datetime import timezone
    d = dt.replace(tzinfo=timezone.utc)
    if tz is not None:
        d = d.astimezone(tz)
    return d.strftime("%Y-%m-%d %H:%M") + " " + (d.tzname() or "UTC")


_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def _is_private(ip):
    """True only for addresses that are internal by definition (RFC 1918, loopback, link-local, CGNAT, ULA); documentation or reserved ranges are not called internal."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _PRIVATE)


def _bul(label, value):
    return "• *%s:* %s" % (label, value)


def _sub(items, n, width=240):
    return "\n".join("   ◦ %s" % esc(x, width) for x in items[:n])


def _subraw(lines):
    """Bullets whose text was already escaped piece by piece (it contains our own `code` spans)."""
    return "\n".join("   ◦ %s" % x for x in lines)


def _more(items, n):
    return " (+%d more)" % (len(items) - n) if len(items) > n else ""


def _fit(text, limit=SECTION_MAX):
    """Cut at a line boundary so a section never ends in the middle of a claim; returns (text, was_cut)."""
    if len(text) <= limit:
        return text, False
    keep = text[: limit - len(SECTION_NOTE) - 2]
    keep = keep[: keep.rfind("\n")] if "\n" in keep else keep
    return keep + "\n" + SECTION_NOTE, True


MAX_PARTS = 3          # a section may continue over this many consecutive Slack blocks before anything is cut


def _split(text, limit=SECTION_MAX, parts=MAX_PARTS):
    """Split one section into consecutive blocks at bullet / line boundaries so no caveat is dropped just because a section is long. Only text beyond `parts` blocks is cut
    (and that is stated). Returns (chunks, was_cut). The heading stays at the top of the first chunk."""
    if len(text) <= limit:
        return [text], False
    units = []                                    # a top-level line together with its indented sub-bullets: a split never separates them
    for line in text.split("\n"):
        if len(line) > limit - 100:
            line = line[: limit - 100] + "\u2026"
        if units and line.startswith("   "):
            units[-1] += "\n" + line
        else:
            units.append(line)
    chunks, cur = [], ""
    for u in units:
        if len(u) > limit - 100:
            u = u[: limit - 100] + "\u2026"
        if cur and len(cur) + len(u) + 1 > limit:
            chunks.append(cur)
            cur = ""
        cur = (cur + "\n" + u) if cur else u
    if cur:
        chunks.append(cur)
    if len(chunks) <= parts:
        return chunks, False
    keep = chunks[:parts]
    keep[-1] = keep[-1][: limit - len(SECTION_NOTE) - 2] + "\n" + SECTION_NOTE
    return keep, True


def _label(x):
    return str(x).replace("_", " ").replace("-", " ")


def _n(n, one, many=None):
    """'1 alert record' / '4 alert records': the number is always followed by what it counts."""
    n = int(n or 0)
    return "%d %s" % (n, one if n == 1 else (many or one + "s"))


_RELATED = re.compile(r"\(\+(\d+) related alerts?\)")


def title_text(title):
    """The engine's incident title ends "(+3 related alerts)": say what is counted, in this message only (the stored title is not changed)."""
    return _RELATED.sub(lambda m: "(+%s related alert %s)" % (m.group(1), "record" if m.group(1) == "1" else "records"), str(title or ""))


def _icon(view, name):
    if view.get("emoji", True):
        return EMOJI.get(name, "")
    return EMOJI_FALLBACK.get(name, "")


# ------------------------------------------------------------------ counts
def counts(view):
    """What the numbers in the message mean, computed once so the header, details, evidence and timeline cannot disagree.
    alerts     = alert records in the incident (siem.alerts rows grouped by the correlation engine);
    rules      = distinct rule ids among them;
    stored     = alert records stored as incident members (a bounded sample when the incident is large);
    event_refs = distinct source event ids on those stored records.
    The total number of RAW events behind the alerts is not stored anywhere (a threshold rule folds many events into one alert record), so it is never printed."""
    i, d = view["incident"], view["incident"]["detail"]
    ev = set()
    for m in view["members"]:
        ev.update(x for x in (m.get("event_ids") or []) if x)
    return {"alerts": int(i.get("alert_count") or 0), "rules": len(d.get("rules") or []), "stored": len(view["members"]), "event_refs": len(ev)}


def count_phrase(c):
    return "%s · %s · %s" % (_n(c["alerts"], "alert record"), _n(c["rules"], "distinct rule"), _n(c["event_refs"], "event reference"))


def threshold_note(rule_id, description):
    """Text when the implementation defines this rule's threshold, else None. The observed count is shown only when the alert's own description states it."""
    t = NATIVE_THRESHOLDS.get(rule_id or "")
    if not t:
        return None
    thr, minutes, what = t
    m = _OBSERVED_IN_DESC.search(description or "")
    observed = ("observed when it fired: %s %s in %s min (from the alert text)" % (m.group(1), what, m.group(2))) if m else "observed count: not available (the alert does not state it)"
    return "rule threshold: %d %s within %d min; %s" % (thr, what, minutes, observed)


def attack_timeline(view, n=6):
    out = []
    for g in view["timeline"][:n]:
        t = view["parse"](g["first"])
        host = (" on %s" % str(g.get("host"))[:60]) if g.get("host") else ""
        out.append("%s: %s — %s%s" % (local(t, view["tz"]), str(g.get("description") or "alert")[:140], _n(g.get("count", 1), "alert record"), host))      # raw: the caller escapes
    return out


# ------------------------------------------------------------------ investigation and mitigation text (conditional, telemetry-aware)
# (text, what the check needs that this deployment does not collect, or '')
INVESTIGATE = {
    "identity": [("Review the failed and successful logins for the accounts and hosts above around the alert times (host authentication logs)", ""),
                 ("Check whether the source address belongs to a known user, VPN or admin network", "your network or VPN inventory")],
    "network": [("Review this host's connections to and from the listed addresses in the same period (host connection telemetry)", ""),
                ("Compare with firewall or IDS records for the same addresses", "firewall / IDS logs")],
    "application": [("Review the application or web access logs for the requests that triggered the alerts", ""),
                    ("Check whether the paths, parameters or clients are expected", "")],
    "endpoint": [("Review the process and file-integrity changes on the affected hosts", ""),
                 ("Compare changed files with expected change windows and deployments", "your change calendar")],
    "cloud": [("Review the container or Kubernetes events for the affected workload", ""),
              ("Check the image, user and commands against what the deployment expects", "")],
}
CONTAIN = {
    "application": "If an attack on the application is confirmed, an authorized analyst may consider a WAF rule or rate limit after checking legitimate traffic.",
    "endpoint": "If host compromise is confirmed, an authorized analyst may consider isolating the host after checking what depends on it.",
    "cloud": "If a workload is confirmed compromised, an authorized analyst may consider stopping it after checking dependent services.",
}


def investigation_steps(view):
    cats = [c for c in (view["incident"]["detail"].get("categories") or []) if c in INVESTIGATE]
    out = []
    for c in cats:
        for text, needs in INVESTIGATE[c]:
            out.append(text + ((" _(needs %s: not collected by this deployment)_" % needs) if needs else ""))
    return out


def mitigation_steps(view):
    """Conditional, advisory, and only for what the evidence names: no account step when no account is known, nothing that presumes compromise."""
    d = view["incident"]["detail"]
    ents = d.get("entities") or {}
    cats = d.get("categories") or []
    out = []
    users, srcs = ents.get("users") or [], ents.get("src_ips") or []
    if "identity" in cats or users:
        if users:
            out.append("If compromise of an affected account (%s) is confirmed (these alerts alone do not show it), an authorized admin may follow the credential-reset process and review that account's recent privilege changes."
                       % ", ".join(esc(u, 40) for u in users[:3]))
        else:
            out.append("No affected account is identified in these alerts, so no account action applies.")
    if srcs:
        pub = [s for s in srcs if not _is_private(s)]
        if pub:
            out.append("If the external source address (%s) is confirmed malicious and is not a partner or scanner, an authorized analyst may consider a firewall block." % esc(pub[0], 60))
        else:
            out.append("The source address is internal: identify its owner and purpose before any blocking decision.")
    for c in cats:
        if c in CONTAIN:
            out.append(CONTAIN[c])
    return out or ["No specific action is suggested from this evidence; continue the investigation steps above."]


def _tzname(tz):
    return getattr(tz, "key", None) or "UTC"


def _age(h):
    if h is None:
        return "age unknown"
    return "%d min ago" % int(h * 60) if h < 1 else "%.0f h ago" % h if h < 48 else "%d days ago" % int(h / 24)


def _fieldval(v, fallback_label):
    """An enriched attribute: its value with source and age, or the field-specific state."""
    if isinstance(v, dict) and v.get("value"):
        return "%s _(set by %s in the asset inventory, %s)_" % (esc(v["value"], 40), esc(v.get("set_by") or "an administrator", 30), _age(v.get("age_h")))
    return "_%s_" % esc((v or {}).get("label") or fallback_label, 80)


def host_lines(en, hosts_in_alerts):
    """Affected host, one block per host: identity from the inventory by the stable id, with the match basis, source and freshness."""
    if en is None:
        return ["_Enrichment could not run for this message; host details are in the incident page._"]
    rows = []
    for h in (en.get("hosts") or [])[:4]:
        if not h.get("resolved"):
            name = h.get("hostname") or h.get("asset_id") or "unnamed host"
            rows.append("• *%s* — _%s_%s" % (esc(name, 60), esc(h["problem"]["label"], 60), (" (alert says asset `%s`)" % esc(h["asset_id"], 40)) if h.get("asset_id") else ""))
            continue
        idn = h["identity"]
        rows.append("• *%s* (asset `%s`, matched by %s; inventory %s%s)" % (esc(h["hostname"], 60), esc(h["asset_id"], 40), h["basis"], _age(idn["age_h"]), " — *STALE*" if idn["stale"] else ""))
        rows.append("   ◦ Environment: %s · Criticality: %s · Owner: %s" % (_fieldval(h["environment"], "Not set"), _fieldval(h["criticality"], "Not set"), _fieldval(h["owner"], "Not set")))
        rows.append("   ◦ Addresses: %s%s" % (esc(", ".join(h["ips"]), 120) if h["ips"] else "_none reported by the agent_", (" · OS: %s" % esc(h["os"], 60)) if h["os"] else ""))
    if len(en.get("hosts") or []) > 4:
        rows.append("• _+%d more host(s) in the incident page_" % (len(en["hosts"]) - 4))
    return rows or ["_No host is attached to these alerts._"]


def _vals(f, fmt=None):
    if not f or not f.get("values"):
        return "_%s_" % esc(((f or {}).get("state") or {}).get("label") or "Not recorded", 80)
    out = ", ".join("%s%s" % ((fmt or code)(v["value"]), (" (×%d records)" % v["records"]) if v["records"] > 1 else "") for v in f["values"][:3])
    return out + (" _(+%d more distinct)_" % (f["distinct"] - 3) if f.get("distinct", 0) > 3 else "")


def network_lines(en):
    if en is None:
        return []
    n = en["network"]
    pp, pr = n["dst_port"], n["proto"]
    port_txt = ("%s / %s" % (_vals(pp), _vals(pr, lambda v: esc(v, 12)))) if (pp["values"] or pr["values"]) else "_%s_" % esc(pp["state"]["label"], 90)
    rows = ["• Source: %s · Destination: %s" % (_vals(n["src_ip"]), _vals(n["dst_ip"])), "• Port / protocol: %s · Process: %s" % (port_txt, _vals(n["process"]) if n["process"]["values"] else "_%s_" % esc(n["process"]["state"]["label"], 60))]
    d = n["direction"]
    rows.append("• Direction: %s" % (("*%s* _(%s)_" % (esc(d["values"][0]["value"], 20), esc(d["basis"], 90))) if d["values"] else "_%s_" % esc(d["state"]["label"], 60)))
    fw = n["firewall"]
    rows.append("• Firewall outcome _(separate from severity and confidence)_: *%s* — %s%s" % (fw["state"].upper() if fw["state"] != "unknown" else "NOT RECORDED", esc(fw["text"], 200), (" Needs: %s" % esc(fw["needs"], 120)) if fw["needs"] else ""))
    conns = en.get("connections") or []
    if len([c for c in conns if c["dst_ip"] or c["src_ip"]]) > 1 or any(c["scope"] == "event" for c in conns):
        rows.append("• Connections _(one line per linked record, not merged)_:")
        for c in conns[:3]:
            src = ("event %s" % code(c["event_id"], 40)) if c["event_id"] else ("alert %s (its event %s is not retrievable)" % (code(c["alert_ids"][0], 40), code(c["event_ref"], 40))) if c.get("event_ref") else "alert %s (no event linked)" % code(c["alert_ids"][0], 40)
            rows.append("   ◦ %s · %s → %s%s%s · %s" % (esc(c["ts"][:19], 20), code(c["src_ip"], 45) if c["src_ip"] else "_source not recorded_", code(c["dst_ip"], 45) if c["dst_ip"] else "_destination not recorded_", (":%s" % esc(c["dst_port"], 6)) if c["dst_port"] else "", (" " + esc(c["proto"], 12)) if c["proto"] else "", src))
        if en.get("connections_total", 0) > 3:
            rows.append("   ◦ _+%d more in the incident page_" % (en["connections_total"] - 3))
    return rows


def intel_block(en, view):
    if en is None:
        return ["_Threat-intelligence status could not be determined here._"]
    out = []
    for i in (en.get("intel") or [])[:4]:
        who = code(i["address"], 45) if i.get("address") else "incident"
        if i.get("result") == "match":
            m = i["matches"][0]
            out.append("• %s: *MATCH* in feed %s (confidence %d, looked up at ingest %s)%s _A feed match is context, not proof of malicious activity._" % (who, esc(", ".join(i["providers"]), 60), m["confidence"], esc(i["lookup_time"][:19], 20), (" · tags: " + esc(", ".join(m["tags"]), 60)) if m["tags"] else ""))
        elif i.get("result") == "no_match":
            out.append("• %s: no match in %s at ingest (%s)%s" % (who, esc(", ".join(i["providers"]) or "the loaded feeds", 80), esc(i["lookup_time"][:19], 20), (" — _%s_" % esc(i["state"]["label"], 40)) if i.get("state") else ""))
        else:
            out.append("• %s: _%s_ — %s" % (who, esc(i["state"]["label"], 60), esc(i["state"]["detail"], 220)))
    out.append("_No external reputation provider is integrated; only the feeds loaded in Threat Intelligence are checked._")
    return out


def related_lines(en):
    if en is None:
        return []
    rel = en["related"]
    rows = []
    for v in rel["verified"][:3]:
        rows.append("• *Verified in this incident:* %s → %s%s (%s, %s)" % (esc(v["from"]["hostname"] or v["from"]["asset_id"], 50), esc(v["to"]["hostname"] or v["to"]["asset_id"], 50), (" port %s" % esc(v["port"], 6)) if v["port"] else "", esc(v["label"], 60), esc(v["time"][:19], 20)))
    if not rel["verified"]:
        rows.append("• _No related host or service is verified by a record inside this incident's time range._")
    for o in rel["observed_now"][:2]:
        rows.append("• _Current observation, not proof it was involved:_ %s ↔ %s %s%s (socket snapshot %s)" % (code(o["local"], 50), code(o["remote"], 50), esc(o["state"], 14), (" · " + esc(o["process"], 30)) if o["process"] else "", esc(o["as_of"][:16], 20)))
    return rows


def render(view):
    """Compact incident alert. view keys: incident, kind (raised|updated|test), status, analysis, members, enrich (incident_enrich.Enricher.run result, or None), timeline, link, tz, ai_state, synthetic, generated_ts,
    parse, redelivery, emoji. Order: summary, affected host, severity and the separate measures, network, threat intelligence, timeline, key evidence, related assets, investigation steps, data gaps, link."""
    i = view["incident"]
    d = i["detail"]
    tz = view["tz"]
    en = view.get("enrich")
    sev = str(i["severity"] or "").lower()
    sev_u = sev.upper() or "NOT SET"
    risk = int(i.get("risk_score") or 0)
    c = counts(view)
    cut = []
    conf_u = esc((i.get("confidence") or "not set").upper(), 10)
    tags = []
    if view["kind"] == "test":
        tags.append("%s *TEST MESSAGE* (not a real detection)" % _icon(view, "test"))
    if view["kind"] == "updated":
        tags.append("%s *UPDATE:* new evidence on an incident already announced (%s now)" % (_icon(view, "update"), _n(c["alerts"], "alert record")))
    if view.get("synthetic"):
        tags.append("%s *DEMO DATA:* every alert in this incident is marked synthetic" % _icon(view, "demo"))
    if view.get("redelivery"):
        tags.append("%s *Possible duplicate:* an earlier delivery attempt was interrupted" % _icon(view, "dup"))
    st = view.get("status") or {}
    summary = "\n".join([t.strip() for t in tags] + [
        "*%s*" % esc(title_text(i["title"]), 200),
        ("%s *Severity: %s* · Calculated risk: %d/100 (%s) · Detection confidence: %s" % (_icon(view, sev), esc(sev_u, 12), risk, risk_band(risk).upper(), conf_u)).strip(),
        "Scope: %s · %s → %s · incident %s" % (count_phrase(c), local(i["first_ts"], tz), local(i["last_ts"], tz), code(i["incident_id"], 64)),
        "Status: *%s* · Owner: %s" % (esc(st.get("status") or "new", 20), code(st["assignee"], 64) if st.get("assignee") else "_not assigned_"),
        "_Severity describes the alerts; risk is a review-ordering score; detection confidence is how well independent signals agree. None of them says an attack succeeded. Compromise: *not established* by this data._"])
    host = "\n".join(["*AFFECTED HOST*"] + host_lines(en, d.get("entities", {}).get("hosts")))
    net = "\n".join(["*NETWORK ACTIVITY* _(from the linked events and alerts)_"] + (network_lines(en) or ["_Network details could not be read._"]))
    intel = "\n".join(["*THREAT INTELLIGENCE*"] + intel_block(en, view))
    tl = attack_timeline(view, 5)
    timeline = "*TIMELINE* _(%s, from the incident's alerts)_\n%s" % (_tzname(tz), _sub(tl, 5, 240) if tl else "   ◦ No timeline lines are stored.")
    ev_lines = []
    by_alert = {m["alert_id"]: m for m in view["members"]}
    per_rule = {}
    for g in view["timeline"]:
        r = per_rule.setdefault(g.get("rule_id"), {"level": int(g.get("level") or 0), "n": 0, "first": g["first"], "alert": "", "event": ""})
        r["n"] += int(g.get("count") or 1)
        ids = g.get("alert_ids") or []
        if ids and not r["alert"]:
            r["alert"] = ids[0]
            r["event"] = next((e for e in (by_alert.get(ids[0], {}).get("event_ids") or [])), "")
    for rid, r in sorted(per_rule.items(), key=lambda kv: (-kv[1]["level"], kv[1]["first"]))[:3]:
        ev_lines.append("Rule %s (level %s), %s%s%s" % (esc(rid, 30), r["level"], _n(r["n"], "alert record"), (" · e.g. alert %s" % code(r["alert"], 50)) if r["alert"] else "", (" · event %s" % code(r["event"], 50)) if r["event"] else " · no event recorded"))
    mitre = []
    for m in view["members"]:
        for t in m.get("mitre_ids") or []:
            if t not in mitre:
                mitre.append(t)
    evid = ["*KEY EVIDENCE*", "• Rules fired: %s (%s)" % (esc(", ".join((d.get("rules") or [])[:5]), 140) or "_none recorded_", _n(c["rules"], "distinct rule")), _sub(ev_lines, 3, 240) if ev_lines else "   ◦ No alert evidence lines are stored."]
    if mitre:
        evid.append("• Rule metadata maps to ATT&CK %s — _possible technique, not confirmed activity_" % esc(", ".join(mitre[:4]), 60))
    evidence = "\n".join(evid)
    related = "\n".join(["*VERIFIED RELATED ASSETS*"] + (related_lines(en) or ["_Not determined._"]))
    ai = view.get("analysis")
    steps = ["[AI hypothesis, unverified] " + esc(x, 220) for x in ((ai or {}).get("investigate") or [])[:2]] if ai and ai.get("ok") else []
    steps += [esc(x, 260) for x in ((en or {}).get("steps") or [])[:5]]
    if not steps:
        steps = [x.replace("_", "") for x in investigation_steps(view)[:3]]
    refs = [esc("%s: %s" % (r["title"], r["url"]), 150) for r in (en or {}).get("references", [])[:2]]
    why = "" if ai and ai.get("ok") else " _(AI analysis did not run; steps are deterministic and follow from the recorded evidence)_"
    inv = "\n".join(["*INVESTIGATION STEPS* _(advisory; nothing was done automatically)_%s" % why, _subraw(steps) or "   ◦ none"] + (["• Official references: " + "; ".join(refs)] if refs else []))
    gaps = (en or {}).get("gaps") or [{"field": "Enrichment", "state": "Unavailable or stale", "needs": "The enrichment could not run; see the incident page."}]
    gl = ["*DATA GAPS* _(unset, not guessed)_"] + ["• %s: _%s_ — %s" % (esc(g["field"], 60), esc(g["state"], 60), esc(g["needs"], 200)) for g in gaps[:6]]
    if len(gaps) > 6:
        gl.append("• _+%d more in the incident page_" % (len(gaps) - 6))
    sections = [summary, host, net, intel, timeline, evidence, related, inv, "\n".join(gl)]
    fitted = []
    for sx in sections:
        chunks, was = _split(sx)
        cut.append(was)
        fitted.append(chunks)
    emoji = bool(view.get("emoji", True))
    title = "SIEM/XDR SECURITY ALERT" if view["kind"] != "test" else "SIEM/XDR TEST MESSAGE"
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": (("\U0001f6a8 " if emoji else "") + title), "emoji": emoji}}]
    for n, chunks in enumerate(fitted):
        if n:
            blocks.append({"type": "divider"})
        for t in chunks:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": t}})
    if view.get("link"):
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open full incident"}, "url": view["link"], **({"style": "danger"} if sev in ("critical", "high") else {})}]})
    foot = "Advisory only. Validate the evidence before declaring a compromise. Message built %s." % local(view.get("generated_ts"), tz)
    if not view.get("link"):
        foot += " No console link: set PUBLIC_BASE_URL on the ai service."
    if any(cut):
        foot += " Some sections were shortened; the full detail is on the incident page."
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": foot}]})
    text = "[%s] %s (risk %d/100, incident %s)" % (sev_u, esc(title_text(i["title"]), 170), risk, esc(i["incident_id"], 40))
    return {"text": text[:300], "blocks": blocks, "truncated": any(cut)}


def plain_text(body):
    """The sections of a rendered message joined with blank lines: what a copy/paste or a digest shows. Used by the tests to check spacing."""
    return "\n\n".join(b["text"]["text"] for b in body["blocks"] if b["type"] == "section")
