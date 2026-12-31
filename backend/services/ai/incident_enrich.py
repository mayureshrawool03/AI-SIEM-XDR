"""Incident enrichment (docs/incident-enrichment.md): the facts about an incident that the platform ALREADY holds, found and labelled, so an alert does not say "Unknown" for something the
product knows. Pure functions (no database, no clock) plus a small reader (`Enricher`) that runs the bounded queries.

Rules this module keeps, because they are what makes an enriched value trustworthy:
  * HOST IDENTITY comes from the asset inventory (siem.assets, siem.asset_attributes), by the stable asset id first. A hostname or an address is used only when it matches exactly one
    host, and the match basis is recorded. Two candidates are "ambiguous" and nothing is chosen. Every enriched value carries its source and how old it is.
  * NETWORK FACTS come from the events and alerts linked to the incident and stay EVENT-LEVEL: each connection keeps its own event id, time, addresses, port, protocol and action.
    Unrelated connections are never merged into one claim, and a socket snapshot is a CURRENT OBSERVATION (as of the snapshot), never proof that it was part of the incident.
  * A RELATED host or service is listed as verified only when a record inside the incident (an event or alert) shows the relationship. Snapshot-only relationships are labelled so.
  * THREAT INTELLIGENCE is reported only when a lookup actually happened: the processor checks every event against the indicator feeds loaded at ingest. A match carries its feed,
    confidence and time; "no match" is reported only when feeds were loaded before the event arrived, and is flagged stale when the feeds are old. Otherwise the state says why
    (no address, internal address, no feed configured, feeds unavailable). The platform has no external reputation-provider integration, and says so.
  * A value that cannot be resolved safely stays UNSET with a field-specific state and what would be needed to fill it. Nothing is guessed or substituted.
  * NOTHING here concludes that an attack succeeded. Severity, risk, confidence, the firewall outcome and the compromise assessment stay separate."""
import ipaddress
import logging
import re
from collections import Counter, OrderedDict
from datetime import datetime, timedelta

# the field-specific states that replace a bare "Unknown"
STATE = OrderedDict([
    ("not_recorded", "Not recorded in the source event"),
    ("no_event", "Not recorded in the source alert (no event is linked to it)"),
    ("host_not_in_inventory", "Host not found in inventory"),
    ("ambiguous", "Ambiguous: more than one host matches"),
    ("not_collected", "Not collected by this integration"),
    ("lookup_not_configured", "Lookup not configured"),
    ("unavailable_or_stale", "Unavailable or stale"),
    ("not_applicable", "Not applicable"),
    ("not_set", "Not set in the asset inventory"),
])
STALE_ASSET_H = 48
STALE_FEED_DAYS = 7
LOOPBACK = frozenset(("", "-", "0.0.0.0", "127.0.0.1", "::1", "::"))
BLOCK = re.compile(r"^(drop|dropped|deny|denied|block|blocked|reject|rejected|reset|blackhole|discard|discarded|refused|refuse|filtered)$", re.I)
ALLOW = re.compile(r"^(accept|accepted|allow|allowed|permit|permitted|pass|passed|established|success|open)$", re.I)
KEYS = {
    "action": ("action", "fw_action", "firewall_action", "event_action", "act", "verdict", "disposition"), "proto": ("protocol", "proto", "ip_protocol", "transport"),
    "src_port": ("src_port", "srcport", "source_port", "sport"), "dst_port": ("dst_port", "dstport", "dest_port", "destination_port", "dport"), "direction": ("direction", "dir", "traffic_direction"),
    "src": ("src_ip", "srcip", "source_ip", "sourceip", "client_ip"), "dst": ("dst_ip", "dstip", "dest_ip", "destination_ip"), "process": ("process", "program", "process_name", "proc", "comm"),
    "signature": ("signature", "alert_signature", "signature_name", "ids_signature"),
}
log = logging.getLogger("incident-enrich")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


def st(code, detail=""):
    """A field state: stable code, the words to show, and (optionally) what would fill it."""
    return {"state": code, "label": STATE[code], "detail": detail}


def _dt(v):
    if isinstance(v, datetime):
        return v.replace(tzinfo=None)
    s = str(v or "").replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def age_h(t, now):
    d = _dt(t)
    now = now.replace(tzinfo=None)
    return None if d is None or d.year < 1980 else round((now - d).total_seconds() / 3600.0, 1)


def is_ip(s):
    try:
        ipaddress.ip_address(str(s))
        return True
    except ValueError:
        return False


INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def is_private(ip):
    """An address on an internal network (RFC 1918 and similar). Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are NOT internal: they stand in for public addresses."""
    try:
        a = ipaddress.ip_address(str(ip))
        return any(a in n for n in INTERNAL if n.version == a.version)
    except ValueError:
        return False


def _pick(obj, names):
    """First present value of any of the names, at the top level or one level down (case-insensitive)."""
    if not isinstance(obj, dict):
        return ""

    def find(o):
        low = {str(k).lower(): v for k, v in o.items()}
        for n in names:
            v = low.get(n)
            if v is not None and not isinstance(v, (dict, list)) and str(v).strip():
                return str(v).strip()
        return ""
    top = find(obj)
    if top:
        return top
    for lv in ("fields", "data", "win", "system", "eventdata", "network", "event"):
        sub = obj.get(lv)
        if isinstance(sub, dict):
            v = find(sub)
            if v:
                return v
    return ""


def action_class(word):
    w = str(word or "").strip()
    return "blocked" if BLOCK.match(w) else "allowed" if ALLOW.match(w) else ""


# ------------------------------------------------------------------------------------------------- hosts: the asset inventory is the authority
def resolve_hosts(refs, assets, attrs, now):
    """refs: [{asset_id, hostname, dst_ips: [..], alerts: n}] the hosts the incident's alerts point at. assets: [{asset_id, hostname, ips, os_name, os_version, last_seen, kind}] from siem.assets.
    attrs: {asset_id: {criticality, environment, owner, updated_by, updated_ts}} from siem.asset_attributes.
    -> one entry per referenced host: resolved (with the inventory facts, each carrying its source and age) or unresolved (with the reason and what would resolve it)."""
    by_id = {a["asset_id"]: a for a in assets}
    by_name, by_ip = {}, {}
    for a in assets:
        by_name.setdefault(str(a.get("hostname") or "").lower(), []).append(a)
        for ip in a.get("ips") or []:
            by_ip.setdefault(ip, []).append(a)
    out, seen = [], set()
    for r in sorted(refs, key=lambda x: -int(x.get("alerts") or 0)):
        key = (r.get("asset_id") or "", str(r.get("hostname") or "").lower())
        if key in seen or (key == ("", "") and not r.get("dst_ips")):
            continue
        seen.add(key)
        a, basis, problem = None, "", None
        if r.get("asset_id"):                                                    # 1. the stable id
            a = by_id.get(r["asset_id"])
            basis = "asset id"
            if a is None:
                problem = st("host_not_in_inventory", "No inventory record has the asset id %s: the agent may have been removed, or its inventory has not arrived. Enrol the agent or check Hosts." % r["asset_id"])
        if a is None:                                                            # the id did not resolve (or none was given): fall back to a name or an address, only if unambiguous
            name = str(r.get("hostname") or "").lower()
            if name:                                                             # 2. a host name, only when exactly one host has it
                c = by_name.get(name, [])
                basis = "host name"
                if len(c) == 1:
                    a, problem = c[0], None
                elif len(c) > 1:
                    problem = st("ambiguous", "%d inventory hosts are named %s; nothing was chosen. Match by asset id once the alert carries one." % (len(c), r["hostname"]))
                elif problem is None:
                    problem = st("host_not_in_inventory", "No inventory host is named %s." % r["hostname"])
            else:                                                                # 3. an address (the alert's destination), only when exactly one host owns it
                cands = {}
                for ip in r.get("dst_ips") or []:
                    for h in by_ip.get(ip, []):
                        cands[h["asset_id"]] = h
                basis = "destination address"
                if len(cands) == 1:
                    a, problem = list(cands.values())[0], None
                elif len(cands) > 1:
                    problem = st("ambiguous", "The destination address is reported by %d hosts; nothing was chosen." % len(cands))
                else:
                    problem = st("host_not_in_inventory", "No inventory host owns the destination address.")
        if a is None:
            out.append({"resolved": False, "asset_id": r.get("asset_id") or "", "hostname": r.get("hostname") or "", "alerts": int(r.get("alerts") or 0), "problem": problem or st("host_not_in_inventory"), "basis": basis})
            continue
        at = attrs.get(a["asset_id"]) or {}
        seen_age = age_h(a.get("last_seen"), now)
        def attr(k, why):
            v = at.get(k)
            return {"value": v, "source": "siem.asset_attributes", "set_by": at.get("updated_by") or "", "age_h": age_h(at.get("updated_ts"), now)} if v else st("not_set", why)
        out.append({"resolved": True, "asset_id": a["asset_id"], "hostname": a.get("hostname") or r.get("hostname") or a["asset_id"], "alerts": int(r.get("alerts") or 0), "basis": basis,
                    "ambiguous_names": len(by_name.get(str(a.get("hostname") or "").lower(), [])) > 1,
                    "identity": {"source": "siem.assets", "as_of": str(a.get("last_seen") or ""), "age_h": seen_age, "stale": seen_age is not None and seen_age > STALE_ASSET_H},
                    "ips": [ip for ip in (a.get("ips") or []) if ip and ip not in LOOPBACK][:6], "os": " ".join(x for x in (a.get("os_name"), a.get("os_version")) if x),
                    "environment": attr("environment", "An administrator has not set an environment for this host (Hosts > attributes)."), "criticality": attr("criticality", "An administrator has not set a criticality for this host (Hosts > attributes)."),
                    "owner": attr("owner", "No owner is recorded for this host (Hosts > attributes).")})
    return out


# ------------------------------------------------------------------------------------------------- network facts stay event-level
def _facts(doc, rec, kind):
    flat = dict(doc.get("fields") or {}, **doc) if kind == "alert" and isinstance(doc, dict) else doc
    action = _pick(flat, KEYS["action"])
    return {"src_ip": rec.get("src_ip") or _pick(flat, KEYS["src"]), "dst_ip": rec.get("dst_ip") or _pick(flat, KEYS["dst"]), "src_port": _pick(flat, KEYS["src_port"]), "dst_port": _pick(flat, KEYS["dst_port"]),
            "proto": _pick(flat, KEYS["proto"]).lower(), "direction": _pick(flat, KEYS["direction"]).lower(), "process": rec.get("process") or _pick(flat, KEYS["process"]), "action": action[:40],
            "action_class": action_class(action), "signature": _pick(flat, KEYS["signature"])[:160]}


def direction_of(src, dst, recorded):
    if re.match(r"^(in|inbound|ingress|incoming)$", recorded or ""):
        return {"value": "inbound", "basis": "recorded by the source record"}
    if re.match(r"^(out|outbound|egress|outgoing)$", recorded or ""):
        return {"value": "outbound", "basis": "recorded by the source record"}
    if not src or not dst:
        return None
    ps, pd = is_private(src), is_private(dst)
    return {"value": "inbound" if (not ps and pd) else "outbound" if (ps and not pd) else "internal" if (ps and pd) else "external to external", "basis": "inferred from the address ranges; the records do not state a direction"}


def connections(members, alerts, events, parse_json):
    """Event-level connection records. One entry per linked EVENT (an event cited by several alerts appears once, with all of them); an alert with no event found gets its own entry, marked as
    coming from the alert. Entries are never merged: two connections with different ports or addresses stay two entries."""
    by_alert = {a["alert_id"]: a for a in alerts}
    ev_by = {e["event_id"]: e for e in events}
    cited = OrderedDict()                                        # event id -> alert ids that cite it
    for m in members:
        a = by_alert.get(m["alert_id"]) or {}
        for eid in (a.get("event_ids") or m.get("event_ids") or []):
            cited.setdefault(eid, []).append(m["alert_id"])
    out = []
    for eid, aids in cited.items():
        e = ev_by.get(eid)
        if not e:
            continue
        f = _facts(parse_json(e.get("data")), e, "event")
        out.append(dict(f, scope="event", event_id=eid, alert_ids=sorted(set(aids)), ts=str(e.get("ts") or ""), family=e.get("family") or "", host=e.get("hostname") or ""))
    covered = {a for e in out for a in e["alert_ids"]}
    for m in members:
        if m["alert_id"] in covered:
            continue
        a = by_alert.get(m["alert_id"]) or m
        refs_ = a.get("event_ids") or m.get("event_ids") or []
        f = _facts(parse_json(a.get("context")), a, "alert")
        if not (f["src_ip"] or f["dst_ip"]):
            continue
        out.append(dict(f, scope="alert", event_id="", event_ref=refs_[0] if refs_ else "", alert_ids=[m["alert_id"]], ts=str(m.get("ts") or ""), family="", host=m.get("hostname") or ""))
    return sorted(out, key=lambda x: x["ts"])


def network_summary(conns, linked_event_ids, events_found):
    """The incident-level network fields. A field with one value shows it; several different values are LISTED with their counts (never merged into one claim); a field that no linked record
    states carries the state that says why."""
    def field(name, label_missing):
        vals = Counter(c[name] for c in conns if c.get(name))
        if not vals:
            return {"values": [], "state": label_missing}
        return {"values": [{"value": v, "records": n} for v, n in vals.most_common(6)], "distinct": len(vals), "state": None}
    has_events = bool(events_found)
    missing = st("not_recorded", "") if has_events else (st("unavailable_or_stale", "The linked events are outside retention or were not stored, so their fields cannot be read.") if linked_event_ids else st("no_event", ""))
    f = {"src_ip": field("src_ip", st("not_recorded")), "dst_ip": field("dst_ip", st("not_recorded")),
         "dst_port": field("dst_port", missing), "src_port": field("src_port", missing), "proto": field("proto", missing), "process": field("process", missing), "signature": field("signature", missing)}
    dirs = [direction_of(c["src_ip"], c["dst_ip"], c["direction"]) for c in conns]
    dirs = [d for d in dirs if d]
    if dirs:
        c = Counter(d["value"] for d in dirs)
        recorded = any(d["basis"].startswith("recorded") for d in dirs)
        f["direction"] = {"values": [{"value": v, "records": n} for v, n in c.most_common(3)], "basis": "recorded by the source record" if recorded else "inferred from the address ranges; the records do not state a direction", "state": None}
    else:
        f["direction"] = {"values": [], "state": st("not_applicable", "Direction needs a source and a destination address; the linked records give neither.")}
    act = Counter(c["action_class"] for c in conns if c["action_class"])
    state = "mixed" if act.get("blocked") and act.get("allowed") else "blocked" if act.get("blocked") else "allowed" if act.get("allowed") else "unknown"
    f["firewall"] = {"state": state, "blocked": act.get("blocked", 0), "allowed": act.get("allowed", 0),
                     "text": {"blocked": "%d linked record(s) state a block or drop; none states the traffic was allowed." % act.get("blocked", 0), "allowed": "%d linked record(s) state the traffic was allowed; this does not say what it did afterwards." % act.get("allowed", 0),
                              "mixed": "Some linked records state a block and some an allow.", "unknown": "No linked record states a firewall action, so whether the traffic was blocked or allowed is not known."}[state],
                     "needs": "" if state != "unknown" else "A firewall or IDS integration whose events carry the action (drop/accept)."}
    f["event_records"] = {"linked": len(linked_event_ids), "found": len(events_found)}
    return f


# ------------------------------------------------------------------------------------------------- relationships: verified in the incident, or labelled as a current observation
def related_assets(conns, hosts, ip_owner, target_ids, snapshots, now):
    """verified: a record INSIDE the incident (event or alert) whose source address belongs to another inventoried host. observed_now: a current socket snapshot row, labelled as such."""
    verified, seen = [], set()
    names = {h["asset_id"]: h["hostname"] for h in hosts if h.get("resolved")}
    for c in conns:
        src_owner = ip_owner.get(c["src_ip"])
        dst_owner = ip_owner.get(c["dst_ip"]) or (list(target_ids)[0] if len(target_ids) == 1 else None)
        if not src_owner or not dst_owner or src_owner == dst_owner:
            continue
        key = (src_owner, dst_owner, c["dst_port"], c["proto"])
        if key in seen:
            continue
        seen.add(key)
        verified.append({"from": {"asset_id": src_owner, "hostname": names.get(src_owner, "")}, "to": {"asset_id": dst_owner, "hostname": names.get(dst_owner, "")}, "port": c["dst_port"], "proto": c["proto"], "time": c["ts"],
                         "evidence": {"scope": c["scope"], "event_id": c["event_id"], "alert_ids": c["alert_ids"][:3]}, "label": "recorded in the incident's own %s" % ("event" if c["scope"] == "event" else "alert")})
    current = []
    for s in snapshots[:6]:
        current.append({"asset_id": s["asset_id"], "local": "%s:%s" % (s.get("local_ip"), s.get("local_port")), "remote": "%s:%s" % (s.get("remote_ip"), s.get("remote_port")), "state": s.get("state"), "process": s.get("process") or "",
                        "as_of": str(s.get("snap_ts") or s.get("ts") or ""), "label": "CURRENT OBSERVATION from the host's socket snapshot taken %s; it does not show that this connection was part of the incident" % str(s.get("snap_ts") or s.get("ts") or "at an unrecorded time")[:16]})
    return {"verified": verified[:6], "observed_now": current}


# ------------------------------------------------------------------------------------------------- threat intelligence: only when a lookup happened
def intel_status(addresses, matches, feeds, now):
    """addresses: [{ip, first_ts}] the addresses that appear in the incident's records. matches: siem.ioc_matches rows. feeds: {loaded: n, first_loaded: ts|None, last_success: ts|None, names: [..], status_rows: [...]}|None (unreadable).
    -> one entry per address with provider, result, lookup time and, when there is none, the specific reason."""
    out = []
    no_provider = "The platform checks addresses against the indicator feeds loaded in Threat Intelligence at ingest. It has no external reputation-provider (VirusTotal, AbuseIPDB and similar) integration."
    if not addresses:
        return [{"address": "", "state": st("not_applicable", "No source or destination address is recorded on the incident's alerts or events, so there is nothing to look up."), "note": no_provider}]
    by_ip = {}
    for m in matches:
        by_ip.setdefault(m.get("ioc_value"), []).append(m)
    for a in addresses[:6]:
        ip = a["ip"]
        if ip in by_ip:
            ms = by_ip[ip]
            out.append({"address": ip, "state": None, "result": "match", "providers": sorted({m["feed"] for m in ms}), "matches": [{"feed": m["feed"], "confidence": int(m.get("confidence") or 0), "tags": list(m.get("tags") or [])[:4], "time": str(m.get("match_ts") or m.get("ts") or ""), "event_id": m.get("event_id") or ""} for m in ms[:3]],
                        "lookup_time": str(min(str(m.get("match_ts") or m.get("ts")) for m in ms)), "note": "Matched at ingest against the loaded indicator feed(s). A feed match is context, not proof of malicious activity."})
            continue
        if is_private(ip):
            out.append({"address": ip, "state": st("not_applicable", "An internal address: indicator feeds list public indicators, so no check is meaningful."), "note": ""})
            continue
        if feeds is None:
            out.append({"address": ip, "state": st("unavailable_or_stale", "The indicator feed tables could not be read, so it is not known whether this address was checked."), "note": no_provider})
            continue
        if not feeds.get("loaded"):
            out.append({"address": ip, "state": st("lookup_not_configured", "No indicator feed is loaded. Import or schedule a feed (Threat Intelligence) to have addresses checked at ingest."), "note": no_provider})
            continue
        first = _dt(feeds.get("first_loaded"))
        seen = _dt(a.get("first_ts"))
        if first and seen and seen < first:
            out.append({"address": ip, "state": st("lookup_not_configured", "Feeds were loaded after this address was first seen (%s), so it was not checked against them when it arrived." % str(first)[:16]), "note": no_provider})
            continue
        last = age_h(feeds.get("last_success"), now)
        stale = last is None or last > STALE_FEED_DAYS * 24
        out.append({"address": ip, "state": st("unavailable_or_stale", "No match in the loaded feeds, but the feeds were last updated %s: a newer indicator would not be here." % ("never" if last is None else "%d days ago" % int(last / 24))) if stale else None,
                    "result": "no_match", "providers": list(feeds.get("names") or [])[:6], "lookup_time": str(a.get("first_ts") or ""), "feed_age_h": last,
                    "note": "No match in the %d indicator(s) loaded at ingest. This is not a statement that the address is safe; %s" % (int(feeds.get("loaded") or 0), no_provider)})
    return out


# ------------------------------------------------------------------------------------------------- what is missing, and what would provide it
def data_gaps(net, hosts, intel, member_count, alert_count, events_linked, events_found, process_seen):
    gaps = []
    if net["firewall"]["state"] == "unknown":
        gaps.append({"field": "Firewall action", "state": "Not collected by this integration", "needs": "A firewall or IDS integration whose events record the action (block / allow)."})
    if not net["dst_port"]["values"]:
        gaps.append({"field": "Destination port and protocol", "state": STATE["not_recorded"], "needs": "Events that record ports and protocol: firewall, IDS, web server or network-flow logs. Sign-in logs usually do not."})
    if not net["process"]["values"] and not process_seen:
        gaps.append({"field": "Process", "state": STATE["not_recorded"], "needs": "Process telemetry from the agent on the affected host (the process collector), or an audit source that names the process."})
    if net["direction"]["state"]:
        gaps.append({"field": "Direction", "state": STATE["not_applicable"], "needs": "A source and a destination address on the records."})
    for h in hosts:
        if not h.get("resolved"):
            gaps.append({"field": "Host %s" % (h.get("hostname") or h.get("asset_id")), "state": h["problem"]["label"], "needs": h["problem"]["detail"]})
        else:
            for k, name in (("criticality", "Criticality"), ("owner", "Owner"), ("environment", "Environment")):
                if isinstance(h[k], dict) and h[k].get("state"):
                    gaps.append({"field": "%s of %s" % (name, h["hostname"]), "state": STATE["not_set"], "needs": h[k]["detail"]})
            if h["identity"]["stale"]:
                gaps.append({"field": "Inventory of %s" % h["hostname"], "state": STATE["unavailable_or_stale"], "needs": "The host last reported %s hours ago; check its agent." % int(h["identity"]["age_h"] or 0)})
    for i in intel:
        if i.get("state") and i["state"]["state"] in ("lookup_not_configured", "unavailable_or_stale"):
            gaps.append({"field": "Threat intelligence%s" % ((" for " + i["address"]) if i.get("address") else ""), "state": i["state"]["label"], "needs": i["state"]["detail"]})
            break
    if events_linked and events_found < events_linked:
        gaps.append({"field": "Linked events", "state": STATE["unavailable_or_stale"], "needs": "%d of %d linked event(s) are outside retention or were not stored; the alerts that cite them remain." % (events_linked - events_found, events_linked)})
    if not events_linked:
        gaps.append({"field": "Raw events", "state": STATE["no_event"], "needs": "The alerts carry no event id, so the raw log lines cannot be shown."})
    if member_count < alert_count:
        gaps.append({"field": "Alert records", "state": "Sampled", "needs": "%d of %d alert records are stored with the incident (the highest-level and the most recent); counts use all of them." % (member_count, alert_count)})
    return gaps


# ------------------------------------------------------------------------------------------------- evidence-tied investigation steps with official references
def references(members):
    """Official references for the ATT&CK technique ids the RULES carry. Only a well-formed id is turned into a link, to attack.mitre.org."""
    seen, out = set(), []
    for m in members:
        for t in m.get("mitre_ids") or []:
            if TECHNIQUE.match(str(t)) and t not in seen:
                seen.add(t)
                out.append({"id": t, "title": "MITRE ATT&CK %s (rule metadata)" % t, "url": "https://attack.mitre.org/techniques/%s/" % t.replace(".", "/"), "publisher": "MITRE", "basis": "the detection rule maps to it; not confirmed activity"})
    return out[:3]


def investigation_steps(inc, hosts, net, conns, members, intel):
    """Steps that follow from what was recorded, each naming the record it rests on. Advisory: nothing here is performed by the platform."""
    steps = []
    ids = [m["alert_id"] for m in members]
    first_host = next((h for h in hosts if h.get("resolved")), None)
    host_txt = first_host["hostname"] if first_host else (hosts[0].get("hostname") or "the affected host" if hosts else "the affected host")
    ok_after_fail = _success_after_failures(members)
    if ok_after_fail:
        steps.append("Check whether the successful sign-in in alert %s was made by the account owner: it follows failed sign-ins from the same address in alert %s (this can be a guessed password or a typing mistake)." % (ok_after_fail[0], ok_after_fail[1]))
    src = net["src_ip"]["values"][0]["value"] if net["src_ip"]["values"] else ""
    if src:
        steps.append("Search the events on %s for other activity from %s in the incident's time window (%d alert record(s) name it)." % (host_txt, src, net["src_ip"]["values"][0]["records"]))
    if net["firewall"]["state"] == "unknown":
        steps.append("Find out whether the traffic was blocked: no linked record states a firewall action. Check the perimeter firewall or IDS log for the time of alert %s." % (ids[0] if ids else "the first alert"))
    elif net["firewall"]["state"] in ("allowed", "mixed"):
        steps.append("The traffic was recorded as allowed: review what the destination service did with it on %s (an allow shows it passed the firewall, not what followed)." % host_txt)
    if first_host and isinstance(first_host.get("criticality"), dict) and first_host["criticality"].get("value") in ("critical", "high"):
        steps.append("%s is classified %s in the inventory: prioritise it and confirm its owner%s." % (host_txt, first_host["criticality"]["value"], (" (%s)" % first_host["owner"]["value"]) if isinstance(first_host["owner"], dict) and first_host["owner"].get("value") else ""))
    if any(i.get("result") == "match" for i in intel):
        steps.append("A threat-intelligence feed matched an address in this incident: open the match to see the feed, its confidence and the event it came from. A feed match is context, not proof.")
    steps += [s for s in ((inc.get("detail") or {}).get("guidance") or {}).get("investigate", []) if s not in steps][:3]
    return steps[:6]


def _success_after_failures(members):
    fails = [m for m in members if any("authentication_fail" in str(g) or "invalid_login" in str(g) for g in (m.get("groups") or []))]
    oks = [m for m in members if any("authentication_success" in str(g) for g in (m.get("groups") or []))]
    for s in oks:
        for f in fails:
            if f.get("asset_id") == s.get("asset_id") and (f.get("src_ip") or "") == (s.get("src_ip") or "") and str(f["ts"]) <= str(s["ts"]):
                return s["alert_id"], f["alert_id"]
    return None


# ------------------------------------------------------------------------------------------------- the reader
class Enricher(object):
    """Runs the bounded, read-only queries and applies the pure functions above. q(sql, params) -> rows. Any source that cannot be read becomes a field state, never an exception."""

    def __init__(self, q, parse_json, now_fn):
        self.q, self.pj, self.now = q, parse_json, now_fn

    def _soft(self, fn, default):
        try:
            return fn()
        except Exception as ex:                  # a source that cannot be read becomes a stated gap, and the reason is logged
            log.warning("enrichment source unreadable: %s", str(ex)[:300])
            return default

    def run(self, incident, members):
        now = self.now().replace(tzinfo=None)
        detail = incident.get("detail") or {}
        ids = [m["alert_id"] for m in members][:200]
        alerts = self._soft(lambda: self.q("SELECT alert_id, ts, level, rule_id, `groups` AS groups, context, event_ids, src_ip, dst_ip, asset_id, hostname, process, source FROM siem.alerts WHERE alert_id IN {ids:Array(String)} LIMIT 400", {"ids": ids}), []) if ids else []
        for a in alerts:
            a["groups"] = list(a.get("groups") or [])
        by_alert = {a["alert_id"]: a for a in alerts}
        for m in members:
            m["groups"] = (by_alert.get(m["alert_id"]) or {}).get("groups", [])
        event_ids = list(OrderedDict.fromkeys([e for m in members for e in (by_alert.get(m["alert_id"], {}).get("event_ids") or m.get("event_ids") or [])]))[:200]
        lo, hi = incident["first_ts"].replace(tzinfo=None) - timedelta(hours=6), incident["last_ts"].replace(tzinfo=None) + timedelta(hours=6)
        events = self._soft(lambda: self.q("SELECT event_id, ts, family, asset_id, hostname, src_ip, dst_ip, process, data FROM siem.events WHERE event_id IN {ids:Array(String)} "
                                           "AND ts BETWEEN {a:DateTime64(3)} AND {b:DateTime64(3)} LIMIT 400", {"ids": event_ids, "a": _fmt(lo), "b": _fmt(hi)}), []) if event_ids else []
        conns = connections(members, alerts, events, self.pj)
        net = network_summary(conns, event_ids, events)
        # the hosts the alerts point at, resolved against the inventory
        refs = Counter((m.get("asset_id") or "", m.get("hostname") or "") for m in members)
        ref_rows = [{"asset_id": a, "hostname": h, "alerts": n, "dst_ips": sorted({m.get("dst_ip") for m in members if (m.get("asset_id") or "", m.get("hostname") or "") == (a, h) and m.get("dst_ip")})} for (a, h), n in refs.items()]
        aids = sorted({r["asset_id"] for r in ref_rows if r["asset_id"]})
        names = sorted({r["hostname"] for r in ref_rows if r["hostname"]})
        dsts = sorted({d for r in ref_rows for d in r["dst_ips"]})
        assets = self._soft(lambda: self.q("SELECT asset_id, anyLast(hostname) AS host_name, anyLast(ips) AS host_ips, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, toString(max(last_seen)) AS seen_at FROM siem.assets GROUP BY asset_id "
                                           "HAVING asset_id IN {ids:Array(String)} OR lower(host_name) IN {names:Array(String)} OR hasAny(host_ips, {ips:Array(String)}) LIMIT 200", {"ids": aids, "names": [n.lower() for n in names], "ips": dsts}), None)
        inventory_ok = assets is not None
        assets = [dict(a, hostname=a.get("host_name"), ips=a.get("host_ips") or [], last_seen=a.get("seen_at")) for a in (assets or [])]
        attrs = {}
        if assets:
            rows = self._soft(lambda: self.q("SELECT asset_id, criticality, environment, owner, updated_by, toString(updated_ts) AS updated_at FROM siem.asset_attributes FINAL WHERE asset_id IN {ids:Array(String)}", {"ids": [a["asset_id"] for a in assets]}), [])
            attrs = {r["asset_id"]: dict(r, updated_ts=r.get("updated_at")) for r in rows}
        hosts = resolve_hosts(ref_rows, assets, attrs, now) if inventory_ok else [dict(h, resolved=False, problem=st("unavailable_or_stale", "The asset inventory could not be read."), basis="") for h in ref_rows]
        # who owns the addresses in the evidence (an address two hosts report identifies nobody)
        ips = sorted({x for c in conns for x in (c["src_ip"], c["dst_ip"]) if x and is_ip(x) and x not in LOOPBACK} | {self.pj(a.get("context")).get("ioc") for a in alerts if a.get("source") == "ioc"} - {None})[:40]
        owners = self._soft(lambda: self.q("SELECT asset_id, anyLast(ips) AS host_ips FROM siem.assets GROUP BY asset_id HAVING hasAny(host_ips, {ips:Array(String)}) LIMIT 100", {"ips": ips}), []) if ips else []
        ip_owner, dup = {}, set()
        for o in owners:
            for ip in o.get("host_ips") or []:
                if ip in ips:
                    if ip in ip_owner and ip_owner[ip] != o["asset_id"]:
                        dup.add(ip)
                    ip_owner[ip] = o["asset_id"]
        for ip in dup:
            ip_owner.pop(ip, None)
        # current socket snapshot rows that involve an address or port of the incident: a CURRENT OBSERVATION only
        target_ids = [h["asset_id"] for h in hosts if h.get("resolved")]
        ports = sorted({c["dst_port"] for c in conns if str(c["dst_port"]).isdigit()})[:8]
        snaps = self._soft(lambda: self.q("SELECT c.asset_id AS asset_id, c.local_ip AS local_ip, c.local_port AS local_port, c.remote_ip AS remote_ip, c.remote_port AS remote_port, c.state AS state, c.process AS process, toString(c.ts) AS snap_ts "
                                          "FROM siem.connections AS c INNER JOIN (SELECT asset_id, argMax(snapshot_id, ts) AS snapshot_id FROM siem.connections WHERE ts > now() - INTERVAL 24 HOUR GROUP BY asset_id) AS s ON c.asset_id = s.asset_id AND c.snapshot_id = s.snapshot_id "
                                          "WHERE c.state != 'LISTEN' AND c.asset_id IN {a:Array(String)} AND (c.remote_ip IN {ips:Array(String)} OR toString(c.local_port) IN {ports:Array(String)}) LIMIT 12", {"a": target_ids, "ips": ips, "ports": ports}), []) if target_ids and (ips or ports) else []
        related = related_assets(conns, hosts, ip_owner, set(target_ids), snaps, now)
        # threat intelligence
        addresses = [{"ip": ip, "first_ts": min([c["ts"] for c in conns if ip in (c["src_ip"], c["dst_ip"])] or [str(incident["first_ts"])])} for ip in ips]
        matches = self._soft(lambda: self.q("SELECT ioc_value, feed, confidence, tags, toString(ts) AS match_ts, event_id FROM siem.ioc_matches WHERE ioc_value IN {ips:Array(String)} AND ts BETWEEN {a:DateTime64(3)} AND {b:DateTime64(3)} LIMIT 50", {"ips": ips, "a": _fmt(lo), "b": _fmt(hi)}), []) if ips else []
        for a in alerts:                                                         # an alert raised by the indicator-match rule IS a lookup result recorded at ingest
            if a.get("source") == "ioc":
                c = self.pj(a.get("context"))
                if c.get("ioc") and c["ioc"] not in {m.get("ioc_value") for m in matches}:
                    matches.append({"ioc_value": c["ioc"], "feed": c.get("feed") or "indicator feed", "confidence": c.get("confidence") or 0, "tags": [], "match_ts": str(a.get("ts") or ""), "event_id": (a.get("event_ids") or [""])[0]})
        feeds = self._soft(lambda: self._feeds(), None)
        public = [x for x in addresses if not is_private(x["ip"])]
        intel = intel_status(public or addresses, matches, feeds, now)       # internal addresses are listed only when there is nothing else to say
        ioc_members = [m for m in members if m.get("source") == "ioc"]
        if ioc_members and not any(x.get("result") == "match" for x in intel):      # the incident itself contains an indicator-match alert, so a lookup happened; its detail could not be read
            intel = [{"address": "", "state": st("unavailable_or_stale", "The incident contains an indicator-match alert (alert %s), so a feed lookup did happen at ingest, but its match record (feed, confidence) could not be read here. Open the incident page." % ioc_members[0]["alert_id"]), "note": ""}] + [x for x in intel if not (x.get("state") and x["state"]["state"] == "lookup_not_configured")]
        process_seen = bool(set(m.get("process") for m in members if m.get("process")))
        if process_seen and not net["process"]["values"]:
            net["process"] = {"values": [{"value": v, "records": n} for v, n in Counter(m["process"] for m in members if m.get("process")).most_common(4)], "distinct": len({m["process"] for m in members if m.get("process")}), "state": None, "from": "alert records"}
        gaps = data_gaps(net, hosts, intel, len(members), int(incident.get("alert_count") or len(members)), len(event_ids), len(events), process_seen)
        return {"hosts": hosts, "network": net, "connections": conns[:12], "connections_total": len(conns), "related": related, "intel": intel, "gaps": gaps, "references": references(members), "steps": investigation_steps(incident, hosts, net, conns, members, intel),
                "inventory_ok": inventory_ok, "as_of": now}

    def _feeds(self):
        r = self.q("SELECT count() AS n, toString(min(updated)) AS first_loaded, groupUniqArray(6)(feed) AS names FROM siem.ioc_feed FINAL WHERE removed = 0", {})
        s = self.q("SELECT toString(max(last_success)) AS last_success FROM siem.ioc_feed_status FINAL WHERE status IN ('ok', 'partial')", {})
        row = (r or [{}])[0]
        ls = (s or [{}])[0].get("last_success")
        return {"loaded": int(row.get("n") or 0), "first_loaded": row.get("first_loaded"), "names": list(row.get("names") or []), "last_success": ls if ls and not str(ls).startswith("1970") else None}


def _fmt(d):
    return d.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (d.microsecond // 1000)
