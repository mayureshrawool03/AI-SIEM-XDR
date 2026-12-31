"""Incident enrichment and the incident Slack message: precedence, ambiguity, event-level network facts, related assets, threat-intel states, counts and layout. No network, no database."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("../services/ai", "../services/common"):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import incident_enrich as E     # noqa: E402
import slack_format as F        # noqa: E402

NOW = datetime(2026, 11, 27, 12, 0, 0)
PJ = lambda v: json.loads(v) if isinstance(v, str) and v else (v if isinstance(v, dict) else {})   # noqa: E731


def asset(i, name, ips=("10.0.0.5",), seen="2026-11-27 11:30:00"):
    return {"asset_id": i, "hostname": name, "ips": list(ips), "os_name": "Ubuntu", "os_version": "22.04", "last_seen": seen}


ATTRS = {"a1": {"criticality": "critical", "environment": "prod", "owner": "payments-team", "updated_by": "admin", "updated_ts": "2026-11-20 08:00:00"}}


# ------------------------------------------------------------------ host identity
def test_asset_id_wins_over_a_conflicting_hostname():
    assets = [asset("a1", "web-01"), asset("a2", "db-01", ("10.0.0.6",))]
    h = E.resolve_hosts([{"asset_id": "a1", "hostname": "db-01", "alerts": 3}], assets, ATTRS, NOW)[0]
    assert h["resolved"] and h["asset_id"] == "a1" and h["basis"] == "asset id" and h["hostname"] == "web-01"


def test_enriched_values_carry_source_and_freshness():
    h = E.resolve_hosts([{"asset_id": "a1", "hostname": "web-01", "alerts": 1}], [asset("a1", "web-01")], ATTRS, NOW)[0]
    assert h["criticality"]["value"] == "critical" and h["criticality"]["source"] == "siem.asset_attributes" and h["criticality"]["set_by"] == "admin"
    assert h["identity"]["source"] == "siem.assets" and h["identity"]["age_h"] == 0.5 and not h["identity"]["stale"]


def test_unset_attributes_stay_unset_with_a_field_state():
    h = E.resolve_hosts([{"asset_id": "a2", "hostname": "db-01", "alerts": 1}], [asset("a2", "db-01")], {}, NOW)[0]
    assert h["criticality"]["state"] == "not_set" and "value" not in h["criticality"] and h["owner"]["label"] == E.STATE["not_set"]


def test_stale_inventory_is_flagged():
    h = E.resolve_hosts([{"asset_id": "a1", "hostname": "x", "alerts": 1}], [asset("a1", "web-01", seen="2026-11-20 08:00:00")], ATTRS, NOW)[0]
    assert h["identity"]["stale"]


def test_hostname_used_only_when_unambiguous():
    one = E.resolve_hosts([{"asset_id": "", "hostname": "WEB-01", "alerts": 1}], [asset("a1", "web-01")], {}, NOW)[0]
    assert one["resolved"] and one["basis"] == "host name"
    two = E.resolve_hosts([{"asset_id": "", "hostname": "web-01", "alerts": 1}], [asset("a1", "web-01"), asset("a9", "web-01", ("10.0.0.9",))], {}, NOW)[0]
    assert not two["resolved"] and two["problem"]["state"] == "ambiguous"


def test_address_match_needs_exactly_one_owner():
    refs = [{"asset_id": "", "hostname": "", "alerts": 1, "dst_ips": ["10.0.0.5"]}]
    assert E.resolve_hosts(refs, [asset("a1", "w")], {}, NOW)[0]["basis"] == "destination address"
    shared = E.resolve_hosts(refs, [asset("a1", "w"), asset("a2", "x")], {}, NOW)[0]
    assert not shared["resolved"] and shared["problem"]["state"] == "ambiguous"


def test_unknown_host_is_not_in_inventory_and_nothing_is_substituted():
    h = E.resolve_hosts([{"asset_id": "zz", "hostname": "ghost", "alerts": 1}], [asset("a1", "web-01")], ATTRS, NOW)[0]
    assert not h["resolved"] and h["problem"]["label"] == "Host not found in inventory" and "criticality" not in h


# ------------------------------------------------------------------ event-level network facts
def ev(eid, src, dst, port, proto="tcp", action="", ts="2026-11-27 10:00:00"):
    d = {"dst_port": port, "protocol": proto}
    if action:
        d["action"] = action
    return {"event_id": eid, "ts": ts, "family": "network", "hostname": "web-01", "src_ip": src, "dst_ip": dst, "process": "", "data": json.dumps(d)}


def al(aid, eids, **kw):
    return dict({"alert_id": aid, "event_ids": eids, "ts": "2026-11-27 10:00:00", "src_ip": "", "dst_ip": "", "process": "", "context": "{}", "asset_id": "a1", "hostname": "web-01"}, **kw)


def test_connections_stay_event_level_and_are_not_merged():
    members = [{"alert_id": "x1"}, {"alert_id": "x2"}]
    conns = E.connections(members, [al("x1", ["e1"]), al("x2", ["e2"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22"), ev("e2", "185.199.108.1", "10.0.0.5", "3389")], PJ)
    assert len(conns) == 2 and {c["dst_port"] for c in conns} == {"22", "3389"}
    net = E.network_summary(conns, ["e1", "e2"], [{"event_id": "e1"}, {"event_id": "e2"}])
    assert net["dst_port"]["distinct"] == 2 and net["src_ip"]["distinct"] == 2


def test_event_cited_by_two_alerts_appears_once_with_both():
    members = [{"alert_id": "x1"}, {"alert_id": "x2"}]
    conns = E.connections(members, [al("x1", ["e1"]), al("x2", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22")], PJ)
    assert len(conns) == 1 and conns[0]["alert_ids"] == ["x1", "x2"]


def test_alert_without_event_falls_back_to_alert_fields_and_says_so():
    conns = E.connections([{"alert_id": "x1"}], [al("x1", [], src_ip="45.33.32.156", dst_ip="10.0.0.5")], [], PJ)
    assert conns[0]["scope"] == "alert" and conns[0]["event_id"] == ""
    net = E.network_summary(conns, [], [])
    assert net["dst_port"]["state"]["state"] == "no_event"


def test_missing_port_with_events_is_not_recorded_in_the_source_event():
    conns = E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "")], PJ)
    net = E.network_summary(conns, ["e1"], [{"event_id": "e1"}])
    assert net["dst_port"]["state"]["label"] == "Not recorded in the source event"


def test_direction_recorded_beats_inferred_and_inference_is_labelled():
    assert E.direction_of("1.1.1.1", "10.0.0.5", "outbound")["basis"].startswith("recorded")
    inferred = E.direction_of("45.33.32.156", "10.0.0.5", "")
    assert inferred["value"] == "inbound" and "inferred" in inferred["basis"]
    assert E.direction_of("", "10.0.0.5", "") is None


def test_firewall_outcome_only_from_a_recorded_action_never_from_severity():
    none = E.network_summary(E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22")], PJ), ["e1"], [{}])
    assert none["firewall"]["state"] == "unknown" and none["firewall"]["needs"]
    blocked = E.network_summary(E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22", action="DROP")], PJ), ["e1"], [{}])
    assert blocked["firewall"]["state"] == "blocked"
    mixed = E.network_summary(E.connections([{"alert_id": "x1"}, {"alert_id": "x2"}], [al("x1", ["e1"]), al("x2", ["e2"])], [ev("e1", "1.1.1.1", "10.0.0.5", "22", action="deny"), ev("e2", "1.1.1.2", "10.0.0.5", "22", action="accept")], PJ), ["e1", "e2"], [{}, {}])
    assert mixed["firewall"]["state"] == "mixed"


# ------------------------------------------------------------------ related assets
def test_related_host_is_verified_only_from_a_record_in_the_incident():
    hosts = [{"resolved": True, "asset_id": "a1", "hostname": "web-01"}, {"resolved": True, "asset_id": "a2", "hostname": "app-01"}]
    conns = E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "10.0.0.6", "10.0.0.5", "5432")], PJ)
    r = E.related_assets(conns, hosts, {"10.0.0.6": "a2", "10.0.0.5": "a1"}, {"a1"}, [], NOW)
    assert len(r["verified"]) == 1 and r["verified"][0]["from"]["asset_id"] == "a2" and r["verified"][0]["evidence"]["event_id"] == "e1"


def test_unknown_source_address_is_not_a_related_host():
    conns = E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22")], PJ)
    assert E.related_assets(conns, [], {}, {"a1"}, [], NOW)["verified"] == []


def test_snapshot_rows_are_labelled_current_observation():
    snap = [{"asset_id": "a1", "local_ip": "10.0.0.5", "local_port": 22, "remote_ip": "45.33.32.156", "remote_port": 5544, "state": "ESTABLISHED", "process": "sshd", "ts": "2026-11-27 11:50:00"}]
    r = E.related_assets([], [], {}, {"a1"}, snap, NOW)
    assert r["verified"] == [] and "CURRENT OBSERVATION" in r["observed_now"][0]["label"] and "not show" in r["observed_now"][0]["label"]


# ------------------------------------------------------------------ threat intelligence
FEEDS = {"loaded": 120, "first_loaded": "2026-11-01 00:00:00", "last_success": "2026-11-27 06:00:00", "names": ["abuse-feed"]}
ADDR = [{"ip": "45.33.32.156", "first_ts": "2026-11-27 10:00:00"}]


def test_no_address_is_not_applicable():
    assert E.intel_status([], [], FEEDS, NOW)[0]["state"]["state"] == "not_applicable"


def test_internal_address_not_applicable():
    assert E.intel_status([{"ip": "10.0.0.6", "first_ts": ""}], [], FEEDS, NOW)[0]["state"]["state"] == "not_applicable"


def test_no_feed_configured_says_lookup_not_configured():
    r = E.intel_status(ADDR, [], {"loaded": 0}, NOW)[0]
    assert r["state"]["label"] == "Lookup not configured" and "result" not in r


def test_unreadable_feed_tables_are_unavailable_not_clean():
    assert E.intel_status(ADDR, [], None, NOW)[0]["state"]["state"] == "unavailable_or_stale"


def test_feed_loaded_after_first_seen_means_not_checked():
    late = dict(FEEDS, first_loaded="2026-11-27 11:00:00")
    assert E.intel_status(ADDR, [], late, NOW)[0]["state"]["state"] == "lookup_not_configured"


def test_match_reports_provider_confidence_and_lookup_time():
    m = [{"ioc_value": "45.33.32.156", "feed": "abuse-feed", "confidence": 90, "tags": ["scanner"], "ts": "2026-11-27 10:00:01", "event_id": "e1"}]
    r = E.intel_status(ADDR, m, FEEDS, NOW)[0]
    assert r["result"] == "match" and r["providers"] == ["abuse-feed"] and r["matches"][0]["confidence"] == 90 and r["lookup_time"].startswith("2026-11-27 10:00")


def test_no_match_with_fresh_feeds_has_provider_and_time_and_no_safe_claim():
    r = E.intel_status(ADDR, [], FEEDS, NOW)[0]
    assert r["result"] == "no_match" and r["state"] is None and r["providers"] == ["abuse-feed"] and "not a statement that the address is safe" in r["note"]


def test_no_match_with_old_feeds_is_marked_stale():
    r = E.intel_status(ADDR, [], dict(FEEDS, last_success="2026-11-01 00:00:00"), NOW)[0]
    assert r["state"]["state"] == "unavailable_or_stale"


# ------------------------------------------------------------------ gaps, steps, references
def _empty_net():
    return E.network_summary([], [], [])


def test_gaps_name_what_would_provide_the_data():
    hosts = [{"resolved": False, "hostname": "ghost", "asset_id": "", "problem": E.st("host_not_in_inventory", "Enrol the agent")}]
    g = E.data_gaps(_empty_net(), hosts, [], 3, 40, 0, 0, False)
    fields = {x["field"]: x for x in g}
    assert "firewall" in fields["Firewall action"]["needs"].lower() and fields["Process"]["needs"] and fields["Host ghost"]["state"] == "Host not found in inventory"
    assert fields["Alert records"]["state"] == "Sampled" and fields["Raw events"]["state"] == E.STATE["no_event"]


def test_references_only_for_wellformed_technique_ids():
    r = E.references([{"mitre_ids": ["T1110", "T1110.001", "javascript:alert(1)", "T11"]}])
    assert [x["id"] for x in r] == ["T1110", "T1110.001"] and r[1]["url"] == "https://attack.mitre.org/techniques/T1110/001/"


def test_steps_follow_evidence_and_never_presume_compromise():
    members = [{"alert_id": "x1", "src_ip": "45.33.32.156", "asset_id": "a1", "ts": "2026-11-27 10:00:00", "groups": ["authentication_failed"]},
               {"alert_id": "x2", "src_ip": "45.33.32.156", "asset_id": "a1", "ts": "2026-11-27 10:05:00", "groups": ["authentication_success"]}]
    net = E.network_summary(E.connections(members, [al("x1", [], src_ip="45.33.32.156"), al("x2", [], src_ip="45.33.32.156")], [], PJ), [], [])
    steps = E.investigation_steps({"detail": {}}, [], net, [], members, [])
    text = " ".join(steps)
    assert "alert x2" in text and "x1" in text and "compromised" not in text.lower()


# ------------------------------------------------------------------ the reader: a failing source becomes a state, not an exception
def test_enricher_survives_unreadable_tables_and_reports_unavailable():
    def q(sql, params):
        raise RuntimeError("table does not exist")
    inc = {"detail": {}, "first_ts": NOW - timedelta(hours=2), "last_ts": NOW - timedelta(hours=1), "alert_count": 1}
    out = E.Enricher(q, PJ, lambda: NOW).run(inc, [{"alert_id": "x1", "asset_id": "a1", "hostname": "web-01", "event_ids": []}])
    assert out["inventory_ok"] is False and out["hosts"][0]["problem"]["state"] == "unavailable_or_stale"


def test_enricher_end_to_end_with_stub_queries():
    inc = {"detail": {}, "first_ts": NOW - timedelta(hours=2), "last_ts": NOW - timedelta(hours=1), "alert_count": 1}

    def q(sql, params):
        if "FROM siem.alerts" in sql:
            return [al("x1", ["e1"])]
        if "FROM siem.events" in sql:
            return [ev("e1", "45.33.32.156", "10.0.0.5", "22", action="DROP")]
        if "FROM siem.asset_attributes" in sql:
            return [dict(ATTRS["a1"], asset_id="a1", updated_at="2026-11-20 08:00:00")]
        if "FROM siem.assets" in sql and "HAVING asset_id IN" in sql:
            return [{"asset_id": "a1", "host_name": "web-01", "host_ips": ["10.0.0.5"], "os_name": "Ubuntu", "os_version": "22.04", "seen_at": "2026-11-27 11:30:00"}]
        if "FROM siem.assets" in sql:
            return [{"asset_id": "a1", "host_ips": ["10.0.0.5"]}]
        if "FROM siem.ioc_feed_status" in sql:
            return [{"last_success": "2026-11-27 06:00:00"}]
        if "FROM siem.ioc_feed" in sql:
            return [{"n": 5, "first_loaded": "2026-11-01 00:00:00", "names": ["abuse-feed"]}]
        return []
    out = E.Enricher(q, PJ, lambda: NOW).run(inc, [{"alert_id": "x1", "asset_id": "a1", "hostname": "web-01", "dst_ip": "", "event_ids": ["e1"]}])
    assert out["hosts"][0]["criticality"]["value"] == "critical" and out["network"]["firewall"]["state"] == "blocked" and out["network"]["dst_port"]["values"][0]["value"] == "22"
    assert out["intel"][0]["result"] == "no_match" and out["connections_total"] == 1


# ------------------------------------------------------------------ Slack formatting
def view(en, **kw):
    t0, t1 = datetime(2026, 11, 27, 10, 0, 0, tzinfo=timezone.utc), datetime(2026, 11, 27, 10, 30, 0, tzinfo=timezone.utc)
    inc = {"incident_id": "INC-1", "title": "Suspicious sign-in activity", "severity": "high", "confidence": "medium", "risk_score": 55, "alert_count": 4, "first_ts": t0, "last_ts": t1, "updated_ts": t1,
           "confidence_score": 50, "detail": {"rules": ["sx-win-110", "5710"], "categories": ["identity"], "entities": {"hosts": [{"hostname": "web-01", "asset_id": "a1"}]}, "severity_reasons": []}}
    members = [{"alert_id": "x1", "ts": t0, "event_ids": ["e1"], "mitre_ids": ["T1110"], "source": "wazuh"}]
    tl = [{"first": "2026-11-27 10:00:00", "rule_id": "sx-win-110", "level": 10, "count": 3, "alert_ids": ["x1"], "description": "failed logons", "host": "web-01", "mitre": []}]
    v = {"incident": inc, "kind": "raised", "status": {"status": "new"}, "analysis": None, "members": members, "enrich": en, "timeline": tl, "link": "https://k.example/#/incident?id=INC-1", "tz": timezone.utc,
         "ai_state": "unconfigured", "emoji": True, "synthetic": False, "generated_ts": t1, "parse": lambda x: datetime.strptime(str(x)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)}
    v.update(kw)
    return v


def full_enrich():
    hosts = E.resolve_hosts([{"asset_id": "a1", "hostname": "web-01", "alerts": 4}], [asset("a1", "web-01")], ATTRS, NOW)
    conns = E.connections([{"alert_id": "x1"}], [al("x1", ["e1"])], [ev("e1", "45.33.32.156", "10.0.0.5", "22", action="DROP")], PJ)
    net = E.network_summary(conns, ["e1"], [{}])
    intel = E.intel_status(ADDR, [], FEEDS, NOW)
    return {"hosts": hosts, "network": net, "connections": conns, "connections_total": 1, "related": E.related_assets(conns, hosts, {}, {"a1"}, [], NOW), "intel": intel,
            "gaps": E.data_gaps(net, hosts, intel, 1, 4, 1, 1, False), "references": E.references([{"mitre_ids": ["T1110"]}]), "steps": ["Search the events on web-01 for other activity from 45.33.32.156."]}


def test_message_orders_sections_and_links_the_incident():
    body = F.render(view(full_enrich()))
    text = F.plain_text(body)
    order = [text.index(k) for k in ("AFFECTED HOST", "NETWORK ACTIVITY", "THREAT INTELLIGENCE", "TIMELINE", "KEY EVIDENCE", "VERIFIED RELATED ASSETS", "INVESTIGATION STEPS", "DATA GAPS")]
    assert order == sorted(order) and text.index("Severity") < order[0]
    assert body["blocks"][-2]["elements"][0]["url"] == "https://k.example/#/incident?id=INC-1" and len(body["blocks"]) < 24


def test_message_shows_enriched_host_with_source_and_freshness_and_no_unknown():
    text = F.plain_text(F.render(view(full_enrich())))
    assert "web-01" in text and "payments-team" in text and "set by admin in the asset inventory" in text and "matched by asset id" in text
    assert "Unknown" not in text


def test_message_keeps_severity_risk_confidence_and_firewall_separate_and_claims_no_success():
    text = F.plain_text(F.render(view(full_enrich())))
    assert "Severity: HIGH" in text and "Calculated risk: 55/100" in text and "Detection confidence: MEDIUM" in text and "Firewall outcome" in text and "BLOCKED" in text
    assert "Compromise: *not established*" in text and "was compromised" not in text and "attack succeeded" not in text.replace("says an attack succeeded", "")


def test_message_without_enrichment_says_so_instead_of_unknown():
    text = F.plain_text(F.render(view(None)))
    assert "Enrichment could not run" in text and "Unknown" not in text


def test_unresolved_host_and_missing_intel_use_field_specific_states():
    en = full_enrich()
    en["hosts"] = E.resolve_hosts([{"asset_id": "zz", "hostname": "ghost", "alerts": 1}], [], {}, NOW)
    en["intel"] = E.intel_status(ADDR, [], {"loaded": 0}, NOW)
    en["gaps"] = E.data_gaps(en["network"], en["hosts"], en["intel"], 1, 4, 1, 1, False)
    text = F.plain_text(F.render(view(en)))
    assert "Host not found in inventory" in text and "Lookup not configured" in text


def test_current_observation_is_not_presented_as_verified():
    en = full_enrich()
    en["related"] = E.related_assets([], [], {}, {"a1"}, [{"asset_id": "a1", "local_ip": "10.0.0.5", "local_port": 22, "remote_ip": "45.33.32.156", "remote_port": 5544, "state": "ESTABLISHED", "process": "sshd", "ts": "2026-11-27 11:50:00"}], NOW)
    text = F.plain_text(F.render(view(en)))
    assert "Current observation, not proof it was involved" in text and "Verified in this incident" not in text


def test_counts_use_the_incident_total_not_the_stored_sample():
    text = F.plain_text(F.render(view(full_enrich())))
    assert "4 alert records" in text and "2 distinct rules" in text


def test_untrusted_text_cannot_create_mentions_or_links():
    en = full_enrich()
    en["hosts"][0]["hostname"] = "<!channel> *evil* <https://x|y>"
    text = F.plain_text(F.render(view(en)))
    assert "<!channel>" not in text and "<https://x|y>" not in text


def test_every_section_fits_a_slack_block():
    en = full_enrich()
    en["gaps"] = en["gaps"] * 10
    for b in F.render(view(en))["blocks"]:
        if b["type"] == "section":
            assert len(b["text"]["text"]) <= 3000


def test_no_query_aliases_a_column_to_its_own_name():
    """ClickHouse resolves WHERE ts against `toString(ts) AS ts` (a String): the enrichment queries must never do that."""
    import re
    src = open(os.path.join(HERE, "../services/ai/incident_enrich.py")).read()
    assert not re.findall(r"(?:toString|anyLast|max|min)\(\w+\.?(\w+)\)\s+AS\s+\1\b", src)


def test_indicator_alert_without_readable_match_is_not_reported_as_lookup_not_configured():
    inc = {"detail": {}, "first_ts": NOW - timedelta(hours=2), "last_ts": NOW - timedelta(hours=1), "alert_count": 1}
    q = lambda sql, params: [{"n": 0, "first_loaded": None, "names": []}] if "FROM siem.ioc_feed FINAL" in sql else []   # noqa: E731
    out = E.Enricher(q, PJ, lambda: NOW).run(inc, [{"alert_id": "x9", "asset_id": "a1", "hostname": "web-01", "source": "ioc", "src_ip": "45.33.32.156", "event_ids": []}])
    assert all(i["state"]["state"] != "lookup_not_configured" for i in out["intel"] if i.get("state")) and "indicator-match alert" in out["intel"][0]["state"]["detail"]


def test_documentation_ranges_are_not_treated_as_internal_but_private_ranges_are():
    assert E.is_private("10.1.2.3") and E.is_private("192.168.0.9") and E.is_private("172.20.0.1") and not E.is_private("203.0.113.5") and not E.is_private("8.8.8.8")
