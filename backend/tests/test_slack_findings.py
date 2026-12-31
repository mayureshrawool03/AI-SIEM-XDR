"""Slack notifications for findings: what is posted, what is suppressed, what the message says, and how delivery is recorded. No network and no database."""
import json
import os
import sys
from datetime import datetime, timedelta

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("../services/ai", "../services/common"):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import finding_notify as F          # noqa: E402
import slack_notify as S            # noqa: E402

HOOK = "https://hooks.slack.com/services/TEXAMPLE/BEXAMPLE/notARealSecretValue"


def finding(i="REC-1", asset="host-a", name="web-1", **kw):
    """one (finding, host) record as the API hands it over (api/src/notify/hosts.js)"""
    f = {"id": "%s|%s" % (i, asset), "finding_id": i, "incident_id": "", "asset_id": asset, "category": "vulnerability", "category_label": "Vulnerability", "kind": "confirmed", "severity": "high", "status": "",
         "severity_indicator": "CVSS up to 8.1", "title": "openssl: 1 open vulnerability on this host", "confidence": "high", "confidence_basis": "version match",
         "host": {"name": name, "environment": "production", "criticality": "", "internal_ips": ["10.0.0.5"]},
         "network": {"destinations": [], "ports": [], "protocols": [], "port_note": "", "more_destinations": 0, "ownership": []},
         "intel": ["Not checked: no destination or source address is recorded for this host."], "observed": ["The latest scan lists openssl 3.0.1."], "baseline": "No baseline: this rule does not compare with one.",
         "hypothesis": "If an attacker can reach the software, they may be able to use this flaw.", "mitre": [], "count": {"n": 1, "unit": "open vulnerability findings on this host"}, "time_basis": "current",
         "first_ts": "2026-11-20 08:00:00.000", "last_ts": "2026-11-25 08:00:00.000", "linked": [], "linked_more": 0, "blast": {"users": [], "sources": [], "processes": [], "potential": [], "potential_count": 0, "services": []},
         "success": "Not established: the stored records do not show that an attack succeeded or failed.", "evidence": [{"ts": "", "text": "CVE-2026-1111 high: installed 3.0.1"}], "why": "An open feed entry matches.",
         "investigate": ["Confirm the installed version."], "mitigate": ["Update after testing."], "limitations": ["No destination IP is recorded."],
         "material": {"users": [], "sources": [], "destinations": [], "items": ["CVE-2026-1111"], "linked": []}, "path": "#/recommendations?range=30d&id=%s" % i}
    f.update(kw)
    return f


def mat(**kw):
    return dict({"users": [], "sources": [], "destinations": [], "items": ["CVE-2026-1111"], "linked": []}, **kw)


def on(**kw):
    return F.clean_settings(dict(F.DEFAULTS, enabled=True, epoch="e1", **kw))


def apply(states, rows):
    for r in rows:
        states[r["finding_id"]] = dict(r)
    return states


def run(findings, states, settings, now, readable=("vulnerability", "incident")):
    msgs, rows, summary = F.decide(findings, states, settings, list(readable), now)
    apply(states, rows)
    return msgs, summary


def test_existing_findings_are_recorded_not_posted_then_new_ones_are():
    st = {}
    msgs, s = run([finding()], st, on(), 1000)
    assert msgs == [] and s["recorded_existing"] == 1
    msgs, s = run([finding(), finding("REC-2")], st, on(), 2000)
    assert [m["finding"]["id"] for m in msgs] == ["REC-2|host-a"] and s["suppressed_duplicates"] == 1


def test_a_finding_is_posted_once_however_often_it_is_seen():
    st = {}
    run([], st, on(), 0)
    assert len(run([finding()], st, on(), 100)[0]) == 1
    for t in (200, 10 ** 7):
        assert run([finding(last_ts="2026-12-01 00:00:00", evidence_total=900)], st, on(), t)[0] == []


def test_updates_need_a_real_change_and_wait_for_the_cooldown():
    st = {}
    run([], st, on(cooldown_hours=2), 0)
    run([finding()], st, on(cooldown_hours=2), 100)
    worse = finding(severity="critical", material=mat(users=["mallory"]))
    msgs, s = run([worse], st, on(cooldown_hours=2), 200)
    assert msgs == [] and s["held_by_cooldown"] == 1
    msgs, _ = run([worse], st, on(cooldown_hours=2), 100 + 2 * 3600)
    assert msgs[0]["kind"] == "update" and "mallory" in " ".join(msgs[0]["changes"]) and "critical" in " ".join(msgs[0]["changes"])
    assert msgs[0]["key"] == "finding:REC-1|host-a:e1:u2"
    assert run([worse], st, on(cooldown_hours=2), 10 ** 7)[0] == []
    assert run([finding()], st, on(cooldown_hours=2), 10 ** 8)[0] == []          # getting less severe is not news


def test_updates_can_be_switched_off():
    st = {}
    run([], st, on(notify_updates=False), 0)
    run([finding()], st, on(notify_updates=False), 1)
    assert run([finding(severity="critical")], st, on(notify_updates=False), 10 ** 7)[0] == []


def test_threshold_categories_and_status():
    st = {}
    run([], st, on(min_severity="critical", categories=["vulnerability"]), 0)
    msgs, s = run([finding(), finding("R2", severity="critical", category="incident"), finding("R3", severity="critical", status="resolved"), finding("R4", severity="medium")],
                  st, on(min_severity="critical", categories=["vulnerability"]), 10)
    assert msgs == [] and s["not_selected"] == 3 and s["closed"] == 1
    # widening the choice later does not post what already existed; a real escalation does
    assert run([finding(), finding("R2", severity="critical", category="incident")], st, on(), 20)[0] == []
    assert [m["finding"]["id"] for m in run([finding(severity="critical")], st, on(), 30)[0]] == ["REC-1|host-a"]


def test_a_source_that_becomes_readable_later_does_not_flood():
    st = {}
    run([], st, on(), 0, readable=["incident"])
    msgs, s = run([finding()], st, on(), 10, readable=["incident", "vulnerability"])
    assert msgs == [] and s["recorded_existing"] == 1


def test_off_and_on_again_records_what_appeared_meanwhile_and_remembers_what_was_posted():
    st = {}
    run([], st, on(), 0)
    run([finding()], st, on(), 1)
    again = F.clean_settings(dict(F.DEFAULTS, enabled=True, epoch="e2"))
    msgs, s = run([finding(), finding("R-new")], st, again, 10 ** 7)
    assert msgs == [] and s["recorded_existing"] == 1


def test_settings_that_cannot_be_trusted_fall_back_and_stay_off():
    s = F.clean_settings({"enabled": "yes", "min_severity": "urgent", "categories": ["nope"], "cooldown_hours": True, "max_per_hour": 10 ** 9})
    assert not s["enabled"] and s["min_severity"] == "high" and s["categories"] == [] and s["cooldown_hours"] == 12 and s["max_per_hour"] == 20


def text_of(body):
    return "\n".join(b["text"]["text"] for b in body["blocks"] if b["type"] in ("header", "section"))


def render(f, kind="new", why=(), **kw):
    return F.render(f, kind, list(why), parse=S.inc.parse_ts, **kw)


LINES = ["KAVACH SECURITY ALERT: CSIRT-FIN THREAT INTEL", "*Severity:*", "*Finding ID:*", "*Category:*", "*ATTACK SOURCE*", "Destination IP:", "Threat intelligence:", "Ownership:", "*TARGET SERVER*", "Hostname:", "Environment:", "Internal IP:",
         "Destination port:", "Protocol:", "*ATTACK DETAILS*", "What was observed:", "Possible interpretation:", "Number of attempts/events:", "Other hosts involved:", "Firewall action:", "Attack success:", "*INVESTIGATION*", "Timeline:",
         "Evidence:", "Why the alert was generated:", "Recommended investigation:", "Recommended mitigation", "Limitations and missing telemetry:"]


def test_the_message_has_every_line_of_the_format_in_order_and_a_direct_link():
    body = render(finding(), public_url="https://siem.example")
    t = text_of(body)
    positions = [t.find(line) for line in LINES]
    assert min(positions) >= 0, [line for line, p in zip(LINES, positions) if p < 0]
    assert positions == sorted(positions)
    assert [e["url"] for b in body["blocks"] if b["type"] == "actions" for e in b["elements"]] == ["https://siem.example/#/recommendations?range=30d&id=REC-1"]
    assert "2026-11-25 08:00:00 UTC" in t and "Unconfirmed hypothesis" in t and "ESTIMATE" in t and "web-1" in body["text"]
    assert "MITRE" not in t and "MITRE ATT&amp;CK" in text_of(render(finding(mitre=["T1110"])))          # only when a rule recorded one


def test_missing_values_are_stated_and_nothing_is_invented():
    t = text_of(render({"id": "REC-9|h", "finding_id": "REC-9", "severity": "critical", "category": "response"}))
    for part in ("*Destination IP:* Unknown", "Not checked: no result is recorded", "*Ownership:* \n   ◦ Not available", "*Hostname:* Unknown", "*Environment:* Unknown", "*Internal IP:* Unknown",
                 "*Destination port:* Unknown", "*Protocol:* Unknown", "*Number of attempts/events:* Unknown", "*Other hosts involved:* \n   ◦ Unknown", "*Firewall action:* Not established",
                 "Unknown: nothing recorded shows the outcome", "first event Unknown; latest event Unknown", "No evidence line is recorded", "Baseline: Not available"):
        assert part in t, part
    assert "confirmed:" not in t.lower().split("attack success")[1][:80] and "None" not in t.replace("None is listed", "")


def test_each_host_gets_its_own_message_with_only_its_own_details():
    a = finding(asset="host-a", name="web-1", observed=["only-alpha 3.0.1"], evidence=[{"ts": "", "text": "CVE-2026-1111 alpha"}])
    b = finding(asset="host-b", name="db-9", observed=["only-bravo 9.9.9"], evidence=[{"ts": "", "text": "CVE-2026-2222 bravo"}], host={"name": "db-9", "internal_ips": ["10.9.9.9"]}, material=mat(items=["CVE-2026-2222"]))
    st = {}
    run([], st, on(), 0)
    msgs, _ = run([a, b], st, on(), 10)
    assert [m["key"] for m in msgs] == ["finding:REC-1|host-a:e1:n1", "finding:REC-1|host-b:e1:n1"]
    one, two = (text_of(render(m["finding"])) for m in msgs)
    assert not any(x in one for x in ("db-9", "bravo", "2222", "10.9.9.9")) and not any(x in two for x in ("web-1", "alpha", "1111", "10.0.0.5"))


def test_a_second_host_is_new_and_the_first_is_not_repeated():
    st = {}
    run([], st, on(), 0)
    run([finding()], st, on(), 10)
    msgs, s = run([finding(), finding(asset="host-b", name="db-9")], st, on(), 20)
    assert [m["finding"]["asset_id"] for m in msgs] == ["host-b"] and s["suppressed_duplicates"] == 1


def test_only_material_changes_make_an_update():
    st = {}
    cfg = on(cooldown_hours=1)
    run([], st, cfg, 0)
    run([finding(material=mat(sources=["203.0.113.1"]))], st, cfg, 10)
    more = finding(count={"n": 5000, "unit": "events"}, last_ts="2026-12-01 00:00:00.000", material=mat(sources=["203.0.113.1", "203.0.113.2"]))
    assert run([more], st, cfg, 10 ** 5)[0] == []                       # more events, a newer time and one more source address are not material
    for n, (key, value) in enumerate((("users", "mallory"), ("destinations", "198.51.100.9"), ("items", "CVE-2026-3333"), ("linked", "host-z")), 2):
        grown = finding(material=mat(sources=["203.0.113.1"], **{key: (["CVE-2026-1111"] if key == "items" else []) + [value]}))
        msgs, _ = run([grown], st, cfg, n * 10 ** 5)
        assert len(msgs) == 1 and msgs[0]["kind"] == "update", key
        assert run([grown], st, cfg, n * 10 ** 5 + 7200)[0] == []
    # what was posted once is remembered after it leaves and returns
    assert run([finding()], st, cfg, 10 ** 7)[0] == [] and run([finding(material=mat(users=["mallory"]))], st, cfg, 2 * 10 ** 7)[0] == []
    # severity that drops and comes back is not news
    run([finding(severity="critical")], st, cfg, 3 * 10 ** 7)
    run([finding(severity="high")], st, cfg, 4 * 10 ** 7)
    assert run([finding(severity="critical")], st, cfg, 5 * 10 ** 7)[0] == []


def test_a_first_source_address_is_material():
    st = {}
    run([], st, on(), 0)
    run([finding()], st, on(), 10)
    assert len(run([finding(material=mat(sources=["203.0.113.1"]))], st, on(), 10 ** 6)[0]) == 1


def test_lower_thresholds_can_be_chosen():
    for level, expected in (("medium", ["high", "medium"]), ("low", ["high", "medium", "low"]), ("critical", [])):
        st = {}
        run([], st, on(min_severity=level), 0)
        msgs, _ = run([finding("R%d" % n, severity=s) for n, s in enumerate(("high", "medium", "low"))], st, on(min_severity=level), 10)
        assert [m["finding"]["severity"] for m in msgs] == expected, level


def test_upgrading_from_one_message_per_finding_does_not_post_what_exists():
    st = {"category:vulnerability": {"epoch": "e1", "outcome": "category"}, "REC-1": {"epoch": "e1", "outcome": "notified", "notify_count": 1, "snapshot": {}}}
    msgs, s = run([finding(), finding(asset="host-b")], st, on(), 10)
    assert msgs == [] and s["recorded_existing"] == 2


def test_untrusted_text_cannot_mention_link_or_leak_secrets():
    evil = "<!channel> <https://evil.example|click> `x` password=hunter2secret AKIAABCDEFGHIJKLMNOP"
    body = render(finding(title=evil, observed=[evil], intel=[evil], evidence=[{"ts": "", "text": evil}], host={"name": evil, "environment": evil, "internal_ips": [evil]}, linked=[{"name": evil, "why": evil}],
                          limitations=[evil], investigate=[evil], path="https://evil.example/x"), "update", [evil], public_url="https://siem.example")
    joined = " ".join([b["text"]["text"] for b in body["blocks"] if b["type"] == "section"] + [body["text"]] + [e["text"] for b in body["blocks"] if b["type"] == "context" for e in b["elements"]])
    assert "<!channel>" not in joined and "<https://" not in joined and "hunter2secret" not in joined and "AKIAABCDEFGHIJKLMNOP" not in joined
    assert not any(b["type"] == "actions" for b in body["blocks"])               # a path that is not a console page makes no button


def test_long_values_stay_inside_slack_limits_and_every_heading_survives():
    long = ["x" * 900] * 30
    f = finding(title="t" * 900, observed=long, intel=long, evidence=[{"ts": "", "text": "e" * 900}] * 20, linked=[{"name": "n" * 200, "why": "w" * 600}] * 20, investigate=long, mitigate=long, limitations=long,
                blast={"users": ["u" * 60] * 8, "sources": ["s" * 45] * 5, "processes": ["p" * 60] * 5, "potential": [{"name": "h" * 80, "why": "r" * 180}] * 4, "potential_count": 40, "services": ["v" * 100] * 4})
    body = render(f, "update", ["c" * 900] * 30, public_url="https://siem.example")
    assert len(body["blocks"]) <= 50 and len(body["blocks"][0]["text"]["text"]) <= 150
    assert all(len(b["text"]["text"]) <= 3000 for b in body["blocks"] if b["type"] == "section")
    t = text_of(body)
    assert all(line in t for line in LINES), [line for line in LINES if line not in t]


class FakeCH(object):
    def __init__(self, settings=None, missing=()):
        self.settings, self.missing, self.outbox, self.state, self.actions, self.fail_state = settings, set(missing), {}, {}, {}, False

    def insert(self, table, rows):
        if table == "slack_finding_state" and self.fail_state:
            raise RuntimeError("state write failed")
        target, key = (self.outbox, "dedupe_key") if table == "slack_outbox" else (self.state, "finding_id")
        assert table in S.ALLOWED_TABLES
        for r in rows:
            target[r[key]] = dict(r)

    def query(self, sql, params=None, settings=None):
        for t in self.missing:
            if "siem." + t in sql:
                raise RuntimeError("UNKNOWN_TABLE siem." + t)
        p = params or {}
        if "slack_settings" in sql:
            return [] if self.settings is None else [{"data": json.dumps(self.settings)}]
        if "slack_finding_state" in sql:
            ms = lambda v: int((datetime.strptime(v, "%Y-%m-%d %H:%M:%S.%f") - datetime(1970, 1, 1)).total_seconds() * 1000)
            return [dict(r, first_ms=ms(r["first_seen_ts"]), notified_ms=ms(r["last_notified_ts"])) for k, r in self.state.items() if k in p["ids"]]
        if "siem.incident_actions" in sql:
            return [{"s": self.actions.get(p["i"], "")}]
        if "recommendation_actions" in sql:
            return [{"s": self.actions.get(p["i"], "")}]
        if "dedupe_key IN" in sql:
            return [{"dedupe_key": k} for k in p["k"] if k in self.outbox]
        if "incident_id IN" in sql:
            return [{"incident_id": r["incident_id"]} for r in self.outbox.values() if r["incident_id"] in p["ids"] and r["kind"] in ("raised", "updated") and r["status"] != "cancelled"]
        if "status = 'sent' AND sent_ts" in sql:
            return [{"n": sum(1 for r in self.outbox.values() if r["status"] == "sent")}]
        if "status IN ('pending', 'sending')" in sql:
            return [dict(r) for r in self.outbox.values() if r["status"] in ("pending", "sending") and r["next_attempt_ts"] <= S.inc.fmt_ts(datetime.utcnow() + timedelta(seconds=1))]
        if "status = 'dead'" in sql:
            return [dict(r) for r in self.outbox.values() if r["status"] == "dead" and r["kind"] != "test"]
        if "GROUP BY status" in sql:
            return []
        if "siem.incidents" in sql:
            return []
        raise AssertionError("unexpected query: " + sql)


def notifier(ch, sender=None, env=None):
    cfg = S.load_config(env if env is not None else {"NOTIFY_SLACK_WEBHOOK_URL": HOOK, "PUBLIC_BASE_URL": "https://siem.example"})
    sent = []

    def ok(body):
        sent.append(body)
        return S.Result(True, 200, "accepted by Slack", 0)
    n = S.SlackNotifier(cfg, ch, sender=sender or ok, sleep=lambda s: None)
    return n, sent


def settings(**kw):
    return dict(F.DEFAULTS, enabled=True, epoch="e1", **kw)


def start(ch, **kw):
    n, sent = notifier(ch, **kw)
    n.process_findings([], ["vulnerability", "incident"])
    return n, sent


def test_queue_send_and_no_second_message():
    ch = FakeCH(settings())
    n, sent = start(ch)
    assert n.process_findings([finding()], ["vulnerability"])["queued"] == 1
    n.send_due(20)
    assert len(sent) == 1 and [r["status"] for r in ch.outbox.values()] == ["sent"]
    assert n.process_findings([finding()], ["vulnerability"])["queued"] == 0
    assert HOOK not in json.dumps([ch.outbox, ch.state, n.public_stats()], default=str)


def test_a_failed_state_write_does_not_cause_a_second_message():
    ch = FakeCH(settings())
    n, _ = start(ch)
    ch.fail_state = True
    with pytest.raises(RuntimeError):
        n.process_findings([finding()], ["vulnerability"])
    ch.fail_state = False
    assert n.process_findings([finding()], ["vulnerability"])["queued"] == 0 and len(ch.outbox) == 1


def test_nothing_is_recorded_while_slack_is_not_set_up():
    ch = FakeCH(settings())
    n, _ = notifier(ch, env={})
    r = n.process_findings([finding()], ["vulnerability"])
    assert not r["ok"] and ch.state == {} and ch.outbox == {}


def test_switched_off_or_not_migrated():
    n, _ = notifier(FakeCH(dict(F.DEFAULTS)))
    assert n.process_findings([finding()], ["vulnerability"])["enabled"] is False
    n, _ = notifier(FakeCH(None, missing=["slack_settings"]))
    assert "migration 025" in n.process_findings([finding()], [])["error"]


def test_an_incident_already_alerted_is_not_posted_again():
    ch = FakeCH(settings())
    n, _ = start(ch)
    ch.outbox["INC-7:raised"] = {"dedupe_key": "INC-7:raised", "incident_id": "INC-7", "kind": "raised", "status": "sent", "next_attempt_ts": "1970-01-01 00:00:00.000"}
    assert n.process_findings([finding("REC-i", incident_id="INC-7", category="incident")], ["incident"])["queued"] == 0


def test_failures_are_kept_with_the_error_and_resolved_findings_are_cancelled():
    ch = FakeCH(settings())
    n, _ = start(ch, sender=lambda body: S.Result(False, 404, "HTTP 404: Slack no longer knows this webhook", 0))
    n.process_findings([finding()], ["vulnerability"])
    n.send_due(20)
    row = list(ch.outbox.values())[0]
    assert row["status"] == "pending" and row["http_status"] == 404 and "no longer knows" in row["last_error"]
    row["next_attempt_ts"] = "1970-01-01 00:00:00.000"
    ch.actions["REC-1"] = "resolved"                  # decisions are stored for the finding, not for the host
    n.send_due(20)
    assert list(ch.outbox.values())[0]["status"] == "cancelled"


def test_missing_decision_history_does_not_block_delivery():
    ch = FakeCH(settings(), missing=["recommendation_actions"])
    n, sent = start(ch)
    n.process_findings([finding()], ["vulnerability"])
    n.send_due(20)
    assert len(sent) == 1


def test_the_test_message_is_labelled_recorded_and_never_retried():
    ch = FakeCH(settings())
    n, sent = notifier(ch)
    r = n.send_test()
    assert r["ok"] and r["recorded"] and "[TEST]" in sent[0]["text"] and "not a real finding" in json.dumps(sent[0]) and "#team-secops" in json.dumps(sent[0])
    n2, _ = notifier(ch, sender=lambda body: S.Result(False, 403, "HTTP 403: Slack refused the webhook", 0))
    r = n2.send_test()
    assert not r["ok"] and "403" in r["detail"] and ch.outbox[r["key"]]["status"] == "failed"
    assert n2.requeue_dead() == 0
    n3, _ = notifier(ch, env={})
    assert not n3.send_test()["ok"]


def test_with_findings_on_the_earlier_incident_alerts_pause():
    ch = FakeCH(settings())
    n, _ = notifier(ch)
    called = []
    n.enqueue_new = lambda: called.append(1)
    n.tick()
    assert called == []
    ch.settings = dict(F.DEFAULTS)
    n.tick()
    assert called == [1]


@pytest.mark.parametrize("url", ["http://hooks.slack.com/services/TAAAAAAAA/BAAAAAAAA/abcdefghij", "https://evil.example/services/TAAAAAAAA/BAAAAAAAA/abcdefghij", "https://hooks.slack.com@evil.example/services/x"])
def test_an_unsafe_webhook_disables_slack_without_echoing_it(url):
    cfg = S.load_config({"NOTIFY_SLACK_WEBHOOK_URL": url})
    assert not cfg.enabled and cfg.webhook == "" and url not in cfg.reason and url not in json.dumps(cfg.public(), default=str)
    assert cfg.channel == "#team-secops"


def test_a_long_list_is_handled_whole_so_a_new_ranking_posts_nothing_old():
    ch = FakeCH(settings())
    n, _ = start(ch)
    old = [finding("REC-%d" % i) for i in range(2600)]
    assert n.process_findings(old, ["vulnerability", "incident"])["checked"] == 2600
    assert n.process_findings(list(reversed(old)), ["vulnerability", "incident"])["queued"] == 0


def test_an_incident_closed_on_the_incident_page_cancels_the_waiting_host_alert():
    ch = FakeCH(settings())
    n, sent = start(ch)
    n.process_findings([finding("REC-i", incident_id="INC-5", category="incident")], ["incident"])
    assert [r["incident_id"] for r in ch.outbox.values()] == ["REC-i|host-a|INC-5"]
    ch.actions["INC-5"] = "dismissed"
    n.send_due(20)
    assert sent == [] and list(ch.outbox.values())[0]["status"] == "cancelled"


def test_an_oversized_request_is_refused_not_cut():
    n, _ = start(FakeCH(settings()))
    with pytest.raises(ValueError):
        n.process_findings([finding("R%d" % i) for i in range(S.MAX_FINDINGS + 1)], ["vulnerability"])


def test_combined_findings_from_an_older_api_are_neither_posted_nor_recorded():
    ch = FakeCH(settings())
    n, _ = notifier(ch)
    r = n.process_findings([{"id": "REC-1", "category": "vulnerability", "severity": "high"}], ["vulnerability"])
    assert not r["ok"] and "new API image" in r["error"] and ch.state == {} and ch.outbox == {}


def sample_incident(**kw):
    """the reference case: 8 same-minute authentication-failure alert records (opendirectoryd), rules sx-mac-100 and sx-mac-110, T1110 from rule metadata, no address, nothing set on the host"""
    base = dict(category="incident", category_label="Incident", incident_id="INC-1", title="macOS: authentication failures", mitre=["T1110"], time_basis="range",
                first_ts="2026-11-27 10:15:02.100", last_ts="2026-11-27 10:15:49.900", count={"n": 8, "unit": "alert records of this incident on this host"},
                host={"name": "mac-1", "environment": "", "criticality": "", "owner": "", "internal_ips": []},
                scope={"records": 8, "distinct_events": 3, "no_event_records": 0, "rules": [{"rule": "sx-mac-100", "n": 7}, {"rule": "sx-mac-110", "n": 1}], "rules_more": 0,
                       "notes": ["sx-mac-110 is a count of the same stream, not separate attempts; at most 7 failure lines lie behind these alerts."], "grouped": "The correlation engine grouped these alerts. Grouping shows they are related, not that one attack caused them."},
                unknown={"network": "No source or destination address, port or protocol is recorded. The opendirectoryd log has no client address.", "environment": "Not set. An administrator sets it on this host in the console.",
                         "owner": "Not set. An administrator sets it on this host in the console.", "ownership": "Not applicable: no destination address is recorded for this host.", "internal_ips": "No internal address is in the host inventory.",
                         "outcome": "Unknown: these are authentication FAILURE records. A success is neither shown nor ruled out."},
                success="Unknown: these are authentication FAILURE records. A success is neither shown nor ruled out.",
                firewall={"state": "unknown", "text": "No record of this host states a firewall action, and none names a network address to match one against.", "needs": "A firewall, IDS or flow-log source whose events carry the action."},
                blast={"users": [], "sources": [], "processes": [], "potential": [], "potential_count": 0, "services": [],
                       "services_note": "3 services listen on this host, but no port or process stored with this finding names one, so none is listed as affected."},
                limitations=[], evidence=[{"ts": "2026-11-27 10:15:49.900", "text": "macOS: authentication failure [rule sx-mac-100, level 5] — 7 identical records in the latest 7"}])
    base.update(kw)
    return finding(**base)


def test_the_reference_case_separates_what_is_known_from_what_is_unavailable_and_asserts_no_compromise():
    t = text_of(render(sample_incident(), public_url="https://siem.example"))
    assert "8 alert records; 3 distinct source event references" in t and "By rule: sx-mac-100 ×7, sx-mac-110 ×1" in t
    assert "not separate attempts" in t and "not that one attack caused them" in t
    assert "2026-11-27 10:15:02 UTC to 2026-11-27 10:15:49 UTC" in t and "T1110" in t and "not confirmed" in t        # to the second, MITRE as rule metadata
    assert "*Why no address:*" in t and "opendirectoryd" in t and "*Destination IP:* Unknown" in t
    assert "*Environment:* Unknown — Not set. An administrator sets it" in t and "*Owner:* Unknown — Not set" in t
    assert "no port or process stored with this finding names one, so none is listed as affected" in t
    assert "neither shown nor ruled out" in t and "Firewall action:* Not established" in t and "Needs: A firewall" in t
    low = t.lower()
    assert "compromised" not in low and "successful attack" not in low and "attack succeeded" not in low
    assert "MySQL" not in t and "22/tcp" not in t and t.count("Firewall decisions are not collected") <= 1


def test_a_linked_service_is_listed_but_an_unlinked_one_never_is():
    t = text_of(render(sample_incident(blast={"users": [], "sources": [], "processes": [], "potential": [], "potential_count": 0, "services": ["sshd (22/tcp) on mac-1"], "services_note": ""})))
    assert "service on this host: sshd (22/tcp) on mac-1" in t


def test_a_record_without_the_new_fields_still_renders_as_before():
    t = text_of(render(finding()))
    assert "Why no address" not in t and "By rule:" not in t and "*Environment:* production" in t and "*Owner:* Unknown" in t


def test_a_firewall_action_is_shown_only_when_a_record_states_it():
    fw = {"state": "blocked", "text": "Records of this host state the traffic was blocked (action: drop).", "needs": ""}
    t = text_of(render(sample_incident(firewall=fw)))
    assert "*Firewall action:* *BLOCKED* — Records of this host state the traffic was blocked" in t and "Needs:" not in t
    t = text_of(render(sample_incident(firewall={"state": "unknown", "text": "No record of this host states a firewall action.", "needs": "A firewall source."})))
    assert "Not established — No record of this host states a firewall action. Needs: A firewall source." in t and "BLOCKED" not in t


def test_host_attributes_show_who_set_them_and_when_and_ownership_failures_are_not_hidden():
    host = {"name": "mac-1", "environment": "production", "owner": "it-ops", "criticality": "", "internal_ips": [], "set_by": "admin", "set_at": "2026-11-20 09:00:00"}
    own = ["203.0.113.9: ownership lookup via rdap.example FAILED (no answer within 3000 ms) at 2026-11-28 10:00:00 UTC. This is not a finding that the address has no owner; it will be retried."]
    t = text_of(render(sample_incident(host=host, network={"destinations": [], "ports": [], "protocols": [], "ownership": own})))
    assert "*Environment:* production _(asset inventory, set by admin at 2026-11-20 09:00:00 UTC)_" in t and "*Owner:* it-ops _(asset inventory" in t
    assert "FAILED" in t and "not a finding that the address has no owner" in t


# ---- agent health: a monitoring gap, not an attack (regression case: host stopped reporting, last data 2026-11-27T14:12:13.891Z)
def health_finding(**kw):
    hl = {"kind": "silent", "last_seen_ts": "2026-11-27T14:12:13.891Z", "last_heartbeat_ts": "", "silence_s": 100000, "silence_text": "1 d 3 h", "threshold_h": 24,
          "measured_from": "the event time the agent stamped on its newest stored record of any kind", "evaluated_ts": "2026-11-28T17:59:00.000Z", "agent_version": "", "agent_runtime": "", "os": "",
          "default_interval_s": 60, "ingest": {"hosts": 12, "recent_hosts": 11, "newest_ts": "2026-11-28T17:58:00.000Z"}}
    base = dict(layout="agent_health", id="F|a1", finding_id="F", category="agent_health", category_label="Agent health", severity="medium", title="Pratik_Malpote has stopped reporting",
                severity_indicator="Rated medium because the newest record is more than 24 hours old; no criticality is set for this host, so it is not raised.",
                confidence="high", confidence_basis="This is confidence that data stopped arriving from this host. It is not confidence about the cause, which is not known.",
                host={"name": "Pratik_Malpote", "environment": "", "owner": "", "criticality": "", "internal_ips": [], "set_by": "", "set_at": "", "os": ""}, health=hl,
                explanations=["The host is switched off, asleep, or has been decommissioned."], investigate=["Confirm whether the host is expected to be on."],
                data_needed=[{"field": "Owner", "state": "absent from the host record", "action": "Set it in the console: Hosts, the host, Attributes."}],
                path="#/recommendations?range=30d&id=F")
    base["health"].update(kw.pop("health", {}))
    base.update(kw)
    return base


def test_agent_health_alert_leads_with_host_and_timing_and_has_no_attack_fields():
    from zoneinfo import ZoneInfo
    t = text_of(render(health_finding(), "new", [], public_url="https://siem.example", tz=ZoneInfo("Asia/Kolkata"), now=datetime(2026, 11, 28, 18, 0, 0)))
    assert "Pratik_Malpote has stopped reporting" in t and "1 d 3 h" in t and "threshold 24 h" in t
    assert "2026-11-27 19:42:13 IST (UTC 2026-11-27T14:12:13.891Z)" in t                       # last report: display zone, original UTC kept
    assert "*Last report:* 2026-11-27 19:42:13" in t and "Silent for:* 1 d 3 h at evaluation" in t and "Message sent:* 2026-11-28 23:30:00 IST" in t
    assert "event time the agent stamped" in t and "neither" not in t.lower().replace("neither shown", "")
    for gone in ("ATTACK SOURCE", "Destination", "Protocol", "Firewall", "Attack success", "Number of attempts", "blast radius", "MITRE", "Limitations and missing telemetry", "Unknown"):
        assert gone.lower() not in t.lower(), gone
    assert "scan" not in t.lower() and "snapshot" not in t.lower()
    assert "POSSIBLE EXPLANATIONS" in t and "possibilities only" in t and "compromised" not in t.lower()
    assert "not confidence about the cause" in t and "*Expected interval:* not reported by the agent; its default is 60 s" in t
    assert "*Last heartbeat:* no heartbeat time is stored" in t and "*Agent version:* not reported by the agent" in t
    assert "*DATA NEEDED*" in t and "Owner* — absent from the host record" in t and "11 of 12 hosts delivered data" in t


def test_agent_health_known_inventory_shows_values_with_provenance_and_failed_ingest_is_stated():
    h = health_finding(host={"name": "Pratik_Malpote", "environment": "production", "owner": "it-ops", "criticality": "high", "internal_ips": ["10.0.0.7"], "set_by": "admin", "set_at": "2026-11-20 09:00:00", "os": "macOS 14"},
                       severity="high", health={"agent_version": "1.4.1", "agent_runtime": "python3.11", "last_heartbeat_ts": "2026-11-27T14:11:50.000Z", "ingest": {"hosts": 3, "recent_hosts": 0}}, data_needed=[])
    t = text_of(render(h, "new", [], now=datetime(2026, 11, 28, 18, 0, 0)))
    assert "*Environment:* production _(asset inventory, set by admin" in t and "*Owner:* it-ops" in t and "*Criticality:* high" in t and "10.0.0.7" in t
    assert "1.4.1 (python3.11)" in t and "*Last heartbeat:* 2026-11-27 14:11:50 UTC" in t
    assert "no host delivered data in the last 15 minutes, so ingestion itself may be failing" in t and "DATA NEEDED" not in t


def test_agent_health_with_an_unreadable_time_says_so_instead_of_unknown():
    t = text_of(render(health_finding(health={"last_seen_ts": ""}), "new", []))
    assert "*Last report:* Not recorded" in t


# ---- one-time announcement of findings that already existed when notifications were switched on
def crit(i, asset="host-a", name="web-1", **kw):
    return finding(i, asset=asset, name=name, severity="critical", **kw)


def test_announce_posts_existing_findings_once_within_the_chosen_severity_category_and_limit():
    st = {}
    existing = [crit("R1"), crit("R2", asset="host-b", name="db-1"), finding("R3"), crit("R4", category="exposure"), crit("R5", status="resolved")]
    msgs, s = run(existing, st, on(), 1000, readable=("vulnerability", "exposure"))
    assert msgs == [] and s["recorded_existing"] == 4 and s["closed"] == 1                      # what exists is only recorded, as before
    ann = F.clean_announce({"min_severity": "critical", "categories": ["vulnerability"], "limit": 5})
    m, rows, s = F.decide(existing, st, on(), ["vulnerability", "exposure"], 2000, ann)
    assert sorted(x["finding"]["id"] for x in m) == ["R1|host-a", "R2|host-b"] and all(x["kind"] == "new" for x in m)      # not the high one, not another category, not the closed one
    assert s["announced"] == 2 and s["announce_held"] == 0
    apply(st, rows)
    m2, rows2, s2 = F.decide(existing, st, on(), ["vulnerability", "exposure"], 3000, ann)
    assert m2 == [] and s2["announced"] == 0, "each finding is announced once: repeating the request cannot post it again"
    again, _ = run(existing, st, on(), 4000, readable=("vulnerability", "exposure"))
    assert again == []                                                                      # and the normal path does not post them either


def test_announce_is_capped_and_says_how_many_it_held_back():
    st = {}
    many = [crit("R%d" % i, asset="h%d" % i, name="host-%d" % i) for i in range(8)]
    run(many, st, on(), 1000)
    ann = F.clean_announce({"min_severity": "critical", "categories": ["vulnerability"], "limit": 3})
    m, rows, s = F.decide(many, st, on(), ["vulnerability"], 2000, ann)
    assert len(m) == 3 and s["announced"] == 3 and s["announce_held"] == 5
    apply(st, rows)
    m, rows, s = F.decide(many, st, on(), ["vulnerability"], 3000, ann)
    assert len(m) == 3 and s["announce_held"] == 2, "the next request continues with what was held back"


def test_without_announce_nothing_changes_and_an_announce_is_validated():
    st = {}
    run([crit("R1")], st, on(), 1000)
    m, rows, s = F.decide([crit("R1")], st, on(), ["vulnerability"], 2000)
    assert m == [] and "announced" not in s
    assert F.clean_announce(None) is None and F.clean_announce({"min_severity": "high", "categories": ["vulnerability"]})["limit"] == F.ANNOUNCE_DEFAULT
    for bad in [{"min_severity": "urgent", "categories": ["vulnerability"]}, {"min_severity": "high", "categories": []}, {"min_severity": "high", "categories": ["nope"]},
                {"min_severity": "high", "categories": ["vulnerability"], "limit": 0}, {"min_severity": "high", "categories": ["vulnerability"], "limit": 500}, {"min_severity": "high", "categories": ["vulnerability"], "limit": True}, "x"]:
        with pytest.raises(ValueError):
            F.clean_announce(bad)


def test_a_preview_lists_what_would_be_posted_and_records_nothing():
    ch = FakeCH(settings())
    n, sent = notifier(ch)
    first = n.process_findings([crit("R1"), crit("R2", asset="host-b", name="db-1")], ["vulnerability"])
    assert first["queued"] == 0 and first["recorded_existing"] == 2          # what existed when notifications were switched on is only recorded
    before = (len(ch.outbox), json.dumps(ch.state, default=str, sort_keys=True))
    out = n.process_findings([crit("R1"), crit("R2", asset="host-b", name="db-1")], ["vulnerability"], {"min_severity": "critical", "categories": ["vulnerability"], "limit": 10, "dry_run": True})
    assert out["dry_run"] is True and out["would_announce"] == 2 and out["queued"] == 0 and sorted(p["host"] for p in out["preview"]) == ["db-1", "web-1"]
    assert (len(ch.outbox), json.dumps(ch.state, default=str, sort_keys=True)) == before, "a preview queues and records nothing"
    real = n.process_findings([crit("R1"), crit("R2", asset="host-b", name="db-1")], ["vulnerability"], {"min_severity": "critical", "categories": ["vulnerability"], "limit": 10})
    assert real["queued"] == 2 and real["announced"] == 2
    n.send_due(20)
    assert len(sent) == 2 and HOOK not in json.dumps([ch.outbox, ch.state], default=str)
    assert n.process_findings([crit("R1"), crit("R2", asset="host-b", name="db-1")], ["vulnerability"], {"min_severity": "critical", "categories": ["vulnerability"], "limit": 10})["queued"] == 0
