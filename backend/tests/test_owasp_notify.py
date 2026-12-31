"""OWASP Top 10:2025 Slack alerts: what is posted, what is suppressed, what the message says, how delivery and failure are recorded. No network and no database."""
import json
import os
import sys
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("../services/ai", "../services/common", "."):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import finding_notify as F          # noqa: E402
import owasp_notify as O            # noqa: E402
import slack_notify as S            # noqa: E402
from test_slack_findings import HOOK, FakeCH  # noqa: E402

FID = "OWF-" + "a" * 20
CFG = O.clean({"enabled": True, "severities": ["critical", "high"], "statuses": ["new", "escalated", "resolved"], "epoch": "e1"})


def rec(sev="high", status="new", fid=FID, source="vulnerabilities", **kw):
    r = {"id": fid, "source": source, "severity": sev, "status": status, "category": "A03:2025", "category_name": "Software Supply Chain Failures", "title": "openssl: 1 known vulnerability",
         "host": "web-1", "path": "#/owasp?range=30d&finding=" + fid}
    r.update(kw)
    return r


def detail(**kw):
    d = {"relation": "direct", "confidence": "high", "mapping_basis": "version match", "stale": False, "status_text": "1 open", "severity_basis": "feed", "first_ts": "2026-11-20T08:00:00.000Z",
         "last_ts": "2026-11-25T08:00:00.000Z", "rule": {"id": "inventory", "name": "Version match"}, "why": "A version match.", "alert_ids": [], "alerts_total": 0,
         "values": [{"label": "Installed versions", "value": "3.0.1"}], "evidence": [{"ts": "2026-11-25T08:00:00.000Z", "text": "CVE-2026-1111 high"}],
         "vulnerabilities": [{"cve": "CVE-2026-1111", "installed": "3.0.1", "fixed": "", "severity": "high"}], "vulnerabilities_total": 1, "known": {"hosts": ["web-1"]}, "potential": ["host db-1: same account"],
         "potential_note": "", "incidents": [], "events": [], "events_total": 0, "investigate": ["Confirm."], "remediate": ["Update."],
         "references": [{"label": "OWASP", "url": "https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/"}, {"label": "evil", "url": "https://evil.example/x"}],
         "missing": ["No fixed version listed."], "success": "Not established."}
    d.update(kw)
    return d


def run(items, states, now, cfg=CFG, cooldown=2, readable=("vulnerabilities", "alerts")):
    msgs, rows, summary, need = O.decide(items, states, cfg, cooldown, list(readable), now)
    for r in rows:
        states[r["finding_id"]] = dict(r)
    return msgs, summary, need


def full(**kw):
    d = rec(**kw)
    d["detail"] = detail()
    return d


def test_off_unless_exactly_enabled_and_only_known_values_are_kept():
    assert O.clean(None)["enabled"] is False and O.clean({"enabled": "yes"})["enabled"] is False
    assert O.clean({"enabled": True, "statuses": ["false_positive", "new"], "severities": ["urgent"]}) == {"enabled": True, "epoch": "", "severities": [], "statuses": ["new"]}
    assert F.clean_settings({"owasp": {"enabled": True}})["owasp"]["enabled"] is True and F.clean_settings({})["owasp"]["enabled"] is False


def test_existing_findings_are_recorded_then_a_new_one_asks_for_detail_before_anything_is_recorded():
    st = {}
    msgs, s, need = run([rec()], st, 100)
    assert msgs == [] and need == [] and s["recorded_existing"] == 1
    new = "OWF-" + "b" * 20
    msgs, s, need = run([rec(), rec(fid=new)], st, 200)
    assert msgs == [] and need == [new] and O.STATE_PREFIX + new not in st
    msgs, _, need = run([full(fid=new)], st, 201, readable=())
    assert [m["key"] for m in msgs] == ["owasp:%s:e1:1" % new] and need == []
    for t in (300, 10 ** 7):
        assert run([full(fid=new)], st, t)[0] == []


def test_selected_severity_and_status_decide_and_a_pair_is_never_sent_twice():
    st = {}
    run([], st, 0)
    assert run([full(sev="low")], st, 1)[0] == []
    assert len(run([full(sev="high")], st, 2)[0]) == 1                                    # it rose into the selection
    assert run([full(sev="high", status="investigating")], st, 10 ** 5)[0] == []          # not a chosen status
    assert run([full(sev="high")], st, 2 * 10 ** 5)[0] == []                              # back to a pair already sent
    msgs, s, _ = run([full(sev="high", status="resolved")], st, 3 * 10 ** 5)
    assert msgs[0]["kind"] == "update" and "to resolved" in " ".join(msgs[0]["changes"])
    msgs, s, _ = run([full(sev="critical", status="escalated")], st, 3 * 10 ** 5 + 60)
    assert msgs == [] and s["held_by_cooldown"] == 1
    assert len(run([full(sev="critical", status="escalated")], st, 3 * 10 ** 5 + 7201)[0]) == 1


def test_false_positives_are_never_sent_and_a_source_not_fully_read_is_not_taken_as_new_later():
    st = {}
    run([], st, 0, readable=("alerts",))
    assert run([full()], st, 1, readable=("alerts",))[1]["recorded_existing"] == 1       # vulnerabilities were never read completely
    assert run([full(status="false_positive", fid="OWF-" + "c" * 20, source="alerts")], st, 2)[0] == []


def test_message_has_the_context_escapes_untrusted_text_and_links_only_trusted_addresses():
    f = full(title="<!channel> *x* password=hunter2secret", host="<https://evil.example|web>")
    f["detail"]["why"] = "token=abcdef123456abcdef <@U1>"
    body = O.render(f, "new", [], public_url="https://kavach.example", parse=S.inc.parse_ts, now=datetime(2026, 11, 26, 9, 0))
    text = json.dumps(body)
    for want in (FID, "A03:2025", "First observed", "Latest observed", "2026-11-20 08:00 UTC", "WHY IT WAS RAISED", "CVE-2026-1111", "fixed in not listed", "KNOWN BLAST RADIUS", "POTENTIAL IMPACT",
                 "INVESTIGATE", "REMEDIATE", "Missing, stale or unavailable", "None: this finding is not made of alert records", "top10.owasp.org/2025/A03", "https://kavach.example/#/owasp?range=30d&finding=" + FID):
        assert want in text, want
    for never in ("<!channel>", "<@U1>", "hunter2secret", "abcdef123456abcdef", "<https://evil.example", "evil.example/x"):
        assert never not in text, never
    assert "No console link" in json.dumps(O.render(f, "new", [], public_url=""))
    assert O.link("https://k", "#/admin?x=1") == ""
    assert all(len(b["text"]["text"]) <= 3000 for b in body["blocks"] if b["type"] == "section")


def notifier(sender):
    ch = FakeCH()
    settings = dict(F.DEFAULTS, enabled=False, owasp={"enabled": True, "severities": ["high"], "statuses": ["new"], "epoch": "e1"})
    ch.settings = settings
    cfg = S.load_config({"NOTIFY_SLACK_WEBHOOK_URL": HOOK, "PUBLIC_BASE_URL": "https://kavach.example"})
    return S.SlackNotifier(cfg, ch, sender=sender, sleep=lambda s: None), ch


def test_queue_send_dedupe_and_a_failure_that_stays_visible():
    sent = []
    n, ch = notifier(lambda body: sent.append(body) or S.Result(True, 200, "ok", 0))
    assert n.process_owasp([], ["vulnerabilities"])["ok"]
    assert n.process_owasp([rec()], [])["need_detail"] == [FID] and not ch.outbox
    assert n.process_owasp([full()], [])["queued"] == 1
    assert n.process_owasp([full()], [])["queued"] == 0
    n.send_due()
    n.send_due()
    assert len(sent) == 1 and [r["status"] for r in ch.outbox.values()] == ["sent"] and list(ch.outbox.values())[0]["kind"] == "owasp"
    n2, ch2 = notifier(lambda body: S.Result(False, 404, "HTTP 404: Slack no longer knows this webhook", 0))
    n2.process_owasp([], ["vulnerabilities"])
    n2.process_owasp([full()], [])
    n2.send_due()
    row = list(ch2.outbox.values())[0]
    assert row["status"] == "pending" and "no longer knows" in row["last_error"] and HOOK not in json.dumps(row)


def test_without_a_webhook_nothing_is_recorded():
    ch = FakeCH()
    ch.settings = dict(F.DEFAULTS, owasp={"enabled": True, "epoch": "e1"})
    out = S.SlackNotifier(S.load_config({}), ch).process_owasp([full()], ["vulnerabilities"])
    assert out["ok"] is False and not ch.outbox and not ch.state
