"""Slack alerts that carry the AI suggestion of a Server Configuration Risk finding (services/ai/cfgrisk_ai_notify.py and the queueing in slack_notify.py). No Slack, no ClickHouse: the notifier runs on stand-ins."""
import json
import os
import sys
from types import SimpleNamespace

AI = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "services", "ai")
COMMON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "services", "common")
sys.path[:0] = [AI, COMMON]

import cfgrisk_ai_notify as N  # noqa: E402
import finding_notify  # noqa: E402
import slack_notify  # noqa: E402

FID = "CRK-" + "a" * 20


def rec(**over):
    r = {"id": FID, "evidence_hash": "b" * 16, "severity": "high", "title": "SSH allows empty passwords", "host": "web-01", "os": "Ubuntu 22.04", "category_label": "Weak authentication settings",
         "kind_label": "Confirmed misconfiguration", "observed": "yes", "expected": "no", "evidence_source": "Configuration scan (agent)", "last_checked": "2026-11-30T10:00:00Z", "host_score": 84,
         "model": "qwen2.5:3b", "path": "#/config-risk?finding=" + FID, "docs": [{"publisher": "OpenBSD", "title": "sshd_config(5)", "url": "https://man.openbsd.org/sshd_config"}],
         "suggestion": {"explanation": "Empty passwords are allowed (E2).", "steps": [{"text": "Set PermitEmptyPasswords no.", "refs": ["E2"]}], "uncertainty": "PAM is not known.", "missing_context": ["Is root login needed?"]}}
    r.update(over)
    return r


def test_settings_are_off_unless_exactly_true_and_default_to_high():
    assert N.clean(None) == {"enabled": False, "min_severity": "high"}
    assert N.clean({"enabled": "true"})["enabled"] is False and N.clean({"enabled": 1})["enabled"] is False
    assert N.clean({"enabled": True, "min_severity": "low"}) == {"enabled": True, "min_severity": "low"}
    assert N.clean({"enabled": True, "min_severity": "urgent"})["min_severity"] == "high"
    assert finding_notify.clean_settings({"ai_suggestions": {"enabled": True}})["ai_suggestions"]["enabled"] is True
    assert finding_notify.clean_settings({})["ai_suggestions"]["enabled"] is False


def test_only_valid_records_at_or_above_the_threshold_are_wanted_and_the_key_is_finding_plus_evidence_version():
    ok, low = rec(), rec(id="CRK-" + "c" * 20, severity="medium")
    bad = [rec(id="../x"), rec(evidence_hash="zz"), rec(severity="urgent"), rec(suggestion=None), rec(suggestion={"explanation": "  ", "steps": []}), "x", None]
    got = N.decide([ok, low] + bad, {"min_severity": "high"})
    assert [g["key"] for g in got] == ["cfgai:%s:%s" % (FID, "b" * 16)]
    assert len(N.decide([ok, low], {"min_severity": "low"})) == 2 and N.decide([ok], {"min_severity": "critical"}) == []
    assert N.decide([rec(evidence_hash="d" * 16)], {"min_severity": "high"})[0]["key"] != got[0]["key"], "a changed evidence version is a new message"


def test_the_message_says_ai_unverified_shows_evidence_uncertainty_and_only_registered_documentation():
    body = N.render(rec(docs=[{"publisher": "OpenBSD", "title": "sshd_config(5)", "url": "https://man.openbsd.org/sshd_config"}, {"publisher": "x", "title": "evil", "url": "https://evil.example/x"}, {"publisher": "y", "title": "js", "url": "javascript:alert(1)"}]),
                    public_url="https://kavach.example")
    text = json.dumps(body)
    assert "AI-GENERATED SUGGESTION" in text and "unverified" in text and "not verified product data" in text
    assert "SSH allows empty passwords" in text and "Observed:* yes" in text and "Expected:* no" in text and "Host risk score:* 84" in text
    assert "PAM is not known" in text and "Missing context" in text and "(E2)" in text
    assert "man.openbsd.org/sshd_config" in text and "evil.example" not in text and "javascript:" not in text
    assert "https://kavach.example/#/config-risk?finding=" + FID in text
    assert "changed nothing on any host" in text and "applies no suggestion automatically" in text
    assert body["text"].startswith("[HIGH] Server configuration risk on web-01")


def test_secrets_markup_and_odd_values_are_neutralised_and_a_missing_value_says_so():
    r = rec(observed="password=hunter2 token=abcd1234efgh <!channel> <http://x|click>", title="<!here> bad", suggestion={"explanation": "see <!everyone>", "steps": [{"text": "run <script>", "refs": ["E1", "<b>", "E99999"]}], "uncertainty": "", "missing_context": []})
    text = json.dumps(N.render(r))
    assert "hunter2" not in text and "abcd1234efgh" not in text
    assert "<!channel>" not in text and "<!here>" not in text and "<!everyone>" not in text and "<script>" not in text
    assert "(E1)" in text and "<b>" not in text and "E99999" not in text
    assert "treat everything above as uncertain" in text
    assert "No console link: PUBLIC_BASE_URL is not set" in text and "None is registered for this finding" in json.dumps(N.render(rec(docs=[])))
    assert N.render(rec(host_score=None))["blocks"] and "not scored" in json.dumps(N.render(rec(host_score=None)))


def test_an_update_says_it_replaces_the_earlier_suggestion():
    assert "replaces it" in json.dumps(N.render(rec(), replaces=True)) and "replaces it" not in json.dumps(N.render(rec(), replaces=False))


class FakeNotifier(slack_notify.SlackNotifier):
    def __init__(self, settings, outbox, enabled=True):
        cfg = SimpleNamespace(enabled=enabled, reason="no webhook", public_url="https://kavach.example", tz=None, webhook="x", timeout_s=1, emoji=True, channel="#secops", interval_s=60, min_severity="high", tz_name="UTC")
        super().__init__(cfg, None)
        self._settings, self.outbox, self.rows = settings, outbox, []

    def finding_settings(self):
        return self._settings

    def _q(self, sql, params=None):
        if "dedupe_key IN" in sql:
            return [{"dedupe_key": k} for k in params["k"] if k in self.outbox]
        if "kind = 'cfgrisk_ai'" in sql:
            return [{"dedupe_key": k} for k, v in self.outbox.items() if v == params["i"]][:1]
        return []

    def _insert(self, rows):
        for r in rows:
            self.outbox[r["dedupe_key"]] = r["incident_id"]
            self.rows.append(r)


def settings(on=True, sev="high"):
    return {"ai_suggestions": {"enabled": on, "min_severity": sev}}


def test_the_notifier_queues_once_per_finding_and_version_and_a_new_version_is_a_replacement():
    n = FakeNotifier(settings(), {})
    first = n.process_cfgrisk_ai([rec()])
    assert first["queued"] == 1 and first["eligible"] == 1 and n.rows[0]["kind"] == "cfgrisk_ai" and n.rows[0]["dedupe_key"] == "cfgai:%s:%s" % (FID, "b" * 16) and n.rows[0]["status"] == "pending"
    assert "replaces it" not in n.rows[0]["payload"]
    again = n.process_cfgrisk_ai([rec()])
    assert again["queued"] == 0 and again["already_sent"] == 1 and len(n.rows) == 1, "the same evidence version is never queued twice"
    changed = n.process_cfgrisk_ai([rec(evidence_hash="c" * 16)])
    assert changed["queued"] == 1 and "replaces it" in n.rows[1]["payload"]


def test_switched_off_unconfigured_unreadable_and_oversized_requests_queue_nothing():
    off = FakeNotifier(settings(on=False), {}); assert off.process_cfgrisk_ai([rec()]) == dict(off.last_cfgai) and off.rows == [] and off.last_cfgai["enabled"] is False
    no_slack = FakeNotifier(settings(), {}, enabled=False); r = no_slack.process_cfgrisk_ai([rec()]); assert r["ok"] is False and "Slack is not set up" in r["error"] and no_slack.rows == []
    unread = FakeNotifier(None, {}); assert unread.process_cfgrisk_ai([rec()])["ok"] is False
    big = FakeNotifier(settings(), {})
    try:
        big.process_cfgrisk_ai([rec()] * (N.MAX_RECORDS + 1)); assert False, "must refuse"
    except ValueError:
        pass
    assert big.rows == []


def test_a_threshold_below_the_finding_queues_nothing_and_the_row_is_still_wanted_when_sent():
    n = FakeNotifier(settings(sev="critical"), {})
    assert n.process_cfgrisk_ai([rec()])["queued"] == 0
    assert n._still_wanted({"kind": "cfgrisk_ai", "incident_id": FID}) == (True, "")


def test_the_api_record_is_accepted_by_this_service_and_renders(tmp_path):
    """contract: a record built by the Node API (cfgrisk/ai.js) passes valid() and renders. Skipped without node."""
    import shutil
    import subprocess
    if not shutil.which("node"):
        import pytest
        pytest.skip("needs node")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    script = r"""
const model = require('./backend/api/src/cfgrisk/model'); const AI = require('./backend/api/src/cfgrisk/ai');
const NOW = Date.parse('2026-11-30T12:00:00Z'); const at = (h) => new Date(NOW - h * 3600000).toISOString();
const c = { hosts: [{ asset_id: 'h1', hostname: 'web-01', os_name: 'Ubuntu', os_version: '22.04', synthetic: 0 }], attrs: new Map(), configAt: new Map([['h1', at(1)]]), configReadable: true, portRows: [], portAt: new Map([['h1', at(0.2)]]), portsReadable: true,
  vulnRows: [], softwareAt: new Map([['h1', at(2)]]), vulnReadable: true, agents: new Map(), agentsReadable: false,
  configFindings: [{ id: 'CFG-' + 'a'.repeat(20), scope: 'server', state: 'failing', asset_id: 'h1', check_id: 'LNX-SSH-001', title: 'SSH allows empty passwords', severity: 'critical', observed: 'yes', expected: 'no', last_failed: at(1), last_observed: at(1), os: { verified: true } }] };
const a = model.assemble(c, NOW);
(async () => { const x = await AI.loadFinding(a, a.findings[0].id, NOW, { records: new Map(), storage: 'memory' });
console.log(JSON.stringify(AI.slackRecord(x, { model: 'qwen2.5:3b', result: { explanation: 'e', steps: [{ text: 'Set PermitEmptyPasswords no', refs: ['E2'], phase: 'apply' }], uncertainty: 'u', missing_context: [] } }))); })();
"""
    out = subprocess.run(["node", "-e", script], cwd=root, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-400:]
    r = json.loads(out.stdout.strip().splitlines()[-1])
    assert N.valid(r) and N.decide([r], {"min_severity": "high"})
    text = json.dumps(N.render(r, public_url="https://kavach.example"))
    assert "SSH allows empty passwords" in text and "man.openbsd.org" in text and "#/config-risk?finding=CRK-" in text
    assert r["verification"]["steps"][0] == {"status": "unverified", "reasons": ["no_supporting_passage"]}
    assert "[Unverified" in text and "DOCUMENTATION CHECK" in text


def test_the_message_shows_the_documentation_check_per_step_and_never_claims_more_than_was_checked():
    base = rec(suggestion={"explanation": "e", "steps": [{"text": "Set PermitEmptyPasswords no.", "refs": ["E2"]}, {"text": "Reboot.", "refs": []}, {"text": "Turn the Domain firewall on.", "refs": []}], "uncertainty": "u", "missing_context": []})
    none = json.dumps(N.render(base))
    assert "No documentation check was run: every step is an unverified AI suggestion." in none and "[Documentation-supported" not in none
    ver = {"state": "partial", "actionable": 3, "supported": 1, "unverified": 2, "conflict": 0, "checked_at": "2026-11-30T10:00:00Z",
           "steps": [{"status": "supported", "reasons": []}, {"status": "unverified", "reasons": ["no_match"]}, {"status": "unverified", "reasons": ["version_unclear", "stale"]}],
           "sources": [{"publisher": "Microsoft Learn", "title": "Firewall", "url": "https://learn.microsoft.com/windows/x"}, {"publisher": "evil", "title": "x", "url": "https://evil.example/y"}]}
    text = json.dumps(N.render(rec(suggestion=base["suggestion"], verification=ver)))
    assert "[Documentation-supported]" in text and "[Unverified: not the documented action]" in text and "[Unverified: version not tied to this host, source check is old]" in text
    assert "1 of 3 suggested change(s) are documentation-supported" in text and "2026-11-30T10:00:00Z" in text
    assert "does not prove this host has that configuration" in text and "the AI did not decide it" in text
    assert "learn.microsoft.com/windows/x" in text and "evil.example" not in text
    junk = json.dumps(N.render(rec(suggestion=base["suggestion"], verification={"steps": [{"status": "verified!!", "reasons": ["<b>"]}, "x", None], "actionable": "many", "supported": "all"})))
    assert "verified!!" not in junk and "<b>" not in junk and "[Documentation-supported" not in junk
    zero = json.dumps(N.render(rec(suggestion=base["suggestion"], verification={"steps": [], "actionable": 0, "supported": 0})))
    assert "nothing to check against documentation" in zero
