"""Detection rules: Wazuh import and validation, the engine overlay, custom-rule evaluation, draft preview, the rule loader, the processor stage and the model checks.
Run: python3 -m pytest -q backend/tests/test_detection_rules.py    (no database, Kafka or model)"""
import json
import os
import subprocess
import sys
import types

import pytest

BACKEND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
for p in ("services/common", "services/processor", "services/ai"):
    sys.path.append(os.path.join(BACKEND, p))      # appended: "app" and "main" exist in several services and must not shadow other tests' imports
RULESET = os.path.join(BACKEND, "ruleset", "wazuh-4.14")
os.environ.setdefault("MITRE_MAP", os.path.join(BACKEND, "ruleset", "mitre_map.json"))

import custom_rules as C          # noqa: E402
import rule_store                 # noqa: E402
import rules_cli                  # noqa: E402
import rules_llm                  # noqa: E402
import wazuh_rules as W           # noqa: E402
from wazuh_engine import WazuhEngine          # noqa: E402

SSH = "Nov 26 10:00:%02d web sshd[7]: Failed password for root from %s port 22 ssh2"


def one(body, rid="100001", level="5", attrs="", groups="local,"):
    return '<group name="%s"><rule id="%s" level="%s" %s>%s<description>d</description></rule></group>' % (groups, rid, level, attrs, body)


def status(xml):
    r = W.analyze_document(xml)
    assert not r["errors"], r["errors"]
    return r["rules"][0]


@pytest.fixture(scope="module")
def engine():
    return WazuhEngine(RULESET)


def fresh(managed_xml=(), disabled=()):
    e = WazuhEngine(RULESET)
    e.apply_overlay([W.compile_rule(e, x, 1) for x in managed_xml], disabled)
    return e


# ---------------------------------------------------------------- Wazuh import and validation
def test_supported_rule_keeps_its_wazuh_fields():
    r = status(one('<if_sid>5716</if_sid><srcip>203.0.113.0/24</srcip><mitre><id>T1110</id></mitre><group>extra,</group>', level="10"))
    assert (r["status"], r["id"], r["level"], r["refs"]["if_sid"], r["mitre"], r["groups"]) == ("supported", "100001", 10, ["5716"], ["T1110"], ["local", "extra"])
    assert status(r["xml"])["xml"] == r["xml"]                       # stored form re-imports unchanged


@pytest.mark.parametrize("body,needle", [
    ("<list field=\"srcip\">x</list>", "CDB"), ("<if_fts />", "first-time"), ("<time>6 pm - 8 am</time>", "time-of-day"), ("<same_field>a</same_field><match>a</match>", "correlation"),
    ("<if_level>5</if_level>", "if_level"), ("<made_up_tag>a</made_up_tag>", "not a condition"), ('<match whatever="1">a</match>', "whatever"), ('<match type="exotic">a</match>', "exotic"),
    ('<decoded_as negate="yes">sshd</decoded_as>', "negate"), ("<options>do_something_new</options><match>a</match>", "do_something_new")])
def test_unsupported_behaviour_is_named_never_ignored(body, needle):
    r = status(one(body))
    assert r["status"] == "unsupported" and any(needle in i["message"] for i in r["issues"]), r["issues"]


def test_partial_behaviour_is_listed():
    r = status(one("<match>a</match><options>no_full_log</options>", attrs='ignore="60"'))
    assert r["status"] == "partial" and {i["kind"] for i in r["issues"]} >= {"partial"} and any("ignore" in i["message"] for i in r["issues"])


@pytest.mark.parametrize("xml,needle", [
    (one("<match>a</match>", rid="abc"), "id is required"), (one("<match>a</match>", level="99"), "level"), (one("<match>a</match>", level=""), "level is required"),
    ('<group name="a,"><rule id="1" level="1"><match>a</match></rule></group>', "description"), (one(""), "match every log line"),
    (one("<match>a</match>", attrs='frequency="3"'), "frequency needs"), (one('<regex type="pcre2">(unclosed</regex>'), "does not compile"),
    (one('<regex type="pcre2">(a+)+$</regex>'), "repeats"), (one('<regex type="pcre2">^(a|a)*$</regex>'), "backtracking"), (one("<match>$NOPE</match>"), "$NOPE")])
def test_invalid_rules_are_rejected(xml, needle):
    r = status(xml)
    assert r["status"] == "invalid" and any(needle in i["message"] for i in r["issues"]), r["issues"]


@pytest.mark.parametrize("text", ['<!DOCTYPE x [<!ENTITY a "b">]><group name="x,"/>', "<group name='x,'><rule>", "", "a\x00b", "<decoder name='x'/>", "x" * (600 * 1024)])
def test_unsafe_or_broken_files_are_refused(text):
    assert W.analyze_document(text)["errors"]


def test_duplicate_ids_in_a_file_and_against_the_built_ins():
    r = W.analyze_document(one("<match>a</match>") + one("<match>b</match>"))
    assert all(x["status"] == "invalid" for x in r["rules"])
    v = rules_cli.validate({"kind": "wazuh", "content": one("<match>a</match>", rid="5716")})
    assert not v["ok"] and "built-in rule already has id 5716" in json.dumps(v)
    assert rules_cli.validate({"kind": "wazuh", "content": one("<match>a</match>", rid="5716", attrs='overwrite="yes"')})["rules"][0]["overrides_builtin"]


def test_missing_references_and_loops_block_activation_only():
    xml = one("<if_sid>999999</if_sid>")
    assert rules_cli.validate({"kind": "wazuh", "content": xml})["ok"]                                       # may be saved as a draft
    v = rules_cli.validate({"kind": "wazuh", "content": xml, "mode": "activate"})
    assert not v["ok"] and "999999" in v["rules"][0]["ref_problems"][0]
    loop = one("<if_group>loopg</if_group><match>a</match>", groups="loopg,") + one("<if_sid>100001</if_sid>", rid="100002", groups="loopg,")
    v = rules_cli.validate({"kind": "wazuh", "content": loop, "mode": "activate"})
    assert not v["ok"] and "loop" in json.dumps(v)


def test_a_rule_with_a_credential_is_refused():
    v = rules_cli.validate({"kind": "wazuh", "content": one("<match>AKIAABCDEFGHIJKLMNOP</match>")})
    assert not v["ok"] and "credential" in json.dumps(v)


# ---------------------------------------------------------------- the engine: overlay and explanation
def test_without_managed_rules_the_overlay_changes_nothing(engine):
    plain, over = WazuhEngine(RULESET), fresh()
    for line in (SSH % (1, "198.51.100.1"), "Nov 26 10:00:00 db sudo:   bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh", "something unknown"):
        a, b = plain.analyze(line, now=10.0), over.analyze(line, now=10.0)
        assert (a["rule"] and a["rule"].id) == (b["rule"] and b["rule"].id)
    assert len(engine.rules) == len(engine.base_rules)


def test_managed_child_wins_over_built_in_sibling_and_frequency_names_the_counted_events():
    child = one("<if_sid>5716</if_sid><srcip>203.0.113.0/24</srcip>", rid="100010", level="10")
    burst = one("<if_matched_sid>100010</if_matched_sid><same_source_ip />", rid="100011", level="12", attrs='frequency="3" timeframe="60"')
    e = fresh([child, burst])
    got = [e.analyze(SSH % (i, "203.0.113.9"), now=100.0 + i, event_id="ev%d" % i) for i in range(4)]
    assert got[0]["rule"].id == "100010"
    hit = next(g for g in got if g["rule"].id == "100011")
    chain = e.explain_chain(hit)
    assert chain[-1]["correlation"]["earlier_event_ids"] and all(x.startswith("ev") for x in chain[-1]["correlation"]["earlier_event_ids"])
    cond = [c for m in chain for c in m["conditions"] if c["field"] == "srcip"][0]
    assert cond["value"] == "203.0.113.9" and cond["passed"]
    assert e.analyze(SSH % (9, "10.0.0.1"), now=300.0)["rule"].id not in ("100010", "100011")


def test_overwrite_and_switch_off():
    line = SSH % (1, "198.51.100.1")
    base = fresh().analyze(line, now=1.0)["rule"].id
    assert fresh(disabled=[base]).analyze(line, now=1.0)["rule"].id != base
    e = fresh([one("<if_sid>5700,5716</if_sid><match>Failed password</match>", rid=base, level="9", attrs='overwrite="yes"')])
    r = e.analyze(line, now=1.0)["rule"]
    assert (r.id, r.level, r.managed) == (base, 9, True)
    e.apply_overlay([], [])
    assert not e.analyze(line, now=2.0)["rule"].managed                 # disabling the override brings the built-in back


def test_a_rule_that_is_its_own_descendant_cannot_recurse_for_ever():
    e = fresh([one("<if_group>selfg</if_group><match>zzz</match>", rid="100020", groups="selfg,"), one("<match>zzz</match>", rid="100021", groups="selfg,")])
    assert e.analyze("zzz", now=1.0)["rule"] is not None


def test_match_type_is_honoured_for_managed_rules():
    e = fresh([one('<match type="pcre2">Fail(ed)? pass\\w+</match>', rid="100030", level="12")])
    assert e.analyze("Failed password", now=1.0)["rule"].id == "100030"


# ---------------------------------------------------------------- custom rules
def rule(**kw):
    d = {"name": "n", "severity": 9, "families": ["k8s.audit"], "match": {"all": [{"field": "data.resource", "op": "equals", "value": "secrets"}]}}
    d.update(kw)
    return d


def ev(i=0, family="k8s.audit", user="alice", **data):
    data.setdefault("resource", "secrets")
    return {"event_id": "event-%d" % i, "ts": "2026-11-26 10:00:%02d.000" % i, "family": family, "hostname": "h", "asset_id": "a", "user": user, "src_ip": "10.1.2.3", "severity": 0,
            "rule_groups": [], "message": "m", "data": json.dumps(data)}


@pytest.mark.parametrize("doc,needle", [
    (rule(severity=None), "severity"), (rule(severity=99), "severity"), (rule(families=[]), "families"), (rule(families=["firewall"]), "families"), (rule(match={}), "at least one condition"),
    (rule(match={"all": [{"field": "geo.country", "op": "equals", "value": "x"}]}), "not a field"), (rule(match={"all": [{"field": "user", "op": "sounds_like", "value": "x"}]}), "unknown operator"),
    (rule(match={"all": [{"field": "user", "op": "regex", "value": "(a+)+"}]}), "repeats"), (rule(match={"all": [{"field": "src_ip", "op": "cidr", "value": "nope"}]}), "networks"),
    (rule(response="isolate host"), "unknown key"), (rule(mitre=["T0000"]), "ATT&CK"), (rule(threshold={"count": 1, "window_s": 60}), "count")])
def test_custom_validation_errors(doc, needle):
    r = C.CustomRule(doc, json.load(open(os.environ["MITRE_MAP"])))
    assert r.errors and needle in " ".join(r.errors), r.errors


@pytest.mark.parametrize("op,value,field,expect", [
    ("equals", "ALICE", "user", True), ("not_equals", "bob", "user", True), ("contains", "lic", "user", True), ("starts_with", "al", "user", True), ("ends_with", "ce", "user", True),
    ("in", "bob, alice", "user", True), ("regex", "^a.*e$", "user", True), ("cidr", "10.0.0.0/8", "src_ip", True), ("not_cidr", "10.0.0.0/8", "src_ip", False), ("gte", "200", "data.code", True),
    ("lt", "200", "data.code", False), ("exists", None, "data.code", True), ("not_exists", None, "data.nothing", True), ("equals", "x", "data.nothing", False),
    ("not_equals", "x", "data.nothing", False), ("equals", "true", "data.flag", True), ("equals", "b", "data.items", True), ("not_equals", "b", "data.items", False)])
def test_custom_operators_and_missing_fields(op, value, field, expect):
    c = {"field": field, "op": op}
    if value is not None:
        c["value"] = value
    r = C.CustomRule(rule(match={"all": [c]}))
    assert not r.errors, r.errors
    e = ev(code=201, flag=True, items=["a", "b"])
    assert r.quick(dict(e)) is expect and r.explain(dict(e))["matched"] is expect


def test_exclusions_any_and_explanation():
    r = C.CustomRule(rule(match={"all": [{"field": "data.resource", "op": "equals", "value": "secrets"}], "any": [{"field": "user", "op": "equals", "value": "alice"}, {"field": "user", "op": "equals", "value": "bob"}]},
                          exclude=[[{"field": "user", "op": "equals", "value": "bob"}]]))
    assert r.quick(ev(user="alice")) and not r.quick(ev(user="bob")) and not r.quick(ev(user="carol"))
    why = r.explain(ev(user="bob"))
    assert why["excluded_by"] == 1 and [c["actual"] for c in why["conditions"] if c["clause"] == "exclude 1"] == ["bob"]
    assert not r.applies(ev(family="log"))


def test_threshold_groups_windows_and_restarts_after_firing():
    r = C.CustomRule(rule(threshold={"count": 3, "window_s": 60, "group_by": ["user"]}))
    t = C.Threshold()
    assert [t.hit(r, ev(i), 10.0 * i) for i in range(2)] == [None, None]
    assert t.hit(r, ev(9, user="bob"), 20.0) is None                                      # another group
    fired = t.hit(r, ev(2), 20.0)
    assert fired["group"] == {"user": "alice"} and fired["event_ids"] == ["event-0", "event-1", "event-2"]
    assert t.hit(r, ev(3), 21.0) is None                                                  # counting starts again
    assert t.hit(r, ev(4), 500.0) is None and t.hit(r, ev(5), 501.0) is None              # the old one left the window
    assert t.hit(r, ev(6, user=""), 502.0) is None                                        # no grouping value: never merged with others


# ---------------------------------------------------------------- preview (the same code as live evaluation)
def test_preview_reports_samples_noise_and_breadth_and_enables_nothing():
    events = [ev(i % 60) for i in range(30)] + [ev(31, resource="pods")]
    for n, e in enumerate(events):
        e["ts"] = "2026-11-26 %02d:%02d:00.000" % (n // 15, n % 15)
    out = rules_cli.preview({"kind": "custom", "content": json.dumps(rule()), "events": events})
    assert out["ok"] and out["matches"] == 30 and out["applicable"] == 31
    assert out["matched_samples"][0]["conditions"][0]["passed"] and not out["unmatched_samples"][0]["conditions"][0]["passed"]
    assert any(w.startswith("Broad") for w in out["warnings"]) and any(w.startswith("Noisy") for w in out["warnings"])
    assert not rules_cli.preview({"kind": "custom", "content": "{}", "events": events})["ok"]


def test_wazuh_preview_shows_what_the_draft_would_replace():
    out = rules_cli.preview({"kind": "wazuh", "content": one("<if_sid>5716</if_sid><srcip>203.0.113.0/24</srcip>", level="10"), "lines": [SSH % (1, "203.0.113.9"), SSH % (2, "10.0.0.1")]})
    assert out["ok"] and out["matches"] == 1 and out["replaced"] == 1 and out["unmatched_samples"][0]["conditions"]


def test_engine_subprocess_has_a_time_limit_and_no_secrets(monkeypatch, tmp_path):
    import rules_engine
    code, out = rules_engine.run(json.dumps({"op": "validate", "kind": "custom", "content": json.dumps(rule())}).encode())
    assert code == 200 and out["ok"]
    slow = tmp_path / "slow.py"
    slow.write_text("import time\ntime.sleep(30)\n")
    monkeypatch.setattr(rules_engine, "CLI", str(slow))
    monkeypatch.setattr(rules_engine, "TIMEOUT_S", 1)
    code, out = rules_engine.run(b"{}")
    assert code == 422 and out["code"] == "rule_timeout"
    leak = tmp_path / "env.py"
    leak.write_text("import os,json\nprint(json.dumps(sorted(os.environ)))\n")
    monkeypatch.setattr(rules_engine, "CLI", str(leak))
    monkeypatch.setattr(rules_engine, "TIMEOUT_S", 20)
    monkeypatch.setenv("AI_SERVICE_TOKEN", "t")
    monkeypatch.setenv("CH_AI_PASSWORD", "p")
    assert not {"AI_SERVICE_TOKEN", "CH_AI_PASSWORD"} & set(rules_engine.run(b"{}")[1])


# ---------------------------------------------------------------- loading into the processor
class FakeCH(object):
    def __init__(self, heads, contents, fail=None):
        self.heads, self.contents, self.fail = heads, contents, fail

    def query(self, sql, params=None, **kw):
        if self.fail:
            raise RuntimeError(self.fail)
        return self.heads if "active_version FROM" in sql else [c for c in self.contents if "%s@%s" % (c["rule_uid"], c["version"]) in params["k"]]


def head(uid, kind="custom", status="enabled", active=1, revision=2):
    return {"rule_uid": uid, "kind": kind, "status": status, "active_version": active, "revision": revision}


def body(uid, v, doc):
    return {"rule_uid": uid, "version": v, "content": doc if isinstance(doc, str) else json.dumps(doc)}


def test_only_activated_versions_run_and_errors_keep_the_previous_rules():
    s = rule_store.RuleStore(WazuhEngine(RULESET))
    ch = FakeCH([head("custom:aaaaaaaa", active=1), head("custom:bbbbbbbb", status="draft", active=0), head("custom:cccccccc", status="disabled")],
                [body("custom:aaaaaaaa", 1, rule(severity=7)), body("custom:aaaaaaaa", 2, rule(severity=12)), body("custom:bbbbbbbb", 1, rule())])
    assert s.load(ch) and [(u, v, r.severity) for u, v, r in s.custom] == [("custom:aaaaaaaa", 1, 7)]
    assert not s.load(ch)                                                                # nothing changed
    with pytest.raises(RuntimeError):
        s.load(FakeCH([], [], fail="Connection refused"))
    assert len(s.custom) == 1 and "previous rules are still running" in s.load_error
    s.load(FakeCH([], [], fail="Code: 60. UNKNOWN_TABLE siem.detection_rules"))
    assert s.custom == [] and "migration 026" in s.load_error


def test_correlation_rules_are_invisible_to_the_processor():
    """kind=correlation rows (left by the removed correlator, docs/correlation-removal.md) share siem.detection_rules: the pipeline must not load, compile or report them, nor fetch their content"""
    asked = []

    class Spy(FakeCH):
        def query(self, sql, params=None, **kw):
            if params and "k" in params:
                asked.extend(params["k"])
            return FakeCH.query(self, sql, params, **kw)
    s = rule_store.RuleStore(WazuhEngine(RULESET))
    s.load(Spy([head("custom:aaaaaaaa"), head("correlation:cccccccc", "correlation")], [body("custom:aaaaaaaa", 1, rule()), body("correlation:cccccccc", 1, "{not wazuh xml")]))
    assert [u for u, _, _ in s.custom] == ["custom:aaaaaaaa"]
    assert "correlation:cccccccc" not in s.loaded and asked == ["custom:aaaaaaaa@1"]


def test_a_broken_managed_rule_is_reported_and_the_others_still_load():
    s = rule_store.RuleStore(WazuhEngine(RULESET))
    s.load(FakeCH([head("custom:aaaaaaaa"), head("custom:bbbbbbbb"), head("wazuh:100001", "wazuh"), head("wazuh:100002", "wazuh"), head("builtin:5716", "vendored", "disabled", 0)],
                  [body("custom:aaaaaaaa", 1, rule()), body("custom:bbbbbbbb", 1, "{}"), body("wazuh:100001", 1, one("<list>x</list>")),
                   body("wazuh:100002", 1, one("<if_sid>5716</if_sid>", rid="100002"))]))
    assert [u for u, _, _ in s.custom] == ["custom:aaaaaaaa"] and not s.loaded["custom:bbbbbbbb"]["ok"] and "CDB" in s.loaded["wazuh:100001"]["error"]
    assert "100002" in s.engine.rules and "5716" not in s.engine.rules and s.disabled_builtin == ["5716"]
    assert not s.loaded["wazuh:100002"]["ok"] and "5716" in s.loaded["wazuh:100002"]["error"]       # its parent is switched off: said, not hidden
    assert json.loads(s.report("p", "t")["report"])["disabled_builtin"] == ["5716"]


@pytest.fixture
def own_modules():
    """imports of "app" / "main" made here are forgotten again, whatever other test files cached under those names"""
    saved = {n: sys.modules.pop(n) for n in ("app", "main") if n in sys.modules}
    path = list(sys.path)
    yield
    for n in ("app", "main"):
        sys.modules.pop(n, None)
    sys.modules.update(saved)
    sys.path[:] = path


@pytest.fixture
def processor(monkeypatch, own_modules):
    k = types.ModuleType("siemcommon.kafkautil")
    k.dumps, k.make_consumer, k.make_producer, k.wait_for_kafka = json.dumps, None, None, None
    monkeypatch.setitem(sys.modules, "siemcommon.kafkautil", k)
    monkeypatch.setenv("CH_PROCESSOR_PASSWORD", "unused-password")
    monkeypatch.setenv("WAZUH_RULESET_DIR", RULESET)
    monkeypatch.setenv("SCHEMA_DIR", os.path.join(BACKEND, "schemas"))
    sys.path.insert(0, os.path.join(BACKEND, "services/processor"))
    from siemcommon import schema
    monkeypatch.setattr(schema, "SCHEMA_DIR", os.path.join(BACKEND, "schemas"))      # read at import time: another test file may have imported it first
    monkeypatch.setattr(schema, "_validator", None)
    import main
    return main


def test_custom_alerts_go_through_the_pipeline_with_evidence_and_suppressions(processor):
    p = processor.Processor()
    p.rules.apply([head("custom:aaaaaaaa")], [body("custom:aaaaaaaa", 1, rule(recommendation="ask the owner", threshold={"count": 2, "window_s": 60, "group_by": ["user"]}))])
    from siemcommon import schema

    def send(i):
        e = {"schema_version": "1.0", "event_id": "event-k8s-%d" % i, "family": "k8s.audit", "timestamp": "2026-11-26T10:00:%02dZ" % i, "agent": {"id": "a", "version": "1"},
             "asset": {"id": "c", "hostname": "c"}, "provenance": {"collector": "t"}, "payload": {"cluster": "c", "verb": "get", "user": "alice", "resource": "secrets", "response_code": 200}}
        ok, err = schema.validate(e)
        assert not err, err
        return p.handle(ok, schema.utcnow())
    first, second = send(1), send(2)
    mine = lambda out: [r for _, t, r in out if t == "alerts" and r["source"] == "custom-rule"]
    assert not mine(first) and len(mine(second)) == 1
    alert = mine(second)[0]
    ctx = json.loads(alert["context"])
    assert alert["rule_id"] == "sx-usr-aaaaaaaa" and alert["event_ids"] == ["event-k8s-2", "event-k8s-1"] and ctx["matched"][0]["field"] == "data.resource" and ctx["recommendation"] == "ask the owner"
    events = [r for _, t, r in second if t == "events"]
    assert events and ("custom_rule" in events[0]["rule_groups"] or "custom:sx-usr-aaaaaaaa" in events[0]["rule_groups"])
    p.suppress.replace([{"suppression_id": "sup-1", "rule_id": "sx-usr-aaaaaaaa", "exp": 4e9}])
    send(3)
    assert not mine(send(4))                                                             # an ordinary suppression covers a custom rule


def test_an_oversized_alert_context_stays_valid_json(processor):
    big = {"matched": [{"conditions": [{"value": "v" * 200, "pattern": "p" * 200, "found": "f" * 200}] * 12}] * 6, "fields": {"a": "b" * 5000}}
    assert len(json.dumps(processor.fit_context(big))) <= 7900


# ---------------------------------------------------------------- the model's reply is checked, never trusted
FACTS = json.dumps({"evidence": [{"ref": "E1", "text": "Required: data.resource is secrets."}], "mitre_candidates": {"T1552.007": "Container API"}})


def test_model_statements_need_evidence_and_may_not_claim_attacks_or_change_severity():
    reply = {"summary": "It looks for reads of secrets.", "points": [{"text": "It requires the resource to be secrets.", "refs": ["E1"]}, {"text": "No citation.", "refs": []},
             {"text": "The host has been compromised.", "refs": ["E1"]}, {"text": "The severity should be critical.", "refs": ["E1"]}, {"text": "Traffic from 8.8.8.8 is also seen.", "refs": ["E1"]}],
             "false_positives": [], "gaps": [], "performance": [], "mitre": [{"id": "T1059", "because": "x", "refs": ["E1"]}, {"id": "T1552.007", "because": "the rule carries it", "refs": ["E1"]}]}
    out = rules_llm.for_task("explain", {}).validate(json.dumps(reply), {"E1"}, FACTS)
    assert out["ok"] and [p["text"] for p in out["value"]["points"]] == ["It requires the resource to be secrets."] and [m["id"] for m in out["value"]["mitre"]] == ["T1552.007"] and len(out["dropped"]) == 5
    assert not rules_llm.for_task("explain", {}).validate("not json", {"E1"}, FACTS)["ok"]


def test_model_drafts_cannot_invent_fields_values_severity_or_log_text():
    evidence = {"request": "detect reads of secrets", "samples": [{"data.resource": "secrets", "data.verb": "get"}], "allowed_fields": ["data.resource", "data.verb", "user"], "allowed_families": ["k8s.audit"]}
    reply = {"name": "x", "description": "y", "families": ["k8s.audit"], "severity": 15, "mitre": ["T1110"], "threshold_count": 0, "threshold_window_s": 0, "group_by": [], "rationale": "z",
             "conditions": [{"field": "data.resource", "op": "equals", "value": "secrets"}, {"field": "geo", "op": "equals", "value": "secrets"}, {"field": "user", "op": "equals", "value": "mallory"}]}
    out = rules_llm.for_task("draft_custom", evidence).validate(json.dumps(reply), set(), json.dumps(evidence))
    doc = json.loads(out["value"]["content"])
    assert doc["match"]["all"] == [{"field": "data.resource", "op": "equals", "value": "secrets"}] and "severity" not in doc and "mitre" not in doc and len(out["dropped"]) == 2
    assert not rules_cli.validate({"kind": "custom", "content": out["value"]["content"]})["ok"]                      # a person must choose the severity
    ev2 = {"request": "ssh failures", "samples": [{"raw": SSH % (1, "10.0.0.1")}], "allowed_parents": ["5716"], "allowed_decoders": ["sshd"], "suggested_id": 100005}
    out = rules_llm.for_task("draft_wazuh", ev2).validate(json.dumps({"description": "d", "parent_sid": "5716", "decoded_as": "", "match": ["Failed password", "invented text"], "rationale": ""}), set(), json.dumps(ev2))
    assert "<match>Failed password</match>" in out["value"]["content"] and "invented" not in out["value"]["content"] and 'level=""' in out["value"]["content"]
    assert not rules_cli.validate({"kind": "wazuh", "content": out["value"]["content"]})["ok"]


@pytest.mark.parametrize("health,kind", [({"reachable": False, "model": {"present": False}, "error": "refused"}, "offline"), ({"reachable": True, "model": {"present": False}, "models": []}, "model_missing")])
def test_ollama_unavailable_or_model_missing_is_named_and_validation_still_works(health, kind, monkeypatch, own_modules):
    fastapi = pytest.importorskip("fastapi.testclient")
    monkeypatch.setenv("AI_SERVICE_TOKEN", "tok")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:3b")
    sys.path.insert(0, os.path.join(BACKEND, "services/ai"))
    import app as gateway
    monkeypatch.setattr(gateway, "_shared_client", lambda: types.SimpleNamespace(cfg=types.SimpleNamespace(model="qwen2.5:3b", enabled=True, base_url="u", max_response_chars=9000), health=lambda: health))
    c = fastapi.TestClient(gateway.app)
    h = {"X-Service-Token": "tok"}
    r = c.post("/v1/rules/ai", headers=h, json={"task": "explain", "evidence": FACTS, "refs": ["E1"]})
    assert r.json()["kind"] == kind and r.status_code == 502
    r = c.post("/v1/rules/engine", headers=h, content=json.dumps({"op": "validate", "kind": "custom", "content": json.dumps(rule())}))
    assert r.status_code == 200 and r.json()["ok"]
    assert c.post("/v1/rules/engine", content="{}").status_code == 401
