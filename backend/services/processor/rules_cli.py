"""Validate, describe and preview detection rules (docs/detection-rules.md). Reads one JSON request on stdin, writes one JSON answer on stdout.

The ai service runs this file as a SHORT-LIVED SUBPROCESS with a time limit, so a heavy or hostile rule can only ever cost that one process. It uses the processor's own engine and
custom-rule code, so a preview decides exactly as live detection does. No database, no network, no model; nothing it does enables, stores or runs anything."""
import json
import os
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from siemcommon.redact import _PATTERNS
except ImportError:                                                  # running from the source tree
    sys.path.append(os.path.join(HERE, "..", "common"))
    from siemcommon.redact import _PATTERNS

import custom_rules as C          # noqa: E402
import wazuh_rules as W           # noqa: E402
from wazuh_engine import WazuhEngine, UNSUPPORTED_RULE_TAGS, _load_xml          # noqa: E402

MAX_EVENTS, SAMPLES = 5000, 15
RULESET = os.environ.get("WAZUH_RULESET_DIR") or next((p for p in ("/srv/ruleset/wazuh-4.14", os.path.join(HERE, "..", "..", "ruleset", "wazuh-4.14")) if os.path.isdir(p)), "/srv/ruleset/wazuh-4.14")
ALERT_MIN_LEVEL = int(os.environ.get("ALERT_MIN_LEVEL", "3") or 3)
SECRET_BLOCK = ("private_key", "aws_key", "jwt", "bearer", "url_creds")


def mitre_map():
    for p in (os.environ.get("MITRE_MAP", ""), "/srv/ruleset/mitre_map.json", os.path.join(HERE, "..", "..", "ruleset", "mitre_map.json")):
        if p and os.path.isfile(p):
            with open(p) as f:
                return json.load(f)
    return {}


def secrets_in(text):
    """-> (blocking messages, warnings). A rule is exported and shown to many people, and may be sent to the local model: it must not carry a credential."""
    block, warn = [], []
    for name, rx in _PATTERNS:
        if rx.search(text or ""):
            if name in SECRET_BLOCK:
                block.append("the rule contains what looks like a credential (%s). Remove it: rules are exported and shared." % name.replace("_", " "))
            elif name in ("kv_secret", "cli_secret"):
                warn.append("a pattern looks like name=value of a secret: make sure it holds no real password or token")
    return block, warn


def engine_with(active, disabled, mm, errors=None):
    """the built-in ruleset plus the currently active managed Wazuh rules"""
    eng = WazuhEngine(RULESET)
    managed = []
    for a in active or []:
        try:
            managed.append(W.compile_rule(eng, a["content"], a.get("version", 0)))
        except W.RuleError as e:
            if errors is not None:
                errors.append("active rule %s could not be loaded: %s" % (a.get("uid", "?"), e))
    eng.apply_overlay(managed, disabled or [])
    return eng


def wazuh_facts(a):
    out = ["Rule %s, level %d: %s" % (a["id"], a["level"], a["description"])]
    for k, words in (("if_sid", "It is only tried on lines that already matched rule"), ("if_group", "It is only tried on lines that already matched a rule in group"),
                     ("if_matched_sid", "It counts earlier matches of rule"), ("if_matched_group", "It counts earlier matches of rules in group")):
        if a["refs"][k]:
            out.append("%s %s." % (words, ", ".join(a["refs"][k])))
    try:
        _, _, el = W.split_document(a["xml"])[0][0]
        for ch in el:
            if ch.tag in W.CONDITIONS:
                label = "decoded field %s" % ch.get("name") if ch.tag == "field" else ("the log text" if ch.tag in ("match", "regex") else ch.tag.replace("_", " "))
                out.append("Condition: %s %s %s." % (label, "must NOT match" if ch.get("negate") == "yes" else "must match", json.dumps((ch.text or "")[:200])))
    except (W.RuleError, IndexError):
        pass
    if a["refs"]["if_matched_sid"] or a["refs"]["if_matched_group"]:
        out.append("It needs frequency %d within %d seconds%s." % (a["frequency"], a["timeframe"] or 60, ", with the same " + ", ".join(x.replace("same_", "") for x in a["same"]) if a["same"] else ""))
    if a["noalert"] or a["level"] == 0:
        out.append("It does not raise an alert by itself.")
    elif a["level"] < ALERT_MIN_LEVEL:
        out.append("Level %d is below the alert threshold %d: it tags events but raises no alert." % (a["level"], ALERT_MIN_LEVEL))
    else:
        out.append("A match raises an alert at level %d. No response action is run." % a["level"])
    return out


# ------------------------------------------------------------------ validate
def validate(req):
    mm = mitre_map()
    content, kind, activate = req.get("content") or "", req.get("kind"), req.get("mode") == "activate"
    if kind == "custom_batch":
        return {"kind": kind, "results": [validate({"kind": "custom", "content": c}) for c in (req.get("items") or [])[:W.MAX_RULES]]}
    block, secret_warn = secrets_in(content)
    if kind == "custom":
        r = C.CustomRule(content, mm or None)
        errors = block + r.errors
        out = {"kind": "custom", "ok": not errors, "status": "invalid" if errors else "supported", "errors": errors, "warnings": secret_warn + r.warnings}
        if not errors:
            out.update(document=json.dumps(r.document(), indent=2), name=r.name, level=r.severity, groups=r.groups, mitre=r.mitre, facts=r.facts(), families=r.families)
        return out
    doc = W.analyze_document(content, mm or None)
    load_errors = []
    eng = engine_with(req.get("active"), req.get("disabled"), mm, load_errors)
    ids = {r["id"] for r in doc["rules"]}
    for r in doc["rules"]:
        builtin = r["id"] in eng.base_rules
        r["overrides_builtin"] = builtin and r["overwrite"]
        if builtin and not r["overwrite"]:
            r["issues"].append(W.issue("invalid", "a built-in rule already has id %s. Use another id (100000 and up is the Wazuh convention for local rules), or add overwrite=\"yes\" to replace the built-in one" % r["id"]))
        if r["overwrite"] and not builtin:
            r["issues"].append(W.issue("note", "overwrite=\"yes\" but no built-in rule has this id"))
        if builtin and r["overwrite"]:
            r["issues"].append(W.issue("note", "while enabled, this replaces built-in rule %s; disabling it brings the built-in rule back" % r["id"]))
        for m in block:
            r["issues"].append(W.issue("invalid", m))
        for m in secret_warn:
            r["issues"].append(W.issue("note", m))
        r["status"] = W.status_of(r["issues"])
    cands = [r for r in doc["rules"] if r["status"] in ("supported", "partial")]
    world = W.engine_world(eng, without=ids)
    if not eng.rules_enabled:
        world = {}
    problems = W.graph_problems(cands, world)
    for r in doc["rules"]:
        r["ref_problems"] = problems.get(r["id"], []) if r in cands else []
        if activate and r["ref_problems"]:
            r["issues"] += [W.issue("invalid", p) for p in r["ref_problems"]]
            r["status"] = "invalid"
        if not any(i["kind"] == "invalid" for i in r["issues"]):
            r["facts"] = wazuh_facts(r)
    ok = bool(doc["rules"]) and not doc["errors"] and not block and all(r["status"] in ("supported", "partial") and not (activate and r["ref_problems"]) for r in doc["rules"])
    return {"kind": "wazuh", "ok": ok, "errors": block + doc["errors"] + load_errors, "rules": doc["rules"]}


# ------------------------------------------------------------------ the built-in ruleset, and what this system's events offer
def catalog(_req):
    mm = mitre_map()
    eng = WazuhEngine(RULESET)
    allvars = dict(eng.vars)
    out = {}
    for fn in sorted(os.listdir(os.path.join(RULESET, "rules")) if os.path.isdir(os.path.join(RULESET, "rules")) else []):
        if not fn.endswith(".xml"):
            continue
        try:
            root = _load_xml(os.path.join(RULESET, "rules", fn))
        except Exception as e:
            continue
        for grp in root.iter("group"):
            names = [g for g in (grp.get("name") or "").split(",") if g]
            for el in grp.findall("rule"):
                a = W.analyze_rule(names, allvars, el, mm or None)
                loaded = a["id"] in eng.base_rules
                issues = [i for i in a["issues"] if i["kind"] != "note"]
                if any(c.tag == "match" and c.get("type") == "pcre2" for c in el):
                    issues.append(W.issue("partial", "match type=\"pcre2\" in this built-in rule is read as a plain pattern"))
                if not loaded:
                    status = "unsupported"
                    skipped = sorted({c.tag for c in el if c.tag in UNSUPPORTED_RULE_TAGS})
                    issues.insert(0, W.issue("unsupported", "NOT LOADED by this engine%s: this detection is not running" % (" (uses %s)" % ", ".join(skipped) if skipped else "")))
                else:
                    status = "partial" if issues else "supported"
                    issues = [W.issue("partial", i["message"]) for i in issues]
                out[a["id"]] = {"status": status, "loaded": loaded, "issues": issues[:12], "xml": a["xml"], "refs": a["refs"], "groups": a["groups"], "facts": wazuh_facts(a)}
    return {"vendored": out, "loaded": len(eng.base_rules), "ruleset_present": bool(out),
            "fields": {"families": list(C.FAMILIES), "common": [{"name": k, "type": t, "help": d} for k, (t, d) in C.COMMON_FIELDS.items()], "data": C.DATA_FIELDS,
                       "ops": [{"op": k, "label": v} for k, v in C.OPS.items()], "format": C.FORMAT}}


# ------------------------------------------------------------------ preview
def _ts(row):
    try:
        return datetime.strptime(str(row.get("ts", ""))[:23], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        try:
            return datetime.strptime(str(row.get("ts", ""))[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return 0.0


def _brief(row):
    return {k: str(row.get(k, ""))[:300] for k in ("event_id", "ts", "hostname", "family", "message", "user", "src_ip", "rule_id")}


def _warnings(res, rule_facts=()):
    w = []
    n, app = res["matches"], res["applicable"]
    if not app:
        w.append("No stored event of the kind this rule reads was in the window: the preview shows nothing about how it will behave.")
    elif not n:
        w.append("Nothing matched. That can mean the activity did not happen, or that a condition never holds: check the non-matching samples.")
    if app >= 20 and n / app > 0.2:
        w.append("Broad: it matches %d%% of the events of its kind in this window." % round(100 * n / app))
    if res["alerts_per_day"] is not None and res["alerts_per_day"] > 50:
        w.append("Noisy: about %d alerts a day at the rate seen in this window." % round(res["alerts_per_day"]))
    if res["per_event_us"] is not None and res["per_event_us"] > 300 and app >= 20:
        w.append("Expensive: about %d microseconds per event. Add an exact condition, or simplify the regular expression." % round(res["per_event_us"]))
    return w


def _finish(res, events, started, spent):
    stamps = [t for t in (_ts(e) for e in events) if t]
    span = (max(stamps) - min(stamps)) / 3600.0 if len(stamps) > 1 else 0.0
    res["span_hours"] = round(span, 1)
    res["alerts_per_day"] = round(res["alerts"] * 24.0 / span, 1) if span >= 1 else None        # under an hour of data, a daily rate would be invented
    res["per_event_us"] = round(1e6 * spent / res["applicable"], 1) if res["applicable"] else None
    res["duration_ms"] = int(1000 * (time.time() - started))
    res["warnings"] = res.get("warnings", []) + _warnings(res)
    return res


def preview(req):
    started = time.time()
    events = sorted((req.get("events") or [])[:MAX_EVENTS], key=_ts)
    check = validate(dict(req, mode="draft"))
    mm = mitre_map()
    if req.get("kind") == "custom":
        if not check["ok"]:
            return {"ok": False, "validation": check}
        rule, thr = C.CustomRule(req["content"], mm or None), C.Threshold()
        res = {"ok": True, "validation": check, "evaluated": len(events), "applicable": 0, "matches": 0, "alerts": 0, "excluded": 0, "ungrouped": 0}
        hits, misses, hosts, groups, spent = [], [], {}, {}, 0.0
        for ev in events:
            if not rule.applies(ev):
                continue
            res["applicable"] += 1
            t0 = time.perf_counter()
            ok = rule.quick(ev)
            spent += time.perf_counter() - t0
            why = rule.explain(ev)
            if why["excluded_by"]:
                res["excluded"] += 1
            if not ok:
                score = sum(1 for c in why["conditions"] if c["passed"] and not c["clause"].startswith("exclude"))
                misses.append((1 if why["excluded_by"] else 0, score, len(misses), {"event": _brief(ev), "excluded_by": why["excluded_by"], "conditions": why["conditions"]}))
                continue
            res["matches"] += 1
            hosts[ev.get("hostname", "")] = hosts.get(ev.get("hostname", ""), 0) + 1
            fired = None
            if rule.threshold:
                if any(not C.values_of(ev, f) for f in rule.threshold["group_by"]):
                    res["ungrouped"] += 1
                else:
                    fired = thr.hit(rule, ev, _ts(ev))
                    key = ", ".join("%s=%s" % (f, C.values_of(ev, f)[0]) for f in rule.threshold["group_by"]) or "(all events)"
                    groups[key] = groups.get(key, 0) + 1
            alerting = (fired is not None if rule.threshold else True) and rule.severity >= 1
            res["alerts"] += 1 if alerting else 0
            hits.append({"event": _brief(ev), "conditions": why["conditions"], "alert": alerting, "threshold": fired})
        res["matched_samples"] = ([h for h in hits if h["alert"]] + [h for h in hits if not h["alert"]])[:SAMPLES]
        res["unmatched_samples"] = [m[3] for m in sorted(misses, key=lambda m: (-m[0], -m[1], m[2]))[:SAMPLES]]
        res["hosts"] = sorted(hosts.items(), key=lambda x: -x[1])[:10]
        res["groups"] = sorted(groups.items(), key=lambda x: -x[1])[:10]
        if res["ungrouped"]:
            res["warnings"] = ["%d matching events lack a grouping field and are not counted toward the threshold." % res["ungrouped"]]
        res["caveats"] = ["Events are the stored form (secrets redacted, long data cut), which is also what live custom rules read.",
                          "The threshold starts empty at the beginning of the window.", "Suppressions are not applied in a preview."]
        return _finish(res, events, started, spent)

    cands = [r for r in check.get("rules", []) if r["status"] in ("supported", "partial")]
    if check.get("errors") or not cands or len(cands) != len(check["rules"]):
        return {"ok": False, "validation": check}
    ids = [r["id"] for r in cands]
    before = engine_with(req.get("active"), req.get("disabled"), mm)
    after = engine_with(req.get("active"), req.get("disabled"), mm)
    drafts = [W.compile_rule(after, r["xml"]) for r in cands]
    managed = [x for x in after.rules.values() if x.managed and x.id not in ids]
    after.apply_overlay(managed + drafts, req.get("disabled") or [])
    lines = [{"event_id": "pasted-%d" % (i + 1), "ts": "", "family": "log", "hostname": "(pasted line)", "raw": str(l)[:16000], "location": str(req.get("location") or "")[:300], "message": str(l)[:300]}
             for i, l in enumerate((req.get("lines") or [])[:200]) if str(l).strip()]
    rows = lines if lines else [e for e in events if e.get("family") == "log" and e.get("raw")]
    res = {"ok": True, "validation": check, "evaluated": len(rows) if lines else len(events), "applicable": len(rows), "matches": 0, "alerts": 0,
           "own_conditions_only": 0, "replaced": 0, "per_rule": {i: 0 for i in ids}, "input": "pasted lines" if lines else "stored log events"}
    hits, misses, replaced, hosts, spent, now = [], [], [], {}, 0.0, time.time()
    for n, ev in enumerate(rows):
        when = _ts(ev) or now + n
        base = before.analyze(ev["raw"], ev.get("location", ""), now=when, event_id=ev.get("event_id", ""))
        t0 = time.perf_counter()
        got = after.analyze(ev["raw"], ev.get("location", ""), now=when, event_id=ev.get("event_id", ""))
        spent += time.perf_counter() - t0
        won = got["rule"].id if got["rule"] is not None else ""
        was = base["rule"].id if base["rule"] is not None else ""
        decoded = {"decoder": got["decoder"], "fields": {k: str(v)[:120] for k, v in list(got["fields"].items())[:15]}}
        if was and was != won and base["rule"].level >= ALERT_MIN_LEVEL and not base["rule"].noalert:
            res["replaced"] += 1
            if len(replaced) < SAMPLES:
                replaced.append({"event": _brief(ev), "was": was, "was_level": base["rule"].level, "now": won, "now_level": got["rule"].level if got["rule"] is not None else None})
        if won in ids:
            res["matches"] += 1
            res["per_rule"][won] += 1
            hosts[ev.get("hostname", "")] = hosts.get(ev.get("hostname", ""), 0) + 1
            alerting = got["rule"].level >= ALERT_MIN_LEVEL and not got["rule"].noalert
            res["alerts"] += 1 if alerting else 0
            if len(hits) < SAMPLES:
                hits.append({"event": _brief(ev), "alert": alerting, "decoded": decoded, "chain": after.explain_chain(got), "was": was})
            continue
        conds = [(d.id, after.explain_rule(d, got["ctx"])) for d in drafts]
        rid, rows_c = max(conds, key=lambda x: sum(1 for c in x[1] if c["passed"]))
        score = sum(1 for c in rows_c if c["passed"])
        all_own = bool(rows_c) and score == len(rows_c)
        res["own_conditions_only"] += 1 if all_own else 0
        reason = ""
        if all_own:
            reason = "Its own conditions hold, but it did not become the result: its parent did not match this line, the correlation count was not reached, or another rule was chosen (winner: %s)." % (won or "none")
        misses.append((1 if all_own else 0, score, n, {"event": _brief(ev), "rule_id": rid, "conditions": rows_c, "decoded": decoded, "winner": won, "reason": reason}))
    res["matched_samples"] = hits
    res["unmatched_samples"] = [m[3] for m in sorted(misses, key=lambda m: (-m[0], -m[1], m[2]))[:SAMPLES]]
    res["replaced_samples"], res["hosts"] = replaced, sorted(hosts.items(), key=lambda x: -x[1])[:10]
    if res["replaced"]:
        res["warnings"] = ["Changes existing detection: on %d lines, an alert that is raised today would be replaced or silenced by this draft." % res["replaced"]]
    res["caveats"] = ["Stored log lines have secrets redacted, so a pattern that depends on a redacted value cannot match here.",
                      "Correlation counts start empty at the beginning of the window.",
                      "On a line that a platform (native Windows / macOS) detection also matches, the platform detection takes precedence over any Wazuh rule.", "Suppressions are not applied in a preview."]
    return _finish(res, [] if lines else rows, started, spent)


OPS = {"validate": validate, "catalog": catalog, "preview": preview}


def main():
    try:
        req = json.loads(sys.stdin.read())
        out = OPS[req["op"]](req)
    except KeyError:
        out = {"error": "unknown or incomplete request"}
    except Exception as e:
        out = {"error": "the rule engine could not process the request: %s" % str(e)[:200]}
    sys.stdout.write(json.dumps(out))


if __name__ == "__main__":
    main()
