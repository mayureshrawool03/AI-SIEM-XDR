"""Loads the managed rules (migration 026) into the running processor and evaluates the custom ones. Safety properties (backend/tests/test_detection_rules.py):
  * with no managed rows, or without the table, detection is exactly the built-in behaviour;
  * a database error keeps the PREVIOUS rules (an outage must not silently switch detections on or off);
  * only a rule whose head row is `enabled` runs, and it runs its `active_version`, never a newer unactivated edit;
  * a rule that fails to compile is left out and REPORTED; it never stops the others or the pipeline;
  * this module reads rules and filters events in memory. It writes nothing and runs no response action."""
import json
import time

import custom_rules as C
import wazuh_rules as W
from suppress import MISSING

HEADS = ("SELECT rule_uid, kind, revision, status, active_version FROM siem.detection_rules ORDER BY revision DESC, ts DESC, change_id DESC LIMIT 1 BY rule_uid")
CONTENT = ("SELECT rule_uid, version, content FROM siem.detection_rules WHERE concat(rule_uid, '@', toString(version)) IN {k:Array(String)} AND content != '' "
           "ORDER BY revision DESC, ts DESC, change_id DESC LIMIT 1 BY rule_uid, version")


class RuleStore(object):
    def __init__(self, engine, log=None, mitre_map=None):
        self.engine, self.log, self.mitre = engine, log, mitre_map or {}
        self.custom = []              # [(uid, version, CustomRule)]
        self.state = {}               # (uid, version) -> Threshold
        self.loaded = {}              # uid -> {v, ok, error}
        self.disabled_builtin = []
        self.signature = None
        self.load_error = ""
        self.loaded_at = 0.0
        self.matches, self.errors = {}, {}

    def load(self, ch):
        try:
            heads = ch.query(HEADS)
            want = ["%s@%s" % (h["rule_uid"], h["active_version"]) for h in heads if h["status"] == "enabled" and int(h["active_version"]) > 0 and h["kind"] != "correlation"]
            sig = json.dumps(sorted((h["rule_uid"], int(h["revision"]), h["status"], int(h["active_version"])) for h in heads))
            if sig == self.signature:
                self.load_error, self.loaded_at = "", time.time()
                return False
            rows = ch.query(CONTENT, {"k": want}) if want else []
        except Exception as e:
            if MISSING.search(str(e)):
                self.load_error = "managed rules are not set up (apply migration 026 and its grants); built-in detection is unaffected"
                if self.signature is not None:
                    self.apply([], [])
                    self.signature = None
                return False
            self.load_error = "could not read the rules; the previous rules are still running: %s" % str(e)[:150]
            raise
        self.apply(heads, rows)
        self.signature, self.load_error, self.loaded_at = sig, "", time.time()
        return True

    def apply(self, heads, contents):
        """heads: newest row per rule; contents: the content of each enabled rule's active version"""
        text = {(r["rule_uid"], int(r["version"])): r["content"] for r in contents}
        managed, custom, loaded, disabled = [], [], {}, []
        for h in heads:
            uid, v = h["rule_uid"], int(h["active_version"])
            if h["kind"] == "vendored":
                if h["status"] == "disabled":
                    disabled.append(uid.split(":", 1)[1])
                continue
            if h["status"] != "enabled" or v <= 0:
                continue
            if h["kind"] == "correlation":          # rows left by the removed correlator (docs/correlation-removal.md): stored, but nothing runs them; never load them here
                continue
            body = text.get((uid, v))
            try:
                if body is None:
                    raise W.RuleError("the content of version %d was not found" % v)
                if h["kind"] == "custom":
                    rule = C.CustomRule(body, self.mitre or None)
                    if rule.errors:
                        raise W.RuleError("; ".join(rule.errors)[:300])
                    custom.append((uid, v, rule))
                    loaded[uid] = {"v": v, "ok": True, "error": ""}
                else:
                    a = W.analyze_document(body, self.mitre or None)
                    bad = a["errors"] + [i["message"] for r in a["rules"] for i in r["issues"] if i["kind"] in ("invalid", "unsupported")]
                    if bad:
                        raise W.RuleError("; ".join(bad)[:300])
                    managed.append(W.compile_rule(self.engine, body, v))
                    loaded[uid] = {"v": v, "ok": self.engine.rules_enabled, "error": "" if self.engine.rules_enabled else "Wazuh rules are switched off (WAZUH_RULES_ENABLED=false)"}
            except Exception as e:
                loaded[uid] = {"v": v, "ok": False, "error": str(e)[:300]}
                if self.log:
                    self.log.warning("managed rule %s version %d not loaded: %s", uid, v, str(e)[:200])
        self.engine.apply_overlay(managed, disabled)
        # a rule whose parent is not active is loaded but can never match: say so instead of looking healthy
        if self.engine.rules_enabled and managed:
            world = W.engine_world(self.engine)
            cands = [dict(world[r.id], id=r.id) for r in managed if r.id in world]
            others = {k: x for k, x in world.items() if k not in {r.id for r in managed}}
            for rid, probs in W.graph_problems(cands, others).items():
                loaded["wazuh:" + rid] = {"v": loaded.get("wazuh:" + rid, {}).get("v", 0), "ok": False, "error": "; ".join(probs)[:300]}
        keep = {(u, v) for u, v, _ in custom}
        self.state = {k: s for k, s in self.state.items() if k in keep}      # a new version starts counting again
        self.custom, self.loaded, self.disabled_builtin = custom, loaded, sorted(disabled)
        if self.log:
            self.log.info("managed rules: %d custom and %d Wazuh active, %d built-in rules switched off", len(custom), len(managed), len(disabled))

    def evaluate(self, events, ts):
        """events: the normalised event rows one input produced. -> [(uid, version, rule, event, evidence)] for every rule that fires. Every rule sees the events as the built-in
        detections left them: one custom rule's result is never input to another."""
        hits = []
        for ev in events:
            view = dict(ev)
            for uid, version, rule in self.custom:
                if not rule.applies(view):
                    continue
                try:
                    if not rule.quick(view):
                        continue
                    thr = None
                    if rule.threshold:
                        thr = self.state.setdefault((uid, version), C.Threshold()).hit(rule, view, ts)
                        if thr is None:
                            continue
                    matched = [x for x in rule.explain(view)["conditions"] if x["passed"] and not x["clause"].startswith("exclude")]
                    self.matches[uid] = self.matches.get(uid, 0) + 1
                    hits.append((uid, version, rule, ev, {"matched": matched, "threshold": thr}))
                except Exception as e:                  # one broken rule must never drop the event or the other detections
                    self.errors[uid] = str(e)[:200]
        return hits

    def report(self, instance, ts):
        """the row the processor sends to siem.rule_engine_status, so the console can show what is REALLY running"""
        return {"instance": instance, "ts": ts, "report": json.dumps({
            "rules": self.loaded, "disabled_builtin": self.disabled_builtin, "wazuh_rules_on": bool(self.engine.rules_enabled), "load_error": self.load_error,
            "matches": self.matches, "errors": self.errors})}
