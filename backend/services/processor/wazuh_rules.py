"""Compatibility analysis of Wazuh XML rules (docs/detection-rules.md).

wazuh_engine.py evaluates a SUBSET of Wazuh and, for the vendored files, passes over tags it does not know. For a rule a person imports or writes, that must never happen: every tag and
attribute is classified here, and anything not on a list is "unsupported". Status, worst first:
  invalid       the XML or a required value is wrong: it cannot be saved
  unsupported   it uses Wazuh behaviour this engine does not have: it can be kept as a draft, never enabled
  partial       it runs, but differs from Wazuh in the ways listed: enabling it needs an explicit acknowledgement
  supported     every part of it is evaluated
Pure: no database, no network."""
import re
import time
import xml.etree.ElementTree as ET

from wazuh_engine import UNSUPPORTED_RULE_TAGS, WazuhEngine, _clean, os_match, os_regex, rx_source

MAX_XML_BYTES = 512 * 1024
MAX_RULES = 500
MAX_PATTERN = 1000
ID_RE = re.compile(r"^[1-9][0-9]{0,5}$")
VAR_REF = re.compile(r"\$([A-Z_][A-Z0-9_]*)")
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
# a quantified group that itself contains an unbounded quantifier, e.g. (a+)+ or (\w+\s?)*: can take exponential time on a crafted log line
NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*(?<!\\)[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})")

STRING_CHECKS = ("user", "id", "status", "action", "url", "program_name", "hostname", "location", "protocol", "srcport", "dstport", "system_name", "extra_data")
SAME = ("same_source_ip", "same_srcip", "same_user", "same_id", "same_location")
RELATIONS = ("if_sid", "if_group", "if_matched_sid", "if_matched_group")
CONDITIONS = ("match", "regex", "field", "srcip", "dstip", "decoded_as", "category") + STRING_CHECKS
METADATA = ("description", "group", "mitre", "info", "options")
SUPPORTED_TAGS = CONDITIONS + RELATIONS + SAME + METADATA
TYPED = ("match", "regex", "field") + STRING_CHECKS
TYPES = ("pcre2", "osregex", "osmatch")
SUPPORTED_ATTRS = ("id", "level", "frequency", "timeframe", "noalert", "maxsize", "overwrite")
KNOWN_OPTIONS = ("alert_by_email", "no_email_alert", "no_log", "no_full_log", "no_counter", "no_ar")
TAG_REASON = {"list": "CDB list lookups are not implemented", "check_diff": "check_diff (comparing command output over time) is not implemented", "if_fts": "first-time-seen (if_fts) is not implemented",
              "time": "time-of-day conditions are not implemented", "weekday": "day-of-week conditions are not implemented", "compiled_rule": "compiled (C) rules cannot run here",
              "global_frequency": "global_frequency is not implemented", "if_level": "if_level is not implemented"}
ORDER = {"supported": 0, "partial": 1, "unsupported": 2, "invalid": 3}


def backtracks(rx, source):
    """True when the pattern's matching time explodes on a short repetitive line (e.g. (a|a)*$, which the nested-quantifier check cannot see). Lengths grow step by step and the probe
    stops at the first slow one, so a bad pattern costs well under a second here instead of stalling the processor on a crafted log line. A heuristic: it cannot prove a pattern safe."""
    chars = list(dict.fromkeys(re.findall(r"[A-Za-z0-9]", source)))[:5] + ["a", "1", " ", "/"]
    for c in dict.fromkeys(chars):
        for n in (12, 16, 18, 20, 22, 24):
            t0 = time.perf_counter()
            rx.search(c * n + "\x00!")
            if time.perf_counter() - t0 > 0.05:
                return True
    return False


class RuleError(ValueError):
    pass


def issue(kind, message):
    return {"kind": kind, "message": message}


def status_of(issues):
    worst = "supported"
    for i in issues:
        k = {"invalid": "invalid", "unsupported": "unsupported", "partial": "partial"}.get(i["kind"])
        if k and ORDER[k] > ORDER[worst]:
            worst = k
    return worst


def parse_xml(text):
    """-> root element wrapping the whole file. Raises RuleError with a line number. DTDs and entities are refused (no entity expansion of any kind)."""
    if not isinstance(text, str) or not text.strip():
        raise RuleError("the file is empty")
    if len(text.encode("utf-8", "replace")) > MAX_XML_BYTES:
        raise RuleError("the file is larger than %d KB" % (MAX_XML_BYTES // 1024))
    if "\x00" in text:
        raise RuleError("the file contains a NUL byte: it is not a text rule file")
    if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)", text):
        raise RuleError("DOCTYPE and ENTITY declarations are not allowed")
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    # comments are blanked, not removed, so that error line numbers still point into the file the person sees
    body = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), body, flags=re.S)
    try:
        return ET.fromstring("<root>" + _clean(body) + "</root>")
    except ET.ParseError as e:
        line = getattr(e, "position", (0, 0))[0]
        raise RuleError("not well-formed XML%s: %s. In a pattern write < as &lt; and > as &gt;." % (" at line %d" % line if line else "", str(e).split(":")[0]))


def split_document(text):
    """-> ([(group names, {var: value}, rule element)], [file errors])"""
    root = parse_xml(text)
    top = {v.get("name"): (v.text or "").strip() for v in root.findall("var") if v.get("name")}
    out, errors, seen = [], [], set()

    def add(rule, groups, variables):
        out.append((groups, variables, rule))
        seen.add(rule)
    for child in root:
        if child.tag == "group":
            groups = [g.strip() for g in (child.get("name") or "").split(",") if g.strip()]
            # a <var> written inside a group applies to that group (so exported rules that reuse a variable name cannot overwrite each other's values)
            local = dict(top, **{v.get("name"): (v.text or "").strip() for v in child.findall("var") if v.get("name")})
            for r in child:
                if r.tag == "rule":
                    add(r, groups, local)
                elif r.tag != "var":
                    errors.append("<%s> inside <group> is not a rule" % r.tag)
        elif child.tag == "rule":
            add(child, [], top)
        elif child.tag == "decoder":
            errors.append("this is a decoder file: importing decoders is not supported (only rules)")
        elif child.tag != "var":
            errors.append("<%s> is not allowed at the top level (expected <group> or <rule>)" % child.tag)
    if any(r not in seen for r in root.iter("rule")):
        errors.append("a <rule> is nested somewhere other than directly inside a <group>")
    if not out and not errors:
        errors.append("no <rule> element was found")
    if len(out) > MAX_RULES:
        errors.append("the file has %d rules; the limit per import is %d" % (len(out), MAX_RULES))
        out = []
    return out, sorted(set(errors))


def snippet(groups, variables, rule):
    """One rule in Wazuh's own structure: its <group> wrapper and only the <var> definitions it uses. This is what is stored and exported."""
    wrap = ET.Element("group", {"name": ",".join(groups) + "," if groups else "local,"})
    whole = ET.tostring(rule, encoding="unicode")
    for name in sorted(set(VAR_REF.findall(whole))):
        if name in variables:
            v = ET.SubElement(wrap, "var", {"name": name})
            v.text = variables[name]
            v.tail = "\n  "
    wrap.text = "\n  "
    clone = ET.fromstring(whole.strip())
    clone.tail = "\n"
    wrap.append(clone)
    return ET.tostring(wrap, encoding="unicode").strip() + "\n"


def _int(value, name, lo, hi, issues, default=0):
    if value is None or value == "":
        return default
    if not re.match(r"^\d{1,9}$", value) or not lo <= int(value) <= hi:
        issues.append(issue("invalid", "%s must be a whole number from %d to %d (got '%s')" % (name, lo, hi, str(value)[:20])))
        return default
    return int(value)


def analyze_rule(groups, variables, el, mitre_map=None):
    """-> {id, level, description, groups, mitre, refs, status, issues, xml, noalert, frequency, timeframe, conditions}"""
    issues = []
    rid = (el.get("id") or "").strip()
    if not ID_RE.match(rid):
        issues.append(issue("invalid", "id is required and must be a number from 1 to 999999"))
    if not (el.get("level") or "").strip():
        issues.append(issue("invalid", "level is required (0 to 16)"))
    level = _int(el.get("level"), "level", 0, 16, issues)
    frequency = _int(el.get("frequency"), "frequency", 0, 9999, issues)
    timeframe = _int(el.get("timeframe"), "timeframe", 0, 86400, issues)
    _int(el.get("maxsize"), "maxsize", 0, 100000, issues)
    for a, v in el.attrib.items():
        if a == "ignore":
            issues.append(issue("partial", "ignore=\"%s\" (do not repeat for this many seconds) is not applied: this rule can alert more often than in Wazuh" % v[:10]))
        elif a not in SUPPORTED_ATTRS:
            issues.append(issue("unsupported", "rule attribute '%s' is not supported" % a))
        elif a == "noalert" and v not in ("0", "1"):
            issues.append(issue("invalid", "noalert must be 0 or 1"))
        elif a == "overwrite" and v not in ("yes", "no"):
            issues.append(issue("invalid", "overwrite must be yes or no"))
    own_groups, mitre, refs, description, n_conditions, same = [], [], {k: [] for k in RELATIONS}, "", 0, []
    for ch in el:
        t = ch.tag
        text = ch.text or ""
        if t in UNSUPPORTED_RULE_TAGS or t not in SUPPORTED_TAGS:
            if t.startswith(("different_", "not_same_", "same_")) and t not in SAME:
                why = "this correlation condition is not implemented"
            else:
                why = TAG_REASON.get(t, "it is not a condition this engine knows")
            issues.append(issue("unsupported", "<%s>: %s" % (t, why)))
            continue
        for var in VAR_REF.findall(text):
            if var not in variables:
                issues.append(issue("invalid", "<%s> uses $%s, which no <var> defines" % (t, var)))
        for a, v in ch.attrib.items():
            if a == "negate" and t in CONDITIONS and t not in ("decoded_as", "category"):
                if v not in ("yes", "no"):
                    issues.append(issue("invalid", "<%s negate> must be yes or no" % t))
            elif a == "type" and t in TYPED:
                if v not in TYPES:
                    issues.append(issue("unsupported", "<%s type=\"%s\">: only %s are supported" % (t, v[:20], ", ".join(TYPES))))
            elif a == "name" and t in ("field", "var"):
                pass
            elif t == "info" and a == "type":
                pass
            else:
                issues.append(issue("unsupported", "<%s %s=…> is not supported" % (t, a)))
        if t == "description":
            description += text
        elif t == "group":
            own_groups += [g.strip() for g in text.split(",") if g.strip()]
        elif t == "mitre":
            for i in ch:
                tid = (i.text or "").strip()
                if i.tag != "id" or not MITRE_RE.match(tid):
                    issues.append(issue("invalid", "<mitre> takes <id> entries such as T1110 or T1110.001"))
                else:
                    mitre.append(tid)
                    if mitre_map and tid not in mitre_map:
                        issues.append(issue("note", "%s is not in the bundled ATT&CK map: it is kept, without a tactic" % tid))
        elif t == "info":
            issues.append(issue("note", "<info> is kept in the rule and not used"))
        elif t == "options":
            opts = [o.strip() for o in text.split(",") if o.strip()]
            bad = [o for o in opts if o not in KNOWN_OPTIONS]
            if bad:
                issues.append(issue("unsupported", "<options> %s is not supported" % ", ".join(bad)[:80]))
            if [o for o in opts if o in KNOWN_OPTIONS]:
                issues.append(issue("partial", "<options>%s</options> is not acted on (e-mail, logging and active-response options have no effect here)" % ", ".join(o for o in opts if o in KNOWN_OPTIONS)))
        elif t in RELATIONS:
            vals = [x.strip() for x in re.split(r"[,\s]+" if t.endswith("sid") else r",", text) if x.strip()]
            if not vals:
                issues.append(issue("invalid", "<%s> is empty" % t))
            if t.endswith("sid") and any(not ID_RE.match(v) for v in vals):
                issues.append(issue("invalid", "<%s> takes rule numbers" % t))
            refs[t] += vals
        elif t in SAME:
            same.append(t)
        else:
            n_conditions += 1
            if not text:
                issues.append(issue("invalid", "<%s> is empty" % t))
                continue
            if t == "field" and not (ch.get("name") or "").strip():
                issues.append(issue("invalid", "<field> needs a name=\"…\" attribute"))
            if t in ("decoded_as", "category", "srcip", "dstip"):
                continue
            value = text
            for var, v in variables.items():
                value = value.replace("$" + var, v)
            if len(value) > MAX_PATTERN:
                issues.append(issue("invalid", "<%s> pattern is longer than %d characters" % (t, MAX_PATTERN)))
                continue
            typed = {"pcre2": "pcre2", "osregex": "regex", "osmatch": "match"}.get(ch.get("type"))
            kind = typed or ("regex" if t in ("regex", "field", "location", "program_name") else "match")
            src = rx_source(kind, value)
            try:
                rx = re.compile(src)
            except re.error as e:
                issues.append(issue("invalid", "<%s> pattern does not compile: %s" % (t, str(e)[:100])))
                continue
            if not NESTED_QUANTIFIER.search(src) and backtracks(rx, src):
                issues.append(issue("invalid", "<%s> pattern takes far too long on a short repetitive line (catastrophic backtracking): it would stall detection. Rewrite it." % t))
            if NESTED_QUANTIFIER.search(src):
                issues.append(issue("invalid", "<%s> pattern has a repeated group that itself repeats, such as (a+)+: it can stall detection on one crafted line. Rewrite it." % t))
            elif rx.search("") is not None and ch.get("negate") != "yes":
                issues.append(issue("note", "<%s> pattern also matches an empty value: it filters nothing" % t))
            if kind == "pcre2":
                issues.append(issue("partial", "pcre2 patterns run on Python's regular expressions: PCRE2-only syntax can behave differently"))
    description = description.strip()
    if not description:
        issues.append(issue("invalid", "<description> is required"))
    correlated = bool(refs["if_matched_sid"] or refs["if_matched_group"])
    if frequency and not correlated:
        issues.append(issue("invalid", "frequency needs if_matched_sid or if_matched_group: on its own it would be ignored"))
    if timeframe and not correlated:
        issues.append(issue("invalid", "timeframe needs if_matched_sid or if_matched_group: on its own it would be ignored"))
    if same and not correlated:
        issues.append(issue("invalid", "%s only applies together with if_matched_sid or if_matched_group" % ", ".join(sorted(set(same)))))
    if correlated:
        if not timeframe:
            issues.append(issue("partial", "no timeframe: 60 seconds is used"))
        issues.append(issue("partial", "frequency counts are held in processor memory (reset when it restarts, not shared between processor replicas) and count events from all hosts unless a same_* condition narrows them; the exact trigger count can differ from Wazuh by the engine's rule: it fires when the current event has at least max(frequency-1, 1) earlier matches"))
    if ORDER[status_of(issues)] < ORDER["unsupported"] and not n_conditions and not any(refs.values()):
        issues.append(issue("invalid", "the rule has no condition and no parent: it would match every log line"))
    if level == 0:
        issues.append(issue("note", "level 0 never alerts. As a child rule it also silences its parent for the lines it matches."))
    seen, unique = set(), []
    for i in issues:
        if (i["kind"], i["message"]) not in seen:
            seen.add((i["kind"], i["message"]))
            unique.append(i)
    all_groups = list(dict.fromkeys(groups + own_groups))
    return {"id": rid, "level": level, "description": description[:500], "groups": all_groups[:50], "mitre": list(dict.fromkeys(mitre)), "refs": refs,
            "noalert": el.get("noalert") == "1", "overwrite": el.get("overwrite") == "yes", "frequency": frequency, "timeframe": timeframe, "same": same,
            "status": status_of(unique), "issues": unique, "xml": snippet(groups, variables, el)}


def analyze_document(text, mitre_map=None):
    """-> {rules: [analyze_rule()], errors: [file level problems]}. Never raises."""
    try:
        parts, errors = split_document(text)
    except RuleError as e:
        return {"rules": [], "errors": [str(e)]}
    rules = [analyze_rule(g, v, r, mitre_map) for g, v, r in parts]
    counts = {}
    for r in rules:
        counts[r["id"]] = counts.get(r["id"], 0) + 1
    for r in rules:
        if r["id"] and counts[r["id"]] > 1:
            r["issues"].append(issue("invalid", "rule id %s appears %d times in this file" % (r["id"], counts[r["id"]])))
            r["status"] = "invalid"
    return {"rules": rules, "errors": errors}


def compile_rule(engine, xml_text, version=0):
    """The engine Rule object for one stored snippet, parsed by the engine's own parser with the snippet's own variables."""
    parts, errors = split_document(xml_text)
    if errors or len(parts) != 1:
        raise RuleError("; ".join(errors) or "a stored rule must hold exactly one <rule>")
    groups, variables, el = parts[0]
    saved = engine.vars
    engine.vars = variables
    try:
        rule = engine._parse_rule(el, groups, "managed", strict=True)
    except Exception as e:
        raise RuleError("could not be compiled: %s" % str(e)[:150])
    finally:
        engine.vars = saved
    if rule is None:
        raise RuleError("uses a feature the engine does not implement")
    rule.managed, rule.version = True, version
    return rule


# ------------------------------------------------------------------ checks that need the other rules
def graph_problems(candidates, active):
    """candidates: analyze_rule() dicts about to be active; active: {id: {groups, refs}} for every other rule that will be active (built-in and managed).
    -> {candidate id: [blocking messages]} for missing parents, empty parent groups and loops."""
    world = dict(active)
    for c in candidates:
        world[c["id"]] = {"groups": c["groups"], "refs": c["refs"]}
    members = {}
    for rid, r in world.items():
        for g in r["groups"]:
            members.setdefault(g, set()).add(rid)
    out = {}

    def parents(rid):
        refs = world[rid]["refs"]
        found = set(x for k in ("if_sid", "if_matched_sid") for x in refs.get(k, []) if x in world)
        # the engine attaches a rule under ONE kind of relation, in this order
        if refs.get("if_sid"):
            return set(x for x in refs["if_sid"] if x in world)
        if refs.get("if_group"):
            return set(x for g in refs["if_group"] for x in members.get(g, ()))
        if refs.get("if_matched_sid"):
            return found
        return set(x for g in refs.get("if_matched_group", []) for x in members.get(g, ()))
    for c in candidates:
        probs = []
        for k in ("if_sid", "if_matched_sid"):
            for x in c["refs"][k]:
                if x not in world:
                    probs.append("%s %s: no active rule has that id (it is missing, switched off, still a draft, or not loaded by this engine)" % (k, x))
        for k in ("if_group", "if_matched_group"):
            for g in c["refs"][k]:
                if not members.get(g, set()) - {c["id"]}:
                    probs.append("%s %s: no other active rule is in that group" % (k, g))
        stack, seen = list(parents(c["id"])), set()
        while stack:
            x = stack.pop()
            if x == c["id"]:
                probs.append("the rule is its own ancestor (a loop through if_sid / if_group)")
                break
            if x not in seen:
                seen.add(x)
                stack.extend(parents(x))
        if probs:
            out[c["id"]] = probs
    return out


def engine_world(engine, without=()):
    """{id: {groups, refs}} for the engine's loaded rules."""
    return {rid: {"groups": r.groups, "refs": {k: getattr(r, k) for k in RELATIONS}} for rid, r in engine.rules.items() if rid not in without}


__all__ = ["analyze_document", "analyze_rule", "compile_rule", "graph_problems", "engine_world", "split_document", "snippet", "RuleError", "status_of", "MAX_XML_BYTES", "MAX_RULES",
           "NESTED_QUANTIFIER", "os_match", "os_regex", "WazuhEngine"]
