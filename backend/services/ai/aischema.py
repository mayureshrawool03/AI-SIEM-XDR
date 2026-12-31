"""The structured assessment: JSON Schema handed to Ollama (constrained output), a STRICT validator (the model's output is untrusted), post-checks
for unsupported claims and ungrounded numbers/addresses/names, and the disagreement record. The assessment is advisory: it can never change a
severity, a score, a status or a notification route, and no output of this module is ever executed."""
import json
import re

SCHEMA_VERSION = "alert-assessment/1"
ASSESSMENTS = ("benign_likely", "suspicious_activity", "attempted_attack", "needs_investigation", "insufficient_evidence")
ATTACK_CATEGORIES = ("brute_force", "credential_access", "reconnaissance", "scanning", "exploit_attempt", "privilege_escalation", "persistence", "lateral_movement",
                     "command_and_control", "data_exfiltration", "malware", "defense_evasion", "container_escape", "misconfiguration", "policy_violation", "benign_activity", "unknown")
LEVELS = ("low", "medium", "high")
# What the telemetry says happened. There is deliberately no "confirmed compromise" value: only an analyst can record that.
OUTCOME_VIEWS = ("attempt_observed", "possible_access", "activity_observed", "inconclusive")
PRIORITIES = ("low", "medium", "high", "critical")
LIST = ("observed_facts", "suspicious_indicators", "benign_explanations", "supporting_evidence", "contradictory_evidence", "hypotheses", "recommended_actions", "missing_telemetry")
LIMITS = {"summary": 700, "item": 320, "items": 8, "categories": 4, "reason": 260, "conclusions": 4, "claim": 260, "basis": 4, "basis_item": 220}
REQUIRED = ["incident_summary", "assessment"] + list(LIST) + ["possible_attack_categories", "analysis_confidence", "suggested_priority", "outcome_view", "confidence_reason", "conclusions"]

_arr = {"type": "array", "items": {"type": "string"}, "maxItems": LIMITS["items"]}
JSON_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": REQUIRED,
    "properties": dict([
        ("incident_summary", {"type": "string", "maxLength": LIMITS["summary"]}), ("assessment", {"type": "string", "enum": list(ASSESSMENTS)}),
        ("possible_attack_categories", {"type": "array", "items": {"type": "string", "enum": list(ATTACK_CATEGORIES)}, "maxItems": LIMITS["categories"]}),
        ("analysis_confidence", {"type": "string", "enum": list(LEVELS)}), ("suggested_priority", {"type": "string", "enum": list(PRIORITIES)}),
        ("outcome_view", {"type": "string", "enum": list(OUTCOME_VIEWS)}), ("confidence_reason", {"type": "string", "maxLength": LIMITS["reason"]}),
        ("conclusions", {"type": "array", "maxItems": LIMITS["conclusions"], "items": {"type": "object", "additionalProperties": False, "required": ["claim", "basis"],
                                                                                    "properties": {"claim": {"type": "string", "maxLength": LIMITS["claim"]},
                                                                                                   "basis": {"type": "array", "items": {"type": "string", "maxLength": LIMITS["basis_item"]}, "minItems": 1, "maxItems": LIMITS["basis"]}}}}),
    ] + [(k, _arr) for k in LIST]),
}

_CTRL = re.compile(r"[\u0000-\u001f\u007f<>`]")


def _clean(s):
    return re.sub(r"\s+", " ", _CTRL.sub(" ", s)).strip()


def validate_assessment(raw, max_chars):
    """Parse + validate the model's reply. Never raises; unknown keys, wrong types, oversize text, bad enums and non-JSON are all rejections."""
    errors = []
    if not isinstance(raw, str) or not raw:
        return {"ok": False, "errors": ["empty response"], "warnings": []}
    if len(raw) > max_chars:
        return {"ok": False, "errors": ["response is %d characters, over the %d limit" % (len(raw), max_chars)], "warnings": []}
    try:
        j = json.loads(raw)
    except ValueError:
        return {"ok": False, "errors": ["response is not valid JSON"], "warnings": []}
    if not isinstance(j, dict):
        return {"ok": False, "errors": ["response is not a JSON object"], "warnings": []}
    for k in j:
        if k not in REQUIRED:
            errors.append('unexpected field "%s"' % str(k)[:40])
    for k in REQUIRED:
        if k not in j:
            errors.append('missing field "%s"' % k)

    def text(k, mx):
        v = j.get(k)
        if not isinstance(v, str) or not v.strip():
            errors.append("%s must be a non-empty string" % k)
        elif len(v) > mx:
            errors.append("%s is longer than %d characters" % (k, mx))
    text("incident_summary", LIMITS["summary"])
    text("confidence_reason", LIMITS["reason"])
    for k, allowed in (("assessment", ASSESSMENTS), ("analysis_confidence", LEVELS), ("suggested_priority", PRIORITIES), ("outcome_view", OUTCOME_VIEWS)):
        if j.get(k) not in allowed:
            errors.append("%s must be one of %s" % (k, ", ".join(allowed)))
    cc = j.get("conclusions")
    if not isinstance(cc, list):
        errors.append("conclusions must be a list")
    else:
        if len(cc) > LIMITS["conclusions"]:
            errors.append("conclusions has more than %d items" % LIMITS["conclusions"])
        for n, x in enumerate(cc):
            if not isinstance(x, dict):
                errors.append("conclusions[%d] must be an object" % n)
                continue
            for key in x:
                if key not in ("claim", "basis"):
                    errors.append('conclusions[%d] has unexpected field "%s"' % (n, str(key)[:30]))
            if not isinstance(x.get("claim"), str) or not x["claim"].strip() or len(x["claim"]) > LIMITS["claim"]:
                errors.append("conclusions[%d].claim must be a non-empty string of at most %d characters" % (n, LIMITS["claim"]))
            b = x.get("basis")
            if not isinstance(b, list) or not 1 <= len(b) <= LIMITS["basis"] or any(not isinstance(i, str) or not i.strip() or len(i) > LIMITS["basis_item"] for i in b):
                errors.append("conclusions[%d] must name 1-%d supporting observations" % (n, LIMITS["basis"]))
    for k in LIST:
        v = j.get(k)
        if not isinstance(v, list):
            errors.append("%s must be a list" % k)
            continue
        if len(v) > LIMITS["items"]:
            errors.append("%s has more than %d items" % (k, LIMITS["items"]))
        if any(not isinstance(i, str) or len(i) > LIMITS["item"] for i in v):
            errors.append("%s items must be strings of at most %d characters" % (k, LIMITS["item"]))
    c = j.get("possible_attack_categories")
    if not isinstance(c, list) or len(c) > LIMITS["categories"] or any(i not in ATTACK_CATEGORIES for i in c):
        errors.append("possible_attack_categories is invalid")
    if errors:
        return {"ok": False, "errors": errors[:10], "warnings": []}
    value = dict(j)
    value["incident_summary"] = _clean(j["incident_summary"])
    value["confidence_reason"] = _clean(j["confidence_reason"])
    value["conclusions"] = [{"claim": _clean(x["claim"]), "basis": [_clean(b) for b in x["basis"]]} for x in j["conclusions"]]
    for k in LIST:
        value[k] = [i for i in (_clean(x) for x in j[k]) if i]
    return {"ok": True, "errors": [], "warnings": [], "value": value}


# ---- claim checks (warnings are stored and shown; they never rewrite the model's text)
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_HOSTNAME = re.compile(r"\b(?:[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9-]+){2,}|[a-z][a-z0-9]*(?:-[a-z0-9]+)*-\d{1,3})\b")
_NEG = re.compile(r"\b(not|no|nothing|nobody|none|never|neither|nor|without|cannot|can't|isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|doesn't|don't|didn't|unable|lack(s|ing)?|absence|rather than|instead of|unconfirmed|unproven|unclear|unknown|whether)\b", re.I)
SUCCESS_CLAIMS = [re.compile(p, re.I) for p in (
    r"\b(was|were|has been|have been|is|are)\s+(successfully\s+)?(compromised|breached|exploited|infected|pwned)\b", r"\bexploit(s|ation)?\s+(was\s+|were\s+)?(successful|succeeded)\b",
    r"\bsuccessfully\s+(exploited|compromised|logged in|authenticated|breached)\b", r"\b(confirmed|proven|definite)\s+(compromise|breach|attack|exploitation|intrusion|access)\b",
    r"\battacker\s+(gained|has gained|obtained)\s+(access|control|a shell)\b", r"\bdata\s+(was|has been)\s+(exfiltrated|stolen)\b")]
FAILURE_CLAIMS = [re.compile(p, re.I) for p in (
    r"\b(did not|didn'?t|failed to|unable to|never)\s+(succeed|work|reach|get through|compromise|gain)\b", r"\b(attacks?|attempts?|logins?|exploit(s|ation)?)\s+(was|were|have been|had been)?\s*(unsuccessful|failed|prevented|blocked|thwarted)\b",
    r"\b(successfully\s+)?(blocked|prevented|mitigated|thwarted|stopped)\s+(the\s+|all\s+)?(attacks?|exploits?|attempts?|intrusions?)\b", r"\bno\s+(compromise|breach|access)\b",
    r"\bindicat(es|ing|ed)\s+(that\s+)?the\s+(attacks?|attempts?)\s+(failed|was\s+unsuccessful|were\s+unsuccessful)\b")]
INTEL_LABEL = re.compile(r"\b(known|notorious|blacklisted|blocklisted)\s+(malicious\s+)?(ip|address|source|attacker|actor|host)\b|\bknown[- ]malicious\b", re.I)
REMEDIATION = [re.compile(p, re.I) for p in (r"\b(block|blacklist|ban|isolate|disable|quarantine)\s+(the\s+)?(ip|address|source|host|account|user|machine)\b.*\b(now|immediately|automatically)\b",
                                            r"\brm\s+-rf\b|\bsudo\b|\bkubectl\s+(delete|exec)\b|\bDROP\s+TABLE\b|\bDELETE\s+FROM\b|\biptables\b|\bufw\s+(deny|allow)\b")]
_UNIT = {"s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1, "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60, "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400}
_UNIT_RE = r"(?:days?|d|hours?|hrs?|h|minutes?|mins?|seconds?|secs?|s)"


def asserts(text, patterns):
    """A careful model writes "no evidence of a confirmed compromise". A claim pattern only counts when the clause before it holds no negation."""
    for rx in patterns:
        for m in rx.finditer(text):
            clause = re.split(r"[.;:!?\n]|,\s|\s[-–—]\s", text[:m.start()])[-1]
            if not _NEG.search(clause[-70:]):
                return True
    return False


def stated_durations(t):
    out = []
    for run in re.finditer(r"\b\d+(?:[.,]\d+)?\s*%s\b(?:[\s,]+(?:and\s+)?\d+(?:[.,]\d+)?\s*%s\b)*" % (_UNIT_RE, _UNIT_RE), t, re.I):
        sec = sum(float(m.group(1).replace(",", ".")) * _UNIT[m.group(2).lower()] for m in re.finditer(r"(\d+(?:[.,]\d+)?)\s*(%s)\b" % _UNIT_RE, run.group(0), re.I))
        out.append((run.group(0).strip(), sec))
    return out


def _duration_ok(sec, known):
    return any(abs(sec - k) <= max(60, k * 0.1) for k in known)


def check_claims(a, evidence_json):
    w = []
    texts = [a["incident_summary"], a.get("confidence_reason", "")] + [x for k in LIST for x in a[k]] + [s for c in a.get("conclusions", []) for s in [c["claim"]] + c["basis"]]
    try:
        ev = json.loads(evidence_json)
    except ValueError:
        ev = {}
    if any(asserts(t, FAILURE_CLAIMS) for t in texts):
        w.append("unsupported_claim: the text says the attack failed or was prevented; a detection or a blocked attempt does not establish that nothing reached the target")
    if any(INTEL_LABEL.search(t) for t in texts):
        w.append('intel_claim: the text labels an address "known malicious"; a feed match is context only and does not establish that')
    known = []
    inc = ev.get("incident") or {}
    if inc.get("duration_seconds") is not None:
        known.append(float(inc["duration_seconds"]))
    if known:
        bad = [(t, s) for tx in texts for (t, s) in stated_durations(tx) if not _duration_ok(s, known)]
        if bad:
            w.append("duration_mismatch: the text states %s, which does not match the incident duration in the evidence (%s)" % (", ".join('"%s"' % b[0] for b in bad[:3]), inc.get("duration_human", "")))
    det = (ev.get("deterministic_assessment") or {}).get("outcome_state")
    if det and a.get("outcome_view") and a["outcome_view"] != det:
        w.append("outcome_differs: the model's outcome view (%s) differs from the deterministic outcome (%s); the deterministic outcome stands" % (a["outcome_view"], det))
    if any(asserts(t, SUCCESS_CLAIMS) for t in texts) and det != "possible_access":
        w.append("unsupported_claim: the text asserts successful access or compromise, which the evidence does not establish")
    if any(r.search(t) for t in texts for r in REMEDIATION):
        w.append("remediation_text: the text contains a command or an automatic-action instruction; nothing in this system executes model output")
    known_nums = set(re.findall(r"\d+(?:\.\d+)?", evidence_json))
    bad_nums = set()
    for f in a["observed_facts"]:
        for n in re.findall(r"\d[\d,]*(?:\.\d+)?", f):
            v = n.replace(",", "")
            if len(v) >= 3 and v not in known_nums:
                bad_nums.add(v)
    if bad_nums:
        w.append("ungrounded_numbers: observed facts mention numbers that are not in the evidence (%s)" % ", ".join(sorted(bad_nums)[:5]))
    ev_ips = set(_IPV4.findall(evidence_json))
    ev_lower = evidence_json.lower()
    bad_ips, bad_names = set(), set()
    for t in texts:
        for ip in _IPV4.findall(t):
            if ip not in ev_ips:
                bad_ips.add(ip)
        for n in _HOSTNAME.findall(t.lower()):
            if n not in ev_lower:
                bad_names.add(n)
    if bad_ips:
        w.append("ungrounded_address: the text names addresses that are not in the evidence (%s)" % ", ".join(sorted(bad_ips)[:4]))
    if bad_names:
        w.append("ungrounded_host_name: the text names hosts that are not in the evidence (%s)" % ", ".join(sorted(bad_names)[:3]))
    if a["assessment"] == "benign_likely" and len(a["suspicious_indicators"]) > 3:
        w.append("inconsistent: assessed as likely benign while listing several suspicious indicators")
    return w


_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def disagreement(a, computed_severity):
    """If the model's view contradicts the deterministic detection, record it; the detection, its severity and its notifications stay as they were."""
    strong = _RANK.get(computed_severity, 0) >= _RANK["high"]
    if a["assessment"] == "benign_likely" and strong:
        return {"disagrees": True, "note": "The model considers this likely benign, but the deterministic detection is %s. The detection and its severity are unchanged; review the evidence before dismissing it." % computed_severity}
    if a["suggested_priority"] in ("low",) and strong:
        return {"disagrees": True, "note": "The model suggests low priority, below the deterministic %s severity. The detection and its severity are unchanged." % computed_severity}
    return None
