"""Custom detection rules over NORMALISED events (docs/detection-rules.md). A stage of the processor, not a second engine: it reads the very event rows that are stored in siem.events
(after decoding, native detections and the Wazuh rules), and its alerts go through the same mk_alert / suppression path. Because it reads the stored form, previewing a draft on stored
events evaluates exactly what live evaluation would have seen. Deterministic; no model is involved. Pure: no database, no network."""
import ipaddress
import json
import re
from collections import OrderedDict, deque

from wazuh_rules import MITRE_RE, NESTED_QUANTIFIER, backtracks

FORMAT = "kavach-custom-rule/1"
# every family the processor stores events for (heartbeats are not stored as events)
FAMILIES = ("log", "fim", "inventory.software", "inventory.process", "container.runtime", "container.config", "container.image", "k8s.inventory", "k8s.rbac", "k8s.audit", "process", "network.connection")
# columns of a stored event a rule may test: name -> (type, meaning)
COMMON_FIELDS = OrderedDict([
    ("hostname", ("str", "Host name")), ("asset_id", ("str", "Asset id")), ("asset_kind", ("str", "host, container, k8s_node, k8s_cluster or service")), ("user", ("str", "User, when the event names one")),
    ("src_ip", ("str", "Source address")), ("dst_ip", ("str", "Destination address")), ("process", ("str", "Program or process name")), ("location", ("str", "Log file, channel or cluster the record came from")),
    ("decoder", ("str", "Wazuh decoder that parsed a log line")), ("message", ("str", "Readable message (secrets redacted)")), ("collector", ("str", "What collected the event")),
    ("rule_id", ("str", "Id of the built-in or Wazuh rule that already matched this event")), ("rule_groups", ("list", "Groups of that rule")), ("severity", ("num", "Level set by that rule (0 when none)"))])
# keys inside the event's data column, per family: only what the processor really stores
DATA_FIELDS = {
    "log": ["data.decoded.<name>", "data.windows.channel", "data.windows.event_id", "data.windows.data.<name>"],
    "fim": ["data.path", "data.change", "data.new.sha256", "data.new.size", "data.new.mode", "data.new.owner", "data.old.sha256", "data.old.mode", "data.old.owner"],
    "inventory.software": ["data.packages"],
    "inventory.process": ["data.processes", "data.connections", "data.proto", "data.local_port", "data.remote_ip", "data.remote_port", "data.state", "data.process"],
    "container.runtime": ["data.container_id", "data.name", "data.action", "data.image", "data.command", "data.process", "data.privileged", "data.exit_code", "data.user"],
    "container.config": ["data.container_id", "data.name", "data.image", "data.privileged", "data.user", "data.host_network", "data.host_pid", "data.read_only_rootfs", "data.cap_add", "data.mounts", "data.state"],
    "container.image": ["data.image", "data.digest", "data.packages"],
    "k8s.inventory": ["data.cluster", "data.namespace", "data.kind", "data.name", "data.images", "data.privileged", "data.host_network", "data.host_pid", "data.host_path", "data.run_as_root", "data.has_limits", "data.service_account"],
    "k8s.rbac": ["data.cluster", "data.namespace", "data.kind", "data.name", "data.role_ref"],
    "process": ["data.action", "data.pid", "data.ppid", "data.process_guid", "data.parent_guid", "data.name", "data.exe", "data.cmdline", "data.cwd", "data.user", "data.uid", "data.auid", "data.login_user",
                "data.sha256", "data.parent_name", "data.parent_exe", "data.parent_cmdline", "data.session", "data.tty", "data.integrity", "data.exit_code", "data.source", "data.source_ref"],
    "network.connection": ["data.action", "data.direction", "data.proto", "data.src_ip", "data.src_port", "data.dst_ip", "data.dst_port", "data.pid", "data.process_guid", "data.name", "data.exe", "data.user", "data.uid", "data.source", "data.source_ref"],
    "k8s.audit": ["data.cluster", "data.verb", "data.resource", "data.subresource", "data.namespace", "data.name", "data.user", "data.groups", "data.source_ips", "data.response_code"],
}
OPS = OrderedDict([("equals", "is"), ("not_equals", "is not"), ("contains", "contains"), ("not_contains", "does not contain"), ("starts_with", "starts with"), ("ends_with", "ends with"),
                   ("in", "is one of"), ("regex", "matches the regular expression"), ("cidr", "is an address in"), ("not_cidr", "is an address outside"),
                   ("gt", "is greater than"), ("gte", "is at least"), ("lt", "is less than"), ("lte", "is at most"), ("exists", "is present"), ("not_exists", "is missing")])
NUMERIC = ("gt", "gte", "lt", "lte")
NO_VALUE = ("exists", "not_exists")
DATA_PATH = re.compile(r"^data(\.[A-Za-z0-9_\-]{1,64}){1,5}$")
MAX_CONDITIONS, MAX_VALUE, MAX_LIST, MAX_MATCH_TEXT, MAX_GROUPS = 20, 300, 100, 4000, 10000
SEVERITY_BANDS = (("critical", 13), ("high", 10), ("medium", 7), ("low", 1))


def band(level):
    return next((n for n, lo in SEVERITY_BANDS if level >= lo), "low")


def known_field(name, families):
    """'common' | 'data' (documented for a selected family) | 'data_other' (well-formed data path, not documented) | '' (not a field of this system)"""
    if name in COMMON_FIELDS:
        return "common"
    if not DATA_PATH.match(name or ""):
        return ""
    for fam in families:
        for f in DATA_FIELDS.get(fam, []):
            if f == name or (f.endswith(".<name>") and name.startswith(f[:-6]) and "." not in name[len(f) - 6:]):
                return "data"
    return "data_other"


def _str(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else (json.dumps(v) if isinstance(v, dict) else str(v))


class Cond(object):
    def __init__(self, raw, families, errors, warnings, where):
        self.field = str(raw.get("field") or "").strip() if isinstance(raw, dict) else ""
        self.op = str(raw.get("op") or "").strip() if isinstance(raw, dict) else ""
        self.value = raw.get("value") if isinstance(raw, dict) else None
        self.rx = self.nets = None
        if not isinstance(raw, dict) or set(raw) - {"field", "op", "value"}:
            errors.append("%s: a condition has exactly field, op and value" % where)
            return
        kind = known_field(self.field, families)
        if not kind:
            errors.append("%s: '%s' is not a field of this system" % (where, self.field[:60]))
        elif kind == "data_other":
            warnings.append("%s: '%s' is not a documented field for %s: check in the preview that stored events really have it" % (where, self.field, ", ".join(families) or "these families"))
        if self.op not in OPS:
            errors.append("%s: unknown operator '%s'" % (where, self.op[:30]))
            return
        if self.op in NO_VALUE:
            self.value = None
            return
        if self.op in ("in", "cidr", "not_cidr"):
            vals = self.value if isinstance(self.value, list) else [x.strip() for x in str(self.value or "").split(",")]
            vals = [_str(x).strip() for x in vals if _str(x).strip()]
            if not vals or len(vals) > MAX_LIST or any(len(x) > MAX_VALUE for x in vals):
                errors.append("%s: '%s' needs 1 to %d values of at most %d characters" % (where, self.op, MAX_LIST, MAX_VALUE))
            self.value = vals
            if self.op != "in":
                try:
                    self.nets = [ipaddress.ip_network(x, strict=False) for x in vals]
                except ValueError:
                    errors.append("%s: use addresses or networks such as 10.0.0.0/8" % where)
            return
        if isinstance(self.value, (dict, list)) or self.value is None or _str(self.value) == "":
            errors.append("%s: '%s' needs a value" % (where, self.op))
            return
        self.value = _str(self.value)
        if len(self.value) > MAX_VALUE:
            errors.append("%s: the value is longer than %d characters" % (where, MAX_VALUE))
        if self.op in NUMERIC:
            try:
                float(self.value)
            except ValueError:
                errors.append("%s: '%s' needs a number" % (where, self.op))
        if self.op == "regex":
            try:
                self.rx = re.compile(self.value)
            except re.error as e:
                errors.append("%s: the regular expression does not compile: %s" % (where, str(e)[:100]))
                return
            if NESTED_QUANTIFIER.search(self.value):
                errors.append("%s: a repeated group that itself repeats, such as (a+)+, can stall detection on one crafted line. Rewrite it." % where)
            elif backtracks(self.rx, self.value):
                errors.append("%s: the regular expression takes far too long on a short repetitive value (catastrophic backtracking). Rewrite it." % where)

    def as_dict(self):
        d = {"field": self.field, "op": self.op}
        if self.op not in NO_VALUE:
            d["value"] = self.value
        return d

    def text(self):
        v = "" if self.op in NO_VALUE else " %s" % (", ".join(self.value) if isinstance(self.value, list) else '"%s"' % self.value)
        return "%s %s%s" % (self.field, OPS.get(self.op, self.op), v)


def _data(event):
    d = event.get("_data")
    if d is None:
        try:
            d = json.loads(event.get("data") or "{}")
        except (ValueError, TypeError):
            d = {}            # the column is cut at a fixed length for some families: an unreadable record has no data fields
        d = event["_data"] = d if isinstance(d, dict) else {}
    return d


def values_of(event, field):
    """Every value the event has for a field: [] when absent or empty. A list field gives its items (a condition passes if ANY item passes)."""
    if field in COMMON_FIELDS:
        v = event.get(field)
    else:
        v = _data(event)
        for part in field.split(".")[1:]:
            v = v.get(part) if isinstance(v, dict) else None
            if v is None:
                return []
    items = v if isinstance(v, list) else [v]
    return [s for s in (_str(x) for x in items) if s != ""]


def _test(c, value):
    """one value against one condition (positive form of the operator)"""
    op, low = c.op.replace("not_", ""), value.lower()
    if op == "equals":
        return low == c.value.lower()
    if op == "contains":
        return c.value.lower() in low
    if op == "starts_with":
        return low.startswith(c.value.lower())
    if op == "ends_with":
        return low.endswith(c.value.lower())
    if op == "in":
        return low in [x.lower() for x in c.value]
    if op == "regex":
        return c.rx.search(value[:MAX_MATCH_TEXT]) is not None
    if op == "cidr":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip.version == n.version and ip in n for n in c.nets)
    try:
        a, b = float(value), float(c.value)
    except ValueError:
        return False
    return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]


def check(c, event):
    """-> (passed, the value that decided it). A condition on a missing field is false, including the "not" forms: only not_exists is true for a missing field."""
    vals = values_of(event, c.field)
    if c.op == "exists":
        return bool(vals), vals[0] if vals else ""
    if c.op == "not_exists":
        return not vals, vals[0] if vals else ""
    if not vals:
        return False, ""
    negated = c.op.startswith("not_")
    if c.op == "not_cidr":                       # "outside": only a real address can be outside a network
        vals = [v for v in vals if _is_ip(v)]
        if not vals:
            return False, ""
    hit = next((v for v in vals if _test(c, v)), None)
    if negated:
        return hit is None, hit if hit is not None else vals[0]
    return hit is not None, hit if hit is not None else vals[0]


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


class CustomRule(object):
    """compile() never raises: .errors says why a rule cannot run."""

    def __init__(self, doc, mitre_map=None):
        self.errors, self.warnings = [], []
        e, w = self.errors, self.warnings
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError as ex:
                e.append("not valid JSON: %s" % str(ex)[:100])
                doc = {}
        if not isinstance(doc, dict):
            e.append("a rule is a JSON object")
            doc = {}
        unknown = set(doc) - {"format", "name", "description", "severity", "families", "match", "exclude", "threshold", "mitre", "groups", "recommendation"}
        if unknown:
            e.append("unknown key(s): %s. Nothing is ignored silently." % ", ".join(sorted(unknown))[:200])
        if doc.get("format", FORMAT) != FORMAT:
            e.append("format must be %s" % FORMAT)

        def text(key, limit, required):
            v = doc.get(key, "")
            if not isinstance(v, str):
                e.append("%s must be text" % key)
                return ""
            v = v.strip()
            if required and not v:
                e.append("%s is required" % key)
            if len(v) > limit:
                e.append("%s is longer than %d characters" % (key, limit))
            return v[:limit]
        self.name, self.description, self.recommendation = text("name", 120, True), text("description", 1000, False), text("recommendation", 1000, False)
        sev = doc.get("severity")
        if not isinstance(sev, int) or isinstance(sev, bool) or not 1 <= sev <= 15:
            e.append("severity is required: a level from 1 to 15 (low 1-6, medium 7-9, high 10-12, critical 13-15)")
            sev = 0
        self.severity = sev
        fams = doc.get("families")
        if not isinstance(fams, list) or not fams or any(f not in FAMILIES for f in fams):
            e.append("families is required: one or more of %s" % ", ".join(FAMILIES))
        self.families = [f for f in (fams if isinstance(fams, list) else []) if f in FAMILIES]
        match = doc.get("match") if isinstance(doc.get("match"), dict) else {}
        if set(match) - {"all", "any"}:
            e.append("match takes only all and any")

        def conds(items, where):
            if items is None:
                return []
            if not isinstance(items, list):
                e.append("%s must be a list of conditions" % where)
                return []
            if len(items) > MAX_CONDITIONS:
                e.append("%s has more than %d conditions" % (where, MAX_CONDITIONS))
            return [Cond(x, self.families, e, w, "%s %d" % (where, i + 1)) for i, x in enumerate(items[:MAX_CONDITIONS])]
        self.all, self.any = conds(match.get("all"), "all"), conds(match.get("any"), "any")
        if not self.all and not self.any:
            e.append("at least one condition is required: a rule without one would match every event of its families")
        ex = doc.get("exclude") or []
        if not isinstance(ex, list) or len(ex) > 10 or any(not isinstance(g, list) or not g for g in ex):
            e.append("exclude is a list (at most 10) of non-empty condition lists")
            ex = []
        self.exclude = [conds(g, "exclusion %d" % (i + 1)) for i, g in enumerate(ex)]
        self.threshold = None
        th = doc.get("threshold")
        if th is not None:
            if not isinstance(th, dict) or set(th) - {"count", "window_s", "group_by"}:
                e.append("threshold takes count, window_s and group_by")
            else:
                count, window, by = th.get("count"), th.get("window_s"), th.get("group_by") or []
                if not isinstance(count, int) or isinstance(count, bool) or not 2 <= count <= 1000:
                    e.append("threshold count must be a whole number from 2 to 1000")
                if not isinstance(window, int) or isinstance(window, bool) or not 10 <= window <= 86400:
                    e.append("threshold window_s must be a whole number of seconds from 10 to 86400")
                if not isinstance(by, list) or len(by) > 3 or any(not isinstance(f, str) or not known_field(f, self.families) for f in by):
                    e.append("threshold group_by takes at most 3 fields of this system")
                    by = []
                if not by:
                    w.append("the threshold has no group_by: matches from every host and account are counted together")
                if not e:
                    self.threshold = {"count": count, "window_s": window, "group_by": by}
        mitre = doc.get("mitre") or []
        if not isinstance(mitre, list) or any(not isinstance(x, str) or not MITRE_RE.match(x) for x in mitre):
            e.append("mitre takes technique ids such as T1110")
            mitre = []
        if mitre_map:
            for x in mitre:
                if x not in mitre_map:
                    e.append("%s is not in the bundled ATT&CK map" % x)
        self.mitre = mitre[:10]
        groups = doc.get("groups") or []
        if not isinstance(groups, list) or any(not isinstance(g, str) or not re.match(r"^[A-Za-z0-9_.\-]{1,60}$", g) for g in groups):
            e.append("groups takes names made of letters, digits, _ . -")
            groups = []
        self.groups = groups[:20]
        if not e:
            every = self.all + self.any
            if all(c.op in ("exists", "not_exists", "not_equals", "not_contains", "not_cidr") for c in every):
                w.append("only presence or \"not\" conditions: this is likely to be very broad")
            if any(c.op == "regex" and c.field in ("message",) for c in every) and not any(c.op in ("equals", "in") for c in self.all):
                w.append("a regular expression on message with no exact condition beside it runs on every event of these families")

    def document(self):
        """the canonical form that is stored and exported"""
        d = OrderedDict([("format", FORMAT), ("name", self.name), ("description", self.description), ("severity", self.severity), ("families", self.families), ("match", {})])
        if self.all:
            d["match"]["all"] = [c.as_dict() for c in self.all]
        if self.any:
            d["match"]["any"] = [c.as_dict() for c in self.any]
        if self.exclude:
            d["exclude"] = [[c.as_dict() for c in g] for g in self.exclude]
        if self.threshold:
            d["threshold"] = self.threshold
        for k in ("mitre", "groups", "recommendation"):
            if getattr(self, k):
                d[k] = getattr(self, k)
        return d

    def facts(self):
        """the rule in plain sentences, generated from the rule itself (no model)"""
        out = ["It looks at %s events." % ", ".join(self.families)]
        out += ["Required: %s." % c.text() for c in self.all]
        if self.any:
            out.append("At least one of: %s." % "; ".join(c.text() for c in self.any))
        out += ["Excluded when: %s." % " and ".join(c.text() for c in g) for g in self.exclude]
        if self.threshold:
            by = ", ".join(self.threshold["group_by"]) or "all events together"
            out.append("It alerts when %d matching events arrive within %d seconds, counted per %s; the count then starts again." % (self.threshold["count"], self.threshold["window_s"], by))
        else:
            out.append("It alerts on every matching event.")
        out.append("Alert level %d (%s). No response action is run." % (self.severity, band(self.severity)))
        return out

    def applies(self, event):
        return event.get("family") in self.families

    def explain(self, event):
        """-> {matched, excluded_by, conditions: [{clause, field, op, expected, actual, passed}]} for one event (family already checked)"""
        rows, ok_all, ok_any = [], True, not self.any

        def row(clause, c):
            passed, actual = check(c, event)
            rows.append({"clause": clause, "field": c.field, "op": c.op, "expected": c.value if c.op not in NO_VALUE else "", "actual": actual[:200], "passed": passed})
            return passed
        for c in self.all:
            ok_all = row("all", c) and ok_all
        for c in self.any:
            ok_any = row("any", c) or ok_any
        excluded = None
        if ok_all and ok_any:
            for i, g in enumerate(self.exclude):
                results = [row("exclude %d" % (i + 1), c) for c in g]
                if all(results):
                    excluded = i + 1
                    break
        return {"matched": ok_all and ok_any and excluded is None, "excluded_by": excluded, "conditions": rows}

    def quick(self, event):
        """same decision as explain()["matched"], stopping early (the live path)"""
        if not all(check(c, event)[0] for c in self.all):
            return False
        if self.any and not any(check(c, event)[0] for c in self.any):
            return False
        return not any(all(check(c, event)[0] for c in g) for g in self.exclude)


class Threshold(object):
    """Sliding windows by event time, per rule and group. Memory is bounded: at most `count` entries per group and MAX_GROUPS groups (oldest group dropped first)."""

    def __init__(self):
        self.groups = OrderedDict()

    def hit(self, rule, event, ts):
        """a matching event -> None (not yet / cannot be grouped) or {group, count, window_s, event_ids} when the rule fires"""
        th = rule.threshold
        key = []
        for f in th["group_by"]:
            v = values_of(event, f)
            if not v:
                return None                       # without the grouping value, counting it would merge unrelated activity
            key.append((f, v[0]))
        key = tuple(key)
        q = self.groups.get(key)
        if q is None:
            q = self.groups[key] = deque(maxlen=th["count"])
            if len(self.groups) > MAX_GROUPS:
                self.groups.popitem(last=False)
        else:
            self.groups.move_to_end(key)
        q.append((ts, event.get("event_id", "")))
        recent = [x for x in q if abs(ts - x[0]) <= th["window_s"]]
        if len(recent) < th["count"]:
            return None
        del self.groups[key]                      # the count starts again, so one burst is one alert
        return {"group": dict(key), "count": len(recent), "window_s": th["window_s"], "event_ids": [x[1] for x in recent]}
