"""Adapter that loads the Wazuh 4.x XML decoders/rules and evaluates them in Python.

SUPPORTED (subset, see docs/wazuh-migration.md):
  decoders: program_name, prematch, regex (+offset), order, parent/child chains, pcre2 type
  rules   : if_sid, if_group, if_matched_sid/group + frequency/timeframe, decoded_as, category, match, regex,
            srcip/dstip/user/id/status/action/url/program_name/hostname/location, <field>, negate,
            same_source_ip/same_user/same_id/same_location, group, mitre, level, noalert, <var>, overwrite.
SKIPPED (rule is not loaded, counted in stats): list (CDB), check_diff, if_fts, time, weekday, different_*,
  global_frequency, plugin decoders (JSON/…).
MANAGED RULES (docs/detection-rules.md): rules imported or written in the console are layered over the loaded ruleset with apply_overlay(). They are parsed by the SAME parser (strict=True
additionally honours the type= attribute) and evaluated by the SAME tree. With no managed rule and nothing switched off the engine behaves exactly as without them. What a managed rule
may use is decided by wazuh_rules.analyze(), which refuses anything this file would skip or ignore.
"""
import glob
import html
import ipaddress
import os
import re
import time
import xml.etree.ElementTree as ET
from collections import defaultdict, deque

PUNCT = r"""\(\)\*\+,\-\.:;<=>\?\[\]!"'#\$%&\|\{\}"""
COMPLIANCE_PREFIXES = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc", "gpg13")
UNSUPPORTED_RULE_TAGS = {"list", "check_diff", "if_fts", "time", "weekday", "global_frequency", "different_srcip",
                         "different_url", "different_srcgeoip", "different_user", "compiled_rule", "same_srcport",
                         "same_dstport", "same_dstip", "different_id", "different_dstip", "same_agent",
                         "same_field", "not_same_field", "different_field", "not_same_user", "not_same_srcip"}


def os_regex(pat):
    """Translate Wazuh OS_Regex to Python re. \\. = any char; [ ] { } . ? are literals; \\w includes - and _."""
    out = []
    i = 0
    n = len(pat)
    while i < n:
        c = pat[i]
        if c == "\\" and i + 1 < n:
            d = pat[i + 1]
            i += 2
            out.append({"w": r"[A-Za-z0-9_\-]", "W": r"[^A-Za-z0-9_\-]", "d": r"[0-9]", "D": r"[^0-9]",
                        "s": r"\s", "S": r"\S", "p": "[" + PUNCT + "]", ".": ".", "t": r"\t"}.get(d, re.escape(d)))
            continue
        if c in "[]{}.?":
            out.append("\\" + c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def os_match(pat):
    """Translate OS_Match (sregex): only ^ $ | and backslash escapes are special."""
    alts = []
    cur = []
    i = 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            cur.append(("lit", pat[i + 1]))
            i += 2
            continue
        if c == "|":
            alts.append(cur)
            cur = []
        else:
            cur.append(("sp" if c in "^$" else "lit", c))
        i += 1
    alts.append(cur)
    parts = []
    for a in alts:
        s = ""
        for k, ch in a:
            s += ch if k == "sp" else re.escape(ch)
        parts.append(s)
    return "|".join(parts)


def _trim_alt(pat):
    """A pattern ending in a bare '|' (the dpkg decoders do: '...startup|') means "this, or nothing", which would match EVERY log line, so every
    unrecognised line was labelled dpkg-decoder. Drop a trailing / leading unescaped '|'. An escaped '\\|' is a literal and is kept."""
    while pat.endswith("|") and not pat.endswith("\\|"):
        pat = pat[:-1]
    while pat.startswith("|"):
        pat = pat[1:]
    return pat


def rx_source(kind, pat):
    """Python regex source for a Wazuh pattern of the given kind (pcre2 | match | regex)."""
    if kind == "pcre2":
        return pat
    pat = _trim_alt(pat)
    return os_match(pat) if kind == "match" else os_regex(pat)


def compile_rx(kind, pat, negate=False):
    return (re.compile(rx_source(kind, pat)), negate)


def _text(e):
    return (e.text or "").strip() if e is not None else ""


def _raw(e):
    """Pattern text: whitespace is significant in Wazuh patterns."""
    return (e.text or "") if e is not None else ""


def _clean(xmltext):
    xmltext = re.sub(r"<!--.*?-->", "", xmltext, flags=re.S)
    return re.sub(r"&(?!(amp|lt|gt|quot|apos|#\d+);)", "&amp;", xmltext)


def _load_xml(path):
    raw = open(path, encoding="utf-8", errors="replace").read()
    raw = re.sub(r"^\s*<\?xml[^>]*\?>", "", raw)
    return ET.fromstring("<root>" + _clean(raw) + "</root>")


class Decoder(object):
    __slots__ = ("name", "parent", "program", "prematch", "prematch_kind", "regexes", "order", "offset", "type")


class Rule(object):
    def __init__(self):
        self.id = ""
        self.level = 0
        self.noalert = False
        self.description = ""
        self.groups = []
        self.mitre = []
        self.if_sid = []
        self.if_group = []
        self.if_matched_sid = []
        self.if_matched_group = []
        self.frequency = 0
        self.timeframe = 0
        self.same = []
        self.decoded_as = []
        self.category = []
        self.checks = []         # (field, compiled, negate)
        self.fields = []         # (name, compiled, negate)
        self.file = ""
        self.maxsize = 0
        self.managed = False
        self.version = 0
        self.raw_checks = []     # (field, kind, pattern as written, negate): what a match explanation shows


class WazuhEngine(object):
    def __init__(self, base_dir, log=None, load_rules=True):
        """load_rules=False (WAZUH_RULES_ENABLED=false) still loads and runs the DECODERS, so events keep their parsed fields (srcip, user, program),
        but no Wazuh rule is loaded or evaluated: analyze() then returns rule=None. The rule files are not touched."""
        self.rules_enabled = load_rules
        self.decoders = []
        self.children = defaultdict(list)    # decoder name -> child decoders
        self.rules = {}
        self.stats = {"decoders": 0, "decoders_skipped": 0, "rules": 0, "rules_skipped": 0, "files": 0,
                      "skip_reasons": defaultdict(int)}
        self.vars = {}
        self.history = defaultdict(lambda: deque(maxlen=2000))   # sid or group -> (t, fields)
        self.tree_children = defaultdict(list)
        self.group_children = defaultdict(list)
        self.roots = []
        self.log = log
        self.has_managed = False
        self._load(base_dir)
        self.base_rules = dict(self.rules)       # the ruleset as loaded from disk: apply_overlay() always starts from here

    def apply_overlay(self, managed=(), disabled=()):
        """Active rules = loaded ruleset, minus `disabled` ids, plus `managed` Rule objects (a managed rule with a built-in id replaces that built-in).
        Correlation history is kept, so reloading rules does not reset running frequency counts."""
        rules = {k: v for k, v in self.base_rules.items() if k not in set(disabled)}
        if self.rules_enabled:
            for r in managed:
                rules[r.id] = r
        self.rules = rules
        self.has_managed = any(r.managed for r in rules.values())
        self._index()

    # ------------------------------------------------------------------ loading
    def _load(self, base):
        files = sorted(glob.glob(os.path.join(base, "rules", "*.xml"))) if self.rules_enabled else []
        for f in files:
            try:
                for v in _load_xml(f).iter("var"):
                    self.vars[v.get("name")] = _text(v)
            except Exception:
                pass
        for f in sorted(glob.glob(os.path.join(base, "decoders", "*.xml"))):
            try:
                self._load_decoders(f)
                self.stats["files"] += 1
            except Exception as e:
                self._warn("decoder file %s: %s" % (os.path.basename(f), e))
        for f in files:
            try:
                self._load_rules(f)
                self.stats["files"] += 1
            except Exception as e:
                self._warn("rule file %s: %s" % (os.path.basename(f), e))
        self._index()
        self.stats["skip_reasons"] = dict(self.stats["skip_reasons"])

    def _warn(self, m):
        if self.log:
            self.log.warning(m)

    def _sub(self, s):
        if "$" in s:
            for k in sorted(self.vars, key=len, reverse=True):
                s = s.replace("$" + k, self.vars[k])
        return s

    def _load_decoders(self, path):
        for d in _load_xml(path).iter("decoder"):
            if d.find("plugin_decoder") is not None:
                self.stats["decoders_skipped"] += 1
                continue
            try:
                o = Decoder()
                o.name = d.get("name")
                o.parent = _text(d.find("parent")) or None
                o.program = None
                pn = d.find("program_name")
                if pn is not None:
                    o.program = re.compile(os_regex(_raw(pn)))
                pms = d.findall("prematch")
                o.prematch = None
                o.prematch_kind = None
                if pms:
                    # several <prematch> tags on one decoder (the dpkg decoders use six) are alternatives: the line matches if ANY of them does
                    srcs = [rx_source("pcre2" if pm.get("type") == "pcre2" else "regex", _raw(pm)) for pm in pms]
                    o.prematch = re.compile(srcs[0] if len(srcs) == 1 else "|".join("(?:%s)" % x for x in srcs))
                    o.prematch_kind = pms[0].get("offset")
                o.regexes = []
                for r in d.findall("regex"):
                    o.regexes.append((compile_rx("pcre2" if r.get("type") == "pcre2" else "regex", _raw(r))[0], r.get("offset")))
                o.order = [x.strip() for x in _text(d.find("order")).split(",") if x.strip()]
                o.type = _text(d.find("type")) or "syslog"
                o.offset = None
                self.decoders.append(o)
                self.stats["decoders"] += 1
            except Exception:
                self.stats["decoders_skipped"] += 1
        self.children.clear()
        for d in self.decoders:
            if d.parent:
                self.children[d.parent].append(d)

    def _load_rules(self, path):
        for grp in _load_xml(path).iter("group"):
            gname = [g for g in (grp.get("name") or "").split(",") if g]
            for r in grp.findall("rule"):
                try:
                    rule = self._parse_rule(r, gname, os.path.basename(path))
                except Exception as e:
                    self.stats["rules_skipped"] += 1
                    self.stats["skip_reasons"]["parse_error"] += 1
                    continue
                if rule is None:
                    continue
                if rule.id in self.rules and r.get("overwrite") != "yes":
                    pass
                self.rules[rule.id] = rule
                self.stats["rules"] += 1

    def _parse_rule(self, r, gname, fname, strict=False):
        for ch in r:
            if ch.tag in UNSUPPORTED_RULE_TAGS:
                self.stats["rules_skipped"] += 1
                self.stats["skip_reasons"]["unsupported:" + ch.tag] += 1
                return None
        o = Rule()
        o.file = fname
        o.id = r.get("id")
        o.level = int(r.get("level", "0"))
        o.noalert = r.get("noalert") == "1"
        o.maxsize = int(r.get("maxsize", "0") or 0)
        o.frequency = int(r.get("frequency", "0") or 0)
        o.timeframe = int(r.get("timeframe", "0") or 0)
        o.groups = list(gname)
        pend = {}
        for ch in r:
            t = ch.tag
            v = self._sub(_raw(ch) if t in ("match", "regex", "field", "url", "id", "status", "action", "user", "extra_data", "program_name", "location", "hostname") else _text(ch))
            neg = ch.get("negate") == "yes"
            typed = {"pcre2": "pcre2", "osregex": "regex", "osmatch": "match"}.get(ch.get("type")) if strict else None
            if t == "description":
                o.description += _raw(ch)
            elif t == "group":
                o.groups += [g for g in v.split(",") if g]
            elif t == "mitre":
                o.mitre += [_text(i) for i in ch.findall("id")]
            elif t == "if_sid":
                o.if_sid += [s.strip() for s in v.split(",") if s.strip()]
            elif t == "if_group":
                o.if_group += [s.strip() for s in v.split(",") if s.strip()]
            elif t == "if_matched_sid":
                o.if_matched_sid += [s.strip() for s in v.split(",") if s.strip()]
            elif t == "if_matched_group":
                o.if_matched_group += [s.strip() for s in v.split(",") if s.strip()]
            elif t in ("same_source_ip", "same_srcip"):
                o.same.append("srcip")
            elif t == "same_user":
                o.same.append("user")
            elif t == "same_id":
                o.same.append("id")
            elif t == "same_location":
                o.same.append("location")
            elif t == "decoded_as":
                o.decoded_as.append(v)
            elif t == "category":
                o.category.append(v)
            elif t == "match":
                k = ("log", typed or "match", neg)
                pend[k] = pend.get(k, "") + v
            elif t == "regex":
                kind = typed or ("pcre2" if ch.get("type") == "pcre2" else "regex")
                k = ("log", kind, neg)
                pend[k] = pend.get(k, "") + v
            elif t in ("srcip", "dstip"):
                o.checks.append((t, ("ip", v), neg))
                o.raw_checks.append((t, "ip", v, neg))
            elif t in ("user", "id", "status", "action", "url", "program_name", "hostname", "location", "protocol",
                       "srcport", "dstport", "system_name", "extra_data"):
                kind = "pcre2" if ch.get("type") == "pcre2" else "match"
                if t == "location" or t == "program_name":
                    kind = "regex" if ch.get("type") != "pcre2" else "pcre2"
                kind = typed or kind
                k = (t, kind, neg)
                pend[k] = pend.get(k, "") + v
            elif t == "field":
                kind = typed or ("pcre2" if ch.get("type") == "pcre2" else "regex")
                o.fields.append((ch.get("name"), compile_rx(kind, v, neg)[0], neg))
                o.raw_checks.append(("field:%s" % ch.get("name"), kind, v, neg))
        for (fld, kind, neg), pat in pend.items():
            o.checks.append((fld, compile_rx(kind, pat, neg)[0], neg))
            o.raw_checks.append((fld, kind, pat, neg))
        o.description = o.description.strip()
        return o

    def _index(self):
        self.tree_children, self.group_children, self.roots = defaultdict(list), defaultdict(list), []
        group_members = defaultdict(list)
        for r in self.rules.values():
            for g in r.groups:
                group_members[g].append(r.id)
        for r in self.rules.values():
            if r.if_sid:
                for p in r.if_sid:
                    self.tree_children[p].append(r)
            elif r.if_group:
                for g in r.if_group:
                    self.group_children[g].append(r)
            elif r.if_matched_sid:
                for p in r.if_matched_sid:
                    self.tree_children[p].append(r)
            elif r.if_matched_group:
                for g in r.if_matched_group:
                    self.group_children[g].append(r)
            else:
                self.roots.append(r)
        # managed rules are tried before built-in siblings (a console rule would otherwise always lose to a built-in sibling with a lower id); built-ins keep their order
        order = lambda x: (0 if x.managed else 1, int(x.id) if x.id.isdigit() else 10 ** 9)
        for lst in list(self.tree_children.values()) + list(self.group_children.values()) + [self.roots]:
            lst.sort(key=order)

    # ------------------------------------------------------------------ decoding
    PRE_SYSLOG = re.compile(r"^(?:(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d(?:\s+\d{4})?)|(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?))\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$", re.S)

    def predecode(self, full_log):
        m = self.PRE_SYSLOG.match(full_log)
        if m:
            return {"hostname": m.group(3), "program_name": m.group(4), "pid": m.group(5), "log": m.group(6)}
        m = re.match(r"^([^\s:\[]+)(?:\[(\d+)\])?:\s(.*)$", full_log, re.S)
        if m:
            return {"hostname": "", "program_name": m.group(1), "pid": m.group(2), "log": m.group(3)}
        return {"hostname": "", "program_name": "", "pid": None, "log": full_log}

    def decode(self, pre):
        log = pre["log"]
        prog = pre["program_name"]
        for d in self.decoders:
            if d.parent:
                continue
            if d.program is not None and not d.program.search(prog):
                continue
            pos = 0
            if d.prematch is not None:
                m = d.prematch.search(log)
                if not m:
                    continue
                pos = m.end()
            elif d.program is None:
                continue
            fields = {}
            name = d.name
            kids = self.children.get(d.name, [])
            matched_child = False
            for c in kids:
                if c.prematch is None and c.regexes and c.regexes[0][1] == "after_regex":
                    continue   # continuation sibling: only evaluated after a same-named decoder matched
                got = self._try_child(c, log, pos, fields, prog)
                if got:
                    matched_child = True
                    name = d.name
                    # sibling decoders with the same name accumulate fields (Wazuh semantics)
                    for c2 in kids:
                        if c2 is not c and c2.name == c.name:
                            self._try_child(c2, log, pos, fields, prog)
                    break
            if d.regexes and not matched_child:
                self._extract(d, log, pos, fields)
            return name, fields, d.type
        return None, {}, "syslog"

    def _try_child(self, c, log, parent_pos, fields, prog):
        if c.program is not None and not c.program.search(prog):
            return False
        tmp = {}
        if c.prematch is not None:
            ps = parent_pos if c.prematch_kind == "after_parent" else 0
            m = c.prematch.search(log[ps:])
            if not m:
                return False
            pm_end = ps + m.end()
        else:
            pm_end = parent_pos
        if c.regexes:
            if not self._extract(c, log, parent_pos, tmp, prematch_end=pm_end):
                return False
        fields.update(tmp)
        for g in self.children.get(c.name, []):
            if self._try_child(g, log, pm_end, fields, prog):
                break
        return True

    def _extract(self, d, log, parent_pos, fields, prematch_end=None):
        vals = []
        prev_end = 0
        for rx, off in d.regexes:
            if off == "after_parent":
                s = parent_pos
            elif off == "after_prematch" and prematch_end is not None:
                s = prematch_end
            elif off == "after_regex":
                s = prev_end
            else:
                s = 0
            m = rx.search(log[s:])
            if not m:
                return False
            vals += [g for g in m.groups() if g is not None]
            prev_end = s + m.end()
        for k, v in zip(d.order, vals):
            fields[k] = v
        return True

    # ------------------------------------------------------------------ evaluation
    def context(self, full_log, location=""):
        """Predecode + decode one line into the values rule conditions are checked against. -> (predecoded, decoder name, decoded fields, ctx)"""
        pre = self.predecode(full_log)
        dname, fields, cat = self.decode(pre)
        ctx = {"log": pre["log"], "full_log": full_log, "program_name": pre["program_name"], "hostname": pre["hostname"],
               "location": location, "srcip": fields.get("srcip", ""), "dstip": fields.get("dstip", ""),
               "user": fields.get("dstuser") or fields.get("user") or fields.get("srcuser") or "",
               "id": fields.get("id", ""), "status": fields.get("status", ""), "action": fields.get("action", ""),
               "url": fields.get("url", ""), "protocol": fields.get("protocol", ""), "srcport": fields.get("srcport", ""),
               "dstport": fields.get("dstport", ""), "system_name": fields.get("system_name", ""),
               "extra_data": fields.get("extra_data", ""), "fields": fields, "decoder": dname, "category": cat}
        return pre, dname, fields, ctx

    def analyze(self, full_log, location="", now=None, event_id=""):
        now = now or time.time()
        pre, dname, fields, ctx = self.context(full_log, location)
        ctx["event_id"], ctx["correlated"] = event_id, {}
        rule, chain, best = None, [], None
        for r in self.roots:
            c2 = []
            res = self._eval(r, ctx, now, c2)
            if res is None:
                continue
            rank = (1 if self.has_managed and any(x.managed for x in c2) else 0, len(c2))      # a chain holding a managed rule wins, then the longest chain (as before)
            if best is None or rank > best:
                rule, chain, best = res, c2, rank
        if rule is not None:
            self._record(chain, ctx, now)
        out_fields = {k: v for k, v in fields.items()}
        return {"decoder": dname, "fields": out_fields, "rule": rule, "ctx": ctx, "program": pre["program_name"],
                "message": pre["log"], "hostname": pre["hostname"], "chain": chain}

    # ------------------------------------------------------------------ explanation (deterministic: what was compared, and the value it was compared with)
    @staticmethod
    def explain_rule(r, ctx):
        """[{field, kind, pattern, negate, value, found, passed}] for every condition of one rule against one decoded line. Passing and failing conditions are both listed."""
        out = []

        def add(field, kind, pattern, neg, value, hit, found=""):
            out.append({"field": field, "kind": kind, "pattern": str(pattern)[:200], "negate": bool(neg), "value": str(value or "")[:200], "found": str(found)[:200], "passed": bool(hit) != bool(neg)})
        if r.maxsize:
            add("log size", "maxsize", "> %d" % r.maxsize, False, len(ctx["full_log"]), len(ctx["full_log"]) > r.maxsize)
        if r.decoded_as:
            add("decoder", "decoded_as", "|".join(r.decoded_as), False, ctx["decoder"], ctx["decoder"] in r.decoded_as)
        if r.category:
            add("decoder type", "category", "|".join(r.category), False, ctx["category"], ctx["category"] in r.category)
        compiled = [(f, c, n) for f, c, n in r.checks] + [("field:%s" % f, c, n) for f, c, n in r.fields]
        shown = {(f, n): (k, p) for f, k, p, n in r.raw_checks}
        for fld, cmp_, neg in compiled:
            kind, pattern = shown.get((fld, neg), ("", getattr(cmp_, "pattern", cmp_[1] if isinstance(cmp_, tuple) else "")))
            val = ctx["fields"].get(fld[6:], "") if fld.startswith("field:") else (ctx["log"] if fld == "log" else ctx.get(fld, ""))
            if isinstance(cmp_, tuple):
                add(fld, kind or "ip", pattern, neg, val, WazuhEngine._ip_match(cmp_[1], val))
                continue
            m = cmp_.search(val) if (val or fld == "log") else None
            add(fld, kind, pattern, neg, val, m is not None, m.group(0) if m is not None else "")
        return out

    def explain_chain(self, res, limit=6):
        """Why one analyze() result matched: each rule of the winning chain (parent first) with its conditions, relations and correlation."""
        ctx = res["ctx"]
        out = []
        for r in res["chain"][-limit:]:
            e = {"rule_id": r.id, "level": r.level, "managed": r.managed, "conditions": self.explain_rule(r, ctx)[:12]}
            for k in ("if_sid", "if_group", "if_matched_sid", "if_matched_group"):
                if getattr(r, k):
                    e[k] = getattr(r, k)[:10]
            if r.if_matched_sid or r.if_matched_group:
                e["correlation"] = {"frequency": r.frequency, "timeframe_s": r.timeframe or 60, "same": list(r.same),
                                    "earlier_event_ids": [x for x in ctx.get("correlated", {}).get(r.id, []) if x][-20:]}
            out.append(e)
        return out

    def _own_match(self, r, ctx):
        if r.maxsize and len(ctx["full_log"]) <= r.maxsize:
            return False
        if r.decoded_as and ctx["decoder"] not in r.decoded_as:
            return False
        if r.category and ctx["category"] not in r.category:
            return False
        for fld, cmp_, neg in r.checks:
            val = ctx["log"] if fld == "log" else ctx.get(fld, "")
            if isinstance(cmp_, tuple):  # ip
                ok = self._ip_match(cmp_[1], val)
            else:
                if fld not in ("log",) and not val:
                    ok = False
                else:
                    ok = cmp_.search(val) is not None
            if ok == neg:
                return False
        for name, rx, neg in r.fields:
            val = ctx["fields"].get(name, "")
            ok = bool(val) and rx.search(val) is not None
            if ok == neg:
                return False
        return True

    @staticmethod
    def _ip_match(spec, val):
        if not val:
            return False
        for part in spec.split("|"):
            part = part.strip()
            neg = part.startswith("!")
            part = part.lstrip("!")
            try:
                hit = ipaddress.ip_address(val) in ipaddress.ip_network(part, strict=False) if "/" in part else val == part
            except ValueError:
                hit = val == part
            if hit != neg:
                return True
        return False

    def _eval(self, r, ctx, now, chain):
        if not self._own_match(r, ctx):
            return None
        if r.if_matched_sid or r.if_matched_group:
            if not self._freq_ok(r, ctx, now):
                return None
        chain.append(r)
        kids = list(self.tree_children.get(r.id, []))
        for g in r.groups:
            kids += self.group_children.get(g, [])
        for k in kids:
            if k in chain:       # a rule that is its own descendant (if_group naming its own group) must not recurse for ever
                continue
            res = self._eval(k, ctx, now, chain)
            if res is not None:
                return res
        return r

    def _freq_ok(self, r, ctx, now):
        keys = r.if_matched_sid + ["g:" + g for g in r.if_matched_group]
        n, seen = 0, []
        for k in keys:
            for t, f in self.history.get(k, ()):
                if now - t > (r.timeframe or 60):
                    continue
                if all(f.get(s) == ctx.get(s) for s in r.same):
                    n += 1
                    seen.append(f.get("event_id", ""))
        ok = n >= max(r.frequency - 1, 1)
        if ok and "correlated" in ctx:
            ctx["correlated"][r.id] = seen[-20:]
        return ok

    def _record(self, chain, ctx, now):
        snap = {"srcip": ctx["srcip"], "user": ctx["user"], "id": ctx["id"], "location": ctx["location"], "event_id": ctx.get("event_id", "")}
        for r in chain:
            self.history[r.id].append((now, snap))
            for g in r.groups:
                self.history["g:" + g].append((now, snap))

    @staticmethod
    def split_groups(groups):
        comp = [g for g in groups if g.startswith(COMPLIANCE_PREFIXES)]
        return [g for g in groups if g not in comp], comp
