"""ECS mapping (docs/ecs.md): turns backend/schemas/ecs_mapping.json into the ClickHouse views siem.events_ecs / siem.alerts_ecs, and validates the mapping.

PURE: no database, no network. The spec is the only place that says which stored value becomes which ECS field; the views (migration 031) are GENERATED from it, so they cannot drift (a test compares the committed
migration with `migration_sql()`), and `validate()` checks every field against the official ECS definition (names, types, array-ness, allowed values) and against what is really stored (table columns, documented
data paths). An ECS field is only produced when the source really has the value: otherwise it is NULL (or an empty array) and omitted from documents.

    python -m siemcommon.ecsmap check            validate the spec against the ECS subset and the tables; exit 1 with the problems
    python -m siemcommon.ecsmap sql              print migration 031
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMAS = next((p for p in (os.environ.get("SCHEMA_DIR", ""), "/srv/schemas", os.path.join(HERE, "..", "..", "..", "schemas")) if p and os.path.isfile(os.path.join(p, "ecs_mapping.json"))), "/srv/schemas")
FORMAT = "kavach-ecs-mapping/1"
STRING_TYPES = ("keyword", "match_only_text", "wildcard", "text", "constant_keyword")
ARRAY_BUILDERS = {"classify.category", "classify.type", "threat.technique", "threat.subtechnique", "related.ip", "related.user", "related.hosts", "tags.alert"}
# the stored columns each builder reads (for the "every column is mapped or explained" check)
BUILDER_COLUMNS = {
    "dataset": ["family"], "classify.category": ["family", "@groups", "data"], "classify.type": ["family", "@groups", "data"], "classify.outcome": ["family", "@groups", "data"],
    "file.name": ["data"], "file.directory": ["data"], "threat.framework": ["mitre_ids"], "threat.technique": ["mitre_ids"], "threat.subtechnique": ["mitre_ids"],
    "related.ip": ["src_ip", "dst_ip"], "related.user": ["user"], "related.hosts": ["hostname"], "synthetic": ["synthetic"], "tags.alert": ["groups", "compliance"],
}
BUILDER_OUT = {"dataset": "keyword", "classify.outcome": "keyword", "file.name": "keyword", "file.directory": "keyword", "threat.framework": "keyword", "synthetic": "boolean",
               "classify.category": "keyword", "classify.type": "keyword", "threat.technique": "keyword", "threat.subtechnique": "keyword", "related.ip": "ip", "related.user": "keyword",
               "related.hosts": "keyword", "tags.alert": "keyword"}


class SpecError(Exception):
    pass


def load_spec(path=None):
    path = path or os.path.join(SCHEMAS, "ecs_mapping.json")
    with open(path) as f:
        spec = json.load(f)
    if spec.get("format") != FORMAT:
        raise SpecError("format must be %s" % FORMAT)
    return spec


def load_subset(path=None):
    path = path or os.path.join(SCHEMAS, "ecs_subset.json")
    with open(path) as f:
        return json.load(f)


# ------------------------------------------------------------------ table columns (parsed from the migrations, so the check follows the real schema)
def table_columns(sql_text, table):
    """{column: kind} for `CREATE TABLE ... siem.<table> (...)`; kind is string | array | int | date | other"""
    m = re.search(r"CREATE TABLE IF NOT EXISTS siem\.%s\s*\((.*?)\)\s*ENGINE" % re.escape(table), sql_text, re.S)
    if not m:
        raise SpecError("table siem.%s not found in the migration text" % table)
    out = {}
    for line in m.group(1).splitlines():
        line = re.sub(r"--.*", "", line).strip().rstrip(",")
        mm = re.match(r"^(\w+)\s+(.+?)(?:\s+CODEC\(.*\))?$", line)
        if not mm or mm.group(1).upper() in ("INDEX", "PROJECTION"):
            continue
        t = mm.group(2)
        kind = "array" if t.startswith("Array(") else "date" if t.startswith("DateTime") else "int" if re.match(r"^U?Int\d+$", t) else "string" if re.search(r"String", t) else "other"
        out[mm.group(1)] = kind
    return out


# ------------------------------------------------------------------ SQL building
def lit(s):
    return "'" + str(s).replace("\\", "\\\\").replace("'", "\\'") + "'"


def quote(name):
    return "`%s`" % name


def jpath(keys):
    return ", ".join(lit(k) for k in keys)


def fam_in(families):
    return "family IN (%s)" % ", ".join(lit(f) for f in families)


def ip_ok(col):
    return "if(isIPv4String(%s) OR isIPv6String(%s), %s, NULL)" % (col, col, col)


def data_expr(keys, ecs_type):
    if ecs_type == "long":
        return "toInt64OrNull(trim(BOTH '\"' FROM JSONExtractRaw(data, %s)))" % jpath(keys)
    if ecs_type == "boolean":
        return "JSONExtract(data, %s, 'Nullable(Bool)')" % jpath(keys)
    return "nullIf(JSONExtractString(data, %s), '')" % jpath(keys)


def split_paths(data):
    """["a","b"] -> [["a","b"]] (one path); [["a"],["b"]] -> two paths"""
    return data if data and isinstance(data[0], list) else [data]


def condition(rule, groups_col, has_family):
    parts = []
    if rule.get("family"):
        parts.append(fam_in(rule["family"]))
    if rule.get("group_any"):
        parts.append("hasAny(%s, [%s])" % (groups_col, ", ".join(lit(g) for g in rule["group_any"])))
    d = rule.get("data")
    if d:
        ex = "JSONExtractString(data, %s)" % jpath(d["path"])
        parts.append("%s = %s" % (ex, lit(d["equals"])) if "equals" in d else "%s IN (%s)" % (ex, ", ".join(lit(x) for x in d["in"])))
    return " AND ".join(parts) if parts else "1"


def classify_expr(rules, kind, groups_col, has_family):
    arms = []
    for r in rules:
        v = r.get(kind)
        if v is None:
            continue
        arms.append("%s, %s" % (condition(r, groups_col, has_family), ("[%s]" % ", ".join(lit(x) for x in v)) if isinstance(v, list) else lit(v)))
    default = "NULL" if kind == "outcome" else "emptyArrayString()"
    return "multiIf(%s, %s)" % (", ".join(arms), default) if arms else default


def entry_expr(e, ecs_type, view, spec):
    """the SQL expression of ONE spec entry for this view (NULL / empty array outside its families)"""
    v = spec["views"][view]
    fam = e.get("families")
    ctype = e.get("custom") or ecs_type
    if "const" in e:
        return lit(e["const"])
    if "const_for" in e:
        return "if(%s, %s, NULL)" % (fam_in(fam), lit(e["const_for"]))
    if "col" in e:
        c = e["col"]
        if ctype == "date":
            x = c
        elif ctype == "long":
            x = "nullIf(toInt64(%s), 0)" % c if e.get("zero_null") else "toInt64(%s)" % c
        else:
            x = "nullIf(%s, '')" % c
        conds = []
        if fam:
            conds.append(fam_in(fam))
        if e.get("when_col"):
            conds.append("startsWith(%s, %s)" % (e["when_col"]["col"], lit(e["when_col"]["starts_with"])))
        return "if(%s, %s, NULL)" % (" AND ".join(conds), x) if conds else x
    if "ip" in e:
        x = ip_ok(e["ip"])
        return "if(%s, %s, NULL)" % (fam_in(fam), x) if fam else x
    if "array" in e:
        return e["array"]
    if "data" in e:
        xs = [data_expr(p, ctype) for p in split_paths(e["data"])]
        x = xs[0] if len(xs) == 1 else "coalesce(%s)" % ", ".join(xs)
        conds = [fam_in(fam)] if fam else []
        if e.get("when_data"):
            conds.append("startsWith(JSONExtractString(data, %s), %s)" % (jpath(e["when_data"]["path"]), lit(e["when_data"]["starts_with"])))
        return "if(%s, %s, NULL)" % (" AND ".join(conds), x) if conds else x
    b = e["builder"]
    g = v["groups_column"]
    if b == "dataset":
        return "concat('kavach.', family)"
    if b.startswith("classify."):
        return classify_expr(spec["classify"][view], b.split(".", 1)[1], g, v["has_family"])
    p = "JSONExtractString(data, 'path')"
    if b == "file.name":
        x = "nullIf(extract(%s, %s), '')" % (p, lit(r"([^/\\]+)$"))
        return "if(%s, %s, NULL)" % (fam_in(fam), x) if fam else x
    if b == "file.directory":
        rx = lit(r"[/\\][^/\\]*$")
        x = "multiIf(%s = '', NULL, NOT match(%s, %s), NULL, replaceRegexpOne(%s, %s, '') = '', substring(%s, 1, 1), replaceRegexpOne(%s, %s, ''))" % (p, p, lit(r"[/\\]"), p, rx, p, p, rx)
        return "if(%s, %s, NULL)" % (fam_in(fam), x) if fam else x
    if b == "threat.framework":
        return "if(empty(mitre_ids), NULL, 'MITRE ATT&CK')"
    if b == "threat.technique":
        return "arrayDistinct(arrayMap(x -> splitByChar('.', x)[1], mitre_ids))"
    if b == "threat.subtechnique":
        return "arrayFilter(x -> position(x, '.') > 0, mitre_ids)"
    if b == "related.ip":
        return "arrayDistinct(arrayFilter(x -> x != '', [ifNull(%s, ''), ifNull(%s, '')]))" % (ip_ok("src_ip"), ip_ok("dst_ip"))
    if b == "related.user":
        return "if(user = '', emptyArrayString(), [user])"
    if b == "related.hosts":
        return "if(hostname = '', emptyArrayString(), [hostname])"
    if b == "synthetic":
        return "CAST(synthetic = 1 AS Bool)"
    if b == "tags.alert":
        return "arrayConcat(groups, compliance)"
    raise SpecError("unknown builder %s" % b)


def ecs_type_of(e, subset):
    if e.get("custom"):
        return e["custom"]
    return subset["fields"][e["ecs"]]["type"]


def view_sql(spec, subset, which, db="siem"):
    v = spec["views"][which]
    order, groups = [], {}
    for e in spec["fields"][which]:
        if e["ecs"] not in groups:
            order.append(e["ecs"])
            groups[e["ecs"]] = []
        groups[e["ecs"]].append(e)
    cols = []
    for name in order:
        es = groups[name]
        xs = [entry_expr(e, ecs_type_of(e, subset), which, spec) for e in es]
        is_array = (es[0].get("array") is not None) or (es[0].get("builder") in ARRAY_BUILDERS)
        expr = xs[0] if len(xs) == 1 else ("arrayConcat(%s)" % ", ".join(xs) if is_array else "coalesce(%s)" % ", ".join(xs))
        cols.append("    %s AS %s" % (expr, quote(name)))
    return "CREATE OR REPLACE VIEW %s.%s AS\nSELECT\n%s\nFROM %s.%s" % (db, v["view"], ",\n".join(cols), db, v["table"])


def migration_sql(spec=None, subset=None):
    spec, subset = spec or load_spec(), subset or load_subset()
    return ("-- ECS views (docs/ecs.md). GENERATED from backend/schemas/ecs_mapping.json by siemcommon.ecsmap (python -m siemcommon.ecsmap sql): do not edit by hand, a test fails if this file and the spec disagree.\n"
            "-- ECS %s. Storage is unchanged: these are plain views, read with the caller's own privileges (siem_api already has SELECT on siem.*).\n\n"
            "%s;\n\n%s;\n" % (spec["ecs_version"], view_sql(spec, subset, "events"), view_sql(spec, subset, "alerts")))


# ------------------------------------------------------------------ validation
def validate(spec, subset, columns, data_fields, families):
    """columns: {"events": {col: kind}, "alerts": {...}}; data_fields: custom_rules.DATA_FIELDS; families: custom_rules.FAMILIES. -> [problems]"""
    errs = []
    if spec.get("ecs_version") != subset.get("version"):
        errs.append("the spec is for ECS %s but the snapshot is %s" % (spec.get("ecs_version"), subset.get("version")))
    allowed = {f: set(x.get("allowed", [])) for f, x in subset["fields"].items()}
    data_ok = {}
    for fam, paths in data_fields.items():
        data_ok[fam] = {p[len("data."):] for p in paths}

    def path_ok(fam, keys):
        dotted = ".".join(keys)
        for allowed_path in data_ok.get(fam, ()):
            if allowed_path == dotted or (allowed_path.endswith(".<name>") and dotted.startswith(allowed_path[:-6]) and "." not in dotted[len(allowed_path) - 6:]):
                return True
        return False

    for which in ("events", "alerts"):
        cols = columns[which]
        v = spec["views"][which]
        used = set()
        seen_fam = {}
        for e in spec["fields"][which]:
            name, where = e.get("ecs", "?"), "%s.%s" % (which, e.get("ecs", "?"))
            custom = e.get("custom")
            if custom:
                if not name.startswith("kavach."):
                    errs.append("%s: a custom field must live under kavach.*" % where)
                if name.split(".")[0] in subset.get("namespaces", []):
                    errs.append("%s: its top-level name is an ECS namespace; custom fields must not collide with ECS" % where)
                if custom not in ("keyword", "boolean", "long"):
                    errs.append("%s: custom type %s is not supported" % (where, custom))
                ftype, is_arr = custom, False
            else:
                f = subset["fields"].get(name)
                if f is None:
                    errs.append("%s: not an ECS %s field (or missing from ecs_subset.json: run scripts/ecs-snapshot.py)" % (where, subset.get("version")))
                    continue
                ftype, is_arr = f["type"], f["array"]
            kinds = [k for k in ("const", "const_for", "col", "ip", "array", "data", "builder") if k in e]
            if len(kinds) != 1:
                errs.append("%s: exactly one of const, const_for, col, ip, array, data, builder is required (found %s)" % (where, kinds))
                continue
            kind = kinds[0]
            produces_array = kind == "array" or (kind == "builder" and e["builder"] in ARRAY_BUILDERS)
            if produces_array != is_arr:
                errs.append("%s: ECS says %s but the mapping produces %s" % (where, "an array" if is_arr else "a single value", "an array" if produces_array else "a single value"))
            if kind == "builder":
                b = e["builder"]
                if b not in BUILDER_COLUMNS:
                    errs.append("%s: unknown builder %s" % (where, b))
                    continue
                if not spec.get("builders", {}).get(b):
                    errs.append("%s: builder %s has no description under builders (the console explains derived fields from it)" % (where, b))
                for c in BUILDER_COLUMNS[b]:
                    used.add(v["groups_column"] if c == "@groups" else c)
                if b.startswith("classify."):
                    if b == "classify.outcome" and ftype != "keyword" or not b.startswith("classify.outcome") and name not in ("event.category", "event.type"):
                        errs.append("%s: builder %s does not produce this field" % (where, b))
                    if b == "classify.outcome" and name != "event.outcome":
                        errs.append("%s: builder %s does not produce this field" % (where, b))
                if BUILDER_OUT.get(b) != ("keyword" if ftype in STRING_TYPES else ftype) and not (b in ("classify.category", "classify.type") and ftype in STRING_TYPES):
                    errs.append("%s: builder %s makes %s but ECS wants %s" % (where, b, BUILDER_OUT.get(b), ftype))
            if kind in ("col", "ip", "array"):
                c = e[kind]
                used.add(c)
                if c not in cols:
                    errs.append("%s: the stored column %s does not exist in siem.%s" % (where, c, v["table"]))
                else:
                    ck = cols[c]
                    if kind == "col" and ftype in STRING_TYPES + ("keyword",) and ck != "string":
                        errs.append("%s: column %s is %s, not text" % (where, c, ck))
                    if kind == "col" and ftype == "long" and ck != "int":
                        errs.append("%s: column %s is %s, not an integer" % (where, c, ck))
                    if kind == "col" and ftype == "date" and ck != "date":
                        errs.append("%s: column %s is %s, not a time" % (where, c, ck))
                    if kind == "ip" and ck != "string":
                        errs.append("%s: column %s is %s, not text" % (where, c, ck))
                    if kind == "array" and ck != "array":
                        errs.append("%s: column %s is %s, not an array" % (where, c, ck))
                if kind == "ip" and ftype != "ip":
                    errs.append("%s: only an ECS ip field can use ip" % where)
                if kind == "ip" and e.get("families"):
                    pass
            if e.get("when_col"):
                used.add(e["when_col"]["col"])
            if kind == "data":
                used.add("data")
                if not v["has_family"]:
                    errs.append("%s: data paths only exist on events" % where)
                if not e.get("families"):
                    errs.append("%s: a data path must name the families it belongs to" % where)
                for p in split_paths(e["data"]):
                    for fam in e.get("families", []):
                        if fam not in families:
                            errs.append("%s: unknown family %s" % (where, fam))
                        elif not path_ok(fam, p):
                            errs.append("%s: data.%s is not a documented field of family %s (custom_rules.DATA_FIELDS)" % (where, ".".join(p), fam))
                if ftype not in STRING_TYPES + ("long", "boolean", "keyword"):
                    errs.append("%s: cannot extract a %s from data" % (where, ftype))
            if e.get("when_data"):
                if not e.get("families") or not all(path_ok(fam, e["when_data"]["path"]) for fam in e["families"]):
                    errs.append("%s: when_data names a path that is not documented for these families" % where)
            for fam in e.get("families", []):
                if fam not in families:
                    errs.append("%s: unknown family %s" % (where, fam))
            if "const" in e and name == "event.kind" and e["const"] not in allowed["event.kind"]:
                errs.append("%s: %s is not an allowed event.kind" % (where, e["const"]))
            if name == "ecs.version" and e.get("const") != spec["ecs_version"]:
                errs.append("%s: must equal the spec's ecs_version" % where)
            # two entries for one field may only overlap if they cannot both apply
            fams = set(e.get("families") or ["*"])
            prev = seen_fam.setdefault(name, [])
            if prev and ("*" in fams or any("*" in p or p & fams for p in prev)):
                errs.append("%s: two entries can apply to the same family" % where)
            prev.append(fams)
        for rule in spec["classify"][which]:
            for k, field in (("category", "event.category"), ("type", "event.type"), ("outcome", "event.outcome")):
                vals = rule.get(k)
                if vals is None:
                    continue
                for x in (vals if isinstance(vals, list) else [vals]):
                    if x not in allowed[field]:
                        errs.append("classify.%s: %r is not an allowed %s (ECS %s)" % (which, x, field, sorted(allowed[field])))
            for fam in rule.get("family", []):
                if fam not in families:
                    errs.append("classify.%s: unknown family %s" % (which, fam))
                d = rule.get("data")
                if d and not path_ok(fam, d["path"]):
                    errs.append("classify.%s: data.%s is not documented for %s" % (which, ".".join(d["path"]), fam))
            if not v["has_family"] and rule.get("family"):
                errs.append("classify.%s: alerts have no family" % which)
        names = {e["ecs"] for e in spec["fields"][which]}
        for n in sorted(names):
            clash = sorted(m for m in names if m.startswith(n + "."))
            if clash:
                errs.append("%s: %s is both a field and the parent of %s (a nested document cannot hold both)" % (which, n, ", ".join(clash)))
        unmapped = set(spec["unmapped"].get(which, {}))
        for c in cols:
            if c not in used and c not in unmapped:
                errs.append("%s: the stored column %s is neither mapped nor explained under unmapped" % (which, c))
        for c in unmapped:
            if re.match(r"^[a-z_]+$", c) and c not in cols:
                errs.append("%s: unmapped names %s, which is not a column" % (which, c))
    return errs


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "check"
    spec, subset = load_spec(), load_subset()
    if cmd == "sql":
        sys.stdout.write(migration_sql(spec, subset))
        return 0
    sys.path.insert(0, os.path.join(HERE, "..", "..", "processor"))
    import custom_rules
    mig = os.path.join(HERE, "..", "..", "..", "..", "db", "clickhouse", "migrations", "001_core.sql")
    text = open(mig).read()
    cols = {"events": table_columns(text, "events"), "alerts": table_columns(text, "alerts")}
    errs = validate(spec, subset, cols, custom_rules.DATA_FIELDS, custom_rules.FAMILIES)
    for e in errs:
        print("PROBLEM:", e)
    print("%d problem(s)" % len(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
