"""ECS mapping (backend/schemas/ecs_mapping.json, siemcommon/ecsmap.py, migration 031): the spec is valid against the official ECS definition and the real tables, the validator rejects wrong specs,
and the committed migration is exactly what the spec generates. Pure: no database (the live check is backend/tests/ecs_checks.py)."""
import copy
import json
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
for sub in ("common", "processor"):
    sys.path.insert(0, os.path.join(ROOT, "backend", "services", sub))
from siemcommon import ecsmap as E  # noqa: E402
import custom_rules  # noqa: E402

SPEC = E.load_spec(os.path.join(ROOT, "backend", "schemas", "ecs_mapping.json"))
SUBSET = E.load_subset(os.path.join(ROOT, "backend", "schemas", "ecs_subset.json"))
CORE = open(os.path.join(ROOT, "db", "clickhouse", "migrations", "001_core.sql")).read()
COLS = {"events": E.table_columns(CORE, "events"), "alerts": E.table_columns(CORE, "alerts")}


def problems(spec=SPEC, subset=SUBSET, cols=COLS):
    return E.validate(spec, subset, cols, custom_rules.DATA_FIELDS, custom_rules.FAMILIES)


def mutated(fn):
    s = copy.deepcopy(SPEC)
    fn(s)
    return s


def entry(s, which, ecs, i=0):
    return [e for e in s["fields"][which] if e["ecs"] == ecs][i]


# ------------------------------------------------------------------ the real spec
def test_the_spec_is_valid_against_ecs_the_tables_and_the_documented_data_paths():
    assert problems() == []


def test_the_table_parser_reads_the_real_columns_and_kinds():
    assert COLS["events"]["ts"] == "date" and COLS["events"]["severity"] == "int" and COLS["events"]["rule_groups"] == "array" and COLS["events"]["message"] == "string" and COLS["events"]["family"] == "string"
    assert COLS["alerts"]["level"] == "int" and COLS["alerts"]["groups"] == "array" and "context" in COLS["alerts"] and "family" not in COLS["alerts"]


def test_the_snapshot_has_exactly_what_the_spec_uses_and_says_where_it_came_from():
    used = {e["ecs"] for fs in SPEC["fields"].values() for e in fs if not e.get("custom")} | {"event.category", "event.type", "event.outcome", "event.kind"}
    assert set(SUBSET["fields"]) == used
    assert SUBSET["version"] == SPEC["ecs_version"] == "8.17.0" and "v8.17.0" in SUBSET["source"] and re.match(r"^[0-9a-f]{64}$", SUBSET["source_sha256"])
    assert SUBSET["fields"]["event.category"]["allowed"] and "authentication" in SUBSET["fields"]["event.category"]["allowed"] and SUBSET["fields"]["threat.technique.id"]["array"] is True


def test_custom_fields_live_under_kavach_and_never_collide_with_ecs():
    custom = [e["ecs"] for fs in SPEC["fields"].values() for e in fs if e.get("custom")]
    assert custom and all(c.startswith("kavach.") for c in custom) and "kavach" not in SUBSET["namespaces"]


# ------------------------------------------------------------------ the validator rejects wrong specs (each rule is proven to fire)
@pytest.mark.parametrize("name,fn,needle", [
    ("an invented ECS field", lambda s: entry(s, "events", "host.name").update(ecs="host.nme"), "not an ECS"),
    ("a single value mapped to an ECS array", lambda s: entry(s, "events", "tags").update(array=None, col="message") or entry(s, "events", "tags").pop("array"), "ECS says an array"),
    ("an array mapped to a single-value field", lambda s: (entry(s, "events", "host.name").pop("col"), entry(s, "events", "host.name").update(array="rule_groups")), "ECS says a single value"),
    ("a column that does not exist", lambda s: entry(s, "events", "host.name").update(col="hostnme"), "does not exist"),
    ("a text column mapped to an ECS long", lambda s: (entry(s, "events", "event.severity").update(col="message")), "not an integer"),
    ("an integer column mapped to ECS keyword text", lambda s: entry(s, "events", "event.module").update(col="severity"), "not text"),
    ("a non-time column for a date", lambda s: entry(s, "events", "@timestamp").update(col="event_id"), "not a time"),
    ("an undocumented data path", lambda s: entry(s, "events", "file.path").update(data=["pathh"]), "not a documented field"),
    ("a data path on the wrong family", lambda s: entry(s, "events", "file.path").update(families=["log"]), "not a documented field"),
    ("an unknown family", lambda s: entry(s, "events", "file.path").update(families=["fim", "nope"]), "unknown family nope"),
    ("a data path with no family", lambda s: entry(s, "events", "file.path").pop("families"), "must name the families"),
    ("data paths on alerts", lambda s: s["fields"]["alerts"].append({"ecs": "file.path", "data": ["path"], "families": ["fim"]}), "only exist on events"),
    ("two sources for one field in the same family", lambda s: s["fields"]["events"].append({"ecs": "event.action", "data": ["change"], "families": ["fim"]}), "same family"),
    ("a forbidden event.category value", lambda s: s["classify"]["events"][0].update(category=["files"]), "not an allowed event.category"),
    ("a forbidden event.type value", lambda s: s["classify"]["events"][0].update(type=["created"]), "not an allowed event.type"),
    ("a forbidden event.outcome value", lambda s: s["classify"]["events"][4].update(outcome="fail"), "not an allowed event.outcome"),
    ("a forbidden event.kind", lambda s: entry(s, "events", "event.kind").update(const="log"), "not an allowed event.kind"),
    ("a wrong ecs.version", lambda s: entry(s, "events", "ecs.version").update(const="1.2.3"), "must equal"),
    ("an ECS-version mismatch with the snapshot", lambda s: s.update(ecs_version="9.0.0"), "snapshot is"),
    ("a custom field outside kavach", lambda s: entry(s, "events", "kavach.family").update(ecs="myfield.family"), "must live under kavach"),
    ("a custom field inside an ECS namespace", lambda s: entry(s, "events", "kavach.family").update(ecs="host.family"), "must live under kavach"),
    ("a custom field with a made-up type", lambda s: entry(s, "events", "kavach.family").update(custom="geo_point"), "not supported"),
    ("a column that is neither mapped nor explained", lambda s: s["unmapped"]["events"].pop("decoder"), "neither mapped nor explained"),
    ("an unmapped entry naming no column", lambda s: s["unmapped"]["events"].update(decodr="x"), "not a column"),
    ("a builder that does not exist", lambda s: entry(s, "events", "event.dataset").update(builder="nope"), "unknown builder"),
    ("a builder for the wrong field", lambda s: entry(s, "events", "event.outcome").update(builder="classify.category"), "does not produce"),
    ("two sources at once", lambda s: entry(s, "events", "host.name").update(builder="dataset"), "exactly one"),
    ("ip on a non-ip field", lambda s: (entry(s, "events", "host.name").pop("col"), entry(s, "events", "host.name").update(ip="src_ip")), "only an ECS ip field"),
    ("classify on an unknown family", lambda s: s["classify"]["events"][0].update(family=["nope"]), "unknown family"),
    ("classify on a path that is not stored", lambda s: s["classify"]["events"][0].update(data={"path": ["chnge"], "equals": "created"}), "not documented"),
    ("a field that is also the parent of another", lambda s: s["fields"]["events"].append({"ecs": "host", "col": "hostname", "custom": "keyword"}), "both a field and the parent"),
    ("classify by family on alerts", lambda s: s["classify"]["alerts"][0].update(family=["log"]), "alerts have no family"),
])
def test_the_validator_rejects_a_wrong_spec(name, fn, needle):
    out = problems(mutated(fn))
    assert any(needle in p for p in out), (name, out)


def test_every_rule_above_fires_only_when_it_should():
    """the valid spec stays valid after a harmless edit (a doc string), so the failures above come from the edits, not from fragility"""
    s = mutated(lambda s: entry(s, "events", "host.name").update(doc="a harmless note"))
    assert problems(s) == []


# ------------------------------------------------------------------ the generated views
def ecs_migrations():
    d = os.path.join(ROOT, "db", "clickhouse", "migrations")
    return sorted(f for f in os.listdir(d) if "_ecs_views" in f)


def test_the_newest_ecs_migration_is_exactly_what_the_spec_generates():
    """a spec change is a NEW numbered migration (an environment that applied the old one must pick it up): the newest one must equal the generator's output"""
    files = ecs_migrations()
    assert files[0].startswith("031_") and len(files) >= 2
    committed = open(os.path.join(ROOT, "db", "clickhouse", "migrations", files[-1])).read()
    assert committed == E.migration_sql(SPEC, SUBSET), "regenerate it: python -m siemcommon.ecsmap sql > db/clickhouse/migrations/%s" % files[-1]


def test_every_ecs_migration_is_only_re_appliable_views_so_the_last_one_wins():
    for f in ecs_migrations():
        text = open(os.path.join(ROOT, "db", "clickhouse", "migrations", f)).read()
        stmts = [s for s in re.split(r";\s*\n", re.sub(r"(?m)^\s*--.*$", "", text)) if s.strip()]
        assert len(stmts) == 2 and all(s.strip().startswith("CREATE OR REPLACE VIEW siem.") for s in stmts), f


def test_the_rollback_of_a_later_ecs_migration_restores_the_previous_views():
    files = ecs_migrations()
    norm = lambda t: re.sub(r"\s+", " ", re.sub(r"(?m)^\s*--.*$", "", t)).strip()  # noqa: E731
    previous = open(os.path.join(ROOT, "db", "clickhouse", "migrations", files[-2])).read()
    down = open(os.path.join(ROOT, "db", "clickhouse", "rollback", files[-1].replace(".sql", ".down.sql"))).read()
    assert norm(down) == norm(previous)


def test_the_generated_sql_is_two_idempotent_views_with_unique_quoted_columns_and_no_select_star():
    sql = E.migration_sql(SPEC, SUBSET)
    stmts = [s for s in re.split(r";\s*\n", re.sub(r"(?m)^\s*--.*$", "", sql)) if s.strip()]
    assert len(stmts) == 2 and all(s.strip().startswith("CREATE OR REPLACE VIEW siem.") for s in stmts)
    assert "SELECT *" not in sql.upper().replace("SELECT\n", "SELECT ")
    for which, s in zip(("events", "alerts"), stmts):
        aliases = re.findall(r"AS `([^`]+)`", s)
        want = list(dict.fromkeys(e["ecs"] for e in SPEC["fields"][which]))
        assert aliases == want and len(set(aliases)) == len(aliases)
        assert s.rstrip().endswith("FROM siem.%s" % SPEC["views"][which]["table"])


def test_a_field_with_several_sources_is_merged_into_one_column_not_duplicated():
    sql = E.view_sql(SPEC, SUBSET, "events")
    assert sql.count("AS `event.action`") == 1 and sql.count("AS `source.port`") == 1 and sql.count("AS `orchestrator.resource.type`") == 1
    assert re.search(r"coalesce\([^`]*AS `event.action`", sql) and "'verb'" in sql and "'action'" in sql and "'change'" in sql


def test_generated_text_is_escaped_so_a_value_cannot_break_out_of_the_sql():
    assert E.lit("a'b\\c") == "'a\\'b\\\\c'"
    assert "[^/\\\\\\\\]" in E.view_sql(SPEC, SUBSET, "events")            # the file-name regex reaches ClickHouse with its backslashes doubled


def test_the_first_ecs_rollback_drops_exactly_the_two_views_and_nothing_else():
    s = open(os.path.join(ROOT, "db", "clickhouse", "rollback", "031_ecs_views.down.sql")).read()
    stmts = [x for x in re.split(r";\s*\n", re.sub(r"(?m)^\s*--.*$", "", s)) if x.strip()]
    assert sorted(x.strip() for x in stmts) == ["DROP VIEW IF EXISTS siem.alerts_ecs", "DROP VIEW IF EXISTS siem.events_ecs"]


def test_the_cli_check_passes_on_the_real_files():
    assert E.main(["check"]) == 0


@pytest.mark.parametrize("path", [("backend", "Dockerfile.api"), ("backend", "api", "Dockerfile")])
def test_the_api_image_carries_the_two_mapping_files(path):
    text = open(os.path.join(ROOT, *path)).read()
    assert "ecs_mapping.json" in text and "ecs_subset.json" in text, "/".join(path)


def test_the_docs_say_the_same_version_as_the_spec():
    assert SPEC["ecs_version"] in open(os.path.join(ROOT, "docs", "ecs.md")).read()
    assert "031" in open(os.path.join(ROOT, "docs", "deployment-checklist.md")).read() and "033" in open(os.path.join(ROOT, "docs", "deployment-checklist.md")).read()


def test_the_endpoint_fields_close_the_gaps_ecs_listed_as_missing():
    names = {e["ecs"] for e in SPEC["fields"]["events"]}
    assert {"process.pid", "process.parent.pid", "process.entity_id", "process.parent.entity_id", "process.executable", "process.command_line", "process.parent.command_line", "process.hash.sha256",
            "process.exit_code", "network.direction"} <= names
    classes = {tuple(r.get("family") or []) for r in SPEC["classify"]["events"]}
    assert ("process",) in classes and ("network.connection",) in classes
