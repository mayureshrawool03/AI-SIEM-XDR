"""Migration 035 and its grants (docs/response-channel-design.md, Phase 3e-2): the migration tool and the grant files for an external ClickHouse must say the same thing, the signer's database
user must be able to read the stored approvals and nothing else, and nothing here may expire the audit record."""
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
P = lambda *a: os.path.join(ROOT, *a)  # noqa: E731
read = lambda *a: open(P(*a)).read()  # noqa: E731
sys.path.insert(0, P("backend", "services", "common"))
from siemcommon import migrate  # noqa: E402

BASE = dict(CH_ADMIN_PASSWORD="a", CH_WRITER_PASSWORD="wwwwwwww", CH_PROCESSOR_PASSWORD="pppppppp", CH_API_PASSWORD="aaaaaaaa")


def run(monkeypatch, **extra):
    for k in ("CH_SIGNER_PASSWORD", "CH_AI_PASSWORD", "CH_FEEDS_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    for k, v in dict(BASE, **extra).items():
        monkeypatch.setenv(k, v)
    ran = []

    class Fake(object):
        def command(self, sql, *a, **k):
            ran.append(sql)
    migrate.sync_users(Fake())
    return ran


def grants(stmts, user):
    out = set()
    for s in stmts:
        m = re.match(r"\s*GRANT\s+(.+?)\s+ON\s+siem\.(\w+)\s+TO\s+%s\s*;?\s*$" % user, re.sub(r"--.*", "", s).strip(), re.I)
        if m:
            out |= {(p.strip().upper(), m.group(2)) for p in m.group(1).split(",")}
    return out


def test_the_signer_user_exists_only_when_its_password_is_set(monkeypatch):
    assert not [s for s in run(monkeypatch) if "siem_signer" in s]
    ran = run(monkeypatch, CH_SIGNER_PASSWORD="ssssssss")
    assert any("CREATE USER IF NOT EXISTS siem_signer" in s for s in ran) and any("ALTER USER siem_signer" in s for s in ran)


def test_the_signer_can_read_the_stored_approvals_and_do_nothing_else(monkeypatch):
    got = grants(run(monkeypatch, CH_SIGNER_PASSWORD="ssssssss"), "siem_signer")
    assert got == {("SELECT", "response_actions")}, got


def test_the_api_may_write_the_command_record_and_the_migration_tool_equals_the_grant_file(monkeypatch):
    ran = run(monkeypatch, CH_SIGNER_PASSWORD="ssssssss")
    assert ("INSERT", "response_commands") in grants(ran, "siem_api")
    file_stmts = [l for l in read("db", "clickhouse", "grants", "response_commands.grant.sql").splitlines() if l.strip() and not l.strip().startswith("--")]
    from_file = grants(file_stmts, "siem_api") | grants(file_stmts, "siem_signer")
    from_tool = {g for g in grants(ran, "siem_api") if g[1] == "response_commands"} | grants(ran, "siem_signer")
    assert from_file == from_tool and from_file, from_file ^ from_tool


def test_the_revoke_file_undoes_exactly_the_grant_file():
    g = [l for l in read("db", "clickhouse", "grants", "response_commands.grant.sql").splitlines() if l.startswith("GRANT")]
    r = [l for l in read("db", "clickhouse", "grants", "response_commands.revoke.sql").splitlines() if l.startswith("REVOKE")]
    norm = lambda l, a, b: re.sub(r"\s+", " ", l.replace(a, "").replace(b, "").strip().rstrip(";"))  # noqa: E731
    assert sorted(norm(x, "GRANT ", " TO ") for x in g) == sorted(norm(x, "REVOKE ", " FROM ") for x in r)
    assert "DROP USER IF EXISTS siem_signer" in read("db", "clickhouse", "grants", "response_commands.revoke.sql")


def test_the_record_never_expires_and_has_a_rollback():
    m = read("db", "clickhouse", "migrations", "035_response_commands.sql")
    code = re.sub(r"--.*", "", m)
    assert "TTL" not in code.upper() and "ReplacingMergeTree(updated_ts)" in code and "ORDER BY cmd_id" in code
    assert "DROP TABLE IF EXISTS siem.response_commands" in read("db", "clickhouse", "rollback", "035_response_commands.down.sql")
    for col in ("cmd_id", "action_id", "asset_id", "agent_id", "state", "reason", "detail", "issued_ts", "not_after_ts", "requested_by", "approved_by", "dispatched_by", "key_id", "wire", "updated_ts"):
        assert re.search(r"^\s*%s\s" % col, code, re.M), col


def test_the_columns_the_signer_reads_exist_in_the_action_table():
    mig = read("db", "clickhouse", "migrations", "004_response.sql")
    app = read("backend", "services", "signer", "signer_app.py")
    sel = re.search(r"query\(\"SELECT (.+?) FROM siem\.response_actions", app, re.S).group(1)
    for col in [c.strip() for c in sel.split(",")]:
        name = col.split(" AS ")[-1] if " AS " in col else col
        base = "updated_ts" if name == "updated_epoch" else name
        assert re.search(r"^\s*%s\s" % base, mig, re.M), name
