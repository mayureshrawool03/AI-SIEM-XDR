"""Versioned ClickHouse migrations + least-privilege users + feed loading.

    python -m siemcommon.migrate            # apply migrations, sync users
    python -m siemcommon.migrate feeds      # load data/ioc_feed.json and data/cve_feed.json
    python -m siemcommon.migrate check      # verify the schema is complete (exit 1 + a clear message if not)
"""
import hashlib
import json
import os
import re
import sys
import time

from .ch import CH
from .config import env
from .joblock import DDL as LOCK_DDL, ClickHouseLockStore, Lease
from .logutil import get_logger

log = get_logger("migrate")
MIG_DIR = os.environ.get("MIGRATIONS_DIR", "/srv/clickhouse/migrations")
DATA_DIR = os.environ.get("DATA_DIR", "/srv/data")


def admin():
    return CH(user=env("CH_ADMIN_USER", "admin"), password=env("CH_ADMIN_PASSWORD", required=True), database="default")


def render(sql):
    sql = sql.replace("{{RETENTION_DAYS}}", str(int(env("RETENTION_DAYS", "90"))))
    sql = sql.replace("{{UEBA_RETENTION_DAYS}}", str(max(7, min(int(env("UEBA_RETENTION_DAYS", "90")), 3650))))      # UEBA tables keep their own retention
    sql = sql.replace("{{ENDPOINT_RETENTION_DAYS}}", str(max(7, min(int(env("ENDPOINT_RETENTION_DAYS", "30")), 3650))))      # process / network telemetry (high volume) keeps its own retention
    sql = sql.replace("{{SYSLOG_RETENTION_DAYS}}", str(max(7, min(int(env("SYSLOG_RETENTION_DAYS", "30")), 3650))))      # the System Logs copy keeps its own retention
    days = max(0, min(int(env("TRACKER_RETENTION_DAYS", "0") or 0), 36500))      # alert tracker: NO expiry unless set (0), because it is the record of how alerts were handled (docs/alert-tracker.md)
    sql = sql.replace("{{TRACKER_TTL_ALERT}}", "TTL toDateTime(alert_ts) + INTERVAL %d DAY" % days if days else "")
    sql = sql.replace("{{TRACKER_TTL_EVENTS}}", "TTL toDateTime(ts) + INTERVAL %d DAY" % days if days else "")
    return sql


def split_statements(sql):
    sql = re.sub(r"(?m)^\s*--.*$", "", sql)
    return [s.strip() for s in re.split(r";\s*\n", sql + "\n") if s.strip()]


def wait(ch, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if ch.ping():
                return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("clickhouse not reachable")


def ident_pw(pw):
    if not re.match(r"^[A-Za-z0-9_\-+=.@#%^*]{8,128}$", pw or ""):
        raise RuntimeError("database passwords must be 8-128 chars of [A-Za-z0-9_-+=.@#%^*]")
    return pw


def sync_users(ch):
    users = [("siem_writer", "CH_WRITER_PASSWORD"), ("siem_processor", "CH_PROCESSOR_PASSWORD"), ("siem_api", "CH_API_PASSWORD"), ("siem_ai", "CH_AI_PASSWORD"), ("siem_feeds", "CH_FEEDS_PASSWORD"), ("siem_signer", "CH_SIGNER_PASSWORD")]
    have_ai = bool(env("CH_AI_PASSWORD", ""))
    have_signer = bool(env("CH_SIGNER_PASSWORD", ""))        # optional: the response-command signer's read-only user (docs/response-channel-design.md); not created unless the password is set
    have_feeds = bool(env("CH_FEEDS_PASSWORD", ""))
    if not have_feeds:     # upgrade path, like the AI user: the automatic importer (feeds-worker) then idles and says why
        print("WARNING: CH_FEEDS_PASSWORD is not set; the automatic vulnerability-data importer's database user is not created (run ./scripts/init-env.sh and restart)")
    if not have_ai:       # upgrade path: an older .env has no AI password yet. Everything else must keep working; run scripts/init-env.sh then re-run migrate.
        print("WARNING: CH_AI_PASSWORD is not set; the AI analysis worker's database user is not created (run ./scripts/init-env.sh and restart)")
    for name, var in users:
        if (name == "siem_ai" and not have_ai) or (name == "siem_feeds" and not have_feeds) or (name == "siem_signer" and not have_signer):
            continue
        pw = ident_pw(env(var, required=True))
        ch.command("CREATE USER IF NOT EXISTS %s IDENTIFIED WITH sha256_password BY '%s'" % (name, pw))
        ch.command("ALTER USER %s IDENTIFIED WITH sha256_password BY '%s'" % (name, pw))
    # writer: insert, plus SELECT on the four tables that feed materialised views (ClickHouse evaluates an MV's
    # SELECT with the inserting user's privileges, so INSERT alone is not enough).
    ch.command("GRANT INSERT ON siem.* TO siem_writer")
    for t in ("events", "alerts", "fim_events", "vuln_detections"):
        ch.command("GRANT SELECT ON siem.%s TO siem_writer" % t)
    # processor: read feeds only
    for t in ("ioc_feed", "ioc_allowlist", "cve_feed", "rule_suppressions", "detection_rules"):          # rule_suppressions: migration 021; detection_rules: 026, both read each minute
        ch.command("GRANT SELECT ON siem.%s TO siem_processor" % t)
    for t in ("events", "connections", "fim_events", "processes"):      # READ-ONLY look-back over recent stored events for NEW threat indicators (processor/ioc_rescan.py, grants/ioc_rescan.grant.sql); it writes matches through Kafka, never directly
        ch.command("GRANT SELECT ON siem.%s TO siem_processor" % t)
    # ai worker: read the telemetry it needs as evidence (never the audit log, feeds or secrets), write only its own queue and reports
    if have_ai:
        for t in ("alerts", "events", "alert_status", "assets", "connections", "fim_events", "ioc_matches", "vuln_state", "config_risks", "containers", "processes"):
            ch.command("GRANT SELECT ON siem.%s TO siem_ai" % t)
        for t in ("ai_jobs", "ai_reports", "ai_findings", "ai_detect_scans", "ai_detect_runs", "ai_alert_log"):     # the detector's own tables
            ch.command("GRANT SELECT, INSERT ON siem.%s TO siem_ai" % t)
        for t in ("incidents", "incident_members", "incident_analyses"):                           # the incident engine's own tables
            ch.command("GRANT SELECT, INSERT ON siem.%s TO siem_ai" % t)
        ch.command("GRANT SELECT ON siem.incident_actions TO siem_ai")                              # read-only: analyst feedback adjusts prioritisation
        ch.command("GRANT SELECT ON siem.asset_attributes TO siem_ai")                              # migration 020: criticality is a bounded factor on incident priority
        ch.command("GRANT SELECT, INSERT ON siem.slack_outbox TO siem_ai")                          # Slack delivery record (migration 018): written only by the ai service
        ch.command("GRANT SELECT, INSERT ON siem.slack_finding_state TO siem_ai")                   # migration 025: what has been notified
        for t in ("alert_tracker", "alert_tracker_events", "alert_jira", "jira_outbox", "jira_sync_state"):   # migration 036: the alert tracker and its Jira outbox (grants/alert_tracker.grant.sql)
            ch.command("GRANT SELECT, INSERT ON siem.%s TO siem_ai" % t)
        for t in ("slack_settings", "recommendation_actions"):                                       # read-only: the administrator's choices and analyst decisions
            ch.command("GRANT SELECT ON siem.%s TO siem_ai" % t)
        # Writing ALERTS is granted only when the AI alert mode is on (AI_DETECT_MODE=alerts) and revoked otherwise, so least privilege follows the rollout switch.
        # siem.alerts feeds a materialised view (alerts_hourly_mv), whose target also needs INSERT for the inserting user.
        for t in ("alerts", "alerts_hourly"):
            if env("AI_DETECT_MODE", "").strip().lower() == "alerts" or env("UEBA_MODE", "").strip().lower() == "alerts":
                ch.command("GRANT INSERT ON siem.%s TO siem_ai" % t)
            else:
                try:
                    ch.command("REVOKE INSERT ON siem.%s FROM siem_ai" % t)
                except Exception as e:       # nothing to revoke on a first run
                    log.info("revoke INSERT on siem.%s skipped: %s", t, str(e)[:120])
    # feeds worker (automatic vulnerability-data import): reads the hosts it must cover and its own state, writes only the feed tables. ALTER DELETE removes advisories /
    # package versions the upstream no longer publishes (only after a COMPLETE import). No access to events, alerts or users. It also syncs threat-intelligence feeds (migrations 015-016):
    # reads the feed settings, sync requests and its own history, writes indicators, status and history, and may APPEND to the audit log (INSERT only: it cannot read or change it).
    if have_feeds:
        for t in ("assets", "software_inventory", "cve_feed", "package_latest", "feed_imports", "feed_scheduler", "job_locks"):
            ch.command("GRANT SELECT ON siem.%s TO siem_feeds" % t)
        for t in ("cve_feed", "package_latest", "feed_imports", "feed_scheduler", "job_locks"):
            ch.command("GRANT INSERT ON siem.%s TO siem_feeds" % t)
        for t in ("cve_feed", "package_latest"):
            ch.command("GRANT ALTER DELETE ON siem.%s TO siem_feeds" % t)
        for t in ("ioc_feed_sources", "ioc_sync_requests", "ioc_feed_imports", "ioc_feed", "ioc_feed_status"):
            ch.command("GRANT SELECT ON siem.%s TO siem_feeds" % t)
        for t in ("ioc_feed", "ioc_feed_imports", "ioc_feed_status", "audit_log"):
            ch.command("GRANT INSERT ON siem.%s TO siem_feeds" % t)
    # UEBA (docs/ueba.md): the ai service reads telemetry and writes only its own tables; analysts' lifecycle / verdicts / suppressions are written by the API only
    if have_ai:
        for t in ("ueba_baselines", "ueba_findings", "ueba_runs"):
            ch.command("GRANT SELECT, INSERT ON siem.%s TO siem_ai" % t)
        for t in ("ueba_finding_status", "ueba_feedback", "ueba_suppressions"):
            ch.command("GRANT SELECT ON siem.%s TO siem_ai" % t)
        ch.command("GRANT SELECT ON siem.processes TO siem_ai")
        ch.command("GRANT SELECT, INSERT ON siem.job_locks TO siem_ai")           # shared UEBA schedule across ai replicas (migration 012)
    # api: read everything, write only the analyst-owned tables
    ch.command("GRANT SELECT ON siem.* TO siem_api")
    for t in ("alert_status", "investigations", "finding_status", "ioc_feed", "ioc_allowlist", "ai_analyses",
              "ai_feedback", "audit_log", "saved_filters", "cve_feed", "port_policy", "response_actions", "ai_finding_reviews", "app_users", "incident_actions",
              "ueba_finding_status", "ueba_feedback", "ueba_suppressions", "ioc_feed_status", "ioc_feed_sources", "ioc_sync_requests",
              "asset_attributes", "rule_suppressions", "recommendation_actions", "slack_settings", "detection_rules", "guidance_sources", "response_commands",
              "alert_tracker_events", "jira_outbox"):
        ch.command("GRANT INSERT ON siem.%s TO siem_api" % t)
    # response-command signer (migration 035, grants/response_commands.grant.sql): it may READ the stored approvals and nothing else. It signs only what it finds there approved by a person.
    if have_signer:
        ch.command("GRANT SELECT ON siem.response_actions TO siem_signer")


# What the vulnerability workflow needs beyond migrations 001-009: (table, [columns]). `migrate check` and the feed tools verify it.
REQUIRED_OBJECTS = {
    "cve_feed": ["ecosystem", "distro"],          # migration 010
    "package_latest": ["package", "latest_version", "fetched"],      # migration 010
    "feed_imports": ["feed", "status", "finished"],                  # migration 011
}
# Needed only by the automatic importer (feeds-worker): migration 012. Kept apart so a deployment that imports by hand is not reported as broken.
SCHEDULER_OBJECTS = {
    "job_locks": ["name", "owner", "claimed_at", "expires_at", "released"],
    "feed_scheduler": ["instance", "state", "heartbeat", "next_run"],
}
MIGRATION_OF = {"cve_feed": "010", "package_latest": "010", "feed_imports": "011", "job_locks": "012", "feed_scheduler": "012"}


def schema_problems(ch, required=None):
    """List of human-readable problems ([] = the schema is complete). Uses system.columns, so it works for any user that may read the tables."""
    required = REQUIRED_OBJECTS if required is None else required
    rows = ch.query("SELECT table, name FROM system.columns WHERE database = 'siem' AND table IN {t:Array(String)}", {"t": list(required)})
    have = {}
    for r in rows:
        have.setdefault(r["table"], set()).add(r["name"])
    out = []
    for table, cols in required.items():
        if table not in have:
            out.append("table siem.%s is missing (migration %s)" % (table, MIGRATION_OF.get(table, "001")))
            continue
        for c in cols:
            if c not in have[table]:
                out.append("column siem.%s.%s is missing (migration %s)" % (table, c, MIGRATION_OF.get(table, "010")))
    return out


def scheduler_problems(ch):
    """Problems that stop the automatic importer: the vulnerability tables AND the lock / heartbeat tables."""
    return schema_problems(ch, dict(REQUIRED_OBJECTS, **SCHEDULER_OBJECTS))


def check():
    """Exit status 0 when every migration file has been applied and the required objects exist; 1 with a clear message otherwise."""
    ch = admin()
    wait(ch)
    problems = []
    try:
        applied = {r["version"] for r in ch.query("SELECT version FROM siem.schema_migrations")}
    except RuntimeError:
        applied = None      # an externally hand-applied database may not keep this table: judge by the objects themselves
    if applied is not None and os.path.isdir(MIG_DIR):
        for fn in sorted(os.listdir(MIG_DIR)):
            m = re.match(r"^(\d+)_(.+)\.sql$", fn)
            if m and int(m.group(1)) not in applied:
                problems.append("migration %s is not recorded as applied" % fn)
    problems += schema_problems(ch)
    if problems:
        print("SCHEMA INCOMPLETE:\n  - " + "\n  - ".join(problems))
        print("Apply db/clickhouse/migrations/*.sql in order (docker-compose does it via the migrate service; on an external ClickHouse run them by hand, see db/README.md).")
        return 1
    print("schema OK: all migrations applied and the vulnerability-data tables exist")
    return 0


def migrate():
    """Apply every pending migration, once, even when several migrators start together (a database lease), and say what happened."""
    if not os.path.isdir(MIG_DIR):
        raise SystemExit("migrations directory %s not found: the image no longer contains the SQL files. Mount db/clickhouse/migrations there "
                         "(docker-compose does), or set MIGRATIONS_DIR; on an external ClickHouse apply the files by hand." % MIG_DIR)
    ch = admin()
    wait(ch)
    ch.command("CREATE DATABASE IF NOT EXISTS siem")
    ch.command("CREATE TABLE IF NOT EXISTS siem.schema_migrations (version UInt32, name String, checksum String, "
               "applied_at DateTime DEFAULT now()) ENGINE = MergeTree ORDER BY version")
    ch.command(LOCK_DDL)
    lease = Lease(ClickHouseLockStore(ch), "migrate", ttl_s=int(env("MIGRATE_LOCK_TTL_S", "600")), settle_s=float(env("MIGRATE_LOCK_SETTLE_S", "2")))
    deadline = time.time() + float(env("MIGRATE_LOCK_WAIT_S", "300"))
    while not lease.acquire():
        if time.time() > deadline:
            raise SystemExit("another migration run holds the migration lock (waited %ss). If no other run is active the lock expires by itself after %ss; "
                             "set MIGRATE_LOCK_WAIT_S to wait longer." % (env("MIGRATE_LOCK_WAIT_S", "300"), env("MIGRATE_LOCK_TTL_S", "600")))
        log.info("another migration run is in progress; waiting for it")
        time.sleep(5)
    try:
        applied_now = _apply_pending(ch, lease)
        sync_users(ch)
    finally:
        lease.release()
    log.info("migrations complete: %d applied this run", applied_now)


def _apply_pending(ch, lease):
    applied = {r["version"]: r for r in ch.query("SELECT version, name, checksum FROM siem.schema_migrations")}   # read AFTER the lock: a concurrent run may have applied some
    count = 0
    for fn in sorted(os.listdir(MIG_DIR)):
        m = re.match(r"^(\d+)_(.+)\.sql$", fn)
        if not m:
            continue
        ver = int(m.group(1))
        raw = open(os.path.join(MIG_DIR, fn)).read()
        chk = hashlib.sha256(raw.encode()).hexdigest()
        if ver in applied:
            if applied[ver]["checksum"] != chk:
                log.warning("migration %s was modified after being applied (ignored: add a new migration instead)", fn)
            continue
        t0 = time.time()
        stmts = split_statements(render(raw))
        log.info("applying migration %s (%d statements)", fn, len(stmts))
        for i, st in enumerate(stmts, 1):
            try:
                ch.command(st)
            except Exception as e:
                # nothing is recorded as applied, so the next run retries the whole file (migrations are written to be idempotent)
                raise SystemExit("migration %s failed at statement %d/%d: %s\n  statement: %s" % (fn, i, len(stmts), str(e)[:300], st[:200].replace("\n", " ")))
            lease.renew()
        ch.insert("siem.schema_migrations", [{"version": ver, "name": m.group(2), "checksum": chk}])
        count += 1
        log.info("applied migration %s in %.1fs", fn, time.time() - t0)
    return count


def load_feeds():
    ch = admin()
    wait(ch)
    p = os.path.join(DATA_DIR, "ioc_feed.json")
    if os.path.exists(p):
        d = json.load(open(p))
        rows = [{"ioc_type": i["type"], "value": i["value"], "feed": d["feed"], "confidence": i.get("confidence", 50),
                 "tags": i.get("tags", []), "description": i.get("description", ""),
                 "feed_ts": d.get("generated", "2026-01-01 00:00:00")} for i in d["indicators"]]
        ch.insert("siem.ioc_feed", rows)
        log.info("loaded %d IOCs from %s (%s)", len(rows), p, d["feed"])
    p = os.path.join(DATA_DIR, "cve_feed.json")
    # The bundled CVE file is a DEMO FIXTURE (a few CVEs, simplified ranges). The demo scenario and e2e tests rely on it, so it stays the default for a local stack;
    # on a real deployment set LOAD_DEMO_FEEDS=false and use scripts/feeds.sh (or `feedctl.py purge-demo` to remove it).
    if env("LOAD_DEMO_FEEDS", "true").strip().lower() in ("false", "0", "no", "off"):
        log.info("LOAD_DEMO_FEEDS=false: the demo CVE fixture is not loaded")
    elif os.path.exists(p):
        d = json.load(open(p))
        rows = [dict(r, source=d["feed"]) for r in d["entries"]]
        ch.insert("siem.cve_feed", rows)
        log.info("loaded %d CVE entries from %s (%s)", len(rows), p, d["feed"])
    # Operator-supplied feeds (docs/vulnerability-feed.md): *.cve.json from feeds/osv_loader.py (rows keep their own source/ecosystem/distro; needs migration 010)
    # and *.latest.json from feeds/debian_index.py (siem.package_latest).
    fdir = env("FEEDS_DIR", os.path.join(DATA_DIR, "feeds"))
    for fn in sorted(os.listdir(fdir)) if os.path.isdir(fdir) else []:
        fp = os.path.join(fdir, fn)
        if fn.endswith(".cve.json"):
            d = json.load(open(fp))
            rows = [dict({"source": d["feed"]}, **r) for r in d["entries"]]
            if any(r.get("ecosystem") for r in rows) and schema_problems(ch):
                # ClickHouse would silently DROP the unknown ecosystem/distro fields and store distro advisories as upstream ranges (wrong backport semantics)
                raise SystemExit("refusing to load %s: %s (apply migration 010 first)" % (fp, "; ".join(schema_problems(ch))))
            ch.insert("siem.cve_feed", rows)
            log.info("loaded %d CVE entries from %s", len(d["entries"]), fp)
        elif fn.endswith(".latest.json"):
            d = json.load(open(fp))
            ch.insert("siem.package_latest", d["rows"])
            log.info("loaded %d latest-version rows from %s", len(d["rows"]), fp)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "feeds":
        load_feeds()
    elif len(sys.argv) > 1 and sys.argv[1] == "check":
        sys.exit(check())
    else:
        migrate()
