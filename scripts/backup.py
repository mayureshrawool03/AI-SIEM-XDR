#!/usr/bin/env python3
"""Backup, verify and restore of the console's state in ClickHouse, plus the ingest agent-identity database (docs/backup.md).

    scripts/backup.py backup  [--out DIR] [--tier state] [--tier derived] [--tier telemetry --since-days N] [--tables a,b] [--ingest-db PATH] [--gpg-recipient KEY] [--dry-run]
    scripts/backup.py verify  DIR
    scripts/backup.py restore DIR [--tables a,b] [--target-database NAME] [--create-missing] [--allow-nonempty] [--ingest-db-to PATH [--force]] [--dry-run]

What is saved (tiers):
  state      analyst- and administrator-owned data that cannot be regenerated: accounts, alert / incident / finding statuses and actions, response requests, investigations, saved searches, indicator
             feeds and allow-list, port policy, AI and UEBA feedback, asset attributes, rule suppressions, the audit log, the Slack delivery record.   (default; small)
  derived    what the platform computed and could recompute, but slowly: incidents and their analyses, AI reports and findings, UEBA baselines and findings, the host list.   (--tier derived)
  telemetry  events, alerts and the other collected data, limited to the last N days (--since-days, 1-90, required with this tier).   (--tier telemetry; large)
Never saved: lock and scheduler rows, import history, tables that are rebuilt from others (materialised-view targets), and the vulnerability / package feeds (the feeds-worker re-imports them).

Secrets:
  * The ClickHouse password is read from the environment (CH_BACKUP_PASSWORD) or a file (CH_BACKUP_PASSWORD_FILE), never from an argument, and is sent only as an HTTP header. It is not written to the
    backup, the manifest, the log or an error message.
  * `.env`, TLS keys, the JWT secret and service tokens are NOT part of a backup. Keep them in your secret store (Kubernetes Secrets, a vault). The backup DOES contain account password hashes (app_users),
    audit records and incident content: it is written with owner-only permissions, and --gpg-recipient encrypts it. Treat it like the database itself.
Standard library only; no third-party packages."""
import argparse
import datetime
import gzip
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlsplit

FORMAT = 1
CHUNK = 1 << 20

TIERS = {
    "state": ["app_users", "alert_status", "investigations", "finding_status", "saved_filters", "incident_actions", "recommendation_actions", "slack_settings", "slack_finding_state", "response_actions", "ioc_allowlist", "ioc_feed", "ioc_feed_sources",
              "ioc_feed_status", "port_policy", "ai_feedback", "ai_finding_reviews", "ueba_finding_status", "ueba_feedback", "ueba_suppressions", "asset_attributes", "rule_suppressions",
              "audit_log", "slack_outbox", "alert_tracker", "alert_tracker_events", "alert_jira", "jira_outbox", "jira_sync_state"],
    "derived": ["incidents", "incident_members", "incident_analyses", "ai_analyses", "ai_reports", "ai_jobs", "ai_findings", "ai_detect_scans", "ai_alert_log", "ueba_findings", "ueba_baselines",
                "ueba_runs", "assets"],
    "telemetry": ["events", "alerts", "fim_events", "connections", "processes", "software_inventory", "containers", "container_images", "k8s_resources", "config_risks", "ioc_matches",
                  "vuln_detections", "system_logs", "log_source_health", "agent_status", "dead_letters"],
}
# the column that limits a telemetry table by age (everything else uses `ts`)
TIME_COL = {"dead_letters": "received_at", "log_source_health": "reported_ts", "agent_status": "reported_ts"}
NEVER = ("job_locks", "feed_scheduler", "feed_imports", "ioc_sync_requests", "ioc_feed_imports", "events_hourly", "alerts_hourly", "fim_state", "vuln_state", "cve_feed", "package_latest")
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class Fatal(Exception):
    pass


# ------------------------------------------------------------------ ClickHouse over HTTP (credentials only in headers)
class CH(object):
    def __init__(self, url, user, password, ca_file=None, timeout=600):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise Fatal("CLICKHOUSE_URL must be http(s)://host[:port]")
        if u.username or u.password:
            raise Fatal("CLICKHOUSE_URL must not contain credentials; use CH_BACKUP_USER and CH_BACKUP_PASSWORD(_FILE)")
        self.scheme, self.host, self.port, self.timeout = u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout
        self.base = u.path.rstrip("/")
        self.headers = {"X-ClickHouse-User": user}
        if password:
            self.headers["X-ClickHouse-Key"] = password
        self.ctx = ssl.create_default_context(cafile=ca_file) if self.scheme == "https" else None

    def _conn(self):
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _path(self, sql, extra=""):
        return "%s/?query=%s&%s" % (self.base, quote(sql, safe=""), extra) if sql is not None else "%s/?%s" % (self.base, extra)

    def text(self, sql):
        c = self._conn()
        try:
            c.request("POST", self._path(None, "default_format=TabSeparated"), body=sql.encode(), headers=self.headers)
            r = c.getresponse()
            body = r.read()
            if r.status != 200:
                raise Fatal("ClickHouse refused a query (HTTP %d): %s" % (r.status, _scrub(body.decode("utf-8", "replace")[:300])))
            return body.decode("utf-8", "replace").rstrip("\n")
        finally:
            c.close()

    def stream_out(self, sql):
        """Yields the bytes of the answer (FORMAT Native) in chunks."""
        c = self._conn()
        try:
            c.request("POST", self._path(None, "compress=0"), body=sql.encode(), headers=self.headers)
            r = c.getresponse()
            if r.status != 200:
                raise Fatal("ClickHouse refused an export (HTTP %d): %s" % (r.status, _scrub(r.read().decode("utf-8", "replace")[:300])))
            while True:
                b = r.read(CHUNK)
                if not b:
                    return
                yield b
        finally:
            c.close()

    def stream_in(self, sql, chunks):
        """Sends an INSERT with a streamed body (chunked transfer). Returns the number of rows ClickHouse reports as written."""
        c = self._conn()
        try:
            c.request("POST", self._path(sql, ""), body=chunks, headers=dict(self.headers, **{"Content-Type": "application/octet-stream"}), encode_chunked=True)
            r = c.getresponse()
            body = r.read()
            if r.status != 200:
                raise Fatal("ClickHouse refused an insert (HTTP %d): %s" % (r.status, _scrub(body.decode("utf-8", "replace")[:300])))
            try:
                return int(json.loads(r.getheader("X-ClickHouse-Summary") or "{}").get("written_rows", -1))
            except ValueError:
                return -1
        finally:
            c.close()


def _scrub(text):
    return re.sub(r"(?i)(password|key|token|secret)\s*[=:]\s*\S+", r"\1=[hidden]", text)


def settings_from_env(env=os.environ):
    url = env.get("CLICKHOUSE_URL", "").strip()
    if not url:
        raise Fatal("set CLICKHOUSE_URL (for example http://clickhouse:8123)")
    user = env.get("CH_BACKUP_USER", "").strip() or "default"
    pw = env.get("CH_BACKUP_PASSWORD", "")
    pf = env.get("CH_BACKUP_PASSWORD_FILE", "").strip()
    if pf:
        try:
            if os.stat(pf).st_mode & 0o077:
                raise Fatal("%s is readable by other users; chmod 600 it" % pf)
            pw = open(pf).read().strip()
        except OSError as e:
            raise Fatal("cannot read CH_BACKUP_PASSWORD_FILE: %s" % e.strerror)
    return CH(url, user, pw, env.get("CH_CA_FILE") or None)


# ------------------------------------------------------------------ helpers
def ident(name):
    if not IDENT.match(name or ""):
        raise Fatal("%r is not a valid database or table name" % (name,))
    return name


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
    return h.hexdigest()


def plan(tiers, tables, since_days):
    """[(table, tier)] to save. An explicit --tables list may name any known table; the telemetry tier needs --since-days."""
    known = {t: tier for tier, ts in TIERS.items() for t in ts}
    if tables:
        bad = [t for t in tables if t not in known]
        if bad:
            raise Fatal("not a table this tool saves: %s (known: see docs/backup.md)" % ", ".join(bad))
        chosen = [(t, known[t]) for t in tables]
    else:
        chosen = [(t, tier) for tier in TIERS for t in TIERS[tier] if tier in (tiers or ["state"])]
    if any(tier == "telemetry" for _, tier in chosen):
        if not since_days or not 1 <= since_days <= 90:
            raise Fatal("the telemetry tier is large: pass --since-days N (1-90) to say how much to save")
    return chosen


def migrations_present(root):
    d = os.path.join(root, "db", "clickhouse", "migrations")
    try:
        return sorted(f[:-4] for f in os.listdir(d) if f.endswith(".sql"))
    except OSError:
        return []


# ------------------------------------------------------------------ backup
def backup(ch, database, out, chosen, since_days, ingest_db=None, dry_run=False, root=None, log=print, clock=datetime.datetime.utcnow):
    database = ident(database)
    stamp = clock().strftime("%Y%m%dT%H%M%SZ")
    present = {r.split("\t")[0]: r.split("\t")[1] for r in ch.text("SELECT name, engine FROM system.tables WHERE database = '%s' FORMAT TSV" % database).splitlines() if r}
    version = ch.text("SELECT version()")
    files, tables, skipped = {}, [], []
    if not dry_run:
        os.makedirs(out, mode=0o700, exist_ok=False)
        os.chmod(out, 0o700)
    ddl = []
    for table, tier in chosen:
        table = ident(table)
        if table in NEVER:
            skipped.append({"table": table, "reason": "never saved"})
            continue
        if table not in present:
            skipped.append({"table": table, "reason": "does not exist in %s (migration not applied?)" % database})
            continue
        if "View" in present[table] or present[table] in ("Null", "Memory"):
            skipped.append({"table": table, "reason": "engine %s holds no data of its own" % present[table]})
            continue
        where = ""
        if tier == "telemetry":
            tcol = TIME_COL.get(table, "ts")
            cols = set(ch.text("SELECT name FROM system.columns WHERE database = '%s' AND table = '%s' FORMAT TSV" % (database, table)).splitlines())
            if tcol not in cols:
                skipped.append({"table": table, "reason": "no %s column to limit by --since-days" % tcol})
                continue
            where = " WHERE %s >= now() - INTERVAL %d DAY" % (tcol, since_days)
        rows = int(ch.text("SELECT count() FROM %s.%s%s" % (database, table, where)) or 0)
        entry = {"table": table, "tier": tier, "rows": rows, "file": "%s.%s.native.gz" % (database, table)}
        if where:
            entry["since_days"] = since_days
        log("%-22s %-9s %12d rows%s" % (table, tier, rows, "  (dry run)" if dry_run else ""))
        if not dry_run:
            path = os.path.join(out, entry["file"])
            h, n = hashlib.sha256(), 0
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as raw:
                class _Tee(object):
                    def write(self, b):
                        h.update(b)
                        raw.write(b)
                        return len(b)

                    def flush(self):
                        raw.flush()
                with gzip.GzipFile(fileobj=_Tee(), mode="wb", compresslevel=6, mtime=0) as gz:
                    for b in ch.stream_out("SELECT * FROM %s.%s%s FORMAT Native" % (database, table, where)):
                        gz.write(b)
                        n += len(b)
            entry["sha256"], entry["bytes"], entry["uncompressed_bytes"] = h.hexdigest(), os.path.getsize(path), n
            files[entry["file"]] = {"sha256": entry["sha256"], "bytes": entry["bytes"]}
            ddl.append("-- %s\n%s;\n" % (table, ch.text("SHOW CREATE TABLE %s.%s" % (database, table)).replace("\\n", "\n").replace("\\'", "'")))
        tables.append(entry)
    if not dry_run and ddl:
        p = os.path.join(out, "schema.sql")
        with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write("-- CREATE statements as ClickHouse reports them, for --create-missing. The migrations in db/clickhouse/migrations are the source of truth.\n" + "\n".join(ddl))
        files["schema.sql"] = {"sha256": sha256_file(p), "bytes": os.path.getsize(p)}
    ingest = None
    if ingest_db:
        if dry_run:
            log("ingest.db            (dry run) would snapshot %s" % ingest_db)
        else:
            ingest = snapshot_sqlite(ingest_db, os.path.join(out, "ingest.db"))
            files["ingest.db"] = ingest
            log("ingest.db            %d bytes (consistent snapshot)" % ingest["bytes"])
    manifest = {"format": FORMAT, "created_utc": clock().strftime("%Y-%m-%d %H:%M:%S"), "database": database, "clickhouse_version": version, "migrations": migrations_present(root or os.getcwd()),
                "tables": tables, "skipped": skipped, "files": files, "ingest_db": bool(ingest),
                "contains": "account password hashes, audit records and incident content: protect like the database",
                "excludes": ".env, TLS keys, JWT secret, service tokens (keep them in your secret store)"}
    if not dry_run:
        p = os.path.join(out, "manifest.json")
        with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
    for s in skipped:
        log("skipped %-14s %s" % (s["table"], s["reason"]))
    return manifest


def snapshot_sqlite(src, dest):
    """A consistent copy of a live SQLite database (the online backup API), owner-only."""
    if not os.path.isfile(src):
        raise Fatal("ingest database not found: %s (run this where the file is, or copy it out of the pod; see docs/backup.md)" % src)
    s = sqlite3.connect("file:%s?mode=ro" % quote(os.path.abspath(src)), uri=True)
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        d = sqlite3.connect(dest)
        try:
            s.backup(d)
            ok = d.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            d.close()
    finally:
        s.close()
    if ok != "ok":
        raise Fatal("the snapshot of the ingest database failed its integrity check: %s" % ok)
    return {"sha256": sha256_file(dest), "bytes": os.path.getsize(dest)}


# ------------------------------------------------------------------ verify
def verify(directory, log=print):
    """Re-reads every file: checksums must match the manifest and every .gz must decompress completely. Returns (manifest, problems)."""
    mp = os.path.join(directory, "manifest.json")
    try:
        manifest = json.load(open(mp))
    except (OSError, ValueError) as e:
        raise Fatal("%s is not a readable backup (manifest.json: %s)" % (directory, e))
    if manifest.get("format") != FORMAT:
        raise Fatal("unsupported backup format %r" % (manifest.get("format"),))
    problems = []
    for name, meta in sorted(manifest.get("files", {}).items()):
        if not re.match(r"^[A-Za-z0-9_.-]+$", name):
            problems.append("%s: unsafe file name in the manifest" % name)
            continue
        p = os.path.join(directory, name)
        if not os.path.isfile(p):
            problems.append("%s: missing" % name)
            continue
        if sha256_file(p) != meta["sha256"]:
            problems.append("%s: checksum does not match (the file was changed or damaged)" % name)
            continue
        if name.endswith(".gz"):
            try:
                with gzip.open(p, "rb") as g:
                    while g.read(CHUNK):
                        pass
            except (OSError, EOFError) as e:
                problems.append("%s: does not decompress (%s)" % (name, e))
    for t in manifest.get("tables", []):
        if t["file"] not in manifest.get("files", {}):
            problems.append("%s: the manifest lists the table but not its file" % t["table"])
    log("%d file(s) checked: %s" % (len(manifest.get("files", {})), "OK" if not problems else "%d problem(s)" % len(problems)))
    return manifest, problems


# ------------------------------------------------------------------ restore
def restore(ch, directory, target_db, tables=None, create_missing=False, allow_nonempty=False, ingest_db_to=None, force=False, dry_run=False, log=print):
    manifest, problems = verify(directory, log=lambda *_: None)
    if problems:
        raise Fatal("refusing to restore: the backup failed verification:\n  " + "\n  ".join(problems))
    target_db = ident(target_db)
    src_db = manifest["database"]
    wanted = set(tables or [t["table"] for t in manifest["tables"]])
    unknown = wanted - {t["table"] for t in manifest["tables"]}
    if unknown:
        raise Fatal("not in this backup: %s" % ", ".join(sorted(unknown)))
    existing = {r for r in ch.text("SELECT name FROM system.tables WHERE database = '%s' FORMAT TSV" % target_db).splitlines() if r}
    ddl = {}
    sp = os.path.join(directory, "schema.sql")
    if create_missing and os.path.isfile(sp):
        parts = re.split(r"(?m)^-- (\w+)\n", open(sp).read())
        ddl = {parts[i]: parts[i + 1].strip().rstrip(";") for i in range(1, len(parts) - 1, 2)}
    report, created = [], set()
    for t in manifest["tables"]:
        name = t["table"]
        if name not in wanted:
            continue
        if name not in existing:
            if not create_missing or name not in ddl:
                report.append((name, "skipped", "table does not exist in %s: apply the migrations first, or pass --create-missing" % target_db))
                continue
            stmt = ddl[name].replace("CREATE TABLE %s.%s" % (src_db, name), "CREATE TABLE IF NOT EXISTS %s.%s" % (target_db, name), 1)
            if "IF NOT EXISTS %s.%s" % (target_db, name) not in stmt:
                report.append((name, "skipped", "could not rewrite its CREATE statement for %s" % target_db))
                continue
            if not dry_run:
                ch.text(stmt)
                existing.add(name)
            created.add(name)
        have = 0 if name in created else int(ch.text("SELECT count() FROM %s.%s" % (target_db, name)) or 0)
        if have and not allow_nonempty:
            report.append((name, "skipped", "already holds %d rows; restoring would duplicate them (use --allow-nonempty only for tables that deduplicate)" % have))
            continue
        if dry_run:
            report.append((name, "would restore", "%d rows from %s" % (t["rows"], t["file"])))
            continue
        path = os.path.join(directory, t["file"])

        def chunks(p=path):
            with gzip.open(p, "rb") as g:
                while True:
                    b = g.read(CHUNK)
                    if not b:
                        return
                    yield b
        written = ch.stream_in("INSERT INTO %s.%s FORMAT Native" % (target_db, name), chunks())
        note = "%d rows written (backup counted %d)" % (written, t["rows"]) if written >= 0 else "inserted (row count not reported)"
        if written >= 0 and written != t["rows"]:
            note += ": the counts differ; the table was live while it was saved, or rows were filtered; check before relying on it"
        report.append((name, "restored", note))
    if ingest_db_to:
        if not manifest.get("ingest_db"):
            report.append(("ingest.db", "skipped", "this backup has no ingest database"))
        elif os.path.exists(ingest_db_to) and not force:
            report.append(("ingest.db", "skipped", "%s exists; stop the ingest service and pass --force to replace it" % ingest_db_to))
        elif dry_run:
            report.append(("ingest.db", "would restore", "to %s" % ingest_db_to))
        else:
            tmp = ingest_db_to + ".restoring"
            shutil.copyfile(os.path.join(directory, "ingest.db"), tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, ingest_db_to)
            report.append(("ingest.db", "restored", "to %s (restart the ingest service)" % ingest_db_to))
    for r in report:
        log("%-22s %-14s %s" % r)
    return report


# ------------------------------------------------------------------ optional encryption
def encrypt_dir(directory, recipient, remove_plain=False, log=print):
    if not re.match(r"^[A-Za-z0-9@._<>=+ -]{1,120}$", recipient or ""):
        raise Fatal("--gpg-recipient must be a key id, fingerprint or e-mail address")
    gpg = shutil.which("gpg")
    if not gpg:
        raise Fatal("gpg is not installed; the backup was written unencrypted at %s" % directory)
    target = directory.rstrip("/") + ".tar.gpg"
    tar = subprocess.Popen(["tar", "-C", os.path.dirname(os.path.abspath(directory)), "-cf", "-", os.path.basename(directory.rstrip("/"))], stdout=subprocess.PIPE)
    enc = subprocess.run([gpg, "--batch", "--yes", "--trust-model", "always", "--encrypt", "--recipient", recipient, "--output", target], stdin=tar.stdout)
    tar.stdout.close()
    if tar.wait() != 0 or enc.returncode != 0:
        raise Fatal("encryption failed; the unencrypted backup is still at %s" % directory)
    os.chmod(target, 0o600)
    log("encrypted: %s" % target)
    if remove_plain:
        shutil.rmtree(directory)
        log("removed the unencrypted directory")
    return target


# ------------------------------------------------------------------ command line
def main(argv=None, env=os.environ, log=print):
    ap = argparse.ArgumentParser(description="Backup, verify and restore the console's state (docs/backup.md).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--out", help="directory to create (default: backups/<UTC timestamp> under the current directory)")
    b.add_argument("--database", default="siem")
    b.add_argument("--tier", action="append", choices=sorted(TIERS), help="state (default), derived, telemetry; repeat to combine")
    b.add_argument("--tables", help="comma-separated tables instead of tiers")
    b.add_argument("--since-days", type=int, help="telemetry tier only: how many days to save (1-90)")
    b.add_argument("--ingest-db", help="path of the ingest service's SQLite file (agent identities and enrollment tokens)")
    b.add_argument("--gpg-recipient", help="encrypt the result for this GPG key")
    b.add_argument("--remove-plain", action="store_true", help="with --gpg-recipient: delete the unencrypted directory after a successful encryption")
    b.add_argument("--dry-run", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("dir")
    r = sub.add_parser("restore")
    r.add_argument("dir")
    r.add_argument("--target-database", default="siem")
    r.add_argument("--tables")
    r.add_argument("--create-missing", action="store_true")
    r.add_argument("--allow-nonempty", action="store_true")
    r.add_argument("--ingest-db-to")
    r.add_argument("--force", action="store_true")
    r.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        os.umask(0o077)
        if a.cmd == "verify":
            m, problems = verify(a.dir, log)
            for p in problems:
                log("  PROBLEM " + p)
            return 1 if problems else 0
        ch = settings_from_env(env)
        if a.cmd == "backup":
            chosen = plan(a.tier, [t.strip() for t in a.tables.split(",") if t.strip()] if a.tables else None, a.since_days)
            out = a.out or os.path.join("backups", datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ"))
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            backup(ch, a.database, out, chosen, a.since_days, a.ingest_db, a.dry_run, root, log)
            if not a.dry_run:
                _, problems = verify(out, lambda *_: None)
                if problems:
                    raise Fatal("the backup just written failed verification: " + "; ".join(problems))
                log("written and verified: %s" % out)
                if a.gpg_recipient:
                    encrypt_dir(out, a.gpg_recipient, a.remove_plain, log)
            return 0
        rep = restore(ch, a.dir, a.target_database, [t.strip() for t in a.tables.split(",") if t.strip()] if a.tables else None, a.create_missing, a.allow_nonempty, a.ingest_db_to, a.force, a.dry_run, log)
        return 0 if all(x[1] in ("restored", "would restore") for x in rep) else 2
    except Fatal as e:
        log("ERROR: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
