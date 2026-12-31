#!/usr/bin/env python3
"""Operate the vulnerability data feeds.  Run it as the database admin (it inserts feed rows and removes superseded ones).

  feedctl.py check-schema                       verify migrations 010/011 are applied (exit 1 + what is missing)
  feedctl.py status [--json]                    schema, row counts, last attempt / last success of every feed (exit 1 if anything needs attention)
  feedctl.py refresh                            import CVE advisories AND package indexes for every distribution the enrolled hosts run
  feedctl.py import-cve   [--distro debian:12 ...] [--ecosystem Debian:12] [--file Debian-12-all.zip] [--force]
  feedctl.py import-index [--distro debian:12 ...] [--arch amd64 ...]
  feedctl.py worker                             the automatic importer (what the `feeds-worker` service runs): schedule, lease, heartbeat. Needs FEEDS_ENABLED and CH_FEEDS_PASSWORD
  feedctl.py run-once [--feed osv:Debian:12 ...] [--force]   ONE scheduling pass now, with the same lease, importers and status rows as the worker (troubleshooting)
  feedctl.py hosts                              per host: reported OS, detected distribution and why none could be detected
  feedctl.py purge-demo                         delete the bundled DEMO CVE fixture rows from siem.cve_feed (use on a real deployment)
  ... --dry-run  (import-cve / import-index / refresh, needs --distro) downloads, verifies and converts WITHOUT any database and prints what would be written:
                  a way to check live ingestion from a machine that can reach the internet but not ClickHouse.

Which distributions: --distro, else FEED_DISTROS (comma list), else discovered from the hosts' reported OS (siem.assets). Architectures: --arch, else FEED_ARCHES,
else the hosts' dominant package architecture. Hosts whose distribution is unknown, or unsupported (RPM, Alpine package indexes, ...), are reported, never guessed.
Schedule `refresh` (cron / CronJob) once a day: see docs/vulnerability-feed.md.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import feedlib  # noqa: E402
from siemcommon import migrate as migrate_mod  # noqa: E402
from siemcommon.migrate import admin, schema_problems, wait  # noqa: E402

NOTE = ("note: a successful import means the data was loaded. It does NOT mean packages are free of vulnerabilities: only advisories present in the loaded data can be matched.")

UPSTREAM_STALE_DAYS = float(os.environ.get("FEED_UPSTREAM_MAX_AGE_DAYS", "14"))
STALE_DAYS = {"cve": float(os.environ.get("FEED_CVE_STALE_DAYS", "3")), "package_index": float(os.environ.get("FEED_INDEX_STALE_DAYS", "14"))}


def targets(ch, a):
    """({distro: arches}, [notes])"""
    notes = []
    distros = list(a.distro or [])
    if not distros and os.environ.get("FEED_DISTROS"):
        distros = [d.strip() for d in os.environ["FEED_DISTROS"].split(",") if d.strip()]
    arches = set(getattr(a, "arch", None) or [x.strip() for x in os.environ.get("FEED_ARCHES", "").split(",") if x.strip()])
    found, unknown = feedlib.discover_hosts(ch)
    if unknown:
        notes.append("%d host(s) reported no usable OS name/version and are not covered: %s" % (len(unknown), ", ".join(unknown[:5]) + (" ..." if len(unknown) > 5 else "")))
    if not distros:
        distros = sorted(found)
    return {d: (arches or found.get(d) or {"amd64"}) for d in distros}, notes


def run(ch, kind, a):
    rows = []
    if kind == "cve" and (a.ecosystem or a.file):
        if not (a.ecosystem or a.distro):
            raise SystemExit("--file needs --ecosystem (or --distro) so the data is stored under the right source")
        rows.append(feedlib.import_cve(ch, distro=(a.distro or [None])[0], ecosystem=a.ecosystem, file=a.file, force=a.force))
        return rows
    plan, notes = targets(ch, a)
    for n in notes:
        print("note: " + n)
    if not plan:
        print("no distributions to import: no host has reported an OS yet (or none of them is recognised). Use --distro / FEED_DISTROS.")
    cache = {}
    try:
        for d, arches in sorted(plan.items()):
            r = feedlib.import_cve(ch, distro=d, force=getattr(a, "force", False), cache=cache) if kind == "cve" else feedlib.import_index(ch, d, arches)
            rows.append(r)
    finally:
        feedlib.release_cache(cache)           # one download per ecosystem dump per run, removed afterwards
    return rows


def run_extra(ch, force=False):
    """Language packages, Windows OS builds and macOS versions, for the hosts that need them (the automatic importer plans the same feeds)."""
    import sources
    fams, srcs = sources.discover_extra(ch)
    rows = []
    for src, eco in (("pip", "PyPI"), ("npm", "npm")):
        if src in srcs:
            rows.append(feedlib.import_cve(ch, ecosystem=eco, force=force))
    if "windows" in fams:
        rows.append(sources.import_msrc(ch, force=force))
    if "macos" in fams:
        rows.append(sources.import_nvd_macos(ch, force=force))
    return rows


def show(rows):
    bad = 0
    for r in rows:
        print("%-9s %-28s %s" % (r["status"].upper(), r["feed"], r["message"]))
        bad += r["status"] in ("failed", "partial")
    if rows and not bad:
        print(NOTE)
    return bad


def show_dry(ch):
    for table, rows in sorted(ch.inserted.items()):
        if table == "feed_imports":
            continue
        print("would write %d row(s) to siem.%s, e.g.:" % (len(rows), table))
        for r in rows[:3]:
            print("   " + json.dumps({k: v for k, v in r.items() if k not in ("description", "refs")}, default=str)[:300])
    print("dry run: nothing was written (no database was used)")


def hosts(ch):
    rows = feedlib.host_report(ch)
    if not rows:
        print("no hosts have reported yet")
    for r in rows:
        print("%-24s os=%-26s distro=%-14s %s" % (r["hostname"][:24], ("%s %s" % (r["os_name"], r["os_version"])).strip()[:26] or "(none)", r["distro"] or "UNKNOWN",
                                                   "" if r["distro"] else "<- " + r["reason"]))
    unknown = [r for r in rows if not r["distro"]]
    if unknown:
        print("%d of %d host(s) get no distribution-specific advisories or package-index data. Fix the agent's OS report (/etc/os-release VERSION_ID) or accept the caveat shown on the page." % (len(unknown), len(rows)))
    return 1 if unknown else 0


def purge_demo(ch):
    n = ch.query("SELECT count() AS n FROM siem.cve_feed WHERE source LIKE 'demo%'")[0]["n"]
    if int(n):
        ch.command("ALTER TABLE siem.cve_feed DELETE WHERE source LIKE 'demo%'", settings={"mutations_sync": 1})
    print("removed %s demo fixture row(s) from siem.cve_feed (existing findings made from them stay in the history until they resolve)" % n)
    return 0


def status(ch, as_json=False):
    problems = schema_problems(ch)
    out = {"schema_problems": problems, "feeds": [], "attention": bool(problems)}
    if not problems:
        out["counts"] = {"cve_feed": ch.query("SELECT count() AS n FROM siem.cve_feed FINAL")[0]["n"], "package_latest": ch.query("SELECT count() AS n FROM siem.package_latest FINAL")[0]["n"]}
        for r in ch.query("SELECT feed, kind, argMax(status, finished) AS last_status, max(finished) AS last_attempt, argMax(message, finished) AS last_message, "
                          "maxIf(finished, status IN ('ok','partial','not_modified')) AS last_success, "
                          "argMaxIf(toString(feed_timestamp), finished, status IN ('ok','partial','not_modified')) AS upstream FROM siem.feed_imports GROUP BY feed, kind ORDER BY kind, feed"):
            age = ch.query("SELECT dateDiff('hour', toDateTime({t:String}), now()) / 24.0 AS d", {"t": r["last_success"]})[0]["d"] if r["last_success"] > "1971" else None
            up = ch.query("SELECT dateDiff('hour', toDateTime({t:String}), now()) / 24.0 AS d", {"t": r["upstream"]})[0]["d"] if r.get("upstream", "1970") > "1971" else None
            stale = age is None or age > STALE_DAYS.get(r["kind"], 3) or (up is not None and up > UPSTREAM_STALE_DAYS)
            r["upstream_age_days"] = None if up is None else round(up, 1)
            r["age_days"] = None if age is None else round(age, 1)
            r["needs_attention"] = r["last_status"] == "failed" or stale or r["last_status"] == "partial"
            out["feeds"].append(r)
            out["attention"] = out["attention"] or r["needs_attention"]
        out["scheduler"] = []
        if not feedlib.schema_problems(ch, dict(migrate_mod.SCHEDULER_OBJECTS)):
            out["scheduler"] = ch.query("SELECT instance, argMax(state, heartbeat) AS state, argMax(detail, heartbeat) AS detail, toString(max(heartbeat)) AS heartbeat, "
                                        "dateDiff('second', max(heartbeat), now()) AS age_s FROM siem.feed_scheduler WHERE heartbeat > now() - INTERVAL 2 DAY GROUP BY instance")
        demo = int(ch.query("SELECT count() AS n FROM siem.cve_feed FINAL WHERE source LIKE 'demo%'")[0]["n"])
        out["demo_rows"] = demo
        if not out["counts"]["cve_feed"] or not out["counts"]["package_latest"]:
            out["attention"] = True
    if as_json:
        print(json.dumps(out, indent=1, default=str))
    else:
        if problems:
            print("SCHEMA INCOMPLETE:\n  - " + "\n  - ".join(problems) + "\nApply db/clickhouse/migrations/010 and 011 (docs/vulnerability-feed.md).")
        else:
            print("schema OK | cve_feed rows: %s | package_latest rows: %s" % (out["counts"]["cve_feed"], out["counts"]["package_latest"]))
            if out.get("demo_rows"):
                print("WARNING: %d row(s) in siem.cve_feed come from the bundled DEMO fixture (a few CVEs with simplified ranges). Remove them on a real deployment: feedctl.py purge-demo" % out["demo_rows"])
            if out["scheduler"]:
                for w in out["scheduler"]:
                    print("importer %-26s %-14s heartbeat %s (%ss ago)  %s" % (w["instance"], w["state"], w["heartbeat"], w["age_s"], w["detail"][:120]))
            else:
                print("importer: no worker has reported (feeds-worker not deployed, migration 012 missing, or FEEDS_ENABLED=false with no worker)")
            if not out["feeds"]:
                print("no import has ever been recorded: the automatic importer does the first one, or run `feedctl.py run-once` / `feedctl.py refresh` (data loaded by other means is shown as 'not imported by the importer' in the console)")
            for r in out["feeds"]:
                print("%-8s %-26s last=%-12s %s  success: %s (%s d ago)%s" % (r["kind"], r["feed"], r["last_status"], r["last_attempt"], r["last_success"] if r["age_days"] is not None else "never", r["age_days"],
                                                                          "  <- NEEDS ATTENTION: " + (("upstream file is %s days old; " % r["upstream_age_days"]) if r.get("upstream_age_days") and r["upstream_age_days"] > UPSTREAM_STALE_DAYS else "") + r["last_message"][:160] if r["needs_attention"] else ""))
    return 1 if out["attention"] else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-schema")
    st = sub.add_parser("status")
    st.add_argument("--json", action="store_true")
    sub.add_parser("hosts")
    sub.add_parser("purge-demo")
    sub.add_parser("worker")
    ro = sub.add_parser("run-once")
    ro.add_argument("--feed", action="append", help="only this feed name, e.g. osv:Ubuntu:22.04:LTS or index:ubuntu:22.04 (repeatable)")
    ro.add_argument("--force", action="store_true", help="ignore the schedule and the ETag / signed-hash shortcut")
    for name in ("import-cve", "import-index", "refresh"):
        p = sub.add_parser(name)
        p.add_argument("--distro", action="append")
        p.add_argument("--arch", action="append")
        p.add_argument("--dry-run", action="store_true", help="no database: download, verify, convert and report only (needs --distro)")
        if name != "import-index":
            p.add_argument("--ecosystem")
            p.add_argument("--file")
            p.add_argument("--force", action="store_true", help="ignore the ETag of the last import and download again")
    a = ap.parse_args(argv)
    if a.cmd == "worker":
        import scheduler
        return scheduler.worker_main()
    if a.cmd == "run-once":
        import scheduler
        return scheduler.run_once(a.feed, a.force)
    if getattr(a, "dry_run", False):
        if not (a.distro or getattr(a, "ecosystem", None)):
            raise SystemExit("--dry-run needs --distro (or --ecosystem): without a database there are no hosts to discover")
        ch = feedlib.NullCH()
    else:
        ch = admin()
        wait(ch)
    if a.cmd == "check-schema":
        p = schema_problems(ch)
        print("schema OK" if not p else "SCHEMA INCOMPLETE:\n  - " + "\n  - ".join(p))
        return 1 if p else 0
    if a.cmd == "status":
        return status(ch, a.json)
    if a.cmd == "hosts":
        return hosts(ch)
    if a.cmd == "purge-demo":
        return purge_demo(ch)
    p = schema_problems(ch)
    if p:
        print("SCHEMA INCOMPLETE, nothing imported:\n  - " + "\n  - ".join(p) + "\nApply db/clickhouse/migrations/010 and 011 first.")
        return 1
    bad = 0
    if a.cmd in ("import-cve", "refresh"):
        bad += show(run(ch, "cve", a))
        if a.cmd == "refresh" and not getattr(a, "dry_run", False):
            bad += show(run_extra(ch, getattr(a, "force", False)))
    if a.cmd in ("import-index", "refresh"):
        bad += show(run(ch, "package_index", a))
    if getattr(a, "dry_run", False):
        show_dry(ch)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
