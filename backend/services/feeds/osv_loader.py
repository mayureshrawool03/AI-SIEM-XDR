"""Convert OSV advisories (https://osv.dev, OSV schema) into rows for siem.cve_feed. OFFLINE: it reads files you downloaded and writes a file; it never
contacts a network service and never touches the database.

  Download an ecosystem dump yourself, e.g.   https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip   (also Ubuntu, AlmaLinux, Rocky%20Linux, Alpine)
  (The per-release dumps such as Debian:12/all.zip are a stale legacy snapshot, last updated in 2024: do not use them.)
  python3 osv_loader.py Debian-12-all.zip --out debian12.cve.json            # feed file in the same format as backend/data/cve_feed.json
  python3 osv_loader.py advisories/ --jsonl --out rows.jsonl                  # or one JSON row per line for `clickhouse-client ... FORMAT JSONEachRow`

What is converted, and what is deliberately not:
  * `introduced` / `fixed` event pairs of ECOSYSTEM and SEMVER ranges. `last_affected` and explicit `versions` lists cannot be expressed as an exclusive upper bound and are
    SKIPPED and counted, never approximated.
  * Distro ecosystems (Debian, Ubuntu, AlmaLinux, Rocky Linux, Red Hat, Alpine) become distro-specific rows (`ecosystem`, `distro`) so backported fixes are respected.
    Red Hat advisories are stated per repository ("Red Hat:enterprise_linux:8::appstream"): they are merged into one source per release and identical ranges are kept once.
  * PyPI and npm become rows with their own ecosystem ('pypi', 'npm'), so they only ever match packages the agent reported from pip / npm (never an OS package of the
    same name). PyPI names are stored in PEP 503 normal form. Other ecosystems (Maven, Go, ...) have no inventory source yet and are not imported.
  * `cvss` is computed from a CVSS v3 vector when the advisory has one; otherwise 0 and severity comes from the advisory's own `database_specific.severity`, else 'medium'.
  * OSV has no exploited-in-the-wild flag: `exploit_known` is always 0.
"""
import argparse
import datetime
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss  # noqa: E402

DISTRO = [  # (OSV ecosystem prefix, ecosystem, distro key prefix)
    ("Debian", "dpkg", "debian"), ("Ubuntu", "dpkg", "ubuntu"), ("AlmaLinux", "rpm", "almalinux"), ("Rocky Linux", "rpm", "rocky"),
    ("Red Hat", "rpm", "rhel"), ("Alpine", "apk", "alpine")]
LANGUAGE = {"PyPI": "pypi", "npm": "npm"}          # OSV ecosystem -> feed ecosystem (host inventory sources: pip, npm)
SEV_WORDS = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low", "important": "high"}


def classify(eco_string):
    """'Debian:12' -> ('dpkg', 'debian:12'); 'Ubuntu:22.04:LTS' -> ('dpkg', 'ubuntu:22.04'); 'PyPI' -> ('', '')."""
    if eco_string in LANGUAGE:
        return LANGUAGE[eco_string], ""
    for prefix, eco, key in DISTRO:
        if eco_string == prefix or eco_string.startswith(prefix + ":"):
            rest = eco_string[len(prefix) + 1:].split(":")[0].lstrip("v") if ":" in eco_string else ""
            if prefix == "Red Hat":
                # "Red Hat:enterprise_linux:8::appstream" -> release 8. Other Red Hat streams (rhel_aus, rhel_e4s, ... "8.2") are extended-support products: not a plain release
                parts = eco_string.split(":")
                rest = parts[2] if len(parts) > 2 and parts[1] == "enterprise_linux" and re.match(r"^\d+$", parts[2]) else ""
            elif prefix in ("Debian", "AlmaLinux", "Rocky Linux"):
                rest = rest.split(".")[0]
            return eco, ("%s:%s" % (key, rest) if rest else "")
    return "", ""


def source_of(eco_s):
    """The `source` label stored on a row. Red Hat repositories of one release share one source ('osv:Red Hat:enterprise_linux:8'), so a re-import replaces them together."""
    if eco_s.startswith("Red Hat:"):
        return "osv:" + eco_s.split("::")[0]
    return "osv:" + eco_s


def wanted(eco_s, only):
    """`only` holds exact ecosystem strings; an entry ending in '*' is a prefix (Red Hat repositories: 'Red Hat:enterprise_linux:8::*')."""
    if only is None or eco_s in only:
        return True
    return any(o.endswith("*") and eco_s.startswith(o[:-1]) for o in only)


def norm_package(eco, name):
    return re.sub(r"[-_.]+", "-", name.lower()) if eco == "pypi" else name


def _score(adv):
    for s in adv.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            sc = cvss.base_score(s.get("score", ""))
            if sc is not None:
                return sc
    return None


def convert(adv, stats, only=None):
    """One OSV advisory -> list of feed rows. A withdrawn advisory yields none (the import then removes it from the feed)."""
    if adv.get("withdrawn"):
        stats["skipped_withdrawn"] = stats.get("skipped_withdrawn", 0) + 1
        return []
    cve = next((a for a in [adv.get("id", "")] + list(adv.get("aliases") or []) if re.match(r"^CVE-\d{4}-\d{4,}$", a or "")), adv.get("id", ""))
    score = _score(adv)
    word = SEV_WORDS.get(str((adv.get("database_specific") or {}).get("severity", "")).lower())
    severity = cvss.band(score) if score is not None else (word or "medium")
    refs = [r["url"] for r in adv.get("references") or [] if str(r.get("url", "")).startswith(("http://", "https://"))][:10]
    published = (adv.get("published") or adv.get("modified") or "1970-01-01T00:00:00Z")[:19].replace("T", " ")
    desc = (adv.get("summary") or adv.get("details") or "")[:1000]
    rows = []
    for aff in adv.get("affected") or []:
        pkg = aff.get("package") or {}
        name, eco_s = pkg.get("name"), pkg.get("ecosystem", "")
        if not name:
            continue
        if not wanted(eco_s, only):
            continue          # a per-ecosystem dump holds every release (Debian:12, Debian:13, Ubuntu:Pro:...): keep exactly the requested one
        eco, distro = classify(eco_s)
        name = norm_package(eco, name)
        if aff.get("versions") and not aff.get("ranges"):
            stats["skipped_version_list"] += 1
        for rg in aff.get("ranges") or []:
            if rg.get("type") not in ("ECOSYSTEM", "SEMVER"):
                stats["skipped_range_type"] += 1
                continue
            start = None
            for ev in rg.get("events") or []:
                if "introduced" in ev:
                    start = ev["introduced"]
                elif "fixed" in ev:
                    rows.append({"cve_id": cve, "package": name, "version_start": "" if start in (None, "0") else start, "version_end": ev["fixed"],
                                 "fixed_version": ev["fixed"], "cvss": score or 0.0, "severity": severity, "exploit_known": 0, "published": published,
                                 "source": source_of(eco_s), "description": desc, "refs": refs, "ecosystem": eco, "distro": distro})
                    start = None
                elif "last_affected" in ev:
                    stats["skipped_last_affected"] += 1
                    start = None
            if start is not None:
                stats["skipped_unfixed"] += 1           # introduced but never fixed: no upper bound to state
    return rows


def read_advisories(path, stats=None):
    """Yield advisory objects from a file, a directory or an osv.dev .zip. A malformed entry is counted in stats['errors'] and skipped, never fatal."""
    def parse(name, raw):
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("not an object")
            return obj
        except (ValueError, UnicodeDecodeError):
            if stats is not None:
                stats["errors"] = stats.get("errors", 0) + 1
            return None
    if os.path.isdir(path):
        for root, _, files in os.walk(path):
            for f in sorted(files):
                if f.endswith(".json"):
                    with open(os.path.join(root, f), "rb") as fh:
                        o = parse(f, fh.read())
                    if o:
                        yield o
    elif path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in sorted(z.namelist()):
                if n.endswith(".json"):
                    o = parse(n, z.read(n))
                    if o:
                        yield o
    else:
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            d = json.loads(raw)
        except ValueError:
            if stats is not None:
                stats["errors"] = stats.get("errors", 0) + 1
            return
        for a in (d if isinstance(d, list) else [d]):
            if isinstance(a, dict):
                yield a
            elif stats is not None:
                stats["errors"] = stats.get("errors", 0) + 1


def unique_keys(rows):
    """siem.cve_feed is a ReplacingMergeTree keyed (package, cve_id, source): two rows with the same key would collapse into one and silently lose a version range.
    The 2nd, 3rd ... row for one key gets source 'osv:Debian:12#2', '#3' (assigned in input order, so a re-import of the same data yields the same keys).
    Works on any iterable (a generator is consumed lazily, so a large dump is never held in memory)."""
    seen = {}
    for r in rows:
        k = (r["package"], r["cve_id"], r["source"])
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > 1:
            r["source"] = "%s#%d" % (r["source"], seen[k])
        yield r


def convert_iter(path, stats, only=None):
    """Rows of an input, lazily, in a deterministic order, with unique keys. `stats` (advisories/matched/rows/skipped_*/errors) is complete once the generator is exhausted."""
    for k in ("advisories", "matched", "rows", "skipped_version_list", "skipped_range_type", "skipped_last_affected", "skipped_unfixed", "skipped_withdrawn", "errors"):
        stats.setdefault(k, 0)

    dedupe = any(o.startswith("Red Hat") for o in (only or ()))       # one release is stated once per repository: keep identical ranges once
    seen_rows = set()

    def raw():
        for adv in read_advisories(path, stats):
            stats["advisories"] += 1
            try:
                got = convert(adv, stats, only)
                if got:
                    stats["matched"] += 1
                for r in got:
                    if dedupe:
                        k = (r["package"], r["cve_id"], r["version_start"], r["version_end"], r["source"])
                        if k in seen_rows:
                            continue
                        seen_rows.add(k)
                    yield r
            except (KeyError, TypeError, AttributeError, ValueError):
                stats["errors"] += 1          # an advisory of an unexpected shape: counted, not fatal
    for r in unique_keys(raw()):
        stats["rows"] += 1
        yield r


def convert_all(path, stats, only=None):
    """All rows of an input as a list (offline tools and tests); the importer streams with convert_iter instead."""
    return list(convert_iter(path, stats, only))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("input", help="OSV .json file, directory of them, or the .zip from osv.dev")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jsonl", action="store_true", help="one row per line instead of a feed file")
    ap.add_argument("--feed-name", default="osv")
    ap.add_argument("--only", action="append", help="keep only this OSV ecosystem string, e.g. Debian:12 (repeatable); default: everything in the dump")
    a = ap.parse_args(argv)
    stats = {}
    rows = convert_all(a.input, stats, set(a.only) if a.only else None)
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    with open(a.out, "w") as f:
        if a.jsonl:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        else:
            json.dump({"feed": a.feed_name, "generated": now, "notice": "Converted from OSV by osv_loader.py; see its docstring for what is skipped.", "entries": rows}, f)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
