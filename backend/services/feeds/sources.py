"""Advisory sources beyond OSV distro dumps: the Windows OS build (Microsoft MSRC) and the macOS version (NVD).

What they cover, and what they do not:
  * Windows : the OPERATING SYSTEM build only. Microsoft's CVRF update guide states, per product, the cumulative-update build that fixes a CVE (`FixedBuild`, e.g.
              10.0.19045.5131). A host is affected when its build (the agent reports it as the pseudo-package `windows`, source `windows-os`) is below the fixed build of
              ITS build family (10.0.19045). Applications (Office, .NET, browsers, drivers) and the registry "installed software" list are NOT covered. Hotpatch builds are
              ignored (only `Security Update` remediations count), so a hotpatched host can show as affected until its next cumulative update.
  * macOS   : the OS version only, from NVD CPE data (cpe:2.3:o:apple:macos and mac_os_x). NVD analyses CVEs with a delay and some Apple CVEs carry no version data yet,
              so absence of a CVE is not evidence of safety. Ranges stated with an inclusive upper bound, an exclusive lower bound, no upper bound or an exact version
              cannot be expressed as [start, fixed) and are skipped and counted, never approximated. Applications and Homebrew formulae have no source and stay unsupported.
Both write rows to siem.cve_feed with their own ecosystem ('windows-os' / 'macos-os'), so they only ever match the OS pseudo-package, never an application.
"""
import datetime
import json
import os
import re
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cvss  # noqa: E402
import feedlib  # noqa: E402
import osv_loader  # noqa: E402
from siemcommon.migrate import schema_problems  # noqa: E402

env = feedlib._env


# ------------------------------------------------------------------ which hosts need these sources
os_family = feedlib.os_family


def discover_extra(ch):
    """(os families present among the enrolled hosts, inventory sources reported in the last 7 days)."""
    fams = {os_family(r["os_name"]) for r in ch.query("SELECT asset_id, anyLast(os_name) AS os_name FROM siem.assets WHERE kind = 'host' GROUP BY asset_id")} - {""}
    srcs = {r["source"] for r in ch.query("SELECT DISTINCT source FROM siem.software_inventory WHERE ts > now() - INTERVAL 7 DAY")}
    return fams, srcs


# ------------------------------------------------------------------ Microsoft MSRC (CVRF v3.0)
WIN_BUILD = re.compile(r"^(10\.0|6\.[0-3])\.(\d+)\.(\d+)$")
MSRC_SEV = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def msrc_base():
    return env("FEED_MSRC_BASE", "https://api.msrc.microsoft.com/cvrf/v3.0").rstrip("/")


def select_updates(listing, months):
    """The newest `months` monthly security-update documents: [(alias, current release date, url)]. Release notes of other products (Mariner ...) are not security updates."""
    docs = []
    for u in listing.get("value", []):
        if re.search(r"Security Updates?$", u.get("DocumentTitle") or "") and re.match(r"^\d{4}-[A-Z][a-z]{2}$", u.get("ID") or "") and int(u["ID"][:4]) >= 2016:
            docs.append((u.get("InitialReleaseDate") or "", u["ID"], u.get("CurrentReleaseDate") or "", u.get("CvrfUrl") or "%s/cvrf/%s" % (msrc_base(), u["ID"])))
    docs.sort(reverse=True)
    return [(a, cur, url) for _, a, cur, url in docs[:months]]


def _decode_at(text, key, open_char):
    i = text.find('"%s":' % key)
    if i < 0:
        return None
    j = i + len(key) + 3
    while j < len(text) and text[j] in " \n\r\t":
        j += 1
    return j if text[j:j + 1] == open_char else None


def iter_cvrf(path):
    """(product id -> name, iterator of vulnerabilities) from a CVRF document, decoding one vulnerability at a time (the whole text is held, not the whole object tree)."""
    with open(path, "r", encoding="utf-8-sig") as f:
        text = f.read()
    dec = json.JSONDecoder()
    products, j = {}, _decode_at(text, "ProductTree", "{")
    if j is not None:
        def walk(node):
            if isinstance(node, dict):
                if "ProductID" in node and "Value" in node and isinstance(node["ProductID"], str):
                    products[node["ProductID"]] = node["Value"]
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        walk(dec.raw_decode(text, j)[0])
    meta = {}
    k = _decode_at(text, "DocumentTracking", "{")
    if k is not None:
        try:
            meta = dec.raw_decode(text, k)[0]
        except ValueError:
            meta = {}

    def vulns():
        v = _decode_at(text, "Vulnerability", "[")
        if v is None:
            return
        i = v + 1
        while i < len(text):
            while i < len(text) and text[i] in " \n\r\t,":
                i += 1
            if i >= len(text) or text[i] == "]":
                return
            obj, i = dec.raw_decode(text, i)
            yield obj
    return products, vulns(), meta


def convert_cvrf(path, stats, published_default="1970-01-01 00:00:00"):
    """{(cve, build family): row}. For one CVE and one build family the EARLIEST fixed build wins (the first cumulative update that fixed it)."""
    for k in ("vulns", "rows", "skipped_no_windows_build", "errors"):
        stats.setdefault(k, 0)
    products, vulns, meta = iter_cvrf(path)
    published = str((meta.get("InitialReleaseDate") or published_default))[:19].replace("T", " ")
    out = {}
    for v in vulns:
        stats["vulns"] += 1
        try:
            cve = (v.get("CVE") or "").strip()
            if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
                continue
            sev, exploited = "", 0
            for t in v.get("Threats") or []:
                val = str(((t.get("Description") or {}).get("Value")) or "")
                if t.get("Type") == 3 and val.lower() in MSRC_SEV:
                    sev = MSRC_SEV[val.lower()]
                if t.get("Type") == 1 and "exploited:yes" in val.replace(" ", "").lower():
                    exploited = 1
            score = max([float(x.get("BaseScore") or 0) for x in v.get("CVSSScoreSets") or []] or [0.0])
            builds = {}
            for r in v.get("Remediations") or []:
                fb = r.get("FixedBuild") or ""
                m = WIN_BUILD.match(fb)
                if r.get("Type") != 2 or r.get("SubType") != "Security Update" or not m or int(m.group(2)) < 6000:
                    continue                      # not a cumulative OS update with a Windows build number (Mariner / hotpatch / application fixes are excluded)
                if not any("windows" in (products.get(pid) or "").lower() for pid in r.get("ProductID") or []):
                    continue
                fam = ".".join(fb.split(".")[:3])
                key = tuple(int(x) for x in fb.split("."))
                if fam not in builds or key < builds[fam][0]:
                    builds[fam] = (key, fb, str(((r.get("Description") or {}).get("Value")) or ""))
            if not builds:
                stats["skipped_no_windows_build"] += 1
                continue
            title = str((v.get("Title") or {}).get("Value") or "")[:300]
            sevfinal = cvss.band(score) if score else (sev or "medium")
            for fam, (_, fb, kb) in builds.items():
                out[(cve, fam)] = {"cve_id": cve, "package": "windows", "version_start": "", "version_end": fb, "fixed_version": fb, "cvss": score, "severity": sevfinal,
                                   "exploit_known": exploited, "published": published, "source": "msrc:windows:" + fam, "ecosystem": "windows-os", "distro": fam,
                                   "description": (title + (" (KB%s)" % kb if kb.isdigit() else ""))[:1000],
                                   "refs": ["https://msrc.microsoft.com/update-guide/vulnerability/" + cve] + (["https://support.microsoft.com/help/" + kb] if kb.isdigit() else [])}
        except (KeyError, TypeError, ValueError, AttributeError):
            stats["errors"] += 1
    stats["rows"] += len(out)
    return out


def _state_of(docs):
    return ";".join("%s=%s" % (a, cur) for a, cur, _ in docs)


def _parse_state(text):
    return dict(p.split("=", 1) for p in (text or "").split(";") if "=" in p)


def import_msrc(ch, fetcher=None, force=False, months=None, tmpdir=None):
    """Import the Windows OS-build advisories of the newest `months` monthly updates. Incremental: only documents whose release date changed are downloaded;
    when none changed the attempt is `not_modified`. Returns the recorded feed_imports row; never raises for an upstream problem."""
    started = feedlib.utcnow()
    base = {"feed": "msrc:windows", "kind": "cve", "started": feedlib.ts(started)}
    problems = schema_problems(ch)
    if problems:
        return feedlib.record_import_safe(ch, base, "failed", "schema incomplete: " + "; ".join(problems))
    fetcher = fetcher or feedlib.Fetcher()
    months = int(months or env("FEED_MSRC_MONTHS", "24"))
    url = msrc_base() + "/updates"
    work = feedlib._workdir(tmpdir)
    try:
        listing = json.loads(fetcher.get(url, headers={"Accept": "application/json"})["text"])
        docs = select_updates(listing, months)
        if not docs:
            return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="failed", message="the update list holds no monthly security updates (format changed?); nothing was changed")
        prev = None if force else feedlib.last_import(ch, "msrc:windows", ok_only=True)
        seen = _parse_state((prev or {}).get("feed_version"))
        todo = [d for d in docs if seen.get(d[0]) != d[1]]
        newest = max(d[1] for d in docs)
        ts_newest = newest[:19].replace("T", " ")
        if not todo and prev:
            return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="not_modified", feed_version=_state_of(docs), feed_timestamp=ts_newest,
                                         message="no monthly update changed since the last successful import (%d documents)" % len(docs))
        t0 = feedlib.server_now(ch)
        stats, merged = {}, {}
        for alias, cur, durl in sorted(todo):                     # oldest first
            tmp = os.path.join(work, "msrc-%s.json" % uuid.uuid4().hex)
            try:
                fetcher.get(durl, dest=tmp, headers={"Accept": "application/json"})
                for k, row in convert_cvrf(tmp, stats).items():
                    if k not in merged or tuple(int(x) for x in row["fixed_version"].split(".")) < tuple(int(x) for x in merged[k]["fixed_version"].split(".")):
                        merged[k] = row
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        rows = list(merged.values())
        written = feedlib._insert_stream(ch, "siem.cve_feed", iter(rows))
        if len(todo) == len(docs):            # everything was re-read: rows of these sources that Microsoft no longer publishes can go
            ch.command("ALTER TABLE siem.cve_feed DELETE WHERE startsWith(source, 'msrc:windows:') AND updated < toDateTime({t:String})", {"t": t0}, settings={"mutations_sync": 1})
        msg = ("%d document(s) read of %d in the window; %d vulnerabilities -> %d rows (CVE x Windows build family); %d without a Windows OS build (applications, hotpatch, other products). "
               "Operating-system builds only: applications are not covered" % (len(todo), len(docs), stats.get("vulns", 0), written, stats.get("skipped_no_windows_build", 0)))
        if stats.get("errors"):
            msg += "; %d malformed entries" % stats["errors"]
        return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="partial" if stats.get("errors", 0) > max(5, 0.02 * max(stats.get("vulns", 1), 1)) else "ok",
                                     records=written, skipped=stats.get("skipped_no_windows_build", 0), errors=stats.get("errors", 0), feed_version=_state_of(docs), feed_timestamp=ts_newest, message=msg)
    except (feedlib.FetchError, ValueError) as e:
        return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="failed", message="download failed: %s" % feedlib.safe_text(e))
    except (RuntimeError, OSError) as e:
        return feedlib.record_import_safe(ch, dict(base, source=url), "failed", "import failed: %s" % str(e)[:500])


# ------------------------------------------------------------------ NVD (macOS)
NVD_PRODUCTS = ("macos", "mac_os_x")


def nvd_base():
    return env("FEED_NVD_BASE", "https://services.nvd.nist.gov/rest/json/cves/2.0").rstrip("/")


def convert_nvd(vuln, stats):
    """One NVD item -> macOS rows. Only ranges that read as [start, fixed) are kept; the rest is counted."""
    c = vuln.get("cve") or {}
    cve = c.get("id", "")
    if c.get("vulnStatus") == "Rejected":
        stats["rejected"] = stats.get("rejected", 0) + 1
        return [], True
    score, sev = None, ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        ms = (c.get("metrics") or {}).get(key) or []
        if ms:
            m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
            score = float((m.get("cvssData") or {}).get("baseScore") or 0) or None
            break
    severity = cvss.band(score) if score is not None else "medium"
    desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")[:1000]
    published = str(c.get("published") or "1970-01-01T00:00:00")[:19].replace("T", " ")
    rows, seen = [], set()
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = str(m.get("criteria", "")).split(":")
                if not m.get("vulnerable") or len(parts) < 6 or parts[2] != "o" or parts[3] != "apple" or parts[4] not in NVD_PRODUCTS:
                    continue
                if m.get("versionStartExcluding"):
                    stats["skipped_start_excluding"] = stats.get("skipped_start_excluding", 0) + 1
                    continue
                if m.get("versionEndIncluding"):
                    stats["skipped_end_including"] = stats.get("skipped_end_including", 0) + 1
                    continue
                end = m.get("versionEndExcluding")
                if not end:
                    stats["skipped_unfixed_or_exact"] = stats.get("skipped_unfixed_or_exact", 0) + 1       # no fixed version stated, or a single exact version
                    continue
                start = m.get("versionStartIncluding") or ""
                if (start, end) in seen:
                    continue
                seen.add((start, end))
                rows.append({"cve_id": cve, "package": "macos", "version_start": start, "version_end": end, "fixed_version": end, "cvss": score or 0.0, "severity": severity,
                             "exploit_known": 1 if c.get("cisaExploitAdd") else 0, "published": published, "source": "nvd:macos", "description": desc,
                             "refs": ["https://nvd.nist.gov/vuln/detail/" + cve], "ecosystem": "macos-os", "distro": ""})
    return rows, False


def nvd_pages(fetcher, api_key, since=None, until=None, sleep=time.sleep):
    """Yield every NVD item for the macOS CPE names, page by page (2000 per request). Without an API key NVD allows 5 requests per 30 s: the pacing below keeps under it."""
    pause = 0.8 if api_key else 6.5
    headers = {"Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    first = True
    for product in NVD_PRODUCTS:
        start = 0
        while True:
            q = "virtualMatchString=cpe:2.3:o:apple:%s&resultsPerPage=2000&startIndex=%d" % (product, start)
            if since:
                q += "&lastModStartDate=%s&lastModEndDate=%s" % (since.strftime("%Y-%m-%dT%H:%M:%S.000"), until.strftime("%Y-%m-%dT%H:%M:%S.000"))
            if not first:
                sleep(pause)
            first = False
            d = json.loads(fetcher.get(nvd_base() + "?" + q, headers=headers)["text"])
            items = d.get("vulnerabilities") or []
            for it in items:
                yield it
            start += len(items)
            if not items or start >= int(d.get("totalResults") or 0):
                break


def import_nvd_macos(ch, fetcher=None, force=False, api_key=None, sleep=time.sleep):
    """macOS OS-version advisories from NVD. Incremental by last-modified date (a full pull on the first run, after `force`, and every FEED_NVD_FULL_RESYNC_DAYS days to
    catch anything missed); rejected CVEs are removed. Returns the recorded feed_imports row; never raises for an upstream problem."""
    started = feedlib.utcnow()
    base = {"feed": "nvd:macos", "kind": "cve", "started": feedlib.ts(started)}
    problems = schema_problems(ch)
    if problems:
        return feedlib.record_import_safe(ch, base, "failed", "schema incomplete: " + "; ".join(problems))
    api_key = api_key if api_key is not None else env("NVD_API_KEY", "")
    fetcher = fetcher or feedlib.Fetcher()
    url = nvd_base()
    try:
        prev = None if force else feedlib.last_import(ch, "nvd:macos", ok_only=True)
        # feed_version carries the time of the last FULL pull; feed_timestamp the time up to which NVD data has been read. NVD limits a lastModified window to 120 days.
        parse = lambda t: datetime.datetime.strptime(str(t)[:19], "%Y-%m-%d %H:%M:%S")      # noqa: E731
        full, since, last_full = True, None, ""
        if prev and str(prev.get("feed_timestamp") or "") > "1971" and str(prev.get("feed_version") or "") > "1971":
            since, last_full = parse(prev["feed_timestamp"]), str(prev["feed_version"])
            resync = float(env("FEED_NVD_FULL_RESYNC_DAYS", "7")) * 86400
            full = (started - since).days >= 100 or (started - parse(last_full)).total_seconds() > resync
        t0 = feedlib.server_now(ch)
        until = started
        stats, rejected, items = {}, [], 0

        def rows_iter():
            nonlocal items
            for it in nvd_pages(fetcher, api_key, None if full else since, until, sleep):
                items += 1
                rows, rej = convert_nvd(it, stats)
                if rej:
                    rejected.append(it["cve"]["id"])
                for r in rows:
                    yield r
        written = feedlib._insert_stream(ch, "siem.cve_feed", osv_loader.unique_keys(rows_iter()))
        if full and items:
            ch.command("ALTER TABLE siem.cve_feed DELETE WHERE (source = 'nvd:macos' OR startsWith(source, 'nvd:macos#')) AND updated < toDateTime({t:String})", {"t": t0}, settings={"mutations_sync": 1})
        elif rejected:
            for i in range(0, len(rejected), 200):
                ch.command("ALTER TABLE siem.cve_feed DELETE WHERE (source = 'nvd:macos' OR startsWith(source, 'nvd:macos#')) AND cve_id IN {ids:Array(String)}", {"ids": rejected[i:i + 200]}, settings={"mutations_sync": 1})
        if full and not items:
            return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="failed", message="NVD returned no macOS entries (format or filter changed?); nothing was changed")
        skipped = sum(v for k, v in stats.items() if k.startswith("skipped_"))
        msg = ("%s pull: %d NVD entries -> %d rows; skipped %d (ranges that are not [start, fixed): inclusive upper bound, exclusive lower bound, no fixed version, exact version); %d rejected. "
               "NVD analyses CVEs with a delay: a CVE with no version data yet is absent. OS version only: applications and Homebrew are not covered%s"
               % ("full" if full else "incremental", items, written, skipped, stats.get("rejected", 0), "" if api_key else ". No NVD_API_KEY set: slower pacing (5 requests / 30 s)"))
        return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="ok", records=written, skipped=skipped, feed_timestamp=feedlib.ts(until),
                                     feed_version=feedlib.ts(until) if full else last_full, message=msg)
    except (feedlib.FetchError, ValueError) as e:
        return feedlib.record_import(ch, **base, source=url, finished=feedlib.ts(feedlib.utcnow()), status="failed", message="download failed: %s" % feedlib.safe_text(e))
    except (RuntimeError, OSError) as e:
        return feedlib.record_import_safe(ch, dict(base, source=url), "failed", "import failed: %s" % str(e)[:500])
