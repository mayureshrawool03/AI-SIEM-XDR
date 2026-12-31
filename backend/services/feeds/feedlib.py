"""Online importers for the vulnerability data the console needs, with status tracking in siem.feed_imports.

  CVE advisories : OSV (https://osv.dev) per-ecosystem dumps, e.g. https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip (all releases; the importer keeps the
                   host's release, e.g. Debian:12). NOTE: the per-release dumps (Debian:12/all.zip) are a stale 2024 snapshot and are not used.
                   OSV aggregates the Debian and Ubuntu security trackers and AlmaLinux / Rocky / Alpine advisories, with the DISTRO's fixed versions (so backports count).
  Package index  : Debian / Ubuntu `Packages.xz` indexes of the host's release (release, suites, components and architecture are chosen per host), each verified
                   against the SHA-256 listed in that suite's GPG-verified `InRelease`.

Package indexes are authenticated with the archive's GPG signature (InRelease verified with gpgv against the distribution's archive keyring) and each index file
against the SHA-256 in that signed file. OSV is not signed: it is a third-party aggregator.

Both are idempotent: a re-import replaces rows with the same key (ReplacingMergeTree) and, after a COMPLETE import, removes rows of that source that the
upstream no longer publishes. Every attempt (also a failed one) is recorded in siem.feed_imports. Nothing is ever fabricated: an empty or failed import is
reported as such. Limit, stated plainly: OSV is a third-party aggregator and is not signed.
"""
import datetime
import email.utils
import hashlib
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import quote, urlsplit, urlunsplit

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "processor"))
import debian_index  # noqa: E402
import osv_loader  # noqa: E402
from siemcommon.migrate import REQUIRED_OBJECTS, schema_problems  # noqa: E402
from siemcommon.redact import redact_text  # noqa: E402

UA = "siemxdr-feeds/1"
RETRY_STATUS = (429, 500, 502, 503, 504)


def _env(name, default):
    return os.environ.get(name, default)


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0, tzinfo=None)


def ts(d):
    return d.strftime("%Y-%m-%d %H:%M:%S")


EPOCH = "1970-01-01 00:00:00"


def safe_url(u):
    """A URL fit for logs and the status table: no user:password@ and no query string (mirrors and proxies may carry credentials or tokens there)."""
    try:
        p = urlsplit(str(u))
        if not p.scheme or not p.netloc:
            return redact_text(str(u))[0]
        host = p.netloc.rsplit("@", 1)[-1]
        return urlunsplit((p.scheme, host, p.path, "", ""))
    except ValueError:
        return "(unparseable url)"


def safe_text(t):
    return redact_text(str(t))[0]


class FetchError(Exception):
    def __init__(self, msg, status=None):
        Exception.__init__(self, msg)
        self.status = status


# ------------------------------------------------------------------ HTTP with timeouts, retries, rate-limit handling, size cap
class Fetcher(object):
    def __init__(self, session=None, retries=None, backoff=None, max_bytes=None, timeout=None, sleep=time.sleep, deadline=None, jitter=None, clock=time.monotonic):
        self.s = session or requests.Session()
        self.deadline = deadline          # monotonic time after which every request fails (the job timeout of the scheduler); None = no limit
        self.clock = clock
        self.jitter = float(_env("FEED_JITTER", "0.25")) if jitter is None else jitter     # +-fraction randomised onto every retry delay so instances do not retry in step
        self.retries = int(_env("FEED_RETRIES", "4")) if retries is None else retries
        self.backoff = float(_env("FEED_BACKOFF_S", "2")) if backoff is None else backoff
        self.max_bytes = int(float(_env("FEED_MAX_MB", "2048")) * 1024 * 1024) if max_bytes is None else max_bytes
        self.timeout = timeout or (float(_env("FEED_CONNECT_TIMEOUT_S", "10")), float(_env("FEED_READ_TIMEOUT_S", "60")))
        self.sleep = sleep

    def _wait(self, attempt, resp=None):
        delay = self.backoff * (2 ** attempt)
        if resp is not None and resp.headers.get("Retry-After", "").isdigit():
            delay = max(delay, min(int(resp.headers["Retry-After"]), 60))       # honour the server's rate-limit hint (bounded)
        delay = min(delay, 60)
        if self.jitter and delay:
            delay *= 1 + random.uniform(-self.jitter, self.jitter)
        self._check_deadline()
        self.sleep(max(0.0, delay))

    def _check_deadline(self):
        if self.deadline is not None and self.clock() > self.deadline:
            raise FetchError("the job timeout was reached (FEEDS_JOB_TIMEOUT_S): the download was abandoned")

    def get(self, url, dest=None, etag=None, last_modified=None, headers=None):
        """GET `url`. dest=None returns the body as text (small files); otherwise streams to `dest`.
        Returns {'status': 'ok'|'not_modified', 'etag', 'last_modified', 'bytes', 'text'}. Raises FetchError."""
        headers = dict({"User-Agent": UA}, **(headers or {}))        # extra headers (Accept, apiKey) are never logged: errors name the URL only, without its query
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        last = None
        for attempt in range(self.retries + 1):
            self._check_deadline()
            try:
                with self.s.get(url, headers=headers, stream=True, timeout=self.timeout) as r:
                    if r.status_code == 304:
                        return {"status": "not_modified", "etag": etag, "last_modified": last_modified, "bytes": 0, "text": None}
                    if r.status_code in RETRY_STATUS:
                        last = FetchError("HTTP %d from %s" % (r.status_code, safe_url(url)), r.status_code)
                        if attempt < self.retries:
                            self._wait(attempt, r)
                            continue
                        raise last
                    if r.status_code != 200:
                        raise FetchError("HTTP %d from %s" % (r.status_code, safe_url(url)), r.status_code)
                    declared = r.headers.get("Content-Length")
                    if declared and declared.isdigit() and int(declared) > self.max_bytes:
                        raise FetchError("%s is %s bytes, over the %d byte limit (FEED_MAX_MB)" % (safe_url(url), declared, self.max_bytes))
                    got, chunks = 0, []
                    out = open(dest, "wb") if dest else None
                    try:
                        for chunk in r.iter_content(65536):
                            self._check_deadline()
                            got += len(chunk)
                            if got > self.max_bytes:
                                raise FetchError("%s exceeded the %d byte limit (FEED_MAX_MB)" % (safe_url(url), self.max_bytes))
                            if out:
                                out.write(chunk)
                            else:
                                chunks.append(chunk)
                    finally:
                        if out:
                            out.close()
                    encoded = r.headers.get("Content-Encoding", "")
                    if declared and declared.isdigit() and not encoded and int(declared) != got:
                        raise requests.exceptions.ChunkedEncodingError("truncated download: %d of %s bytes" % (got, declared))
                    text = None if dest else b"".join(chunks).decode("utf-8", "replace")
                    return {"status": "ok", "etag": r.headers.get("ETag"), "last_modified": r.headers.get("Last-Modified"), "bytes": got, "text": text}
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout, requests.exceptions.ChunkedEncodingError) as e:
                last = FetchError("%s: %s" % (safe_url(url), safe_text(str(e)[:200])))
                if attempt < self.retries:
                    self._wait(attempt)
                    continue
                raise last
        raise last or FetchError("unreachable")


# ------------------------------------------------------------------ what to import for which host distribution
CODENAMES = {"debian:11": "bullseye", "debian:12": "bookworm", "debian:13": "trixie",
             "ubuntu:20.04": "focal", "ubuntu:22.04": "jammy", "ubuntu:24.04": "noble", "ubuntu:24.10": "oracular", "ubuntu:25.04": "plucky"}
DEB_ARCH = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64", "armhf": "armhf", "i386": "i386", "ppc64el": "ppc64el", "s390x": "s390x", "riscv64": "riscv64"}


def osv_ecosystem(distro):
    """host distro key -> OSV ecosystem name, or None when OSV data for it is not imported."""
    n, _, v = (distro or "").partition(":")
    if not v:
        return None
    if n == "debian" and distro in CODENAMES:
        return "Debian:" + v
    if n == "ubuntu" and distro in CODENAMES:
        y, m = (v.split(".") + ["0"])[:2]
        return "Ubuntu:%s:LTS" % v if (m == "04" and int(y) % 2 == 0) else "Ubuntu:%s" % v
    if n in ("rhel", "centos"):
        return "Red Hat:enterprise_linux:" + v        # CentOS rebuilds RHEL: Red Hat's advisories serve both (approximate for CentOS, flagged by the matcher)
    if n == "almalinux":
        return "AlmaLinux:" + v
    if n == "rocky":
        return "Rocky Linux:" + v
    if n == "alpine":
        return "Alpine:v" + v
    return None


def osv_dump(eco):
    """'Debian:12' -> 'Debian' (the dump that is actually maintained: one file per base ecosystem, holding every release)."""
    return eco.split(":")[0]


def cve_unsupported_reason(distro):
    return None if osv_ecosystem(distro) else "no OSV ecosystem is mapped for %s (supported: Debian 11-13, Ubuntu 20.04+, RHEL and CentOS (via Red Hat), AlmaLinux, Rocky Linux, Alpine)" % (distro or "an unknown distribution")


def only_for(eco):
    """The ecosystem strings kept from a dump for this feed. Red Hat repositories of a release ('...:8::appstream') are matched by prefix."""
    return {eco, eco + "::*"} if eco.startswith("Red Hat:") else {eco}


def index_unsupported_reason(distro):
    if distro in CODENAMES:
        return None
    if (distro or "").split(":")[0] in ("debian", "ubuntu"):
        return "%s is not a supported release for package-index import (supported: %s)" % (distro, ", ".join(sorted(CODENAMES)))
    return "package-index import supports Debian and Ubuntu only; there is no trustworthy importer for %s" % (distro or "an unknown distribution")


def index_plan(distro, arches):
    """The Packages.xz files that describe one release: [{base, suite, component, arch, primary}]. Debian: main; Ubuntu: main + universe (override: FEED_INDEX_COMPONENTS)."""
    code = CODENAMES[distro]
    deb = distro.startswith("debian")
    base = _env("FEED_DEBIAN_MIRROR", "https://deb.debian.org/debian") if deb else _env("FEED_UBUNTU_MIRROR", "https://archive.ubuntu.com/ubuntu")
    sec = _env("FEED_DEBIAN_SECURITY", "https://security.debian.org/debian-security") if deb else base
    comps = [c.strip() for c in _env("FEED_INDEX_COMPONENTS", "main" if deb else "main,universe").split(",") if c.strip()]
    suites = [(base, code, True), (base, code + "-updates", False), (sec, code + "-security", False)]
    return [{"base": b.rstrip("/"), "suite": s, "component": c, "arch": a, "primary": p} for (b, s, p) in suites for c in comps for a in sorted(arches)]


# ------------------------------------------------------------------ GPG verification of the distribution's InRelease
KEYRINGS = {"debian": ("FEED_KEYRING_DEBIAN", "/usr/share/keyrings/debian-archive-keyring.gpg"), "ubuntu": ("FEED_KEYRING_UBUNTU", "/usr/share/keyrings/ubuntu-archive-keyring.gpg")}
BAD_SIG = ("BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG")


def gpg_mode():
    """require (default): index data is only used when InRelease carries a valid signature from the archive keyring.  off: unauthenticated Release (HTTPS + hashes only)."""
    m = _env("FEED_VERIFY_GPG", "require").strip().lower()
    return "off" if m in ("off", "false", "0", "no") else "require"


def keyring_for(distro):
    var, default = KEYRINGS[distro.split(":")[0]]
    return _env(var, default)


def clearsigned_text(text):
    """The signed text of a clear-signed document, with a strict shape check: exactly one signed block, nothing before it and nothing after the signature."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0] != "-----BEGIN PGP SIGNED MESSAGE-----":
        raise FetchError("InRelease is not a clear-signed document")
    if text.count("-----BEGIN PGP SIGNED MESSAGE-----") != 1 or text.count("-----BEGIN PGP SIGNATURE-----") != 1:
        raise FetchError("InRelease does not have exactly one signed block")
    try:
        start = lines.index("", 1) + 1                       # headers (Hash: ...) end at the first blank line
        end = lines.index("-----BEGIN PGP SIGNATURE-----")
        tail = lines.index("-----END PGP SIGNATURE-----")
    except ValueError:
        raise FetchError("InRelease is malformed")
    if any(l.strip() for l in lines[tail + 1:]):
        raise FetchError("InRelease has data after the signature")
    return "\n".join(l[2:] if l.startswith("- ") else l for l in lines[start:end])


def verify_inrelease(text, keyring):
    """Verify a clear-signed InRelease with gpgv and return its signed text. Raises FetchError (never returns unverified content)."""
    gpgv = shutil.which(_env("FEED_GPGV", "gpgv"))
    if not gpgv:
        raise FetchError("gpgv is not installed, so the package index cannot be authenticated (install gpgv, or set FEED_VERIFY_GPG=off to accept unauthenticated indexes)")
    if not os.path.isfile(keyring):
        raise FetchError("archive keyring %s not found (install debian-archive-keyring / ubuntu-keyring, or set FEED_KEYRING_DEBIAN / FEED_KEYRING_UBUNTU)" % keyring)
    body = clearsigned_text(text)
    with tempfile.TemporaryDirectory(dir=_workdir()) as d:
        path = os.path.join(d, "InRelease")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        r = subprocess.run([gpgv, "--status-fd", "1", "--keyring", keyring, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60,
                           env={"GNUPGHOME": d, "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"})
    status = [l.split() for l in r.stdout.splitlines() if l.startswith("[GNUPG:]")]
    kinds = [x[1] for x in status if len(x) > 1]
    if any(k in BAD_SIG for k in kinds):
        raise FetchError("GPG signature of InRelease is BAD (tampered or expired): the package index was not used")
    if "VALIDSIG" not in kinds:
        raise FetchError("GPG signature of InRelease could not be verified against %s (%s): the keyring may be outdated for this release, or the file is not signed by the archive" % (
            os.path.basename(keyring), "unknown signing key" if "NO_PUBKEY" in kinds else "no valid signature"))
    return body


# ------------------------------------------------------------------ database helpers
def server_now(ch):
    return ch.query("SELECT toString(now()) AS t")[0]["t"]


def os_family(os_name):
    """'Microsoft Windows 10 Pro' / 'Windows Server 2022' -> 'windows';  'macOS' / 'Mac OS X' / 'Darwin' -> 'macos';  else ''. (Their advisories are not distro advisories.)"""
    n = (os_name or "").strip().lower()
    if n.startswith("windows") or n.startswith("microsoft windows"):
        return "windows"
    if n.startswith(("macos", "mac os", "darwin", "os x")):
        return "macos"
    return ""


def discover_hosts(ch):
    """{distro key: {deb architectures}} for the hosts that reported an OS, plus the list of hosts with an unknown distro."""
    sys.path.insert(0, os.path.join(HERE, "..", "processor"))
    from vuln import distro_key
    assets = ch.query("SELECT asset_id, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version FROM siem.assets WHERE kind = 'host' GROUP BY asset_id")
    arch = {}
    for r in ch.query("SELECT asset_id, arch, count() AS n FROM siem.software_inventory WHERE arch NOT IN ('all', '') AND ts > now() - INTERVAL 7 DAY GROUP BY asset_id, arch ORDER BY n DESC"):
        arch.setdefault(r["asset_id"], r["arch"])         # most common architecture of the host
    out, unknown = {}, []
    for a in assets:
        d = distro_key(a["os_name"], a["os_version"])
        if not d:
            if not os_family(a["os_name"]):          # Windows / macOS hosts have their own sources (MSRC / NVD); they are not "unknown"
                unknown.append(a["asset_id"])
            continue
        out.setdefault(d, set()).add(DEB_ARCH.get(arch.get(a["asset_id"], "amd64"), "amd64"))
    return out, unknown


def record_import(ch, **f):
    row = {"import_id": uuid.uuid4().hex, "feed": "", "kind": "", "source": "", "source_ref": "", "started": EPOCH, "finished": EPOCH, "status": "failed",
           "records": 0, "skipped": 0, "errors": 0, "feed_version": "", "feed_timestamp": EPOCH, "message": ""}
    row.update(f)
    row["message"] = safe_text(row["message"])[:1000]
    row["source"] = safe_url(row["source"]) if row["source"] else ""
    ch.insert("siem.feed_imports", [row])
    return row


def last_import(ch, feed, ok_only=False):
    rows = ch.query("SELECT * FROM siem.feed_imports WHERE feed = {f:String} %s ORDER BY finished DESC LIMIT 1" % ("AND status IN ('ok','partial','not_modified')" if ok_only else ""), {"f": feed})
    return rows[0] if rows else None


def _http_ts(v):
    try:
        return ts(email.utils.parsedate_to_datetime(v).astimezone(datetime.timezone.utc))
    except (TypeError, ValueError):
        return EPOCH


def _batches(rows, n=5000):
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def _insert(ch, table, rows, tries=3):
    for batch in _batches(rows):
        for k in range(tries):
            try:
                ch.insert(table, batch)
                break
            except RuntimeError:
                if k == tries - 1:
                    raise
                time.sleep(2 * (k + 1))



def _insert_stream(ch, table, rows, n=5000):
    """Insert from an iterator in bounded batches (a large advisory dump is never held in memory). Returns the number of rows written."""
    total, batch = 0, []
    for r in rows:
        batch.append(r)
        if len(batch) >= n:
            _insert(ch, table, batch)
            total += len(batch)
            batch = []
    if batch:
        _insert(ch, table, batch)
        total += len(batch)
    return total


class NullCH(object):
    """--dry-run: no database at all. Downloads, verifies and converts exactly like a real import, then reports what WOULD be written."""
    def __init__(self):
        self.inserted, self.commands = {}, []

    def insert(self, table, rows):
        self.inserted.setdefault(table.replace("siem.", ""), []).extend(rows)
        return len(rows)

    def command(self, sql, *a, **k):
        self.commands.append(sql)
        return ""

    def query(self, sql, params=None, **kw):
        if "FROM system.columns" in sql:
            return [{"table": t, "name": c} for t, cols in REQUIRED_OBJECTS.items() for c in cols]
        if "toString(now())" in sql:
            return [{"t": ts(utcnow())}]
        return []


RELEASE_NUMBER = re.compile(r"^\d+(\.\d+){0,2}$")


def host_report(ch):
    """One row per host: what it reported, the distribution detected from it, and the reason when none could be (never guessed)."""
    sys.path.insert(0, os.path.join(HERE, "..", "processor"))
    from vuln import distro_key
    out = []
    for a in ch.query("SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version FROM siem.assets WHERE kind = 'host' GROUP BY asset_id ORDER BY hostname"):
        n, v = (a["os_name"] or "").strip(), (a["os_version"] or "").strip()
        d = distro_key(n, v)
        fam = os_family(n)
        if fam and not d:       # Windows / macOS: assessed from the OS build / version (Microsoft MSRC / NVD), not from a distribution
            out.append(dict(a, distro="", reason="", cve_source="Microsoft MSRC (Windows OS build)" if fam == "windows" else "NVD (macOS version)", index="not applicable (no package index for %s)" % fam))
            continue
        why = "" if d else ("the agent reported no OS name" if not n else "the agent reported no OS version" if not v else
                            '"%s" is not a release number (a kernel string or a rolling release such as testing/sid)' % v if not RELEASE_NUMBER.match(v.lower()) else "distribution %s %s is not recognised" % (n, v))
        out.append(dict(a, distro=d, reason=why, cve_source=osv_ecosystem(d) if d else None, index=("supported" if d and not index_unsupported_reason(d) else (index_unsupported_reason(d) if d else None))))
    return out


# ------------------------------------------------------------------ CVE advisories (OSV)
def import_cve(ch, distro=None, ecosystem=None, file=None, fetcher=None, force=False, tmpdir=None, cache=None):
    """Import one release (e.g. Debian:12) from its ecosystem dump (Debian/all.zip). Returns the recorded feed_imports row. Never raises for an upstream problem:
    the failure is recorded and returned. `cache` ({url: (path, etag, last_modified)}) lets several releases of one ecosystem share a single download per run."""
    eco = ecosystem or osv_ecosystem(distro)
    started = utcnow()
    feed = "osv:" + (eco or "unknown")
    base = {"feed": feed, "kind": "cve", "started": ts(started)}
    if not eco:
        return record_import(ch, **base, finished=ts(utcnow()), status="failed", message=cve_unsupported_reason(distro))
    problems = schema_problems(ch)
    if problems:
        return record_import_safe(ch, base, "failed", "schema incomplete: " + "; ".join(problems))
    fetcher = fetcher or Fetcher()
    url = _env("FEED_OSV_BASE", "https://osv-vulnerabilities.storage.googleapis.com").rstrip("/") + "/" + quote(osv_dump(eco), safe=":") + "/all.zip"
    own_tmp = None
    try:
        if file:
            path, etag, lm, source = file, "", EPOCH, "file:" + os.path.basename(file)
        else:
            source = url
            if cache is not None and url in cache:
                path, etag, lm = cache[url]
            else:
                prev = None if force else last_import(ch, feed, ok_only=True)
                own_tmp = os.path.join(_workdir(tmpdir), "osv-%s.zip" % uuid.uuid4().hex)
                res = fetcher.get(url, dest=own_tmp, etag=(prev or {}).get("feed_version") or None)
                if res["status"] == "not_modified":
                    return record_import(ch, **base, source=source, finished=ts(utcnow()), status="not_modified", feed_version=prev["feed_version"],
                                         feed_timestamp=prev["feed_timestamp"], message="upstream file unchanged since the last successful import (ETag)")
                path, etag, lm = own_tmp, res["etag"] or "", _http_ts(res["last_modified"])
                if cache is not None:
                    cache[url] = (path, etag, lm)
                    own_tmp = None                       # the caller removes cached downloads when the run ends
        t0 = server_now(ch)
        stats = {}
        written = _insert_stream(ch, "siem.cve_feed", osv_loader.convert_iter(path, stats, only_for(eco)))      # bounded batches; nothing is deleted until the whole file converted
        total = stats["advisories"]
        if total == 0 or stats["matched"] == 0:
            return record_import(ch, **base, source=source, finished=ts(utcnow()), status="failed", errors=stats["errors"], feed_version=etag, feed_timestamp=lm,
                                 message=("the file contains no advisories (wrong URL or format?)" if total == 0 else "the dump holds %d advisories but none for ecosystem %s (renamed upstream?)" % (total, eco)) + "; nothing was changed")
        skipped = sum(stats[k] for k in stats if k.startswith("skipped_"))
        partial = stats["errors"] > max(5, 0.02 * total)
        if not partial:
            # remove advisories of this source that upstream no longer publishes (withdrawn / fixed-and-removed); rows written in this run are newer than t0
            ch.command("ALTER TABLE siem.cve_feed DELETE WHERE (source = {s:String} OR startsWith(source, {p:String})) AND updated < toDateTime({t:String})",
                       {"s": "osv:" + eco, "p": "osv:" + eco + "#", "t": t0}, settings={"mutations_sync": 1})
        msg = "%d advisories for %s (of %d in the dump) -> %d rows; skipped %d (last_affected / version lists / unfixed / withdrawn / unsupported range types)%s" % (
            stats["matched"], eco, total, written, skipped, "; %d malformed entries" % stats["errors"] if stats["errors"] else "")
        age = (utcnow() - datetime.datetime.strptime(lm, "%Y-%m-%d %H:%M:%S")).days if lm != EPOCH else None
        if age is not None:
            msg += "; upstream file last modified %s (%d day(s) ago)" % (lm, age)
            if age > float(_env("FEED_UPSTREAM_MAX_AGE_DAYS", "14")):
                msg += " -- THE SOURCE LOOKS UNMAINTAINED: the data is old even though the import succeeded"
        if partial:
            msg += "; TOO MANY malformed entries, so rows no longer published upstream were NOT removed"
        return record_import(ch, **base, source=source, source_ref=eco, finished=ts(utcnow()), status="partial" if partial else "ok", records=written, skipped=skipped,
                             errors=stats["errors"], feed_version=etag, feed_timestamp=lm, message=msg)
    except FetchError as e:
        return record_import(ch, **base, source=url, finished=ts(utcnow()), status="failed", message="download failed: %s" % e)
    except (RuntimeError, OSError, ValueError) as e:       # database or file problems: recorded too
        return record_import_safe(ch, dict(base, source=url), "failed", "import failed: %s" % str(e)[:500])
    finally:
        if own_tmp:
            try:
                os.remove(own_tmp)
            except OSError:
                pass


def _workdir(tmpdir=None):
    d = tmpdir or _env("FEED_TMP_DIR", "/tmp")
    os.makedirs(d, exist_ok=True)
    return d


def release_cache(cache):
    for path, _, _ in (cache or {}).values():
        try:
            os.remove(path)
        except OSError:
            pass
    if cache:
        cache.clear()


def record_import_safe(ch, base, status, message):
    try:
        return record_import(ch, **base, finished=ts(utcnow()), status=status, message=message)
    except RuntimeError:
        return dict(base, status=status, message=message, finished=ts(utcnow()))      # the status table itself is unreachable: still return it to the caller


# ------------------------------------------------------------------ package index (Debian / Ubuntu)
def import_index(ch, distro, arches=None, fetcher=None, tmpdir=None, force=False):
    """Import the Packages indexes of one Debian/Ubuntu release. Incremental: the (small, GPG-verified) InRelease files are always fetched, and the large Packages.xz files
    only when their signed SHA-256 changed since the last successful import (digest kept in feed_version); otherwise the attempt is recorded as `not_modified`."""
    started = utcnow()
    feed = "index:" + distro
    base = {"feed": feed, "kind": "package_index", "started": ts(started)}
    why = index_unsupported_reason(distro)
    if why:
        return record_import(ch, **base, finished=ts(utcnow()), status="failed", message="unsupported: " + why)
    problems = schema_problems(ch)
    if problems:
        return record_import_safe(ch, base, "failed", "schema incomplete: " + "; ".join(problems))
    fetcher = fetcher or Fetcher()
    arches = sorted(arches or {"amd64"})
    plan = index_plan(distro, arches)
    work = _workdir(tmpdir)
    best, releases, used, skipped_suites, errors = {}, {}, [], [], 0
    mode = gpg_mode()
    source = plan[0]["base"]
    try:
        # phase 1: the signed Release files say which index files exist and what their hashes are (small downloads)
        wanted = []
        for t in plan:
            rel_url = "%s/dists/%s/%s" % (t["base"], t["suite"], "InRelease" if mode == "require" else "Release")
            rel_path = "%s/binary-%s/Packages.xz" % (t["component"], t["arch"])
            try:
                if rel_url not in releases:
                    text = fetcher.get(rel_url)["text"]
                    releases[rel_url] = parse_release(verify_inrelease(text, keyring_for(distro)) if mode == "require" else text)
                want = releases[rel_url].get(rel_path)
                if not want:
                    raise FetchError("%s does not list %s" % (safe_url(rel_url), rel_path), 404)
                wanted.append((t, rel_path, want))
            except FetchError as e:
                if e.status == 404 and not t["primary"]:
                    skipped_suites.append("%s/%s/%s" % (t["suite"], t["component"], t["arch"]))       # e.g. a release with no -updates yet
                    continue
                raise
        digest = hashlib.sha256("\n".join(sorted("%s/dists/%s/%s=%s" % (t["base"], t["suite"], rp, w) for t, rp, w in wanted)).encode()).hexdigest()
        prev = None if force else last_import(ch, feed, ok_only=True)
        if prev and prev.get("feed_version") == digest and prev.get("status") in ("ok", "not_modified") and int((ch.query(
                "SELECT count() AS n FROM siem.package_latest WHERE ecosystem = 'dpkg' AND distro = {d:String}", {"d": distro}) or [{"n": 0}])[0]["n"]) > 0:
            return record_import(ch, **base, source=source, source_ref=prev.get("source_ref", ""), finished=ts(utcnow()), status="not_modified", records=0, skipped=len(skipped_suites),
                                 feed_version=digest, feed_timestamp=prev.get("feed_timestamp", EPOCH),
                                 message="no index file changed since the last successful import (signed SHA-256 unchanged); %d package rows kept" % int(prev.get("records") or 0))
        # phase 2: download only what changed overall; every file is checked against its signed hash
        for t, rel_path, want in wanted:
            tmp = os.path.join(work, "idx-%s.xz" % uuid.uuid4().hex)
            try:
                fetcher.get("%s/dists/%s/%s" % (t["base"], t["suite"], rel_path), dest=tmp)
                if sha256_file(tmp) != want:
                    raise FetchError("SHA-256 of %s does not match the Release file (corrupt or tampered download)" % rel_path)
                debian_index.latest([tmp], best)
                used.append("%s/%s/%s" % (t["suite"], t["component"], t["arch"]))
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        if not best:
            return record_import(ch, **base, source=source, finished=ts(utcnow()), status="failed", message="the indexes contained no packages; nothing was changed")
        fetched = ts(utcnow())
        label = "%s %s: %s (%s)" % (distro.split(":")[0].capitalize(), CODENAMES[distro], ", ".join(used), source)
        rows = [{"ecosystem": "dpkg", "distro": distro, "package": n, "latest_version": v, "source": "package-index", "source_ref": label, "fetched": fetched} for n, v in sorted(best.items())]
        _insert_stream(ch, "siem.package_latest", iter(rows))
        ch.command("ALTER TABLE siem.package_latest DELETE WHERE ecosystem = 'dpkg' AND distro = {d:String} AND fetched < toDateTime({t:String})", {"d": distro, "t": fetched}, settings={"mutations_sync": 1})
        msg = "%d packages from %d index file(s)%s; %s" % (len(rows), len(used), "; skipped (not published): " + ", ".join(skipped_suites) if skipped_suites else "",
                                                          "InRelease GPG-verified and every file matched its signed SHA-256" if mode == "require" else "GPG verification OFF (FEED_VERIFY_GPG=off): only HTTPS and the unsigned Release hashes protect this data")
        return record_import(ch, **base, source=source, source_ref=label, finished=ts(utcnow()), status="ok", records=len(rows), skipped=len(skipped_suites), errors=errors,
                             feed_version=digest, feed_timestamp=fetched, message=msg)
    except FetchError as e:
        return record_import(ch, **base, source=source, finished=ts(utcnow()), status="failed", errors=1, message="download failed: %s" % e)
    except (RuntimeError, OSError, ValueError) as e:
        return record_import_safe(ch, dict(base, source=source), "failed", "import failed: %s" % str(e)[:500])


def parse_release(text):
    """{ 'main/binary-amd64/Packages.xz': sha256 } from the SHA256 section of a Release file."""
    out, on = {}, False
    for line in (text or "").splitlines():
        if not line.startswith((" ", "\t")):
            on = line.strip() == "SHA256:"
            continue
        if on:
            p = line.split()
            if len(p) == 3:
                out[p[2]] = p[0].lower()
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
