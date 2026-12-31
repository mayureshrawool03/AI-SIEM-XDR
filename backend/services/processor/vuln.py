"""Version comparison + vulnerability matching against the CVE feed (siem.cve_feed).

Three comparison rules, chosen by ecosystem (the inventory `source` of the package):
  * 'dpkg'    Debian/Ubuntu: epoch:upstream-revision, '~' sorts before everything (dpkg's own algorithm)
  * 'rpm'     RPM: epoch:version-release (rpmvercmp: '~' and '^')
  * anything else: a loose upstream-version comparison (vcmp), used for upstream ranges
Distro-specific advisories (feed rows with an `ecosystem`, e.g. from OSV Debian/Ubuntu/AlmaLinux data) carry the DISTRO's fixed version including its
revision, so a package patched by the distro (a backport) is correctly NOT affected. Upstream ranges ignore revisions and cannot know about backports.

The JavaScript twin is backend/api/src/vercmp.js; both run the same vectors: backend/tests/vcmp_vectors.json and match_vectors.json.
"""
import hashlib
import json
import os
import re
import sys

PRE = r"(?:alpha|beta|rc|pre|preview|dev|snapshot|cr)"
PRE_SET = frozenset(["alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "cr"])


# ------------------------------------------------------------------ generic (upstream) comparison
def vkey(v):
    v = re.sub(r"^\d+:", "", v or "")                              # epoch
    m = re.match(r"^(.*?)[-+~](.*)$", v)
    # cut a distro revision / build metadata, but keep a pre-release tag (1.0-rc1, 2.0~beta2): it is part of the upstream version
    if m and not re.match(r"^" + PRE + r"[\d.]*", m.group(2), re.I):
        v = m.group(1)
    return [int(x) if x.isdigit() else x.lower() for x in re.findall(r"\d+|[A-Za-z]+", v)]


def vcmp(a, b):
    ka, kb = vkey(a), vkey(b)
    for x, y in zip(ka, kb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return 1 if isinstance(x, int) else -1       # numbers sort after letters (1.0 > 1.0rc)
    if len(ka) == len(kb):
        return 0
    longer, sign = (ka, 1) if len(ka) > len(kb) else (kb, -1)
    extra = longer[min(len(ka), len(kb))]
    if isinstance(extra, str) and extra in PRE_SET:
        return -sign                                  # 1.0rc1 < 1.0 (a pre-release precedes its release)
    # trailing letters (p2) after an equal prefix: 1.9.5p2 > 1.9.5 ; trailing zeros are equal
    if isinstance(extra, int) and extra == 0 and all(e == 0 for e in longer[min(len(ka), len(kb)):] if isinstance(e, int)):
        return 0
    return sign


# ------------------------------------------------------------------ dpkg
def _dorder(c):
    if c == "~":
        return -1
    if c.isdigit() and c.isascii():
        return 0
    if c.isalpha() and c.isascii():
        return ord(c)
    return ord(c) + 256


def _dverrev(a, b):
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first = 0
        while (i < la and not (a[i].isdigit() and a[i].isascii())) or (j < lb and not (b[j].isdigit() and b[j].isascii())):
            ac = _dorder(a[i]) if i < la else 0
            bc = _dorder(b[j]) if j < lb else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first:
                first = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first:
            return -1 if first < 0 else 1
    return 0


def _dsplit(v):
    v = v or ""
    epoch = 0
    m = re.match(r"^(\d+):(.*)$", v)
    if m:
        epoch, v = int(m.group(1)), m.group(2)
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, ""
    return epoch, up, rev


def dpkg_vcmp(a, b):
    ea, ua, ra = _dsplit(a)
    eb, ub, rb = _dsplit(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dverrev(ua, ub) or _dverrev(ra, rb)


# ------------------------------------------------------------------ rpm
def _alnum(c):
    return c.isascii() and c.isalnum()


def _rpmvercmp(a, b):
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _alnum(b[j]) and b[j] not in "~^":
            j += 1
        ta = i < la and a[i] == "~"
        tb = j < lb and b[j] == "~"
        if ta or tb:
            if not ta:
                return 1
            if not tb:
                return -1
            i += 1
            j += 1
            continue
        ca = i < la and a[i] == "^"
        cb = j < lb and b[j] == "^"
        if ca or cb:
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if not ca:
                return 1
            if not cb:
                return -1
            i += 1
            j += 1
            continue
        if not (i < la and j < lb):
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < la and a[i].isdigit() and a[i].isascii():
                i += 1
            while j < lb and b[j].isdigit() and b[j].isascii():
                j += 1
            isnum = True
        else:
            while i < la and a[i].isalpha() and a[i].isascii():
                i += 1
            while j < lb and b[j].isalpha() and b[j].isascii():
                j += 1
            isnum = False
        sa, sb = a[si:i], b[sj:j]
        if not sb:
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return -1 if sa < sb else 1
    if i >= la and j >= lb:
        return 0
    return 1 if i < la else -1


def _rsplit(v):
    v = v or ""
    epoch = None
    m = re.match(r"^(\d+):(.*)$", v)
    if m:
        epoch, v = int(m.group(1)), m.group(2)
    if "-" in v:
        ver, rel = v.rsplit("-", 1)
    else:
        ver, rel = v, ""
    return epoch, ver, rel


def rpm_vcmp(a, b):
    ea, va, ra = _rsplit(a)
    eb, vb, rb = _rsplit(b)
    # the agent reports "%{VERSION}-%{RELEASE}" without the epoch: only compare epochs when both sides state one
    if ea is not None and eb is not None and ea != eb:
        return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or _rpmvercmp(ra, rb)


COMPARE = {"dpkg": dpkg_vcmp, "rpm": rpm_vcmp}   # every other ecosystem (pypi, npm, windows-os, macos-os) uses the loose upstream comparison

# Inventory `source` of a package (what the agent reports) -> the feed `ecosystem` its advisories carry. Identity for dpkg / rpm / apk.
#   pip -> pypi, npm -> npm: language packages (OSV).   windows-os / macos-os: the operating system itself as a pseudo-package (MSRC build / NVD version).
# Sources NOT listed here and without an importer (registry = Windows installed software, app = macOS applications, brew = Homebrew) match only upstream-range rows.
HOST_ECOSYSTEM = {"pip": "pypi", "npm": "npm", "windows-os": "windows-os", "macos-os": "macos-os"}
LANGUAGE_ECOSYSTEMS = frozenset(["pypi", "npm"])
OS_ECOSYSTEMS = frozenset(["windows-os", "macos-os"])


def host_ecosystem(source):
    return HOST_ECOSYSTEM.get(source or "", source or "")


def norm_name(eco, name):
    """PyPI names are compared in PEP 503 normal form (case-insensitive, runs of - _ . equal); npm names are lower case already."""
    n = (name or "").lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "pypi" else n


def windows_family(version):
    """'10.0.19045.4894' -> '10.0.19045': the build family a Windows advisory is stated for (the last part is the update revision that is compared)."""
    return ".".join((version or "").split(".")[:3])


def distro_applies(row_distro, host_distro):
    """(applies, approximate). A CentOS host is served by Red Hat (rhel:N) advisories of the same major release, flagged approximate: CentOS rebuilds RHEL, so
    the fixed versions are right in substance but release strings carry a `.centos` tag and CentOS may lag or stop (CentOS 8 ended in 2021)."""
    if not row_distro or host_distro == row_distro:
        return True, False
    if row_distro.startswith("rhel:") and host_distro.startswith("centos:") and row_distro.split(":")[1] == host_distro.split(":")[1]:
        return True, True
    return False, False


def compare(eco, a, b):
    return COMPARE.get(eco or "", vcmp)(a, b)


def parsable(v):
    return any(isinstance(x, int) for x in vkey(v))


def in_range(eco, version, start, end):
    """start inclusive, end exclusive; an empty bound is open."""
    if start and compare(eco, version, start) < 0:
        return False
    if end and compare(eco, version, end) >= 0:
        return False
    return True


# ------------------------------------------------------------------ host distribution key
def distro_key(os_name, os_version):
    """('Ubuntu','22.04') -> 'ubuntu:22.04'; ('Debian GNU/Linux','12') -> 'debian:12'; ('AlmaLinux','9.3') -> 'almalinux:9'. '' when unknown."""
    n = (os_name or "").strip().lower()
    v = (os_version or "").strip().lower()
    if not n or not v:
        return ""
    # A release number looks like 12, 22.04, 9.3. Anything else (a kernel string such as 6.1.0-13-amd64, "testing", "sid") is NOT a release: the agent falls back to the
    # kernel version when /etc/os-release has no VERSION_ID, and reading that as a distribution release would pick the wrong advisories.
    if not re.match(r"^\d+(\.\d+){0,2}$", v):
        return ""
    if n.startswith("debian"):
        return "debian:" + v.split(".")[0]
    if n.startswith("ubuntu"):
        return "ubuntu:" + ".".join(v.split(".")[:2])
    if n.startswith("alpine"):
        return "alpine:" + ".".join(v.split(".")[:2])
    for name, key in (("almalinux", "almalinux"), ("rocky", "rocky"), ("red hat", "rhel"), ("centos", "centos"), ("oracle", "oracle"),
                      ("fedora", "fedora"), ("amazon", "amzn"), ("suse", "suse"), ("opensuse", "opensuse")):
        if n.startswith(name):
            return key + ":" + v.split(".")[0]
    return ""


# ------------------------------------------------------------------ binary -> source package aliases
def load_aliases(path=None):
    """{binary name: [feed package names]} from data/package_aliases.json ({"openssl": ["libssl3", ...]}). Explicit and reviewable: no guessing by name shape."""
    path = path or os.environ.get("PACKAGE_ALIASES") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "package_aliases.json")
    for p in (path, "/srv/data/package_aliases.json"):
        try:
            with open(p) as f:
                d = json.load(f)
            break
        except (IOError, OSError, ValueError):
            d = None
    rev = {}
    for src, bins in ((d or {}).get("aliases") or {}).items():
        for b in bins:
            rev.setdefault(b.lower(), []).append(src.lower())
    return rev


# A feed row as the matcher keeps it. The advisory text and links are only echoed into a finding, so they are cut to what a finding needs: with the real feeds loaded
# (Ubuntu / Debian / Red Hat ... hundreds of thousands of rows) keeping every description and link list in memory is what makes a pod run out of memory.
DESC_MAX, REFS_MAX = 240, 2
_INTERN = ("severity", "source", "ecosystem", "distro", "package", "version_start", "version_end", "fixed_version")


def lean(r):
    out = dict(r)
    for k in _INTERN:
        v = out.get(k)
        if isinstance(v, str):
            out[k] = sys.intern(v)                  # the same source / distro / severity strings repeat in every row
    out["description"] = (out.get("description") or "")[:DESC_MAX]
    out["refs"] = list(out.get("refs") or [])[:REFS_MAX]
    return out


def should_reload(signature, last_signature, age_s, max_age_s=6 * 3600):
    """The feed changes when an importer runs (about daily), not every minute: reload when its signature (row count, newest update) changed, or at least every `max_age_s`."""
    return last_signature is None or signature != last_signature or age_s >= max_age_s


class VulnIndex(object):
    def __init__(self, aliases=None):
        self.by_pkg = {}
        self.count = 0
        self.aliases = aliases if aliases is not None else {}

    def load(self, rows):
        """Build a new index from an iterable (a generator is consumed row by row) and swap it in only when it is complete, so a failed or partial read keeps the old one."""
        idx, n = {}, 0
        for r in rows:
            idx.setdefault(sys.intern(r["package"].lower()), []).append(lean(r))
            n += 1
        self.by_pkg = idx
        self.count = n

    def names_for(self, name):
        n = (name or "").lower()
        return [n] + [a for a in self.aliases.get(n, []) if a != n]

    def match(self, name, version, source="", distro=""):
        """Feed rows that affect `name` `version`. source = the host's package manager ('dpkg', 'rpm', ...), distro = distro_key() of the host.
        Rows with an `ecosystem` are distro advisories: they only apply to a host of that ecosystem and, when they name a distro, of that exact distro
        (comparing an Ubuntu version with a Debian advisory would be meaningless). Other rows are upstream ranges."""
        out = []
        host_eco = host_ecosystem(source)
        if host_eco in OS_ECOSYSTEMS and host_eco == "windows-os":
            distro = windows_family(version)                 # Windows advisories name the build family, not a distribution
        names = [norm_name(host_eco, name)] if host_eco in LANGUAGE_ECOSYSTEMS else self.names_for(name)
        for n in names:
            for r in self.by_pkg.get(n, []):
                eco, rd = r.get("ecosystem") or "", r.get("distro") or ""
                approx = False
                if eco:
                    if host_eco != eco:
                        continue
                    ok, approx = distro_applies(rd, distro)
                    if not ok:
                        continue
                    mode = "distro"
                else:
                    mode = "upstream"
                if not in_range(eco if mode == "distro" else "", version, r.get("version_start") or "", r.get("version_end") or ""):
                    continue
                m = dict(r)
                m["match_mode"], m["matched_name"] = mode, n
                if approx:
                    m["approximate"] = "centos-as-rhel"
                out.append(m)
        return out


def finding_id(asset_id, cve, pkg, scope, image):
    return hashlib.sha256(("|".join([asset_id, cve, pkg, scope, image])).encode()).hexdigest()[:32]
