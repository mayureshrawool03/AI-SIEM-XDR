"""Latest available package versions from a Debian-format `Packages` index (Debian and Ubuntu archives publish these) -> rows for siem.package_latest.
OFFLINE: it parses index files you downloaded; it never contacts a network service and never touches the database.

  curl -O http://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz          # download the index yourself, from a mirror you trust
  python3 debian_index.py Packages.xz --distro debian:12 --label "debian bookworm main amd64" --out debian12.latest.json

Pass every index of the release that the hosts use (main, updates, security): the highest version per package wins, compared with dpkg's own rules.
What the number means: "the newest version the distribution repositories you gave it offer for that release", at the time the index was downloaded. It is NOT the
upstream project's newest release. RPM and Alpine indexes are not supported (their packages show latest version as unavailable).
"""
import argparse
import datetime
import gzip
import io
import json
import lzma
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "processor"))
from vuln import dpkg_vcmp  # noqa: E402


def open_index(path):
    """A text stream over Packages / .gz / .xz, decompressed incrementally (an Ubuntu universe index is ~60 MB of text)."""
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    if path.endswith(".xz"):
        return io.TextIOWrapper(lzma.open(path, "rb"), encoding="utf-8", errors="replace")
    return io.open(path, "r", encoding="utf-8", errors="replace")


def parse(fp):
    """Yield (Package, Version) from a deb822 index; stanzas are separated by a blank line, continuation lines start with whitespace."""
    cur = {}
    for line in fp:
        line = line.rstrip("\n")
        if not line:
            if cur.get("Package") and cur.get("Version"):
                yield cur["Package"], cur["Version"]
            cur = {}
        elif line[0] not in " \t" and ":" in line:
            k, v = line.split(":", 1)
            if k in ("Package", "Version"):
                cur[k] = v.strip()
    if cur.get("Package") and cur.get("Version"):
        yield cur["Package"], cur["Version"]


def latest(paths, best=None):
    """Highest version per package over all files (dpkg order), merged into `best` when given."""
    best = {} if best is None else best
    for p in paths:
        with open_index(p) as fp:
            for name, ver in parse(fp):
                if name not in best or dpkg_vcmp(ver, best[name]) > 0:
                    best[name] = ver
    return best


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("index", nargs="+", help="Packages, Packages.gz or Packages.xz")
    ap.add_argument("--distro", required=True, help="distro key of the hosts this index serves: debian:12, ubuntu:22.04 ...")
    ap.add_argument("--label", required=True, help="human-readable source shown in the console, e.g. 'debian bookworm main amd64'")
    ap.add_argument("--fetched", help="when the index was downloaded (UTC 'YYYY-MM-DD HH:MM:SS'); default: the newest file's modification time")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jsonl", action="store_true")
    a = ap.parse_args(argv)
    fetched = a.fetched or datetime.datetime.utcfromtimestamp(max(os.path.getmtime(p) for p in a.index)).strftime("%Y-%m-%d %H:%M:%S")
    best = latest(a.index)
    rows = [{"ecosystem": "dpkg", "distro": a.distro, "package": n, "latest_version": v, "source": "package-index", "source_ref": a.label, "fetched": fetched}
            for n, v in sorted(best.items())]
    with open(a.out, "w") as f:
        if a.jsonl:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        else:
            json.dump({"rows": rows}, f)
    print(json.dumps({"packages": len(rows), "distro": a.distro, "fetched": fetched}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
