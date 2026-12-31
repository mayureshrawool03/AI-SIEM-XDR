#!/usr/bin/env python3
"""Rebuilds backend/ruleset/mitre_map.json from an official MITRE ATT&CK STIX bundle and RECORDS WHICH RELEASE IT CAME FROM (docs/mitre-attack.md).

    python3 scripts/build-mitre-map.py /path/enterprise-attack-<version>.json            # shows what would change, writes nothing
    python3 scripts/build-mitre-map.py /path/enterprise-attack-<version>.json --write

Get the file from MITRE's attack-stix-data repository (folder enterprise-attack). This script downloads nothing. The version is read from the bundle itself,
never from the file name or the command line. It writes mitre_map.json and mitre_map.meta.json; the console shows the version only while the two match."""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class Refused(Exception):
    pass


def parse(bundle):
    """-> (version, {technique id: {name, tactics}}). Revoked and deprecated entries are left out."""
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise Refused("not a STIX bundle: it has no list of objects")
    versions = [str(o.get("x_mitre_version", "")) for o in objects if o.get("type") == "x-mitre-collection" and "enterprise" in str(o.get("name", "")).lower()]
    if len(versions) != 1 or not re.match(r"^\d{1,2}(\.\d{1,2})?$", versions[0]):
        raise Refused("the bundle does not state one Enterprise ATT&CK version (x-mitre-collection), so no version can be recorded")
    out = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ids = [r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if len(ids) != 1 or not ID.match(str(ids[0])):
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")]
        out[ids[0]] = {"name": str(o.get("name", "")), "tactics": tactics}
    if not out:
        raise Refused("no techniques found in the bundle")
    return "v" + versions[0], dict(sorted(out.items()))


def used_by_detections(root):
    """technique ids the platform's own detections name: all of them must exist in a new map"""
    with open(os.path.join(root, "backend", "api", "src", "attack", "detections.json"), encoding="utf-8") as f:
        catalog = json.load(f)
    return sorted({t for group in ("native", "ueba") for d in catalog[group] for t in d["mitre"]})


def build(path, root=ROOT, write=False, minimum=500, allow_missing=False, out=print):
    with open(path, "rb") as f:
        raw = f.read()
    try:
        version, new = parse(json.loads(raw.decode("utf-8")))
    except ValueError:
        raise Refused("the file is not valid JSON")
    if len(new) < minimum:
        raise Refused("only %d techniques: this does not look like a complete Enterprise bundle" % len(new))
    target = os.path.join(root, "backend", "ruleset", "mitre_map.json")
    with open(target, encoding="utf-8") as f:
        old = json.load(f)
    added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    renamed = sorted(k for k in set(new) & set(old) if new[k] != old[k])
    out("ATT&CK %s: %d techniques (now %d). Added %d, removed %d, name or tactic changed %d." % (version, len(new), len(old), len(added), len(removed), len(renamed)))
    if removed:
        out("Removed: %s%s" % (", ".join(removed[:20]), " ..." if len(removed) > 20 else ""))
    missing = [t for t in used_by_detections(root) if t not in new]
    if missing:
        out("Used by platform or UEBA detections but not in this release: %s" % ", ".join(missing))
        if write and not allow_missing:
            raise Refused("update those detections first (docs/mitre-attack.md), or pass --allow-missing; nothing was written")
    if not write:
        out("Nothing written. Run again with --write.")
        return version, new
    data = (json.dumps(new, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    meta = {"attack_version": version, "techniques": len(new), "map_sha256": hashlib.sha256(data).hexdigest(), "source_file": os.path.basename(path),
            "source_sha256": hashlib.sha256(raw).hexdigest(), "built_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    with open(target, "wb") as f:
        f.write(data)
    with open(target.replace(".json", ".meta.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(meta, indent=1) + "\n")
    out("Written. Rebuild the python and api images so every service uses the same map.")
    return version, new


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("bundle")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--allow-missing", action="store_true")
    a = ap.parse_args()
    try:
        build(a.bundle, write=a.write, allow_missing=a.allow_missing)
    except (Refused, OSError) as e:
        sys.exit("REFUSED: %s" % e)


if __name__ == "__main__":
    main()
