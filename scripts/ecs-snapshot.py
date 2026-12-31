#!/usr/bin/env python3
"""Extracts, from the OFFICIAL Elastic Common Schema definition, only what backend/schemas/ecs_mapping.json uses, into backend/schemas/ecs_subset.json (docs/ecs.md).

  curl -o ecs_flat.yml https://raw.githubusercontent.com/elastic/ecs/v8.17.0/generated/ecs/ecs_flat.yml      (put it in its OWN empty directory: it is downloaded data)
  python3 -I scripts/ecs-snapshot.py --ecs-flat <dir>/ecs_flat.yml --version 8.17.0

It records the version, where the file came from and its sha256, so the snapshot can be re-derived and checked. Only data is read from the download (yaml.safe_load); nothing in it is executed."""
import argparse
import hashlib
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
GATED = ("event.category", "event.type", "event.outcome", "event.kind")      # fields whose allowed values the mapping is checked against


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ecs-flat", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--spec", default=os.path.join(ROOT, "backend", "schemas", "ecs_mapping.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "backend", "schemas", "ecs_subset.json"))
    a = ap.parse_args()
    raw = open(a.ecs_flat, "rb").read()
    flat = yaml.safe_load(raw)
    spec = json.load(open(a.spec))
    names = sorted({e["ecs"] for fs in spec["fields"].values() for e in fs if not e.get("custom")} | set(GATED))
    fields, missing = {}, []
    for n in names:
        d = flat.get(n)
        if d is None:
            missing.append(n)
            continue
        item = {"type": d["type"], "array": "array" in (d.get("normalize") or []), "level": d.get("level", "")}
        if n in GATED:
            item["allowed"] = sorted(x["name"] for x in d.get("allowed_values", []))
        fields[n] = item
    if missing:
        sys.exit("not in ECS %s: %s" % (a.version, ", ".join(missing)))
    out = {"format": "kavach-ecs-subset/1", "version": a.version, "source": "https://raw.githubusercontent.com/elastic/ecs/v%s/generated/ecs/ecs_flat.yml" % a.version,
           "source_sha256": hashlib.sha256(raw).hexdigest(), "generated_by": "scripts/ecs-snapshot.py",
           "namespaces": sorted({k.split(".")[0] for k in flat if not k.startswith("@")} | {"@timestamp"}), "fields": fields}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print("wrote %s: %d fields, ECS %s, sha256 %s" % (a.out, len(fields), a.version, out["source_sha256"][:16]))


if __name__ == "__main__":
    main()
