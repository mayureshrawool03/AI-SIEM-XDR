"""Envelope validation + compatibility handling."""
import json
import os
import re
from datetime import datetime, timedelta, timezone

from jsonschema import Draft7Validator

SCHEMA_DIR = os.environ.get("SCHEMA_DIR", "/srv/schemas")
SUPPORTED_MAJOR = 1
_validator = None


def _load():
    global _validator
    if _validator is None:
        with open(os.path.join(SCHEMA_DIR, "event.v1.json")) as f:
            _validator = Draft7Validator(json.load(f))
    return _validator


def upgrade(ev):
    """Compatibility handling. 1.x -> accepted as-is (additive minors). Missing minor/legacy
    shape '1' is normalised to '1.0'. A different MAJOR is rejected (returns error)."""
    sv = str(ev.get("schema_version", ""))
    m = re.match(r"^(\d+)(?:\.(\d+))?$", sv)
    if not m:
        return None, "schema_version missing or malformed"
    if int(m.group(1)) != SUPPORTED_MAJOR:
        return None, "unsupported schema major version %s (supported: %d.x)" % (m.group(1), SUPPORTED_MAJOR)
    if m.group(2) is None:
        ev["schema_version"] = "%s.0" % m.group(1)
    return ev, None


def validate(ev):
    """Returns (event, None) or (None, error_string)."""
    if not isinstance(ev, dict):
        return None, "event must be a JSON object"
    ev, err = upgrade(ev)
    if err:
        return None, err
    errs = sorted(_load().iter_errors(ev), key=lambda e: list(e.path))
    if errs:
        e = errs[0]
        return None, "%s: %s" % (".".join(str(p) for p in e.path) or "<root>", e.message[:200])
    try:
        parse_ts(ev["timestamp"])
    except Exception:
        return None, "timestamp: not a valid RFC3339 time"
    return ev, None


_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:?\d{2})$")


def parse_ts(s):
    m = _TS.match(s.strip())
    if not m:
        raise ValueError("bad timestamp")
    y, mo, d, h, mi, se = [int(x) for x in m.groups()[:6]]
    micro = int((m.group(7) or "0").ljust(6, "0"))
    z = m.group(8)
    if z == "Z":
        tz = timezone.utc
    else:
        zz = z.replace(":", "")
        off = timedelta(hours=int(zz[1:3]), minutes=int(zz[3:5]))
        tz = timezone(off if zz[0] == "+" else -off)
    return datetime(y, mo, d, h, mi, se, micro, tzinfo=tz).astimezone(timezone.utc)


def ch_ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (dt.microsecond // 1000)


def utcnow():
    return datetime.now(timezone.utc)
