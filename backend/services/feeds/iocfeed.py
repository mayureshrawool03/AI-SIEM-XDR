"""Threat-intelligence indicator parsing, validation and normalisation for the automatic importer (docs/threat-intel.md).

This is the Python twin of backend/api/src/tifeed.js (the console's manual upload). Both must accept and refuse exactly the same indicators: backend/tests/ioc_vectors.json is run through
both implementations (backend/tests/test_ioc_sync.py and backend/api/test/ti-auto.test.cjs). Pure functions, no I/O.
"""
import datetime
import re

TYPES = ("ip", "domain", "hash")                 # what the processor can match (processor/main.py IOCStore)
FORMATS = ("json", "csv", "text")
LIMITS = {"indicators_per_request": 5000, "feed_total": 100000, "value": 300, "tag": 30, "tags": 10, "description": 300, "reference": 300, "expires_days": 1825}

IP4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD = re.compile(r"^[a-z]{2,24}$")
HASHRX = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{64})$")
URLISH = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
FEED_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")
CTRL = re.compile(r"[\x00-\x1f\x7f\s]")


def _ip_problem(v):
    a, b = [int(x) for x in v.split(".")[:2]]
    if a == 0:
        return "the 0.0.0.0/8 range is not a real host"
    if a == 127:
        return "a loopback address would match every local connection"
    if a >= 224:
        return "multicast and reserved addresses are not hosts"
    if a == 169 and b == 254:
        return "a link-local address is not routable"
    return ""


def normalize_value(typ, raw):
    """(value, error). Exactly one is non-empty."""
    if typ not in TYPES:
        if typ in ("url", "email", "registry"):
            return "", 'type "%s" is not supported: matching covers ip, domain and hash only' % typ
        return "", 'unknown type "%s" (use ip, domain or hash)' % str(typ)[:20]
    v = raw.strip() if isinstance(raw, str) else (str(raw) if isinstance(raw, (int, float)) and not isinstance(raw, bool) else "")
    if not v:
        return "", "value is empty"
    if len(v) > LIMITS["value"]:
        return "", "value is longer than %d characters" % LIMITS["value"]
    if CTRL.search(v):
        return "", "value contains whitespace or control characters"
    if typ == "ip":
        v = re.sub(r"^0+(\d)", r"\1", re.sub(r"\.0+(\d)", r".\1", v))
        if not IP4.match(v):
            return "", "not an IPv4 address (IPv6 is not matched)"
        p = _ip_problem(v)
        return ("", p) if p else (v, "")
    if typ == "hash":
        v = v.lower()
        return (v, "") if HASHRX.match(v) else ("", "not an MD5 (32 hex) or SHA-256 (64 hex) hash")
    v = v.lower()
    v = v[:-1] if v.endswith(".") else v
    if URLISH.match(v):
        return "", "this is a URL: give the domain it points at (URLs are not matched)"
    if re.search(r"[/:@?#]", v):
        return "", "not a bare domain name"
    if v.startswith("*."):
        v = v[2:]
    try:
        ascii_ = v.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return "", "not a valid domain name"
    if not ascii_ or len(ascii_) > 253:
        return "", "not a valid domain name"
    if IP4.match(ascii_):
        return "", "this is an IP address: use type ip"
    labels = ascii_.split(".")
    if len(labels) < 2 or not all(LABEL.match(x) for x in labels) or not TLD.match(labels[-1]):
        return "", "not a valid domain name"
    return ascii_, ""


def detect_type(value):
    v = str(value or "").strip()
    if IP4.match(v):
        return "ip"
    if HASHRX.match(v.lower()):
        return "hash"
    if URLISH.match(v):
        return "url"
    return "domain"


def valid_feed_name(n):
    return isinstance(n, str) and bool(FEED_NAME.match(n))


def _parse_when(raw):
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        s += "T00:00:00"
    s = s[:-1] + "+00:00" if s.endswith("Z") else s
    d = datetime.datetime.fromisoformat(s)
    return d.astimezone(datetime.timezone.utc).replace(tzinfo=None) if d.tzinfo else d


def parse_expiry(raw, now):
    """(datetime or None, error)."""
    if raw is None or raw == "":
        return None, ""
    try:
        t = _parse_when(raw)
    except (ValueError, TypeError):
        return None, "expires is not a date (use an ISO date, e.g. 2026-12-31 or 2026-12-31T00:00:00Z)"
    if t <= now:
        return None, "expires is in the past: the indicator would never match"
    if t - now > datetime.timedelta(days=LIMITS["expires_days"]):
        return None, "expires is more than %d years away" % round(LIMITS["expires_days"] / 365)
    return t, ""


def parse_confidence(raw):
    if raw is None or raw == "":
        return 50, ""
    if isinstance(raw, bool):
        return 0, "confidence must be a whole number from 0 to 100"
    if isinstance(raw, (int, float)):
        n = raw if float(raw).is_integer() else -1
    elif re.match(r"^\d{1,3}$", str(raw).strip()):
        n = int(str(raw).strip())
    else:
        n = -1
    return (int(n), "") if 0 <= n <= 100 else (0, "confidence must be a whole number from 0 to 100")


def parse_tags(raw):
    if raw is None or raw == "":
        return [], ""
    lst = raw if isinstance(raw, list) else re.split(r"[;|]", str(raw))
    if any(not isinstance(x, str) for x in lst):
        return [], "tags must be text"
    out = [x.strip() for x in lst if x.strip()]
    if len(out) > LIMITS["tags"]:
        return [], "more than %d tags" % LIMITS["tags"]
    if any(len(x) > LIMITS["tag"] for x in out):
        return [], "a tag is longer than %d characters" % LIMITS["tag"]
    return out, ""


def valid_reference(r):
    """(value, error)."""
    if r is None or r == "":
        return "", ""
    if not isinstance(r, str) or len(r) > LIMITS["reference"]:
        return "", "reference is longer than %d characters" % LIMITS["reference"]
    from urllib.parse import urlsplit
    try:
        u = urlsplit(r)
        _ = u.port
    except ValueError:
        return "", "reference is not a URL"
    if u.scheme not in ("http", "https") or not u.netloc:
        return "", "reference must be an http or https link" if u.scheme and u.netloc else "reference is not a URL"
    if u.username or u.password:
        return "", "reference must not contain credentials"
    return r, ""


def csv_line(line):
    out, cur, q, i = [], "", False, 0
    while i < len(line):
        c = line[i]
        if q:
            if c == '"':
                if i + 1 < len(line) and line[i + 1] == '"':
                    cur += '"'
                    i += 1
                else:
                    q = False
            else:
                cur += c
        elif c == '"' and cur == "":
            q = True
        elif c == ",":
            out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    out.append(cur)
    return [x.strip() for x in out]


def parse_upload(data, fmt):
    """Text -> raw indicator dicts (csv or text). Returns (items, errors)."""
    if not isinstance(data, str):
        return [], [{"index": 0, "value": "", "error": "no data: send the file content as text"}]
    items, cols = [], None
    for i, raw in enumerate(data.lstrip("﻿").splitlines()):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if fmt == "text":
            parts = re.split(r"[\s,;]+", line, maxsplit=1)
            rest = re.split(r"[\s,;]+", parts[1].strip(), maxsplit=1)[0] if len(parts) > 1 and parts[1].strip() else None
            items.append({"type": detect_type(parts[0]), "value": parts[0], "confidence": rest, "line": i + 1})
            continue
        f = csv_line(line)
        if cols is None and (re.match(r"^(type|value|indicator|ioc)$", f[0], re.I) or any(re.match(r"^value$", x, re.I) for x in f)):
            cols = [x.lower() for x in f]
            continue
        o = {"line": i + 1}
        if cols:
            for k, c in enumerate(cols):
                o["value" if c in ("indicator", "ioc") else c] = f[k] if k < len(f) else None
        else:
            o["value"], o["confidence"], o["tags"], o["description"] = (f + [None] * 4)[:4]
        if not o.get("type"):
            o["type"] = detect_type(o.get("value"))
        items.append(o)
    return items, []


def validate_indicators(items, now=None, force_type=None):
    """(rows, errors, duplicates). rows are exactly what is written to siem.ioc_feed. `force_type` (a source setting) overrides detection for plain lists."""
    now = now or datetime.datetime.utcnow()
    rows, errors, dup = {}, [], 0
    for idx, it in enumerate(items if isinstance(items, list) else []):
        at = "line %s" % it["line"] if isinstance(it, dict) and it.get("line") else "item %d" % (idx + 1)

        def bad(m, it=it, idx=idx, at=at):
            errors.append({"index": idx, "at": at, "value": str(it.get("value", "") if isinstance(it, dict) else "")[:80], "error": m})
        if not isinstance(it, dict):
            bad("each indicator must be an object with type and value")
            continue
        typ = force_type if force_type in TYPES else (it.get("type").strip().lower() if isinstance(it.get("type"), str) else it.get("type"))
        val, e = normalize_value(typ, it.get("value"))
        if e:
            bad(e)
            continue
        conf, e = parse_confidence(it.get("confidence"))
        if e:
            bad(e)
            continue
        tags, e = parse_tags(it.get("tags"))
        if e:
            bad(e)
            continue
        exp, e = parse_expiry(it.get("expires"), now)
        if e:
            bad(e)
            continue
        ref, e = valid_reference(it.get("reference"))
        if e:
            bad(e)
            continue
        if it.get("description") is not None and not isinstance(it.get("description"), str):
            bad("description must be text")
            continue
        desc = str(it.get("description") or "").strip()
        if len(desc) > LIMITS["description"]:
            bad("description is longer than %d characters" % LIMITS["description"])
            continue
        row = {"ioc_type": typ, "value": val, "confidence": conf, "tags": tags, "description": desc,
               "expires_ts": exp.strftime("%Y-%m-%d %H:%M:%S") if exp else "1970-01-01 00:00:00", "reference": ref}
        key = typ + "|" + val
        if key in rows:
            dup += 1
            if row["confidence"] > rows[key]["confidence"]:
                rows[key] = row
        else:
            rows[key] = row
    return list(rows.values()), errors, dup
