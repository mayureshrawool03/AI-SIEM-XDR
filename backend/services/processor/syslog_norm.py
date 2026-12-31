"""System-log normalisation (docs/system-logs.md): one log event -> one siem.system_logs row, and an agent heartbeat -> siem.log_source_health rows.
Pure functions (no I/O) so every platform's records can be tested from any host. Nothing here decides whether a record is malicious: detections stay in the rules."""
import re
import time

from siemcommon import schema

SOURCES = ("journald", "syslog", "auth", "windows_system", "windows_security", "macos_security", "macos_system")
HEALTH_STATES = ("ok", "limited", "disabled", "unsupported", "not_found", "permission_denied", "error")
OS_VALUES = ("linux", "windows", "macos")
MAX_FUTURE_S = 600                  # an original time more than 10 minutes ahead of the pipeline clock is treated as a wrong source clock
MAX_AGE_S = 400 * 86400
EPOCH = "1970-01-01 00:00:00.000"
_SYSLOG_FILES = {"syslog": "syslog", "messages": "syslog", "kern.log": "syslog", "daemon.log": "syslog", "system.log": "syslog", "auth.log": "auth", "secure": "auth"}
_NO_VALUE = ("", "-", "(null)", "null", "n/a")


def os_of(ev):
    a = (ev.get("asset") or {}).get("os") or {}
    n = ("%s %s" % (a.get("family", ""), a.get("name", ""))).lower()
    return "windows" if "windows" in n else "macos" if ("darwin" in n or "macos" in n or "mac os" in n) else "linux" if n.strip() else "other"


def derive_meta(ev, p):
    """For agents that predate the `syslog` object: what can still be told from the location of the record. None when it is not a system log."""
    loc = str(p.get("location", ""))
    w = p.get("windows")
    if isinstance(w, dict) and w.get("channel") in ("Security", "System"):
        return {"os": "windows", "source": "windows_" + w["channel"].lower(), "channel": w["channel"], "event_id": str(w.get("event_id", "")), "ref": "%s:%s" % (w["channel"], w.get("record_id", ""))}
    if loc == "macos-unified-log":
        return {"os": "macos", "source": "macos_security", "channel": "unified-log"}
    base = loc.rsplit("/", 1)[-1]
    if loc.startswith("/var/log/") and base in _SYSLOG_FILES:
        return {"os": os_of(ev) if os_of(ev) in OS_VALUES else "linux", "source": _SYSLOG_FILES[base], "channel": loc}
    return None


def _s(v, n):
    return str(v if v is not None else "")[:n]


def clean_meta(m):
    """The agent's `syslog` object, bounded and typed. Anything not in the allow-list is dropped."""
    out = {}
    for k, n in (("os", 16), ("source", 32), ("channel", 256), ("ts", 40), ("event_id", 32), ("program", 128), ("pid", 16), ("unit", 128), ("ref", 256), ("extra", 4000)):
        if isinstance(m.get(k), str):
            out[k] = m[k][:n]
    for k, lo, hi in (("tz", -840, 840), ("level", 0, 7)):
        v = m.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
            out[k] = v
    out["truncated"] = m.get("truncated") is True
    return out


def event_time(meta, collected, now):
    """(datetime UTC, ts_source). The original time is kept when it is plausible; a time in the future is a wrong source clock and the collection time is used instead."""
    raw = meta.get("ts")
    if raw:
        try:
            t = schema.parse_ts(raw)
        except Exception:
            return collected, "collected"
        d = (t - now).total_seconds()
        if d > MAX_FUTURE_S:
            return collected, "clock_skew"
        if -d > MAX_AGE_S:
            return collected, "collected"
        return t, "original"
    return collected, "collected"


def _win_user(w):
    d = (w or {}).get("data") or {}
    for k in ("TargetUserName", "SubjectUserName", "UserName"):
        v = d.get(k, "")
        if v and v not in _NO_VALUE:
            return v
    return ""


def build_row(ev, p, ne, collected, now, redact):
    """-> a siem.system_logs row, or None when this log event is not a system log. `ne` is the siem.events row after decoding and rules (its user, src_ip, severity are reused)."""
    raw_meta = p.get("syslog")
    meta = clean_meta(raw_meta) if isinstance(raw_meta, dict) else None
    if meta is None:
        d = derive_meta(ev, p)
        if d is None:
            return None
        meta = clean_meta(d)
    src = meta.get("source", "")
    if src not in SOURCES:
        return None                                  # an unknown source name is not stored under a made-up category
    o = meta.get("os") if meta.get("os") in OS_VALUES else os_of(ev)
    ts, ts_source = event_time(meta, collected, now)
    w = p.get("windows") if isinstance(p.get("windows"), dict) else None
    extra = meta.get("extra", "")
    text = (ne.get("message") or p.get("full_log", ""))
    full = p.get("full_log", "")
    ip = ne.get("src_ip", "") or ((w or {}).get("data") or {}).get("IpAddress", "")
    user = ne.get("user", "") or _win_user(w)
    return {
        "event_id": ne["event_id"], "ts": schema.ch_ts(ts), "collected_ts": ne["ts"], "ingest_ts": ne["ingest_ts"], "ts_source": ts_source, "tz_offset_min": meta.get("tz", 0),
        "asset_id": ne["asset_id"], "hostname": ne["hostname"], "agent_id": ne["agent_id"], "os": o, "source": src, "channel": meta.get("channel", ""),
        "level": meta.get("level", 255), "severity": int(ne.get("severity", 0) or 0), "event_code": meta.get("event_id", ""),
        "user": "" if user in _NO_VALUE else user[:256], "process": (ne.get("process") or meta.get("program", ""))[:256], "pid": meta.get("pid", ""),
        "src_ip": "" if ip in _NO_VALUE else ip[:64], "unit": meta.get("unit", ""),
        "message": redact(text + ("\n" + extra if extra else ""))[0][:8000], "raw": redact(full + ("\n" + extra if extra else ""))[0][:16000],
        "raw_ref": meta.get("ref", ""), "rule_id": ne.get("rule_id", ""), "truncated": 1 if meta.get("truncated") else 0, "synthetic": ne.get("synthetic", 0),
    }


def _epoch_or(s, default=EPOCH):
    if not s:
        return default
    try:
        return schema.ch_ts(schema.parse_ts(s))
    except Exception:
        return default


def _count(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 62 else 0


def health_rows(ev, now, memo, min_interval_s=120, clock=time.time):
    """Agent heartbeat -> siem.log_source_health rows. `memo` (a dict the caller keeps) holds what was last written per (asset, source): a row is written when something
    changed or min_interval_s has passed, so a quiet fleet writes a few rows per host and hour, not one per heartbeat."""
    sl = (ev.get("payload") or {}).get("system_logs")
    if not isinstance(sl, dict) or not isinstance(sl.get("sources"), dict):
        return []
    a, ag = ev["asset"], ev["agent"]
    o = sl.get("os") if sl.get("os") in OS_VALUES else os_of(ev)
    out, t = [], clock()
    for sid, v in list(sl["sources"].items())[:64]:
        if not isinstance(v, dict) or not isinstance(sid, str):
            continue
        state = v.get("state") if v.get("state") in HEALTH_STATES else "error"
        row = {"asset_id": a["id"], "source": sid[:200], "hostname": a["hostname"], "agent_id": ag["id"], "os": o, "category": _s(v.get("category"), 32), "channel": _s(v.get("channel"), 256),
               "state": state, "detail": _s(v.get("detail"), 300), "events": _count(v.get("events")), "parse_failures": _count(v.get("parse_failures")),
               "last_event_ts": _epoch_or(v.get("last_event")), "last_poll_ts": _epoch_or(v.get("last_poll")), "reported_ts": schema.ch_ts(now),
               "synthetic": 1 if (ev.get("provenance") or {}).get("synthetic") else 0}
        # whether there has been a poll at all is part of what changed: otherwise a restarted agent shows "never polled" (stale) for minutes
        sig = (row["state"], row["detail"], row["parse_failures"], row["category"], row["channel"], row["last_poll_ts"] == EPOCH)
        key = (a["id"], sid)
        last = memo.get(key)
        if last is None or last[0] != sig or t - last[1] >= min_interval_s:
            memo[key] = (sig, t)
            out.append(row)
    if len(memo) > 20000:                              # bounded: forget the oldest half
        for k in sorted(memo, key=lambda k: memo[k][1])[:10000]:
            del memo[k]
    return out
