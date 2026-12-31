"""An agent heartbeat -> one siem.agent_status row: what the agent says about itself (Host Overview).

Only values the heartbeat actually carries are kept. A field the agent did not send is stored as empty with its has_* flag at 0, never as a made-up zero or "ok".
Counters are taken from a fixed list, so a heartbeat cannot put arbitrary content into the table.
"""
import json
import re

from siemcommon import schema

# the counters the agent keeps (backend/agent/siem_agent.py: Agent.stats and heartbeat())
COUNTERS = ("sent_events", "dropped_events", "rejected_events", "send_failures", "spool_batches")


def _s(v, n):
    return v.replace("\x00", "")[:n] if isinstance(v, str) else ""


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 62 else None


# resource usage (agent 1.3.0+): section -> numeric fields, then short text fields. Anything else in the heartbeat is not stored.
METRIC_FIELDS = {
    "cpu": (("percent", "window_s", "cores", "load1", "load5", "load15"), ()),
    "memory": (("total_bytes", "used_bytes"), ()),
    "disk": (("total_bytes", "used_bytes", "free_bytes"), ("path",)),
    "network": (("rx_bytes", "tx_bytes", "rx_bytes_per_s", "tx_bytes_per_s", "window_s"), ("rx_unavailable",)),
}


def _number(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 2 ** 62 else None          # NaN and infinity fail the range test


def clean_metrics(m, redact):
    """-> JSON text for the metrics column, or "" when the heartbeat carries no resource figures."""
    if not isinstance(m, dict):
        return ""
    if m.get("disabled") is True:
        return json.dumps({"disabled": True})
    out = {}
    errors = m.get("errors") if isinstance(m.get("errors"), dict) else {}
    for section, (numbers, texts) in METRIC_FIELDS.items():
        src = m.get(section)
        if isinstance(src, dict):
            got = {k: _number(src.get(k)) for k in numbers if _number(src.get(k)) is not None}
            for k in texts:
                if isinstance(src.get(k), str) and src[k]:
                    got[k] = src[k].replace("\x00", "")[:200]
            names = src.get("interfaces")
            if section == "network" and isinstance(names, list):
                got["interfaces"] = [_s(x, 32) for x in names[:32] if isinstance(x, str) and x]
            if got:
                out[section] = got
        if isinstance(errors.get(section), str):
            out.setdefault("errors", {})[section] = redact(errors[section].replace("\x00", "")[:200])[0][:200]
    return json.dumps(out, sort_keys=True) if out else ""


SENSOR_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
KEY_NAME = re.compile(r"^[a-z0-9_]{1,32}$")
STATES = ("starting", "ok", "permission_denied", "not_found", "error", "unsupported")
MAX_SENSORS = 8


def _text(v, n, redact):
    return redact(v.replace("\x00", "")[:n])[0][:n] if isinstance(v, str) else ""


def clean_sensors(raw, redact):
    """The agent's `sensors` block -> {name: {whitelisted, bounded fields}}. {} when absent. Anything not listed here is dropped: a heartbeat cannot put arbitrary content into the table."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for name, s in list(raw.items())[:MAX_SENSORS * 4]:
        if len(out) >= MAX_SENSORS:
            break
        if not isinstance(name, str) or not SENSOR_NAME.match(name) or not isinstance(s, dict):
            continue
        c = {"state": s.get("state") if s.get("state") in STATES else "unknown"}
        if isinstance(s.get("detail"), str) and s["detail"]:
            c["detail"] = _text(s["detail"], 200, redact)
        for k in ("events", "lag_bytes", "skipped_bytes", "unparsed_lines", "evicted"):
            n = _int(s.get(k))
            if n is not None:
                c[k] = n
        if isinstance(s.get("last_read"), str) and s["last_read"]:
            c["last_read"] = s["last_read"].replace("\x00", "")[:32]
        if isinstance(s.get("auditd_running"), bool):
            c["auditd_running"] = s["auditd_running"]
        if isinstance(s.get("log"), str) and s["log"]:
            c["log"] = _text(s["log"], 200, redact)
        keys = s.get("keys_configured")
        if isinstance(keys, dict):
            c["keys_configured"] = {k: v for k, v in list(keys.items())[:8] if isinstance(k, str) and KEY_NAME.match(k) and isinstance(v, bool)}
        dropped = s.get("dropped")
        if isinstance(dropped, dict):
            c["dropped"] = {k: _int(v) for k, v in list(dropped.items())[:16] if isinstance(k, str) and KEY_NAME.match(k) and _int(v) is not None}
        out[name] = c
    return out




ROOT_STATES = ("ok", "missing", "unreadable", "partly_unreadable")


def clean_fim(raw, redact):
    """The agent's own account of its last file-integrity scan (agent 1.4+), bounded and checked. {} when absent or unusable: older agents do not report it, and nothing is assumed."""
    if not isinstance(raw, dict) or not _int(raw.get("last_scan_ts")):
        return {}

    def text(v):
        return redact(str(v).replace("\x00", "")[:300])[0][:300]
    out = {"truncated": raw.get("truncated") is True}
    for k in ("last_scan_ts", "duration_s", "interval_s", "files", "max_files", "unreadable", "unhashed"):
        n = _int(raw.get(k))
        if n is not None:
            out[k] = n
    out["unreadable_examples"] = [text(x) for x in (raw.get("unreadable_examples") or [])[:5]]
    out["roots"] = [{"path": text(r.get("path", "")), "state": r.get("state"), "files": _int(r.get("files")) or 0}
                    for r in (raw.get("roots") or [])[:50] if isinstance(r, dict) and r.get("state") in ROOT_STATES]
    return out


def status_row(ev, now, redact):
    """-> a row dict. `redact` is siemcommon.redact.redact_text (the agent's last error is free text)."""
    p = ev.get("payload") or {}
    a, ag = ev["asset"], ev["agent"]
    os_ = a.get("os") if isinstance(a.get("os"), dict) else {}
    stats = {}
    raw = p.get("stats")
    if isinstance(raw, dict):
        for k in COUNTERS:
            n = _int(raw.get(k))
            if n is not None:
                stats[k] = n
        if isinstance(raw.get("last_error"), str):
            stats["last_error"] = redact(raw["last_error"].replace("\x00", "")[:300])[0][:300]
    fim = clean_fim(p.get("fim"), redact)
    if fim:
        stats["fim"] = fim                   # kept inside the existing stats JSON: no new column
    sensors = clean_sensors(p.get("sensors"), redact)          # agent 1.6.0+: endpoint sensors (auditd): whitelisted and bounded; {} when the agent reports none
    names = p.get("collectors")
    tls = p.get("tls")
    tls_flag = tls.get("enabled") if isinstance(tls, dict) else None
    uptime = _int(p.get("uptime_s"))
    return {
        "asset_id": a["id"], "agent_id": ag["id"], "agent_version": _s(ag.get("version"), 64), "agent_runtime": _s(ag.get("runtime"), 64), "agent_type": _s(ag.get("type"), 32),
        "collector": _s((ev.get("provenance") or {}).get("collector"), 64), "os_family": _s(os_.get("family"), 32), "os_arch": _s(os_.get("arch"), 32),
        "has_uptime": 0 if uptime is None else 1, "uptime_s": uptime or 0,
        "has_collectors": 1 if isinstance(names, list) else 0, "collectors": [_s(x, 64) for x in names[:32] if isinstance(x, str)] if isinstance(names, list) else [],
        "stats": json.dumps(stats, sort_keys=True),
        "metrics": clean_metrics(p.get("metrics"), redact),
        "sensors": json.dumps(sensors, sort_keys=True) if sensors else "",
        "has_tls": 1 if isinstance(tls_flag, bool) else 0, "tls_enabled": 1 if tls_flag is True else 0,
        "agent_ts": schema.ch_ts(schema.parse_ts(ev["timestamp"])), "reported_ts": schema.ch_ts(now),
        "synthetic": 1 if (ev.get("provenance") or {}).get("synthetic") else 0,
    }
