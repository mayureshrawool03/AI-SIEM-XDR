"""Adapters that turn foreign formats into event.v1 envelopes.

* Wazuh alerts.json  -> `log` / `fim` events (lets existing Wazuh managers forward into this stack)
* Kubernetes audit   -> `k8s.audit` events
"""
import hashlib
import re


def safe_adapt(fn, *args):
    """A foreign record of an unexpected shape is skipped (None), never an error for the whole batch."""
    try:
        return fn(*args)
    except (AttributeError, TypeError, KeyError, ValueError, IndexError):
        return None


def _eid(prefix, *parts):
    return prefix + hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def _ts(s):
    # Wazuh: 2026-01-01T10:00:00.123+0000 (already accepted by the schema pattern)
    return s


def wazuh_alert_to_event(a, ident):
    if not isinstance(a, dict) or "timestamp" not in a:
        return None
    ag = a.get("agent", {}) or {}
    aid = "wazuh:%s" % ag.get("id", "000")
    host = ag.get("name") or (a.get("manager", {}) or {}).get("name") or "wazuh-unknown"
    base = {
        "schema_version": "1.0",
        "timestamp": _ts(a["timestamp"]),
        "agent": {"id": ident, "version": "wazuh-adapter-1", "type": "adapter"},
        "asset": {"id": aid, "hostname": host, "kind": "host", "ips": [ag["ip"]] if ag.get("ip") else []},
        "provenance": {"collector": "wazuh-adapter", "source": (a.get("location") or "")[:500]},
    }
    sc = a.get("syscheck")
    if sc and sc.get("path"):
        ev = {"added": "created", "modified": "modified", "deleted": "deleted"}.get(sc.get("event", ""), "modified")
        def meta(sfx):
            h = sc.get("sha256_" + sfx)
            if not h:
                return None
            m = {"sha256": h}
            if sc.get("size_" + sfx) is not None:
                try: m["size"] = int(sc["size_" + sfx])
                except Exception: pass
            if sc.get("perm_" + sfx): m["mode"] = str(sc["perm_" + sfx])[:8]
            if sc.get("uname_" + sfx): m["owner"] = str(sc["uname_" + sfx])[:64]
            return m
        base.update(family="fim", event_id=_eid("wz-", a.get("id", ""), sc["path"]),
                    payload={"path": sc["path"], "change_type": ev, "old": meta("before"), "new": meta("after"),
                             "user": (a.get("syscheck", {}).get("uname_after") or ""), "attribution": "owner_only"})
        return base
    full = a.get("full_log") or ""
    if not full:
        return None
    base.update(family="log", event_id=_eid("wz-", a.get("id", ""), full[:200]),
                payload={"full_log": full[:65000], "location": (a.get("location") or "")[:500],
                         "program": (a.get("predecoder", {}) or {}).get("program_name", "")[:128], "format": "syslog"})
    return base


def k8s_audit_to_event(cluster, it, ident):
    if not isinstance(it, dict) or not it.get("auditID"):
        return None
    ref = it.get("objectRef") or {}
    user = it.get("user") or {}
    ts = it.get("requestReceivedTimestamp") or it.get("stageTimestamp")
    if not ts:
        return None
    ts = re.sub(r"(\.\d{6})\d+Z$", r"\1Z", ts)
    return {
        "schema_version": "1.0", "event_id": _eid("k8a-", cluster, it["auditID"], it.get("stage", "")),
        "family": "k8s.audit", "timestamp": ts,
        "agent": {"id": ident, "version": "k8s-audit-webhook-1", "type": "collector"},
        "asset": {"id": "k8s:%s" % cluster, "hostname": cluster, "kind": "k8s_cluster"},
        "provenance": {"collector": "k8s-audit-webhook", "source": "audit.k8s.io/v1"},
        "payload": {"cluster": cluster, "verb": it.get("verb", ""), "user": user.get("username", ""),
                    "groups": user.get("groups", [])[:30], "source_ips": it.get("sourceIPs", [])[:5],
                    "resource": ref.get("resource", ""), "subresource": ref.get("subresource", ""),
                    "namespace": ref.get("namespace", ""), "name": ref.get("name", ""),
                    "response_code": (it.get("responseStatus") or {}).get("code", 0),
                    "user_agent": (it.get("userAgent") or "")[:256], "request_uri": (it.get("requestURI") or "")[:512],
                    "stage": it.get("stage", "")},
    }
