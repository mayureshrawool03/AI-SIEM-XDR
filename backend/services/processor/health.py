"""Sensor and tamper health (Phase 3f, docs/sensor-health.md): what the agent's heartbeat says about its endpoint sensors, and what CHANGED between one heartbeat and the next.

Pure logic, no database and no network: the processor feeds it heartbeats and stores what it returns. Everything here is a deterministic check on data the platform already receives; nothing
is guessed and nothing accuses anyone. A finding says what was OBSERVED ("auditd was reported running and now is not") and, where the cause cannot be known from here, says so.

Output: HealthTracker.observe() gives the CHANGES since this host's previous heartbeat, as events. (The agent's `sensors` block itself is cleaned and stored by agent_status.clean_sensors().) A restart, a version downgrade, a second identity with the same host name, a clock that is wrong, an
    endpoint sensor that stopped or lost its rules. Only two of them are ever alert-eligible (audit stopped, audit rules missing: native.HEALTH_DETECTIONS), and only when seen while the agent kept running.

Limits, stated: the previous heartbeat is remembered in memory, so after a processor restart the first heartbeat of each host only sets the baseline (a change during that gap is not seen);
a heartbeat that arrives out of order is ignored; a host whose auditd runs under another name looks "not running" from the start, which is why only a CHANGE is treated as a finding."""
import hashlib
import re
import time
from collections import OrderedDict, deque

from siemcommon import schema

BAD_STATES = ("permission_denied", "not_found", "error")      # sensor states that mean "not collecting" (the agent_status module defines the whitelist)

RESTART_SLACK_S = 30                 # uptime must be this much lower than expected before a restart is reported (heartbeat timing is not exact)
RESTART_LOOP_N, RESTART_LOOP_WINDOW_S = 3, 3600
LAG_WARN_BYTES = 50 * 1024 * 1024
SKEW_AHEAD_WARN_S, SKEW_AHEAD_ERROR_S = 120, 600
SKEW_BEHIND_S, SKEW_BEHIND_STABLE_S, SKEW_BEHIND_N = 300, 60, 5
SKEW_OK_S = 60
HOSTNAME_WINDOW_S = 24 * 3600

def version_tuple(v):
    m = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", str(v or ""))
    return tuple(int(x or 0) for x in m.groups()) if m else None


def _epoch(ts_text):
    """a ClickHouse-style or ISO time -> epoch seconds, or None"""
    try:
        return schema.parse_ts(str(ts_text).replace(" ", "T") + ("" if re.search(r"(Z|[+-]\d\d:?\d\d)$", str(ts_text)) else "Z")).timestamp()
    except Exception:
        return None


def event_id(asset_id, kind, heartbeat_event_id):
    """deterministic: the same heartbeat delivered twice (at-least-once) gives the same id, so the table collapses the copies"""
    return "hl-" + hashlib.sha256(("%s|%s|%s" % (asset_id, kind, heartbeat_event_id)).encode("utf-8")).hexdigest()[:24]


class HealthTracker(object):
    """Keeps the previous heartbeat of each host (bounded) and reports what changed. Not thread-safe: one per processor, used from its single handling loop."""

    def __init__(self, max_assets=50000):
        self.max = max_assets
        self.last = OrderedDict()           # asset_id -> snapshot
        self.host = {}                      # hostname -> (asset_id, epoch of its last heartbeat)
        self.flags = {}                     # asset_id -> {"clock": "ahead"|"behind"|None, "overlap": set(other asset ids)}

    def forget(self, asset_id):
        self.last.pop(asset_id, None)
        self.flags.pop(asset_id, None)

    def observe(self, ev, row, sensors):
        """ev: the validated heartbeat event. row: its agent_status row (has agent_version, uptime_s, has_uptime). sensors: clean_sensors() of it.
        -> [change events]; each {kind, severity, confidence, title, detail, alert}. [] on the first heartbeat of a host (it only sets the baseline) and on a duplicate or older one."""
        aid = ev["asset"]["id"]
        agent_ts = _epoch(ev.get("timestamp"))
        recv = _epoch((ev.get("provenance") or {}).get("received_at"))
        if agent_ts is None:
            return []
        snap = {"agent_id": row.get("agent_id", ""), "version": row.get("agent_version", ""), "uptime": row.get("uptime_s", 0) if row.get("has_uptime") else None, "agent_ts": agent_ts,
                "sensors": sensors, "restarts": deque(), "deltas": deque(maxlen=SKEW_BEHIND_N), "hostname": (ev["asset"].get("hostname") or "")}
        prev = self.last.get(aid)
        fl = self.flags.setdefault(aid, {"clock": None, "overlap": set(), "ok_streak": 0})
        out = []
        if prev is not None and agent_ts <= prev["agent_ts"]:
            return []                                                   # a copy or an older heartbeat: nothing new
        if prev is not None and prev["agent_id"] == snap["agent_id"]:
            snap["restarts"], snap["deltas"] = prev["restarts"], prev["deltas"]
        self._clock(snap, fl, agent_ts, recv, out)
        restarted = False
        if prev is not None:
            restarted = self._restart(prev, snap, agent_ts, out)
            self._version(prev, snap, out)
            self._sensors(prev, snap, restarted, out)
        self._identity(aid, snap, fl, agent_ts, out)
        self.last[aid] = snap
        self.last.move_to_end(aid)
        while len(self.last) > self.max:
            old, _ = self.last.popitem(last=False)
            self.flags.pop(old, None)
        return out

    # ------------------------------------------------------------------ the checks
    def _restart(self, prev, snap, agent_ts, out):
        if prev["agent_id"] != snap["agent_id"] or prev["uptime"] is None or snap["uptime"] is None:
            return False
        elapsed = agent_ts - prev["agent_ts"]
        if snap["uptime"] + RESTART_SLACK_S >= prev["uptime"] + elapsed:
            return False
        out.append({"kind": "agent_restarted", "severity": "info", "confidence": "observed", "alert": False,
                    "title": "The agent restarted", "detail": {"uptime_before_s": prev["uptime"], "uptime_now_s": snap["uptime"], "seconds_between_heartbeats": int(elapsed),
                                                              "note": "Updates, reboots and manual restarts look the same as a process being killed: this only says it happened."}})
        rs = snap["restarts"]
        rs.append(agent_ts)
        while rs and agent_ts - rs[0] > RESTART_LOOP_WINDOW_S:
            rs.popleft()
        if len(rs) >= RESTART_LOOP_N:
            out.append({"kind": "agent_restart_loop", "severity": "warning", "confidence": "observed", "alert": False,
                        "title": "The agent restarted %d times within an hour" % len(rs), "detail": {"restarts": len(rs), "window_s": RESTART_LOOP_WINDOW_S,
                                                                                                   "note": "A crash loop, a service manager restarting it, or something stopping it repeatedly."}})
        return True

    def _version(self, prev, snap, out):
        if prev["agent_id"] != snap["agent_id"] or not prev["version"] or not snap["version"] or prev["version"] == snap["version"]:
            return
        a, b = version_tuple(prev["version"]), version_tuple(snap["version"])
        if a and b and b < a:
            out.append({"kind": "agent_version_downgrade", "severity": "warning", "confidence": "observed", "alert": False, "title": "The agent is an older version than before",
                        "detail": {"from": prev["version"], "to": snap["version"], "note": "A rollback is a normal reason; so is replacing the agent with an older copy."}})
        else:
            out.append({"kind": "agent_version_changed", "severity": "info", "confidence": "observed", "alert": False, "title": "The agent version changed",
                        "detail": {"from": prev["version"], "to": snap["version"]}})

    def _identity(self, aid, snap, fl, agent_ts, out):
        h = snap["hostname"]
        if not h:
            return
        other = self.host.get(h)
        if other and other[0] != aid and agent_ts - other[1] < HOSTNAME_WINDOW_S and other[0] not in fl["overlap"]:
            fl["overlap"].add(other[0])
            out.append({"kind": "agent_identity_overlap", "severity": "warning", "confidence": "indicator", "alert": False,
                        "title": "Another agent identity reported the same host name recently",
                        "detail": {"hostname": h, "other_asset_id": other[0], "other_seen_s_ago": int(max(0, agent_ts - other[1])),
                                   "note": "Either the host was re-enrolled (the old identity goes quiet) or two machines share a name. This cannot be told apart from here."}})
        self.host[h] = (aid, agent_ts)
        if len(self.host) > self.max:
            self.host.pop(next(iter(self.host)))

    def _clock(self, snap, fl, agent_ts, recv, out):
        if recv is None:
            return
        d = agent_ts - recv                                              # > 0: the agent's clock is AHEAD of the platform's
        snap["deltas"].append(d)
        ds = list(snap["deltas"])
        state, sev, title, detail = None, None, "", {}
        if len(ds) >= 2 and all(x > SKEW_AHEAD_WARN_S for x in ds[-2:]):
            state = "ahead"
            sev = "error" if all(x > SKEW_AHEAD_ERROR_S for x in ds[-2:]) else "warning"
            title = "The agent's clock is ahead by about %d minutes" % round(ds[-1] / 60.0)
            detail = {"skew_s": int(ds[-1]), "note": "A heartbeat cannot be stamped in the future by delay, so this is a wrong clock (or a deliberate change). A host responder refuses commands when its clock is off by more than a minute."}
        elif len(ds) >= SKEW_BEHIND_N and all(x < -SKEW_BEHIND_S for x in ds) and max(ds) - min(ds) <= SKEW_BEHIND_STABLE_S:
            state = "behind"
            sev, title = "warning", "The agent's clock is behind by about %d minutes" % round(-ds[-1] / 60.0)
            detail = {"skew_s": int(ds[-1]), "note": "Reported only because the lag is the same on %d heartbeats in a row; a backlog of queued data would shrink instead." % SKEW_BEHIND_N}
        if state and fl["clock"] != state:
            fl["clock"], fl["ok_streak"] = state, 0
            out.append({"kind": "clock_" + state, "severity": sev, "confidence": "observed", "alert": False, "title": title, "detail": detail})
        elif state is None and fl["clock"]:
            fl["ok_streak"] += 1 if abs(d) < SKEW_OK_S else 0
            if fl["ok_streak"] >= 2:
                out.append({"kind": "clock_ok", "severity": "info", "confidence": "observed", "alert": False, "title": "The agent's clock is correct again", "detail": {"skew_s": int(d)}})
                fl["clock"], fl["ok_streak"] = None, 0

    def _sensors(self, prev, snap, restarted, out):
        if prev["agent_id"] != snap["agent_id"]:
            return                                                       # another identity: nothing carries over
        for name, now in snap["sensors"].items():
            was = prev["sensors"].get(name)
            if was is None:
                continue
            if was["state"] != now["state"]:
                better = now["state"] == "ok"
                sev = "info" if better or now["state"] in ("starting", "unsupported", "unknown") else "warning"
                out.append({"kind": "sensor_recovered" if better and was["state"] in BAD_STATES else "sensor_state_changed", "severity": sev, "confidence": "observed", "alert": False,
                            "title": "The %s sensor changed from %s to %s" % (name, was["state"].replace("_", " "), now["state"].replace("_", " ")),
                            "detail": {"sensor": name, "from": was["state"], "to": now["state"], "reason": now.get("detail", "")}})
            if name == "auditd":
                self._audit(prev, snap, was, now, restarted, out)
            if now.get("lag_bytes", 0) >= LAG_WARN_BYTES > was.get("lag_bytes", 0):
                out.append({"kind": "sensor_lagging", "severity": "warning", "confidence": "observed", "alert": False, "title": "The %s sensor is far behind" % name,
                            "detail": {"sensor": name, "lag_bytes": now["lag_bytes"], "note": "It is reading older records than it should; detections on this host are delayed."}})
            if now.get("skipped_bytes", 0) > was.get("skipped_bytes", 0):
                out.append({"kind": "sensor_skipped_records", "severity": "warning", "confidence": "observed", "alert": False, "title": "The %s sensor skipped records to catch up" % name,
                            "detail": {"sensor": name, "skipped_bytes_before": was.get("skipped_bytes", 0), "skipped_bytes_now": now["skipped_bytes"], "note": "Those records were never turned into events."}})

    def _audit(self, prev, snap, was, now, restarted, out):
        """the two alert-eligible changes. Both need the SAME agent to have reported the earlier state, and the alert only when the agent did not restart in between (a restart re-probes
        everything, so the change could be an artefact of the new process rather than of the host)."""
        if was.get("auditd_running") is True and now.get("auditd_running") is False:
            out.append({"kind": "audit_stopped", "severity": "error", "confidence": "indicator" if restarted else "observed", "alert": not restarted,
                        "title": "auditd was running and no longer is", "detail": {"sensor": "auditd", "note": "Stopped by an administrator, a crash or a deliberate attempt to stop audit records. The agent itself kept reporting."
                                                                                          + (" The agent restarted at the same time, so this may be an artefact of the restart." if restarted else "")}})
        was_keys, now_keys = was.get("keys_configured") or {}, now.get("keys_configured") or {}
        lost = sorted(k for k, v in was_keys.items() if v is True and now_keys.get(k) is False)
        if lost:
            out.append({"kind": "audit_rules_missing", "severity": "error", "confidence": "indicator" if restarted else "observed", "alert": not restarted,
                        "title": "Audit rules that were loaded are gone: " + ", ".join(lost), "detail": {"sensor": "auditd", "keys": lost, "note": "Rules removed or replaced (auditctl, a rules reload, a config change). Process and connection records for these keys stop."}})
        if was.get("auditd_running") is False and now.get("auditd_running") is True:
            out.append({"kind": "audit_started", "severity": "info", "confidence": "observed", "alert": False, "title": "auditd is running again", "detail": {"sensor": "auditd"}})


class AlertGate(object):
    """Alerts from this module are rare by design, and still bounded: one per host per cooldown, and a global cap per hour, so a bug or a mass event cannot flood the alert list."""

    def __init__(self, per_host_s=6 * 3600, per_hour=30, now=time.time):
        self.per_host_s, self.per_hour, self.now = per_host_s, per_hour, now
        self.host, self.hour = {}, deque()

    def allow(self, asset_id, kind):
        t = self.now()
        while self.hour and t - self.hour[0] > 3600:
            self.hour.popleft()
        k = (asset_id, kind)
        if t - self.host.get(k, -1e18) < self.per_host_s or len(self.hour) >= self.per_hour:
            return False
        self.host[k] = t
        self.hour.append(t)
        if len(self.host) > 100000:
            self.host.pop(next(iter(self.host)))
        return True
