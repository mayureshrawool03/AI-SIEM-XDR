"""UEBA statistics and scoring: pure functions, no database, no clock (docs/ueba.md). Everything a finding says about "normal" is computed here from counts the engine reads,
so it can be tested with fixtures and explained to an analyst.

Principles
  * A baseline is a SUMMARY of one entity's own past behaviour over a stated window. It has a quality: sufficient | cold_start | low_volume | unpredictable | no_telemetry.
    Only a `sufficient` baseline can support a finding; anything else is counted as "insufficient data" and is never reported as normal.
  * Rare is not anomalous. A value is only flagged when it is rare for THAT entity, the entity's history is long enough to know, and the deviation exceeds explicit thresholds.
  * Every score is a weighted sum of named components in [0, 1], each with a one-line explanation. The weights are settings, not a trained model, and the score is an ordering
    value, not a probability. An anomaly is not a compromise: severity tops out at "high" and confidence describes DATA QUALITY, not likelihood of harm.
"""
import fnmatch
import hashlib
import ipaddress
import math
from datetime import datetime, timedelta, timezone

VERSION = 1
DETECTOR = "ueba/%d" % VERSION
DEFAULT_WEIGHTS = {"deviation": 0.35, "rarity": 0.30, "volume": 0.15, "context": 0.20}
SEVERITY_STEPS = ((70, "high"), (55, "medium"), (0, "low"))        # no "critical": a behavioural anomaly alone is never that
CONF_RANK = {"low": 1, "medium": 2, "high": 3}
SHRINK_K = 20                  # pseudo-observations that pull a thin hour-of-week cell towards the entity's overall rate
MIN_CELL_SAMPLES = 10          # buckets a (weekday|weekend, hour) cell needs before it is trusted on its own
LOOPBACK = frozenset(("", "-", "0.0.0.0", "127.0.0.1", "::1", "::", "localhost"))


# ------------------------------------------------------------------ identity
def norm_user(raw):
    """Canonical short user name: trimmed, lower-case, DOMAIN\\user and user@domain reduced to user. A rename produces a different entity (it cannot be linked without a directory)."""
    u = (raw or "").strip().lower()
    if "\\" in u:
        u = u.rsplit("\\", 1)[1]
    if "@" in u and not u.startswith("@"):
        u = u.split("@", 1)[0]
    return u.strip()


def user_class(name, cfg):
    """'ignored' (not an identity), 'service', 'shared' or 'user'. Service and shared accounts are configured, never guessed from a name."""
    n = norm_user(name)
    if not n or n in cfg.ueba_ignore_users:
        return "ignored"
    if any(fnmatch.fnmatch(n, p) for p in cfg.ueba_service_accounts):
        return "service"
    if any(fnmatch.fnmatch(n, p) for p in cfg.ueba_shared_accounts):
        return "shared"
    return "user"


def user_entity_id(user, asset_id, scope):
    """host scope (default): the same name on two hosts is two accounts (root on web-01 is not root on db-01). global: one identity across hosts (use for directory accounts)."""
    n = norm_user(user)
    return "user:%s@%s" % (n, asset_id) if scope == "host" else "user:%s" % n


def host_entity_id(asset_id):
    return "host:%s" % asset_id


def finding_id(detection, entity_id, key):
    return "ue-" + hashlib.sha256(("%s|%s|%s" % (detection, entity_id, key)).encode()).hexdigest()[:24]


def config_hash(cfg, detection):
    keys = ("ueba_baseline_days", "ueba_bucket_min", "ueba_min_active_days", "ueba_min_logins", "ueba_min_buckets", "ueba_local_utc_offset_min", "ueba_max_known_sources", "ueba_user_scope",
            "ueba_process_min_snapshots", "ueba_baseline_lag_h")
    return hashlib.sha256(("%d|%s|%s" % (VERSION, detection, ",".join("%s=%s" % (k, getattr(cfg, k, "")) for k in keys))).encode()).hexdigest()[:16]


# ------------------------------------------------------------------ small numeric helpers
def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def percentile(sorted_vals, p):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    lo, hi = int(math.floor(k)), int(math.ceil(k))
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo))


def poisson_sf(k, lam):
    """P(X >= k) for X ~ Poisson(lam), computed directly in the upper tail (no 1 - cdf cancellation), so tiny probabilities stay accurate."""
    if k <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    if k > 2000:
        k = 2000
    log_p = -lam + k * math.log(lam) - math.lgamma(k + 1)
    term, total, i = math.exp(log_p), 0.0, k
    if k <= lam:                                    # the tail starts below the mean: use the complement of the lower sum (accurate when it is large)
        low, t = 0.0, math.exp(-lam)
        for j in range(0, k):
            low += t
            t *= lam / (j + 1)
        return clamp(1.0 - low)
    while term > 1e-300 and i < k + 5000:
        total += term
        i += 1
        term *= lam / i
        if term < total * 1e-16:
            break
    return clamp(total)


def wilson(k, n, z=1.96):
    """95% interval for a proportion: honest about small samples."""
    if not n:
        return None
    p = k / float(n)
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - m), 3), round(min(1.0, c + m), 3)]


# ------------------------------------------------------------------ time
def local(epoch, offset_min):
    return datetime.fromtimestamp(epoch, tz=timezone.utc) + timedelta(minutes=offset_min)


def cell_key(epoch, offset_min):
    """Seasonality cell: weekday/weekend + local hour ('wd:13'). Hour-of-week at 24x7 resolution needs weeks of data a 14-day window cannot give; weekday/weekend x hour is the
    finest split that still has enough samples per cell."""
    d = local(epoch, offset_min)
    return "%s:%02d" % ("we" if d.weekday() >= 5 else "wd", d.hour)


def bucket_of(epoch, bucket_min):
    s = bucket_min * 60
    return int(epoch // s) * s


# ------------------------------------------------------------------ baselines: rate (failed logins, privilege activity)
def rate_baseline(bucket_counts, telemetry_buckets, bucket_min, offset_min, window_days, min_buckets, min_active_days):
    """bucket_counts {bucket_epoch: n}; telemetry_buckets: buckets in which the entity's host reported anything. A bucket with telemetry and no event is a REAL zero; a bucket with
    no telemetry is unknown and is left out (a silent host must not make the baseline look quiet)."""
    buckets = set(telemetry_buckets) | set(bucket_counts)
    values = sorted(bucket_counts.get(b, 0) for b in buckets)
    n = len(values)
    days = len({local(b, offset_min).date() for b in buckets})
    events = sum(bucket_counts.values())
    cells = {}
    for b in buckets:
        c = cells.setdefault(cell_key(b, offset_min), [])
        c.append(bucket_counts.get(b, 0))
    cell_stats = {}
    for k, v in cells.items():
        v.sort()
        cell_stats[k] = {"n": len(v), "mean": round(sum(v) / float(len(v)), 4), "p95": percentile(v, 0.95), "max": v[-1]}
    overall = {"n": n, "mean": round(sum(values) / float(n), 4) if n else 0.0, "median": percentile(values, 0.5), "p95": percentile(values, 0.95), "p99": percentile(values, 0.99),
               "max": values[-1] if values else 0, "nonzero_buckets": sum(1 for x in values if x)}
    if n == 0:
        quality = "no_telemetry"
    elif n < min_buckets or days < min_active_days:
        quality = "cold_start"
    else:
        quality = "sufficient"
    return {"quality": quality, "samples": n, "events": events, "active_days": days, "window_days": window_days, "bucket_min": bucket_min, "seasonality": "weekday_weekend_x_hour",
            "overall": overall, "cells": cell_stats}


def evaluate_rate(baseline, observed, bucket_epoch, min_events, alpha, offset_min):
    """-> {state, reason, expected, tail, reference, cell}. state: insufficient | within_baseline | anomalous. 'within_baseline' is NOT 'safe': it only says this count is
    consistent with the entity's own history."""
    if baseline is None:
        return {"state": "insufficient", "reason": "no baseline: this entity was first seen too recently (cold start)"}
    if baseline["quality"] != "sufficient":
        why = {"cold_start": "the baseline is too short (%d samples over %d days)" % (baseline["samples"], baseline["active_days"]), "no_telemetry": "there is no telemetry to build a baseline from"}.get(baseline["quality"], "the baseline is not sufficient")
        return {"state": "insufficient", "reason": why}
    ck = cell_key(bucket_epoch, offset_min)
    cell = baseline["cells"].get(ck) or {"n": 0, "mean": 0.0, "p95": 0, "max": 0}
    mean_all = baseline["overall"]["mean"]
    seasonal = cell["n"] >= MIN_CELL_SAMPLES
    lam = (cell["n"] * cell["mean"] + SHRINK_K * mean_all) / float(cell["n"] + SHRINK_K)
    lam = max(lam, 0.05)
    ref = baseline["overall"]["p99"] if baseline["samples"] >= 200 else baseline["overall"]["max"]
    ref = max(ref, cell["p95"] if seasonal else 0)
    tail = poisson_sf(int(observed), lam)
    anomalous = observed >= min_events and tail < alpha and observed > ref
    return {"state": "anomalous" if anomalous else "within_baseline", "expected": round(lam, 3), "tail": tail, "reference": ref, "cell": ck, "seasonal": seasonal, "cell_samples": cell["n"],
            "reason": ""}


# ------------------------------------------------------------------ baselines: login sources and hours
def subnet_of(ip):
    """IPv4 -> its /24, IPv6 -> its /64; None when it is not an address (no guessing)."""
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if a.version == 4:
        return str(ipaddress.ip_network("%s/24" % a, strict=False))
    return str(ipaddress.ip_network("%s/64" % a, strict=False))


def is_public(ip):
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def source_baseline(rows, window_days, min_logins, min_active_days, max_known):
    """rows: [{src_ip, n, days}] one per source address seen on successful logins of one entity."""
    rows = [r for r in rows if (r.get("src_ip") or "") not in LOOPBACK]
    total = sum(int(r["n"]) for r in rows)
    days = max([int(r.get("days") or 0) for r in rows] or [0])
    distinct = len(rows)
    top = sorted(rows, key=lambda r: (-int(r["n"]), r["src_ip"]))[:max_known]
    subnets = sorted({s for s in (subnet_of(r["src_ip"]) for r in rows) if s})
    if total < min_logins or days < min_active_days:
        quality = "cold_start"
    elif distinct > max_known:
        quality = "unpredictable"            # a user who logs in from very many places has no "usual" source: novelty means nothing for them
    else:
        quality = "sufficient"
    return {"quality": quality, "samples": total, "events": total, "active_days": days, "window_days": window_days, "distinct_sources": distinct,
            "sources": [{"ip": r["src_ip"], "n": int(r["n"]), "days": int(r.get("days") or 0)} for r in top], "subnets": subnets[:200]}


def evaluate_new_source(baseline, ip):
    if baseline is None:
        return {"state": "insufficient", "reason": "no baseline: this account was first seen too recently (cold start)"}
    if baseline["quality"] == "unpredictable":
        return {"state": "insufficient", "reason": "this account logs in from %d different addresses, so there is no usual source to compare with" % baseline["distinct_sources"]}
    if baseline["quality"] != "sufficient":
        return {"state": "insufficient", "reason": "the baseline is too short (%d logins over %d days)" % (baseline["samples"], baseline["active_days"])}
    known = {s["ip"] for s in baseline["sources"]}
    sub = subnet_of(ip)
    if ip in known:
        return {"state": "within_baseline", "reason": ""}
    return {"state": "anomalous", "reason": "", "new_ip": True, "new_subnet": bool(sub) and sub not in set(baseline["subnets"]), "subnet": sub, "public": is_public(ip)}


def hour_baseline(rows, window_days, offset_min, min_logins, min_active_days, max_spread=14):
    """rows: [{we: 0|1, hour: 0..23, n, days}] successful-login counts by local hour. `max_spread`: if the logins cover more than this many hours the account has no daily
    rhythm (a service or a shift worker): an "unusual hour" is then meaningless and it is not evaluated."""
    hours = [0] * 24
    weekend = 0
    days = 0
    for r in rows:
        hours[int(r["hour"]) % 24] += int(r["n"])
        if int(r["we"]):
            weekend += int(r["n"])
        days = max(days, int(r.get("days") or 0))
    total = sum(hours)
    covered, acc = 0, 0
    for h_ in sorted(range(24), key=lambda i: -hours[i]):
        if acc >= 0.9 * total or not total:
            break
        acc += hours[h_]
        covered += 1
    if total < min_logins or days < min_active_days:
        quality = "cold_start"
    elif covered > max_spread:
        quality = "unpredictable"
    else:
        quality = "sufficient"
    return {"quality": quality, "samples": total, "events": total, "active_days": days, "window_days": window_days, "utc_offset_min": offset_min, "hours": hours, "weekend_logins": weekend,
            "weekday_logins": total - weekend, "hours_covering_90pct": covered}


def evaluate_login_hour(baseline, local_hour, is_weekend, min_share=0.02):
    if baseline is None:
        return {"state": "insufficient", "reason": "no baseline: this account was first seen too recently (cold start)"}
    if baseline["quality"] == "unpredictable":
        return {"state": "insufficient", "reason": "this account logs in around the clock (%d hours cover 90%% of its logins): no daily rhythm to compare with" % baseline["hours_covering_90pct"]}
    if baseline["quality"] != "sufficient":
        return {"state": "insufficient", "reason": "the baseline is too short (%d logins over %d days)" % (baseline["samples"], baseline["active_days"])}
    hrs, total = baseline["hours"], max(1, baseline["samples"])
    near = sum(hrs[(local_hour + d) % 24] for d in (-1, 0, 1))
    share = near / float(total)
    wk_share = baseline["weekend_logins"] / float(total)
    weekend_unusual = bool(is_weekend) and wk_share < min_share
    return {"state": "anomalous" if share < min_share else "within_baseline", "share": round(share, 4), "min_share": min_share, "hour_logins": hrs[local_hour], "near_logins": near,
            "weekend_unusual": weekend_unusual, "weekend_share": round(wk_share, 4), "reason": ""}


# ------------------------------------------------------------------ baselines: processes on a host
def process_baseline(rows, snapshots, active_days, window_days, min_snapshots_per_host, min_active_days, max_names=2000):
    """rows: [{name, snaps}] process names seen on one host in the window, with the number of snapshots each appeared in. `snapshots`: snapshots taken on the host in the window."""
    names = sorted(rows, key=lambda r: (-int(r["snaps"]), r["name"]))[:max_names]
    if snapshots < min_snapshots_per_host or active_days < min_active_days:
        quality = "cold_start"
    else:
        quality = "sufficient"
    return {"quality": quality, "samples": snapshots, "events": snapshots, "active_days": active_days, "window_days": window_days, "distinct_names": len(rows), "truncated": len(rows) > max_names,
            "names": [r["name"] for r in names]}


def evaluate_rare_process(baseline, name, snaps_seen, fleet_hosts, fleet_size, min_snapshots, rare_pct, min_fleet_hosts):
    if baseline is None:
        return {"state": "insufficient", "reason": "no baseline for this host (first seen too recently)"}
    if baseline["quality"] != "sufficient":
        return {"state": "insufficient", "reason": "the host's baseline is too short (%d process snapshots over %d days)" % (baseline["samples"], baseline["active_days"])}
    if baseline["truncated"]:
        return {"state": "insufficient", "reason": "the host runs too many distinct programs to list (%d): a new name is not meaningful" % baseline["distinct_names"]}
    if name in set(baseline["names"]):
        return {"state": "within_baseline", "reason": ""}
    if snaps_seen < min_snapshots:
        return {"state": "insufficient", "reason": "seen in only %d snapshot(s): too brief to tell a program from a short-lived command" % snaps_seen}
    prevalence = (fleet_hosts / float(fleet_size)) if fleet_size else None
    fleet_known = fleet_size >= min_fleet_hosts
    rare = (not fleet_known) or (prevalence is not None and prevalence * 100.0 <= rare_pct)
    return {"state": "anomalous" if rare else "within_baseline", "fleet_hosts": fleet_hosts, "fleet_size": fleet_size, "fleet_known": fleet_known, "prevalence": prevalence,
            "reason": "" if rare else "new on this host, but common on other hosts (%d of %d): consistent with normal software changes" % (fleet_hosts, fleet_size)}


SUSPICIOUS_PATH_MARKERS = ("/tmp/", "/dev/shm/", "/var/tmp/", "\\temp\\", "\\appdata\\local\\temp", "\\users\\public\\", "/private/tmp/", "/downloads/")


def suspicious_path(exe):
    e = (exe or "").lower()
    return any(m in e for m in SUSPICIOUS_PATH_MARKERS)


# ------------------------------------------------------------------ scoring
def normalise_weights(w):
    merged = dict(DEFAULT_WEIGHTS)
    for k, v in (w or {}).items():
        if k in merged:
            merged[k] = float(v)
    tot = sum(merged.values()) or 1.0
    return {k: v / tot for k, v in merged.items()}


def quality_factor(samples, min_samples):
    """0.6 at the minimum sample size, 1.0 at three times that: less history -> a lower score for the same deviation."""
    if not min_samples:
        return 1.0
    return round(0.6 + 0.4 * clamp(samples / float(3 * min_samples)), 3)


def compose(components, weights, factor):
    """components: [(name, value 0..1, explanation)] -> {score 0..100, components [...]}. contribution = 100 * weight * value * factor; the score is their sum, so the table adds up."""
    w = normalise_weights(weights)
    out, total = [], 0.0
    for name, value, why in components:
        v = clamp(float(value))
        contrib = 100.0 * w.get(name, 0.0) * v * factor
        total += contrib
        out.append({"name": name, "value": round(v, 3), "weight": round(w.get(name, 0.0), 3), "contribution": round(contrib, 1), "explanation": why})
    return {"score": int(round(clamp(total, 0, 100))), "components": out, "quality_factor": factor}


def severity_for(score):
    for floor, name in SEVERITY_STEPS:
        if score >= floor:
            return name
    return "low"


def confidence_for(samples, min_samples, active_days, window_days):
    """How well the baseline is known. It says nothing about how likely harm is."""
    if samples < min_samples:
        return "low"
    if samples >= 3 * min_samples and active_days >= 0.7 * window_days:
        return "high"
    return "medium"


# ------------------------------------------------------------------ suppressions (analyst-declared "expected")
def is_suppressed(suppressions, detection, entity_id, key, now_epoch):
    """A suppression applies to ONE detection and ONE entity, to one specific value (a source /24, a process name) or to '*', and only until it expires."""
    for s in suppressions:
        if s.get("removed") or s["detection"] != detection or s["entity_id"] != entity_id:
            continue
        if now_epoch >= s["expires_epoch"]:
            continue
        if s["match_key"] in ("*", key):
            return s
    return None
