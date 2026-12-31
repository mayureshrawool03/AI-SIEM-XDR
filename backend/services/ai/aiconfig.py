"""AI reasoning-layer configuration, all from the environment. Ollama is an OPTIONAL advisory layer: when it is off or unreachable,
detection, correlation and alerting are unaffected. Inference must stay private: a hosted-AI hostname or a literal public address is refused."""
import ipaddress
import re
from urllib.parse import urlparse

from siemcommon.config import env, env_bool, env_int

SEVERITY_LEVELS = (("low", 0), ("medium", 7), ("high", 10), ("critical", 13))


class AiConfig(object):
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def public(self):
        keys = ("enabled", "reason", "model", "timeout_s", "max_concurrent", "max_retries", "max_queue", "min_level", "reanalyze_sec", "max_evidence_chars",
                "max_response_chars", "num_ctx", "num_predict", "num_thread", "breaker_fails", "breaker_cooldown_s", "auto", "scan_batch",
                "detect_enabled", "detect_mode", "detect_alert_min_score", "detect_alert_min_confidence", "detect_alert_max_per_hour", "detect_alert_dedup_hours", "detect_interval_s", "detect_window_min", "detect_baseline_days", "detect_min_score_pct", "detect_max_per_scan", "detect_max_assets",
                "detect_cooldown_s", "detect_min_events", "detect_min_history_hours", "detect_min_history_events", "ueba_mode", "ueba_interval_s", "ueba_baseline_days", "ueba_baseline_refresh_h", "ueba_baseline_lag_h", "ueba_bucket_min",
                "ueba_min_active_days", "ueba_min_logins", "ueba_min_buckets", "ueba_failed_min_events", "ueba_priv_min_events", "ueba_tail_alpha", "ueba_min_score", "ueba_alert_min_score",
                "ueba_alert_min_confidence", "ueba_alert_max_per_hour", "ueba_alert_dedup_hours", "ueba_max_entities", "ueba_max_known_sources", "ueba_local_utc_offset_min",
                "ueba_rare_fleet_pct", "ueba_min_fleet_hosts", "ueba_process_min_snapshots", "ueba_host_min_snapshots", "ueba_max_findings_per_run", "ueba_max_rows", "ueba_retention_days", "ueba_suppress_days", "ueba_suppress_max_days", "ueba_user_scope",
                "ueba_stale_telemetry_min", "ueba_detections", "ueba_weights", "ueba_service_accounts", "ueba_shared_accounts", "ueba_ignore_users")
        return dict((k, getattr(self, k)) for k in keys)


def _bounded(name, default, lo, hi):
    v = env_int(name, default)
    if v < lo or v > hi:
        raise SystemExit("%s must be between %d and %d" % (name, lo, hi))
    return v


def is_private_host(host):
    """True for a private/loopback literal, or for any DNS name (a service name resolves inside the cluster/compose network)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return ip.is_private or ip.is_loopback or ip.is_link_local


DETECT_MODES = ("off", "shadow", "alerts")


def os_env_flag(name):
    """None when the variable is unset, else its boolean value (used for the legacy AI_DETECT_ENABLED switch)."""
    v = env(name, None)
    return None if v is None or v == "" else env_bool(name, False)


def resolve_detect_mode(mode, legacy_enabled=None):
    """AI_DETECT_MODE = off | shadow | alerts. Default: shadow (findings stored in the detector's own tables, nothing reaches the alert queue).
    The older AI_DETECT_ENABLED=false still turns the detector off; AI_DETECT_ENABLED=true without a mode means shadow. An unknown value is an error:
    a typo must not silently change what the system does."""
    m = (mode or "").strip().lower()
    if not m:
        return "off" if legacy_enabled is False else "shadow"
    if m not in DETECT_MODES:
        raise SystemExit("AI_DETECT_MODE must be one of %s (got %r)" % (", ".join(DETECT_MODES), m))
    return m


def load_config(environ=None):
    """Never raises for a bad endpoint: returns a disabled config with the reason, so the platform keeps running."""
    base = dict(
        timeout_s=_bounded("AI_TIMEOUT_S", 240, 3, 900), max_concurrent=_bounded("AI_MAX_CONCURRENT", 1, 1, 8), max_retries=_bounded("AI_MAX_RETRIES", 1, 0, 5),
        max_queue=_bounded("AI_MAX_QUEUE", 50, 1, 10000), min_level=_bounded("AI_MIN_LEVEL", 10, 0, 15), reanalyze_sec=_bounded("AI_REANALYZE_SEC", 21600, 60, 30 * 86400),
        max_evidence_chars=_bounded("AI_MAX_EVIDENCE_CHARS", 9000, 2000, 60000), max_response_chars=_bounded("AI_MAX_RESPONSE_CHARS", 9000, 1000, 40000),
        num_ctx=_bounded("AI_NUM_CTX", 6144, 2048, 131072), num_predict=_bounded("AI_NUM_PREDICT", 1400, 128, 8192),
        num_thread=_bounded("AI_NUM_THREAD", 0, 0, 256),     # 0: Ollama chooses. It counts the NODE's cores, so under a container CPU limit set this to that limit
        breaker_fails=_bounded("AI_BREAKER_FAILS", 5, 1, 100), breaker_cooldown_s=_bounded("AI_BREAKER_COOLDOWN_SEC", 60, 5, 3600),
        auto=env_bool("AI_AUTO", True), scan_batch=_bounded("AI_SCAN_BATCH", 5, 1, 50), keep_alive=env("OLLAMA_KEEP_ALIVE", "10m"),
        # AI anomaly detection (docs/ai-detection.md). OFF by default; when on it only WRITES to its own tables and never touches alerts or any system.
        detect_alert_min_score=_bounded("AI_DETECT_ALERT_MIN_SCORE", 40, 1, 100), detect_alert_min_confidence=env("AI_DETECT_ALERT_MIN_CONFIDENCE", "medium").strip().lower(),
        detect_alert_max_per_hour=_bounded("AI_DETECT_ALERT_MAX_PER_HOUR", 20, 1, 500), detect_alert_dedup_hours=_bounded("AI_DETECT_ALERT_DEDUP_HOURS", 6, 1, 168),
        detect_enabled=env_bool("AI_DETECT_ENABLED", False), detect_interval_s=_bounded("AI_DETECT_INTERVAL_SEC", 300, 60, 86400),
        detect_window_min=_bounded("AI_DETECT_WINDOW_MIN", 30, 5, 240), detect_baseline_days=_bounded("AI_DETECT_BASELINE_DAYS", 7, 1, 60),
        detect_min_score_pct=_bounded("AI_DETECT_MIN_SCORE_PCT", 50, 10, 95), detect_max_per_scan=_bounded("AI_DETECT_MAX_PER_SCAN", 3, 1, 20),
        detect_max_assets=_bounded("AI_DETECT_MAX_ASSETS", 50, 1, 500), detect_cooldown_s=_bounded("AI_DETECT_COOLDOWN_SEC", 3600, 60, 7 * 86400),
        detect_min_events=_bounded("AI_DETECT_MIN_EVENTS", 5, 1, 1000),
        detect_min_history_hours=_bounded("AI_DETECT_MIN_HISTORY_HOURS", 24, 1, 720), detect_min_history_events=_bounded("AI_DETECT_MIN_HISTORY_EVENTS", 200, 1, 1000000),
        # incident correlation (docs/incidents.md): reads alerts, writes only its own tables. The model analysis on top is optional (needs the AI layer on).
        incidents_enabled=env_bool("INCIDENTS_ENABLED", True), incident_interval_s=_bounded("INCIDENT_INTERVAL_SEC", 60, 10, 3600), incident_lookback_h=_bounded("INCIDENT_LOOKBACK_HOURS", 24, 1, 168),
        incident_gap_min=_bounded("INCIDENT_GAP_MIN", 30, 1, 1440), incident_min_level=_bounded("INCIDENT_MIN_LEVEL", 5, 0, 15), incident_hub_limit=_bounded("INCIDENT_HUB_LIMIT", 10, 2, 1000),
        incident_max_alerts=_bounded("INCIDENT_MAX_ALERTS", 5000, 100, 100000), incident_alert_update_min_new=_bounded("INCIDENT_ALERT_UPDATE_MIN_NEW", 3, 1, 1000),
        incident_alert_min_severity=env("INCIDENT_ALERT_MIN_SEVERITY", "high").strip().lower(), incident_alert_min_confidence=env("INCIDENT_ALERT_MIN_CONFIDENCE", "medium").strip().lower(),
        incident_analysis_min_severity=env("INCIDENT_ANALYSIS_MIN_SEVERITY", "medium").strip().lower(), incident_reanalyze_min=_bounded("INCIDENT_REANALYZE_MIN", 30, 1, 1440),
        incident_feedback_min_samples=_bounded("INCIDENT_FEEDBACK_MIN_SAMPLES", 5, 1, 1000),
        # UEBA (docs/ueba.md): behavioural baselines per entity + a few explainable detections. Reads telemetry, writes only its own tables.
        ueba_interval_s=_bounded("UEBA_INTERVAL_SEC", 300, 60, 86400), ueba_baseline_days=_bounded("UEBA_BASELINE_DAYS", 14, 3, 60), ueba_baseline_refresh_h=_bounded("UEBA_BASELINE_REFRESH_H", 6, 1, 168),
        ueba_baseline_lag_h=_bounded("UEBA_BASELINE_LAG_H", 6, 0, 72), ueba_bucket_min=_bounded("UEBA_BUCKET_MIN", 15, 5, 60), ueba_min_active_days=_bounded("UEBA_MIN_ACTIVE_DAYS", 5, 1, 30),
        ueba_min_logins=_bounded("UEBA_MIN_LOGINS", 15, 3, 10000), ueba_min_buckets=_bounded("UEBA_MIN_BUCKETS", 288, 24, 100000), ueba_failed_min_events=_bounded("UEBA_FAILED_MIN_EVENTS", 5, 2, 10000),
        ueba_priv_min_events=_bounded("UEBA_PRIV_MIN_EVENTS", 3, 2, 10000), ueba_min_score=_bounded("UEBA_MIN_SCORE", 40, 1, 100), ueba_alert_min_score=_bounded("UEBA_ALERT_MIN_SCORE", 55, 1, 100),
        ueba_alert_max_per_hour=_bounded("UEBA_ALERT_MAX_PER_HOUR", 10, 1, 500), ueba_alert_dedup_hours=_bounded("UEBA_ALERT_DEDUP_HOURS", 12, 1, 168),
        ueba_max_entities=_bounded("UEBA_MAX_ENTITIES", 2000, 10, 50000), ueba_max_known_sources=_bounded("UEBA_MAX_KNOWN_SOURCES", 50, 5, 1000),
        ueba_local_utc_offset_min=_bounded("UEBA_LOCAL_UTC_OFFSET_MIN", 0, -720, 840), ueba_rare_fleet_pct=_bounded("UEBA_RARE_FLEET_PCT", 10, 1, 50),
        ueba_min_fleet_hosts=_bounded("UEBA_MIN_FLEET_HOSTS", 5, 2, 10000), ueba_process_min_snapshots=_bounded("UEBA_PROCESS_MIN_SNAPSHOTS", 2, 1, 100), ueba_host_min_snapshots=_bounded("UEBA_HOST_MIN_SNAPSHOTS", 100, 10, 100000),
        ueba_max_findings_per_run=_bounded("UEBA_MAX_FINDINGS_PER_RUN", 100, 1, 5000), ueba_max_rows=_bounded("UEBA_MAX_ROWS", 500000, 10000, 5000000),
        ueba_retention_days=_bounded("UEBA_RETENTION_DAYS", 90, 7, 3650), ueba_suppress_days=_bounded("UEBA_SUPPRESS_DAYS", 30, 1, 365), ueba_suppress_max_days=_bounded("UEBA_SUPPRESS_MAX_DAYS", 90, 1, 365),
        ueba_stale_telemetry_min=_bounded("UEBA_STALE_TELEMETRY_MIN", 30, 5, 1440),
    )
    for name, allowed in (("incident_alert_min_severity", ("low", "medium", "high", "critical")), ("incident_analysis_min_severity", ("low", "medium", "high", "critical")),
                          ("incident_alert_min_confidence", ("low", "medium", "high"))):
        if base[name] not in allowed:
            raise SystemExit("%s must be one of %s (got %r)" % (name.upper(), ", ".join(allowed), base[name]))
    base["detect_mode"] = resolve_detect_mode(env("AI_DETECT_MODE", ""), os_env_flag("AI_DETECT_ENABLED"))
    # UEBA does not need the language model: its own switch, off | shadow | alerts (default shadow: findings in its own tables, nothing reaches the alert queue)
    um = env("UEBA_MODE", "shadow").strip().lower() or "shadow"
    if um not in DETECT_MODES:
        raise SystemExit("UEBA_MODE must be one of %s (got %r)" % (", ".join(DETECT_MODES), um))
    base["ueba_mode"] = um
    if 60 % base["ueba_bucket_min"]:
        raise SystemExit("UEBA_BUCKET_MIN must divide 60 (5, 10, 15, 20, 30 or 60) so buckets align with the hour")
    base["ueba_alert_min_confidence"] = env("UEBA_ALERT_MIN_CONFIDENCE", "medium").strip().lower()
    if base["ueba_alert_min_confidence"] not in ("medium", "high"):
        raise SystemExit("UEBA_ALERT_MIN_CONFIDENCE must be medium or high (low-confidence findings never become alerts)")
    base["ueba_user_scope"] = env("UEBA_USER_SCOPE", "host").strip().lower()
    if base["ueba_user_scope"] not in ("host", "global"):
        raise SystemExit("UEBA_USER_SCOPE must be host or global")
    try:
        base["ueba_tail_alpha"] = float(env("UEBA_TAIL_ALPHA", "0.001"))
        if not (1e-12 <= base["ueba_tail_alpha"] <= 0.2):
            raise ValueError("range")
    except ValueError:
        raise SystemExit("UEBA_TAIL_ALPHA must be a number between 1e-12 and 0.2")
    base["ueba_detections"] = [d.strip() for d in env("UEBA_DETECTIONS", "failed_login_burst,new_login_source,unusual_login_hour,rare_process,privilege_activity_spike").split(",") if d.strip()]
    for nm, default in (("ueba_service_accounts", ""), ("ueba_shared_accounts", ""), ("ueba_ignore_users", "-,unknown,(unknown),n/a,none,nobody")):
        base[nm] = [x.strip().lower() for x in env(nm.upper(), default).split(",") if x.strip()]
    import json as _json
    try:
        base["ueba_weights"] = _json.loads(env("UEBA_WEIGHTS", "") or "{}")
        if not isinstance(base["ueba_weights"], dict) or any(not isinstance(v, (int, float)) or v < 0 for v in base["ueba_weights"].values()):
            raise ValueError("shape")
    except ValueError:
        raise SystemExit('UEBA_WEIGHTS must be a JSON object of non-negative numbers, e.g. {"deviation": 0.4, "rarity": 0.3, "volume": 0.1, "context": 0.2}')
    if base["detect_alert_min_confidence"] not in ("medium", "high"):
        raise SystemExit("AI_DETECT_ALERT_MIN_CONFIDENCE must be medium or high (low-confidence findings never become alerts)")
    base["detect_enabled"] = base["detect_mode"] != "off"
    url = env("OLLAMA_URL", "").strip().rstrip("/")
    model = env("OLLAMA_MODEL", "").strip()

    def off(reason):
        return AiConfig(enabled=False, reason=reason, base_url=url, model=model, **base)
    if not env_bool("AI_ENABLED", True):
        return off("AI_ENABLED=false: the AI explanation layer is turned off. Detection and alerting are unaffected.")
    if not url or not model:
        return off("OLLAMA_URL and OLLAMA_MODEL are not set: the AI explanation layer is off.")
    try:
        u = urlparse(url)
    except Exception:
        return off("OLLAMA_URL is not a valid URL")
    if u.scheme not in ("http", "https") or not u.hostname:
        return off("OLLAMA_URL must be http or https")
    if u.username or u.password:
        return off("OLLAMA_URL must not embed credentials")
    if re.match(r"^([a-z0-9-]+\.)*(openai|anthropic|googleapis|azure|cohere|mistral|groq)\.", u.hostname, re.I):
        return off("OLLAMA_URL points at a hosted AI API; inference must stay local")
    if not is_private_host(u.hostname) and not env_bool("AI_ALLOW_EXTERNAL", False):
        return off("OLLAMA_URL points at a public address; Ollama must stay private (set AI_ALLOW_EXTERNAL=true to override knowingly)")
    if not re.match(r"^[A-Za-z0-9._:/-]{1,100}$", model):
        return off("OLLAMA_MODEL contains unexpected characters")
    return AiConfig(enabled=True, reason="configured", base_url=url, model=model, **base)


def level_band(level):
    out = "low"
    for name, lo in SEVERITY_LEVELS:
        if level >= lo:
            out = name
    return out
