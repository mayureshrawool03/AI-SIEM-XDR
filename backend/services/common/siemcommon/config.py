import os


def env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and (v is None or v == ""):
        raise RuntimeError("missing required environment variable %s" % name)
    return v


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return int(default)


def env_bool(name, default=False):
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


KAFKA_BOOTSTRAP = lambda: env("KAFKA_BOOTSTRAP", "kafka:9092")
CH_URL = lambda: env("CLICKHOUSE_URL", "http://clickhouse:8123")

TOPICS = {
    "logs": "siem-raw-logs",
    "fim": "siem-raw-fim",
    "inventory": "siem-raw-inventory",
    "container": "siem-raw-container",
    "k8s": "siem-raw-k8s",
    "heartbeat": "siem-raw-heartbeat",
    "endpoint": "siem-raw-endpoint",              # process starts, connections and (3e-3) response results: a busy endpoint must not delay inventory or logs
}
RAW_TOPICS = list(TOPICS.values())
T_NORMALIZED = "siem-normalized"
T_ALERTS = "siem-alerts"
T_FINDINGS = "siem-findings"
T_STATE = "siem-state"
T_DLQ = "siem-dlq"

FAMILY_TOPIC = {
    "log": TOPICS["logs"],
    "fim": TOPICS["fim"],
    "inventory.software": TOPICS["inventory"],
    "inventory.process": TOPICS["inventory"],
    "inventory.config": TOPICS["inventory"],          # server configuration settings (agent 1.5+)
    "heartbeat": TOPICS["heartbeat"],
    "container.runtime": TOPICS["container"],
    "container.config": TOPICS["container"],
    "container.image": TOPICS["container"],
    "k8s.inventory": TOPICS["k8s"],
    "k8s.rbac": TOPICS["k8s"],
    "k8s.audit": TOPICS["k8s"],
    "process": TOPICS["endpoint"],
    "network.connection": TOPICS["endpoint"],
    "response.result": TOPICS["endpoint"],
}
