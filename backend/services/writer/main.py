"""ClickHouse sink: Kafka (normalized/alerts/findings/state/dlq) -> ClickHouse with batching and poison-row isolation."""
import datetime
import json
import re
import sys
import time

from siemcommon.ch import CH
from siemcommon.config import T_ALERTS, T_DLQ, T_FINDINGS, T_NORMALIZED, T_STATE, env, env_int
from siemcommon.kafkautil import dumps, make_consumer, make_producer, wait_for_kafka
from siemcommon.logutil import get_logger

log = get_logger("writer")
BATCH = env_int("WRITER_BATCH", 500)
# Errors that mean "the system is misconfigured/unavailable", never "this row is bad": retry, do not dead-letter.
SYSTEMIC = (497, 516, 60, 81, 241, 202, 159, 209, 210, 425)   # ACCESS_DENIED, AUTH_FAILED, UNKNOWN_TABLE/DB, MEMORY, TOO_MANY_SIMULTANEOUS, TIMEOUT...
ALLOWED = {"events", "alerts", "fim_events", "assets", "software_inventory", "processes", "connections",
           "vuln_detections", "process_events", "network_events", "ioc_matches", "config_risks", "container_images", "containers", "k8s_resources", "system_logs", "log_source_health", "agent_status", "rule_engine_status", "host_config_checks", "agent_health_events"}
# Tables that must never hold up ingestion. While one is not installed or not granted, its rows are dropped and everything else is stored. Only for
# "latest state" data that is sent again anyway: agent_status is rewritten by the next heartbeat (migration 022). agent_health_events (migration 037) is history, but every row of it is ALSO
# stored as an events row (family agent.health), so a missing table must not stall ingestion.
OPTIONAL = {"agent_status", "rule_engine_status", "host_config_checks", "agent_health_events"}
NOT_INSTALLED = (60, 81, 497)      # UNKNOWN_TABLE, UNKNOWN_DATABASE, ACCESS_DENIED


def code_of(e):
    m = re.search(r"Code: (\d+)", str(e))
    return int(m.group(1)) if m else None


_warned = {}


def write_rows(ch, producer, table, rows, stats):
    """Blocks (retrying with backoff) until the rows are stored, or - for genuinely bad rows only - dead-lettered.
    Systemic errors (privileges, auth, unavailable) NEVER dead-letter: Kafka keeps the data and we retry."""
    while True:
        try:
            ch.insert("siem." + table, rows)
            stats["rows"] += len(rows)
            return
        except RuntimeError as e:
            c = code_of(e)
            if table in OPTIONAL and c in NOT_INSTALLED:
                stats["skipped"] = stats.get("skipped", 0) + len(rows)
                if time.time() - _warned.get(table, 0) > 600:
                    _warned[table] = time.time()
                    log.warning("optional table siem.%s is not available (ClickHouse code %s): its rows are skipped, other data is unaffected. Apply its migration and grant.", table, c)
                return
            if c is not None and c not in SYSTEMIC:
                # batch rejected for data reasons: isolate the bad rows
                systemic = False
                for r in rows:
                    try:
                        ch.insert("siem." + table, [r])
                        stats["rows"] += 1
                    except RuntimeError as e2:
                        c2 = code_of(e2)
                        if c2 is None or c2 in SYSTEMIC:
                            systemic = True
                            break
                        stats["dlq"] += 1
                        producer.produce(T_DLQ, value=dumps({"received_at": time.time(), "agent_id": r.get("agent_id", ""),
                                                              "reason": "clickhouse rejected row for %s: %s" % (table, str(e2)[:300]),
                                                              "raw": json.dumps(r)[:4000]}))
                if not systemic:
                    return
            stats["retries"] += 1
            log.warning("clickhouse insert problem for %s, retrying: %s", table, str(e)[:200])
            time.sleep(3)
        except Exception as e:      # connection problems: keep retrying, Kafka buffers meanwhile
            stats["retries"] += 1
            log.warning("clickhouse unavailable, retrying: %s", str(e)[:200])
            time.sleep(3)


def main():
    if not wait_for_kafka():
        sys.exit(1)
    ch = CH(user="siem_writer", password=env("CH_WRITER_PASSWORD", required=True))
    consumer = make_consumer("siem-writer", [T_NORMALIZED, T_ALERTS, T_FINDINGS, T_STATE, T_DLQ])
    producer = make_producer("writer")
    stats = {"rows": 0, "dlq": 0, "retries": 0}
    last = time.time()
    while True:
        open("/tmp/healthy", "w").write(str(time.time()))
        msgs = consumer.consume(num_messages=BATCH, timeout=1.0)
        if not msgs:
            continue
        by_table = {}
        for m in msgs:
            if m.error():
                continue
            try:
                d = json.loads(m.value())
            except Exception:
                continue
            if not isinstance(d, dict):      # a non-object message would crash-loop the consumer on the same offset
                continue
            if m.topic() == T_DLQ:
                by_table.setdefault("dead_letters", []).append({
                    "received_at": datetime.datetime.fromtimestamp(d.get("received_at", time.time()), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                    "reason": d.get("reason", "")[:1000], "agent_id": d.get("agent_id", ""), "node": d.get("node", ""),
                    "raw": d.get("raw", "")[:16000]})
                continue
            if d.get("table") in ALLOWED:
                by_table.setdefault(d["table"], []).append(d["row"])
        for table, rows in by_table.items():
            write_rows(ch, producer, table, rows, stats)
        producer.flush(10)
        try:
            consumer.commit(asynchronous=False)
        except Exception as e:  # confluent_kafka.KafkaException; not imported so the unit tests can stub kafkautil
            if e.args and getattr(e.args[0], 'code', lambda: None)() == -168:  # KafkaError._NO_OFFSET
                time.sleep(1)
            else:
                raise
        if time.time() - last > 30:
            log.info("stats %s", stats)
            last = time.time()


if __name__ == "__main__":
    main()
