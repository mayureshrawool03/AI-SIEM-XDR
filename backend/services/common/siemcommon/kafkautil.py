import json
import time

from confluent_kafka import Consumer, KafkaError, KafkaException, Producer

from .config import KAFKA_BOOTSTRAP


def make_producer(client_id, extra=None):
    conf = {"bootstrap.servers": KAFKA_BOOTSTRAP(), "client.id": client_id, "enable.idempotence": True,
            "acks": "all", "compression.type": "lz4", "linger.ms": 20, "queue.buffering.max.messages": 20000,
            "message.timeout.ms": 15000}
    conf.update(extra or {})
    return Producer(conf)


def make_consumer(group, topics, extra=None):
    conf = {"bootstrap.servers": KAFKA_BOOTSTRAP(), "group.id": group, "enable.auto.commit": False,
            "auto.offset.reset": "earliest", "max.poll.interval.ms": 300000, "session.timeout.ms": 30000}
    conf.update(extra or {})
    c = Consumer(conf)
    c.subscribe(topics)
    return c


def wait_for_kafka(timeout=120):
    p = Producer({"bootstrap.servers": KAFKA_BOOTSTRAP()})
    end = time.time() + timeout
    while time.time() < end:
        try:
            p.list_topics(timeout=3)
            return True
        except KafkaException:
            time.sleep(2)
    return False


def dumps(o):
    return json.dumps(o, separators=(",", ":"), default=str).encode("utf-8")


__all__ = ["make_producer", "make_consumer", "wait_for_kafka", "dumps", "KafkaError", "KafkaException"]
