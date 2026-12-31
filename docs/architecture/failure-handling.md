# Failure handling

- Invalid input goes to a dead-letter topic instead of being dropped.
- Consumers resume from Kafka offsets after a restart.
- AI is optional: if the model is unavailable, detection and the console keep working, and repeated failures open a circuit breaker.
- Single-node Kafka (replication factor 1) and ClickHouse: there is no high availability.
