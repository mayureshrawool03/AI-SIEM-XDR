# Data flow

```mermaid
sequenceDiagram
  participant Ag as Agent
  participant In as ingest
  participant Ka as Kafka
  participant Pr as processor
  participant Wr as writer
  participant Ch as ClickHouse
  participant Api as API
  Ag->>In: batch of events over TLS
  In->>Ka: validated events keyed by asset
  Ka->>Pr: consume raw topics
  Pr->>Ka: normalized events, alerts, findings
  Ka->>Wr: consume
  Wr->>Ch: batch insert
  Api->>Ch: bounded queries
```

Delivery is at-least-once; duplicates are removed at merge time, so counts can briefly include them.
