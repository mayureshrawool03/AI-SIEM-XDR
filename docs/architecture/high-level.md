# High-level architecture

```mermaid
flowchart LR
  subgraph Sources
    A[Endpoint agent<br/>Python 2.7 / 3]
    C[Docker and Kubernetes collectors]
    Z[Wazuh alerts adapter]
  end
  A & C & Z -->|HTTPS 8482| I[ingest<br/>FastAPI]
  I --> K[(Kafka raw topics)]
  I -. rejected .-> D[(dead-letter topic)]
  K --> P[processor<br/>decoders, rules, IOC, CVE]
  P --> N[(normalized, alerts, findings)]
  N --> W[writer]
  D --> W
  W --> CH[(ClickHouse)]
  CH <--> API[Node API<br/>RBAC and audit]
  API --> UI[Web console]
  API --> AI[ai service<br/>analysis, UEBA, incidents]
  AI <--> CH
  AI -. optional .-> O[Ollama local model]
  AI -. optional .-> SL[Slack]
```
