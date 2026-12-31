# Deployment

```mermaid
flowchart TB
  subgraph Compose[Docker Compose on one host]
    U[ui 127.0.0.1:8480] --> P[api 127.0.0.1:8481]
    In[ingest 127.0.0.1:8482] --> K[(Kafka)]
    K --> Pr[processor] --> K
    K --> Wr[writer] --> CH[(ClickHouse)]
    P --> CH
  end
```

Kubernetes manifests are in `k8s/`. They expect an external Kafka and ClickHouse and have not been validated on a live cluster.
