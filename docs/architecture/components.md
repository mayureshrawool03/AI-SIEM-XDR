# Components

| Component | Path | Responsibility |
|---|---|---|
| Endpoint agent | `backend/agent/` | Collects logs, file integrity, inventory, process telemetry |
| ingest | `backend/services/ingest/` | TLS endpoint, enrollment, schema checks, rate limits |
| processor | `backend/services/processor/` | Decoding, Wazuh and native rules, IOC and CVE matching |
| writer | `backend/services/writer/` | Batches Kafka into ClickHouse |
| ai | `backend/services/ai/` | AI triage, shadow-mode detection, UEBA, incidents, Slack |
| signer | `backend/services/signer/` | Signs approved read-only response commands (opt-in) |
| responder | `backend/responder/` | Runs read-only triage collectors on a host |
| API | `backend/api/` | Console API, roles, audit log, reports |
| Console | `frontend/` | Analyst web interface |
