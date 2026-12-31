![AI-SIEM-XDR](docs/assets/logo.svg)

# AI-SIEM-XDR

![Python](https://img.shields.io/badge/Python--3-blue) ![Node.js](https://img.shields.io/badge/Node.js--22+-green) ![Kafka](https://img.shields.io/badge/Kafka--3.8-black) ![ClickHouse](https://img.shields.io/badge/ClickHouse--24.8-yellow) ![Status](https://img.shields.io/badge/status--evaluation-orange)

A security operations platform that collects endpoint, container and Kubernetes telemetry, detects threats with Wazuh-compatible and native rules, and helps analysts investigate with optional local-model AI. The console calls it **KAVACH**.

> **Status:** local development and evaluation stack. It is not production-ready; see [Limitations](#limitations).

**Contents:** [Problem](#problem) · [Why this project](#why-this-project) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Technology stack](#technology-stack) · [How it works](#how-it-works) · [Installation](#installation) · [Configuration](#configuration) · [Local development](#local-development) · [Docker deployment](#docker-deployment) · [Kubernetes deployment](#kubernetes-deployment) · [API](#api) · [Security](#security) · [Testing](#testing) · [Troubleshooting](#troubleshooting) · [Limitations](#limitations) · [Roadmap](#roadmap) · [Documentation](#documentation) · [Screenshots](#screenshots) · [Contributing](#contributing) · [License](#license)

## Problem

Small security teams often combine separate tools for log collection, detection, vulnerability context and investigation. Alerts arrive without context, and hosted AI assistants require sending security data to a third party.

## Why this project

To run the whole path, from agent to analyst, in one stack you can read end to end: reuse mature Wazuh detection content, store events in ClickHouse instead of an Elasticsearch-based indexer, and keep AI local and advisory.

## Capabilities

| Area | Implemented |
|---|---|
| Ingestion | Agent, Docker and Kubernetes collectors, Kubernetes audit webhook, Wazuh alert adapter |
| Detection | Wazuh 4.14 rule subset, native rules, Linux endpoint rule pack (draft-only), IOC and CVE matching, configuration checks |
| Investigation | Incidents, process tree, exposure and blast-radius views, hunting, timelines |
| AI (optional) | Alert triage and summaries; anomaly detection and UEBA in shadow mode |
| Mapping | MITRE ATT&CK and OWASP views |
| Workflow | Suppressions, alert tracking, Slack notifications, PDF and CSV reports, audit log |
| Response | Approved, signed, read-only triage commands (opt-in) |

**Not implemented:** CrowdStrike or other commercial EDR integrations, containment or active response, SSO/MFA, high availability.
Shadow-mode AI detection is unit-tested only and has not been evaluated on real data.

## Architecture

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

More detail: [docs/architecture](docs/architecture/README.md).

## Technology stack

Python (FastAPI) services and agent, Node.js API, plain JavaScript console, Kafka, ClickHouse, optional Ollama, Docker Compose, Kubernetes manifests.

## How it works

Agents enroll with a short-lived token and send events over TLS. The ingest service validates them and publishes to Kafka. The processor decodes and applies rules, the writer stores results in ClickHouse, and the API serves them to the console. See [data flow](docs/architecture/data-flow.md).

## Installation

Requirements: Docker with Compose, about 6 GB of memory for Docker, Bash and OpenSSL.

```bash
./scripts/up.sh          # creates .env with random secrets and dev certificates, then builds and starts
./scripts/load-demo.sh   # synthetic demo events
open http://127.0.0.1:8480
```

Sign in as `admin`, `analyst` or `viewer`; the generated passwords are in `.env`.

## Configuration

All settings are environment variables, documented in [.env.example](.env.example). AI is optional: set `OLLAMA_URL` and `OLLAMA_MODEL`, or `AI_ENABLED=false`.

## Local development

```bash
pip install pytest requests jsonschema fastapi httpx pyyaml cryptography
(cd backend/api && npm ci)
make test
```

## Docker deployment

`docker compose up -d --build`. Optional profiles: `ai`, `agent`, `legacy`, `collectors`, `signer`, `demo`, `feeds`. The `backend/Dockerfile*` and `frontend/Dockerfile.git` files are release-build examples that clone from your own git server; replace the `CHANGE-ME` URLs before using them.

## Kubernetes deployment

See [k8s/README.md](k8s/README.md). Replace registry, hostname and address placeholders first. Not validated on a live cluster.

## API

Ingest: `POST /v1/enroll`, `POST /v1/events`, `POST /v1/adapters/wazuh`, `POST /v1/k8s/audit/{cluster}`, plus `/healthz`, `/readyz`, `/metrics`. Console API routes are in `backend/api/src/routes/`. There is no OpenAPI specification for the console API yet.

## Security

See [security boundaries](docs/architecture/security-boundaries.md). Generated `.env` files and certificates are ignored by git.

## Testing

`make test` runs static checks, Python tests (one process per file) and Node tests. Live end-to-end checks are in `backend/tests/*e2e*.py` and need the running stack.

## Troubleshooting

- `./scripts/health.sh` and `docker compose ps` show unhealthy services.
- `docker compose logs -f ingest processor writer api`.
- AI problems: see the AI section of [docs/reference.md](docs/reference.md).

## Limitations

Single-node Kafka and ClickHouse; no TLS between internal services or on the console; no SSO or MFA; Wazuh ruleset is a subset with approximate frequency semantics; demo vulnerability and IOC fixtures; no load testing; Windows agent not verified on a real host.

## Roadmap

Planned, not implemented: evaluation of shadow-mode detection, SSO with MFA, TLS on internal hops, OpenAPI specification, multi-node deployment.

## Documentation

[Detailed operations reference](docs/reference.md) · [Architecture](docs/architecture/README.md) · [Audit](docs/AUDIT.md) · [Agent](docs/agent.md) · [Incident investigation](docs/incident-investigation.md) · [MITRE ATT&CK](docs/mitre-attack.md)

## Screenshots

No screenshots are included yet. Only captures of this code running with synthetic data belong here; see [docs/screenshots.md](docs/screenshots.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

No license has been chosen yet, so no permission to copy, modify or redistribute is granted. A license will be added once code ownership is confirmed. `backend/ruleset/wazuh-4.14/` contains Wazuh content under GPLv2 (its license file is included); any license chosen here must be compatible with redistributing it.
