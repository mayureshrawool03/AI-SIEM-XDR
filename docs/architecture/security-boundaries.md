# Security boundaries

- **Agents to ingest:** TLS, per-agent identity; input is untrusted and schema-validated.
- **Ports:** Compose binds to 127.0.0.1 by default.
- **AI:** model output is advisory, evidence-checked and never acts on a system.
- **Response:** signed commands, read-only collectors, disabled by default.
- **Not covered:** TLS between internal services and on the console.
