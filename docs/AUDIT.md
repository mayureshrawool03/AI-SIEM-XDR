# Audit: AI-SIEM-XDR

## Current implementation
Python services, Node API and console over Kafka and ClickHouse, with a cross-platform agent.

## Strengths
- Large automated test suite
- Clear service separation and dead-letter handling
- Least-privilege database grants and audit log
- AI output is advisory and evidence-checked

## Technical weaknesses
- A combined pytest run stalls; tests are run one file at a time (cause not diagnosed)
- Some tests depended on the current date (fixed for exposure views)
- Release Dockerfiles duplicate the Compose ones
- Very large single console script (`frontend/public/app.js`)

## Missing features
- SSO and MFA
- High availability
- Containment actions
- OpenAPI specification

## Security concerns
- No TLS between internal services or on the console
- Source history (not included here) contains internal hostnames

## Recommended improvements
- Diagnose the combined-run stall
- Add TLS on internal hops
- Evaluate shadow detection on labelled data
- Split the console script
