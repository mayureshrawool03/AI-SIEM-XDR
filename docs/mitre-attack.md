# MITRE ATT&CK

Console: **Threat intelligence > MITRE ATT&CK**. Read-only, role `read`.

| Tab | Shows |
|---|---|
| Overview | The earlier page, unchanged in substance: tactic trend and share, busiest hosts, matrix and technique table. **Alerts only.** |
| Techniques | Observed techniques and sub-techniques from alerts, incidents, UEBA anomalies and response actions; severity, mapping, confidence, hosts. Open one for every record with the reason it is mapped, links, and the detections that name it |
| Coverage | Every technique in the bundled map with one of six states (below) |
| Unmapped | Alerts, anomalies and response actions that name no technique, with why |

The Techniques, Coverage and Unmapped tabs use 24 hours, 7 days or 30 days.

## Framework version
The shipped `backend/ruleset/mitre_map.json` (700 techniques and sub-techniques) records **no ATT&CK version**, so the page says so. To get a recorded version, rebuild the map from a MITRE release:

```bash
# download enterprise-attack-<version>.json from MITRE's attack-stix-data repository (folder enterprise-attack) first
python3 scripts/build-mitre-map.py /path/enterprise-attack-<version>.json            # shows what would change
python3 scripts/build-mitre-map.py /path/enterprise-attack-<version>.json --write
```
The script downloads nothing. It reads the version **from the bundle**, leaves out revoked and deprecated entries, refuses a bundle without a single Enterprise version or with under 500 techniques, and refuses to write if a platform or UEBA detection names a technique the release no longer has. It writes `mitre_map.json` and `mitre_map.meta.json`; the version is shown only while the checksum in the second matches the first. Then rebuild the **python and api** images (the processor and AI service use the same map). Technique names and tactics can change between releases. Tested with a made-up bundle only, **not with a real MITRE release**.

Without a recorded version you may state one with `ATTACK_VERSION` (for example `v17.1`) on the API service; the page says it was stated. It is never inferred.

## Mapping
| Source | Mapping | Confidence |
|---|---|---|
| Alert from a platform rule (`sx-…`) | direct | high |
| Alert from a Wazuh rule (its own metadata) | direct | medium |
| Alert from an AI or statistical detector | inferred | low |
| Incident with a member alert naming the technique | inferred | medium |
| UEBA anomaly | inferred | low |
| Response action linked to such an alert or incident | inferred | low |

"Direct" means the record carries the classification, not that an attack happened or succeeded. Response actions are shown as **response activity** and never make a technique "observed". False positives and dismissed incidents do not count. A record with no technique stays **unmapped**; nothing is guessed. Severity is the alert level band (or the incident's or anomaly's severity).

## Coverage states
| State | Meaning |
|---|---|
| Observed | A stored record in range is mapped to it |
| Detection in place, nothing observed | A detection exists and its specific kind of telemetry arrives. **Not** proof the technique did not happen |
| Detection exists, log source unconfirmed | A Wazuh rule needs a particular log source; only general logs are confirmed |
| Telemetry not received | A detection exists, its telemetry did not arrive |
| Coverage unknown | The telemetry check failed |
| No detection | Nothing here detects it. It can occur silently |

Limits: telemetry "received" means from at least one host (use the host filter); a detection covers only some procedures of a technique; the API judges the Wazuh rules from its own `WAZUH_RULES_ENABLED` and `AI_ONLY_ACKNOWLEDGED` (see below); rules below `ALERT_MIN_LEVEL` and `noalert` rules are not counted (set `ALERT_MIN_LEVEL` on the API too if you change it from 3); each source reads at most 5,000 record groups.

## Wazuh rules switched off
Give the **API** the same `WAZUH_RULES_ENABLED` and `AI_ONLY_ACKNOWLEDGED` as the processor; it reads them the same way (off needs both). Off: Wazuh rules are not counted as detections, and OWASP categories that only they can detect read *Not monitored*. Older alerts stay visible. Not given: they are counted as running and both pages say this is **not confirmed**. It reflects the API's settings, not a report from the processor.

Docker Compose passes both. Kubernetes: add to the `env` list of the API deployment, then apply:
```yaml
        - name: WAZUH_RULES_ENABLED
          valueFrom: { configMapKeyRef: { name: siem-config, key: WAZUH_RULES_ENABLED } }
        - name: AI_ONLY_ACKNOWLEDGED
          valueFrom: { configMapKeyRef: { name: siem-config, key: AI_ONLY_ACKNOWLEDGED } }
```

## Maintaining
Platform and UEBA detections are listed in `backend/api/src/attack/detections.json`, because the API image does not contain the detection code. When you add or change a technique in `services/processor/native.py` or `services/ai/ueba.py`, update that file; `backend/api/test/revamp.test.cjs` fails if they differ. Wazuh rules are read from the ruleset at run time. A new kind of telemetry needs a presence check in `attack/collect.js` or `owasp/collect.js`.
