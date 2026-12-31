# Detection rules

Console page: **Server management > Rules & Decoders**. Three kinds of rule share one pipeline:

| Source | What it is | Reads | Alert `source` / `rule_id` |
|---|---|---|---|
| Built-in Wazuh | the vendored Wazuh 4.14 files in `backend/ruleset` (read-only) | raw log lines | `wazuh-ruleset` / `wazuh-<id>` |
| Managed Wazuh | Wazuh XML imported or written in the console | raw log lines | `wazuh-ruleset` / `wazuh-<id>` |
| Custom | JSON rules over stored, normalised events | any stored event family | `custom-rule` / `sx-usr-<id>` |

The platform's native `sx-*` detections (Windows, macOS, FIM, containers, Kubernetes) are code, are not listed on this page and cannot be edited. Quiet them with a suppression.

## How it works

* Rules are stored in `siem.detection_rules` (migration 026). Every change is a new row, which is also the change history. The API writes; the processor only reads.
* The processor reloads about once a minute and reports what it **really** runs (`siem.rule_engine_status`). The page shows *Running*, *Waiting for the processor*, *Not running: error* or *Cannot confirm* (no report for 3 minutes).
* Managed Wazuh rules are layered over the built-in ruleset in the same `WazuhEngine`. Custom rules are a stage of the same processor, after built-in detection and before suppressions. With no managed rule, built-in detection is unchanged.
* Validation and preview run the processor's own code (`services/processor/rules_cli.py`) in a short-lived subprocess of the `ai` service. **No model is involved.** The child has a time limit (`RULES_ENGINE_TIMEOUT_S`, default 45) and receives no secrets. If the `ai` service is down, nothing can be created, edited or enabled; listing, disabling, deleting and exporting still work, and live detection is unaffected.
* If the rule tables cannot be read, the processor keeps the rules it already has.

## Lifecycle and permissions

`draft` → **Enable** (explicit confirmation, validated again) → `enabled` → `disabled` → `deleted` (history kept).

* Saving, importing and AI drafts never activate anything.
* Editing an enabled rule creates a new version. The old version keeps running until you choose **Activate version N**.
* A change made on an out-of-date view is refused ("reload and try again"). This check is serialised within one API process; with several API replicas, two changes in the same instant are not strictly serialised (the newest row wins, and both stay in the history).
* **Switch off** a built-in rule needs a reason, and an acknowledgement when child rules would stop matching too. To quiet a rule for one host, user or address use a **suppression**. Suppressions also work for custom rules.
* View: any signed-in user. Create, import, edit, enable, disable, delete, validate, preview, export: **admin** or super admin. AI explain/review/why: analyst and above. AI drafts: admin.
* Audit: each change is in the rule's history and the audit log (`rules.*`). Rule text is not copied into the audit log.
* No rule runs a response action. A "recommendation" is text shown with the alert.

## Add and test a Wazuh rule

1. **New Wazuh rule** (or **Import…** an `.xml` file; or open a built-in rule and choose **Create an override**, which adds `overwrite="yes"`).
2. Native structure:
   ```xml
   <group name="local,sshd,">
     <rule id="100010" level="10">
       <if_sid>5716</if_sid>
       <srcip>203.0.113.0/24</srcip>
       <description>SSH failure from the test network</description>
       <mitre><id>T1110</id></mitre>
     </rule>
   </group>
   ```
3. **Validate**, then **Test on stored events** or open *Test on pasted log lines*. The preview lists matching and closest non-matching lines with every condition, and **which of today's alerts the draft would replace or silence** (a child rule takes over from its parent or sibling).
4. **Save as draft**, open it, **Enable**. *Partial* rules ask you to acknowledge the differences.
5. A parent (`if_sid`, `if_group`, `if_matched_*`) must already be active. Enable parents first.

### Compatibility

Each rule is **Supported**, **Partial** (runs, with the listed differences), **Unsupported** (can be kept as a draft, cannot be enabled) or **Invalid** (cannot be saved). Anything not in the table below is Unsupported.

| Supported | |
|---|---|
| rule attributes | `id`, `level` (0-16), `frequency`, `timeframe`, `noalert`, `maxsize`, `overwrite` |
| conditions | `match`, `regex`, `field name=`, `srcip`, `dstip`, `user`, `id`, `status`, `action`, `url`, `program_name`, `hostname`, `location`, `protocol`, `srcport`, `dstport`, `system_name`, `extra_data`, `decoded_as`, `category` |
| modifiers | `negate="yes"` (not on `decoded_as`/`category`), `type="pcre2|osregex|osmatch"` |
| relations | `if_sid`, `if_group`, `if_matched_sid`, `if_matched_group`, `same_source_ip`/`same_srcip`, `same_user`, `same_id`, `same_location` |
| other | `description`, `group`, `mitre`, `info` (kept, unused), `<var>` (top level or inside the group) |

**Partial:**
* correlation (`frequency` / `if_matched_*`): counts live in processor memory (lost on restart, not shared between replicas) and span all hosts unless a `same_*` condition narrows them. It fires when the current line has at least `max(frequency-1, 1)` earlier matches inside the window. No `timeframe` means 60 s;
* `ignore="…"` is not applied;
* `<options>` (`no_full_log`, `alert_by_email`, …) are not acted on;
* `pcre2` runs on Python `re`.

**Unsupported:** CDB `<list>`, `check_diff`, `if_fts`, `time`, `weekday`, `global_frequency`, `if_level`, `compiled_rule`, every `different_*` / `not_same_*`, other `same_*`, and any other tag or attribute. **Decoders cannot be imported.**

**Engine behaviour to know:** one Wazuh rule wins per log line. Managed rules are tried before built-in siblings (Wazuh itself orders by level). A level 0 managed child silences its parent for the lines it matches. A native Windows/macOS detection on a line takes precedence over any Wazuh rule. `WAZUH_RULES_ENABLED=false` switches off managed Wazuh rules too (custom rules keep running).

**Built-in rules:** of 509 vendored rules, 490 load and 19 do not (they are shown as *Not loaded*: those detections do not run). 42 loaded rules are *Partial*. This includes two whose `match type="pcre2"` the engine reads as a plain pattern; this release does not change built-in behaviour.

## Custom rules

Use **New custom rule** (guided form, with a JSON view).

```json
{
  "format": "kavach-custom-rule/1",
  "name": "Kubernetes secret read",
  "severity": 9,
  "families": ["k8s.audit"],
  "match": { "all": [ {"field": "data.resource", "op": "equals", "value": "secrets"},
                      {"field": "data.verb", "op": "in", "value": ["get", "list"]} ] },
  "exclude": [ [ {"field": "user", "op": "starts_with", "value": "system:serviceaccount:kube-system"} ] ],
  "threshold": {"count": 5, "window_s": 300, "group_by": ["user"]},
  "mitre": ["T1552.007"],
  "recommendation": "Confirm with the owner of the account."
}
```

* Required: `name`, `severity` (1-15; low 1-6, medium 7-9, high 10-12, critical 13-15), `families`, at least one condition. Optional: `description`, `match.any`, `exclude` (an event is ignored when all conditions of any one list hold), `threshold`, `mitre` (must be in the bundled map), `groups`, `recommendation`. Unknown keys are errors.
* `families`: `log`, `fim`, `inventory.software`, `inventory.process`, `container.runtime`, `container.config`, `container.image`, `k8s.inventory`, `k8s.rbac`, `k8s.audit`.
* Fields: `hostname`, `asset_id`, `asset_kind`, `user`, `src_ip`, `dst_ip`, `process`, `location`, `decoder`, `message`, `collector`, `rule_id`, `rule_groups`, `severity` (the last three describe a built-in or Wazuh detection already on the event), plus `data.<path>` keys stored for that family. The editor lists documented keys and those seen in recent events; an undocumented path is accepted with a warning.
* Operators: `equals`, `not_equals`, `contains`, `not_contains`, `starts_with`, `ends_with`, `in`, `regex`, `cidr`, `not_cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `not_exists`. Text comparisons ignore case (`regex` does not; use `(?i)`). On a list field a condition holds if any item matches; the `not_` forms require that none does. **A missing field makes every condition false, including `not_` ones.** Only `not_exists` is true.
* Threshold: sliding window by event time. After firing, the group starts again. An event missing a `group_by` field is not counted. State is in processor memory (lost on restart or new version, not shared between replicas, at most 10,000 groups per rule).
* Regular expressions with nested repetition, or that fail a short backtracking probe, are refused. This is a heuristic, not a proof of safety. A regular expression reads at most the first 4,000 characters of a value.
* `data` is cut at 8,000 characters for some families; a record cut mid-JSON has no `data.*` fields.
* Rules apply to events from the moment they load. There is **no retroactive alerting**.

## Preview

Runs the draft over the newest 3,000 applicable stored events in the chosen window, with empty correlation state. It reports matches, would-be alerts, samples with each condition, matches per host and group, and warnings: *broad* (>20 % of applicable events), *noisy* (>50 alerts a day, only with an hour or more of data), *expensive* (>300 µs per event), *no applicable events*, and for Wazuh *changes existing detection*. Stored lines have secrets redacted (and Wazuh preview reads the first 4,000 characters), so a pattern that depends on redacted text cannot match. Suppressions are not applied. A preview is not a guarantee of live volume.

## Why did this match?

Wazuh and custom alerts record the conditions, patterns and actual values (for correlation, the earlier event ids) in the alert's context. The alert panel shows them under **Why this rule matched**. Alerts raised before this release have no match detail.

## Import and export

* **Import…**: `.xml` (Wazuh) or `.json` (`kavach-custom-rules/1`, or one rule), up to 512 KB and 500 rules. *Check file* is a dry run with a verdict per rule. DTD/entity declarations, duplicate ids, a built-in id without `overwrite="yes"` and content that looks like a credential (private key, AWS key, JWT, bearer token, URL with password) are refused. Existing rules are skipped unless you choose to save a new version. Imports are drafts.
* **Export**: Wazuh XML or the custom JSON bundle: rule content only (no authors, history or settings). A single rule (including a built-in) can be exported from its panel. The secret check is pattern-based: review files before sharing them.

## AI help (optional; Ollama)

Settings of the `ai` service: `AI_ENABLED`, `OLLAMA_URL` (compose default `http://ollama:11434`; for Ollama on the Docker host `http://host.docker.internal:11434`), `OLLAMA_MODEL=qwen2.5:3b`, `AI_TIMEOUT_S`. Nothing is downloaded by the console: install the model on that server with `ollama pull qwen2.5:3b` (compose: `scripts/pull-model.sh`). The rule editor shows whether the server is reachable and the model installed.

* Explain / Review / Explain this match / Suggest a draft. Answers are labelled **AI-generated, advisory** and shown apart from engine facts. They are not saved.
* Input is limited to engine facts, the alert's recorded match, or your description plus up to 4 chosen events, with secrets redacted by the same gateway filter used elsewhere. That filter is pattern-based.
* Checks: statements must cite supplied evidence; unknown addresses/hosts/numbers, links, commands, claims of attack or compromise and severity advice are removed. ATT&CK ids are kept only if the rule or alert already carries them. OWASP suggestions are not offered.
* Drafts: fields come from a closed list; every value or match string must appear in your description or the sample events; **no severity or level and no ATT&CK mapping** are set, so a draft does not validate until you add them. A model can still choose a poor combination of real values: preview before enabling. Threshold numbers not found in your description are flagged.
* The checks are filters, not proof that an answer is correct.

## Limitations

* MITRE coverage drops switched-off built-ins but does **not** count managed or custom rules. OWASP mapping does not map custom rules.
* Correlation and threshold state is per processor and in memory. With several processors, a threshold grouped across assets may not add up.
* No decoder authoring, no CDB lists, no rule scheduling or retro-hunt, no hard delete.
* No per-rule alert rate limit: check the preview's noise estimate, and use disable or a suppression.

## Deploying

1. Apply `db/clickhouse/migrations/026_detection_rules.sql` (compose: the `migrate` service does it). On an external ClickHouse also run `db/clickhouse/grants/detection_rules.grant.sql`.
2. Rebuild and redeploy **processor, writer, ai, api and ui**. `Dockerfile.ai` now also copies `services/processor` and `ruleset`; the rule engine needs both.
3. The API and AI service need the same `AI_SERVICE_TOKEN` and the API must reach `AI_GATEWAY_URL`, even with `AI_ENABLED=false`.

Rollback: export your rules, then run `db/clickhouse/rollback/026_detection_rules.down.sql`.

## Tests

```
python3 -m pytest -q backend/tests/test_detection_rules.py     # needs jsonschema, requests, fastapi, httpx
cd backend/api && node --test test/rules.test.cjs
cd frontend && node --test test/rules.test.cjs
```
