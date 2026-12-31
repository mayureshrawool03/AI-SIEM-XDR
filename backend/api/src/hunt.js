'use strict';
// Threat Hunting helpers (pure functions, no I/O): time buckets, zero-filled histograms, the columns a result table shows, and the plain-language
// description of each field. Tested in backend/api/test/hunt.test.cjs.

// ---- time buckets: a chart should have at most ~100 bars, whatever the range, on round boundaries (a 15-minute range has 15 one-minute bars)
const BUCKETS = [60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400];
function bucketFor(seconds, target = 100) {
  for (const b of BUCKETS) if (seconds / b <= target) return b;
  return BUCKETS[BUCKETS.length - 1];
}
// The console shows times in IST (UTC+5:30). Buckets start on IST boundaries, so a 3-hour bar starts at 00:00, 03:00 ... and a 1-day bar is an IST day.
const DISPLAY_OFFSET_S = 19800;
const BUCKET_NAMES = { 60: '1 minute', 300: '5 minutes', 900: '15 minutes', 1800: '30 minutes', 3600: '1 hour', 10800: '3 hours', 21600: '6 hours', 43200: '12 hours', 86400: '1 day' };

const toMs = (s) => { const x = Date.parse(String(s).replace(' ', 'T') + (/Z$|[+-]\d\d:?\d\d$/.test(String(s)) ? '' : 'Z')); return Number.isFinite(x) ? x : null; };

// rows: [{t: epoch seconds of the bucket start, n}] from the database; returns one entry for EVERY bucket of [from, to], so a quiet hour is a visible empty bar
// instead of vanishing and squeezing the time axis. Capped so a bad range can never build a huge array.
function fillBuckets(rows, fromMs, toMs_, bucket, cap = 1500, offsetS = DISPLAY_OFFSET_S) {
  const by = new Map(rows.map((r) => [Number(r.t), Number(r.n)]));
  const step = bucket * 1000, off = offsetS * 1000; const start = Math.floor((fromMs + off) / step) * step - off, end = Math.floor((toMs_ + off) / step) * step - off;
  const out = []; for (let t = start; t <= end && out.length < cap; t += step) out.push({ t: new Date(t).toISOString(), n: by.get(t / 1000) || 0 });
  // a row that falls outside the generated window (clock skew, cap) is still counted, never dropped silently
  const seen = new Set(out.map((o) => Date.parse(o.t) / 1000)); for (const r of rows) if (!seen.has(Number(r.t))) out.push({ t: new Date(Number(r.t) * 1000).toISOString(), n: Number(r.n) });
  return out.sort((a, b) => (a.t < b.t ? -1 : 1));
}

// ---- what each field means, in words an L1 analyst can use (shown in the builder, the field list and the help panel)
const HELP = {
  events: {
    family: ['Event type', 'What kind of event this is: log, fim (file change), inventory.software, heartbeat ...', 'log'],
    asset_id: ['Asset ID', 'Internal ID of the host or container that produced the event.', 'ag-1a2b3c'],
    hostname: ['Host name', 'The machine the event came from.', 'web-01'],
    asset_kind: ['Asset kind', 'host, container or cluster.', 'host'],
    agent_id: ['Agent ID', 'The agent that sent the event.', 'ag-1a2b3c'],
    severity: ['Severity (0-15)', 'How serious the detection is. 0-6 low, 7-9 medium, 10-12 high, 13-15 critical. Events that matched no rule have 0.', '10'],
    rule_id: ['Rule ID', 'The detection rule that fired, e.g. wazuh-5760 (sshd: authentication failed). Empty on ordinary events that matched no rule.', 'wazuh-5760'],
    rule_description: ['Rule description', 'What the rule says happened.', 'sshd: authentication failed.'],
    rule_groups: ['Rule groups', 'Categories of the rule, e.g. authentication_failed, sshd, pci_dss_10.2.4.', 'authentication_failed'],
    mitre_ids: ['MITRE technique', 'ATT&CK technique IDs, e.g. T1110 (brute force).', 'T1110'],
    mitre_tactics: ['MITRE tactic', 'ATT&CK tactic, e.g. Credential Access.', 'Credential Access'],
    user: ['User', 'The account the event is about. Empty when the event has no user.', 'root'],
    src_ip: ['Source IP', 'Where the activity came from.', '203.0.113.7'],
    dst_ip: ['Destination IP', 'Where the activity was going.', '10.0.0.5'],
    process: ['Process', 'The program involved.', 'sshd'],
    location: ['Log location', 'The log file or channel the event was read from.', '/var/log/auth.log'],
    decoder: ['Decoder', 'The parser that understood the log line.', 'sshd'],
    collector: ['Collector', 'Which collector produced the event.', 'siem-agent-py'],
    message: ['Message', 'The log message text.', 'Failed password for root'],
    synthetic: ['Demo data', 'true for generated demo events, false for real ones.', 'false'],
  },
  alerts: {
    source: ['Detection source', 'What raised the alert: wazuh-ruleset, custom-rule, native, ioc, ai-detector ...', 'wazuh-ruleset'],
    rule_id: ['Rule ID', 'The rule that fired, e.g. wazuh-5760.', 'wazuh-5760'],
    level: ['Level (0-15)', 'How serious the alert is. 0-6 low, 7-9 medium, 10-12 high, 13-15 critical.', '10'],
    description: ['Description', 'What the rule says happened.', 'sshd: authentication failed.'],
    groups: ['Rule groups', 'Categories of the rule, e.g. authentication_failed, sshd.', 'authentication_failed'],
    compliance: ['Compliance tags', 'Standards the rule maps to, e.g. pci_dss_10.2.4.', 'pci_dss_10.2.4'],
    mitre_ids: ['MITRE technique', 'ATT&CK technique IDs, e.g. T1110.', 'T1110'],
    mitre_tactics: ['MITRE tactic', 'ATT&CK tactic.', 'Credential Access'],
    asset_id: ['Asset ID', 'Internal ID of the host or container.', 'ag-1a2b3c'],
    hostname: ['Host name', 'The machine the alert is about.', 'web-01'],
    agent_id: ['Agent ID', 'The agent that reported it.', 'ag-1a2b3c'],
    user: ['User', 'The account involved. Empty when there is none.', 'root'],
    src_ip: ['Source IP', 'Where the activity came from.', '203.0.113.7'],
    dst_ip: ['Destination IP', 'Where it was going.', '10.0.0.5'],
    process: ['Process', 'The program involved.', 'sshd'],
    location: ['Log location', 'The log file or channel.', '/var/log/auth.log'],
    full_log: ['Full log', 'The original log line.', 'Failed password'],
    synthetic: ['Demo data', 'true for generated demo alerts.', 'false'],
  },
};

// the same concept has a different name in each data source: say so instead of just "unknown field"
const ALIASES = {
  events: { level: 'severity', description: 'rule_description', groups: 'rule_groups', full_log: 'message', source: 'collector', compliance: 'rule_groups', ip: 'src_ip', host: 'hostname', username: 'user', account: 'user', rule: 'rule_id', ruleid: 'rule_id', sev: 'severity' },
  alerts: { severity: 'level', rule_description: 'description', rule_groups: 'groups', message: 'full_log', family: 'source', collector: 'source', decoder: 'location', ip: 'src_ip', host: 'hostname', username: 'user', account: 'user', rule: 'rule_id', ruleid: 'rule_id', sev: 'level' },
};

// ---- result columns. `context` columns are always selected so the analyst sees who/where/what; the page hides the ones that are empty in every row.
const CONTEXT = {
  events: ['ts', 'hostname', 'severity', 'rule_id', 'rule_description', 'user', 'src_ip', 'dst_ip', 'process', 'family', 'message'],
  alerts: ['ts', 'hostname', 'level', 'rule_id', 'description', 'user', 'src_ip', 'dst_ip', 'process', 'source'],
};
// columns that must stay visible because the query filters on them (a column the analyst asked about is never hidden, even if every row has it empty)
function selectColumns(ix, requested, matchedFields) {
  const all = new Set(ix.columns);
  const base = requested.length ? requested : CONTEXT[ix.key].filter((c) => all.has(c));
  return [...new Set(['ts', ...base, ...matchedFields.filter((f) => all.has(f))])];
}

module.exports = { DISPLAY_OFFSET_S, BUCKETS, BUCKET_NAMES, bucketFor, fillBuckets, toMs, HELP, ALIASES, CONTEXT, selectColumns };
