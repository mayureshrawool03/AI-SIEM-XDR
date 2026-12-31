'use strict';
// Slack notifications for findings: ONE record per (finding, affected host). README "Slack notifications for findings".
// The rule that everything here follows: a host's record is built from rows that belong to THAT host only (every query groups by asset_id). The finding's own summary, evidence and
// counts cover all its hosts, so they are never copied. Another host appears only as a name with the stored relationship that links it. A value that is not stored stays empty:
// the message then says "Unknown" or "Not available".
const net = require('net');
const ch = require('../ch');
const M = require('../recommend/model');
const { blastRadius } = require('../recommend/blast');
const collect = require('../recommend/collect');
const ipowner = require('./ipowner');
const { clip, plural, bandOf, worst, rankSev, iso, baseUser, bag } = M;

const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const BATCH = 500;                       // keys per query: they travel in the query's address
const KEEP = 500;                        // values remembered per host for "did something materially new appear"
/** "1 file change event", "2 file change events": the label of a count, matching its number */
const label = (n, one, many) => (Number(n) === 1 ? one : many);
/** a CVSS score, or null: 0 is what is stored when the feed gave none, so it is never shown as a score */
const cvss = (v) => (Number(v) > 0 ? Number(v).toFixed(1) : null);
const NOT_STORED = 'No baseline: this rule does not compare with one.';

const chunks = (list, n = BATCH) => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(i * n, (i + 1) * n));
async function inBatches(values, run) { const out = []; for (const part of chunks(values)) out.push(...await run(part)); return out; }
const uniq = (list) => [...new Set((list || []).filter((v) => v !== '' && v !== null && v !== undefined).map(String))].sort();
const at = (s) => (iso(s) ? String(s).replace('T', ' ').replace('Z', '') : '');     // stored UTC time, or '' when none
const parse = (s) => { try { const v = JSON.parse(s || '{}'); return v && typeof v === 'object' ? v : {}; } catch { return {}; } };

// ------------------------------------------------------------------ network fields: only what a record of this host actually carries
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre', 'esp'];          // web-server decoders put the HTTP method in "protocol": that is not a network protocol
const cleanIp = (v) => { const s = String(v || '').trim(); return net.isIP(s) ? s : ''; };
const cleanPort = (v) => { const n = Number(v); return Number.isInteger(n) && n > 0 && n < 65536 ? String(n) : ''; };
const cleanProto = (v) => { const s = String(v || '').trim().toLowerCase(); return PROTOCOLS.includes(s) ? s : ''; };
/** tuples [dst_ip, port, protocol], each taken from one record, so a port is never paired with another record's address */
const endpoints = (tuples) => {
  const seen = new Map();
  for (const t of tuples || []) {
    const e = { ip: cleanIp(t[0]), port: cleanPort(t[1]), protocol: cleanProto(t[2]) };
    if (e.ip || e.port || e.protocol) seen.set(`${e.ip}|${e.port}|${e.protocol}`, e);
  }
  return [...seen.values()].sort((a, b) => `${a.ip}|${a.port}`.localeCompare(`${b.ip}|${b.port}`));
};
const INTERNAL = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd][0-9a-f]{2}:)/i;
const internalIps = (ips) => uniq(ips).filter((ip) => INTERNAL.test(ip) && !ip.startsWith('172.17.'));

// ------------------------------------------------------------------ firewall outcome: only from an action word a record of this host carries
const BLOCKED = /^(drop|dropped|deny|denied|block|blocked|reject|rejected|blackhole|discard|discarded)$/i;
const ALLOWED = /^(accept|accepted|allow|allowed|permit|permitted)$/i;
const FW_NEEDS = 'A firewall, IDS or flow-log source whose events carry the action (drop/deny or accept/allow) together with the addresses and ports, collected for this host.';
/** actions: the action words stored on this host's records -> {state: blocked|allowed|mixed|unknown, text, needs} */
function firewallOutcome(actions, hasAddress) {
  const words = uniq(actions); const b = words.filter((w) => BLOCKED.test(w)); const a = words.filter((w) => ALLOWED.test(w));
  if (b.length && a.length) return { state: 'mixed', text: `Records of this host state both a block (${b.join(', ')}) and an allow (${a.join(', ')}).`, needs: '' };
  if (b.length) return { state: 'blocked', text: `Records of this host state the traffic was blocked (action: ${b.join(', ')}). That does not say what else happened.`, needs: '' };
  if (a.length) return { state: 'allowed', text: `Records of this host state the traffic was allowed (action: ${a.join(', ')}). An allow shows it passed the firewall, not what followed.`, needs: '' };
  return { state: 'unknown', text: hasAddress ? 'No record of this host states a firewall action.' : 'No record of this host states a firewall action, and none names a network address to match one against.', needs: FW_NEEDS };
}

// ------------------------------------------------------------------ advice per category. Advisory text only: nothing is ever carried out.
const ADVICE = {
  incident: [['Open the incident and read the member alerts on this host in time order.', 'Check sign-ins, new processes, new accounts and changed files on this host around those times.'],
    ['If the activity is not expected, preserve evidence, then consider containing this host or account through your approved process.']],
  authentication: [['Look for a successful sign-in by the same account or from the same source around these times.', 'Ask the account or service owner whether the attempts are theirs (a stored old password is a common cause).'],
    ['Consider limiting remote sign-in to trusted networks and requiring multi-factor authentication or keys.', 'If an unexplained sign-in succeeded, consider resetting the credential through your identity process.']],
  detection: [['Open the newest alerts and read the source events: account, process, command and time.', 'Decide whether this is expected (deployment, scanner, administrator work) and record expected cases as false positive.'],
    ['For unexplained activity, preserve evidence and consider containing this host or account through your approved process.']],
  threat_intel: [['Open the matching events: which process and user produced them, and in which direction the traffic went.', 'Check the indicator with a second source and note when the feed entry was last updated.'],
    ['If it is confirmed malicious, consider blocking it at the perimeter. If it is a false positive, add it to the allow list with the reason.']],
  vulnerability: [['Confirm the installed version on this host and whether the affected software is running and reachable.'],
    ['Update to the fixed version listed for this host after testing, then restart services that load it.', 'Where an update must wait, consider restricting network access to the affected service and record the accepted risk.']],
  exposure: [['Confirm with the service owner which clients need this port, and check the host and network firewall rules.'],
    ['Consider restricting the port to the clients that need it, or closing it. If the exposure is intended, approve it in Network Ports with a reason.']],
  configuration: [['Review each listed resource on this host and which workload owns it.'],
    ['Consider changing the setting in the deployment source (manifest, chart or compose file) after testing.']],
  integrity: [['Compare the changes with approved change tickets and package updates at the same time.', 'Check for new accounts, keys, scheduled tasks and services.'],
    ['For unexplained changes, preserve a copy and consider restoring the known-good version.']],
  agent_health: [['Confirm whether the host is expected to be on, then check the agent service, its log and the network path to the ingest endpoint.'],
    ['Consider restoring collection (or revoking the agent of a decommissioned host).']],
  response: [['Read the request, its reason and the evidence behind it.'], ['A second authorised person can approve or reject it. The platform does not carry it out.']],
  behavior: [['Read the baseline and observed values on the UEBA page, and ask the account or host owner whether the change is expected.'],
    ['Record the verdict on the finding. Contain nothing on the strength of an anomaly alone.']],
};
const HYPOTHESIS = {
  incident: 'These related alerts may be stages of one attack. They may also have a legitimate explanation.',
  authentication: 'Someone may be guessing or reusing a credential. A stored old password or a user mistake can look the same.',
  detection: 'The matched behaviour may be malicious. It may also be expected administration or automation.',
  threat_intel: 'This host may have contacted or received data tied to a listed indicator. Feeds also contain stale and shared entries.',
  vulnerability: 'If an attacker can reach the affected software, they may be able to use this flaw. Reachability and use are not tested.',
  exposure: 'Others on the network may be able to reach this service. Firewall rules are not known.',
  configuration: 'If a workload on this host were compromised, this setting could make the impact larger.',
  integrity: 'The changes may be unauthorised. Package updates and approved changes look the same.',
  agent_health: 'The host may be off, disconnected or removed. Tampering is possible but nothing here shows it.',
  response: 'The concern behind the request may still be open.',
  behavior: 'The account or host may be misused. Normal change is a common cause of such anomalies.',
};

// ------------------------------------------------------------------ one source of host rows per category
/** blank per-host data; a source fills what its rows carry */
const blank = (assetId) => ({
  asset_id: assetId, severity: '', indicator: '', title: '', confidence: '', confidence_basis: '', observed: [], baseline: '', count: null, first_ts: '', last_ts: '', time_basis: 'range', evidence: [], why: '',
  endpoints: [], sources: [], users: [], processes: [], mitre: [], items: [], linked: [], limits: [], investigate: [], mitigate: [], success: '',
});
/** adds what a group of alert-like rows says about one host */
function fromAlerts(h, g) {
  h.users = uniq([...h.users, ...(g.users || []).map(baseUser)]); h.sources = uniq([...h.sources, ...(g.srcs || []).map(cleanIp)]); h.processes = uniq([...h.processes, ...(g.processes || [])]);
  h.mitre = uniq([...h.mitre, ...(g.mitre || [])]); h.endpoints = endpoints([...h.endpoints.map((e) => [e.ip, e.port, e.protocol]), ...(g.endpoints || [])]);
  h.first_ts = at(g.first_at); h.last_ts = at(g.last_at);
  h.rules = uniq([...(h.rules || []), ...(g.rules || [])]); h.actions = uniq([...(h.actions || []), ...(g.actions || [])]);
  if (g.n !== undefined) h.scope = { records: Number(g.n), distinct_events: g.event_n === undefined ? null : Number(g.event_n), no_event_records: g.no_event_n === undefined ? null : Number(g.no_event_n), rule_counts: ruleCounts(g.rule_counts) };
}
/** sumMap comes back as [[rules],[counts]] (or an object, depending on the server's JSON setting): -> [{rule, n}] most records first */
function ruleCounts(v) {
  let pairs = [];
  if (Array.isArray(v) && Array.isArray(v[0]) && Array.isArray(v[1])) pairs = v[0].map((k, i) => [String(k), Number(v[1][i])]);
  else if (v && typeof v === 'object' && !Array.isArray(v)) pairs = Object.entries(v).map(([k, n]) => [k, Number(n)]);
  return pairs.filter(([k, n]) => k && n > 0).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([rule, n]) => ({ rule: clip(rule, 40), n }));
}
/** distinct source-event references, records that name none, and the number of records per rule (sumMap over one-element arrays: a tuple of [rules], [counts]) */
const SCOPE_AGG = (x) => `length(groupUniqArrayArray(5000)(${x}.event_ids)) AS event_n, countIf(empty(${x}.event_ids)) AS no_event_n, sumMap([${x}.rule_id], [toUInt64(1)]) AS rule_counts`;
const ALERT_AGG = `count() AS n, max(a.level) AS max_level, toString(min(a.ts)) AS first_at, toString(max(a.ts)) AS last_at, groupUniqArray(200)(a.user) AS users, groupUniqArray(200)(a.src_ip) AS srcs,
  groupUniqArray(50)(a.process) AS processes, groupUniqArrayArray(50)(a.mitre_ids) AS mitre, groupUniqArray(200)((a.dst_ip, JSONExtractString(a.context, 'fields', 'dstport'), JSONExtractString(a.context, 'fields', 'protocol'))) AS endpoints,
  groupUniqArray(50)(a.rule_id) AS rules, groupUniqArray(20)(JSONExtractString(a.context, 'fields', 'action')) AS actions, ${SCOPE_AGG('a')}`;
const alertLine = (a) => ({ ts: at(a.ts), text: `${clip(a.description, 150)} [rule ${clip(a.rule_id, 40)}, level ${a.level}]${a.src_ip ? ' source ' + clip(a.src_ip, 45) : ''}${a.user ? ' user ' + clip(a.user, 40) : ''}${a.process ? ' process ' + clip(a.process, 40) : ''}` });

/** several records that say the same thing are one line with a count, so a repeat is not shown as separate evidence: [{ts, text}] (newest first) -> same shape */
function collapse(lines) {
  const by = new Map();
  for (const l of lines) {
    const key = l.text; const g = by.get(key);
    if (g) { g.n += 1; g.first = l.ts || g.first; } else by.set(key, { ts: l.ts, first: l.ts, text: l.text, n: 1 });
  }
  return [...by.values()].map((g) => ({ ts: g.ts, text: g.n > 1 ? `${g.text} — ${g.n} identical records in the latest ${lines.length}${g.first && g.first !== g.ts ? ', earliest ' + g.first : ''}` : g.text }));
}

/** untriaged alerts outside open incidents (the same filter the findings were made with), grouped by `key` and host */
async function alertGroups(keys, env, { key, extra, keyFilter }) {
  const base = `FROM (SELECT * FROM siem.alerts FINAL WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND alert_id NOT IN {covered:Array(String)}) AS a
    LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON s.alert_id = a.alert_id WHERE s.st NOT IN ('false_positive', 'resolved') AND ${extra} AND ${keyFilter}`;
  const groups = await inBatches(keys, (part) => q(`SELECT ${key} AS k, a.asset_id AS asset_id, ${ALERT_AGG}, argMax(a.description, a.level) AS top_description ${base} GROUP BY k, a.asset_id`, { ...env.p, covered: env.covered, keys: part }));
  const samples = await inBatches(keys, (part) => q(`SELECT ${key} AS k, a.asset_id AS asset_id, toString(a.ts) AS ts, a.rule_id AS rule_id, a.level AS level, a.description AS description, a.src_ip AS src_ip, a.user AS user, a.process AS process
    ${base} ORDER BY a.ts DESC LIMIT 5 BY ${key}, a.asset_id`, { ...env.p, covered: env.covered, keys: part }));
  for (const g of groups) g.samples = samples.filter((x) => x.k === g.k && x.asset_id === g.asset_id);
  return groups;
}

const SOURCES = {
  async incident(recs, env) {
    const ids = recs.map((r) => r.links.incident_id);
    const members = '(SELECT * FROM siem.incident_members FINAL WHERE incident_id IN {keys:Array(String)})';
    const rows = await inBatches(ids, (part) => q(`SELECT m.incident_id AS k, m.asset_id AS asset_id, any(m.hostname) AS hostname, count() AS n, max(m.level) AS max_level, toString(min(m.ts)) AS first_at, toString(max(m.ts)) AS last_at,
        groupUniqArray(200)(m.user) AS users, groupUniqArray(200)(m.src_ip) AS srcs, groupUniqArray(50)(m.process) AS processes, groupUniqArrayArray(50)(m.mitre_ids) AS mitre, groupUniqArray(50)(m.rule_id) AS rules, groupUniqArray(20)(JSONExtractString(a.context, 'fields', 'action')) AS actions, ${SCOPE_AGG('m')},
        groupUniqArray(200)((m.dst_ip, JSONExtractString(a.context, 'fields', 'dstport'), JSONExtractString(a.context, 'fields', 'protocol'))) AS endpoints
      FROM ${members} AS m LEFT JOIN (SELECT alert_id, any(context) AS context FROM siem.alerts WHERE alert_id IN (SELECT alert_id FROM ${members}) GROUP BY alert_id) AS a ON a.alert_id = m.alert_id
      GROUP BY m.incident_id, m.asset_id`, { keys: part }));
    const samples = await inBatches(ids, (part) => q(`SELECT incident_id AS k, asset_id, toString(ts) AS ts, rule_id, level, description, src_ip, user, process FROM ${members} ORDER BY ts DESC LIMIT 5 BY incident_id, asset_id`, { keys: part }));
    return recs.flatMap((rec) => {
      const mine = rows.filter((r) => r.k === rec.links.incident_id && r.asset_id);
      return mine.map((r) => {
        const h = blank(r.asset_id); h.rec = rec; h.hostname = r.hostname; fromAlerts(h, r);
        h.severity = rec.severity; h.indicator = `the correlation engine rates incident ${rec.links.incident_id} ${rec.severity}; highest alert level on this host: ${r.max_level}`;
        h.title = `Incident ${rec.links.incident_id}: ${plural(r.n, 'related alert')} on this host`;
        h.confidence = rec.confidence; h.confidence_basis = "The correlation engine's confidence that the incident's alerts belong together. It is not a probability of compromise.";
        h.observed = [`${plural(r.n, 'alert record')} of this incident on this host; rules: ${uniq(r.rules).slice(0, 8).join(', ')}.`];
        h.count = { n: Number(r.n), unit: label(r.n, 'alert record of this incident on this host', 'alert records of this incident on this host') };
        h.evidence = collapse(samples.filter((x) => x.k === r.k && x.asset_id === r.asset_id).map(alertLine));
        h.why = 'The correlation engine grouped these alerts with others into one open incident.';
        h.items = uniq(r.rules).map((x) => 'rule ' + x);
        h.linked = mine.filter((o) => o.asset_id !== r.asset_id).map((o) => ({ id: o.asset_id, why: 'has its own alerts in the same incident' }));
        return h;
      });
    });
  },
  async authentication(recs, env) {
    const groups = await alertGroups(recs.map((r) => r.key), env, { key: 'a.asset_id', extra: "has(a.mitre_tactics, 'credential-access')", keyFilter: 'a.asset_id IN {keys:Array(String)}' });
    return pair(recs, groups, (rec, g, h) => {
      h.severity = worst([bandOf(Number(g.max_level)), Number(g.n) >= 20 ? 'medium' : 'low']); h.indicator = `highest alert level on this host is ${g.max_level}`;
      h.title = 'Repeated credential-access alerts'; h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
      h.observed = [`${plural(g.n, 'alert record')} mapped to the ATT&CK credential access tactic; rules: ${uniq(g.rules).slice(0, 6).join(', ')}.`];
      h.why = 'Listed when a host has at least 5 untriaged credential-access alerts, or one of level 10 or higher.'; h.items = uniq(g.rules).map((x) => 'rule ' + x);
    });
  },
  async detection(recs, env) {
    const groups = await alertGroups(recs.map((r) => r.key), env, { key: 'a.rule_id', extra: "a.level >= 10 AND NOT has(a.mitre_tactics, 'credential-access')", keyFilter: 'a.rule_id IN {keys:Array(String)}' });
    return pair(recs, groups, (rec, g, h) => {
      h.severity = bandOf(Number(g.max_level)); h.indicator = `highest level of rule ${rec.key} on this host is ${g.max_level}`;
      h.title = clip(g.top_description || 'Rule ' + rec.key, 150); h.confidence = Number(g.n) >= 3 ? 'medium' : 'low';
      h.confidence_basis = Number(g.n) >= 3 ? 'The rule fired several times on this host. A rule match shows a pattern, not that it was malicious.' : 'The rule fired only once or twice on this host.';
      h.observed = [`Rule ${rec.key} raised ${plural(g.n, 'alert record')} on this host.`];
      h.why = `Detection rule ${rec.key} (level ${g.max_level}) matched. Its alerts here are not triaged as resolved or false positive and are not in an open incident. The rule's own trigger threshold is not stored on the alert.`;
      h.items = ['rule ' + rec.key];
    });
  },
  async threat_intel(recs, env) {
    const keys = recs.map((r) => r.key);
    const where = "ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND concat(ioc_type, '|', ioc_value) IN {keys:Array(String)}";
    const rows = await inBatches(keys, (part) => q(`SELECT concat(ioc_type, '|', ioc_value) AS k, asset_id, any(hostname) AS hostname, count() AS n, max(severity) AS max_level, max(confidence) AS top_confidence, groupUniqArray(5)(feed) AS feeds,
        groupUniqArray(4)(field) AS fields, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.ioc_matches WHERE ${where} GROUP BY k, asset_id`, { ...env.p, keys: part }));
    // the events behind the matches, read per host: addresses, port and protocol come from these records only
    const ev = await inBatches(keys, (part) => q(`SELECT m.k AS k, m.asset_id AS asset_id, toString(e.ts) AS ts, e.event_id AS event_id, e.user AS user, e.src_ip AS src_ip, e.dst_ip AS dst_ip, e.process AS process,
        JSONExtractString(e.data, 'decoded', 'dstport') AS port, JSONExtractString(e.data, 'decoded', 'protocol') AS protocol
      FROM (SELECT concat(ioc_type, '|', ioc_value) AS k, asset_id, event_id FROM siem.ioc_matches WHERE ${where} ORDER BY ts DESC LIMIT 20 BY ioc_type, ioc_value, asset_id) AS m
      INNER JOIN (SELECT * FROM siem.events WHERE ts >= {a:DateTime64(3)} - INTERVAL 1 DAY AND ts <= {b:DateTime64(3)} + INTERVAL 1 DAY AND event_id IN (SELECT event_id FROM siem.ioc_matches WHERE ${where})) AS e
      ON e.event_id = m.event_id AND e.asset_id = m.asset_id`, { ...env.p, keys: part }));
    return pair(recs, rows, (rec, g, h) => {
      const [type] = rec.key.split('|'); const value = rec.key.slice(type.length + 1); const mine = ev.filter((x) => x.k === g.k && x.asset_id === g.asset_id);
      h.users = uniq(mine.map((x) => baseUser(x.user))); h.sources = uniq(mine.map((x) => cleanIp(x.src_ip))); h.processes = uniq(mine.map((x) => x.process)); h.endpoints = endpoints(mine.map((x) => [x.dst_ip, x.port, x.protocol]));
      h.first_ts = at(g.first_at); h.last_ts = at(g.last_at);
      h.severity = bandOf(Number(g.max_level)); h.indicator = `${type} indicator ${clip(value, 70)}, feed confidence ${g.top_confidence} of 100`;
      h.title = `Threat-feed ${type} indicator seen: ${clip(value, 80)}`; const c = Number(g.top_confidence);
      h.confidence = c >= 80 ? 'high' : c >= 50 ? 'medium' : 'low'; h.confidence_basis = `The feed gives this indicator ${c} of 100. That rates the feed entry, not harm to this host.`;
      h.observed = [`The ${type} value ${clip(value, 80)} appeared ${plural(g.n, 'time')} in this host's telemetry (field: ${uniq(g.fields).join(', ') || 'not recorded'}); feed: ${uniq(g.feeds).map((x) => clip(x, 50)).join(', ')}.`];
      h.count = { n: Number(g.n), unit: label(g.n, 'indicator match on this host', 'indicator matches on this host') };
      h.evidence = mine.sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, 5).map((x) => ({ ts: at(x.ts), text: `event ${clip(x.event_id, 40)}${x.src_ip ? ' source ' + clip(x.src_ip, 45) : ''}${x.dst_ip ? ' destination ' + clip(x.dst_ip, 45) : ''}${x.process ? ' process ' + clip(x.process, 40) : ''}` }));
      h.why = 'A value in this host\'s telemetry matched a loaded threat feed.'; h.items = [`indicator ${type} ${value}`];
      h.matched = { type, value };
      if (!mine.length) h.limits.push('The source events of these matches are no longer stored.');
    }, (rec, g, h) => { h.linked = rows.filter((o) => o.k === g.k && o.asset_id !== g.asset_id).map((o) => ({ id: o.asset_id, why: 'the same indicator was also seen there (this does not show one attack)' })); });
  },
  async vulnerability(recs) {
    const { VULN_CTE } = require('../routes/intel');
    const rows = await inBatches(recs.map((r) => r.key), (part) => q(`${VULN_CTE} SELECT concat(scope, '|', package) AS k, asset_id, any(hostname) AS host_name, count() AS n, uniqExact(cve_id) AS cve_count, groupUniqArray(500)(cve_id) AS all_cves,
        arraySlice(arrayReverseSort(groupArray((cvss, cve_id, installed, fixed_version, severity, exploit_known))), 1, 5) AS top, max(cvss) AS max_cvss, argMax(severity, indexOf(['low','medium','high','critical'], severity)) AS worst_severity,
        countIf(exploit_known = 1) AS exploited, groupUniqArray(6)(installed) AS versions, groupUniqArray(6)(fixed_version) AS fixes,
        countIf(startsWith(cve_id, 'UBUNTU-') OR startsWith(cve_id, 'DEBIAN-') OR startsWith(cve_id, 'ALPINE-') OR startsWith(cve_id, 'RHSA-') OR startsWith(cve_id, 'DLA-') OR startsWith(cve_id, 'DSA-')) AS distro,
        toString(min(first_seen)) AS first_at, toString(max(last_seen)) AS last_at
      FROM f WHERE status IN ('open', 'in_progress', 'acknowledged') AND (severity IN ('critical', 'high') OR exploit_known = 1) AND concat(scope, '|', package) IN {keys:Array(String)} GROUP BY k, asset_id`, { keys: part }));
    return pair(recs, rows, (rec, g, h) => {
      const pkg = rec.key.slice(rec.key.indexOf('|') + 1); const exploited = Number(g.exploited) > 0;
      h.hostname = g.host_name; h.time_basis = 'current'; h.first_ts = at(g.first_at); h.last_ts = at(g.last_at);
      const sev = exploited && g.worst_severity === 'high' ? 'critical' : g.worst_severity; h.severity = M.SEVERITIES.includes(sev) ? sev : 'medium';
      h.indicator = `worst open finding on this host is ${g.worst_severity}, ${cvss(g.max_cvss) ? 'CVSS up to ' + cvss(g.max_cvss) : 'no CVSS score recorded'}${exploited ? ', marked known exploited by the feed' : ''}`;
      h.title = `${clip(pkg, 80)}: ${plural(g.cve_count, 'open vulnerability', 'open vulnerabilities')} on this host`;
      h.confidence = Number(g.distro) === Number(g.n) ? 'high' : 'medium'; h.confidence_basis = h.confidence === 'high' ? "The installed version matches the operating system vendor's advisories." : 'A version match against the vulnerability feed; confirm before acting.';
      h.observed = [`The latest scan lists ${clip(pkg, 80)} ${uniq(g.versions).slice(0, 4).map((x) => clip(x, 40)).join(', ')} with ${plural(g.cve_count, 'open CVE')} (critical, high or known exploited).`];
      h.count = { n: Number(g.n), unit: label(g.n, 'open vulnerability finding on this host', 'open vulnerability findings on this host') };
      h.evidence = (g.top || []).map((t) => ({ ts: '', text: `${clip(t[1], 40)} ${t[4]}, ${cvss(t[0]) ? 'CVSS ' + cvss(t[0]) : 'CVSS score not recorded'}: installed ${clip(t[2], 40)}, fixed in ${t[3] ? clip(t[3], 40) : 'not listed'}${Number(t[5]) ? ' (known exploited)' : ''}` }));
      h.why = 'The installed version on this host matches open entries of the loaded vulnerability feed.'; h.items = uniq(g.all_cves);
      const fixes = uniq(g.fixes); h.mitigate = [fixes.length ? `Fixed versions listed for this host: ${fixes.slice(0, 4).map((x) => clip(x, 50)).join(', ')}.` : 'The feed lists no fixed version for this host; follow the vendor advisory.'];
    });
  },
  async exposure(recs, env) {
    const ports = require('../routes/ports').helpers;
    if (!env.listeners) throw new Error('the listening-port data could not be read');
    const rows = new Map();
    for (const l of env.listeners) {
      if (ports.assess(l, env.approved).verdict !== 'risky') continue;
      const proto = l.proto.startsWith('udp') ? 'udp' : 'tcp'; const k = `${proto}/${l.port}`; const key = `${k}|${l.asset_id}`;
      const g = rows.get(key) || rows.set(key, { k, asset_id: l.asset_id, host_name: l.hostname, port: l.port, proto, binds: [], last_at: '', service: ports.assess(l, env.approved).service }).get(key);
      g.binds.push(`${l.ip || 'all addresses'}${l.process ? ' (process ' + clip(l.process, 40) + ')' : ''}`); if (String(l.ts) > g.last_at) g.last_at = String(l.ts);
    }
    return pair(recs, [...rows.values()], (rec, g, h) => {
      h.hostname = g.host_name; h.time_basis = 'current'; h.last_ts = at(g.last_at);
      h.severity = rec.severity; h.indicator = rec.severity_basis; h.title = `${clip(g.service, 60)} (${g.port}/${g.proto}) is listening beyond this host`;
      h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
      h.observed = [`The latest snapshot shows port ${g.port}/${g.proto} listening on: ${uniq(g.binds).slice(0, 4).join('; ')}.`];
      h.evidence = uniq(g.binds).slice(0, 5).map((b) => ({ ts: at(g.last_at), text: `LISTEN ${g.port}/${g.proto} on ${b}` }));
      h.why = 'The built-in port reference marks this service as one to close or replace, and it is not approved for this host.';
      h.endpoints = [{ ip: '', port: String(g.port), protocol: g.proto }]; h.port_note = 'listening port on this host; no connection to it is shown'; h.items = [`port ${g.port}/${g.proto}`];
    });
  },
  async configuration(recs, env) {
    const rows = await inBatches(recs.map((r) => r.key), (part) => q(`SELECT check_id AS k, asset_id, any(title) AS check_title, argMax(severity, indexOf(['low','medium','high','critical'], severity)) AS top_severity, uniqExact(risk_id) AS n,
        groupUniqArray(200)(concat(resource_kind, ' ', cluster, '/', namespace, '/', resource_name)) AS resources, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at
      FROM siem.config_risks WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND severity IN ('critical', 'high') AND asset_id != '' AND check_id IN {keys:Array(String)} GROUP BY check_id, asset_id`, { ...env.p, keys: part }));
    return pair(recs, rows, (rec, g, h) => {
      h.first_ts = at(g.first_at); h.last_ts = at(g.last_at); h.severity = M.SEVERITIES.includes(g.top_severity) ? g.top_severity : 'medium';
      h.indicator = `configuration check ${rec.key} is rated ${g.top_severity}`; h.title = clip(`${g.check_title} (${rec.key})`, 150); h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
      h.observed = [`${plural(g.n, 'resource')} reported by this host ${Number(g.n) === 1 ? 'fails' : 'fail'} check ${rec.key}.`]; h.count = { n: Number(g.n), unit: label(g.n, 'failing resource on this host', 'failing resources on this host') };
      h.evidence = uniq(g.resources).slice(0, 5).map((x) => ({ ts: '', text: clip(x, 150) })); const server = /^(LNX|WIN)-/.test(rec.key); h.why = `A ${server ? 'server' : 'Docker or Kubernetes'} configuration check failed.`; h.items = uniq(g.resources);
      if (server) { h.hypothesis = 'The setting could make it easier to gain or widen access on this server.'; h.advice = [['Open the finding in Configuration Assessment and confirm the current value on this server.'], ['Consider changing the setting using the steps for this operating system, after testing and with a way back. Where configuration management or Group Policy sets it, change it there.']]; }
    });
  },
  async integrity(recs, env) {
    const where = 'ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND is_baseline = 0 AND severity >= 10 AND asset_id IN {keys:Array(String)}';
    const rows = await inBatches(recs.map((r) => r.key), (part) => q(`SELECT asset_id AS k, asset_id, any(hostname) AS host_name, count() AS n, max(severity) AS max_level, uniqExact(path) AS path_count, groupUniqArray(200)(path) AS paths, groupUniqArray(50)(user) AS users,
        groupUniqArray(20)(process) AS processes, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.fim_events WHERE ${where} GROUP BY asset_id`, { ...env.p, keys: part }));
    const samples = await inBatches(recs.map((r) => r.key), (part) => q(`SELECT asset_id, toString(ts) AS ts, path, change_type FROM (SELECT asset_id, ts, path, change_type FROM siem.fim_events WHERE ${where}) ORDER BY ts DESC LIMIT 5 BY asset_id`, { ...env.p, keys: part }));
    return pair(recs, rows, (rec, g, h) => {
      h.hostname = g.host_name; fromAlerts(h, g); h.severity = bandOf(Number(g.max_level)); h.indicator = `highest file-change level on this host is ${g.max_level}`;
      h.title = 'Sensitive files changed'; h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
      h.observed = [`${plural(g.n, 'high-severity change')} to ${plural(g.path_count, 'monitored path')} (baseline records not counted).`]; h.count = { n: Number(g.n), unit: label(g.n, 'file change event', 'file change events') };
      h.evidence = samples.filter((s) => s.asset_id === g.asset_id).map((s) => ({ ts: at(s.ts), text: `${clip(s.change_type, 30)}: ${clip(s.path, 150)}` }));
      h.why = 'Monitored files changed with severity level 10 or higher.'; h.items = uniq(g.paths).map((p) => 'file ' + p);
    });
  },
  async behavior(recs) {
    const rows = await inBatches(recs.map((r) => r.key), (part) => q('SELECT finding_id AS k, asset_id, hostname, detection, user, reason, observed, baseline, mitre_ids, evidence_ids, toString(window_start) AS first_at, toString(window_end) AS last_at FROM siem.ueba_findings FINAL WHERE finding_id IN {keys:Array(String)}', { keys: part }));
    return pair(recs, rows.filter((r) => r.asset_id), (rec, g, h) => {
      const o = parse(g.observed); const b = parse(g.baseline); const m = measured(g.detection, o, b);
      h.hostname = g.hostname; h.first_ts = at(g.first_at); h.last_ts = at(g.last_at); h.severity = rec.severity; h.indicator = 'severity UEBA gives this anomaly (a deviation from this entity\'s own history)';
      h.title = clip(rec.title, 150); h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
      h.observed = [m.observed]; h.baseline = m.baseline; if (m.count) h.count = m.count;
      h.users = uniq([baseUser(g.user)]); h.sources = uniq([o.src_ip, ...(o.src_ips || [])].map(cleanIp)); h.processes = uniq([o.process]); h.mitre = uniq(g.mitre_ids);
      h.evidence = [{ ts: at(g.last_at), text: clip(g.reason, 400) }, ...(g.evidence_ids || []).slice(0, 4).map((id) => ({ ts: '', text: 'source record ' + clip(id, 60) }))];
      h.why = `UEBA detection ${clip(g.detection, 40)}: the observed behaviour differs from the stored baseline.`;
      h.items = uniq([g.detection, o.process, o.src_ip]);
    });
  },
};
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? String(Math.round(v * 100) / 100) : 'Unknown');
/** UEBA's stored observed and baseline values, in words with units. A missing number reads Unknown */
function measured(detection, o, b) {
  const history = `history: ${num(b.samples)} samples over ${num(b.active_days)} active days of a ${num(b.window_days)}-day window`;
  if (detection === 'failed_login_burst' || detection === 'privilege_activity_spike') {
    const what = detection === 'failed_login_burst' ? 'failed logins' : 'privilege-related events';
    return { observed: `${num(o.count)} ${what} in ${num(o.bucket_minutes)} minutes${o.successful_login_followed === true ? '; a successful login by the same account followed' : ''}.`,
      baseline: `Baseline: about ${num(b.expected_per_bucket)} expected per ${num(o.bucket_minutes)}-minute period like this one (${history}).`, count: typeof o.count === 'number' ? { n: o.count, unit: what + ' in one period' } : null };
  }
  if (detection === 'new_login_source') return { observed: `${num(o.logins)} successful logins from ${clip(o.src_ip || 'Unknown', 45)}.`, baseline: `Baseline: ${num(b.distinct_sources)} known source addresses; this one is not among them (${history}).`, count: typeof o.logins === 'number' ? { n: o.logins, unit: 'successful logins from the new address' } : null };
  if (detection === 'unusual_login_hour') return { observed: `${num(o.logins)} logins in the hour starting ${num(o.local_hour)}:00 (UTC offset ${num(o.utc_offset_min)} minutes).`, baseline: `Baseline: ${typeof b.share_near_hour === 'number' ? num(b.share_near_hour * 100) + '%' : 'Unknown share'} of past logins were within an hour of that time (${history}).`, count: typeof o.logins === 'number' ? { n: o.logins, unit: 'logins at the unusual hour' } : null };
  if (detection === 'rare_process') return { observed: `Program ${clip(o.process || 'Unknown', 80)} was present in ${num(o.snapshots)} process snapshots.`, baseline: `Baseline: not among the ${num(b.distinct_names)} program names seen on this host (${history}).`, count: typeof o.snapshots === 'number' ? { n: o.snapshots, unit: 'process snapshots containing it' } : null };
  return { observed: 'The observed values are not in a known form; read them on the UEBA page.', baseline: 'Baseline: see the UEBA page.', count: null };
}

/** findings whose rec is already about exactly one host (agent health, pending response): its own fields are that host's */
function single(recs) {
  return recs.flatMap((rec) => {
    const hosts = rec.blast.known.hosts; if (hosts.length !== 1) return [];
    const h = blank(hosts[0].id); h.rec = rec; h.time_basis = rec.time_basis; h.first_ts = at(rec.first_ts); h.last_ts = at(rec.last_ts);
    h.severity = rec.severity; h.indicator = rec.severity_basis; h.title = rec.title; h.confidence = rec.confidence; h.confidence_basis = rec.confidence_basis;
    h.observed = [rec.issue]; h.evidence = rec.impact.confirmed.slice(0, 3).map((t) => ({ ts: '', text: clip(t, 240) })); h.why = rec.why;
    h.users = rec.blast.known.users.map((u) => u.id); h.sources = rec.blast.known.sources.map((s) => cleanIp(s.id)).filter(Boolean);
    h.items = uniq(rec.blast.known.services.map((s) => s.id)); h.health = rec.health || null;
    return [h];
  });
}
/** host rows -> host records, each tied to its finding */
function pair(recs, rows, fill, relate) {
  const byKey = new Map(recs.map((r) => [r.key, r]));
  return rows.flatMap((g) => {
    const rec = byKey.get(g.k); if (!rec || !g.asset_id) return [];
    const h = blank(g.asset_id); h.hostname = g.hostname || g.host_name || ''; h.rec = rec;
    if (g.samples) { fromAlerts(h, g); h.evidence = collapse(g.samples.map(alertLine)); h.count = { n: Number(g.n), unit: label(g.n, 'alert record on this host', 'alert records on this host') }; }
    fill(rec, g, h); if (relate) relate(rec, g, h);
    return [h];
  });
}

// ------------------------------------------------------------------ threat intelligence about the addresses a host's records name
async function checkAddresses(ips) {
  if (!ips.length) return { ok: true, loaded: null, listed: new Map(), allowed: new Set() };
  try {
    const live = "ioc_type = 'ip' AND removed = 0 AND (expires_ts <= toDateTime(0, 'UTC') OR expires_ts > now())";
    const loaded = Number((await q(`SELECT count() AS n FROM siem.ioc_feed FINAL WHERE ${live}`))[0].n);
    const listed = new Map(); const allowed = new Set();
    for (const part of chunks(ips)) {
      for (const r of await q(`SELECT value, groupUniqArray(4)(feed) AS feeds, max(confidence) AS top_confidence FROM siem.ioc_feed FINAL WHERE ${live} AND value IN {ips:Array(String)} GROUP BY value`, { ips: part })) listed.set(r.value, r);
      for (const r of await q("SELECT value FROM siem.ioc_allowlist FINAL WHERE removed = 0 AND ioc_type = 'ip' AND value IN {ips:Array(String)}", { ips: part })) allowed.add(r.value);
    }
    return { ok: true, loaded, listed, allowed };
  } catch (e) { console.error('slack findings: indicator check failed:', String(e.message).slice(0, 200)); return { ok: false }; }
}
function intelLines(h, intel, now) {
  const dsts = uniq(h.endpoints.map((e) => e.ip)); const srcs = h.sources;
  if (!dsts.length && !srcs.length) return ['Not checked: no destination or source address is recorded for this host, so there is nothing to look up. Threat-feed checks need an address; the sources named here do not store one.'];
  if (!intel.ok) return ['NOT CHECKED (lookup failed): the threat-intelligence feeds could not be read, so nothing can be said about these addresses. This is not a result of "no threat".'];
  if (!intel.loaded) return ['Not checked: no IP indicators are loaded in the platform. Load or schedule a feed in Threat Intelligence to have addresses checked.'];
  const one = (ip, role) => {
    const hit = intel.listed.get(ip);
    if (INTERNAL.test(ip) && !hit) return `${role} ${ip}: internal address; public threat feeds do not list internal addresses, so no check applies.`;
    if (intel.allowed.has(ip)) return `${role} ${ip}: on the platform allow list${hit ? ', and listed by ' + hit.feeds.join(', ') : ''}.`;
    return hit ? `${role} ${ip}: listed by ${hit.feeds.map((x) => clip(x, 50)).join(', ')} (feed confidence ${hit.top_confidence} of 100). A listing is not proof of malicious activity.` : `${role} ${ip}: not listed. This does not show it is safe.`;
  };
  const lines = [...dsts.slice(0, 3).map((ip) => one(ip, 'Destination')), ...srcs.slice(0, 3).map((ip) => one(ip, 'Source'))];
  if (!dsts.length) lines.unshift('Destination: not checked, because none is recorded.');
  const skipped = Math.max(0, dsts.length - 3) + Math.max(0, srcs.length - 3);
  lines.push(`Checked ${new Date(now).toISOString().slice(0, 16).replace('T', ' ')} UTC against ${plural(intel.loaded, 'loaded IP indicator')}${skipped ? `; ${plural(skipped, 'further address', 'further addresses')} not shown` : ''}.`);
  return lines;
}


// ------------------------------------------------------------------ what the counts mean, and why a value is unknown
/** rules whose alert is a roll-up of another rule's alerts over the same stream (processor/native.py): the roll-up is not an extra attempt */
const ROLLUP = { 'sx-mac-110': ['sx-mac-100', 'macOS authentication failures: sx-mac-100 alerts on every failure line; sx-mac-110 is raised at 5, 10, 15 ... failures inside 2 minutes by counting the same lines'],
  'sx-win-110': ['', 'Windows failed logons: sx-win-110 is raised by counting failed-logon events inside 2 minutes'] };
const LOCAL_AUTH = /^sx-mac-\d+$/;
function scopeOf(h, rec) {
  const sc = h.scope; const rules = sc.rule_counts || [];
  const out = { records: sc.records, distinct_events: sc.distinct_events, no_event_records: sc.no_event_records, rules: rules.slice(0, 6), rules_more: Math.max(0, rules.length - 6), notes: [] };
  const roll = rules.filter((r) => ROLLUP[r.rule]);
  for (const r of roll) {
    const [base, text] = ROLLUP[r.rule]; const baseN = (rules.find((x) => x.rule === base) || {}).n;
    out.notes.push(`${text}. So ${plural(r.n, 'record')} of ${r.rule} ${r.n === 1 ? 'is' : 'are'} a count of the same stream, not separate attempts${typeof baseN === 'number' ? `; at most ${plural(baseN, 'failure line')} (${base} records) lie behind these alerts` : ''}.`);
  }
  if (sc.distinct_events !== null && sc.records > 1 && sc.distinct_events < sc.records) out.notes.push(`${plural(sc.records, 'alert record')} reference ${plural(sc.distinct_events, 'distinct source event')}${sc.no_event_records ? `, and ${plural(sc.no_event_records, 'record')} name${sc.no_event_records === 1 ? 's' : ''} no event` : ''}: records are not one-to-one with events, and repeated records do not prove separate attempts.`);
  out.grouped = rec.category === 'incident' || (rec.links || {}).incident_id ? 'The correlation engine grouped these alerts (same host, account or source within the incident window). Grouping shows they are related, not that one attack caused them.' : '';
  return out;
}
function networkNote(h, rec) {
  const rules = h.rules || [];
  if (rules.length && rules.every((r) => LOCAL_AUTH.test(r))) return `No source or destination address, port or protocol is recorded. The ${rules.join(' / ')} rules read the macOS opendirectoryd authentication log, which this platform stores without a client address, so whether the attempts were local or came over the network is not recorded. To learn the source, collect a log that names the client for this host (for example sshd or screen-sharing logs) or check the host's own logs around these times.`;
  const n = h.scope ? ` in any of the ${plural(h.scope.records, 'alert record')} for this host` : '';
  return `No source or destination address, port or protocol is recorded${n}: the fields are empty. Whether the activity was local or over the network is not recorded.`;
}
function outcomeNote(h) {
  const rules = h.rules || [];
  if (rules.length && rules.every((r) => LOCAL_AUTH.test(r))) return 'Unknown: these are authentication FAILURE records. No successful-login record for the same account is part of this finding, so a success is neither shown nor ruled out. Compare with successful logins in the host log around these times.';
  return '';
}
// ------------------------------------------------------------------ putting one host record together
const take = (list, n) => (list || []).slice(0, n);
function record(h, { rec, status, ctx, blast, intel, now, owners }) {
  const asset = ctx.assets.get(h.asset_id) || {}; const attr = ctx.attributes.get(h.asset_id) || {};
  const hostname = h.hostname || asset.hostname || ''; const incidentId = (rec.links || {}).incident_id || '';
  const nameOf = (id) => (ctx.assets.get(id) || {}).hostname || id;
  const dsts = uniq(h.endpoints.map((e) => e.ip)); const prts = uniq(h.endpoints.map((e) => e.port)); const protos = uniq(h.endpoints.map((e) => e.protocol));
  const ownAddresses = new Set(asset.ips || []);
  const ownership = []; const linked = h.linked.map((l) => ({ id: l.id, name: nameOf(l.id), why: l.why }));
  for (const ip of dsts.slice(0, 5)) {
    if (ownAddresses.has(ip)) { ownership.push(`${ip} is an address of this host.`); continue; }
    const owner = ctx.ipOwner.get(ip);
    if (owner && owner !== h.asset_id) { ownership.push(`${ip} is reported by monitored host ${nameOf(owner)} (platform inventory). Ownership does not show whether traffic is malicious.`); if (!linked.some((l) => l.id === owner)) linked.push({ id: owner, name: nameOf(owner), why: `reports the destination address ${ip}` }); }
  }
  const internal = internalIps(asset.ips);
  const limits = [...h.limits];
  // what is unknown AND why, said once next to the field it belongs to instead of as a list of repeated limitations
  const unknown = {};
  if (!dsts.length && !prts.length && !protos.length && !h.sources.length) unknown.network = networkNote(h, rec);
  else {
    const gone = [!dsts.length && 'destination address', !prts.length && 'destination port', !protos.length && 'protocol'].filter(Boolean);
    if (gone.length) unknown.network = `No ${gone.join(', ')} is stored on the records of this host (the fields are empty); the values shown come from other fields of the same records.`;
  }
  const noAttrs = ctx.attrsAvailable === false ? 'The host attribute table could not be read (apply migration 020 or check the database), so it is not known whether this is set.' : '';
  if (!attr.environment) unknown.environment = noAttrs || 'Not set. An administrator sets it on this host in the console (Hosts, then the host, Attributes); KAVACH reads no environment from the agent or from tags.';
  if (!attr.owner) unknown.owner = noAttrs || 'Not set. An administrator sets it on this host in the console (Hosts, then the host, Attributes).';
  // registry ownership of the PUBLIC addresses named by this host's records, only when the optional lookup is configured; a failed lookup is shown as failed
  const named = uniq([...dsts, ...h.sources]);
  for (const ip of named.slice(0, 6)) { const line = ipowner.describe(ip, owners && owners.results.get(ip)); if (line) ownership.push(line); }
  const publicNamed = named.filter(ipowner.isPublic);
  if (!ownership.length) {
    if (!named.length) unknown.ownership = 'Not applicable: no source or destination address is recorded for this host.';
    else if (!publicNamed.length) unknown.ownership = 'Not applicable: the recorded addresses are internal and none belongs to a monitored host; a registry lookup covers public addresses only.';
    else if (!owners || !owners.configured) unknown.ownership = 'Not available: the address is not one of a monitored host and no ownership lookup is configured. To enable one, set NOTIFY_RDAP_URL on the API (it sends only the public address to that service and is audited).';
    else unknown.ownership = 'Not available: the public address was not looked up in this run (per-run lookup limit).';
  }
  const fw = firewallOutcome(h.actions, named.length > 0);
  if (!internal.length) unknown.internal_ips = 'No internal address is in the host inventory (the agent reported none).';
  // listening services are an inventory fact about the host, not evidence about this finding: they are listed only when a stored port or process of this finding names one
  const svcAll = blast.potential.services || [];
  const linkedSvc = svcAll.filter((x) => prts.some((pt) => String(x.name).includes(`(${pt}/`)) || h.processes.some((pr) => pr && String(x.name).toLowerCase().startsWith(String(pr).toLowerCase() + ' (')));
  const servicesNote = svcAll.length && !linkedSvc.length ? `${plural(blast.counts.potential_services, 'service')} listen${blast.counts.potential_services === 1 ? 's' : ''} on this host, but no port or process stored with this finding names one, so none is listed as affected.` : '';
  if (h.scope && h.scope.records) unknown.outcome = outcomeNote(h);
  limits.push(...blast.unknown.filter((u) => !/Business criticality|firewall|dependent services|listening/i.test(u)).slice(0, 3));
  const [investigate, mitigate] = h.advice || ADVICE[rec.category] || [[], []];
  if (h.health) return healthRecord(h, { rec, status, ctx, attr, asset, hostname, incidentId, now });
  const material = { users: h.users.filter((u) => u), sources: h.sources, destinations: dsts, items: h.items, linked: uniq(linked.map((l) => l.id)) };
  return {
    id: `${rec.id}|${h.asset_id}`, finding_id: rec.id, incident_id: incidentId, asset_id: h.asset_id, category: rec.category, category_label: rec.category_label, kind: rec.kind,
    severity: h.severity, severity_indicator: clip(h.indicator, 240), status: status || '', title: clip(h.title, 180), confidence: h.confidence, confidence_basis: clip(h.confidence_basis, 240),
    host: { name: clip(hostname, 120), environment: attr.environment || '', criticality: attr.criticality || '', owner: attr.owner || '', internal_ips: take(internal, 4),
      set_by: attr.updated_by ? clip(attr.updated_by, 60) : '', set_at: attr.updated_ts && at(attr.updated_ts) ? at(attr.updated_ts).slice(0, 19) : '' },
    scope: h.scope ? scopeOf(h, rec) : null, unknown, firewall: fw,
    network: { destinations: take(dsts, 5), ports: take(prts, 8), protocols: protos, port_note: h.port_note || '', more_destinations: Math.max(0, dsts.length - 5), ownership },
    intel: intelLines(h, intel, now),
    observed: h.observed.map((t) => clip(t, 400)), baseline: h.baseline ? clip(h.baseline, 300) : NOT_STORED,
    hypothesis: h.hypothesis || HYPOTHESIS[rec.category] || '', mitre: take(h.mitre, 6),
    count: h.count ? { n: h.count.n, unit: h.count.unit } : null, time_basis: h.time_basis, first_ts: h.first_ts, last_ts: h.last_ts,
    linked: take(linked, 8).map((l) => ({ name: clip(l.name, 80), why: l.why })), linked_more: Math.max(0, linked.length - 8),
    blast: {
      users: take(h.users, 8).map((u) => clip(u, 60)), sources: take(h.sources, 5), processes: take(h.processes, 5).map((p) => clip(p, 60)),
      potential: take(blast.potential.hosts, 4).map((x) => ({ name: clip(x.name, 80), why: clip(x.why[0] || '', 180) })), potential_count: blast.counts.potential_hosts,
      services: take(linkedSvc, 4).map((s) => clip(s.name, 100)), services_note: servicesNote,
    },
    success: unknown.outcome || 'Not established: the stored records do not show that an attack succeeded or failed.',
    evidence: take(h.evidence, 5).map((e) => ({ ts: e.ts, text: clip(e.text, 300) })), why: clip(h.why, 400),
    investigate, mitigate: [...h.mitigate, ...mitigate], limitations: [...new Set(limits)].map((t) => clip(t, 240)), material: Object.fromEntries(Object.entries(material).map(([k, v]) => [k, take(v, KEEP).map((x) => String(x).slice(0, 200))])),
    // an incident opens on the incident page; every other finding on its recommendation page
    path: incidentId ? `#/incidents?status=all&range=90d&open=${encodeURIComponent(incidentId)}` : `#/recommendations?range=30d&id=${encodeURIComponent(rec.id)}`,
  };
}

// ------------------------------------------------------------------ agent health: a monitoring gap, not an attack. It carries host, timing and agent facts only; no attack fields exist on it.
const dur = (s) => { if (!Number.isFinite(s) || s < 0) return ''; const d = Math.floor(s / 86400); const h = Math.floor((s % 86400) / 3600); const m = Math.floor((s % 3600) / 60); return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`; };
const DEFAULT_HEARTBEAT_S = 60;       // backend/agent/siem_agent.py DEFAULTS heartbeat_interval_s; the value an agent was actually configured with is not reported to the platform
function healthRecord(h, { rec, status, ctx, attr, asset, hostname, incidentId, now }) {
  const hl = h.health; const attrsOff = ctx.attrsAvailable === false;
  const missing = (what, fix) => (attrsOff ? 'The host attribute table could not be read (apply migration 020 or check the database), so it is not known whether this is set.' : `Not set. ${fix}`);
  const data = [];
  const need = (field, state, action) => data.push({ field, state, action });
  if (!attr.environment) need('Environment', attrsOff ? 'lookup failed' : 'absent from the host record', 'Set it in the console: Hosts, the host, Attributes.');
  if (!attr.owner) need('Owner', attrsOff ? 'lookup failed' : 'absent from the host record', 'Set it in the console: Hosts, the host, Attributes. Without an owner nobody can be asked whether the host should be on.');
  if (!attr.criticality) need('Criticality', attrsOff ? 'lookup failed' : 'absent from the host record', 'Set it in the console: Hosts, the host, Attributes. A high or critical value raises this finding to high.');
  need('Expected reporting interval', 'not collected', `The agent does not send its configured heartbeat interval; its default is ${DEFAULT_HEARTBEAT_S} s. To know it per host, the agent would have to report heartbeat_interval_s, or compare the configuration you deployed.`);
  if (!hl.last_heartbeat_ts) need('Last heartbeat', 'absent from the host record', 'No heartbeat time is stored for this host; the silence is measured from its newest record of any kind.');
  if (!hl.agent_version) need('Agent version', 'absent from the host record', 'The agent never reported a version; check that the agent is a supported release.');
  if (hl.ingest && hl.ingest.recent_hosts === 0) need('Ingest path', 'possibly failing', 'No host delivered data in the last 15 minutes: check the collector, Kafka and the writer before looking at this host.');
  need('Agent status now', 'not collected', 'The platform cannot query an agent that is not connecting. The host or its agent log (usually /var/log/siem-agent.log) is the only source.');
  const facts = [];
  if (hl.last_seen_ts) facts.push(`Last record stored: ${hl.last_seen_ts} (event time stamped by the agent).`);
  return {
    id: `${rec.id}|${h.asset_id}`, finding_id: rec.id, incident_id: incidentId, asset_id: h.asset_id, category: rec.category, category_label: rec.category_label, kind: rec.kind, layout: 'agent_health',
    severity: rec.severity, severity_indicator: clip(rec.severity_basis, 400), status: status || '', title: clip(rec.title, 180), confidence: rec.confidence, confidence_basis: clip(rec.confidence_basis, 420),
    host: { name: clip(hostname, 120), environment: attr.environment || '', criticality: attr.criticality || '', owner: attr.owner || '', internal_ips: take(internalIps(asset.ips), 4),
      set_by: attr.updated_by ? clip(attr.updated_by, 60) : '', set_at: attr.updated_ts && at(attr.updated_ts) ? at(attr.updated_ts).slice(0, 19) : '', os: clip(hl.os, 60) },
    health: { ...hl, silence_s: hl.silence_s, silence_text: dur(hl.silence_s), expected_interval_s: null, default_interval_s: DEFAULT_HEARTBEAT_S, evaluated_ts: new Date(now).toISOString() },
    explanations: ['The host is switched off, asleep, or has been decommissioned.', 'The network path, a firewall, a proxy or DNS between the host and the ingest endpoint changed.', 'The agent service stopped, crashed, or was uninstalled.', 'The host clock is wrong, so its records look old.', 'Someone stopped the agent on purpose. Nothing recorded here shows this.'],
    data_needed: data, observed: [rec.issue], count: null, time_basis: 'current', first_ts: '', last_ts: hl.last_seen_ts, mitre: [], linked: [], linked_more: 0, blast: { users: [], sources: [], processes: [], potential: [], potential_count: 0, services: [], services_note: '' },
    investigate: [
      `Confirm whether ${clip(hostname || 'the host', 60)} is expected to be on${attr.owner ? ` (ask ${clip(attr.owner, 60)})` : ' (no owner is recorded, so check who uses it)'}.`,
      'If it is on: check the agent service and its log (usually /var/log/siem-agent.log), then the network path to the ingest endpoint.',
      'Confirm on the host page that new data arrives once it is fixed.',
      'If it was retired, revoke its agent in Administration so it stops being reported.'],
    mitigate: [], limitations: [], evidence: facts.map((t) => ({ ts: '', text: t })), why: clip(rec.why, 400), success: '',
    material: { users: [], sources: [], destinations: [], items: [], linked: [] },
    path: `#/recommendations?range=30d&id=${encodeURIComponent(rec.id)}`,
  };
}

/** data = collect.compute(..., { internal: true }); statuses = Map(finding id -> {status})
 *  -> { hosts: [record], failed: [category], no_host: n }   failed: categories whose per-host rows could not be read (nothing is sent or recorded for them);
 *                                                           no_host: findings that name no monitored host, so there is no host alert to send */
async function build(data, statuses, now = Date.now()) {
  const { ctx, covered, listeners, approved, p } = data.internal;
  const env = { p, covered, listeners, approved };
  const byCategory = new Map(); for (const r of data.items) (byCategory.get(r.category) || byCategory.set(r.category, []).get(r.category)).push(r);
  const found = []; const failed = [];
  for (const [category, recs] of byCategory) {
    try {
      const rows = SOURCES[category] ? await SOURCES[category](recs, env) : single(recs);
      found.push(...rows);
    } catch (e) { failed.push(category); console.error(`slack findings: per-host rows for ${category} failed:`, String(e.message).slice(0, 300)); }
  }
  // the blast radius of each pair, worked out from this host's own accounts and addresses only
  const pseudo = found.map((h) => {
    const known = { hosts: bag(), users: bag(), sources: bag(), services: bag(), assets: bag() };
    known.hosts.add(h.asset_id, (ctx.assets.get(h.asset_id) || {}).hostname || h.hostname || h.asset_id, 'This host');
    for (const u of h.users) known.users.add(u, u, 'Named in this host\'s records');
    for (const s of h.sources) known.sources.add(s, s, 'Source address in this host\'s records');
    return { known, unknown: [] };
  });
  const links = await collect.relationships(pseudo, ctx, p, listeners, (c) => `${c} >= {a:DateTime64(3)} AND ${c} <= {b:DateTime64(3)}`, () => {}, { maxValues: 2000 });
  ctx.ipOwner = links.ipOwner;
  const owners = await ipowner.lookup(uniq(found.flatMap((h) => [...h.endpoints.map((e) => e.ip), ...h.sources])).filter(ipowner.isPublic));
  const intel = await checkAddresses(uniq(found.flatMap((h) => [...h.endpoints.map((e) => e.ip), ...h.sources])).filter((ip) => net.isIP(ip)));
  const hosts = found.map((h, i) => record(h, { rec: h.rec, status: (statuses.get(h.rec.id) || {}).status, ctx, blast: blastRadius(pseudo[i], ctx, links), intel, now, owners }))
    .sort((a, b) => rankSev(a.severity) - rankSev(b.severity) || a.id.localeCompare(b.id));
  const withHost = new Set(hosts.map((x) => x.finding_id));
  const no_host = data.items.filter((r) => !withHost.has(r.id) && !failed.includes(r.category)).length;
  return { hosts, failed, no_host };
}

module.exports = { build, healthRecord, firewallOutcome, record, intelLines, endpoints, internalIps, measured, collapse, ruleCounts, scopeOf, networkNote, outcomeNote };
