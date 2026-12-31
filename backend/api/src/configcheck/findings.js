'use strict';
// Configuration findings and what the LATER evidence says about them (docs/configuration-assessment.md). One finding = one failed check on one resource.
// States, from stored scans only; nothing a person marks can change them:
//   failing         the newest observation of the resource still fails the check, and it is recent
//   verified_fixed  a later trusted observation of the same resource no longer fails it (servers: a later recorded pass)
//   stale           it failed, and the resource has not been observed again for a long time: the current state is not known
//   not_evaluated   (servers) the newest scan could not evaluate the check
//   unverifiable    the later evidence needed to decide could not be read
const crypto = require('crypto');
const ch = require('../ch');
const M = require('../recommend/model');
const P = require('./playbooks');
const { clip, iso } = M;

const STALE_H = 48;
const SAME_SCAN_MS = 60000;          // a failure and its resource record come from one event: only an observation clearly later than the failure counts
const STATES = {
  failing: ['Failing', 'The latest observation still fails this check.'],
  verified_fixed: ['Fixed (verified by a later scan)', 'A later scan of the same resource no longer fails this check.'],
  stale: ['State not current', 'It failed, but the resource has not been observed again recently. The current state is not known.'],
  not_evaluated: ['Not evaluated by the latest scan', 'The latest scan could not evaluate this check, so it is not known whether it is fixed.'],
  unverifiable: ['Cannot be verified now', 'The later evidence needed to tell whether this is fixed could not be read.'],
};
const idOf = (r) => 'CFG-' + crypto.createHash('sha256').update([r.scope, r.check_id, r.resource_kind, r.resource_name, r.namespace, r.cluster, r.asset_id].map(String).join('\u0001')).digest('hex').slice(0, 20);
const ms = (v) => { const t = Date.parse(iso(v) || ''); return Number.isFinite(t) ? t : 0; };
const when = (v) => (iso(v) ? M.utcText(iso(v)) : 'an unrecorded time');

/** pure: one grouped risk row + the later evidence -> state. later: { server: result row | null, observed_at: string, readable: boolean } */
function stateOf(risk, later, now = Date.now()) {
  const failedAt = ms(risk.last_at); const old = now - failedAt > STALE_H * 3600000;
  const out = (state, text, last = '') => ({ state, state_text: text, last_observed: last });
  if (!later.readable) return out('unverifiable', STATES.unverifiable[1]);
  if (risk.scope === 'server') {
    const r = later.server; if (!r) return old ? out('stale', STATES.stale[1]) : out('failing', STATES.failing[1], iso(risk.last_at));
    const at = ms(r.at);
    if (r.status === 'pass' && at > failedAt) return out('verified_fixed', `A configuration scan on ${when(r.at)} recorded a pass: ${r.setting} observed ${r.observed}; expected ${r.expected}.`, iso(r.at));
    if (r.status === 'not_evaluated' && at > failedAt) return out('not_evaluated', `The scan on ${when(r.at)} could not evaluate this check (${r.observed}).`, iso(r.at));
    return now - Math.max(at, failedAt) > STALE_H * 3600000 ? out('stale', STATES.stale[1], iso(r.at)) : out('failing', STATES.failing[1], iso(r.at));
  }
  const seen = ms(later.observed_at);
  if (seen > failedAt + SAME_SCAN_MS) return out('verified_fixed', `The collector observed this resource again on ${when(later.observed_at)} and did not report this failure.`, iso(later.observed_at));
  return old ? out('stale', STATES.stale[1], iso(later.observed_at || risk.last_at)) : out('failing', STATES.failing[1], iso(later.observed_at || risk.last_at));
}

const RISKS = `SELECT scope, check_id, resource_kind, resource_name, namespace, cluster, asset_id, argMax(title, ts) AS check_title, argMax(severity, ts) AS sev, argMax(evidence, ts) AS seen, argMax(remediation, ts) AS fix, argMax(reference, ts) AS ref,
  argMax(risk_id, ts) AS risk_id, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at, count() AS records, max(synthetic) AS synthetic FROM siem.config_risks WHERE 1`;
const GROUP = ' GROUP BY scope, check_id, resource_kind, resource_name, namespace, cluster, asset_id ORDER BY last_at DESC LIMIT 3000';
const SERVER_LATEST = `SELECT asset_id, check_id, argMax(status, ts) AS status, argMax(observed, ts) AS observed, argMax(expected, ts) AS expected, argMax(setting, ts) AS setting, argMax(os_name, ts) AS os_name, argMax(os_id, ts) AS os_id, argMax(os_version, ts) AS os_version,
  argMax(platform, ts) AS platform, argMax(source, ts) AS source, argMax(note, ts) AS note, argMax(hostname, ts) AS hostname, argMax(title, ts) AS check_title, argMax(severity, ts) AS sev, toString(max(ts)) AS at FROM siem.host_config_checks GROUP BY asset_id, check_id LIMIT 50000`;   // 5000 hosts x 8 checks must fit, or hosts would look unscanned
// Scan receipts. The processor stores one inventory.config event per received scan (also for an unsupported system) in siem.events, which does not depend on migration 027.
// So which host sent a scan is known even when the results table is broken, and "received but results not stored" is not mistaken for "never sent".
const RECEIPT_DAYS = 30;
const RECEIPTS = `SELECT asset_id, argMax(hostname, ts) AS hostname, argMax(JSONExtractBool(data, 'supported'), ts) AS supported, argMax(JSONExtractString(data, 'results', 1, 1), ts) AS first_check,
  argMax(message, ts) AS message, toString(max(ts)) AS at FROM siem.events WHERE family = 'inventory.config' AND ts > now() - INTERVAL ${RECEIPT_DAYS} DAY GROUP BY asset_id LIMIT 5000`;
const STORE_LAG_MS = 600000;         // the event and the result rows are written separately: only a clearly newer scan counts as not stored

/** why the 027 results table could not be read -> what an administrator has to do. The database's own error text stays in the API log */
function resultsProblem(e) {
  const m = String((e && e.message) || '');
  if (/UNKNOWN_TABLE|UNKNOWN_DATABASE|Code: (60|81)\b/.test(m)) return 'The table siem.host_config_checks does not exist. Apply db/clickhouse/migrations/027_config_assessment.sql (replace {{RETENTION_DAYS}} with a number), then db/clickhouse/grants/config_assessment.grant.sql. Scans received before this are not recovered: wait for the next agent scan.';
  if (/ACCESS_DENIED|Code: 497\b/.test(m)) return 'The API database user may not read siem.host_config_checks. Run db/clickhouse/grants/config_assessment.grant.sql as an administrator (it also lets the writer store results).';
  if (/UNKNOWN_IDENTIFIER|NO_SUCH_COLUMN_IN_TABLE|Code: (16|47)\b/.test(m)) return 'The table siem.host_config_checks does not have the columns of migration 027. Compare DESCRIBE TABLE siem.host_config_checks with the migration file. Running the migration again does not change an existing table.';
  return 'The query failed for a reason that is not recognised. See the API log line "configuration: server configuration results".';
}

const log = (what, e) => console.error(`configuration: ${what}:`, String(e.message).slice(0, 220));
/** -> { findings, coverage, notes, server: [latest server results] } */
async function load(now = Date.now()) {
  const notes = [];
  const soft = async (what, fn, explain) => { try { return await fn(); } catch (e) { log(what, e); const why = explain ? explain(e) : ''; notes.push(`${what} could not be read.${why ? ' ' + why : ''}`); return null; } };
  let serverProblem = '';
  const risks = await ch.query(RISKS + GROUP);                        // without the findings there is nothing to show: this failure is not hidden
  const [server, containers, k8s, hosts, receipts] = await Promise.all([
    soft('server configuration results (migration 027)', () => ch.query(SERVER_LATEST), (e) => { serverProblem = resultsProblem(e); return serverProblem; }),
    soft('the container records', () => ch.query('SELECT asset_id, name, toString(max(ts)) AS at FROM siem.containers GROUP BY asset_id, name LIMIT 20000')),
    soft('the Kubernetes records', () => ch.query('SELECT cluster, namespace, kind, name, toString(max(ts)) AS at FROM siem.k8s_resources GROUP BY cluster, namespace, kind, name LIMIT 50000')),
    soft('the host list', () => ch.query("SELECT asset_id, anyLast(hostname) AS hostname, anyLastIf(os_name, os_name != '') AS os_name, anyLastIf(os_version, os_version != '') AS os_version FROM siem.assets WHERE kind = 'host' GROUP BY asset_id LIMIT 5000")),
    soft('the server scan receipts', () => ch.query(RECEIPTS)),
  ]);
  const sBy = new Map((server || []).map((r) => [`${r.asset_id}|${r.check_id}`, r]));
  const cBy = new Map((containers || []).map((r) => [`${r.asset_id}|${r.name}`, r.at]));
  const kBy = new Map((k8s || []).map((r) => [[r.cluster, r.namespace, r.kind, r.name].join('|'), r.at]));
  const hBy = new Map((hosts || []).map((h) => [h.asset_id, h]));
  const findings = risks.map((r) => {
    const result = r.scope === 'server' ? sBy.get(`${r.asset_id}|${r.check_id}`) || null : null;
    const later = r.scope === 'server' ? { server: result, readable: server !== null } : r.scope === 'container' ? { observed_at: cBy.get(`${r.asset_id}|${r.resource_name}`) || '', readable: containers !== null }
      : { observed_at: kBy.get([r.cluster, r.namespace, r.resource_kind, r.resource_name].join('|')) || '', readable: k8s !== null };
    const platform = P.platformOf(r.scope, result && result.platform);
    const pb = P.playbook(platform, r.check_id); const host = hBy.get(r.asset_id) || {};
    const st = stateOf(r, later, now);
    const os = result ? { name: result.os_name, id: result.os_id, version: result.os_version, verified: true } : r.scope === 'server' ? { name: '', id: '', version: '', verified: false } : { name: host.os_name ? `${host.os_name} ${host.os_version || ''}`.trim() : '', id: '', version: '', verified: false };
    const [observed, expected] = result ? [result.status === 'fail' || st.state !== 'verified_fixed' ? (/observed (.*); expected/.exec(r.seen) || [])[1] || result.observed : result.observed, result.expected] : [r.seen, pb ? pb.expected : 'Not defined for this check'];
    return { id: idOf(r), platform, platform_label: P.PLATFORM_LABEL[platform] || 'Unknown platform', scope: r.scope, check_id: r.check_id, title: r.check_title, severity: r.sev, ...st, state_label: STATES[st.state][0],
      resource: { kind: r.resource_kind, name: r.resource_name, namespace: r.namespace, cluster: r.cluster }, asset_id: r.asset_id, host: host.hostname || (result && result.hostname) || '', os,
      observed: clip(observed, 300), expected: clip(expected, 300), setting: pb ? pb.setting : '', evidence: clip(r.seen, 400), stored_remediation: clip(r.fix, 400), benchmark_ref: r.ref || '', first_seen: iso(r.first_at), last_failed: iso(r.last_at), last_failed_text: when(r.last_at),
      records: Number(r.records), risk_id: r.risk_id, setting_file: result ? result.source : '', note: result ? result.note : '', synthetic: Number(r.synthetic) };
  });
  const order = { failing: 0, not_evaluated: 1, stale: 2, unverifiable: 3, verified_fixed: 4 };
  findings.sort((a, b) => order[a.state] - order[b.state] || M.rankSev(a.severity) - M.rankSev(b.severity) || b.last_failed.localeCompare(a.last_failed) || a.id.localeCompare(b.id));
  return { findings, coverage: coverageOf({ server, containers, k8s, hosts, receipts, serverProblem }, now), notes, server: server || [] };
}

const newest = (rows) => rows.reduce((a, r) => (String(r.at) > a ? String(r.at) : a), '');
/** which platforms really send configuration data -> one entry per platform. Never "supported" without data */
function coverageOf({ server, containers, k8s, hosts, receipts = null, serverProblem = '' }, now) {
  const entry = (platform, rows, resources, none) => {
    if (rows === null) return { platform, label: P.PLATFORM_LABEL[platform], state: 'unavailable', text: 'Could not be read.', resources: 0, last: '' };
    if (!rows.length) return { platform, label: P.PLATFORM_LABEL[platform], state: 'no_data', text: none, resources: 0, last: '' };
    const last = iso(newest(rows)); const old = now - Date.parse(last) > STALE_H * 3600000;
    return { platform, label: P.PLATFORM_LABEL[platform], state: old ? 'stale' : 'receiving', text: old ? 'The newest configuration data is old.' : 'Configuration data is being received.', resources, last };
  };
  const per = (platform) => {
    const rows = server === null ? null : server.filter((r) => r.platform === platform);
    const got = (receipts || []).filter((r) => Number(r.supported) && String(r.first_check).startsWith(platform === 'linux' ? 'LNX-' : 'WIN-'));
    const received = got.length ? ` The platform did receive scans from ${got.length} ${P.PLATFORM_LABEL[platform]} host(s) in the last ${RECEIPT_DAYS} days, newest ${when(newest(got))}.` : '';
    const e = entry(platform, rows, rows ? new Set(rows.map((r) => r.asset_id)).size : 0, 'No configuration scan has been received. It needs agent 1.5.0 or later on a supported ' + (platform === 'linux' ? 'Linux distribution.' : 'Windows Server version.'));
    if (rows === null) {
      e.text = `The stored results could not be read, so nothing is known about the checks. ${serverProblem}${received || (receipts === null ? '' : ` No ${P.PLATFORM_LABEL[platform]} scan is recorded in the last ${RECEIPT_DAYS} days.`)}`.trim();
      return e;
    }
    e.results = ['pass', 'fail', 'not_evaluated'].reduce((o, s) => { o[s] = rows.filter((r) => r.status === s).length; return o; }, {});
    if (!rows.length) {
      if (got.length && now - ms(newest(got)) > STORE_LAG_MS) { e.state = 'not_stored'; e.text = `No result is stored, so these hosts are not assessed.${received} Check that migration 027 and its INSERT grant for the writer are applied and that the writer image is current. Results appear after the next scan.`; }
      else if (got.length) e.text = `A scan has just been received and no result is stored yet. Reload in a few minutes.`;
      else if (receipts === null) e.text = 'No configuration result is stored. Whether any scan was received could not be checked.';
    } else if (!e.results.pass && !e.results.fail) e.text += ' No check could be evaluated: this is not a passed assessment.';
    return e;
  };
  return {
    platforms: [per('linux'), per('windows'),
      entry('docker', containers, containers ? containers.length : 0, 'No container configuration has been received. Run the Docker collector.'),
      entry('kubernetes', k8s, k8s ? k8s.length : 0, 'No Kubernetes inventory has been received. Run the Kubernetes collector.')],
    server_hosts: serverHostsOf({ server, hosts, receipts }, now),
  };
}

/** per host: which server hosts are NOT currently assessed and why -> { rows | null, total, limitation }. A host is left out only when a recent stored result passed or failed a check */
function serverHostsOf({ server, hosts, receipts }, now) {
  if (hosts === null) return { rows: null, total: null, limitation: 'The host list could not be read, so which hosts lack a server configuration assessment cannot be determined. See the API log line "configuration: the host list".' };
  if (server === null && receipts === null) return { rows: null, total: hosts.length, limitation: 'Neither the stored results nor the scan receipts (siem.events) could be read, so which hosts sent no scan cannot be determined. Fix the errors above and reload.' };
  const results = new Map(); for (const r of server || []) { if (!results.has(r.asset_id)) results.set(r.asset_id, []); results.get(r.asset_id).push(r); }
  const got = new Map((receipts || []).map((r) => [r.asset_id, r]));
  const rows = [];
  for (const h of hosts) {
    const mine = results.get(h.asset_id) || []; const receipt = got.get(h.asset_id); const stored = mine.length ? ms(newest(mine)) : 0;
    const newer = receipt && (!stored || ms(receipt.at) > stored + STORE_LAG_MS);
    const add = (status, why, at = '') => rows.push({ asset_id: h.asset_id, hostname: h.hostname || (receipt && receipt.hostname) || h.asset_id, os: `${h.os_name || 'unknown'} ${h.os_version || ''}`.trim(), status, why, last_scan: iso(at) });
    if (newer && !Number(receipt.supported)) add('unsupported', `The scan on ${when(receipt.at)} was not assessed: ${clip(String(receipt.message).replace(/^server configuration not assessed: /, ''), 160)}.`, receipt.at);
    else if (server === null) {
      if (receipt) add('results_unreadable', `A scan was received on ${when(receipt.at)}, but its stored results cannot be read.`, receipt.at);
      else if (/mac|darwin/i.test(h.os_name || '')) add('unsupported', 'macOS is not assessed.');
      else add('no_scan', `No scan is recorded in the last ${RECEIPT_DAYS} days: the agent is older than 1.5.0, the collector is off, the scan did not arrive, or this is not a supported server.`);
    } else if (newer && now - ms(receipt.at) > STORE_LAG_MS) add('not_stored', `A scan was received on ${when(receipt.at)}, but ${stored ? 'its results are not stored (the newest stored result is older)' : 'no result of it is stored'}.`, receipt.at);
    else if (!mine.length) {
      if (receipt) add('pending', `A scan was received on ${when(receipt.at)}; its results are not stored yet.`, receipt.at);
      else if (/mac|darwin/i.test(h.os_name || '')) add('unsupported', 'macOS is not assessed.');
      else if (receipts === null) add('no_result', 'No result is stored. Whether a scan was received could not be checked.');
      else add('no_scan', `No scan is recorded in the last ${RECEIPT_DAYS} days: the agent is older than 1.5.0, the collector is off, the scan did not arrive, or this is not a supported server.`);
    } else if (now - stored > STALE_H * 3600000) add('stale', `The newest stored result is from ${when(newest(mine))}, more than ${STALE_H} hours ago.`, newest(mine));
    else if (!mine.some((r) => r.status === 'pass' || r.status === 'fail')) add('not_evaluated', 'The latest scan could not evaluate any check.', newest(mine));
  }
  const limitation = server === null ? 'Stored results cannot be read: this list uses scan receipts only, and no host counts as assessed.'
    : receipts === null ? 'Scan receipts could not be read: a scan that was received but not stored, or an unsupported system, cannot be told apart from no scan.' : '';
  return { rows, total: hosts.length, limitation };
}

/** the numbered evidence lines of one finding: what the page shows and the only things a model is given */
function factsOf(f) {
  const resource = f.resource.kind === 'Host' ? `server ${f.resource.name}` : `${f.resource.kind} ${f.resource.namespace ? f.resource.namespace + '/' : ''}${f.resource.name}${f.resource.cluster ? ', cluster ' + f.resource.cluster : ''}`;
  const rows = [['Latest failed evidence', `${f.evidence} (scan of ${f.last_failed_text})`], ['Current state', `${f.state_label}. ${f.state_text}`], ['Setting, observed and expected', `${f.setting || 'setting not defined'}: observed ${f.observed}; expected ${f.expected}`],
    ['Failed check', `${f.check_id}: ${f.title} (severity ${f.severity})`], ['Platform and resource', `${f.platform_label}, ${resource}`], ['Operating system', f.os.name ? `${f.os.name}${f.os.verified ? ' (reported by the configuration scan)' : ' (host inventory of the reporting host)'}` : 'not recorded'],
    ['First recorded failure', f.first_seen ? M.utcText(f.first_seen) : 'not recorded']];
  if (f.setting_file) rows.push(['Read from', f.setting_file]);
  if (f.note) rows.push(['Note from the scan', f.note]);
  return rows.map(([label, value], i) => ({ ref: 'E' + (i + 1), label, value: clip(value, 300), source: 'configuration scan' }));
}
function unknownOf(f, pb) {
  const out = ['What depends on this resource, and its maintenance window, are not collected.'];
  if (!pb) out.push('No platform-specific guidance is written for this check.');
  if (f.scope === 'container' || f.scope === 'k8s') out.push('Where the workload is defined (compose file, manifest or chart) is not collected.');
  if (f.scope === 'server' && !f.os.verified) out.push('The operating system and version are not verified.');
  if (f.platform === 'linux' && /^LNX-SSH/.test(f.check_id)) out.push('The value comes from the configuration files; what the running SSH service loaded was not read.');
  if (f.benchmark_ref && /^CIS/i.test(f.benchmark_ref)) out.push(`"${f.benchmark_ref}" is the reference stored with the check. The benchmark text and version are not stored or verified by the platform.`);
  return out;
}

module.exports = { load, stateOf, factsOf, unknownOf, coverageOf, resultsProblem, idOf, STATES, STALE_H };
