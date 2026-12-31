// System Logs page logic that needs no DOM (docs/system-logs.md): the filter state -> API query, wording for every collection state, the empty-result explanation,
// pivot links that keep the analyst's context, source chips. Tested in frontend/test/syslogs.test.cjs.
// Wording rule: "no records" is never "all clear". A host that is not collecting says what is wrong; a healthy collector says only what it reported.

export const LEVELS = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
export const LEVEL_OPTIONS = [['', 'Any level'], ['emerg,alert,crit', 'Critical and worse'], ['emerg,alert,crit,err', 'Error and worse'], ['emerg,alert,crit,err,warning', 'Warning and worse'], ['notice,info,debug', 'Notice and below'], ['unknown', 'Not stated by the source']];
export const OS_OPTIONS = [['', 'Any OS'], ['linux', 'Linux'], ['windows', 'Windows'], ['macos', 'macOS']];
export const SOURCE_LABEL = { journald: 'systemd journal', syslog: 'Syslog file', auth: 'Auth log', windows_system: 'Windows System', windows_security: 'Windows Security', macos_security: 'macOS auth (unified log)', macos_system: 'macOS system (unified log)' };
export const sourceLabel = (s) => SOURCE_LABEL[s] || String(s || 'other');
export const OS_LABEL = { linux: 'Linux', windows: 'Windows', macos: 'macOS' };
export const osLabel = (s) => OS_LABEL[s] || String(s || 'unknown');

// status -> [label, badge tone, one-line meaning]. 'healthy' is only ever what the agent REPORTED; nothing else is called healthy.
export const STATUS = {
  healthy: ['Healthy', 'ok', 'The agent reports this source as configured and polled recently.'],
  collecting: ['Collecting, nothing yet', 'medium', 'Configured and polled, but no event has been read yet. A quiet source and a broken one look the same until something arrives.'],
  lagging: ['Lagging', 'medium', 'Events arrive long after they happened.'],
  limited: ['Limited', 'medium', 'Collected with reduced visibility (see the detail).'],
  stale: ['Stale', 'high', 'The agent has not reported on this source recently: nothing here describes the present.'],
  not_found: ['Not found', 'medium', 'The agent looked for this source and it does not exist on the host.'],
  permission_denied: ['Permission denied', 'high', 'The agent may not read this source: nothing is collected from it.'],
  error: ['Error', 'high', 'The collector reported an error: nothing can be assumed about this source.'],
  disabled: ['Disabled', 'low', 'Turned off in the agent configuration.'],
  not_applicable: ['Not on this host', 'low', 'The file does not exist, but another source of the same kind is collected, so this is expected.'],
  unsupported: ['Not supported here', 'low', 'The collector cannot read this source on this host.'],
  unreported: ['Health not reported', 'medium', 'Records exist, but the agent does not report collection health (an older agent), so its state cannot be confirmed.'],
  no_report: ['Nothing reported', 'high', 'The host is known, but its agent reports no system-log collection and nothing has been stored for it.'],
};
export const statusInfo = (s) => STATUS[s] || ['Unknown', 'medium', ''];
export const isProblem = (s) => s !== 'healthy' && s !== 'disabled' && s !== 'unsupported' && s !== 'not_applicable';

// page filter state (URL) -> the one query the list, the facets and the counts all use. Anything not recognised is dropped here; the API validates again.
export function sysQuery(f) {
  const q = {};
  if (f.from && f.to) { q.from = f.from; q.to = f.to; } else q.range = f.range || '24h';
  if (f.asset) q.asset = String(f.asset).slice(0, 200);
  if (OS_LABEL[f.os]) q.os = f.os;
  if (SOURCE_LABEL[f.source]) q.source = f.source;
  const lv = String(f.level || '').split(',').filter((x) => x === 'unknown' || LEVELS.includes(x)); if (lv.length) q.level = lv.join(',');
  if (/^[A-Za-z0-9._-]{1,32}$/.test(String(f.event_id || ''))) q.event_id = f.event_id;
  if (f.user) q.user = String(f.user).slice(0, 256);
  if (f.q) q.q = String(f.q).slice(0, 120);
  if (f.demo === 'hide' || f.demo === 'only') q.demo = f.demo;
  return q;
}
export function pageQuery(f) {
  const q = sysQuery(f); const lim = Number(f.limit);
  q.limit = [25, 50, 100, 200].includes(lim) ? lim : 50;
  q.offset = Math.max(0, Math.min(parseInt(f.offset || '0', 10) || 0, 10000));
  if (f.order === 'asc') q.order = 'asc';
  return q;
}

// What an empty or partial result means. kind: error | none_reporting | not_collecting | genuine_absence | results
export function resultState(d) {
  if (!d) return { kind: 'error', text: 'No answer from the server.' };
  if (d.rows && d.rows.length) return { kind: 'results', text: '' };
  if (d.coverage_error) return { kind: 'error', text: d.coverage_error };
  const c = d.coverage;
  if (!c || !c.hosts) return { kind: 'none_reporting', text: d.empty_note || 'No host has reported system-log collection or stored any system log. Nothing can be concluded about any host.' };
  if (c.hosts_not_healthy) return { kind: 'not_collecting', text: d.empty_note };
  return { kind: 'genuine_absence', text: d.empty_note };
}
export const stateTone = (k) => (k === 'genuine_absence' ? 'ok' : 'high');

// a short statement about freshness for one source row of the coverage table
export function freshness(s) {
  const bits = [];
  bits.push(s.last_event_age_min == null ? 'no event seen' : `newest event ${ageText(s.last_event_age_min)}`);
  if (s.reported === false) bits.push('agent does not report its polling');          // an older agent: "never polled" would claim something we do not know
  else bits.push(s.last_poll_age_min == null ? 'never polled' : `polled ${ageText(s.last_poll_age_min)}`);
  if (s.events_24h) {
    const win = s.lag_window_min ? (s.lag_window_min === 60 ? 'last hour' : `last ${s.lag_window_min} min`) : '';
    if (s.lag_p95_s != null) bits.push(`lag p95 ${lagSeconds(s.lag_p95_s)}${win ? ` (${win})` : ''}`);
    if (s.lag_p95_24h_s != null) bits.push(`${lagSeconds(s.lag_p95_24h_s)} over 24 h`);
  }
  return bits.join(', ');
}
export function ageText(min) {
  if (min == null) return 'never';
  if (min < 2) return 'just now';
  if (min < 120) return `${min} min ago`;
  if (min < 2880) return `${Math.round(min / 60)} h ago`;
  return `${Math.round(min / 1440)} d ago`;
}
export function lagSeconds(s) {
  s = Math.max(0, Math.round(Number(s) || 0));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  return `${Math.round(s / 3600)} h`;
}
// which hosts to show first: problems, worst first (the API already sorts); healthy ones fold away behind a count
export function splitHosts(hosts, showAll) {
  const bad = (hosts || []).filter((x) => x.status !== 'healthy');
  return { shown: showAll ? hosts || [] : bad, hidden: showAll ? 0 : (hosts || []).length - bad.length };
}
export function coverageHeadline(sum) {
  if (!sum || !sum.hosts) return 'No host has reported system-log collection.';
  const bs = sum.by_status || {}; const bad = sum.hosts - (bs.healthy || 0);
  return bad ? `${bad} of ${sum.hosts} host(s) are not fully collecting; ${bs.healthy || 0} report every source healthy.` : `All ${sum.hosts} host(s) report every source healthy (as reported by the agents, not independently verified).`;
}

const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const msOf = (t) => Date.parse(String(t).replace(' ', 'T') + (/[zZ]$/.test(String(t)) ? '' : 'Z'));
// pivots from one record: filters of the page are NOT lost (the page state lives in the URL; these open other pages or the same page with one more filter)
export function pivots(row, f, windowMin = 10) {
  const t = msOf(row.ts); const ok = Number.isFinite(t);
  const from = ok ? iso(t - windowMin * 60000) : '', to = ok ? iso(t + windowMin * 60000) : '';
  const enc = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== '' && v != null)).toString();
  const q = { asset: row.asset_id, from, to, demo: f && f.demo };
  return {
    host: `#/assets?${enc({ asset: row.asset_id })}`,
    alerts: `#/security-events?${enc(q)}`,
    sameHost: `#/syslogs?${enc({ ...sysQuery(f || {}), asset: row.asset_id })}`,
    hunt: `#/discover?${enc({ index: 'events', q: `hostname:"${String(row.hostname || '').replace(/"/g, '')}"`, asset: row.asset_id, from, to })}`,
  };
}
export const timeNote = (r) => (r.ts_source === 'clock_skew' ? 'Collection time used: the source clock was ahead of the server.' : r.ts_source === 'collected' ? 'Collection time used: the source gave no usable time.' : '');
export const NOT_PROOF = 'A system log record and the alerts next to it are observations to review. They are not evidence that anything malicious happened.';
export const RAW_NOTE = "The raw record is shown only to roles with the 'raw_logs' permission (analyst, admin). Viewing it is written to the audit log.";
export const SEARCH_NOTE = 'Search is a case-insensitive text match on the message. For field queries use Threat Hunting.';
