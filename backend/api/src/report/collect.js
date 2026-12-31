'use strict';
// Security reports: reading the stored data, one section at a time. Read-only. All values from the request are bound parameters; the only text put into SQL is made here from fixed lists.
// Unlike the dashboards, a report must never be quietly cut short, so every query asks ClickHouse to FAIL instead of returning part of an answer (STRICT). A part that fails is shown as
// "not available" with the reason; it is never shown as zero.
const ch = require('../ch');
const { BANDS } = require('../filters');
const M = require('./model');

const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const SEV_KEYS = [['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']];                 // drawn bottom to top
const bandSql = (c) => `multiIf(${c} >= 13, 'critical', ${c} >= 10, 'high', ${c} >= 7, 'medium', 'low')`;
const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, ' ') : s);
// stored values are looked up in these label lists: only a list's OWN entries count ("toString" or "constructor" as a stored action must print as itself)
const labelOf = (labels, v) => (Object.prototype.hasOwnProperty.call(labels, v) ? labels[v] : M.clip(v, 60));
/** -> (id, name) => the host name, with the asset id added when two different hosts in `rows` share that name */
function hostNamer(rows) {
  const ids = new Map(); for (const r of rows) { const n = r.hostname || r.asset_id; if (!ids.has(n)) ids.set(n, new Set()); ids.get(n).add(r.asset_id); }
  return (id, name, max = 90) => { const n = name || id || '(no host recorded)'; return ids.has(n) && ids.get(n).size > 1 && id !== n ? `${M.clip(n, max - 30)} (${M.clip(id, 26)})` : M.clip(n, max); };
}
const ROWS = { alerts: 60, incidents: 60, hosts: 80, agents: 80, response: 60 };      // listed rows per table (the counts above them are always complete); keeps the signed report under the 1 MB request limit

function reasonFor(e) {
  const s = String((e && e.message) || e);
  if (/UNKNOWN_TABLE|Code: 60\b|doesn't exist|does not exist|UNKNOWN_IDENTIFIER|Code: 47\b/i.test(s)) return 'the database is missing a table or column for it (a migration has not been applied)';
  if (/ACCESS_DENIED|Code: 497\b|Not enough privileges/i.test(s)) return "the API's database account is not allowed to read it";
  if (/TIMEOUT|Code: 159\b|TOO_MANY|Code: 158\b|Code: 396\b|MEMORY_LIMIT|Code: 241\b|abort/i.test(s)) return 'the query was too large to finish (choose a shorter period or fewer hosts)';
  return 'the data store returned an error';
}
async function attempt(fn) { try { return { data: await fn() }; } catch (e) { console.error('report query failed:', String(e.message).slice(0, 300)); return { error: reasonFor(e) }; } }

/** WHERE clause for one table. opts: ts (time column), ingest (freeze at generation time), asset, sev (level column), family, synthetic */
function scope(m, opts) {
  const c = []; const p = {};
  if (opts.ts) { p.t_from = ch.ts(new Date(m.window.from_ms)); p.t_to = ch.ts(new Date(m.window.to_ms)); c.push(`${opts.ts} >= {t_from:DateTime64(3)} AND ${opts.ts} <= {t_to:DateTime64(3)}`); }
  if (opts.ingest) { p.gen = ch.ts(new Date(m.generated_ms)); c.push(`${opts.ingest} <= {gen:DateTime64(3)}`); }
  if (opts.asset && m.filters.hosts.length) { p.hosts = m.filters.hosts.map((h) => h.id); c.push(`${opts.asset} IN {hosts:Array(String)}`); }
  if (opts.sev && m.filters.severity.length) c.push('(' + m.filters.severity.map((s) => `(${opts.sev} >= ${BANDS[s][0]} AND ${opts.sev} <= ${BANDS[s][1]})`).join(' OR ') + ')');
  if (opts.family && m.filters.families.length) { p.families = m.filters.families; c.push(`${opts.family} IN {families:Array(String)}`); }
  if (opts.synthetic && m.filters.demo === 'hide') c.push(`${opts.synthetic} = 0`);
  if (opts.synthetic && m.filters.demo === 'only') c.push(`${opts.synthetic} = 1`);
  return { sql: c.length ? c.join(' AND ') : '1', p };
}
const eventScope = (m, extra = {}) => scope(m, { ts: 'ts', ingest: 'ingest_ts', asset: 'asset_id', family: 'family', synthetic: 'synthetic', ...extra });
const alertScope = (m) => scope(m, { ts: 'ts', ingest: 'ingest_ts', asset: 'asset_id', sev: 'level', synthetic: 'synthetic' });
const bucketParams = (m) => ({ sz: M.bucketSeconds(m.window.from_ms, m.window.to_ms) });
const bucketSql = (c) => `intDiv(toUnixTimestamp(${c}) + ${M.OFFSET_S}, {sz:UInt32})`;
const sumBy = (rows, key) => { const o = new Map(); for (const r of rows) o.set(r[key], (o.get(r[key]) || 0) + Number(r.n)); return [...o].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))); };
const sevCounts = (rows) => { const o = Object.fromEntries(M.SEVERITIES.map((s) => [s, 0])); for (const r of rows) o[r.band] += Number(r.n); return o; };
const sevBars = (title, unit, counts, allowed) => M.bars({ title, unit, max: 4, items: M.SEVERITIES.filter((s) => !allowed.length || allowed.includes(s)).map((s) => ({ key: s, label: cap(s), value: counts[s] })),
  note: allowed.length && allowed.length < 4 ? `Severities not selected in the filter are not shown.` : '' });
const total = (rows) => rows.reduce((a, r) => a + Number(r.n), 0);
const gapNote = (m, since, what) => (since === null ? `No ${what} are stored at all, so a count of 0 here cannot show that nothing happened.`
  : since !== undefined && since > m.window.from_ms ? `The oldest stored record of ${what} is from ${M.fmtTime(since)}. There is no stored data for the part of the period before that.` : '');

/** the oldest stored record, to tell "no data" from zero. undefined = could not be checked */
async function dataSince() {
  const one = async (t) => { const r = await attempt(() => q(`SELECT toString(min(ts)) AS first, count() AS n FROM siem.${t}`)); return r.error ? undefined : Number(r.data[0].n) ? M.dbMs(r.data[0].first) : null; };
  const [events, alerts] = await Promise.all([one('events'), one('alerts')]);
  return { events, alerts };
}
/** names for the chosen hosts; an id that is not a known host is an error, never ignored */
async function resolveHosts(ids) {
  if (!ids.length) return [];
  const rows = await q('SELECT asset_id, anyLast(hostname) AS hostname FROM siem.assets WHERE asset_id IN {ids:Array(String)} GROUP BY asset_id', { ids });
  const by = new Map(rows.map((r) => [r.asset_id, r.hostname]));
  const missing = ids.find((i) => !by.has(i)); if (missing !== undefined) throw new M.Invalid(`Host "${M.clip(missing, 80)}" is not known to the platform`, 'hosts');
  return ids.map((id) => ({ id, name: M.clip(by.get(id) || id, 120) }));
}
async function filterOptions() {
  const [hosts, families] = await Promise.all([
    attempt(() => q('SELECT asset_id AS id, anyLast(hostname) AS name, anyLast(kind) AS kind, max(synthetic) AS synthetic FROM siem.assets GROUP BY asset_id ORDER BY lower(name), id LIMIT 2000')),
    attempt(() => q('SELECT family AS id, count() AS n FROM siem.events WHERE ts >= now() - INTERVAL 92 DAY GROUP BY family ORDER BY n DESC LIMIT 200')),
  ]);
  return { hosts: hosts.data || null, families: families.data || null, errors: [hosts.error ? `The host list is not available: ${hosts.error}.` : '', families.error ? `The list of event types is not available: ${families.error}.` : ''].filter(Boolean) };
}

// ------------------------------------------------------------------ sections
async function events(m) {
  const s = eventScope(m); const since = m.data_since.events;
  const grid = await attempt(() => q(`SELECT ${bucketSql('ts')} AS k, family, ${bandSql('severity')} AS band, count() AS n FROM siem.events WHERE ${s.sql} GROUP BY k, family, band`, { ...s.p, ...bucketParams(m) }));
  if (grid.error) return M.failedSection('events', grid.error, 'Security events');
  const hosts = await attempt(() => q(`SELECT asset_id, anyLast(hostname) AS hostname, count() AS n FROM siem.events WHERE ${s.sql} GROUP BY asset_id ORDER BY n DESC, asset_id`, s.p));
  const rows = grid.data; const n = total(rows); const sev = sevCounts(rows); const fam = sumBy(rows, 'family');
  const blocks = [];
  const gap = gapNote(m, since, 'events'); if (gap) blocks.push(M.noteBlock(gap, 'warn'));
  blocks.push(M.kpis([{ label: 'Events', value: since === null ? null : n }, { label: 'Critical severity', value: since === null ? null : sev.critical }, { label: 'High severity', value: since === null ? null : sev.high }, { label: 'Event types seen', value: since === null ? null : fam.length }]));
  blocks.push(M.timeseries({ title: 'Event volume over time, by severity', unit: 'events', window: m.window, since_ms: since, keys: SEV_KEYS, rows: rows.map((r) => ({ k: r.k, key: r.band, n: r.n })) }));
  blocks.push(sevBars('Events by severity', 'events', sev, []));
  blocks.push(M.noteBlock('Event severity comes from detection rules and checks. "Low" (0-6) includes events that matched no rule.'));
  blocks.push(M.table({ title: 'Events by type', columns: [{ label: 'Event type', w: 5 }, { label: 'Events', w: 2, align: 'right' }, { label: 'Share', w: 2, align: 'right' }], rows: fam.map(([k, v]) => [k, M.num(v), n ? ((100 * v) / n).toFixed(1) + '%' : '0%']), empty: 'No events matched.' }));
  if (hosts.error) blocks.push(M.unavailable('Events by host', hosts.error));
  else { const nm = hostNamer(hosts.data); blocks.push(M.bars({ title: 'Hosts with the most events', unit: 'events', items: hosts.data.map((r) => ({ label: nm(r.asset_id, r.hostname), value: r.n })), empty: 'No events matched.' })); }
  const summary = [];
  if (since === null) summary.push('Security events: no events are stored at all, so no event figure can be given.');
  else {
    summary.push(`${M.plural(n, 'security event')} matched the filters${n ? `: ${M.num(sev.critical)} critical, ${M.num(sev.high)} high, ${M.num(sev.medium)} medium and ${M.num(sev.low)} low severity` : ''}.${gap ? ' Stored data does not cover the whole period.' : ''}`);
    if (n && fam.length) summary.push(`The most common event type was "${fam[0][0]}" (${M.num(fam[0][1])} of ${M.num(n)}).`);
  }
  return M.sectionResult('events', { headline: [{ label: 'Security events', value: since === null ? null : n }], summary, blocks, matched: n });
}

const alertBase = (s, gen) => `FROM (SELECT * FROM siem.alerts FINAL WHERE ${s.sql}) AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status WHERE updated_ts <= ${gen} GROUP BY alert_id) AS s ON s.alert_id = a.alert_id`;
async function alerts(m) {
  const s = alertScope(m); const since = m.data_since.alerts; const base = alertBase(s, '{gen:DateTime64(3)}');
  const grid = await attempt(() => q(`SELECT ${bucketSql('a.ts')} AS k, ${bandSql('a.level')} AS band, count() AS n ${base} GROUP BY k, band`, { ...s.p, ...bucketParams(m) }));
  if (grid.error) return M.failedSection('alerts', grid.error, 'Alerts');
  const [status, rules, tactics, sources, list] = await Promise.all([
    attempt(() => q(`SELECT if(s.st = '', 'new', s.st) AS status, count() AS n ${base} GROUP BY status ORDER BY n DESC`, s.p)),
    attempt(() => q(`SELECT rule_id, any(description) AS description, max(level) AS top_level, count() AS n, uniqExact(asset_id) AS hosts FROM siem.alerts FINAL WHERE ${s.sql} GROUP BY rule_id ORDER BY n DESC, rule_id`, s.p)),
    attempt(() => q(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n FROM siem.alerts FINAL WHERE ${s.sql} GROUP BY k ORDER BY n DESC, k`, s.p)),
    attempt(() => q(`SELECT source AS k, count() AS n FROM siem.alerts FINAL WHERE ${s.sql} GROUP BY k ORDER BY n DESC, k`, s.p)),
    attempt(() => q(`SELECT toString(a.ts) AS at, a.level AS level, a.rule_id AS rule_id, a.description AS description, a.hostname AS hostname, a.asset_id AS asset_id, if(s.st = '', 'new', s.st) AS status ${base} ORDER BY a.level DESC, a.ts DESC, a.alert_id LIMIT ${ROWS.alerts}`, s.p)),
  ]);
  const rows = grid.data; const n = total(rows); const sev = sevCounts(rows); const blocks = [];
  const gap = gapNote(m, since, 'alerts'); if (gap) blocks.push(M.noteBlock(gap, 'warn'));
  const selected = (k) => !m.filters.severity.length || m.filters.severity.includes(k);
  blocks.push(M.kpis([{ label: 'Alerts', value: since === null ? null : n }, ...M.SEVERITIES.filter(selected).map((k) => ({ label: cap(k), value: since === null ? null : sev[k] }))]));
  blocks.push(M.timeseries({ title: 'Alerts over time, by severity', unit: 'alerts', window: m.window, since_ms: since, keys: SEV_KEYS.filter(([k]) => selected(k)), rows: rows.map((r) => ({ k: r.k, key: r.band, n: r.n })) }));
  blocks.push(sevBars('Alerts by severity', 'alerts', sev, m.filters.severity));
  const part = (r, title, make) => blocks.push(r.error ? M.unavailable(title, r.error) : make(r.data));
  part(status, 'Alerts by triage status', (d) => M.bars({ title: 'Alerts by triage status', unit: 'alerts', items: d.map((r) => ({ label: cap(r.status), value: r.n })), note: 'Status as it was when the report was generated.', empty: 'No alerts matched.' }));
  part(sources, 'Alerts by detection source', (d) => M.bars({ title: 'Alerts by detection source', unit: 'alerts', items: d.map((r) => ({ label: r.k || '(not recorded)', value: r.n })), empty: 'No alerts matched.' }));
  part(tactics, 'MITRE ATT&CK tactics', (d) => M.bars({ title: 'MITRE ATT&CK tactics', unit: 'alerts', otherTotal: false, items: d.map((r) => ({ label: r.k, value: r.n })), note: 'An alert can map to several tactics or to none, so these do not add up to the alert total.', empty: 'No matching alert carries a MITRE ATT&CK tactic.' }));
  part(rules, 'Rules that raised the most alerts', (d) => M.table({ title: 'Rules that raised the most alerts', total: d.length, order: 'most alerts first',
    columns: [{ label: 'Rule', w: 2.2 }, { label: 'Description', w: 5 }, { label: 'Highest level', w: 1.5, align: 'right' }, { label: 'Alerts', w: 1.3, align: 'right' }, { label: 'Hosts', w: 1, align: 'right' }],
    rows: d.slice(0, 15).map((r) => [M.clip(r.rule_id, 60), M.clip(r.description, 160), r.top_level, M.num(r.n), M.num(r.hosts)]), empty: 'No alerts matched.' }));
  const alertHost = hostNamer(list.data || []);
  part(list, 'Alert list', (d) => M.table({ title: 'Alerts, most severe first', total: n, order: 'highest level first, then newest',
    columns: [{ label: 'Time (IST)', w: 2.4 }, { label: 'Severity', w: 1.4 }, { label: 'Alert', w: 4.6 }, { label: 'Host', w: 2.4 }, { label: 'Status', w: 1.6 }],
    rows: d.map((r) => [M.fmtDb(r.at), `${cap(bandName(r.level))} (${r.level})`, `${M.clip(r.description, 150)} [${M.clip(r.rule_id, 40)}]`, alertHost(r.asset_id, r.hostname, 80), cap(r.status)]), empty: 'No alerts matched.' }));
  const summary = [];
  if (since === null) summary.push('Alerts: no alerts are stored at all, so no alert figure can be given.');
  else {
    summary.push(`${M.plural(n, 'alert')} matched the filters${n ? ': ' + M.SEVERITIES.filter(selected).map((k) => `${M.num(sev[k])} ${k}`).join(', ') : ''}.${gap ? ' Stored data does not cover the whole period.' : ''}`);
    if (n && status.data) { const fresh = Number((status.data.find((r) => r.status === 'new') || {}).n || 0); summary.push(`${M.num(fresh)} of those alerts had no triage status recorded (new) when the report was generated.`); }
    if (n && rules.data && rules.data[0]) summary.push(`The rule that raised the most alerts was ${M.clip(rules.data[0].rule_id, 60)}, "${M.clip(rules.data[0].description, 120)}" (${M.num(rules.data[0].n)}).`);
  }
  return M.sectionResult('alerts', { headline: [{ label: 'Alerts', value: since === null ? null : n }, ...(selected('critical') || selected('high') ? [{ label: ['critical', 'high'].filter(selected).map(cap).join(' + ') + ' alerts', value: since === null ? null : (selected('critical') ? sev.critical : 0) + (selected('high') ? sev.high : 0) }] : [])], summary, blocks, matched: n });
}
const bandName = (l) => (l >= 13 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : 'low');

/** the incidents the filters select, as a FROM clause that every incident figure shares */
function incidentBase(m) {
  const inner = scope(m, { ts: 'last_ts', synthetic: 'synthetic' }); const p = { ...inner.p, gen: ch.ts(new Date(m.generated_ms)) }; const outer = ['1'];
  if (m.filters.hosts.length) { p.hosts = m.filters.hosts.map((h) => h.id); outer.push('i.incident_id IN (SELECT incident_id FROM siem.incident_members WHERE asset_id IN {hosts:Array(String)})'); }
  if (m.filters.incident_status.length) { p.statuses = m.filters.incident_status; outer.push("if(s.a_status = '', 'new', s.a_status) IN {statuses:Array(String)}"); }
  return { sql: `FROM (SELECT incident_id, title, severity, confidence, alert_count, first_ts, last_ts FROM siem.incidents FINAL WHERE merged_into = '' AND ${inner.sql}) AS i
    LEFT JOIN (SELECT incident_id, argMax(new_status, ts) AS a_status FROM siem.incident_actions WHERE new_status != '' AND ts <= {gen:DateTime64(3)} GROUP BY incident_id) AS s ON s.incident_id = i.incident_id WHERE ${outer.join(' AND ')}`, p };
}
async function incidents(m) {
  const b = incidentBase(m);
  const grid = await attempt(() => q(`SELECT ${bucketSql('i.last_ts')} AS k, i.severity AS sev, if(s.a_status = '', 'new', s.a_status) AS status, count() AS n ${b.sql} GROUP BY k, sev, status`, { ...b.p, ...bucketParams(m) }));
  if (grid.error) return M.failedSection('incidents', grid.error, 'Incidents');
  const list = await attempt(() => q(`SELECT i.incident_id AS id, i.title AS title, i.severity AS sev, i.confidence AS confidence, i.alert_count AS alert_count, toString(i.first_ts) AS first_at, toString(i.last_ts) AS last_at, if(s.a_status = '', 'new', s.a_status) AS status ${b.sql}
    ORDER BY indexOf(['low','medium','high','critical'], i.severity) DESC, i.last_ts DESC, i.incident_id LIMIT ${ROWS.incidents}`, b.p));
  const rows = grid.data; const n = total(rows); const sev = Object.fromEntries(M.SEVERITIES.map((k) => [k, 0])); for (const r of rows) if (sev[r.sev] !== undefined) sev[r.sev] += Number(r.n);
  const st = Object.fromEntries(M.INCIDENT_STATUSES.map((k) => [k, 0])); for (const r of rows) st[r.status] = (st[r.status] || 0) + Number(r.n);
  const open = st.new + st.investigating + st.escalated; const chosen = (k) => !m.filters.incident_status.length || m.filters.incident_status.includes(k);
  const blocks = [
    M.noteBlock('An incident is in this report when its latest activity falls in the period. Status is as it was when the report was generated. The alert severity filter does not apply to incidents: an incident has its own severity.'),
    M.kpis([{ label: 'Incidents', value: n }, { label: 'Still open (new, investigating, escalated)', value: open }, { label: 'Critical', value: sev.critical }, { label: 'High', value: sev.high }]),
    M.timeseries({ title: 'Incident trend: incidents by time of latest activity', unit: 'incidents', window: m.window, keys: SEV_KEYS, rows: rows.map((r) => ({ k: r.k, key: r.sev, n: r.n })), note: 'Each incident is counted once, at its latest activity. A zero here means no stored incident, which does not show that the correlation engine was running.' }),
    M.bars({ title: 'Incidents by status', unit: 'incidents', max: 5, items: M.INCIDENT_STATUSES.filter(chosen).map((k) => ({ label: cap(k), value: st[k] })) }),
    sevBars('Incidents by severity', 'incidents', sev, []),
  ];
  blocks.push(list.error ? M.unavailable('Incident list', list.error) : M.table({ title: 'Incidents, most severe first', total: n, order: 'most severe first, then latest activity',
    columns: [{ label: 'Incident', w: 4.6 }, { label: 'Severity', w: 1.4 }, { label: 'Confidence', w: 1.75 }, { label: 'Status', w: 1.7 }, { label: 'Alerts', w: 1, align: 'right' }, { label: 'First activity (IST)', w: 2.3 }, { label: 'Latest activity (IST)', w: 2.3 }],
    rows: list.data.map((r) => [`${M.clip(r.title, 150)} [${M.clip(r.id, 40)}]`, cap(r.sev), cap(r.confidence), cap(r.status), M.num(r.alert_count), M.fmtDb(r.first_at), M.fmtDb(r.last_at)]), empty: 'No incidents matched.' }));
  const summary = [`${M.plural(n, 'incident')} had activity in the period${n ? `: ${M.num(open)} still open and ${M.num(n - open)} resolved or dismissed; ${M.num(sev.critical)} critical and ${M.num(sev.high)} high` : ''}.`];
  return M.sectionResult('incidents', { headline: [{ label: 'Incidents', value: n }], summary, blocks, matched: n });
}

async function hosts(m) {
  const s = alertScope(m);
  const al = await attempt(() => q(`SELECT asset_id, anyLast(hostname) AS hostname, count() AS n, countIf(level >= 13) AS critical, countIf(level >= 10 AND level < 13) AS high, toString(max(ts)) AS last_alert FROM siem.alerts FINAL WHERE ${s.sql} GROUP BY asset_id`, s.p));
  if (al.error) return M.failedSection('hosts', al.error, 'Affected hosts');
  const b = incidentBase(m); const memberHosts = m.filters.hosts.length ? 'AND asset_id IN {hosts:Array(String)}' : '';
  const inc = await attempt(() => q(`SELECT asset_id, anyLast(hostname) AS hostname, uniqExact(incident_id) AS n FROM siem.incident_members FINAL WHERE incident_id IN (SELECT i.incident_id ${b.sql}) ${memberHosts} GROUP BY asset_id`, b.p));
  const by = new Map();
  for (const r of al.data) by.set(r.asset_id, { id: r.asset_id, name: r.hostname, alerts: Number(r.n), critical: Number(r.critical), high: Number(r.high), last: r.last_alert, incidents: inc.error ? null : 0 });
  for (const r of inc.data || []) { const x = by.get(r.asset_id) || { id: r.asset_id, name: r.hostname, alerts: 0, critical: 0, high: 0, last: '', incidents: 0 }; x.incidents = Number(r.n); by.set(r.asset_id, x); }
  const all = [...by.values()].filter((x) => x.id !== ''); const unnamed = by.get('');
  all.sort((a, c) => c.critical - a.critical || c.high - a.high || c.alerts - a.alerts || (c.incidents || 0) - (a.incidents || 0) || a.id.localeCompare(c.id));
  const listed = all.slice(0, ROWS.hosts); let ev = { data: [] };
  if (listed.length) { const es = eventScope(m, { asset: null }); ev = await attempt(() => q(`SELECT asset_id, count() AS n FROM siem.events WHERE ${es.sql} AND asset_id IN {listed:Array(String)} GROUP BY asset_id`, { ...es.p, listed: listed.map((x) => x.id) })); }
  const events_ = new Map((ev.data || []).map((r) => [r.asset_id, Number(r.n)]));
  const blocks = [M.noteBlock(`A host is "affected" when at least one alert that matches the filters was raised on it${inc.error ? '' : ', or it appears in a matching incident'}.`)];
  if (inc.error) blocks.push(M.unavailable('Incident counts per host', inc.error + '. Hosts that appear only in incidents are therefore not counted here'));
  if (ev.error) blocks.push(M.unavailable('Event counts per host', ev.error));
  blocks.push(M.kpis([{ label: 'Affected hosts', value: all.length }, { label: 'With critical alerts', value: m.filters.severity.length && !m.filters.severity.includes('critical') ? null : all.filter((x) => x.critical).length, note: m.filters.severity.length && !m.filters.severity.includes('critical') ? 'excluded by the severity filter' : '' }, { label: 'In an incident', value: inc.error ? null : all.filter((x) => x.incidents).length }]));
  const named = hostNamer(all.map((x) => ({ asset_id: x.id, hostname: x.name })));
  blocks.push(M.bars({ title: 'Affected hosts with the most alerts', unit: 'alerts', items: all.filter((x) => x.alerts).sort((a, c) => c.alerts - a.alerts || a.id.localeCompare(c.id)).map((x) => ({ label: named(x.id, x.name), value: x.alerts })), empty: 'No host has a matching alert.' }));
  blocks.push(M.table({ title: 'Affected hosts', total: all.length, order: 'most critical and high alerts first',
    columns: [{ label: 'Host', w: 4 }, { label: 'Alerts', w: 1.2, align: 'right' }, { label: 'Critical', w: 1.2, align: 'right' }, { label: 'High', w: 1, align: 'right' }, { label: 'Incidents', w: 1.4, align: 'right' }, { label: 'Events', w: 1.4, align: 'right' }, { label: 'Latest alert (IST)', w: 2.5 }],
    rows: listed.map((x) => [named(x.id, x.name, 100), M.num(x.alerts), M.num(x.critical), M.num(x.high), x.incidents === null ? 'Not available' : M.num(x.incidents), ev.error ? 'Not available' : M.num(events_.get(x.id) || 0), x.last ? M.fmtDb(x.last) : 'No matching alert']), empty: 'No host was affected.' }));
  if (unnamed) blocks.push(M.noteBlock(`${M.plural(unnamed.alerts, 'matching alert')} and ${unnamed.incidents === null ? 'an unknown number of' : M.num(unnamed.incidents)} incidents have no host recorded. They are counted in their own sections but are not a host here.`));
  const top = all[0];
  const summary = [`${M.plural(all.length, 'host')} ${all.length === 1 ? 'was' : 'were'} affected.${top && top.alerts ? ` ${named(top.id, top.name, 80)} ranks first by critical, then high, then all alerts (${M.num(top.critical)} critical, ${M.num(top.high)} high, ${M.num(top.alerts)} in total).` : ''}${inc.error ? ' Incident membership could not be checked.' : ''}`];
  return M.sectionResult('hosts', { headline: [{ label: 'Affected hosts', value: all.length }], summary, blocks, matched: all.length });
}

async function agents(m) {
  const a = scope(m, { asset: 'asset_id' }); const demo = m.filters.demo === 'hide' ? 'HAVING max(synthetic) = 0' : m.filters.demo === 'only' ? 'HAVING max(synthetic) = 1' : '';
  const assets = await attempt(() => q(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(agent_version) AS agent_version, anyLast(collector) AS collector, toString(min(first_seen)) AS first_at,
      toString(max(last_seen)) AS seen_at, toString(max(last_heartbeat)) AS heartbeat_at FROM siem.assets WHERE ${a.sql} GROUP BY asset_id ${demo} ORDER BY asset_id`, a.p));
  if (assets.error) return M.failedSection('agents', assets.error, 'Hosts and collectors');
  const es = eventScope(m, { family: null });
  const ev = await attempt(() => q(`SELECT asset_id, count() AS n, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.events WHERE ${es.sql} GROUP BY asset_id`, es.p));
  const e = new Map((ev.data || []).map((r) => [r.asset_id, r])); const since = m.data_since.events; const noEv = ev.error || since === null;
  const status = (ms) => { const age = ms === null ? Infinity : (m.generated_ms - ms) / 60000; return age < 15 ? 'online' : age < 1440 ? 'stale' : 'offline'; };       // the same rule as the Hosts page
  const list = assets.data.map((r) => ({ ...r, status: status(M.dbMs(r.seen_at)), ev: e.get(r.asset_id) }));
  list.sort((x, y) => Number((y.ev || {}).n || 0) - Number((x.ev || {}).n || 0) || String(x.hostname).localeCompare(String(y.hostname)));
  const count = (k) => list.filter((x) => x.status === k).length; const reporting = list.filter((x) => x.ev).length;
  const blocks = [M.noteBlock(`Two kinds of figure are shown. "Events in period" and the first and latest event times cover the chosen period. Status, version, last seen and last check-in are the CURRENT values at ${M.fmtTime(m.generated_ms)}; the platform keeps no history of them. Check-ins (heartbeats) are not stored one by one, so past downtime cannot be reconstructed. The event type and severity filters do not apply here.`)];
  const gap = gapNote(m, since, 'events'); if (gap) blocks.push(M.noteBlock(gap, 'warn'));
  if (ev.error) blocks.push(M.unavailable('Events received per host in the period', ev.error));
  blocks.push(M.kpis([{ label: 'Hosts and collectors known', value: list.length }, { label: 'Sent events in the period', value: noEv ? null : reporting }, { label: 'No stored events in the period', value: noEv ? null : list.length - reporting }, { label: 'Online at generation', value: count('online') }]));
  blocks.push(M.bars({ title: 'Current status when the report was generated', unit: 'hosts and collectors', max: 3, items: [['online', 'Online (seen in the last 15 minutes)'], ['stale', 'Stale (seen in the last 24 hours)'], ['offline', 'Offline (not seen for 24 hours or more)']].map(([k, l]) => ({ label: l, value: count(k) })), empty: 'No hosts are known.' }));
  const agentName = hostNamer(list);
  blocks.push(M.table({ title: 'Agent and collector activity', total: list.length, order: 'most events first',
    columns: [{ label: 'Host', w: 3 }, { label: 'Agent / collector', w: 2.1 }, { label: 'Events in period', w: 1.5, align: 'right' }, { label: 'First event (IST)', w: 2.2 }, { label: 'Latest event (IST)', w: 2.2 }, { label: 'Status now', w: 1.3 }, { label: 'Last check-in (IST)', w: 2.2 }],
    rows: list.slice(0, ROWS.agents).map((x) => [agentName(x.asset_id, x.hostname), M.clip(x.agent_version ? `agent ${x.agent_version}` : x.collector || '', 40), noEv ? 'Not available' : M.num((x.ev || {}).n || 0),
      noEv ? 'Not available' : x.ev ? M.fmtDb(x.ev.first_at) : 'No stored event', noEv ? 'Not available' : x.ev ? M.fmtDb(x.ev.last_at) : 'No stored event', cap(x.status), M.fmtDb(x.heartbeat_at)]), empty: 'No hosts match.' }));
  const summary = [noEv ? `${M.plural(list.length, 'host or collector', 'hosts and collectors')} known; how many sent events in the period is not available.` : `${M.num(reporting)} of ${M.plural(list.length, 'known host or collector', 'known hosts and collectors')} had stored events in the period. When the report was generated, ${M.num(count('online'))} ${count('online') === 1 ? 'was' : 'were'} online, ${M.num(count('stale'))} stale and ${M.num(count('offline'))} offline.`];
  return M.sectionResult('agents', { headline: [{ label: 'Hosts that sent events', value: noEv ? null : reporting }], summary, blocks, matched: list.length });
}

const ACTION_LABEL = { collect_forensics: 'Collect forensic triage', block_ip: 'Block IP at the perimeter', disable_account: 'Disable user account', isolate_host: 'Isolate host from network', kill_process: 'Terminate process' };
const ANALYST_LABEL = { review: 'Review started', escalate: 'Escalated', dismiss: 'Dismissed', resolve: 'Resolved', reopen: 'Reopened', correct: 'Assessment corrected', note: 'Note added', feedback: 'Analysis feedback', assign: 'Owner changed', set_due: 'Due date changed' };
async function response(m) {
  const s = scope(m, { ts: 'created_ts', ingest: 'created_ts', asset: 'asset_id', synthetic: 'synthetic' });
  const counts = await attempt(() => q(`SELECT action, status, count() AS n FROM siem.response_actions FINAL WHERE ${s.sql} GROUP BY action, status`, s.p));
  const ia = scope(m, { ts: 'ts', ingest: 'ts' });
  const onHosts = m.filters.hosts.length ? ' AND incident_id IN (SELECT incident_id FROM siem.incident_members WHERE asset_id IN {hosts:Array(String)})' : '';
  const analyst = await attempt(() => q(`SELECT action, count() AS n FROM siem.incident_actions WHERE ${ia.sql}${onHosts} GROUP BY action ORDER BY n DESC, action`, { ...ia.p, ...(m.filters.hosts.length ? { hosts: m.filters.hosts.map((h) => h.id) } : {}) }));
  const blocks = []; const summary = []; let n = null;
  if (counts.error) { blocks.push(M.unavailable('Response actions', counts.error)); summary.push(`Response actions: not available, because ${counts.error}. No figure is given for them.`); }
  else {
    const list = await attempt(() => q(`SELECT toString(created_ts) AS at, toString(updated_ts) AS updated_at, action, target, status, impact, requested_by, decided_by, completed_by, hostname FROM siem.response_actions FINAL WHERE ${s.sql} ORDER BY created_ts DESC, action_id LIMIT ${ROWS.response}`, s.p));
    const rows = counts.data; n = total(rows); const st = new Map(sumBy(rows, 'status')); const get = (k) => st.get(k) || 0;
    blocks.push(M.noteBlock('The platform never carries out a response action itself. It records requests, approvals and what a person reported as done. Actions are chosen by the time they were requested; status is as it was when the report was generated.'));
    if (m.filters.hosts.length) {
      const o = scope(m, { ts: 'created_ts', ingest: 'created_ts', synthetic: 'synthetic' }); const none = await attempt(() => q(`SELECT count() AS n FROM siem.response_actions FINAL WHERE ${o.sql} AND asset_id = ''`, o.p));
      blocks.push(M.noteBlock(none.error ? 'Actions that name no host are not included, because of the host filter. How many there are could not be checked.' : `Because of the host filter, ${M.plural(none.data[0].n, 'action')} in this period that name no host ${Number(none.data[0].n) === 1 ? 'is' : 'are'} not included.`, 'warn'));
    }
    blocks.push(M.kpis([{ label: 'Actions requested', value: n }, { label: 'Recorded as completed', value: get('completed') }, { label: 'Waiting for approval', value: get('requested') }, { label: 'Approved, not yet done', value: get('approved') }]));
    blocks.push(M.bars({ title: 'Response actions by status', unit: 'actions', items: sumBy(rows, 'status').map(([k, v]) => ({ label: cap(k), value: v })), empty: 'No response actions were requested.' }));
    blocks.push(M.bars({ title: 'Response actions by type', unit: 'actions', items: sumBy(rows, 'action').map(([k, v]) => ({ label: labelOf(ACTION_LABEL, k), value: v })), empty: 'No response actions were requested.' }));
    blocks.push(list.error ? M.unavailable('Response action list', list.error) : M.table({ title: 'Response actions, newest first', total: n, order: 'newest first',
      columns: [{ label: 'Requested (IST)', w: 2.2 }, { label: 'Action', w: 2.3 }, { label: 'Target', w: 2.6 }, { label: 'Status', w: 1.4 }, { label: 'Requested by', w: 1.6 }, { label: 'Decided by', w: 1.6 }, { label: 'Completion recorded by', w: 1.8 }],
      rows: list.data.map((r) => [M.fmtDb(r.at), labelOf(ACTION_LABEL, r.action), M.clip(r.target, 100) + (r.hostname && r.hostname !== r.target ? ` (on ${M.clip(r.hostname, 60)})` : ''), cap(r.status), M.clip(r.requested_by, 60), M.clip(r.decided_by, 60) || 'No decision recorded', M.clip(r.completed_by, 60) || 'Not recorded as done']), empty: 'No response actions were requested.' }));
    summary.push(`${M.plural(n, 'response action')} ${n === 1 ? 'was' : 'were'} requested${n ? `: ${M.num(get('completed'))} recorded as completed, ${M.num(get('requested'))} waiting for approval and ${M.num(get('approved'))} approved but not yet recorded as done` : ''}.`);
  }
  if (analyst.error) blocks.push(M.unavailable('Analyst actions on incidents', analyst.error));
  else blocks.push(M.table({ title: 'Analyst actions on incidents in the period', columns: [{ label: 'Action', w: 5 }, { label: 'Times recorded', w: 2, align: 'right' }], rows: analyst.data.map((r) => [labelOf(ANALYST_LABEL, r.action), M.num(r.n)]),
    note: `Every action on any incident${m.filters.hosts.length ? ' that involves the chosen hosts' : ''} is counted by when it was recorded. The incident status and demo filters do not apply.`, empty: 'No analyst actions were recorded.' }));
  return M.sectionResult('response', { headline: [{ label: 'Response actions requested', value: n }], summary, blocks, matched: (n || 0) + total(analyst.data || []) });
}

const BUILD = { events, alerts, incidents, hosts, agents, response };
module.exports = { BUILD, dataSince, resolveHosts, filterOptions, scope, reasonFor, ROWS };
