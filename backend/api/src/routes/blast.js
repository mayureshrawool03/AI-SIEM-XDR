'use strict';
// Blast Radius page (sidebar): which entities are named by the records of MORE THAN ONE incident in a time range. The graph of one incident is GET /incident/:id/blast (routes/investigation.js);
// the incident list is GET /incidents. This file adds only the cross-incident view, and only from stored incident members:
//   * an entity is "shared" when alerts of two or more different incidents name the same host, account or address. That is a fact about the records. It does not show that the incidents are
//     related, that one attack caused them, or that anything spread from one to the other; the page says so.
//   * nothing is inferred from traffic, the inventory or time: no record of an incident, no row here.
const ch = require('../ch');
const audit = require('../audit');
const B = require('../incident/blast');
const M = require('../recommend/model');

const DAYS = { '24h': 1, '7d': 7, '30d': 30 };
const missing = (e) => /UNKNOWN_TABLE|Code: 60\b|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const KINDS = [['host', 'm.asset_id', "any(m.hostname)", 'Host'], ['account', 'm.user', 'any(m.user)', 'Account'], ['address', 'm.src_ip', 'any(m.src_ip)', 'Network address (as source)'], ['address', 'm.dst_ip', 'any(m.dst_ip)', 'Network address (as destination)']];
const EMPTY = new Set(['', '0.0.0.0', '::', '-', '127.0.0.1', '::1']);

/** one SELECT per entity kind: [entity, label, incidents, count] for entities named by at least `min` incidents of the window. Aliases never reuse a column name. */
const sharedSql = (expr, labelExpr) => `SELECT ${expr} AS ent, ${labelExpr} AS lbl, groupUniqArray(10)(m.incident_id) AS inc_ids, uniqExact(m.incident_id) AS inc_n
  FROM (SELECT * FROM siem.incident_members FINAL WHERE incident_id IN (SELECT incident_id FROM siem.incidents FINAL WHERE merged_into = '' AND last_ts >= now() - INTERVAL {d:UInt32} DAY)) AS m
  WHERE ${expr} != '' GROUP BY ent HAVING inc_n >= {min:UInt32} ORDER BY inc_n DESC, ent LIMIT {lim:UInt32}`;

// the alerts of incidents that name ONE entity (a host by asset id or exact host name, an account by exact name, an address by exact IP), newest first
const MEMBER_COLS = 'incident_id, alert_id, toString(ts) AS at, rule_id, level, source, asset_id, hostname, user, src_ip, dst_ip, process, description, event_ids, mitre_ids, mitre_tactics';
const entityWhere = { host: '(asset_id = {id:String} OR lower(hostname) = lower({id:String}))', account: 'lower(user) = lower({id:String})', address: '(src_ip = {id:String} OR dst_ip = {id:String})' };
const memberSql = (type) => `SELECT ${MEMBER_COLS} FROM siem.incident_members FINAL WHERE ${entityWhere[type]} AND ts >= now() - INTERVAL {d:UInt32} DAY
  AND incident_id IN (SELECT incident_id FROM siem.incidents FINAL WHERE merged_into = '') ORDER BY ts DESC LIMIT {lim:UInt32}`;
const ENTITY_ID = /^[A-Za-z0-9._:@\-\/ ]{1,200}$/;

module.exports = (app, h) => {
  app.get('/blast/shared', ...h('read', async (req) => {
    const range = DAYS[req.query.range] ? String(req.query.range) : '7d'; const lim = Math.min(Math.max(parseInt(req.query.limit || '30', 10) || 30, 1), 100); const params = { d: DAYS[range], min: 2, lim };
    const out = []; const notes = [];
    try {
      for (const [type, expr, label, typeLabel] of KINDS) {
        const rows = await ch.query(sharedSql(expr, label), params);
        for (const r of rows) { if (type === 'address' && EMPTY.has(String(r.ent))) continue; out.push({ type, type_label: typeLabel, value: String(r.ent), label: String(r.lbl || r.ent).slice(0, 120), incidents: (r.inc_ids || []).slice(0, 10).map(String), incident_count: Number(r.inc_n) }); }
      }
    } catch (e) {
      if (missing(e)) return { __status: 503, error: 'incidents are not set up yet: apply migration 009 (db/clickhouse/migrations/009_incidents.sql) and its grants' };
      console.error('blast: shared entities could not be read:', String(e.message).slice(0, 200)); return { __status: 502, error: 'The shared entities could not be read from the database. Try again; the incident list and each incident\'s own graph are unaffected.' };
    }
    out.sort((a, b) => b.incident_count - a.incident_count || a.type.localeCompare(b.type) || a.value.localeCompare(b.value));
    audit.log(req, 'blast.shared', range, `${out.length} shared entit${out.length === 1 ? 'y' : 'ies'}`);
    return { range, entities: out.slice(0, lim * 2), total: out.length, notes,
      note: 'An entity is listed when alerts of two or more different incidents name it. That is a fact about the stored records. It does not show that the incidents are related, that one attack caused them, or that anything spread between them.' };
  }));
  module.exports.registerEntity(app, h);
};
module.exports._pure = { sharedSql, KINDS, DAYS, memberSql, entityWhere };
module.exports.registerEntity = (app, h) => {
  // the graph around one host, account or address: GET /blast/entity?type=host|account|address&id=&range=24h|7d|30d&limit=
  app.get('/blast/entity', ...h('read', async (req) => {
    const type = String(req.query.type || ''); const id = String(req.query.id || '').trim(); const range = DAYS[req.query.range] ? String(req.query.range) : '7d';
    if (!B.CENTER_TYPES.includes(type)) return { __status: 400, error: 'type must be one of ' + B.CENTER_TYPES.join(', ') };
    if (!ENTITY_ID.test(id)) return { __status: 400, error: 'id must be 1-200 characters: letters, digits and . _ : @ - / space' };
    const notes = []; const soft = async (label, fn, dflt) => { try { return await fn(); } catch (e) { console.error(`blast entity: ${label}:`, String(e.message).slice(0, 200)); notes.push(`${label} could not be read.`); return dflt; } };
    let members;
    try { members = await ch.query(memberSql(type), { id, d: DAYS[range], lim: 200 }); } catch (e) {
      if (missing(e)) return { __status: 503, error: 'incidents are not set up yet: apply migration 009 (db/clickhouse/migrations/009_incidents.sql) and its grants' };
      console.error('blast entity: members could not be read:', String(e.message).slice(0, 200)); return { __status: 502, error: 'The alerts that name this entity could not be read from the database. Try again.' };
    }
    for (const m of members) m.ts = m.at;
    const incIds = [...new Set(members.map((m) => m.incident_id))].slice(0, 50);
    const incidents = incIds.length ? await soft('The incident titles', () => ch.query("SELECT incident_id, title, severity FROM siem.incidents FINAL WHERE incident_id IN {ids:Array(String)} AND merged_into = ''", { ids: incIds }), []) : [];
    const eventIds = [...new Set(members.flatMap((m) => m.event_ids || []))].slice(0, 200);
    const events = eventIds.length ? await soft('The linked events', () => ch.query('SELECT event_id, toString(ts) AS at, family, asset_id, hostname, user, src_ip, dst_ip, process, data FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts >= now() - INTERVAL {d:UInt32} DAY - INTERVAL 6 HOUR ORDER BY ts LIMIT 200', { ids: eventIds, d: DAYS[range] }), []) : [];
    const hostIds = [...new Set(members.map((m) => m.asset_id).filter(Boolean))].slice(0, 50);
    const assets = hostIds.length ? (await soft('The host inventory', () => ch.query('SELECT asset_id, anyLast(hostname) AS host_name, anyLast(ips) AS host_ips, anyLast(os_name) AS os_n, anyLast(os_version) AS os_v FROM siem.assets WHERE asset_id IN {ids:Array(String)} GROUP BY asset_id', { ids: hostIds }), [])).map((a) => ({ asset_id: a.asset_id, hostname: a.host_name, ips: (a.host_ips || []).slice(0, 6), os: [a.os_n, a.os_v].filter(Boolean).join(' ') })) : [];
    const ips = [...new Set([...members, ...events].flatMap((x) => [x.src_ip, x.dst_ip]).filter((x) => x && /^[0-9a-f:.]+$/i.test(x)))].slice(0, 60);
    const owners = ips.length ? await soft('The address owners', () => ch.query('SELECT asset_id, anyLast(hostname) AS host_name, anyLast(ips) AS host_ips FROM siem.assets GROUP BY asset_id HAVING hasAny(host_ips, {ips:Array(String)}) LIMIT 100', { ips }), []) : [];
    const ipOwner = new Map(); for (const o of owners) for (const ip of o.host_ips || []) if (ips.includes(ip)) ipOwner.set(ip, { asset_id: o.asset_id, hostname: o.host_name });
    const d = B.entityGraph({ center: { type, id }, members, events, incidents, assets, ipOwner, eventsWanted: eventIds.length, limit: parseInt(req.query.limit, 10) || undefined });
    audit.log(req, 'blast.entity', `${type}:${id}`.slice(0, 200), `${range}, ${d.total_entities} linked entit${d.total_entities === 1 ? 'y' : 'ies'}`);
    return { ...d, range, requested: { type, id }, notes, header: { generated: new Date().toISOString() }, truncated: members.length >= 200,
      truncated_note: members.length >= 200 ? 'Only the 200 newest alerts that name this entity are read. Older ones in this range are not shown.' : '' };
  }));
};
