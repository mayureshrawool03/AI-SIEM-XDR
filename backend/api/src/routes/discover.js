'use strict';
// Discover (Wazuh "Threat Hunting > Events" equivalent): query bar, field browser with top values, time histogram, documents.
// ONE function (build) turns the request into the WHERE clause and its bound parameters; the documents, the hit count, the histogram and the field values all use
// exactly that, so they can never disagree about what was searched. Every request is validated and normalised here, whatever the client did.
const ch = require('../ch');
const { timeRange, RANGES } = require('../filters');
const { compile, DqlError } = require('../dql');
const hunt = require('../hunt');
const fmt = require('../eventfmt');
const audit = require('../audit');

const S = (col) => ({ col, type: 'str' }), A = (col) => ({ col, type: 'arr' }), N = (col) => ({ col, type: 'num' });
const INDEXES = {
  events: { key: 'events', label: 'Events (everything that was collected)', table: 'siem.events', id: 'event_id', ts: 'ts', asset: 'asset_id', text: ['message', 'rule_description', 'raw', 'data', 'user', 'process', 'src_ip', 'dst_ip', 'hostname'],
    fields: { family: S('family'), asset_id: S('asset_id'), hostname: S('hostname'), asset_kind: S('asset_kind'), agent_id: S('agent_id'), severity: N('severity'), rule_id: S('rule_id'), rule_description: S('rule_description'), rule_groups: A('rule_groups'), mitre_ids: A('mitre_ids'), mitre_tactics: A('mitre_tactics'),
      user: S('user'), src_ip: S('src_ip'), dst_ip: S('dst_ip'), process: S('process'), location: S('location'), decoder: S('decoder'), collector: S('collector'), message: S('message'), synthetic: { col: 'synthetic', type: 'bool' } },
    columns: ['ts', 'hostname', 'family', 'severity', 'rule_id', 'rule_description', 'user', 'src_ip', 'dst_ip', 'process', 'location', 'decoder', 'message'], defaults: ['ts', 'hostname', 'family', 'rule_id', 'message'], detail: ['raw', 'data'] },
  alerts: { key: 'alerts', label: 'Alerts (detections only)', table: 'siem.alerts', id: 'alert_id', ts: 'ts', asset: 'asset_id', text: ['description', 'full_log', 'context', 'user', 'process', 'src_ip', 'dst_ip', 'hostname'],
    fields: { source: S('source'), rule_id: S('rule_id'), level: N('level'), description: S('description'), groups: A('groups'), compliance: A('compliance'), mitre_ids: A('mitre_ids'), mitre_tactics: A('mitre_tactics'), asset_id: S('asset_id'), hostname: S('hostname'), agent_id: S('agent_id'),
      user: S('user'), src_ip: S('src_ip'), dst_ip: S('dst_ip'), process: S('process'), location: S('location'), full_log: S('full_log'), synthetic: { col: 'synthetic', type: 'bool' } },
    columns: ['ts', 'hostname', 'level', 'rule_id', 'description', 'source', 'user', 'src_ip', 'dst_ip', 'process', 'location'], defaults: ['ts', 'hostname', 'level', 'rule_id', 'description'], detail: ['full_log', 'context', 'groups', 'compliance', 'mitre_ids', 'mitre_tactics', 'event_ids'] },
};
const jsonName = (kind, id) => `kavach-${kind}-${String(id).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80)}.json`;      // no path or header characters
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);                  // '__proto__' etc. must never resolve to inherited objects

class RequestError extends Error { constructor(msg, extra) { super(msg); Object.assign(this, extra || {}); } }

// index: absent -> events; anything else that is not a known data source is an ERROR (a typo must not silently search a different source)
function pickIndex(k) {
  if (k === undefined || k === '') return INDEXES.events;
  if (typeof k === 'string' && has(INDEXES, k)) return INDEXES[k];
  throw new RequestError(`Unknown data source '${String(k).slice(0, 40)}'`, { code: 'bad_index', hint: `Choose one of: ${Object.keys(INDEXES).join(', ')}.` });
}

// the time range the whole page uses. Invalid custom dates are rejected instead of quietly falling back to a different window.
function scopeTime(req) {
  const q = req.query;
  for (const k of ['from', 'to', 'asof']) if (q[k] && Number.isNaN(Date.parse(q[k]))) throw new RequestError(`'${k}' is not a valid date`, { code: 'bad_time', hint: 'Use a date and time such as 2026-11-22T10:00:00Z, or pick a range from the time-range buttons.' });
  if (q.from && q.to && Date.parse(q.from) > Date.parse(q.to)) throw new RequestError("The start of the time range is after its end", { code: 'bad_time', hint: 'Swap the two times, or pick a range from the time-range buttons.' });
  if (!q.from && q.range && !has(RANGES, q.range)) throw new RequestError(`Unknown time range '${String(q.range).slice(0, 20)}'`, { code: 'bad_time', hint: `Use one of: ${Object.keys(RANGES).join(', ')}.` });
  const t = timeRange(req); const secs = Math.max(1, (Date.parse(t.to.replace(' ', 'T') + 'Z') - Date.parse(t.from.replace(' ', 'T') + 'Z')) / 1000);
  const bucket = hunt.bucketFor(secs);
  return { ...t, bucket, bucket_label: hunt.BUCKET_NAMES[bucket], seconds: secs, bucket_offset: hunt.DISPLAY_OFFSET_S };
}

module.exports = (app, h) => {
  function build(req) {
    const ix = pickIndex(req.query.index); const t = scopeTime(req);
    const q = String(req.query.q || '');
    const c = compile(q, ix.fields, ix.text, { aliases: hunt.ALIASES[ix.key] });
    const params = { ...t.params, ...c.params };
    const conds = [`${ix.ts} >= {t_from:DateTime64(3)} AND ${ix.ts} <= {t_to:DateTime64(3)}`, c.sql];
    const asset = req.query.asset ? String(req.query.asset).slice(0, 200) : '';
    if (asset) { params.f_asset = asset; conds.push(`${ix.asset} = {f_asset:String}`); }
    const demo = req.query.demo === 'hide' || req.query.demo === 'only' ? req.query.demo : '';
    if (req.query.demo && !demo) throw new RequestError(`Unknown demo-data setting '${String(req.query.demo).slice(0, 20)}'`, { code: 'bad_demo', hint: "Use 'hide' or 'only', or leave it empty." });
    if (demo === 'hide') conds.push('synthetic = 0'); else if (demo === 'only') conds.push('synthetic = 1');
    return { ix, t, where: conds.join(' AND '), params, compiled: c, asset, demo };
  }
  // 400 with everything the page needs to point at the problem and say how to fix it
  const guard = (fn) => async (req) => {
    try { return await fn(req); } catch (e) {
      if (e instanceof DqlError) return { __status: 400, error: e.message, code: e.code, pos: e.pos, len: e.len, token: e.token, field: e.field, suggestion: e.suggestion, hint: e.hint, example: e.example };
      if (e instanceof RequestError) return { __status: 400, error: e.message, code: e.code, hint: e.hint };
      throw e;
    }
  };

  app.get('/discover/meta', ...h('read', async () => ({
    indexes: Object.fromEntries(Object.entries(INDEXES).map(([k, v]) => [k, { label: v.label, fields: Object.entries(v.fields).map(([name, d]) => { const x = (hunt.HELP[k] || {})[name] || []; return { name, type: d.type, label: x[0] || name, help: x[1] || '', example: x[2] || '' }; }),
      columns: v.columns, defaults: v.defaults, context: hunt.CONTEXT[k], aliases: hunt.ALIASES[k] }])),
    limits: { max_query_length: require('../dql').MAX_LEN, max_conditions: require('../dql').MAX_TERMS, max_rows: 200 },
  })));

  // check a query without running it (used by the builder preview); same compile, same errors
  app.get('/discover/validate', ...h('read', guard(async (req) => {
    const { compiled, ix } = build(req);
    return { ok: true, index: ix.key, normalized: compiled.normalized, fields: compiled.fields, terms: compiled.terms, warnings: compiled.warnings };
  })));

  app.get('/discover', ...h('read', guard(async (req) => {
    const { ix, t, where, params, compiled, asset, demo } = build(req);
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const requested = String(req.query.cols || '').split(',').filter((c) => ix.columns.includes(c));
    const sel = hunt.selectColumns(ix, requested, compiled.fields);
    const dir = req.query.order === 'asc' ? 'ASC' : 'DESC';
    const [rows, tot, hist] = await Promise.all([
      ch.query(`SELECT ${ix.id} AS _id, ${sel.join(', ')}, ${fmt.pageKeys(ix.key)} FROM ${ix.table} WHERE ${where} ORDER BY ts ${dir} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim, off }),
      ch.query(`SELECT count() AS n FROM ${ix.table} WHERE ${where}`, params),
      ch.query(`SELECT intDiv(toUnixTimestamp(ts) + {o:Int32}, {b:UInt32}) * {b:UInt32} - {o:Int32} AS t, count() AS n FROM ${ix.table} WHERE ${where} GROUP BY t ORDER BY t`, { ...params, b: t.bucket, o: hunt.DISPLAY_OFFSET_S })]);
    const readableRows = await fmt.readablePage(ch, rows, { index: ix.key, table: ix.table, idColumn: ix.id, rowId: '_id' });
    const total = Number(tot[0].n);
    const histogram = hunt.fillBuckets(hist, hunt.toMs(t.from), hunt.toMs(t.to), t.bucket);
    const histTotal = histogram.reduce((a, x) => a + x.n, 0);
    return {
      // the scope this answer is FOR: the page shows it next to the results, so what you read is what was searched
      scope: { index: ix.key, index_label: ix.label, query: compiled.normalized, matched_fields: compiled.fields, terms: compiled.terms, asset: asset || null, demo: demo || null,
        from: t.from, to: t.to, range: req.query.from ? 'custom' : (req.query.range || '24h'), bucket: t.bucket, bucket_label: t.bucket_label },
      warnings: compiled.warnings,
      range: { from: t.from, to: t.to, bucket: t.bucket }, columns: sel, rows: readableRows, total, limit: lim, offset: off,
      histogram: histogram.map((r) => ({ t: r.t, band: 'hits', n: r.n })), bucket: t.bucket, bucket_label: t.bucket_label,
      // the three queries share one WHERE; if the histogram does not add up to the hit count, say so (events arriving while the page loaded, or a database read limit)
      consistency: { total, histogram_total: histTotal, ok: histTotal === total },
    };
  }), { csv: { name: 'threat-hunting', pageSize: 200, columns: (first) => (first.columns || []).filter((c) => !['raw', 'full_log', 'data', 'context'].includes(c)) } }));

  app.get('/discover/field', ...h('read', guard(async (req) => {
    const { ix, where, params } = build(req); const name = String(req.query.field || ''); const f = has(ix.fields, name) ? ix.fields[name] : null;
    if (!f) return { __status: 400, error: `'${name.slice(0, 40)}' is not a field you can look at`, code: 'unknown_field', hint: 'Pick a field from the list on the left.' };
    const v = f.type === 'arr' ? `arrayJoin(${f.col})` : f.type === 'num' || f.type === 'bool' ? `toString(${f.col})` : f.col; const nz = f.type === 'str' ? `AND ${f.col} != ''` : '';
    const [top, cov] = await Promise.all([
      ch.query(`SELECT ${v} AS k, count() AS n FROM ${ix.table} WHERE ${where} ${nz} GROUP BY k ORDER BY n DESC LIMIT 10`, params),
      ch.query(`SELECT count() AS total, countIf(${f.type === 'arr' ? `notEmpty(${f.col})` : f.type === 'str' ? `${f.col} != ''` : '1'}) AS present FROM ${ix.table} WHERE ${where}`, params)]);
    return { field: name, type: f.type, top, total: Number(cov[0].total), present: Number(cov[0].present) };
  })));

  // one stored record as a file: the same permission and lookup as viewing it, plus an audit entry (only when something is actually sent)
  app.get('/discover/export', ...h('read', guard(async (req) => {
    const ix = pickIndex(req.query.index); const id = String(req.query.id || '').slice(0, 200);
    if (!id) return { __status: 400, error: 'No document id given', code: 'bad_id' };
    const r = await ch.query(`SELECT * FROM ${ix.table} WHERE ${ix.id} = {id:String} LIMIT 1`, { id });
    if (!r[0]) return { __status: 404, error: 'Document not found: it may have expired (data retention) or the link is wrong', code: 'not_found' };
    audit.log(req, 'export.json', `${ix.key}:${id}`, '1 record');
    return { __file: { name: jsonName(ix.key === 'alerts' ? 'alert' : 'event', id), body: JSON.stringify(r[0], null, 2) } };
  })));

  app.get('/discover/doc', ...h('read', guard(async (req) => {
    const ix = pickIndex(req.query.index); const id = String(req.query.id || '').slice(0, 200);
    if (!id) return { __status: 400, error: 'No document id given', code: 'bad_id' };
    const r = await ch.query(`SELECT * FROM ${ix.table} WHERE ${ix.id} = {id:String} LIMIT 1`, { id });
    if (!r[0]) return { __status: 404, error: 'Document not found: it may have expired (data retention) or the link is wrong', code: 'not_found' };
    return { doc: r[0], readable: fmt.readableDoc(r[0], ix.key) };
  })));
};
module.exports.INDEXES = INDEXES;
module.exports.pickIndex = pickIndex;
