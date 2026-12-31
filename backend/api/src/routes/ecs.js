'use strict';
// ECS view (docs/ecs.md, migration 031). READ ONLY: the mapping is applied by ClickHouse views; these routes describe it and hand out ECS documents.
//   GET /ecs/schema                                   the mapping: every ECS field, where it comes from, how events are classified, what is not mapped and why
//   GET /ecs/event?index=events|alerts&id=            one stored record as an ECS document (nested) and flat
//   GET /ecs/export?index&range|from|to&asset&family&rule&limit    ECS documents as NDJSON (a file), audited; at most 10,000 and 7 days
// event.original (the redacted raw record) is only included for callers who may read raw logs (permission raw_logs). Nothing here changes data.
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');
const { timeRange } = require('../filters');
const E = require('../ecs');

const str = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');
const indexOf = (v) => (v === 'alerts' ? 'alerts' : v === 'events' || !v ? 'events' : null);

module.exports = (app, h) => {
  const guard = (fn) => async (req, res) => {
    try { return await fn(req, res); } catch (e) { if (E.missing(e)) return { __status: 503, error: E.NOT_SET_UP, code: 'migration_required' }; throw e; }
  };
  const schema = () => { const s = E.loadSchema(); return s || null; };
  const noFiles = { __status: 503, error: E.MISSING_FILES, code: 'schema_missing' };

  app.get('/ecs/schema', ...h('read', async () => {
    const s = schema(); if (!s) return noFiles;
    let applied = { events: false, alerts: false }; let setup = '';
    try {
      const rows = await ch.query("SELECT name FROM system.tables WHERE database = 'siem' AND name IN ('events_ecs', 'alerts_ecs')");
      applied = { events: rows.some((r) => r.name === 'events_ecs'), alerts: rows.some((r) => r.name === 'alerts_ecs') };
      if (!applied.events || !applied.alerts) setup = E.NOT_SET_UP;
    } catch (e) { setup = `Whether the views exist could not be checked: ${String(e.message).slice(0, 120)}`; }
    return { ...E.describe(s.spec, s.subset), applied, setup, note: 'Storage is unchanged: ECS is presented through views. An ECS field is only present when the record really has the value.' };
  }));

  app.get('/ecs/event', ...h('read', guard(async (req) => {
    const s = schema(); if (!s) return noFiles;
    const index = indexOf(req.query.index); if (!index) return { __status: 400, error: 'index is events or alerts' };
    const id = str(req.query.id); if (!id) return { __status: 400, error: 'No record id given', code: 'bad_id' };
    const raw = auth.can(req.user && req.user.role, 'raw_logs');
    const v = E.VIEWS[index];
    const rows = await ch.query(`SELECT * ${raw ? '' : 'EXCEPT (`event.original`)'} FROM siem.${v.view} WHERE \`${v.idCol}\` = {id:String} LIMIT 1`, { id });
    if (!rows[0]) return { __status: 404, error: 'Record not found: it may have expired (data retention) or the link is wrong', code: 'not_found' };
    const doc = E.nest(rows[0], E.dateFieldsOf(s.subset));
    if (String(req.query.download) === '1') {                       // one record as a file: built by the server so that the download is written to the audit log
      audit.log(req, 'export.ecs', `${index}:${id}`, `1 record${raw ? '' : ', event.original omitted'}`);
      return { __file: { name: `kavach-ecs-${index === 'alerts' ? 'alert' : 'event'}-${id.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)}.json`, body: JSON.stringify(doc, null, 2) } };
    }
    return { index, id, ecs_version: s.spec.ecs_version, ecs: doc, flat: E.flatten(rows[0], E.dateFieldsOf(s.subset)), original_included: raw,
      note: raw ? '' : 'event.original (the redacted raw record) is omitted: it needs permission to read raw logs.' };
  })));

  app.get('/ecs/export', ...h('read', guard(async (req, res) => {
    const s = schema(); if (!s) return noFiles;
    const index = indexOf(req.query.index); if (!index) return { __status: 400, error: 'index is events or alerts' };
    const t = timeRange({ query: { ...req.query, range: str(req.query.range, 10) || '1h' } });
    if ((Date.parse(String(t.to).replace(' ', 'T') + 'Z') - Date.parse(String(t.from).replace(' ', 'T') + 'Z')) > E.MAX_EXPORT_DAYS * 86400000) return { __status: 400, error: `An ECS export covers at most ${E.MAX_EXPORT_DAYS} days: choose a shorter time range.`, code: 'range_too_long' };
    const limit = Math.min(Math.max(parseInt(req.query.limit || '1000', 10) || 1000, 1), E.MAX_EXPORT);
    const raw = auth.can(req.user && req.user.role, 'raw_logs');
    const p = { ...t.params }; let cond = '`@timestamp` >= {t_from:DateTime64(3)} AND `@timestamp` <= {t_to:DateTime64(3)}';
    const asset = str(req.query.asset); if (asset) { p.asset = asset; cond += ' AND `host.id` = {asset:String}'; }
    const rule = str(req.query.rule); if (rule) { p.rule = rule; cond += ' AND `rule.id` = {rule:String}'; }
    const family = str(req.query.family, 40); if (family && index === 'events') { p.family = family; cond += ' AND `kavach.family` = {family:String}'; }
    const v = E.VIEWS[index];
    const rows = await ch.query(`SELECT * ${raw ? '' : 'EXCEPT (`event.original`)'} FROM siem.${v.view} WHERE ${cond} ORDER BY \`@timestamp\` DESC, \`event.id\` LIMIT 1 BY \`event.id\` LIMIT ${limit + 1}`, p);
    const truncated = rows.length > limit; const sent = rows.slice(0, limit); const dates = E.dateFieldsOf(s.subset);
    const body = sent.map((r) => JSON.stringify(E.nest(r, dates))).join('\n') + (sent.length ? '\n' : '');
    audit.log(req, 'export.ecs', index, `${sent.length} record(s)${truncated ? ' (cut at the limit)' : ''}${raw ? '' : ', event.original omitted'}`);
    res.setHeader('X-Export-Rows', String(sent.length)); res.setHeader('X-Export-Truncated', truncated ? 'true' : 'false');
    res.setHeader('Access-Control-Expose-Headers', 'X-Export-Rows, X-Export-Truncated, Content-Disposition');
    return { __file: { name: `kavach-ecs-${index}-${new Date().toISOString().slice(0, 19).replace(/[-:T]/g, '')}.ndjson`, type: 'application/x-ndjson; charset=utf-8', body } };
  })));
};
