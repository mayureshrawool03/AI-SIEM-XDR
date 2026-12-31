'use strict';
// The route wrapper used by every API route: h(perm, fn[, { csv }]).
//  * authorisation first (auth.require_), then the handler; {__status, ...} becomes a status code; errors never leak details.
//  * With { csv } a route can also answer `?format=csv`: the SAME handler runs (so the same permission, the same filters and the same validation apply), once per page, and the rows are written as
//    CSV through an explicit column allow-list. Row cap (EXPORT_MAX_ROWS, default 5000), at most two exports at a time, an audit entry for every export, formula-injection-safe cells (csv.js).
const auth = require('./auth');
const audit = require('./audit');
const { toCsv, fileName } = require('./csv');

const MAX_ROWS = Math.min(Math.max(parseInt(process.env.EXPORT_MAX_ROWS || '5000', 10) || 5000, 100), 50000);
const MAX_ACTIVE = 2;
let active = 0;
const state = { get active() { return active; } };

async function exportCsv(req, res, fn, cfg) {
  if (active >= MAX_ACTIVE) { res.setHeader('Retry-After', '5'); return res.status(429).json({ error: 'too many exports are running; try again in a few seconds' }); }
  active++;
  try {
    const page = cfg.pageSize || 100; const rows = []; let capped = false; let first = null;
    for (let off = 0; ; off += page) {
      const sub = Object.create(req);                                    // same user, same everything, only the paging differs
      const q = { ...req.query, limit: String(page), offset: String(off) }; delete q.format; sub.query = q;
      const out = await fn(sub, res);
      if (res.headersSent) return;
      if (out && out.__status) { const { __status, ...rest } = out; return res.status(__status).json(rest); }
      if (!first) first = out || {};
      const part = (out && out[cfg.rowsKey || 'rows']) || [];
      for (const r of part) { if (rows.length >= MAX_ROWS) { capped = true; break; } rows.push(r); }
      if (capped || cfg.paged === false || part.length < page) break;                // a route that ignores limit/offset is called once
      if (rows.length >= MAX_ROWS) { capped = first.total === undefined ? true : Number(first.total) > rows.length; break; }
    }
    const truncated = capped;
    const columns = typeof cfg.columns === 'function' ? cfg.columns(first) : cfg.columns;
    const body = toCsv(columns, rows);
    const filters = Object.entries(req.query).filter(([k]) => !['format', 'limit', 'offset'].includes(k)).map(([k, v]) => `${k}=${String(v).slice(0, 60)}`).join('&').slice(0, 300);
    audit.log(req, 'export.csv', cfg.name, `${rows.length} row(s)${truncated ? ' (truncated at ' + MAX_ROWS + ')' : ''}${filters ? ' filters: ' + filters : ''}`);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${fileName(cfg.name)}"`);
    res.setHeader('X-Export-Rows', String(rows.length));
    res.setHeader('X-Export-Truncated', truncated ? 'true' : 'false');
    res.setHeader('Access-Control-Expose-Headers', 'X-Export-Rows, X-Export-Truncated, Content-Disposition');
    return res.status(200).send(body);
  } finally { active--; }
}

const h = (perm, fn, opts = {}) => [auth.require_(perm), async (req, res) => {
  try {
    if (opts.csv && String((req.query || {}).format || '') === 'csv') return await exportCsv(req, res, fn, opts.csv);
    const out = await fn(req, res);
    if (res.headersSent || out === undefined) return;
    if (out && out.__file) { res.setHeader('Content-Type', out.__file.type || 'application/json; charset=utf-8'); res.setHeader('Content-Disposition', `attachment; filename="${out.__file.name}"`); return res.status(200).send(out.__file.body); }
    if (out && out.__status) { const { __status, ...rest } = out; return res.status(__status).json(rest); }
    res.json(out);
  } catch (e) {
    console.error(`[${req.id}] ${req.method} ${req.path}: ${e.message}`);
    res.status(e.status || 500).json({ error: e.status === 502 ? 'data store error' : 'internal error', request_id: req.id });
  }
}];
module.exports = { h, MAX_ROWS, MAX_ACTIVE, state };
