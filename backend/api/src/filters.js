'use strict';
const ch = require('./ch');
const RANGES = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000, '90d': 7776000 };
const BANDS = { low: [0, 6], medium: [7, 9], high: [10, 12], critical: [13, 15] };

function timeRange(req) {
  const q = req.query;
  let to = new Date(), from;
  if (q.from && !isNaN(Date.parse(q.from))) {
    from = new Date(q.from);
    if (q.to && !isNaN(Date.parse(q.to))) to = new Date(q.to);
  } else {
    // asof: the end of a relative range, kept when the analyst opens a result and comes back. Never later than now, so it cannot widen what a range covers
    const asof = q.asof ? Date.parse(q.asof) : NaN;
    if (Number.isFinite(asof) && asof < to.getTime()) to = new Date(asof);
    from = new Date(to.getTime() - 1000 * (own(RANGES, q.range) ? RANGES[q.range] : RANGES['24h']));
  }
  if (to - from > 365 * 86400000) from = new Date(to - 365 * 86400000);
  const secs = Math.max(1, (to - from) / 1000);
  const bucket = secs <= 7200 ? 60 : secs <= 86400 * 2 ? 900 : secs <= 86400 * 14 ? 3600 : 21600;
  return { from: ch.ts(from), to: ch.ts(to), bucket, params: { t_from: ch.ts(from), t_to: ch.ts(to) } };
}

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);      // 'constructor' or '__proto__' from a query string is not a range or a severity
const str = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');

// spec: {ts, asset, sev, q:[cols], user, src, rule, family, synthetic, extra:{param:{col,op}}}
function where(req, spec) {
  const q = req.query; const t = timeRange(req);
  const conds = []; const params = { ...t.params };
  if (spec.ts) conds.push(`${spec.ts} >= {t_from:DateTime64(3)} AND ${spec.ts} <= {t_to:DateTime64(3)}`);
  if (spec.asset && q.asset) { params.f_asset = str(q.asset); conds.push(`${spec.asset} = {f_asset:String}`); }
  if (spec.assetSub && q.asset) { params.f_asset = str(q.asset); conds.push(`${spec.assetSub} = {f_asset:String}`); }
  if (spec.sev && q.severity) {
    const parts = str(q.severity).split(',').filter((b) => own(BANDS, b)).map((b) => `(${spec.sev} >= ${BANDS[b][0]} AND ${spec.sev} <= ${BANDS[b][1]})`);
    if (parts.length) conds.push('(' + parts.join(' OR ') + ')');
  }
  if (spec.q && q.q) {
    params.f_q = str(q.q, 120);
    conds.push('(' + spec.q.map((c) => `positionCaseInsensitive(${c}, {f_q:String}) > 0`).join(' OR ') + ')');
  }
  for (const k of ['user', 'src', 'rule', 'family']) {
    if (spec[k] && q[k]) { params['f_' + k] = str(q[k]); conds.push(`${spec[k]} = {f_${k}:String}`); }
  }
  if (spec.synthetic && q.demo === 'hide') conds.push(`${spec.synthetic} = 0`);
  if (spec.synthetic && q.demo === 'only') conds.push(`${spec.synthetic} = 1`);
  for (const [k, def] of Object.entries(spec.extra || {})) {
    if (q[k]) { params['x_' + k] = str(q[k]); conds.push(`${def} = {x_${k}:String}`); }
  }
  return { sql: conds.length ? conds.join(' AND ') : '1', params, time: t };
}

function page(req, sorts, def, defDir = 'DESC') {
  const limit = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200);
  const offset = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
  const col = sorts.includes(req.query.sort) ? req.query.sort : def;
  const dir = String(req.query.order || '').toLowerCase() === 'asc' ? 'ASC' : (String(req.query.order || '').toLowerCase() === 'desc' ? 'DESC' : defDir);
  return { order: `${col} ${dir}`, limit, offset };
}
const bandExpr = (c) => `multiIf(${c} >= 13, 'critical', ${c} >= 10, 'high', ${c} >= 7, 'medium', 'low')`;
module.exports = { timeRange, where, page, bandExpr, BANDS, RANGES };
