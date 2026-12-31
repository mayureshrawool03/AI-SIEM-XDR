// Pure (DOM-free) helpers behind lineChart so the aggregation can be unit-tested: frontend/test/chartmath.test.cjs
const MAX_BUCKETS = 2000;

// "2026-11-21 18:47:00.000" (UTC, as returned by the API) -> epoch seconds
export function epochOf(s) {
  if (typeof s === 'number') return s;
  const str = String(s || '');
  const ms = Date.parse(str.replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/.test(str) ? '' : 'Z'));
  return Number.isFinite(ms) ? ms / 1000 : NaN;
}

// rows: [{t, band, n}] (only buckets that had events). Returns every bucket of the range in chronological order, with 0 for quiet buckets,
// so a gap is drawn as a gap (a drop to zero), never as a straight line between two distant events.
// range {from, to} (UTC strings) is optional; without it the series spans the first to the last bucket that has data.
export function buildSeries(rows, { bucket = 3600, order, range } = {}) {
  rows = (rows || []).filter((r) => r && Number.isFinite(epochOf(r.t)));
  if (!rows.length) return null;
  const snap = (e) => Math.floor(e / bucket) * bucket;
  const by = {}; const seen = new Set();
  for (const r of rows) {
    const t = snap(epochOf(r.t)); seen.add(t);
    const m = (by[r.band] ||= {}); m[t] = (m[t] || 0) + (Number(r.n) || 0);
  }
  const data = [...seen].sort((a, b) => a - b);
  let lo = data[0], hi = data[data.length - 1];
  if (range) {
    const f = epochOf(range.from), t = epochOf(range.to);
    if (Number.isFinite(f) && Number.isFinite(t) && t >= f) { lo = Math.min(lo, snap(f)); hi = Math.max(hi, snap(t)); }
  }
  const times = [];
  if ((hi - lo) / bucket + 1 <= MAX_BUCKETS) for (let t = lo; t <= hi; t += bucket) times.push(t);
  else times.push(...data);                                   // absurdly many buckets: fall back to the buckets that have data
  const bands = order ? order.filter((b) => by[b]) : Object.keys(by);
  let max = 0; for (const b of bands) for (const t of times) max = Math.max(max, by[b][t] || 0);
  return { times, bands, by, max, bucket };
}

// Integer-only y ticks: step is 1, 2, 5, 10, 20, 50 ... so a max of 1 gives [0, 1], never [0,0,1,1,1].
export function niceTicks(max, want = 4) {
  const m = Math.max(1, Math.ceil(Number(max) || 0));
  const raw = m / want; const pow = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].map((k) => k * pow).find((s) => s >= raw) || pow * 10);
  const top = Math.ceil(m / step) * step; const ticks = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return { ticks, top };
}

// Axis label in the display zone; granularity follows the bucket size and the span so labels are never ambiguous.
export function axisLabel(epochSec, { bucket = 3600, span = 0, zone = 'UTC' } = {}) {
  const d = new Date(epochSec * 1000);
  const f = (o) => new Intl.DateTimeFormat('en-GB', { timeZone: zone, hour12: false, ...o }).format(d);
  if (bucket >= 86400) return f({ day: '2-digit', month: 'short' });
  if (span <= 36 * 3600) return f({ hour: '2-digit', minute: '2-digit' });
  return f({ day: '2-digit', month: 'short' }) + ' ' + f({ hour: '2-digit', minute: '2-digit' });
}

// Indexes of the x-axis labels to draw: evenly spread, at most `max`, and never two identical texts in a row.
export function labelIndexes(times, fmt, max) {
  if (!times.length) return [];
  const stride = Math.max(1, Math.ceil(times.length / Math.max(1, max)));
  const out = []; let prev = null;
  for (let i = 0; i < times.length; i += stride) { const t = fmt(times[i]); if (t !== prev) { out.push(i); prev = t; } }
  return out;
}
