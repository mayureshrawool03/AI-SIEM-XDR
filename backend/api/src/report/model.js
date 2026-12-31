'use strict';
// Security reports: the parts that need no database (README "Reports"). Filter validation, time buckets, the shapes of what a section can show, and signing.
// A section is a list of BLOCKS (numbers, a time chart, bars, a table, a note, or "not available"). The console preview and the PDF both draw these same blocks, so they cannot disagree.
// Three different things are kept apart everywhere:  0 = searched and found nothing  |  null in a chart = nothing is stored for that time  |  "unavailable" = the data could not be read.
const crypto = require('crypto');
const { mask } = require('../eventfmt');

const SECTIONS = [['events', 'Security events'], ['alerts', 'Alerts'], ['incidents', 'Incidents'], ['hosts', 'Affected hosts'], ['agents', 'Agent activity'], ['response', 'Response actions']];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const INCIDENT_STATUSES = ['new', 'investigating', 'escalated', 'dismissed', 'resolved'];
const PRESETS = { '1h': 3600, '6h': 21600, '24h': 86400, '7d': 7 * 86400, '30d': 30 * 86400, '90d': 90 * 86400 };
const DEMO = ['include', 'hide', 'only'];
const MAX_DAYS = 92;
const MAX_HOSTS = 50;
const TZ = { name: 'Asia/Kolkata', label: 'IST', offsetMin: 330, long: 'IST (UTC+05:30)' };   // the console shows every time in this zone (lib.js), so reports do too

class Invalid extends Error { constructor(message, field) { super(message); this.field = field; } }

// ------------------------------------------------------------------ text and time
const clip = (v, n) => { const s = mask(String(v === null || v === undefined ? '' : v).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim()); return s.length > n ? s.slice(0, n - 1).trimEnd() + '…' : s; };
const num = (n) => (n === null || n === undefined ? 'Not available' : Number(n).toLocaleString('en-GB'));
const plural = (n, one, many) => `${num(n)} ${Number(n) === 1 ? one : many || one + 's'}`;
/** a ClickHouse UTC timestamp ("2026-11-25 10:00:00.000") -> epoch ms; null when empty or the 1970 placeholder that means "never" */
function dbMs(s) { if (!s) return null; const ms = Date.parse(String(s).replace(' ', 'T') + (/Z$/.test(String(s)) ? '' : 'Z')); return Number.isFinite(ms) && ms > 86400000 * 400 ? ms : null; }
const FMT = new Intl.DateTimeFormat('en-GB', { timeZone: TZ.name, year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
const partsOf = (ms) => Object.fromEntries(FMT.formatToParts(new Date(ms)).map((p) => [p.type, p.value]));
function fmtTime(ms, { zone = true, seconds = true } = {}) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'Not recorded';
  const p = partsOf(ms); return `${p.day} ${p.month} ${p.year}, ${p.hour}:${p.minute}${seconds ? ':' + p.second : ''}${zone ? ' ' + TZ.label : ''}`;
}
const fmtDb = (s) => { const ms = dbMs(s); return ms === null ? 'Not recorded' : fmtTime(ms, { zone: false }); };

// ------------------------------------------------------------------ filters
// "2026-11-25T10:00" (the browser's date-time field) is read as IST, the zone the console shows; a value that names its own zone keeps it
function parseWhen(v, field) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})?$/.test(v)) throw new Invalid(`${field === 'from' ? 'Start' : 'End'} date and time is missing or not valid`, field);
  const ms = Date.parse(/(Z|[+-]\d{2}:\d{2})$/.test(v) ? v : v + '+05:30');
  if (!Number.isFinite(ms)) throw new Invalid(`${field === 'from' ? 'Start' : 'End'} date and time is not valid`, field);
  return ms;
}
function list(v, field, label, check, max) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) throw new Invalid(`${label} must be a list`, field);
  const out = [...new Set(v)];
  if (out.length > max) throw new Invalid(`Choose at most ${max} ${label.toLowerCase()}, or none for all`, field);
  const bad = out.find((x) => !check(x)); if (bad !== undefined) throw new Invalid(`${label}: "${clip(bad, 60)}" is not a valid value`, field);      // never silently dropped
  return out;
}
/** request body -> { title, window, filters, notes }; throws Invalid with the field at fault */
function parseRequest(body, now = Date.now()) {
  const b = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
  const known = ['title', 'range', 'from', 'to', 'hosts', 'severity', 'families', 'incident_status', 'demo'];
  const extra = Object.keys(b).find((k) => !known.includes(k)); if (extra) throw new Invalid(`Unknown option "${clip(extra, 40)}"`, extra);
  if (b.title !== undefined && typeof b.title !== 'string') throw new Invalid('Title must be text', 'title');
  const title = clip(b.title || '', 100) || 'Security report';
  const notes = []; let from, to; const range = b.range === undefined ? '24h' : b.range;
  if (range === 'custom') {
    from = parseWhen(b.from, 'from'); to = parseWhen(b.to, 'to');
    if (from >= to) throw new Invalid('The start must be before the end', 'from');
    if (from >= now) throw new Invalid('The start is in the future, so there is nothing to report yet', 'from');
    if (to > now) { if (to - now > 60000) notes.push(`The chosen end was in the future. The report ends at the time it was generated, ${fmtTime(now)}.`); to = now; }
  } else {
    if (typeof range !== 'string' || !Object.prototype.hasOwnProperty.call(PRESETS, range)) throw new Invalid('Choose a time range', 'range');
    to = now; from = now - PRESETS[range] * 1000;
  }
  if (to - from > MAX_DAYS * 86400000) throw new Invalid(`A report can cover at most ${MAX_DAYS} days`, 'from');
  const demo = b.demo === undefined ? 'include' : b.demo; if (!DEMO.includes(demo)) throw new Invalid('Demo data must be include, hide or only', 'demo');
  return { title, notes, window: { preset: range, from_ms: from, to_ms: to }, filters: {
    hosts: list(b.hosts, 'hosts', 'Hosts', (x) => x.length > 0 && x.length <= 200, MAX_HOSTS),
    severity: SEVERITIES.filter((s) => list(b.severity, 'severity', 'Alert severities', (x) => SEVERITIES.includes(x), 4).includes(s)),
    families: list(b.families, 'families', 'Event types', (x) => /^[A-Za-z0-9_.:-]{1,60}$/.test(x), 40).sort(),
    incident_status: INCIDENT_STATUSES.filter((s) => list(b.incident_status, 'incident_status', 'Incident statuses', (x) => INCIDENT_STATUSES.includes(x), 5).includes(s)),
    demo } };
}
const DEMO_LABEL = { include: 'Included', hide: 'Excluded', only: 'Demo data only' };
/** [label, value, which sections it changes] for every filter, chosen or not, so that nothing about the scope is left to guess */
function filterRows(m) {
  const f = m.filters; const all = (a, words) => (a.length ? words(a) : 'All');
  return [
    ['Hosts', all(f.hosts, (a) => a.map((h) => (h.name && h.name !== h.id ? `${h.name} (${h.id})` : h.id)).join(', ')), 'Every section'],
    ['Alert severity', all(f.severity, (a) => a.join(', ')), 'Alerts; Affected hosts (alert counts and which hosts have alerts)'],
    ['Event types', all(f.families, (a) => a.join(', ')), 'Security events; Affected hosts (event counts)'],
    ['Incident status', all(f.incident_status, (a) => a.join(', ')), 'Incidents; Affected hosts (incident counts and which hosts have incidents)'],
    ['Demo data', DEMO_LABEL[f.demo], 'Every section except the analyst actions on incidents'],
  ];
}

// ------------------------------------------------------------------ time buckets (aligned to IST, so a daily bar is a calendar day in the zone shown)
const BUCKETS = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 259200, 345600];
const bucketSeconds = (fromMs, toMs) => BUCKETS.find((s) => (toMs - fromMs) / 1000 / s <= 48) || BUCKETS[BUCKETS.length - 1];
const bucketText = (s) => (s % 86400 === 0 ? plural(s / 86400, 'day') : s % 3600 === 0 ? plural(s / 3600, 'hour') : plural(s / 60, 'minute'));
const OFFSET_S = TZ.offsetMin * 60;
const bucketIndex = (ms, size) => Math.floor((Math.floor(ms / 1000) + OFFSET_S) / size);
function bucketLabel(ms, size, spanMs) {
  const p = partsOf(ms);
  if (size >= 86400) return `${p.day} ${p.month}`;
  return spanMs > 86400000 ? `${p.day} ${p.month} ${p.hour}:${p.minute}` : `${p.hour}:${p.minute}`;
}
/**
 * rows [{k: bucket index, key: series key, n}] -> a time chart block.
 * since_ms: the oldest record stored at all. A bucket that ends before it has NO DATA (null), which is not the same as zero. Pass undefined when the question does not apply.
 */
function timeseries({ title, unit, rows, keys, window: w, since_ms, note }) {
  const size = bucketSeconds(w.from_ms, w.to_ms); const first = bucketIndex(w.from_ms, size); const last = bucketIndex(Math.max(w.from_ms, w.to_ms - 1), size);
  const categories = []; const noData = [];
  for (let k = first; k <= last; k++) {
    const start = (k * size - OFFSET_S) * 1000; categories.push({ t: start, label: bucketLabel(start, size, w.to_ms - w.from_ms) });
    noData.push(since_ms !== undefined && (since_ms === null || start + size * 1000 <= since_ms));
  }
  const series = keys.map(([key, label]) => ({ key, label, values: noData.map((x) => (x ? null : 0)), total: 0 }));
  const by = Object.fromEntries(series.map((s) => [s.key, s]));
  for (const r of rows) {
    const s = by[r.key]; const i = Math.min(Math.max(Number(r.k) - first, 0), categories.length - 1);      // a record on the very last millisecond belongs to the last bar
    if (!s) continue;
    s.values[i] = (s.values[i] || 0) + Number(r.n); s.total += Number(r.n);
  }
  const missing = noData.filter(Boolean).length; const notes = [];
  notes.push(`Each bar covers ${bucketText(size)} (${TZ.label}). The first and last bars can cover less.`);
  if (missing) notes.push(since_ms === null ? 'Nothing of this kind is stored at all, so there is no data to draw. This is not a count of zero.'
    : `The shaded bars (${missing} of ${categories.length}) are before the oldest stored record, ${fmtTime(since_ms)}. They mean "no stored data", not zero.`);
  if (note) notes.push(note);
  return { type: 'timeseries', title, unit, bucket_seconds: size, categories, series, note: notes.join(' ') };
}

// ------------------------------------------------------------------ other blocks
const kpis = (items) => ({ type: 'kpis', items: items.map((i) => ({ label: i.label, value: i.value === undefined ? null : i.value, note: i.note || '' })) });
const noteBlock = (text, tone = 'info') => ({ type: 'note', text, tone });
const unavailable = (title, reason) => ({ type: 'unavailable', title, reason });
/** ranked bars. All rows are given; what does not fit in `max` is counted in the note, never just left out. otherTotal: pass false when the counts cannot be added up (one record counts in several bars) */
function bars({ title, unit, items, max = 10, otherTotal = true, note, empty = 'No matching records.' }) {
  const sorted = items.map((i) => ({ ...i, value: Number(i.value) })); const shown = sorted.slice(0, max); const rest = sorted.slice(max); const notes = [];
  if (rest.length) notes.push(`Showing the top ${shown.length} of ${num(sorted.length)}.${otherTotal ? ` The other ${num(rest.length)} account for ${num(rest.reduce((a, i) => a + i.value, 0))}.` : ''}`);
  if (note) notes.push(note);
  return { type: 'bars', title, unit, items: shown.map((i) => ({ label: clip(i.label, 90), value: i.value, key: i.key || '' })), note: notes.join(' '), empty };
}
/** columns [{label, w: relative width, align}] ; rows: arrays of text. total: how many exist; the note says when not all are listed */
function table({ title, columns, rows, total, order = '', note, empty = 'No matching records.' }) {
  const notes = []; const n = total === undefined ? rows.length : Number(total);
  if (n > rows.length) notes.push(`Showing ${num(rows.length)} of ${num(n)}${order ? ' (' + order + ')' : ''}. The other ${num(n - rows.length)} are included in the counts and charts above but are not listed here.`);
  if (note) notes.push(note);
  return { type: 'table', title, columns, rows: rows.map((r) => r.map((c) => (c === null || c === undefined || c === '' ? 'Not recorded' : String(c)))), total: n, note: notes.join(' '), empty };
}
/** status of a finished section from its blocks */
function sectionResult(id, { headline = [], summary = [], blocks = [], matched = 0 }) {
  const title = SECTIONS.find((s) => s[0] === id)[1];
  const bad = blocks.filter((b) => b.type === 'unavailable').length;
  const status = bad && !blocks.some((b) => ['kpis', 'timeseries', 'bars', 'table'].includes(b.type)) ? 'unavailable' : bad ? 'partial' : 'ok';
  return { id, title, status, matched: status === 'unavailable' ? null : Number(matched), headline, summary, blocks };
}
const failedSection = (id, reason, headlineLabel) => sectionResult(id, { headline: [{ label: headlineLabel, value: null }], summary: [`${SECTIONS.find((s) => s[0] === id)[1]}: not available, because ${reason}. No figure is given for it.`], blocks: [unavailable(SECTIONS.find((s) => s[0] === id)[1], reason)] });

// ------------------------------------------------------------------ the whole report
/** sections in report order -> the executive summary: only sentences and numbers the sections computed. Nothing is generated by a model. */
function executiveSummary(sections) {
  const bullets = sections.flatMap((s) => s.summary);
  const headline = sections.flatMap((s) => s.headline);
  const incomplete = sections.filter((s) => s.status !== 'ok').map((s) => s.title);
  const readable = sections.filter((s) => s.status !== 'unavailable');
  const empty = !incomplete.length && readable.every((s) => !s.matched);
  return { bullets, headline, incomplete, empty };
}

// ------------------------------------------------------------------ signing. The API keeps no state (it runs as several replicas): the browser carries each finished part back for the PDF,
// and the signature makes sure the PDF is drawn only from what this server computed for this person, unchanged.
const keyFrom = (secret) => { if (!secret || secret.length < 32) throw new Error('JWT_SECRET must be set to sign reports'); return crypto.createHmac('sha256', secret).update('kavach-report-v1').digest(); };
const sign = (secret, kind, user, text) => crypto.createHmac('sha256', keyFrom(secret)).update(`${kind}\n${user}\n${text}`).digest('base64url');
function verify(secret, kind, user, text, sig) {
  if (typeof text !== 'string' || typeof sig !== 'string') return null;
  const want = Buffer.from(sign(secret, kind, user, text)); const got = Buffer.from(sig);
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
  try { return JSON.parse(text); } catch { return null; }
}
const reportId = (ms, random = crypto.randomBytes(4).toString('hex')) => `RPT-${new Date(ms).toISOString().slice(0, 10).replace(/-/g, '')}-${random.toUpperCase()}`;
const fileName = (m) => `kavach-security-report-${new Date(m.generated_ms).toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')}.pdf`;

module.exports = { SECTIONS, SEVERITIES, INCIDENT_STATUSES, PRESETS, MAX_DAYS, MAX_HOSTS, TZ, Invalid, clip, num, plural, dbMs, fmtTime, fmtDb, parseRequest, filterRows,
  bucketSeconds, bucketText, bucketIndex, timeseries, kpis, noteBlock, unavailable, bars, table, sectionResult, failedSection, executiveSummary, sign, verify, reportId, fileName, OFFSET_S };
