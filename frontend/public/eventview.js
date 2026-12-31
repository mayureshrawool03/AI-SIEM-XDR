// Event pages and search results: the logic that needs no DOM (links, the way back, restored position, what each section of the event page shows).
// Tested in frontend/test/eventview.test.cjs.

// ---------------------------------------------------------------- links
// "back" is the address of the list the analyst came from. It carries the whole search (data source, query, time range, asset, columns, sort order, page), because
// that state already lives in the address. It arrives from a URL, so only known pages of this console are accepted: never another site, never javascript:.
const BACK_PAGES = { discover: 'Threat Hunting results', 'security-events': 'Security Events', assets: 'host view', 'threat-intel': 'Threat Intelligence', incidents: 'Incidents', ai: 'AI Analysis', soc: 'SOC Overview', ueba: 'UEBA', overview: 'Overview', fim: 'Integrity Monitoring', kubernetes: 'Kubernetes', containers: 'Docker', syslogs: 'System Logs' };
export const MAX_BACK = 4000;
export function safeBack(back) {
  if (typeof back !== 'string' || !back || back.length > MAX_BACK || /[\u0000- \\]/.test(back)) return '';
  const m = /^#\/([a-z-]+)(\?[^#]*)?$/.exec(back);
  return m && Object.prototype.hasOwnProperty.call(BACK_PAGES, m[1]) ? back : '';
}
export const indexOf = (v) => (v === 'alerts' || v === 'syslogs' ? v : 'events');
export const NOUN = { events: 'event', alerts: 'alert', syslogs: 'system log record' };
export function eventHref(index, id, back = '') {
  const p = new URLSearchParams();
  if (indexOf(index) !== 'events') p.set('index', indexOf(index));
  p.set('id', String(id));
  const b = safeBack(back); if (b) p.set('back', b);
  return '#/event?' + p.toString();
}
// the link that is copied or shared: the event itself, without the sender's search
export const permalink = (index, id) => eventHref(index, id);
// where "back" leads and what the button says. Without a usable origin, the search page of the same data source.
export function backTarget(f) {
  const b = safeBack(f && f.back);
  if (b) { const page = b.slice(2).split('?')[0]; return { href: b, label: `Back to ${BACK_PAGES[page]}`, restored: true }; }
  const i = indexOf(f && f.index);
  if (i === 'syslogs') return { href: '#/syslogs', label: 'Go to System Logs', restored: false };
  return { href: i === 'alerts' ? '#/discover?index=alerts' : '#/discover', label: 'Go to Threat Hunting', restored: false };
}
// the address to remember when an event is opened: the current list page; from an event page (a nearby event), the same list as before
export function originFor(hash) {
  const h = String(hash || '');
  if (h.startsWith('#/event?')) return safeBack(new URLSearchParams(h.slice(h.indexOf('?') + 1)).get('back') || '');
  return safeBack(h);
}
// what the search behind "back" was, for "why did this match"
export function searchOf(back) {
  const b = safeBack(back); if (!b || !b.startsWith('#/discover')) return null;
  const p = new URLSearchParams(b.split('?')[1] || ''); const q = (p.get('q') || '').trim();
  return q ? { index: indexOf(p.get('index')), q } : null;
}

// ---------------------------------------------------------------- the position in the list (scroll and the opened row), kept for this browser tab only
const KEY = 'siem-event-return';
export function rememberPosition(store, hash, top, id) { try { store.setItem(KEY, JSON.stringify({ hash: safeBack(hash), top: Math.max(0, Math.round(Number(top) || 0)), id: String(id) })); } catch { /* storage is optional */ } }
// -> { top, id } once, and only on exactly the list it was saved from
export function takePosition(store, hash) {
  try {
    const v = JSON.parse(store.getItem(KEY) || 'null');
    if (!v || !v.hash || v.hash !== hash) return null;
    store.removeItem(KEY);
    return { top: v.top, id: v.id };
  } catch { return null; }
}

// ---------------------------------------------------------------- keeping the same window
// "the last 24 hours" moves with the clock. When a result is opened, the list address gets asof= (the end of the window that was shown, as the SERVER reported it),
// so that coming back searches exactly the same window. Custom from/to ranges are already fixed. A new search or range button drops asof again.
export function isoOf(serverTime) { const ms = Date.parse(String(serverTime || '').replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/.test(String(serverTime)) ? '' : 'Z')); return Number.isFinite(ms) ? new Date(ms).toISOString() : ''; }
export function pinHash(hash, asof) {
  const h = String(hash || ''); if (!safeBack(h) || !asof) return h;
  const [path, query = ''] = h.split('?'); const p = new URLSearchParams(query);
  if (p.get('from') || p.get('asof')) return h;
  p.set('asof', asof);
  const out = path + '?' + p.toString();
  return safeBack(out) ? out : h;
}

// ---------------------------------------------------------------- search conditions that were edited but not run yet
const DRAFT = 'siem-search-draft';
export function saveDraft(store, draft) { try { store.setItem(DRAFT, JSON.stringify(draft).slice(0, 8000)); } catch { /* storage is optional */ } }
export function clearDraft(store) { try { store.removeItem(DRAFT); } catch { /* optional */ } }
// -> the draft, once, and only for the search it was typed on top of
export function takeDraft(store, index, q) {
  try {
    const d = JSON.parse(store.getItem(DRAFT) || 'null');
    if (!d || d.index !== index || d.q !== q) return null;
    store.removeItem(DRAFT);
    if (!['builder', 'advanced'].includes(d.mode) || !['and', 'or'].includes(d.joiner) || typeof d.text !== 'string' || !Array.isArray(d.conds)) return null;
    return { mode: d.mode, joiner: d.joiner, text: d.text, conds: d.conds.filter((c) => c && typeof c.field === 'string' && typeof c.op === 'string').slice(0, 30).map((c) => ({ field: c.field, op: c.op, value: String(c.value ?? '') })) };
  } catch { return null; }
}

// ---------------------------------------------------------------- tables that fit the screen
// specs: [{ key, w (pixels the column needs), keep (never folded), flex (takes what is left over), prio (lower is kept longer) }]
// -> { shown, folded } in the original order. Nothing is dropped: a folded column is shown inside the row instead.
export function fitColumns(width, specs) {
  const chosen = new Set(specs.filter((c) => c.keep || c.flex).map((c) => c.key));
  let used = specs.filter((c) => chosen.has(c.key)).reduce((a, c) => a + c.w, 0);
  for (const c of specs.filter((x) => !chosen.has(x.key)).sort((a, b) => (a.prio ?? 50) - (b.prio ?? 50))) if (used + c.w <= width) { chosen.add(c.key); used += c.w; }
  return { shown: specs.filter((c) => chosen.has(c.key)).map((c) => c.key), folded: specs.filter((c) => !chosen.has(c.key)).map((c) => c.key) };
}
export const COLUMN_WIDTH = { ts: 172, hostname: 150, severity: 92, level: 92, message: 280, log_message: 280, description: 220, rule_description: 200, rule_id: 106, user: 150, src_ip: 128, dst_ip: 128, process: 130, family: 104, location: 200, decoder: 100, source: 116 };

// ---------------------------------------------------------------- results table
export const READABLE_SOURCE = { message: '', structured: 'from JSON log', composed: 'built from fields', raw: 'raw excerpt', none: 'no readable details' };
// The log message column is the readable text. Alerts store no message column, so one is added after the description. It comes early, next to who and how severe.
export const LOG_COLUMN = 'log_message';
export function displayColumns(index, columns) {
  const cols = columns.slice();
  const msg = indexOf(index) === 'alerts' ? LOG_COLUMN : 'message';
  const present = cols.includes(msg);
  if (!present && msg !== LOG_COLUMN) return cols;                      // the analyst removed the column: respect that
  const rest = cols.filter((c) => c !== msg);
  const after = ['ts', 'hostname', 'severity', 'level', 'description'];
  let at = 0; rest.forEach((c, i) => { if (after.includes(c)) at = i + 1; });
  rest.splice(at, 0, msg);
  return rest;
}
// rows with the display value in place (a copy: the API's rows are not changed)
export function displayRows(index, rows) {
  const key = indexOf(index) === 'alerts' ? LOG_COLUMN : 'message';
  return rows.map((r) => (r && r.readable ? { ...r, [key]: r.readable.text, stored_message: r.message } : r));
}
export const messageText = (r) => (r && r.readable && r.readable.text) || (r && r.message) || '';
export function resultSummary(total, offset, shown, index, order) {
  const noun = indexOf(index) === 'alerts' ? 'alert' : 'event';
  if (!total) return `No matching ${noun}s`;
  const all = `${Number(total).toLocaleString('en-GB')} matching ${noun}${Number(total) === 1 ? '' : 's'}`;
  if (!shown) return `${all}. This page is past the end of the results.`;
  return `Showing ${(offset + 1).toLocaleString('en-GB')}–${(offset + shown).toLocaleString('en-GB')} of ${all}, ${order === 'asc' ? 'oldest' : 'newest'} first`;
}

// ---------------------------------------------------------------- event page
const present = (v) => !(v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length));
export const value = (v) => (present(v) ? (Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)) : null);      // null = "Not recorded"; 0 and false are values

// text that is valid JSON is pretty-printed; anything else is shown exactly as stored
export function structuredData(v) {
  if (v === undefined || v === null || v === '') return { kind: 'empty', text: '' };
  if (typeof v === 'object') return Object.keys(v).length ? { kind: 'json', text: JSON.stringify(v, null, 2) } : { kind: 'empty', text: '' };
  const s = String(v);
  try { const p = JSON.parse(s); if (p && typeof p === 'object') return Object.keys(p).length ? { kind: 'json', text: JSON.stringify(p, null, 2) } : { kind: 'empty', text: '' }; } catch { /* not JSON: keep the text */ }
  return { kind: 'text', text: s };
}

// The sections of the page, from the stored document only. kind tells the page how to draw a value (ip, user, rule, host, time, mitre).
export function sections(doc, index) {
  const alerts = indexOf(index) === 'alerts';
  const row = (label, v, kind) => ({ label, value: value(v), kind: kind || '' });
  const level = doc[alerts ? 'level' : 'severity'];
  return [
    { id: 'details', title: alerts ? 'Alert details' : 'Event details', rows: [
      row('Time', doc.ts, 'time'), row('Received by the platform', doc.ingest_ts, 'time'), row(alerts ? 'Detection source' : 'Event type', alerts ? doc.source : doc.family),
      row('Log location', doc.location), ...(alerts ? [] : [row('Decoder', doc.decoder), row('Collector', doc.collector), row('Schema version', doc.schema_version)]), row(alerts ? 'Alert ID' : 'Event ID', alerts ? doc.alert_id : doc.event_id)] },
    { id: 'asset', title: 'Host and asset', rows: [
      row('Host name', doc.hostname, 'host'), row('Asset ID', doc.asset_id), ...(alerts ? [] : [row('Asset kind', doc.asset_kind)]), row('Agent ID', doc.agent_id), ...(alerts ? [] : [row('Agent version', doc.agent_version)]),
      row('Demo data', Number(doc.synthetic) ? 'yes (synthetic)' : doc.synthetic === undefined ? null : 'no')] },
    { id: 'detection', title: 'Severity, rule and MITRE ATT&CK', rows: [
      row(alerts ? 'Level (0-15)' : 'Severity (0-15)', level, 'severity'), row('Rule ID', doc.rule_id, 'rule'), row('Rule description', alerts ? doc.description : doc.rule_description),
      row('Rule groups', alerts ? doc.groups : doc.rule_groups), ...(alerts ? [row('Compliance tags', doc.compliance)] : []), row('MITRE techniques', doc.mitre_ids, 'mitre'), row('MITRE tactics', doc.mitre_tactics)],
      note: !doc.rule_id ? 'No detection rule is recorded for this event.' + (Number(level) ? ' Its severity was set by another check, such as a threat-intelligence match.' : '') : '' },
    { id: 'source', title: 'Source data', rows: [row('User', doc.user, 'user'), row('Source IP', doc.src_ip, 'ip'), row('Destination IP', doc.dst_ip, 'ip'), row('Process', doc.process)] },
  ];
}

