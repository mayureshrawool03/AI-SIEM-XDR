'use strict';
// A readable, one-line (or short multi-line) message for an event or alert, built when it is READ. Pure functions, no I/O.
// The stored record is never changed: callers add the result next to the original fields as `readable`, so search, sorting, detections and CSV export
// keep working on what was stored, and events already in the database benefit as well.
//
// Order of preference:
//   'message'     the stored message is already text a person can read: use it
//   'structured'  the message is a structured record (JSON, possibly after a short prefix) that has its own message / summary field: use that text
//   'composed'    otherwise: a summary made ONLY of values that are present in the record (action, user, process, source -> destination, target, result, host)
//   'raw'         nothing to compose from, but the raw record is readable text: its first line
//   'none'        nothing readable: say so. Nothing is ever invented or defaulted.
// Display text is masked for obvious credentials and stripped of control characters; the original stays available on the event page.

const MAX_PARSE = 64 * 1024;
const MESSAGE_KEYS = ['message', 'msg', 'short_message', 'log_message', 'eventmessage', 'renderedmessage', 'summary', 'description', 'log'];
const NESTS = ['event', 'log', 'fields', 'payload', 'record', 'data', 'details'];
const SECRET_KEY = /(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|authorization|cookie|credential|session[_-]?id)/i;

const FAMILY_LABEL = { log: 'Log record', fim: 'File change', 'inventory.software': 'Software inventory', 'inventory.process': 'Process snapshot', heartbeat: 'Agent heartbeat',
  'container.runtime': 'Container activity', 'container.config': 'Container configuration', 'container.image': 'Container image', 'k8s.inventory': 'Kubernetes object', 'k8s.rbac': 'Kubernetes access rule', 'k8s.audit': 'Kubernetes audit', alert: 'Alert' };
const familyLabel = (f) => (Object.prototype.hasOwnProperty.call(FAMILY_LABEL, f) ? FAMILY_LABEL[f] : f ? `Event (${String(f).slice(0, 40)})` : 'Event');

// what a field may be called in the sources this platform reads (and in unfamiliar JSON). First present value wins.
const PARTS = {
  action: ['action', 'verb', 'event_action', 'operation', 'change', 'change_type', 'activity'],
  user: ['user', 'username', 'user_name', 'dstuser', 'srcuser', 'targetusername', 'subjectusername', 'account'],
  process: ['process', 'program', 'process_name', 'proc', 'image_name', 'newprocessname', 'comm'],
  pid: ['pid', 'process_id'],
  src: ['src_ip', 'srcip', 'source_ip', 'sourceip', 'source_ips', 'ipaddress', 'client_ip', 'remote_addr', 'remote_ip'],
  srcPort: ['src_port', 'srcport', 'source_port', 'ipport'],
  dst: ['dst_ip', 'dstip', 'dest_ip', 'destination_ip', 'destinationip'],
  dstPort: ['dst_port', 'dstport', 'dest_port', 'destination_port', 'remote_port'],
  method: ['method', 'http_method'],
  path: ['path', 'file_path', 'filepath', 'file', 'url', 'request_uri', 'uri'],
  resource: ['resource', 'kind'],
  namespace: ['namespace'],
  name: ['name', 'resource_name', 'container_name', 'servicename'],
  image: ['image'],
  result: ['result', 'outcome', 'status', 'response_code', 'status_code', 'action_result', 'exit_code'],
  channel: ['channel'],
  eventId: ['event_id_windows', 'eventid', 'win_event_id'],
};

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function mask(s) {
  return s
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[REDACTED:private_key]')
    .replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi, '$1 [REDACTED]')
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@"']+:[^\s/@"']+@/gi, '$1[REDACTED]@')
    .replace(/\b(password|passwd|pwd|secret|client[_-]?secret|token|api[_-]?key|apikey|authorization|access[_-]?key)\b(["']?\s*[=:]\s*["']?)(?!\[REDACTED)([^\s"',;&}]+)/gi, '$1$2[REDACTED]');
}

// text safe and tidy enough to show: no terminal colour codes or control characters; optionally one line; bounded
function tidy(s, max, oneLine) {
  let t = String(s).replace(/\u001b\[[0-9;]*[A-Za-z]/g, '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ');
  t = oneLine ? t.replace(/\s+/g, ' ') : t.replace(/\r\n?/g, '\n').replace(/[ \t]+\n/g, '\n');
  t = mask(t.trim());
  return t.length > max ? { text: t.slice(0, max - 1).trimEnd() + '…', truncated: true } : { text: t, truncated: false };
}

function tryJson(s) { if (s.length > MAX_PARSE) return undefined; try { return JSON.parse(s); } catch { return undefined; } }

// -> { kind: 'empty' | 'text' | 'json' | 'broken' | 'opaque', value?, prefix? }
function classify(input) {
  if (input === null || input === undefined) return { kind: 'empty' };
  if (typeof input === 'object') return { kind: 'json', value: input, prefix: '' };
  const s = String(input).trim();
  if (!s || s === '{}' || s === '[]' || s === 'null' || s === '-') return { kind: 'empty' };
  if (s[0] === '{' || s[0] === '[') {
    const v = tryJson(s);
    if (v !== undefined && (isObj(v) || (Array.isArray(v) && v.some(isObj)))) return { kind: 'json', value: v, prefix: '' };
    if (/^\[?\s*\{\s*"/.test(s)) return { kind: 'broken' };                          // looks like JSON but does not parse: usually cut off in transit or storage
  }
  const brace = s.indexOf('{"');
  if (brace > 0 && brace <= 160 && s.endsWith('}')) { const v = tryJson(s.slice(brace)); if (isObj(v)) return { kind: 'json', value: v, prefix: s.slice(0, brace).trim() }; }
  const sample = s.slice(0, 2000);
  const odd = (sample.match(/[\u0000-\u0008\u000e-\u001a\u001c-\u001f�]/g) || []).length;
  if (odd > Math.max(3, sample.length * 0.05) || (s.length >= 120 && /^[A-Za-z0-9+/_=-]+$/.test(s))) return { kind: 'opaque' };      // binary, or one long encoded blob
  return { kind: 'text' };
}

const lower = (o) => { const m = new Map(); if (isObj(o)) for (const [k, v] of Object.entries(o)) { const l = k.toLowerCase(); if (!m.has(l)) m.set(l, v); } return m; };

// the message a structured record carries about itself, looking one or two levels into the usual wrappers
function ownMessage(v, depth = 0) {
  if (Array.isArray(v)) { const one = v.find(isObj); if (!one) return null; const m = ownMessage(one, depth); return m ? { ...m, more: v.length - 1 } : null; }
  const m = lower(v);
  for (const k of MESSAGE_KEYS) {
    const x = m.get(k);
    if (typeof x !== 'string' || !x.trim()) continue;
    const c = classify(x);
    if (c.kind === 'text') return { text: x };
    if (c.kind === 'json' && depth < 2) { const inner = ownMessage(c.value, depth + 1); if (inner) return inner; }
  }
  if (depth < 2) for (const k of NESTS) { const x = m.get(k); if (isObj(x)) { const inner = ownMessage(x, depth + 1); if (inner) return inner; } }
  return null;
}

const scalar = (v) => {
  if (Array.isArray(v)) v = v.find((x) => typeof x === 'string' || typeof x === 'number');
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  if (typeof v === 'boolean') return String(v);
  if (typeof v === 'string') { const t = v.trim(); return t && t !== '-' && classify(t).kind === 'text' ? t.slice(0, 200) : ''; }
  return '';
};

// the objects a record's details may sit in, most specific first: the event's own columns, then the parsed message, then the normalized data
function detailSources(row, parsed) {
  const out = [row];
  const add = (v) => { if (Array.isArray(v)) v = v.find(isObj); if (!isObj(v)) return; out.push(v); for (const k of ['decoded', 'windows', 'new', ...NESTS]) { const x = v[k]; if (isObj(x)) { out.push(x); if (isObj(x.data)) out.push(x.data); } } };
  for (const p of parsed) add(p);
  return out.map(lower);
}

function pick(sources, names) {
  for (const src of sources) for (const n of names) { if (SECRET_KEY.test(n)) continue; const v = scalar(src.get(n)); if (v) return v; }
  return '';
}

function compose(row, parsed, family) {
  const sources = detailSources({ user: row.user, process: row.process, src_ip: row.src_ip, dst_ip: row.dst_ip }, parsed);
  const g = Object.fromEntries(Object.entries(PARTS).map(([k, names]) => [k, pick(sources, names)]));
  const bits = [];
  if (g.action) bits.push(g.action);
  if (g.method) bits.push(g.method);
  if (g.path) bits.push(g.path);
  else if (g.name && (g.resource || g.namespace || g.action)) bits.push([g.resource, [g.namespace, g.name].filter(Boolean).join('/')].filter(Boolean).join(' '));
  else if (g.image) bits.push(`image ${g.image}`);
  if (g.process) bits.push(`process ${g.process}${g.pid ? ` (pid ${g.pid})` : ''}`);
  if (g.user) bits.push(`user ${g.user}`);
  const at = (ip, port) => (ip ? ip + (port && port !== '0' ? (ip.includes(':') ? ` port ${port}` : `:${port}`) : '') : '');
  const from = at(g.src, g.srcPort), to = at(g.dst, g.dstPort);
  if (from && to) bits.push(`${from} → ${to}`); else if (from) bits.push(`from ${from}`); else if (to) bits.push(`to ${to}`);
  if (g.channel || g.eventId) bits.push([g.channel && `channel ${g.channel}`, g.eventId && `event ${g.eventId}`].filter(Boolean).join(' '));
  if (g.result) bits.push(`result ${g.result}`);
  if (!bits.length) return '';
  const host = scalar(row.hostname);
  return `${familyLabel(family)}: ${bits.join(' · ')}${host ? ` · on ${host}` : ''}`;
}

const NOTE = {
  structured: 'Taken from the message field inside a structured (JSON) log record.',
  composed: 'Built from fields of the record, because it carries no readable message.',
  raw: 'First line of the raw record, because there is no message to show.',
  none: 'The record carries nothing that can be summarised.',
};

/**
 * row: { family, message, raw, data, hostname, user, process, src_ip, dst_ip } (any may be missing or of the wrong type)
 * -> { text, source, note, warnings: [], truncated }
 */
function formatEvent(row, { max = 320, oneLine = true } = {}) {
  row = isObj(row) ? row : {};
  const family = typeof row.family === 'string' ? row.family : '';
  const warnings = [];
  const msg = classify(row.message); const raw = classify(row.raw); const data = classify(row.data);
  const done = (text, source, extra = []) => { const t = tidy(text, max, oneLine); return { text: t.text, source, note: NOTE[source] || '', warnings: [...warnings, ...extra], truncated: t.truncated }; };
  if (msg.kind === 'text') return done(row.message, 'message');
  if (msg.kind === 'opaque') warnings.push('The stored message is encoded or binary and is not shown as text.');
  if (msg.kind === 'broken') {
    warnings.push('The stored message looks like JSON but is incomplete or invalid.');
    const m = /"(?:message|msg|short_message|summary)"\s*:\s*"((?:[^"\\]|\\.){1,2000})"/i.exec(String(row.message).slice(0, MAX_PARSE));
    if (m) { const v = tryJson(`"${m[1]}"`); if (typeof v === 'string' && classify(v).kind === 'text') return done(v, 'structured'); }
  }
  const structured = msg.kind === 'json' ? msg : msg.kind === 'empty' && raw.kind === 'json' ? raw : null;
  if (structured) {
    const own = ownMessage(structured.value);
    if (own) return done(`${structured.prefix ? structured.prefix + ' ' : ''}${own.text}${own.more > 0 ? ` (+${own.more} more records)` : ''}`, 'structured');
  }
  if (data.kind === 'broken') warnings.push('The structured data stored with this event is incomplete or invalid.');
  const composed = compose(row, [msg.value, raw.value, data.value], family);
  if (composed) return done(structured && structured.prefix ? `${structured.prefix} ${composed}` : composed, 'composed');
  if (raw.kind === 'text') return done(String(row.raw).split(/\r?\n/).find((l) => l.trim()) || '', 'raw');
  return done(`${familyLabel(family)}: no readable details were recorded. Open the event to see what is stored.`, 'none');
}

// ---- how API rows get their `readable` field without disturbing the columns the caller asked for
// Hidden helper columns (prefix _fm_) are selected next to the requested ones, used, and removed. The prefix means they can never shadow a real column in the WHERE clause.
const HELPERS = {
  events: { family: 'family', message: 'substringUTF8(message, 1, 8000)', raw: 'substringUTF8(raw, 1, 8000)', data: 'substringUTF8(data, 1, 16000)', hostname: 'hostname', user: 'user', process: 'process', src_ip: 'src_ip', dst_ip: 'dst_ip' },
  alerts: { family: "'alert'", message: 'substringUTF8(full_log, 1, 8000)', data: 'substringUTF8(context, 1, 8000)', hostname: 'hostname', user: 'user', process: 'process', src_ip: 'src_ip', dst_ip: 'dst_ip' },
};
const helperSelect = (index) => Object.entries(HELPERS[index === 'alerts' ? 'alerts' : 'events']).map(([k, expr]) => `${expr} AS _fm_${k}`).join(', ');
function attachReadable(rows) {
  return rows.map((r) => {
    const source = {}; const out = {};
    for (const [k, v] of Object.entries(r)) { if (k.startsWith('_fm_')) source[k.slice(4)] = v; else out[k] = v; }
    out.readable = formatEvent(source);
    return out;
  });
}
// Long lists (sorted and paged over every match) must not read the large text columns while sorting: older ClickHouse reads every selected column for every
// matching row. So the page is found first with these two small keys added, and the helper columns are then read for just the rows on that page.
// The time is carried as epoch milliseconds, so the lookup does not depend on the database server's time zone.
// The keys added also let the second read use each table's sort key: events (family, asset_id, ts, ...), alerts (asset_id, rule_id, ts, ...).
const pageKeys = (index) => `toString(toUnixTimestamp64Milli(ts)) AS _fm_ms, asset_id AS _fm_asset${index === 'alerts' ? '' : ', family AS _fm_fam'}`;
async function readablePage(ch, rows, { index, table, idColumn, rowId }) {
  if (!rows.length) return [];
  const alerts = index === 'alerts';
  const list = (f) => [...new Set(rows.map((r) => String(f(r))))];
  const times = rows.map((r) => Number(r._fm_ms));
  const extra = await ch.query(`SELECT ${idColumn} AS _fm_id, ${helperSelect(index)} FROM ${table}
    WHERE ${alerts ? '' : 'family IN {fm_fams:Array(String)} AND '}asset_id IN {fm_assets:Array(String)} AND ts >= fromUnixTimestamp64Milli({fm_from:Int64}, 'UTC') AND ts <= fromUnixTimestamp64Milli({fm_to:Int64}, 'UTC') AND ${idColumn} IN {fm_ids:Array(String)}`,
  { fm_assets: list((r) => r._fm_asset), fm_from: Math.min(...times), fm_to: Math.max(...times), fm_ids: list((r) => r[rowId]), ...(alerts ? {} : { fm_fams: list((r) => r._fm_fam) }) });
  const byId = new Map(extra.map(({ _fm_id, ...h }) => [String(_fm_id), h]));
  return attachReadable(rows.map(({ _fm_ms, _fm_asset, _fm_fam, ...r }) => {
    const h = byId.get(String(r[rowId]));
    return { ...r, ...(h || { _fm_family: alerts ? 'alert' : String(_fm_fam || ''), _fm_message: r.message || r.full_log || '' }) };
  }));
}

// a whole stored document (event or alert row) -> the full readable message for its own page
function readableDoc(doc, index) {
  const d = index === 'alerts' ? { ...doc, family: 'alert', message: doc.full_log, raw: '', data: doc.context } : doc;
  return formatEvent(d, { max: 8000, oneLine: false });
}

module.exports = { formatEvent, readableDoc, attachReadable, readablePage, pageKeys, helperSelect, classify, familyLabel, mask };
