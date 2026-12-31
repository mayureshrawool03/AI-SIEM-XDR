'use strict';
// Threat-intelligence feed content (docs/threat-intel.md): what an indicator may look like, how it is normalised, and how an uploaded file becomes a list of validated rows.
// Pure functions, no I/O: the routes call them and backend/api/test/ti.test.cjs exercises them. The API never FETCHES a feed from a URL (no outbound request, so no SSRF
// surface): an administrator uploads the content, and every field is validated here before anything is written.
const { domainToASCII } = require('url');

const TYPES = ['ip', 'domain', 'hash'];                       // what the processor can match (processor/main.py IOCStore). A URL, e-mail or registry key is NOT matched, so it is refused, not stored.
const FORMATS = ['json', 'csv', 'text'];
const LIMITS = { indicators_per_request: 5000, feed_total: 100000, errors_reported: 25, value: 300, tag: 30, tags: 10, description: 300, reference: 300, source: 200, feed_name: 60, expires_days: 1825, upload_chars: 2000000 };
const STALE_DAYS = 7;                                          // a feed whose newest import is older than this is shown as stale

const IP4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const LABEL = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$/;
const HASHRX = /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/;              // md5 or sha256: the only hashes the processor extracts from events
const FEED_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$/;

const err = (error) => ({ ok: false, error });

// An address that would match everything or nothing useful: an indicator list that contains one is a mistake, and it would flood the console with false matches.
function ipProblem(v) {
  const [a, b] = v.split('.').map(Number);
  if (a === 0) return 'the 0.0.0.0/8 range is not a real host';
  if (a === 127) return 'a loopback address would match every local connection';
  if (a >= 224) return 'multicast and reserved addresses are not hosts';
  if (a === 169 && b === 254) return 'a link-local address is not routable';
  return '';
}

function normalizeValue(type, raw) {
  if (!TYPES.includes(type)) return err(type === 'url' || type === 'email' || type === 'registry' ? `type "${type}" is not supported: matching covers ip, domain and hash only` : `unknown type "${String(type).slice(0, 20)}" (use ip, domain or hash)`);
  let v = typeof raw === 'string' ? raw.trim() : (typeof raw === 'number' ? String(raw) : '');
  if (!v) return err('value is empty');
  if (v.length > LIMITS.value) return err(`value is longer than ${LIMITS.value} characters`);
  if (/[\u0000-\u001f\u007f\s]/.test(v)) return err('value contains whitespace or control characters');
  if (type === 'ip') {
    v = v.replace(/\.0+(\d)/g, '.$1').replace(/^0+(\d)/, '$1');                  // 010.001.001.001 -> 10.1.1.1 (a leading zero is not octal here)
    if (!IP4.test(v)) return err('not an IPv4 address (IPv6 is not matched)');
    const p = ipProblem(v); return p ? err(p) : { ok: true, value: v };
  }
  if (type === 'hash') {
    v = v.toLowerCase();
    return HASHRX.test(v) ? { ok: true, value: v } : err('not an MD5 (32 hex) or SHA-256 (64 hex) hash');
  }
  v = v.toLowerCase().replace(/\.$/, '');
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(v)) return err('this is a URL: give the domain it points at (URLs are not matched)');
  if (/[/:@?#]/.test(v)) return err('not a bare domain name');
  if (v.startsWith('*.')) v = v.slice(2);                                       // "*.evil.example" means the domain and its subdomains, which is how matching already works
  const ascii = domainToASCII(v);                                               // internationalised names are matched in their punycode form
  if (!ascii || ascii.length > 253) return err('not a valid domain name');
  if (IP4.test(ascii)) return err('this is an IP address: use type ip');
  const labels = ascii.split('.');
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l)) || !/^[a-z]{2,24}$/.test(labels[labels.length - 1])) return err('not a valid domain name');
  return { ok: true, value: ascii };
}

function detectType(value) {
  const v = String(value || '').trim();
  if (IP4.test(v)) return 'ip';
  if (HASHRX.test(v.toLowerCase())) return 'hash';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return 'url';
  return 'domain';
}

const validFeedName = (n) => (typeof n === 'string' && FEED_NAME.test(n) ? { ok: true, value: n } : err(`feed name must be 1-${LIMITS.feed_name} characters: letters, digits, dot, dash or underscore, starting with a letter or digit`));

function validReference(r) {
  if (r === undefined || r === null || r === '') return { ok: true, value: '' };
  if (typeof r !== 'string' || r.length > LIMITS.reference) return err(`reference is longer than ${LIMITS.reference} characters`);
  let u; try { u = new URL(r); } catch { return err('reference is not a URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return err('reference must be an http or https link');
  if (u.username || u.password) return err('reference must not contain credentials');
  return { ok: true, value: u.href };
}

function parseExpiry(raw, now) {
  if (raw === undefined || raw === null || raw === '') return { ok: true, value: null };
  const t = typeof raw === 'number' ? raw * 1000 : Date.parse(String(raw));
  if (!Number.isFinite(t)) return err('expires is not a date (use an ISO date, e.g. 2026-12-31 or 2026-12-31T00:00:00Z)');
  if (t <= now.getTime()) return err('expires is in the past: the indicator would never match');
  if (t - now.getTime() > LIMITS.expires_days * 86400000) return err(`expires is more than ${Math.round(LIMITS.expires_days / 365)} years away`);
  return { ok: true, value: new Date(t) };
}

function parseConfidence(raw) {
  if (raw === undefined || raw === null || raw === '') return { ok: true, value: 50 };
  const n = typeof raw === 'number' ? raw : (/^\d{1,3}$/.test(String(raw).trim()) ? Number(String(raw).trim()) : NaN);
  return Number.isInteger(n) && n >= 0 && n <= 100 ? { ok: true, value: n } : err('confidence must be a whole number from 0 to 100');
}

function parseTags(raw) {
  if (raw === undefined || raw === null || raw === '') return { ok: true, value: [] };
  const list = Array.isArray(raw) ? raw : String(raw).split(/[;|]/);
  if (list.some((x) => typeof x !== 'string')) return err('tags must be text');
  const out = list.map((x) => x.trim()).filter(Boolean);
  if (out.length > LIMITS.tags) return err(`more than ${LIMITS.tags} tags`);
  if (out.some((x) => x.length > LIMITS.tag)) return err(`a tag is longer than ${LIMITS.tag} characters`);
  return { ok: true, value: out };
}

// One RFC-4180-ish line: quoted fields, doubled quotes, commas. No multi-line fields (an indicator is one line).
function csvLine(line) {
  const out = []; let cur = ''; let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"' && cur === '') q = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur); return out.map((x) => x.trim());
}

// Uploaded text -> raw indicator objects. csv: optional header (type,value,confidence,tags,description,expires,reference); without one the columns are value[,confidence[,tags[,description]]] with the type detected.
// text: one indicator per line, "#" starts a comment. A line that cannot even be split is reported by line number.
function parseUpload(data, format) {
  if (typeof data !== 'string') return { items: [], errors: [{ index: 0, value: '', error: 'no data: send the file content as text' }] };
  if (data.length > LIMITS.upload_chars) return { items: [], errors: [{ index: 0, value: '', error: `upload is larger than ${LIMITS.upload_chars} characters: split it` }] };
  const items = []; const errors = [];
  const lines = data.replace(/^﻿/, '').split(/\r?\n/);
  let cols = null;
  lines.forEach((raw, i) => {
    const line = raw.trim(); if (!line || line.startsWith('#')) return;
    if (format === 'text') { const [value, conf] = line.split(/[\s,;]+/, 2); items.push({ type: detectType(value), value, confidence: conf, line: i + 1 }); return; }
    const f = csvLine(line);
    if (!cols && /^(type|value|indicator|ioc)$/i.test(f[0]) || (!cols && f.some((x) => /^value$/i.test(x)))) { cols = f.map((x) => x.toLowerCase()); return; }
    const o = { line: i + 1 };
    if (cols) cols.forEach((c, k) => { o[c === 'indicator' || c === 'ioc' ? 'value' : c] = f[k]; });
    else { o.value = f[0]; o.confidence = f[1]; o.tags = f[2]; o.description = f[3]; }
    if (!o.type) o.type = detectType(o.value);
    items.push(o);
  });
  return { items, errors };
}

// raw items -> {rows, errors, duplicates}. Each row is exactly what is written to siem.ioc_feed. Duplicates inside one upload collapse onto the HIGHEST confidence; they are counted, not errors.
function validateIndicators(items, { now = new Date() } = {}) {
  const rows = new Map(); const errors = []; let duplicates = 0;
  (Array.isArray(items) ? items : []).forEach((it, idx) => {
    const at = it && it.line ? `line ${it.line}` : `item ${idx + 1}`;
    const bad = (m) => errors.push({ index: idx, at, value: String(it && it.value !== undefined ? it.value : '').slice(0, 80), error: m });
    if (!it || typeof it !== 'object' || Array.isArray(it)) return bad('each indicator must be an object with type and value');
    const nv = normalizeValue(typeof it.type === 'string' ? it.type.trim().toLowerCase() : it.type, it.value); if (!nv.ok) return bad(nv.error);
    const cf = parseConfidence(it.confidence); if (!cf.ok) return bad(cf.error);
    const tg = parseTags(it.tags); if (!tg.ok) return bad(tg.error);
    const ex = parseExpiry(it.expires, now); if (!ex.ok) return bad(ex.error);
    const rf = validReference(it.reference); if (!rf.ok) return bad(rf.error);
    if (it.description !== undefined && it.description !== null && typeof it.description !== 'string') return bad('description must be text');
    const description = String(it.description || '').trim();
    if (description.length > LIMITS.description) return bad(`description is longer than ${LIMITS.description} characters`);
    const type = String(it.type).trim().toLowerCase(); const key = type + '|' + nv.value;
    const row = { ioc_type: type, value: nv.value, confidence: cf.value, tags: tg.value, description, expires_ts: ex.value ? ex.value.toISOString().replace('T', ' ').slice(0, 19) : '1970-01-01 00:00:00', reference: rf.value };
    const prev = rows.get(key);
    if (prev) { duplicates++; if (row.confidence > prev.confidence) rows.set(key, row); } else rows.set(key, row);
  });
  return { rows: [...rows.values()], errors, duplicates };
}

// The request body -> raw items. JSON: {indicators:[...]}. csv / text: {format, data:"..."}. Anything else is refused with a message.
function itemsFromBody(b) {
  const format = FORMATS.includes(b.format) ? b.format : (typeof b.data === 'string' ? 'text' : 'json');
  if (format === 'json') {
    if (!Array.isArray(b.indicators)) return { format, items: [], errors: [{ index: 0, at: 'request', value: '', error: 'indicators must be a list of {type, value, ...} objects' }] };
    if (b.indicators.length > LIMITS.indicators_per_request) return { format, items: [], errors: [{ index: 0, at: 'request', value: '', error: `more than ${LIMITS.indicators_per_request} indicators in one request: split the upload` }] };
    return { format, items: b.indicators, errors: [] };
  }
  const p = parseUpload(b.data, format);
  if (p.items.length > LIMITS.indicators_per_request) return { format, items: [], errors: [{ index: 0, at: 'request', value: '', error: `more than ${LIMITS.indicators_per_request} indicators in one request: split the upload` }] };
  return { format, items: p.items, errors: p.errors.map((e) => ({ ...e, at: 'request' })) };
}

// Which logs, events and fields the processor really checks (processor/main.py ioc_scan). The console shows this list; it is the only place that says what "matching" covers.
const COVERAGE = [
  { id: 'logs', label: 'Log text', field: 'full_log', types: ['ip', 'domain', 'hash'], table: 'events', note: 'IP addresses, domain names and hashes found in the log line (Wazuh alerts and agent system logs).' },
  { id: 'fim', label: 'File integrity (new hash)', field: 'new_sha256', types: ['hash'], table: 'fim_events', note: 'SHA-256 of a created or modified monitored file.' },
  { id: 'connections', label: 'Network connections', field: 'remote_ip', types: ['ip'], table: 'connections', note: 'The remote address of each connection in a host snapshot.' },
  { id: 'process', label: 'Process command lines', field: 'command', types: ['ip', 'domain', 'hash'], table: 'processes', note: 'IP addresses, domains and hashes in a process command line.' },
  { id: 'auth', label: 'Authentication source', field: 'source_ip', types: ['ip'], table: 'events', note: 'The source address of a login event.' },
];
const FIELD_LABEL = { full_log: 'Log text', message: 'Log text', new_sha256: 'File hash (FIM)', remote_ip: 'Network connection', command: 'Process command line', source_ip: 'Login source address' };
const NOT_MATCHED = 'Not matched today: URLs, e-mail addresses, IPv6 addresses, SHA-1 hashes, registry keys, DNS queries (no DNS log is ingested) and proxy or firewall logs (no connector).';


// ------------------------------------------------------------------ automatic feeds: the address, the credential reference and the schedule (twin of services/feeds/iocfetch.py + iocsync.py)
// The console never connects to a feed: it only VALIDATES what an administrator types and stores it; the feeds-worker downloads, and checks every address again at connect time.
const net = require('net');
const dns = require('dns');
const deps = { lookup: (host) => dns.promises.lookup(host, { all: true }) };           // replaced by the tests: nothing here resolves a name in a test run
const ALLOWED_AUTH_HEADERS = ['Authorization', 'X-API-Key', 'Auth-Key', 'X-OTX-API-KEY', 'API-Key'];
const ENV_NAME = /^TI_FEED_[A-Z0-9_]{1,40}$/;
const BAD_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home', '.home.arpa', '.corp', '.svc', '.cluster.local', '.intranet', '.private', '.test', '.invalid', '.example', '.onion'];
const BAD_NAMES = ['localhost', 'metadata', 'metadata.google.internal', 'instance-data', 'kubernetes', 'kubernetes.default'];
const SOURCE_LIMITS = { interval_min_h: 1, interval_max_h: 720, interval_default_h: 24, interval_min_minutes: 5, url: 2000, expire_max_days: 1825 };   // below one hour only whole minutes from 5 to 59 (the worker passes every 60 s at most)
const INTERVALS = [1, 6, 12, 24, 48, 168, 720];                               // what the console offers; the API accepts any whole number of hours in range

function v4Public(ip) {
  const [a, b, c] = ip.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}
function isPublicIp(text) {
  const ip = String(text || '').split('%')[0]; const v = net.isIP(ip); if (!v) return false;
  if (v === 4) return v4Public(ip);
  const l = ip.toLowerCase();
  const m4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(l); if (m4) return v4Public(m4[1]);
  const mh = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(l); if (mh) { const hi = parseInt(mh[1], 16), lo = parseInt(mh[2], 16); return v4Public(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`); }
  if (l === '::' || l === '::1') return false;
  const first = l.split(':')[0] || '0'; const w = parseInt(first, 16);
  if ((w & 0xffc0) === 0xfe80 || (w & 0xfe00) === 0xfc00 || (w & 0xff00) === 0xff00) return false;      // link-local, unique-local, multicast
  if (l.startsWith('2001:db8') || l.startsWith('2002:') || l.startsWith('2001:0:') || l.startsWith('64:ff9b:') || l.startsWith('100::')) return false;
  return true;
}

// '' when the address may be configured, otherwise the reason. Pure: it does not resolve anything.
function checkFeedUrl(url) {
  if (typeof url !== 'string' || !url.trim()) return 'the address is empty';
  if (url.length > SOURCE_LIMITS.url) return `the address is longer than ${SOURCE_LIMITS.url} characters`;
  if (/[\u0000- \u007f]/.test(url)) return 'the address contains spaces or control characters';
  let u; try { u = new URL(url); } catch { return 'the address is not a valid URL'; }
  if (u.protocol !== 'https:') return 'the address must start with https://';
  if (u.username || u.password || /^[a-z]+:\/\/[^/?#]*@/i.test(url)) return 'the address must not contain a user name or password: put a credential in a secret and name it in the feed settings';
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) return 'the address has no host name';
  if (!['', '443', '8443'].includes(u.port)) return 'only ports 443 and 8443 are allowed';
  if (net.isIP(host.replace(/^\[|\]$/g, ''))) return 'use a host name, not an IP address';
  if (BAD_NAMES.includes(host) || BAD_SUFFIXES.some((x) => host.endsWith(x)) || !host.includes('.')) return 'the host name looks internal (localhost, .local, .internal, .svc, a single name, or a metadata host)';
  const labels = host.split('.');
  if (!labels.every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)) || !/^[a-z]{2,24}$|^xn--[a-z0-9-]{2,59}$/.test(labels[labels.length - 1])) return 'the host name is not valid (a numeric or odd-looking name is refused)';
  return '';
}
function checkAuth(envName, header) {
  if (envName) {
    if (typeof envName !== 'string' || !ENV_NAME.test(envName)) return 'the credential name must look like TI_FEED_MYFEED (capital letters, digits and underscores)';
    if (!ALLOWED_AUTH_HEADERS.includes(header)) return 'the credential header must be one of: ' + ALLOWED_AUTH_HEADERS.join(', ');
  }
  return '';
}
// The address as shown back to people: scheme, host and path, never the query (a query may carry a token) and never user info.
function displayUrl(url) { try { const u = new URL(url); return { url: u.origin + (u.pathname === '/' ? '' : u.pathname), has_query: !!u.search }; } catch { return { url: '', has_query: false }; } }

// Settings an administrator submits -> {ok, value} or {ok:false, errors:[{field, error}]}. `existing` supplies the stored address when the form leaves it blank (an edit).
function validateSource(b, existing) {
  const errors = []; const bad = (field, error) => errors.push({ field, error });
  const nm = validFeedName(b.feed); if (!nm.ok) bad('feed', nm.error);
  let url = typeof b.url === 'string' ? b.url.trim() : '';
  if (!url && existing) url = existing.url; else { const e = checkFeedUrl(url); if (e) bad('url', e); }
  const format = FORMATS.includes(b.format) ? b.format : (b.format === undefined ? 'text' : null); if (!format) bad('format', 'format must be json, csv or text');
  const iocType = b.ioc_type === undefined || b.ioc_type === '' ? 'auto' : b.ioc_type; if (!['auto', ...TYPES].includes(iocType)) bad('ioc_type', 'IOC type must be auto, ip, domain or hash');
  // A sub-hour schedule is `interval_min` (5-59 minutes); it is stored beside interval_h (set to 1, what an older worker would read). 0 / absent = the interval is interval_h hours.
  const hasMin = b.interval_min !== undefined && b.interval_min !== '' && b.interval_min !== null && Number(b.interval_min) !== 0;
  const im = hasMin ? Number(b.interval_min) : 0;
  if (hasMin && (!Number.isInteger(im) || im < SOURCE_LIMITS.interval_min_minutes || im >= 60)) bad('interval_min', `a refresh interval under one hour must be a whole number of minutes from ${SOURCE_LIMITS.interval_min_minutes} to 59; for one hour or more use hours`);
  const iv = hasMin ? SOURCE_LIMITS.interval_min_h : (b.interval_h === undefined || b.interval_h === '' ? SOURCE_LIMITS.interval_default_h : Number(b.interval_h));
  if (!hasMin && (!Number.isInteger(iv) || iv < SOURCE_LIMITS.interval_min_h || iv > SOURCE_LIMITS.interval_max_h)) bad('interval_h', `the refresh interval must be a whole number of hours from ${SOURCE_LIMITS.interval_min_h} to ${SOURCE_LIMITS.interval_max_h}`);
  const cf = parseConfidence(b.default_confidence); if (!cf.ok) bad('default_confidence', cf.error);
  const ex = b.expire_days === undefined || b.expire_days === '' ? 0 : Number(b.expire_days); if (!Number.isInteger(ex) || ex < 0 || ex > SOURCE_LIMITS.expire_max_days) bad('expire_days', `expiry must be 0 (never) or 1 to ${SOURCE_LIMITS.expire_max_days} days`);
  const tg = parseTags(b.tags); if (!tg.ok) bad('tags', tg.error);
  if (b.description !== undefined && typeof b.description !== 'string') bad('description', 'description must be text');
  const description = String(b.description || '').trim(); if (description.length > LIMITS.description) bad('description', `description is longer than ${LIMITS.description} characters`);
  const authEnv = b.auth_env === undefined || b.auth_env === null ? '' : b.auth_env; const authHeader = authEnv ? (b.auth_header || 'Authorization') : '';
  const ae = checkAuth(authEnv, authHeader); if (ae) bad('auth_env', ae);
  for (const k of ['enabled', 'replace_mode']) if (b[k] !== undefined && typeof b[k] !== 'boolean') bad(k, `${k} must be true or false`);
  if (errors.length) return { ok: false, errors };
  return { ok: true, value: { feed: nm.value, url, format, ioc_type: iocType, enabled: b.enabled === false ? 0 : 1, interval_h: iv, interval_min: im, replace_mode: b.replace_mode === true ? 1 : 0, default_confidence: cf.value, expire_days: ex, tags: tg.value, description, auth_env: authEnv, auth_header: authHeader } };
}

// Effective refresh interval in minutes of a stored source (interval_min wins; rows from before migration 039 have none).
const intervalMinutes = (x) => (Number(x && x.interval_min) > 0 ? Number(x.interval_min) : Number((x && x.interval_h) || SOURCE_LIMITS.interval_default_h) * 60);

module.exports = { intervalMinutes, deps, ALLOWED_AUTH_HEADERS, SOURCE_LIMITS, INTERVALS, isPublicIp, checkFeedUrl, checkAuth, displayUrl, validateSource, TYPES, FORMATS, LIMITS, STALE_DAYS, COVERAGE, FIELD_LABEL, NOT_MATCHED, normalizeValue, detectType, validFeedName, validReference, parseExpiry, parseConfidence, parseTags, parseUpload, validateIndicators, itemsFromBody, csvLine };
