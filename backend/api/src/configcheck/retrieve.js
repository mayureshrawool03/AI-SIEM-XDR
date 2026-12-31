'use strict';
// Retrieval of official documentation (docs/configuration-assessment.md). A retrieved page is UNTRUSTED INPUT: it is reduced to plain text, size limited, searched for quoted
// wording and shown as text. Nothing in it is executed or followed.
//  * only https, port 443, hosts on ALLOWED_HOSTS; every redirect is checked again; no credentials, cookies or query strings are sent;
//  * nothing about this installation is sent: the address is a fixed documentation page or an advisory address stored with a finding (which does name the vulnerability);
//  * off unless GUIDANCE_SOURCE_FETCH=true, and only when an analyst asks. What was retrieved is cached (memory and siem.guidance_sources).
const crypto = require('crypto');
const ch = require('../ch');
const M = require('../recommend/model');

const ALLOWED_HOSTS = ['docs.docker.com', 'kubernetes.io', 'docs.kernel.org', 'man.openbsd.org', 'man7.org', 'learn.microsoft.com', 'ubuntu.com', 'security-tracker.debian.org', 'www.debian.org', 'access.redhat.com',
  'security.alpinelinux.org', 'top10.owasp.org', 'cheatsheetseries.owasp.org',
  // vendor advisories for software that findings name (a finding's own stored advisory link is fetched only when its host is here)
  'nginx.org', 'httpd.apache.org', 'www.openssl.org', 'errata.almalinux.org', 'www.suse.com'];
const MAX_BYTES = 2 * 1024 * 1024; const MAX_TEXT = 200000; const TIMEOUT_MS = 15000; const MAX_REDIRECTS = 3;
const REFRESH_MS = 7 * 86400000; const STALE_MS = 30 * 86400000;

const enabled = (env = process.env) => ['1', 'true', 'yes', 'on'].includes(String(env.GUIDANCE_SOURCE_FETCH || '').trim().toLowerCase());
/** -> the cleaned address, or '' when it may not be fetched */
function allowed(raw) {
  let u; try { u = new URL(String(raw)); } catch { return ''; }
  if (u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443') || !ALLOWED_HOSTS.includes(u.hostname) || u.href.length > 400) return '';
  u.hash = ''; u.search = '';
  return u.href;
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', mdash: '—', ndash: '–', hellip: '…' };
const decode = (s) => s.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (all, e) => {
  if (e[0] !== '#') return Object.prototype.hasOwnProperty.call(ENTITIES, e) ? ENTITIES[e] : all;
  const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
  return n > 31 && n < 0x110000 ? String.fromCodePoint(n) : ' ';
});
const flat = (s) => s.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿¶]/g, ' ').replace(/\s+/g, ' ').trim();
/** drops <tag>…</tag> blocks without a regular expression that could backtrack over a hostile page */
function without(html, tag) {
  const low = html.toLowerCase(); let out = ''; let at = 0;
  for (;;) {
    const open = low.indexOf('<' + tag, at); if (open < 0) return out + html.slice(at);
    const close = low.indexOf('</' + tag, open); out += html.slice(at, open) + ' ';
    if (close < 0) return out;
    const end = low.indexOf('>', close); if (end < 0) return out;
    at = end + 1;
  }
}
/** -> { title, text, updated } */
function toText(html) {
  const title = flat(decode((/<title[^>]*>([^<]{0,300})<\/title>/i.exec(html) || [])[1] || ''));
  let updated = '';
  for (const m of html.matchAll(/<meta\b[^>]{0,400}>/gi)) {
    if (!/(?:name|property)\s*=\s*["'](?:article:modified_time|ms\.date|updated_at|modified|last-modified)["']/i.test(m[0])) continue;
    const v = (/content\s*=\s*["']([0-9]{4}-[0-9]{2}-[0-9]{2})/i.exec(m[0]) || [])[1]; if (v && v > updated) updated = v;
  }
  let body = html; for (const t of ['script', 'style', 'noscript', 'svg', 'nav']) body = without(body, t);
  const text = flat(decode(body.replace(/<\/?(?:p|li|tr|h[1-6]|dt|dd|pre|div|table|section|br)\b[^<>]*>/gi, ' ').replace(/<[^<>]*>/g, '')));
  return { title: title.slice(0, 200), text: text.slice(0, MAX_TEXT), updated };
}

async function download(url, fetcher = fetch) {
  let at = allowed(url); if (!at) throw new Error('this address is not on the allowed list');
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const r = await fetcher(at, { redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS), headers: { 'User-Agent': 'kavach-guidance/1', Accept: 'text/html' } });                 // asking for text/plain too makes some documentation sites send Markdown
    if (r.status >= 300 && r.status < 400) {
      const next = r.headers.get('location'); const to = next ? allowed(new URL(next, at).href) : '';
      if (!to) throw new Error('the page redirects to an address that is not allowed');
      at = to; continue;
    }
    if (r.status !== 200) throw new Error(`the site answered HTTP ${r.status}`);
    if (!/^text\/(html|plain)\b/i.test(r.headers.get('content-type') || '')) throw new Error('the reply is not a text page');
    const parts = []; let size = 0;
    for await (const chunk of r.body) { size += chunk.length; if (size > MAX_BYTES) throw new Error('the page is larger than the limit'); parts.push(Buffer.from(chunk)); }
    const page = toText(Buffer.concat(parts).toString('utf8'));
    if (page.text.length < 200) throw new Error('no readable text was found on the page');
    let updated = page.updated; let basis = updated ? 'page' : '';
    const header = Date.parse(r.headers.get('last-modified') || ''); if (!updated && Number.isFinite(header)) { updated = new Date(header).toISOString().slice(0, 10); basis = 'http_header'; }
    return { final_url: at, title: page.title, body: page.text, updated, updated_basis: basis, content_hash: crypto.createHash('sha256').update(page.text).digest('hex').slice(0, 16) };
  }
  throw new Error('too many redirects');
}

const memory = new Map();
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist|ACCESS_DENIED/i.test(String((e && e.message) || e));
/** cached copies -> { records: Map(url -> {ok: record|null, previous_hash, last_error, last_try}), storage: 'database' | 'memory' | 'unreadable' } */
async function cached(urls) {
  const wanted = [...new Set(urls.map(allowed).filter(Boolean))]; const records = new Map(); let storage = 'database';
  if (!wanted.length) return { records, storage };
  let rows = [];
  try { rows = await ch.query('SELECT url, toString(retrieved_ts) AS at, status, final_url, title, updated, updated_basis, content_hash, body, error FROM siem.guidance_sources WHERE url IN {u:Array(String)} ORDER BY url, retrieved_ts DESC LIMIT 4 BY url', { u: wanted }); }
  catch (e) { storage = missing(e) ? 'memory' : 'unreadable'; console.error('guidance sources read failed:', String(e.message).slice(0, 160)); }
  for (const url of wanted) {
    const list = [...(memory.get(url) || []), ...rows.filter((r) => r.url === url).map((r) => ({ ...r, retrieved_ts: M.iso(r.at) }))].sort((a, b) => String(b.retrieved_ts).localeCompare(String(a.retrieved_ts)));
    const good = list.filter((x) => x.status === 'ok'); const newest = list[0];
    records.set(url, { ok: good[0] || null, previous_hash: (good.find((x) => good[0] && x.content_hash !== good[0].content_hash && x.retrieved_ts < good[0].retrieved_ts) || {}).content_hash || '', last_error: newest && newest.status === 'failed' ? newest.error : '', last_try: newest ? newest.retrieved_ts : '' });
  }
  return { records, storage };
}

/** retrieves the pages that are not fresh -> [{url, status, error}]. The caller writes the audit entry. */
async function refresh(urls, user, { fetcher = fetch, force = false, now = Date.now() } = {}) {
  const wanted = [...new Set(urls.map(allowed).filter(Boolean))].slice(0, 8);
  const { records } = await cached(wanted); const out = [];
  for (const url of wanted) {
    const have = records.get(url);
    if (!force && have && have.ok && now - Date.parse(have.ok.retrieved_ts) < REFRESH_MS) { out.push({ url, status: 'cached', error: '' }); continue; }
    let row;
    try { row = { status: 'ok', error: '', ...(await download(url, fetcher)) }; }
    catch (e) { row = { status: 'failed', error: M.clip(e.name === 'TimeoutError' ? 'no reply in time' : e.cause && e.cause.code ? e.cause.code : e.message, 200), final_url: '', title: '', body: '', updated: '', updated_basis: '', content_hash: '' }; }
    const stamp = new Date(now);
    memory.set(url, [{ url, retrieved_ts: stamp.toISOString(), ...row }, ...(memory.get(url) || [])].slice(0, 3));
    try { await ch.insert('guidance_sources', [{ url, retrieved_ts: ch.ts(stamp), requested_by: String(user || '').slice(0, 80), ...row }]); } catch (e) { console.error('guidance sources write failed:', String(e.message).slice(0, 160)); }
    out.push({ url, status: row.status, error: row.error });
  }
  return out;
}

/** a version must stand on its own: 3.0.2 is not found inside 3.0.20 or 13.0.2 */
function exactAt(text, needle) {
  const part = /[a-z0-9+~:]/;
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) {
    const before = text[i - 1] || ' '; const after = text[i + needle.length] || ' '; const next = text[i + needle.length + 1] || ' ';
    if (!part.test(before) && before !== '.' && before !== '-' && !part.test(after) && !((after === '.' || after === '-') && part.test(next))) return i;
  }
  return -1;
}
const excerptAt = (text, i, n) => { const from = Math.max(0, i - 60); let s = text.slice(from, i + n + 200); if (from && !/\s/.test(text[from - 1] || ' ')) s = s.replace(/^\S*\s/, ''); return `${from ? '…' : ''}${s}…`; };   // never starts in the middle of a word
/** wanted: [{ source, url, publisher, title, applies, anchors: [{ text, step }] }] + the cache -> what the page shows, and the conflicts found */
function describe(wanted, cache, now = Date.now(), probe = []) {
  const conflicts = [];
  const sources = wanted.map((w, n) => {
    const url = allowed(w.url); const rec = url ? cache.records.get(url) : null; const ok = rec && rec.ok;
    const base = { ref: 'S' + (n + 1), id: w.source, url: w.url, publisher: w.publisher, title: (ok && ok.title) || w.title, applies: w.applies, retrieved_ts: ok ? ok.retrieved_ts : '', updated: ok ? ok.updated : '', updated_basis: ok ? ok.updated_basis : '',
      stale: !!(ok && now - Date.parse(ok.retrieved_ts) > STALE_MS), changed: !!(rec && rec.previous_hash), last_error: rec ? rec.last_error : '', supports: [], missing: [] };
    if (!url) return { ...base, state: 'not_allowed' };
    if (!ok) return { ...base, state: rec && rec.last_error ? 'failed' : 'not_retrieved' };
    const low = ok.body.toLowerCase();
    base.mentions = probe.filter((t) => t && low.includes(String(t).toLowerCase()));          // which of the asked-for words (for example the host's product and version) the page itself contains
    for (const a of w.anchors) {
      const i = a.exact ? exactAt(low, a.text.toLowerCase()) : low.indexOf(a.text.toLowerCase());
      if (i < 0) base.missing.push({ step: a.step, anchor: a.text }); else base.supports.push({ step: a.step, anchor: a.text, excerpt: M.clip(excerptAt(ok.body, i, a.text.length), 340) });
    }
    if (base.missing.length && w.missing_text) conflicts.push(`${base.publisher} "${base.title}": ${w.missing_text}`);
    else if (base.missing.length) conflicts.push(`${base.publisher} "${base.title}": the wording this check relies on is no longer on the page (${base.missing.map((m) => `"${m.anchor}"`).join(', ')}). The guidance may have changed: read the page.`);
    if (base.changed) conflicts.push(`${base.publisher} "${base.title}" has changed since an earlier retrieval. Read the current page before relying on older advice.`);
    if (base.stale) conflicts.push(`${base.publisher} "${base.title}" was retrieved more than 30 days ago.`);
    return { ...base, state: base.supports.length ? 'supports' : w.anchors.length ? 'wording_missing' : 'retrieved' };
  });
  return { sources, conflicts, fetch_enabled: enabled(), storage: cache.storage };
}

module.exports = { exactAt, ALLOWED_HOSTS, MAX_BYTES, STALE_MS, enabled, allowed, toText, download, cached, refresh, describe, _memory: memory };
