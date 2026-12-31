import { timeTicks, bucketRange, bucketName, niceMax } from './hunt.js';
// Small UI toolkit: hyperscript, API client, charts, tables, drawer. No framework, no inline styles (CSP-safe).
import { buildSeries, niceTicks, axisLabel, labelIndexes } from './chartmath.js';
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'text') el.textContent = v;
    else if (k === 'style') Object.assign(el.style, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) { if (c === null || c === undefined || c === false) continue; el.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return el;
}
export const svg = (tag, attrs = {}, ...kids) => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) { if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v); }
  kids.flat().forEach((c) => c && el.append(c));
  return el;
};

// ------------------------------------------------------------------ API
// `detail` is the JSON body of an error answer: the Threat Hunting page reads code / pos / len / token / hint / suggestion from it to say exactly what to fix
export class ApiError extends Error { constructor(status, msg, detail) { super(msg); this.status = status; if (detail && typeof detail === 'object') for (const k of ['code', 'pos', 'len', 'token', 'field', 'hint', 'suggestion', 'example', 'errors', 'rejected', 'indicators', 'scope']) if (detail[k] !== undefined && detail[k] !== null) this[k] = detail[k]; } }
import { boundedFetch, navigationSignal as navSignal } from './bounded.js';
/** like api(), but it ALWAYS ends: it times out (default 30 s), and `signal` (or navigationSignal()) cancels it. A timeout or a cancel is an ApiError with status 0 and `kind`. */
export async function apiBounded(path, { method = 'GET', body, timeoutMs = 30000, signal } = {}) {
  let r; try { r = await boundedFetch(fetch, '/api' + path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'siem-ui' }, body: body ? JSON.stringify(body) : undefined }, { timeoutMs, signal }); }
  catch (e) { if (e && e.kind) { const x = new ApiError(0, e.message); x.kind = e.kind; throw x; } throw new ApiError(0, 'The server could not be reached.'); }
  let j = {}; try { j = await r.json(); } catch { /* empty */ }
  if (r.status === 401 && !path.startsWith('/auth/')) { window.dispatchEvent(new Event('siem-unauth')); throw new ApiError(401, 'session expired'); }
  if (!r.ok) throw new ApiError(r.status, j.error || r.statusText || ('HTTP ' + r.status), j);
  return j;
}
export const navigationSignal = () => navSignal(window);
export async function api(path, { method = 'GET', body } = {}) {
  const r = await fetch('/api' + path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'siem-ui' }, body: body ? JSON.stringify(body) : undefined });
  let j = {}; try { j = await r.json(); } catch { /* empty */ }
  if (r.status === 401 && !path.startsWith('/auth/')) { window.dispatchEvent(new Event('siem-unauth')); throw new ApiError(401, 'session expired'); }
  if (r.status === 403 && j.code === 'password_change_required') window.dispatchEvent(new Event('siem-pwchange'));      // the server says this account must change its password first
  if (!r.ok) throw new ApiError(r.status, j.error || r.statusText, j);
  return j;
}
// Download the rows behind a table as CSV (docs/exports.md). The SAME API route runs with ?format=csv, so the same permission and the same filters apply; limit/offset are the server's business.
// A failure (permission, too many exports at once, nothing to export) is reported, never saved as a file.
export async function downloadCsv(path, params = {}) {
  const q = { ...params, format: 'csv' }; delete q.limit; delete q.offset;
  const r = await fetch('/api' + path + qs(q), { credentials: 'same-origin', headers: { 'X-Requested-With': 'siem-ui' } });
  if (r.status === 401) { window.dispatchEvent(new Event('siem-unauth')); throw new ApiError(401, 'session expired'); }
  if (!r.ok) { let j = {}; try { j = await r.json(); } catch { /* empty */ } throw new ApiError(r.status, j.error || r.statusText, j); }
  const blob = await r.blob(); const name = (/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '') || [])[1] || 'export.csv';
  const url = URL.createObjectURL(blob); const a = h('a', { href: url, download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  return { rows: Number(r.headers.get('X-Export-Rows') || 0), truncated: r.headers.get('X-Export-Truncated') === 'true', name };
}
// one record as a JSON file, built by the server so that the download is written to the audit log
export async function downloadFile(path, params = {}) {
  const r = await fetch('/api' + path + qs(params), { credentials: 'same-origin', headers: { 'X-Requested-With': 'siem-ui' } });
  if (r.status === 401) { window.dispatchEvent(new Event('siem-unauth')); throw new ApiError(401, 'session expired'); }
  if (!r.ok) { let j = {}; try { j = await r.json(); } catch { /* empty */ } throw new ApiError(r.status, j.error || r.statusText, j); }
  const name = (/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '') || [])[1] || 'record.json';
  const url = URL.createObjectURL(await r.blob()); const a = h('a', { href: url, download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  return { name };
}
export function exportButton(path, params, label = 'Export CSV') {
  const b = h('button', { type: 'button', class: 'mini-btn', title: 'Download the rows that match the current filters as a CSV file. A very large result is cut at the server limit, and you are told when that happens.' }, label);
  b.addEventListener('click', async () => {
    b.disabled = true;
    try { const r = await downloadCsv(path, params); toast(`${r.rows.toLocaleString()} row${r.rows === 1 ? '' : 's'} exported${r.truncated ? ' (cut at the server limit: narrow the filters to get the rest)' : ''}`); }
    catch (e) { toast('Export failed: ' + e.message); } finally { b.disabled = false; }
  });
  return b;
}
export const qs = (o) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== '' && v !== null) p.set(k, v); const s = p.toString(); return s ? '?' + s : ''; };

// ------------------------------------------------------------------ formatting
export const utc = (s) => (s ? new Date(String(s).replace(' ', 'T') + (String(s).endsWith('Z') ? '' : 'Z')) : null);
// Display time zone: IST (Asia/Kolkata), fixed. The API and database use UTC; times are converted here for display only.
const ZONE = 'Asia/Kolkata', ZONE_LABEL = 'IST';
export const tzLabel = () => ZONE_LABEL;
export const tzName = () => ZONE;
const FMT = { short: { hour12: false, month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' },
  full: { hour12: false, year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 } };
function fmt(s, kind) {
  const d = utc(s); if (!d || d.getFullYear() <= 1971) return '—';
  return d.toLocaleString('en-GB', { ...FMT[kind], timeZone: tzName() }) + ' ' + tzLabel();
}
export const ftime = (s) => fmt(s, 'short').replace(/ /g, '\u00a0');          // 21 Nov, 23:58:51 IST (no line break inside a table cell)
export const ftimeFull = (s) => fmt(s, 'full');       // 21 Nov 2026, 23:58:51.123 IST   (detail panels)
export const clockNow = () => new Date().toLocaleTimeString('en-GB', { hour12: false, timeZone: tzName() }) + ' ' + tzLabel();
// "2026-11-21 18:47:50.388" style values (any field that looks like a UTC timestamp) are shown in the display zone
export const looksLikeTs = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/.test(v);
export function ago(s) {
  const d = utc(s); if (!d || d.getFullYear() < 1971) return '—'; const sec = (Date.now() - d) / 1000;
  if (sec < 60) return Math.max(0, Math.round(sec)) + 's ago'; if (sec < 3600) return Math.round(sec / 60) + 'm ago'; if (sec < 86400) return Math.round(sec / 3600) + 'h ago'; return Math.round(sec / 86400) + 'd ago';
}
export const num = (n) => Number(n || 0).toLocaleString();
export const band = (l) => (l >= 13 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : 'low');
export const sevBadge = (sev) => h('span', { class: 'badge b-' + sev }, sev);
export const levelBadge = (l) => h('span', { class: 'badge b-' + band(l), title: 'Wazuh-style level ' + l }, `${band(l)} · ${l}`);
export const tags = (a) => (a || []).map((t) => h('span', { class: 'tag' }, t));
export const demoTag = (r) => (r && r.synthetic ? h('span', { class: 'badge demo', title: 'Synthetic demo data (provenance.synthetic=true)' }, 'demo') : null);
export const short = (s, n = 12) => (s && s.length > n ? s.slice(0, n) + '…' : s || '');

// ------------------------------------------------------------------ states
export const loading = (label) => (label ? h('div', { class: 'loading', role: 'status' }, h('div', { class: 'skel', 'aria-hidden': 'true' }), h('div', { class: 'muted small' }, label)) : h('div', { class: 'skel', role: 'status', 'aria-label': 'Loading' }));
export const empty = (msg, hint) => h('div', { class: 'state' }, h('div', {}, msg || 'No data in this range.'), hint ? h('div', { class: 'muted' }, hint) : null);
export const errBox = (e, retry) => (e && e.status === 403
  ? h('div', { class: 'state denied', role: 'alert' }, h('div', {}, 'You do not have permission to view this'), h('div', { class: 'muted' }, 'Your role does not include access to this data. Ask an administrator if you need it.'))
  : h('div', { class: 'state err', role: 'alert' }, h('div', {}, 'Could not load: ' + ((e && e.message) || e)), retry ? h('button', { onclick: retry }, 'Retry') : null));
// Keep Tab inside a dialog/drawer while it is open (WCAG 2.4.3); returns the handler so the caller can remove it.
export function trapFocus(root) {
  const sel = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
  const onKey = (e) => {
    if (e.key !== 'Tab' || !root.isConnected) return;
    const items = [...root.querySelectorAll(sel)].filter((x) => x.offsetParent !== null);
    if (!items.length) { e.preventDefault(); root.focus(); return; }
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === root)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    else if (!root.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
  };
  document.addEventListener('keydown', onKey); return onKey;
}

// async section: renders loading, then content / empty / error. `render(data)` returns node or null for "empty".
export const REFRESH = [];
export function section(el, load, render, emptyMsg, loadingLabel) {
  let have = false;
  const stamp = () => { el.dataset.ts = String(Date.now()); const u = el.closest('.panel') && el.closest('.panel').querySelector('.upd'); if (u) u.textContent = 'updated just now'; };
  const run = async () => {
    if (!have) el.replaceChildren(loading(loadingLabel)); else el.classList.add('refreshing');
    try { const d = await load(); const n = render(d); el.replaceChildren(n || empty(emptyMsg)); have = true; stamp(); }
    catch (e) {
      if (e.status === 401) return;
      // keep the last good content visible and say so, instead of replacing it with an error (NDR "Async" behaviour)
      if (have) { el.querySelectorAll('.stale-note').forEach((x) => x.remove()); el.prepend(h('div', { class: 'notice stale-note' }, 'Showing the last successful result. Refresh failed: ' + (e.message || e) + ' ', h('button', { class: 'lnk', onclick: run }, 'Retry'))); }
      else el.replaceChildren(errBox(e, run));
    } finally { el.classList.remove('refreshing'); }
  };
  run(); REFRESH.push({ el, run });
  return run;
}
setInterval(() => document.querySelectorAll('.panel .upd').forEach((u) => { const body = u.closest('.panel').querySelector('[data-ts]'); if (!body) return; const s = Math.round((Date.now() - Number(body.dataset.ts)) / 1000); u.textContent = s < 10 ? 'updated just now' : s < 90 ? `updated ${s}s ago` : `updated ${Math.round(s / 60)}m ago`; }), 10000);

// ------------------------------------------------------------------ panel with metric-definition popover
let PANELS = {};
export const setPanels = (list) => { PANELS = Object.fromEntries(list.map((p) => [p.id, p])); };
export function panel(id, title, body, actions) {
  const p = PANELS[id]; const box = h('div', { class: 'panel' });
  const info = p ? h('button', { class: 'info', 'aria-label': 'Metric definition for ' + title, title: 'Metric definition', onclick: (e) => { e.stopPropagation(); popover(info, p); } }, 'i') : null;
  box.append(h('h3', {}, h('span', {}, title), h('span', { class: 'row' }, h('span', { class: 'upd dim small' }), actions || null, info)), body);
  return box;
}
function popover(anchor, p) {
  document.querySelectorAll('.pop').forEach((x) => x.remove());
  const r = anchor.getBoundingClientRect();
  const pop = h('div', { class: 'pop', role: 'dialog' }, h('b', {}, p.title), h('dl', {},
    h('dt', {}, 'Metric'), h('dd', {}, p.metric), h('dt', {}, 'Data source'), h('dd', { class: 'mono' }, p.source), h('dt', {}, 'Filters'), h('dd', {}, p.filters),
    h('dt', {}, 'Drill-down'), h('dd', {}, p.drilldown), h('dt', {}, 'Freshness'), h('dd', {}, p.freshness), h('dt', {}, 'Permission'), h('dd', {}, p.permission)));
  pop.style.top = (window.scrollY + r.bottom + 6) + 'px'; pop.style.left = Math.max(8, Math.min(window.scrollX + r.right - 420, window.innerWidth - 440)) + 'px';
  document.body.append(pop);
  setTimeout(() => document.addEventListener('click', () => pop.remove(), { once: true }), 0);
}

// ------------------------------------------------------------------ KPI
export const kpi = (label, value, sub, href, cls) => h(href ? 'a' : 'div', { class: 'kpi', href }, h('div', { class: 'v ' + (cls || '') }, typeof value === 'number' ? num(value) : value), h('div', { class: 'l' }, label), sub ? h('div', { class: 's' }, sub) : null);

// ------------------------------------------------------------------ charts
// fluid(draw): renders an SVG at the container's real pixel width (1 unit = 1 px, so text stays 10.5px) and redraws on resize.
export function fluid(draw) {
  const box = h('div', { class: 'fluid' }); let last = 0;
  const paint = () => { const w = Math.floor(box.clientWidth); if (!w || Math.abs(w - last) < 2) return; last = w; box.replaceChildren(draw(w)); };
  // drawing changes the box's size: doing it in the next frame keeps that out of the observer's own delivery (WebKit reports it as an error otherwise)
  new ResizeObserver(() => requestAnimationFrame(paint)).observe(box); return box;
}
export const BAND_COLORS = { critical: 'var(--crit)', high: 'var(--high)', medium: 'var(--med)', low: 'var(--low)', modified: 'var(--c3)', created: 'var(--c2)', deleted: 'var(--crit)', ip: 'var(--c1)', domain: 'var(--c4)', hash: 'var(--c5)' };
// rows: [{t, band, n}] -> stacked bars; onSelect(fromIso, toIso)
export function stackedBars(rows, { bucket = 3600, order = ['low', 'medium', 'high', 'critical'], onSelect, height = 170, colors = BAND_COLORS } = {}) {
  if (!rows.length) return null;
  const times = [...new Set(rows.map((r) => r.t))].sort();
  const bandsPresent = order.filter((b) => rows.some((r) => r.band === b)).concat([...new Set(rows.map((r) => r.band))].filter((b) => !order.includes(b)));
  const by = {}; rows.forEach((r) => { (by[r.t] ||= {})[r.band] = (by[r.t][r.band] || 0) + Number(r.n); });
  const max = Math.max(...times.map((t) => Object.values(by[t]).reduce((a, b) => a + b, 0)), 1);
  const draw = (W) => {
  const H = height, pl = Math.max(34, num(max).length * 6.5 + 8), pb = 18, bw = Math.max(2, (W - pl) / times.length - 2);
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': 'Stacked bar chart over time', width: W, height: H });
  for (let i = 0; i <= 3; i++) { const y = (H - pb) - ((H - pb - 6) * i) / 3; s.append(svg('line', { x1: pl, x2: W, y1: y, y2: y, stroke: 'var(--line)' }), Object.assign(svg('text', { x: pl - 4, y: y + 3, 'text-anchor': 'end' }), { textContent: num(Math.round((max * i) / 3)) })); }
  times.forEach((t, i) => {
    let y = H - pb; const x = pl + i * (bw + 2);
    for (const b of bandsPresent) {
      const v = by[t][b] || 0; if (!v) continue; const hh = ((H - pb - 6) * v) / max; y -= hh;
      const rect = svg('rect', { x, y, width: bw, height: Math.max(1, hh), fill: colors[b] || 'var(--c1)', class: 'bar-hit', tabindex: onSelect ? 0 : -1 },
        Object.assign(svg('title'), { textContent: `${ftime(t)} · ${b}: ${num(v)}` }));
      if (onSelect) { const go = () => { const d = utc(t); onSelect(d.toISOString(), new Date(d.getTime() + bucket * 1000).toISOString()); }; rect.addEventListener('click', go); rect.addEventListener('keydown', (e) => e.key === 'Enter' && go()); }
      s.append(rect);
    }
    if (i % Math.ceil(times.length / Math.max(2, Math.floor(W / 135))) === 0) s.append(Object.assign(svg('text', x + 110 > W ? { x: W, y: H - 4, 'text-anchor': 'end' } : { x, y: H - 4 }), { textContent: ftime(t).replace(/:\d\d(\s[A-Z]{2,5})?$/, '$1') }));   // drop the seconds (ftime ends in the zone name, after a non-breaking space) and leave 135px per label
  });
  return s; };
  return h('div', {}, fluid(draw), h('div', { class: 'legend' }, bandsPresent.map((b) => h('span', {}, h('i', { style: { background: colors[b] || 'var(--c1)' } }), b))));
}
// Hits over time on a CONTINUOUS time axis: rows [{t: ISO start of each bucket, n}] with one entry per bucket (quiet buckets are empty bars, so gaps look like gaps).
// Axes are labelled (y: hits per bucket, x: time in IST), x labels sit on round clock times and never overlap, and every bar can be inspected by mouse, focus or the
// arrow keys: the readout under the chart says exactly which interval and how many hits. Click / Enter on a bar zooms the whole page into that bucket.
export function timeBars(rows, { bucket = 3600, onSelect, height = 194, yLabel = 'Hits', total, noun = 'hit' } = {}) {
  const many = (n) => `${num(n)} ${noun}${n === 1 ? '' : 's'}`;
  if (!rows.length) return null;
  const starts = rows.map((r) => Date.parse(r.t)); const vals = rows.map((r) => Number(r.n)); const max = niceMax(Math.max(...vals, 1)); const sum = vals.reduce((a, b) => a + b, 0);
  const readout = h('div', { class: 'chart-readout', role: 'status', 'aria-live': 'polite' }, `${many(sum)} in ${rows.length} time slots. Hover, or press ← → on the chart, for details${onSelect ? '; click or press Enter to zoom in' : ''}.`);
  let cursor = -1; const bars = [];
  const show = (i) => { cursor = i; bars.forEach((b, k) => b.classList.toggle('on', k === i)); if (i < 0) return;
    readout.textContent = `${bucketRange(starts[i], bucket)} · ${many(vals[i])}${sum ? ` (${Math.round((1000 * vals[i]) / sum) / 10}% of ${num(sum)})` : ''}`; };
  const zoom = (i) => { if (onSelect && i >= 0) onSelect(new Date(starts[i]).toISOString(), new Date(starts[i] + bucket * 1000).toISOString()); };
  const draw = (W) => {
    const H = height, pl = 48, pr = 8, pt = 8, pb = 50, plot = Math.max(40, W - pl - pr), slot = plot / rows.length, bw = Math.max(1, slot - (slot > 4 ? 1.5 : 0)), ph = H - pt - pb;
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart tbars', role: 'group', 'aria-label': `${noun}s over time: ${many(sum)} in ${rows.length} time slots of ${bucketName(bucket)}`, tabindex: '0', width: W, height: H });
    for (let i = 0; i <= 4; i++) { const y = pt + ph - (ph * i) / 4; s.append(svg('line', { x1: pl, x2: W - pr, y1: y, y2: y, stroke: 'var(--line)' }), Object.assign(svg('text', { x: pl - 6, y: y + 3, 'text-anchor': 'end' }), { textContent: num(Math.round((max * i) / 4)) })); }
    s.append(Object.assign(svg('text', { x: 11, y: pt + ph / 2, 'text-anchor': 'middle', transform: `rotate(-90 11 ${pt + ph / 2})`, class: 'axis-title' }), { textContent: yLabel }));
    bars.length = 0;
    rows.forEach((r, i) => {
      const x = pl + i * slot, v = vals[i], hh = v ? Math.max(1.5, (ph * v) / max) : 0;
      const bar = svg('rect', { x, y: pt + ph - hh, width: bw, height: hh, class: 'tbar', fill: 'var(--c1)' });
      const hit = svg('rect', { x, y: pt, width: slot, height: ph, fill: 'transparent', class: 'bar-hit', onmouseenter: () => show(i), onfocus: () => show(i), onclick: () => zoom(i) });
      bars.push(bar); s.append(bar, hit);
    });
    for (const t of timeTicks(starts, bucket, plot)) {
      const x = pl + t.i * slot + slot / 2;
      s.append(svg('line', { x1: x, x2: x, y1: pt + ph, y2: pt + ph + 4, stroke: 'var(--line-strong)' }), Object.assign(svg('text', { x, y: pt + ph + 15, 'text-anchor': 'middle' }), { textContent: t.label }), t.sub ? Object.assign(svg('text', { x, y: pt + ph + 27, 'text-anchor': 'middle', class: 'axis-sub' }), { textContent: t.sub }) : null);
    }
    s.append(Object.assign(svg('text', { x: W - pr, y: H - 2, 'text-anchor': 'end', class: 'axis-title' }), { textContent: `Time (${tzLabel()}) · each bar = ${bucketName(bucket)}` }));
    s.addEventListener('keydown', (e) => { const k = e.key; if (k === 'ArrowRight') show(Math.min(rows.length - 1, cursor + 1)); else if (k === 'ArrowLeft') show(Math.max(0, cursor < 0 ? rows.length - 1 : cursor - 1)); else if (k === 'Home') show(0); else if (k === 'End') show(rows.length - 1); else if (k === 'Enter' || k === ' ') zoom(cursor); else return; e.preventDefault(); });
    s.addEventListener('mouseleave', () => { if (document.activeElement !== s) show(-1); });
    if (cursor >= 0) show(cursor);
    return s;
  };
  return h('div', { class: 'tbars-wrap' }, fluid(draw), readout);
}
// items: [{k,label?,n}]
export function barList(items, { onClick, colorFn, wrap = true } = {}) {
  if (!items.length) return null; const max = Math.max(...items.map((i) => Number(i.n)), 1);
  return h('div', { class: 'barlist' + (wrap ? ' wrap' : '') }, items.map((i) => {
    const bar = h('i', {}); bar.style.width = (100 * Number(i.n)) / max + '%'; if (colorFn) bar.style.background = colorFn(i);
    const name = String(i.label || i.k || '(none)');
    return h('div', { class: 'barrow' }, onClick ? h('button', { class: 'lnk lbl', title: name, onclick: () => onClick(i) }, name) : h('span', { class: 'lbl', title: name }, name), h('div', { class: 'bar' }, bar), h('span', { class: 'mono' }, num(i.n)));
  }));
}

// ------------------------------------------------------------------ table + pager
export function table(cols, rows, { onRow, sort, onSort, rowClass, cls } = {}) {
  const head = h('tr', {}, cols.map((c) => h('th', { class: ((c.sort ? 'sortable ' : '') + (c.cls || '')).trim(), scope: 'col', title: c.tip || null, 'aria-sort': sort && sort.col === c.sort ? (sort.dir === 'asc' ? 'ascending' : 'descending') : null,
    onclick: c.sort && onSort ? () => onSort(c.sort) : null }, c.label === '' ? h('span', { class: 'sr' }, 'Actions') : c.label + (sort && c.sort && sort.col === c.sort ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''))));
  const body = rows.map((r) => {
    const tr = h('tr', { class: (onRow ? 'click ' : '') + (rowClass ? rowClass(r) : ''), tabindex: onRow ? 0 : null, onclick: onRow ? () => onRow(r) : null, onkeydown: onRow ? (e) => e.key === 'Enter' && onRow(r) : null }, cols.map((c) => h('td', { class: c.cls || null, 'data-label': c.label || null }, c.render ? c.render(r) : r[c.key])));
    return tr;
  });
  body.forEach((tr) => [...tr.children].forEach((td, i) => sizeCell(td, cols[i].cls)));
  return h('div', { class: 'tablewrap' }, h('table', { class: cls || null }, h('thead', {}, head), h('tbody', {}, body)));
}
// Words are only broken inside a cell when the cell holds a very long unbroken value (path, hash, image reference, host name): that column gets a floor width and may wrap it.
// A column of sentences also gets a floor width. Everything else keeps its words whole and the table scrolls inside its card when the columns cannot fit.
export const cellShape = (texts) => ({ long: texts.some((t) => t.split(/[ \t\r\n]+/).some((w) => w.length > 24)), prose: texts.reduce((n, t) => n + t.length, 0) > 48 });
function sizeCell(td, cls) {
  if (/(^| )(nw|trunc|num|wide|wider|ident|c-[a-z_-]+)( |$)/.test(cls || '')) return;      // the column already says how it wants to be sized
  const texts = []; const walk = (n) => { if (n.nodeType === 3) texts.push(String(n.textContent)); else for (const k of n.childNodes || []) walk(k); }; walk(td);
  const s = cellShape(texts); if (s.long) td.classList.add('long'); if (s.prose) td.classList.add('prose');
}
export function pager(total, limit, offset, go, onSize) {
  const size = onSize ? h('span', { class: 'row' }, h('span', { class: 'dim' }, 'Rows per page'), h('select', { 'aria-label': 'Rows per page', onchange: (e) => onSize(Number(e.target.value)) }, [25, 50, 100, 200].map((n) => h('option', { value: n, selected: n === limit }, n)))) : null;
  if (total <= limit && offset === 0) return h('div', { class: 'pager' }, `${num(total)} result${total === 1 ? '' : 's'}`, h('span', { style: { flex: 1 } }), size);
  return h('div', { class: 'pager' }, h('button', { class: 'pg', disabled: offset === 0, 'aria-label': 'Previous page', onclick: () => go(Math.max(0, offset - limit)) }, icon('chevronLeft')), h('button', { class: 'pg', disabled: offset + limit >= total, 'aria-label': 'Next page', onclick: () => go(offset + limit) }, icon('chevronRight')),
    `Rows ${num(offset + 1)}–${num(Math.min(offset + limit, total))} of ${num(total)}`, h('span', { style: { flex: 1 } }), size);
}

// ------------------------------------------------------------------ drawer / toast / misc
let drawerEl = null;
// A panel can open as a drawer (a quick preview, with a link to its full page) or, on the route #/open?panel=..., as the page itself: the SAME builder renders into the page, so the
// full page and the drawer never differ. While a page host is set, drawer() renders into it and the overlay is never created.
let pageHost = null;
export function pageMode(el) { pageHost = el || null; }
export const inPageMode = () => !!pageHost;
let nextFull = '';
/** the full-page address of the drawer about to be opened (set by the opener, consumed by the next drawer() call) */
export const fullPageFor = (href) => { nextFull = href; };
export function drawer(title, build, fullPage) {
  const full = fullPage || nextFull; nextFull = '';
  if (pageHost) {
    const body = h('div', {}, loading());
    pageHost.replaceChildren(h('div', { class: 'row', style: { justifyContent: 'space-between', alignItems: 'center' } }, h('h3', { style: { margin: 0 } }, title),
      h('button', { title: 'Copy a link to this page', onclick: () => { navigator.clipboard && navigator.clipboard.writeText(location.href).then(() => toast('Link copied')); } }, 'Copy link')), body);
    Promise.resolve().then(() => build(body)).catch((e) => body.replaceChildren(errBox(e)));
    return body;
  }
  closeDrawer(); const prev = document.activeElement;
  const body = h('div', {}, loading());
  const scrim = h('div', { class: 'scrim', onclick: closeDrawer });
  drawerEl = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': title, tabindex: '-1' }, h('div', { class: 'drawer-head' }, h('h3', {}, title), h('span', { class: 'row' },
    full ? h('a', { class: 'btn', href: full, title: 'Open this panel as a full page with its own address', onclick: closeDrawer }, 'Open full page') : null,
    h('button', { title: 'Copy a link to this view', onclick: () => { navigator.clipboard && navigator.clipboard.writeText(location.href).then(() => toast('Link copied')); } }, 'Copy link'), h('button', { onclick: closeDrawer, 'aria-label': 'Close' }, '✕'))), body);
  drawerEl._scrim = scrim; drawerEl._prev = prev; document.body.append(scrim, drawerEl); drawerEl.focus();
  const trap = document.querySelector('.modal-back') ? null : trapFocus(drawerEl); drawerEl._trap = trap;
  const esc = (e) => { if (e.key === 'Escape' && !document.querySelector('.modal-back')) { closeDrawer(); document.removeEventListener('keydown', esc); } }; document.addEventListener('keydown', esc);
  Promise.resolve().then(() => build(body)).catch((e) => body.replaceChildren(errBox(e)));
  return body;
}
export function closeDrawer() { if (drawerEl) { const p = drawerEl._prev; if (drawerEl._trap) document.removeEventListener('keydown', drawerEl._trap); drawerEl._scrim && drawerEl._scrim.remove(); drawerEl.remove(); drawerEl = null; if (p && p.focus && document.contains(p)) p.focus(); } }
export function toast(msg) { const t = h('div', { class: 'toast', role: 'status' }, msg); document.body.append(t); setTimeout(() => t.remove(), 3500); }
export const kv = (obj) => h('dl', { class: 'kv' }, Object.entries(obj).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length) ? h('span', { class: 'dim' }, 'Not available') : v)]));
const isEmpty = (v) => v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length);
// Like kv, but fields with no value are tucked behind one "Show N empty fields" button instead of a wall of "Not available".
export function kvSmart(obj) {
  const full = Object.entries(obj).filter(([, v]) => !isEmpty(v)); const empty = Object.entries(obj).filter(([, v]) => isEmpty(v));
  const box = h('div', {}, full.length ? kv(Object.fromEntries(full)) : h('div', { class: 'muted' }, 'No values.'));
  if (empty.length) {
    const more = h('div', { class: 'hidden' }, kv(Object.fromEntries(empty)));
    const btn = h('button', { class: 'lnk small', 'aria-expanded': 'false', onclick: () => { const open = more.classList.toggle('hidden') === false; btn.textContent = open ? 'Hide empty fields' : `Show ${empty.length} empty field${empty.length === 1 ? '' : 's'}`; btn.setAttribute('aria-expanded', String(open)); } }, `Show ${empty.length} empty field${empty.length === 1 ? '' : 's'}`);
    box.append(h('div', { style: { margin: '6px 0' } }, btn), more);
  }
  return box;
}
export const pre = (o) => h('pre', { class: 'raw' }, typeof o === 'string' ? o : JSON.stringify(o, null, 2));
export const link = (text, href) => h('a', { href }, text);

// ------------------------------------------------------------------ SOC charts (pure SVG, no dependencies)
export const PALETTE = ['var(--c1)', 'var(--c2)', 'var(--c3)', 'var(--c4)', 'var(--c5)', 'var(--c6)', 'var(--c7)', 'var(--c8)'];
const arc = (cx, cy, r0, r1, a0, a1) => {
  const p = (r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  const large = a1 - a0 > Math.PI ? 1 : 0; const [x0, y0] = p(r1, a0), [x1, y1] = p(r1, a1), [x2, y2] = p(r0, a1), [x3, y3] = p(r0, a0);
  return `M${x0} ${y0} A${r1} ${r1} 0 ${large} 1 ${x1} ${y1} L${x2} ${y2} A${r0} ${r0} 0 ${large} 0 ${x3} ${y3}Z`;
};
// items: [{k,label?,n}] -> donut + legend. colorFn(item, idx) optional. center: {value,label}
// a slice that exists never reads as 0%
const pctText = (frac) => (frac < 0.01 ? '<1%' : (frac * 100).toFixed(0) + '%');
export function donut(items, { onClick, colorFn, center, size = 160, pie = false } = {}) {
  items = (items || []).filter((i) => Number(i.n) > 0); if (!items.length) return null;
  const total = items.reduce((a, i) => a + Number(i.n), 0); const cx = size / 2, r1 = size / 2 - 4, r0 = pie ? 0 : r1 * 0.62;
  const s = svg('svg', { viewBox: `0 0 ${size} ${size}`, class: 'chart donut', role: 'img', 'aria-label': 'Distribution chart', width: size, height: size });
  let a = -Math.PI / 2;
  items.forEach((i, idx) => {
    const frac = Number(i.n) / total; const a1 = a + Math.min(frac, 0.99999) * Math.PI * 2; const col = colorFn ? colorFn(i, idx) : PALETTE[idx % PALETTE.length];
    const path = svg('path', { d: arc(cx, cx, r0, r1, a, a1), fill: col, class: 'slice', tabindex: onClick ? 0 : -1, stroke: items.length > 1 ? 'var(--panel)' : 'none', 'stroke-width': 1.5 },
      Object.assign(svg('title'), { textContent: `${i.label || i.k || '(none)'}: ${num(i.n)} (${(frac * 100).toFixed(1)}%)` }));
    if (onClick) { path.addEventListener('click', () => onClick(i)); path.addEventListener('keydown', (e) => e.key === 'Enter' && onClick(i)); }
    s.append(path); a = a1;
  });
  if (!pie) {
    const t1 = svg('text', { x: cx, y: cx + 2, 'text-anchor': 'middle', class: 'dv' }); t1.textContent = center ? center.value : num(total);
    const t2 = svg('text', { x: cx, y: cx + 16, 'text-anchor': 'middle', class: 'dl' }); t2.textContent = center ? center.label : 'total';
    s.append(t1, t2);
  }
  const legend = h('ul', { class: 'dlegend' }, items.slice(0, 10).map((i, idx) => {
    const name = String(i.label || i.k || '(none)'); const col = colorFn ? colorFn(i, idx) : PALETTE[idx % PALETTE.length]; const sw = h('i', {}); sw.style.background = col;
    const body = [sw, h('span', { class: 'nm', title: name }, name), h('span', { class: 'mono' }, num(i.n)), h('span', { class: 'muted pc' }, pctText(Number(i.n) / total))];
    return h('li', {}, onClick ? h('button', { class: 'lnk row2', onclick: () => onClick(i) }, body) : h('span', { class: 'row2' }, body));
  }));
  return h('div', { class: 'donutwrap' }, s, legend);
}
// group a [{t,band,n}] series into [{k,n}] totals (for donuts built from time-series data)
export const sumBy = (rows, order) => { const m = {}; (rows || []).forEach((r) => { m[r.band] = (m[r.band] || 0) + Number(r.n); }); return (order || Object.keys(m)).filter((k) => m[k]).map((k) => ({ k, n: m[k] })); };

// multi-line / area chart from [{t,band,n}] (one line per band)
export function lineChart(rows, { bucket = 3600, order, onSelect, height = 190, area = true, range } = {}) {
  const ser = buildSeries(rows, { bucket, order, range });
  if (!ser) return null;
  const { times, bands, by } = ser; const { ticks, top } = niceTicks(ser.max);
  const span = times.length ? times[times.length - 1] - times[0] + bucket : 0;
  const lab = (t) => axisLabel(t, { bucket, span, zone: tzName() });
  const draw = (W) => {
  const H = height, pl = Math.max(40, num(top).length * 6.5 + 8), pb = 20, pt = 8;
  const X = (i) => pl + (times.length === 1 ? (W - pl) / 2 : (i * (W - pl - 6)) / (times.length - 1)); const Y = (v) => H - pb - ((H - pb - pt) * v) / top;
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': `Line chart of events per ${bucket >= 3600 ? bucket / 3600 + ' h' : bucket / 60 + ' min'} bucket (times in ${tzLabel()})`, width: W, height: H });
  for (const v of ticks) { const y = Y(v); s.append(svg('line', { x1: pl, x2: W, y1: y, y2: y, stroke: 'var(--line)', 'stroke-dasharray': v ? '3 3' : '' }), Object.assign(svg('text', { x: pl - 4, y: y + 3, 'text-anchor': 'end' }), { textContent: num(v) })); }
  bands.forEach((b, bi) => {
    const pts = times.map((t, i) => [X(i), Y(by[b][t] || 0)]); const col = BAND_COLORS[b] || PALETTE[bi % PALETTE.length];
    const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    if (area && pts.length > 1) s.append(svg('path', { d: d + ` L${pts[pts.length - 1][0]} ${H - pb} L${pts[0][0]} ${H - pb}Z`, fill: col, opacity: 0.12 }));
    s.append(svg('path', { d, fill: 'none', stroke: col, 'stroke-width': 1.8, 'stroke-linejoin': 'round' }));
    if (pts.length === 1) s.append(svg('circle', { cx: pts[0][0], cy: pts[0][1], r: 3.5, fill: col }));      // a single bucket: a line would be invisible, so draw the point
  });
  const bw = (W - pl) / times.length;
  times.forEach((t, i) => {
    const hit = svg('rect', { x: X(i) - bw / 2, y: pt, width: bw, height: H - pb - pt, fill: 'transparent', class: 'hit', tabindex: onSelect ? 0 : -1 },
      Object.assign(svg('title'), { textContent: `${lab(t)} ${tzLabel()}\n` + bands.map((b) => `${b}: ${num(by[b][t] || 0)}`).join('\n') }));
    if (onSelect) hit.addEventListener('click', () => { onSelect(new Date(t * 1000).toISOString(), new Date((t + bucket) * 1000).toISOString()); });
    s.append(hit);
  });
  for (const i of labelIndexes(times, lab, Math.max(2, Math.floor(W / 90)))) { const text = lab(times[i]), half = text.length * 3.2; const anchor = X(i) + half > W ? 'end' : X(i) - half < 0 ? 'start' : 'middle';      // a label near an edge is pulled inside the chart
    s.append(Object.assign(svg('text', { x: anchor === 'end' ? W : anchor === 'start' ? 0 : X(i), y: H - 5, 'text-anchor': anchor }), { textContent: text })); }
  return s; };
  return h('div', {}, fluid(draw), h('div', { class: 'legend' }, bands.map((b, bi) => h('span', {}, h('i', { style: { background: BAND_COLORS[b] || PALETTE[bi % PALETTE.length] } }), b)), h('span', { class: 'dim' }, `events per ${bucket >= 3600 ? bucket / 3600 + ' h' : bucket / 60 + ' min'} · ${tzLabel()}`)));
}

// weekday x hour heatmap from [{d (1=Mon..7), hr, n}]
export function heatmap(rows) {
  if (!rows || !rows.length) return null;
  const m = {}; let max = 1; rows.forEach((r) => { m[r.d + ':' + r.hr] = Number(r.n); max = Math.max(max, Number(r.n)); });
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const draw = (W) => { const pl = 34, pt = 14, ch = 20, cw = Math.max(10, (W - pl) / 24);
  const s = svg('svg', { viewBox: `0 0 ${W} ${pt + 7 * ch + 4}`, class: 'chart', role: 'img', 'aria-label': 'Alert activity by weekday and hour (UTC)', width: W, height: pt + 7 * ch + 4 });
  for (let hr = 0; hr < 24; hr += 3) s.append(Object.assign(svg('text', { x: pl + hr * cw + cw / 2, y: 10, 'text-anchor': 'middle' }), { textContent: String(hr).padStart(2, '0') }));
  days.forEach((dn, di) => {
    s.append(Object.assign(svg('text', { x: pl - 6, y: pt + di * ch + 12, 'text-anchor': 'end' }), { textContent: dn }));
    for (let hr = 0; hr < 24; hr++) {
      const v = m[di + 1 + ':' + hr] || 0;
      s.append(svg('rect', { x: pl + hr * cw + 1, y: pt + di * ch + 1, width: cw - 2, height: ch - 2, rx: 2, fill: v ? 'var(--c1)' : 'var(--panel2)', opacity: v ? 0.18 + 0.82 * (v / max) : 1 },
        Object.assign(svg('title'), { textContent: `${dn} ${String(hr).padStart(2, '0')}:00 UTC — ${num(v)} alerts` })));
    }
  });
  return s; };
  return h('div', {}, fluid(draw), h('div', { class: 'muted small' }, 'Hours are UTC. Darker = more alerts.'));
}

// semicircle gauge 0..100
export function gauge(value, { label = '', color } = {}) {
  const v = Math.max(0, Math.min(100, Number(value) || 0)); const W = 200, cx = 100, cy = 100, r1 = 86, r0 = 64;
  const col = color || (v >= 75 ? 'var(--crit)' : v >= 50 ? 'var(--high)' : v >= 25 ? 'var(--med)' : 'var(--ok)');
  const s = svg('svg', { viewBox: `0 0 ${W} 120`, class: 'chart gauge', role: 'img', 'aria-label': `${label} ${v} of 100`, width: '100%' });
  s.append(svg('path', { d: arc(cx, cy, r0, r1, Math.PI, Math.PI * 2 - 0.0001), fill: 'var(--panel2)' }), svg('path', { d: arc(cx, cy, r0, r1, Math.PI, Math.PI + (Math.PI * v) / 100 + 0.0001), fill: col }));
  const t = svg('text', { x: cx, y: cy - 6, 'text-anchor': 'middle', class: 'gv' }); t.textContent = String(Math.round(v));
  const l = svg('text', { x: cx, y: cy + 12, 'text-anchor': 'middle', class: 'dl' }); l.textContent = label; s.append(t, l);
  return s;
}

// tiny inline trend line from numbers
export function sparkline(values, { color = 'var(--c1)', w = 90, hgt = 26 } = {}) {
  if (!values || values.length < 2) return null; const max = Math.max(...values, 1), min = Math.min(...values, 0);
  const pts = values.map((v, i) => `${((i * (w - 2)) / (values.length - 1) + 1).toFixed(1)},${(hgt - 2 - ((hgt - 4) * (v - min)) / (max - min || 1)).toFixed(1)}`).join(' ');
  return svg('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'spark', width: w, height: hgt, 'aria-hidden': 'true' }, svg('polyline', { points: pts, fill: 'none', stroke: color, 'stroke-width': 1.6 }));
}

// KPI tile with optional sparkline + colored left accent (Wazuh-style summary stat)
export const stat = (label, value, { sub, href, tone, spark, icon } = {}) => h(href ? 'a' : 'div', { class: 'stat t-' + (tone || 'none'), href },
  h('div', { class: 'stat-top' }, h('span', { class: 'stat-ico', 'aria-hidden': 'true' }, icon || ''), h('span', { class: 'stat-l' }, label)),
  h('div', { class: 'stat-v' }, typeof value === 'number' ? num(value) : value), sub ? h('div', { class: 'stat-s' }, sub) : null, spark || null);


// ------------------------------------------------------------------ modal (confirmations for impactful actions) + SVG icons
export function modal(title, build) {
  document.querySelectorAll('.modal-back').forEach((x) => x.remove());
  const prev = document.activeElement; const body = h('div', {}); let trap = null; const close = () => { back.remove(); document.removeEventListener('keydown', esc); if (trap) document.removeEventListener('keydown', trap); if (prev && prev.focus) prev.focus(); };
  const box = h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title }, h('div', { class: 'row', style: { justifyContent: 'space-between' } }, h('h3', {}, title), h('button', { onclick: close, 'aria-label': 'Close' }, '✕')), body);
  const back = h('div', { class: 'modal-back', onclick: (e) => e.target === back && close() }, box); const esc = (e) => e.key === 'Escape' && close();
  document.addEventListener('keydown', esc); document.body.append(back); trap = trapFocus(box); build(body, close);
  const first = box.querySelector('input,select,textarea,button.primary'); if (first) first.focus();
  return close;
}
const ICONS = {
  overview: 'M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z', alert: 'M12 3l10 18H2zM12 10v5M12 18v.5', intel: 'M12 2a7 7 0 00-4 12.7V18h8v-3.3A7 7 0 0012 2zM9 21h6',
  file: 'M6 2h9l5 5v15H6zM14 2v6h6', vuln: 'M12 2l9 4v6c0 5-4 9-9 10-5-1-9-5-9-10V6zM12 8v5M12 16v.5', box: 'M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 4 9-4M12 11v10',
  k8s: 'M12 2l9 5v10l-9 5-9-5V7zM12 8v8M8 10l8 4M16 10l-8 4', ports: 'M4 12h16M14 6l6 6-6 6M10 6L4 12l6 6', ai: 'M12 3l2 5 5 2-5 2-2 5-2-5-5-2 5-2zM19 15l1 2 2 1-2 1-1 2-1-2-2-1 2-1z',
  search: 'M11 4a7 7 0 100 14 7 7 0 000-14zM21 21l-5-5', logout: 'M9 4H5v16h4M16 8l4 4-4 4M20 12H9', panel: 'M3 4h18v16H3zM9 4v16',
  menu: 'M3 6h18M3 12h18M3 18h18', refresh: 'M20 12a8 8 0 11-2.6-5.9M20 4v5h-5', layers: 'M12 2l10 5-10 5L2 7zM2 12l10 5 10-5M2 17l10 5 10-5', key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 11-7.8 7.8 5.5 5.5 0 017.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4', users: 'M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM22 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8', grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z', check: 'M5 12l5 5L20 7M3 3h18v18H3z', book: 'M4 4h12a4 4 0 014 4v12H8a4 4 0 01-4-4zM8 4v16',
  chevronDown: 'M6 9l6 6 6-6', chevronLeft: 'M15 6l-6 6 6 6', chevronRight: 'M9 6l6 6-6 6',
  hosts: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.5M7 17h.5', admin: 'M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2', response: 'M4 12l5 5L20 6',
};
export const icon = (name) => svg('svg', { viewBox: '0 0 24 24', width: 16, height: 16, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.7, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'ico' }, svg('path', { d: ICONS[name] || ICONS.overview }));

// ------------------------------------------------------------------ entity pivots (NDR "Ent"): click any IP / host / user / rule / port / CVE for the same few investigative moves
let ENT = () => []; let entMenu = null;
export const setEnt = (fn) => { ENT = fn; };
function closeEnt() { if (entMenu) { entMenu.remove(); entMenu = null; } }
document.addEventListener('mousedown', (e) => { if (entMenu && !entMenu.contains(e.target)) closeEnt(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeEnt(); });
export function ent(type, value, label) {
  if (value === undefined || value === null || value === '' || value === '0.0.0.0') return h('span', { class: 'dim' }, 'Not available');
  const v = String(value);
  return h('button', { class: 'ent' + (['ip', 'port', 'cve'].includes(type) ? ' mono' : ''), title: `${type}: ${v} — click for pivots`, onclick: (e) => {
    e.stopPropagation(); closeEnt(); const r = e.currentTarget.getBoundingClientRect();
    const items = ENT(type, v).concat([['Copy value', () => { navigator.clipboard && navigator.clipboard.writeText(v).then(() => toast('Copied')); }]]);
    entMenu = h('div', { class: 'pop entmenu', role: 'menu', style: { left: Math.min(r.left + window.scrollX, window.innerWidth - 300) + 'px', top: (r.bottom + window.scrollY + 4) + 'px' } },
      h('div', { class: 'hd' }, `${type}: ${short(v, 40)}`), items.map(([t, fn]) => h('button', { role: 'menuitem', onclick: () => { closeEnt(); fn(); } }, t)));
    document.body.append(entMenu); const first = entMenu.querySelector('button'); if (first) first.focus();
  } }, label || v);
}

// stacked severity bar + legend (NDR "SevStack"); counts keyed by critical/high/medium/low
export function sevStack(counts, onSelect) {
  const order = ['critical', 'high', 'medium', 'low']; const total = order.reduce((a, k) => a + Number(counts[k] || 0), 0); if (!total) return null;
  const col = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' };
  return h('div', { class: 'sevstack' }, h('div', { class: 'stackbar', role: 'img', 'aria-label': 'Severity distribution' }, order.filter((k) => counts[k]).map((k) => { const b = h('button', { title: `${k}: ${num(counts[k])}`, 'aria-label': `${k} ${counts[k]}`, onclick: () => onSelect && onSelect(k) }); b.style.width = (100 * Number(counts[k])) / total + '%'; b.style.background = col[k]; return b; })),
    h('div', { class: 'legend' }, order.map((k) => h('button', { class: 'lnk', onclick: () => onSelect && onSelect(k) }, h('i', { style: { background: col[k] } }), k, h('b', { class: 'num' }, num(counts[k] || 0))))));
}
