// Security reports page: choose the scope -> generate (one section at a time, with progress) -> preview -> download the PDF or start another.
// The report being worked on is kept in memory while the signed-in person moves around the console; it is dropped when another account signs in or the page is reloaded.
import { h, svg, api, ApiError, table, loading, errBox, toast } from './lib.js';
import * as R from './reports.js';

let S = null;                                   // { owner, view, form, options, optionsError, plan, steps, parts, sections, error, download, draw, run }
const fresh = (owner) => ({ owner, view: 'form', form: R.emptyForm(), options: null, optionsError: null, plan: null, steps: [], parts: [], sections: [], error: null, fieldError: {}, download: null, run: 0, hostQuery: '' });
const redraw = () => { if (S && S.draw) S.draw(); };

export function reportsPage(owner, header) {
  if (!S || S.owner !== owner) S = fresh(owner);
  const body = h('div', { class: 'rp' });
  const out = h('div', {}, header('Reports', 'Generate, preview and download a PDF security report built from the data the platform has collected.'), body);
  const state = S;
  state.draw = () => { if (S !== state) return; body.replaceChildren(({ form: formView, running: runningView, failed: runningView, preview: previewView })[state.view]()); };
  state.draw();
  if (!state.options) loadOptions(state);
  return out;
}
async function loadOptions(state) {
  state.optionsError = null;
  try { state.options = await api('/reports/options'); } catch (e) { if (e.status === 401) return; state.optionsError = e; }
  if (S === state && state.view === 'form') redraw();
}

// ------------------------------------------------------------------ 1. scope
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const fieldError = (name) => (S.fieldError[name] ? h('div', { class: 'rp-err', role: 'alert', id: 'rp-err-' + name }, S.fieldError[name]) : null);
function checks(name, items, empty) {
  if (!items.length) return h('div', { class: 'muted small' }, empty);
  return h('div', { class: 'rp-checks' }, items.map(([value, label, hint]) => h('label', { class: 'rp-check' }, h('input', { type: 'checkbox', checked: S.form[name].includes(value), onchange: (e) => { S.form[name] = R.toggle(S.form[name], value, e.target.checked); const n = e.target.closest('.panel').querySelector(`[data-count="${name}"]`); if (n) n.textContent = countText(name); } }), h('span', {}, label), hint ? h('span', { class: 'muted small' }, hint) : null)));
}
const countText = (name) => (S.form[name].length ? `${S.form[name].length} selected` : 'None selected: all are included');
const counter = (name) => h('div', { class: 'muted small', 'data-count': name, 'aria-live': 'polite' }, countText(name));
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function formView() {
  const f = S.form; const o = S.options;
  if (!o) return S.optionsError ? errBox(S.optionsError, () => { const st = S; st.optionsError = null; redraw(); loadOptions(st); }) : loading('Loading the report filters…');
  const hosts = R.hostLabels(o.hosts || []);
  const hostList = h('div', { class: 'rp-hosts', role: 'group', 'aria-label': 'Hosts' });
  const drawHosts = () => {
    const match = R.hostMatches(hosts, S.hostQuery);
    hostList.replaceChildren(match.length ? checks('hosts', match.map((x) => [x.id, x.label, [x.kind, x.synthetic ? 'demo' : ''].filter(Boolean).join(' · ')]), '') : h('div', { class: 'muted small' }, hosts.length ? 'No host matches this search.' : o.hosts ? 'No hosts are known to the platform yet.' : 'The host list is not available.'));
  };
  drawHosts();
  const custom = h('div', { class: 'row rp-custom' }, ['from', 'to'].map((k) => h('label', {}, k === 'from' ? 'Start (IST)' : 'End (IST)', h('input', { type: 'datetime-local', value: f[k], 'aria-label': (k === 'from' ? 'Start' : 'End') + ' date and time, IST', oninput: (e) => { f[k] = e.target.value; } }), fieldError(k))));
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Generate report');
  return h('form', { class: 'rp-form', novalidate: true, onsubmit: (e) => { e.preventDefault(); start(); } },
    S.error ? h('div', { class: 'notice rp-bad', role: 'alert' }, S.error) : null,
    (o.errors || []).map((m) => h('div', { class: 'notice', role: 'status' }, m + ' You can still generate a report; that filter will include everything.')),
    card('Report and period',
      h('label', { class: 'rp-title' }, 'Report title (optional)', h('input', { type: 'text', maxlength: 100, value: f.title, placeholder: 'Security report', oninput: (e) => { f.title = e.target.value; } }), fieldError('title')),
      h('div', { class: 'rp-label' }, 'Date range'),
      h('div', { class: 'seg rp-seg', role: 'group', 'aria-label': 'Date range' }, R.RANGES.map(([v, l]) => h('button', { type: 'button', 'aria-pressed': f.range === v ? 'true' : 'false', onclick: () => { f.range = v; S.fieldError = {}; redraw(); } }, l))),
      f.range === 'custom' ? custom : null, fieldError('range'),
      h('div', { class: 'muted small' }, `Times are in ${o.timezone}. A report can cover up to ${o.max_days} days.`)),
    h('p', { class: 'muted small' }, 'Filters are optional. If you select nothing in a filter, everything is included. The report states which sections each filter changes.'),
    h('div', { class: 'rp-grid' },
      card('Hosts',
        h('div', { class: 'row' }, h('input', { type: 'search', placeholder: 'Search hosts', 'aria-label': 'Search hosts', value: S.hostQuery, oninput: (e) => { S.hostQuery = e.target.value; drawHosts(); } }),
          h('button', { type: 'button', class: 'mini-btn', onclick: () => { f.hosts = []; redraw(); } }, 'Clear')), counter('hosts'), hostList, fieldError('hosts')),
      card('Alert severity', h('div', { class: 'muted small' }, 'Changes alerts and affected hosts.'), counter('severity'), checks('severity', o.severities.map((s) => [s, cap(s)]), '')),
      card('Event types', h('div', { class: 'muted small' }, 'Changes security events. Types seen in the last 92 days.'), counter('families'),
        h('div', { class: 'rp-hosts' }, checks('families', (o.families || []).map((x) => [x.id, x.id, `${R.showValue(Number(x.n))} events`]), o.families ? 'No events are stored yet.' : 'The list of event types is not available.')), fieldError('families')),
      card('Incident status', h('div', { class: 'muted small' }, 'Changes incidents.'), counter('incident_status'), checks('incident_status', o.incident_statuses.map((s) => [s, cap(s)]), ''))),
    h('div', { class: 'row rp-actions' }, submit, h('button', { type: 'button', onclick: () => { S.form = R.emptyForm(); S.fieldError = {}; S.error = null; S.hostQuery = ''; redraw(); } }, 'Reset filters')));
}

// ------------------------------------------------------------------ 2. generation
async function start() {
  const state = S; state.error = null; state.fieldError = R.formProblems(state.form, { maxDays: state.options.max_days, maxHosts: state.options.max_hosts });
  if (Object.keys(state.fieldError).length) { redraw(); const el = document.querySelector('.rp-err'); if (el) el.scrollIntoView({ block: 'center' }); return; }
  const run = ++state.run;
  state.view = 'running'; state.plan = null; state.parts = []; state.sections = []; state.steps = []; state.download = null; redraw();
  try { state.plan = await api('/reports/plan', { method: 'POST', body: R.requestBody(state.form) }); }
  catch (e) {
    if (e.status === 401 || run !== state.run) return;
    state.view = 'form'; if (e.field) state.fieldError = { [e.field]: e.message }; state.error = 'The report could not be started: ' + e.message; redraw(); return;
  }
  if (run !== state.run) return;
  state.steps = R.newSteps(state.plan.sections); redraw();
  await collect(state, run, state.steps.map((s) => s.id));
}
/** asks for the listed sections one after another; stops at the first request that fails, keeping what is already done */
async function collect(state, run, ids) {
  for (const id of ids) {
    const step = state.steps.find((s) => s.id === id); step.state = 'running'; if (S === state) redraw();
    for (let tries = 0; ; tries++) {
      try {
        const r = await api('/reports/section', { method: 'POST', body: { manifest: state.plan.manifest, signature: state.plan.signature, section: id } });
        if (run !== state.run) return;                                         // cancelled, or another report was started
        const i = state.steps.indexOf(step); state.parts[i] = r; state.sections[i] = JSON.parse(r.payload); step.state = state.sections[i].status; break;
      } catch (e) {
        if (run !== state.run || e.status === 401) return;
        const next = R.onError(e, tries);
        if (next === 'wait') { await new Promise((ok) => setTimeout(ok, 2500)); if (run !== state.run) return; continue; }
        step.state = 'failed';
        if (next === 'restart') { state.view = 'form'; state.error = e.message; } else { state.view = 'failed'; state.error = `"${step.title}" could not be generated: ${e instanceof ApiError ? e.message : 'the server could not be reached'}`; }
        if (S === state) redraw(); return;
      }
    }
    if (S === state) redraw();
  }
  if (run !== state.run) return;
  state.view = 'preview'; state.error = null; if (S === state) { redraw(); const s = document.querySelector('.scrollarea'); if (s) s.scrollTop = 0; }
}
function runningView() {
  const failed = S.view === 'failed'; const p = R.progressOf(S.steps);
  const bar = h('progress', { max: p.total || 1, 'aria-label': 'Report generation progress' }); if (p.total) bar.value = p.done;
  const back = () => { S.run++; S.view = 'form'; S.error = null; redraw(); };
  return h('div', { class: 'panel rp-progress' }, h('h3', {}, failed ? 'Report generation stopped' : 'Generating your report'),
    h('div', {}, bar, h('div', { class: 'muted small', role: 'status', 'aria-live': 'polite' }, p.total ? `${p.done} of ${p.total} sections finished` : 'Checking the filters…'),
      h('ol', { class: 'rp-steps' }, S.steps.map((s) => h('li', { class: 'rp-step rp-step-' + s.state }, h('span', {}, s.title), h('span', { class: 'rp-step-state' }, R.STEP_TEXT[s.state])))),
      failed ? h('div', { class: 'state err', role: 'alert' }, h('div', {}, S.error), h('div', { class: 'muted' }, 'Sections already finished are kept.')) : null,
      h('div', { class: 'row rp-actions' }, failed ? h('button', { class: 'primary', onclick: () => { const run = ++S.run; S.view = 'running'; S.error = null; const left = S.steps.filter((s) => !S.sections[S.steps.indexOf(s)]).map((s) => s.id); redraw(); collect(S, run, left); } }, 'Retry') : null,
        h('button', { onclick: back }, failed ? 'Back to filters' : 'Cancel'))));
}

// ------------------------------------------------------------------ 3. preview and download
async function download(button) {
  const state = S; state.download = { busy: true }; redraw();
  try {
    const res = await fetch('/api/reports/pdf', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'siem-ui' }, body: JSON.stringify({ manifest: state.plan.manifest, signature: state.plan.signature, sections: state.parts }) });
    if (res.status === 401) { window.dispatchEvent(new Event('siem-unauth')); return; }
    if (!res.ok) { let j = {}; try { j = await res.json(); } catch { /* not JSON, e.g. a proxy error page */ } throw new ApiError(res.status, j.error || `the server answered ${res.status}`, j); }
    if (!(res.headers.get('Content-Type') || '').startsWith('application/pdf')) throw new ApiError(res.status, 'the server did not send a PDF');
    const blob = await res.blob(); const name = R.fileNameFrom(res.headers.get('Content-Disposition'));
    const url = URL.createObjectURL(blob); const a = h('a', { href: url, download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 30000);
    state.download = { name, pages: Number(res.headers.get('X-Report-Pages') || 0) }; toast('PDF downloaded');
  } catch (e) { state.download = { error: e.message || 'the server could not be reached', restart: e.status === 410 || e.code === 'invalid_report' }; }
  if (S === state) redraw();
}
const again = () => { const keep = { options: S.options, form: S.form }; const draw = S.draw; S.run++; Object.assign(S, fresh(S.owner), { options: keep.options, draw }); return keep; };
function previewView() {
  const sections = S.sections; const sum = R.executiveSummary(sections); const none = R.allUnavailable(sections); const dl = S.download || {};
  const retryIds = sections.filter((s) => s.status !== 'ok').map((s) => s.id);
  const jump = (id) => () => { const el = document.getElementById('rp-sec-' + id); if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' }); };
  const bar = h('div', { class: 'rp-bar' },
    h('button', { class: 'primary', disabled: dl.busy || none, onclick: (e) => download(e.target) }, dl.busy ? 'Preparing PDF…' : dl.name ? 'Download PDF again' : 'Download PDF'),
    h('button', { onclick: () => { S.run++; S.view = 'form'; S.error = null; S.download = null; redraw(); } }, 'Change filters'),
    h('button', { onclick: () => { again(); S.form = R.emptyForm(); redraw(); loadOptions(S); } }, 'Start another report'),
    h('span', { class: 'rp-dl', role: 'status', 'aria-live': 'polite' }, dl.name ? `Downloaded ${dl.name}${dl.pages ? ` (${dl.pages} pages)` : ''}` : ''));
  const problems = [
    dl.error ? h('div', { class: 'notice rp-bad', role: 'alert' }, 'The PDF could not be downloaded: ' + dl.error + ' ', dl.restart ? h('button', { onclick: () => { S.view = 'form'; S.download = null; redraw(); } }, 'Generate again') : h('button', { onclick: (e) => download(e.target) }, 'Try again')) : null,
    none ? h('div', { class: 'state err', role: 'alert' }, h('div', {}, 'None of the report data could be read'), h('div', { class: 'muted' }, 'There is nothing to download. Check that the platform database is reachable, then retry.')) : null,
    sum.incomplete.length ? h('div', { class: 'notice rp-bad', role: 'alert' }, `This report is incomplete. Parts of these could not be read: ${sum.incomplete.join(', ')}. They are marked "not available", here and in the PDF. `,
      h('button', { onclick: () => { const run = ++S.run; for (const id of retryIds) { const i = S.steps.findIndex((s) => s.id === id); S.steps[i].state = 'waiting'; S.sections[i] = undefined; S.parts[i] = undefined; } S.view = 'running'; S.download = null; redraw(); collect(S, run, retryIds); } }, 'Retry these sections')) : null,
    sum.empty ? h('div', { class: 'state rp-empty', role: 'status' }, h('div', {}, 'No matching data'), h('div', { class: 'muted' }, 'Nothing matched these filters in this period. Try a longer period or fewer filters. You can still download this report as a record of the search.')) : null];
  return h('div', { class: 'rp-preview' }, bar, problems,
    h('div', { class: 'panel' }, h('h3', {}, 'Report preview'), h('div', {},
      h('div', { class: 'rp-doc-title' }, JSON.parse(S.plan.manifest).title),
      h('dl', { class: 'kv' }, [['Period', S.plan.period], ['Generated', S.plan.generated], ['Report ID', JSON.parse(S.plan.manifest).report_id]].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      (JSON.parse(S.plan.manifest).notes || []).map((n) => h('div', { class: 'notice' }, n)),
      h('h4', {}, 'Applied filters'), table([{ label: 'Filter', render: (r) => r[0] }, { label: 'Value', cls: 'wide', render: (r) => r[1] }, { label: 'Applies to', cls: 'wide', render: (r) => r[2] }], S.plan.filter_rows),
      h('div', { class: 'row rp-jump', role: 'group', 'aria-label': 'Jump to a section' }, h('span', { class: 'muted small' }, 'Jump to:'), sections.map((s) => h('button', { class: 'mini-btn', onclick: jump(s.id) }, s.title))))),
    h('div', { class: 'panel' }, h('h3', {}, 'Executive summary'), h('div', {}, tiles(sum.headline), h('ul', { class: 'rp-summary' }, sum.bullets.map((b) => h('li', {}, b))), h('div', { class: 'muted small' }, 'These sentences are filled in from the figures in this report by fixed rules. No AI model writes any part of it.'))),
    sections.map((s) => h('section', { class: 'rp-section', id: 'rp-sec-' + s.id }, h('h3', { class: 'rp-section-title' }, s.title, s.status !== 'ok' ? h('span', { class: 'badge b-high' }, s.status === 'partial' ? 'partly available' : 'not available') : null), s.blocks.map(block))),
    h('p', { class: 'muted small' }, 'The preview and the PDF are drawn from the same figures. A count of 0 means the stored data was searched and nothing matched. "Not available" means it could not be read.'));
}
// tiles in full rows: all on one line when there is room, otherwise two even rows, otherwise pairs
const tiles = (items) => { const grid = h('div', { class: 'rp-tiles' }, items.map((i) => h('div', { class: 'rp-tile' }, h('div', { class: 'rp-tile-v' + (i.value === null ? ' rp-missing' : '') }, R.showValue(i.value)), h('div', { class: 'rp-tile-l' }, i.label), i.note ? h('div', { class: 'muted small' }, i.note) : null)));
  grid.style.setProperty('--rp-cols', Math.max(1, items.length)); grid.style.setProperty('--rp-mid', items.length <= 3 ? Math.max(1, items.length) : Math.ceil(items.length / 2));
  return h('div', { class: 'rp-tilebox' }, grid); };

function chart(b) {
  const L = R.chartLayout(b); const s = svg('svg', { viewBox: `0 0 ${L.width} ${L.height}`, class: 'rp-chart', role: 'img', 'aria-label': `${b.title}. ${R.legend(b).map((l) => l.text).join(', ')}.` });
  const text = (x, y, value, attrs = {}) => { const t = svg('text', { x, y, ...attrs }); t.textContent = value; return t; };
  L.columns.forEach((c) => { if (c.noData) s.append(svg('rect', { x: c.x, y: L.top, width: c.w + 0.3, height: L.plotH, class: 'rp-nodata' })); });
  L.ticks.forEach((t) => s.append(svg('line', { x1: L.left, x2: L.width, y1: t.y, y2: t.y, class: t.v ? 'rp-gridline' : 'rp-axis' }), text(L.left - 6, t.y + 3.5, R.showValue(t.v), { 'text-anchor': 'end', class: 'rp-tick' })));
  L.columns.forEach((c, i) => {
    const g = svg('g', {}); const tip = svg('title', {}); tip.textContent = R.columnTitle(b, c, i); g.append(tip);
    g.append(svg('rect', { x: c.x, y: L.top, width: c.w, height: L.plotH, class: 'rp-hit' }));
    c.parts.forEach((p) => g.append(svg('rect', { x: p.x, y: p.y, width: p.w, height: p.h, class: 'rp-s rp-s-' + p.key })));
    s.append(g);
  });
  L.xLabels.forEach((l) => s.append(text(l.x, L.height - 8, l.text, { 'text-anchor': 'middle', class: 'rp-tick' })));
  if (L.message) s.append(text(L.left + (L.width - L.left) / 2, L.top + L.plotH / 2, L.message, { 'text-anchor': 'middle', class: 'rp-msg' }));
  return h('div', {}, h('div', { class: 'rp-legend' }, R.legend(b).map((l) => h('span', {}, h('i', { class: 'rp-sw rp-s-' + l.key }), l.text)), L.columns.some((c) => c.noData) ? h('span', {}, h('i', { class: 'rp-sw rp-sw-nodata' }), 'No stored data') : null),
    h('div', { class: 'muted small' }, `Vertical axis: ${b.unit}`), h('div', { class: 'rp-chart-wrap', tabindex: 0, role: 'group', 'aria-label': b.title + ' chart' }, s), h('div', { class: 'muted small' }, b.note));
}
function barRows(b) {
  if (!b.items.length) return h('div', { class: 'muted' }, b.empty);
  const max = Math.max(1, ...b.items.map((i) => i.value));
  return h('div', {}, h('div', { class: 'rp-bars' }, b.items.map((i) => { const fill = h('i', { class: 'rp-s-' + (i.key || 'other') }); fill.style.width = (100 * i.value) / max + '%';
    return h('div', { class: 'rp-bar-row' }, h('span', { class: 'rp-bar-label' }, i.label), h('span', { class: 'rp-bar-track', 'aria-hidden': 'true' }, fill), h('span', { class: 'rp-bar-value' }, R.showValue(i.value))); })), b.note ? h('div', { class: 'muted small' }, b.note) : null);
}
function block(b) {
  if (b.type === 'kpis') return tiles(b.items);
  if (b.type === 'note') return h('div', { class: 'notice rp-note rp-note-' + b.tone }, b.text);
  if (b.type === 'unavailable') return h('div', { class: 'notice rp-bad', role: 'alert' }, `${b.title}: not available. It could not be included because ${b.reason}. It is not a count of zero.`);
  if (b.type === 'timeseries') return card(b.title, chart(b));
  if (b.type === 'bars') return card(b.title, barRows(b));
  if (b.type === 'table') return card(b.title, b.rows.length ? table(b.columns.map((c, i) => ({ label: c.label, cls: c.align === 'right' ? 'num rp-right' : c.w >= 3 ? 'wide' : '', render: (r) => r[i] })), b.rows) : h('div', { class: 'muted' }, b.empty), b.note ? h('div', { class: 'muted small' }, b.note) : null);
  return h('div', { class: 'notice rp-bad' }, 'This part of the report cannot be shown.');
}
