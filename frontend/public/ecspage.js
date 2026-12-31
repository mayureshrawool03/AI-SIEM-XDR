// ECS pages (#/ecs and the ECS panel on the event page; docs/ecs.md). READ ONLY: the mapping is applied by ClickHouse views; this shows it, shows one record in ECS, and downloads ECS documents.
// Everything shown comes from the API (which reads the views and the mapping spec). Text only ever becomes text nodes.
import { h, api, qs, table, section, empty, errBox, stat, kv, toast, downloadFile } from './lib.js';
import * as X from './ecs.js';

const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const copy = (text, done) => { if (!navigator.clipboard) { toast('Copying needs a secure (https) connection'); return; } navigator.clipboard.writeText(text).then(() => toast(done), () => toast('Could not copy')); };

/** the "ECS view" block of the event / alert page. res = the /ecs/event answer (or null), err = why it is missing */
export function eventBlock(res, err, index, id) {
  if (!res) {
    return h('div', { class: 'notice', role: 'status' }, 'The ECS view of this record is not available', err ? `: ${err}` : '', '. The stored record above is complete.');
  }
  const groups = X.groupFlat(res.flat);
  return h('div', {},
    h('div', { class: 'row' }, badge('b-muted', `ECS ${res.ecs_version}`), h('span', { class: 'muted small' }, 'The same record under Elastic Common Schema field names. Only fields the record really has are listed. ECS times are UTC.'),
      h('button', { type: 'button', class: 'mini-btn', onclick: () => copy(JSON.stringify(res.ecs, null, 2), 'ECS JSON copied') }, 'Copy ECS JSON'),
      h('button', { type: 'button', class: 'mini-btn', onclick: async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await downloadFile('/ecs/event', { index, id, download: '1' }); toast(`Downloaded ${r.name} (recorded in the audit log)`); } catch (x) { toast('Download failed: ' + x.message); } finally { b.disabled = false; } } }, 'Download ECS JSON')),
    res.note ? h('div', { class: 'muted small' }, res.note) : null,
    h('div', { class: 'ev-grid' }, groups.map((g) => h('section', { class: 'panel' }, h('h3', {}, g.ns === 'kavach' ? 'kavach (custom)' : g.ns),
      h('dl', { class: 'kv' }, g.rows.flatMap((r) => [h('dt', {}, h('span', { class: 'mono small' }, r.key)), h('dd', {}, X.valueText(r.value))]))))),
    h('details', {}, h('summary', {}, 'The nested ECS document'), h('pre', { class: 'raw' }, JSON.stringify(res.ecs, null, 2))));
}

async function downloadNdjson(q) {
  const r = await fetch('/api/ecs/export' + qs(q), { credentials: 'same-origin', headers: { 'X-Requested-With': 'siem-ui' } });
  if (r.status === 401) { window.dispatchEvent(new Event('siem-unauth')); throw new Error('session expired'); }
  if (!r.ok) { let j = {}; try { j = await r.json(); } catch { /* empty */ } throw new Error(j.error || r.statusText); }
  const name = (/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '') || [])[1] || 'kavach-ecs.ndjson';
  const url = URL.createObjectURL(await r.blob()); const a = h('a', { href: url, download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  return { name, rows: Number(r.headers.get('X-Export-Rows') || 0), truncated: r.headers.get('X-Export-Truncated') === 'true' };
}

export function ecsPage(f, ui) {
  const out = h('div', {});
  out.append(ui.header('ECS Mapping', 'Your stored events and alerts under Elastic Common Schema field names, for tools that speak ECS. Nothing stored is changed: ECS is presented through database views, and a field appears only when the record really has the value.'));
  const kp = h('div', {}); const body = h('div', {});
  out.append(kp, body);
  const tab = f.tab === 'alerts' ? 'alerts' : 'events';
  const tabs = h('div', { class: 'tabs', role: 'tablist' }, X.INDEXES.map(([id, label]) => h('button', { role: 'tab', 'aria-selected': tab === id ? 'true' : 'false', onclick: () => ui.setF({ tab: id }) }, label)));
  section(kp, () => api('/ecs/schema'), (d) => {
    if (X.isOldSchema(d)) { put(body, h('div', { class: 'notice', role: 'alert' }, 'This API does not have the ECS endpoints yet: deploy the new api image.')); return h('div', {}); }
    const v = d.views[tab]; const link = X.sourceLink(d);
    put(body,
      d.setup ? h('div', { class: 'notice state err', role: 'alert' }, d.setup) : null, tabs,
      card(`${tab === 'events' ? 'Events' : 'Alerts'}: ${v.fields.length} ECS fields (view siem.${v.view})`, table([
        { label: 'ECS field', cls: 'nw', render: (x) => h('b', { class: 'mono' }, x.ecs) },
        { label: 'Type', cls: 'nw', render: (x) => h('span', {}, X.typeLabel(x), ' ', x.level === 'custom' ? badge('b-muted', 'KAVACH', X.LEVEL_NOTE.custom) : null) },
        { label: 'Where it comes from', cls: 'wide', render: (x) => h('div', {}, X.sourceLines(x).map((t) => h('div', { class: 'small' }, t)), x.sources.some((s) => s.doc) ? h('div', { class: 'muted small' }, x.sources.map((s) => s.doc).filter(Boolean).join(' ')) : null) },
      ], v.fields)),
      card('How event.category, event.type and event.outcome are chosen (first matching row wins)', v.classify.length ? table([{ label: 'When', cls: 'wide', key: 'when' }, { label: 'event.category', render: (x) => x.category.join(', ') || '—' },
        { label: 'event.type', render: (x) => x.type.join(', ') || '—' }, { label: 'event.outcome', render: (x) => x.outcome || '—' }], v.classify) : h('div', { class: 'muted' }, 'Not classified.'),
        h('div', { class: 'muted small' }, 'Where ECS has no honest category for a record (for example Docker container lifecycle) none is set rather than a wrong one.')),
      card('What is not mapped, and why', v.unmapped.length ? table([{ label: 'Stored field', cls: 'nw', render: (x) => h('b', { class: 'mono' }, x.name) }, { label: 'Why', cls: 'wide', key: 'why' }], v.unmapped) : h('div', { class: 'muted' }, 'Everything is mapped.')),
      d.source ? h('p', { class: 'small muted' }, `Field names, types and allowed values are checked against the official ECS ${d.ecs_version} definition (sha256 ${String(d.source_sha256).slice(0, 12)}…). `, link ? h('a', { href: link, target: '_blank', rel: 'noopener noreferrer' }, 'ECS definition') : null) : null);
    return h('div', { class: 'stats' }, stat('ECS version', d.ecs_version, { tone: 'info' }), stat('Event fields', d.views.events.fields.length, { tone: 'info' }), stat('Alert fields', d.views.alerts.fields.length, { tone: 'info' }),
      stat('Views', d.applied && d.applied.events && d.applied.alerts ? 'Applied' : 'Not applied', { tone: d.applied && d.applied.events && d.applied.alerts ? 'ok' : 'warn', sub: 'migration 031' }));
  });

  // export: the same documents the views give, as a file
  const form = { index: f.index || 'events', range: f.range || '1h', family: f.family || '', asset: f.asset || '', rule: f.rule || '', limit: f.limit || '1000' };
  const field = (label, key, attrs = {}) => h('label', {}, label, h('input', { type: 'text', value: form[key], ...attrs, oninput: (e) => { form[key] = e.target.value; } }));
  const sel = (label, key, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => { form[key] = e.target.value; } }, opts.map(([v, l]) => h('option', { value: v, selected: form[key] === v }, l))));
  const status = h('div', { 'aria-live': 'polite', class: 'small muted' });
  const go = h('button', { type: 'button', class: 'primary' }, 'Download ECS documents (NDJSON)');
  go.addEventListener('click', async () => {
    go.disabled = true; put(status, 'Preparing the file…');
    try {
      const r = await downloadNdjson(X.exportQuery(form));
      put(status, `${r.rows.toLocaleString()} document(s) in ${r.name}${r.truncated ? ' (cut at the limit: narrow the range or filters to get the rest)' : ''}. The download is recorded in the audit log.`);
    } catch (e) { put(status, h('span', { class: 'cond-warn' }, e.message)); } finally { go.disabled = false; }
  });
  out.append(card('Export ECS documents', h('p', { class: 'small muted' }, `One JSON document per line, nested the way ECS tools expect, newest first. At most ${X.MAX_EXPORT.toLocaleString()} documents and 7 days per file. The redacted original record (event.original) is only included if you may read raw logs.`),
    h('div', { class: 'toolbar' }, sel('Records', 'index', X.INDEXES), sel('Time range', 'range', X.RANGES), field('Event family (events only)', 'family', { placeholder: 'e.g. fim, log, k8s.audit' }),
      field('Host id', 'asset', { placeholder: 'asset id' }), field('Rule id', 'rule', { placeholder: 'e.g. 5710' }), field('Limit', 'limit', { type: 'number', min: '1', max: String(X.MAX_EXPORT) }), go), status));
  return out;
}
