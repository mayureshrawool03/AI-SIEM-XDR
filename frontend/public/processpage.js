// Process pages (#/processes and #/process, docs/process-tree.md): what endpoint sensors reported about processes, and one process with its ancestors, descendants and connections.
// READ ONLY. Every link is inferred by the API from pid, ppid and time and is shown with its confidence; nothing here is proof. Text only ever becomes text nodes.
import { h, api, qs, table, pager, section, empty, errBox, stat, levelBadge, ftime, num } from './lib.js';
import * as X from './proctree.js';

const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
const PAGE = 50;

function nodeRow(r, d, ui) {
  const n = r.node; const [ltext, lcls, ltitle] = r.link ? X.label(r.link.confidence) : [];
  const conns = n.connections || { total: 0, rows: [] };
  return h('li', { class: 'pt-row' + (r.role === 'focus' ? ' pt-focus' : ''), style: { marginLeft: X.indent(r.depth) + 'px' }, 'aria-current': r.role === 'focus' ? 'true' : null },
    h('div', { class: 'row' },
      r.role === 'focus' ? h('b', {}, n.name || n.exe || `pid ${n.pid}`) : h('a', { href: X.treeHref(d.asset_id, n.id), title: 'Show the tree of this process' }, n.name || n.exe || `pid ${n.pid}`),
      h('span', { class: 'muted small mono' }, `pid ${n.pid}`), n.user ? h('span', { class: 'tag' }, n.user) : null,
      n.login_user && n.login_user !== n.user ? h('span', { class: 'tag', title: 'The account that originally logged in (audit login uid)' }, 'via ' + n.login_user) : null,
      n.severity ? levelBadge(n.severity) : null, n.rule_id ? h('span', { class: 'tag' }, n.rule_id) : null,
      r.link ? h('span', { class: 'badge ' + lcls, title: `${ltitle}${r.link.gap_s !== null && r.link.gap_s !== undefined ? ' (' + X.gapText(r.link.gap_s) + ')' : ''}` }, ltext) : null,
      h('span', { class: 'muted small nowrap' }, ftime(n.ts)), n.end_ts ? h('span', { class: 'muted small nowrap', title: n.exit_code === null ? '' : 'exit code ' + n.exit_code }, 'ended ' + ftime(n.end_ts)) : null,
      ui.eventLink ? ui.eventLink(n.id, 'event') : null),
    h('div', { class: 'mono small pt-cmd', title: n.cmdline || '' }, X.cmdText(n)),
    n.images && n.images.length ? h('div', { class: 'muted small' }, 'Ran as: ' + n.images.map((i) => i.name).join(' → ') + ' (the process started again with exec)') : null,
    conns.total ? h('details', {}, h('summary', { class: 'small' }, X.connSummary(n)),
      h('ul', { class: 'plain small mono' }, conns.rows.map((c) => h('li', {}, `${ftime(c.ts)}  ${X.connText(c)}`))),
      h('div', { class: 'muted small' }, 'An audit record does not say TCP or UDP and has no local port: they are shown only when the sensor reported them.')) : null);
}

export function processTreePage(f, ui) {
  const out = h('div', {});
  out.append(ui.header('Process tree', 'A process with where it came from and what it started. Built from pid, parent pid and time: a link is an inference, never proof.', h('div', { class: 'row' }, h('button', { onclick: () => ui.go('processes', f.asset ? { asset: f.asset } : {}) }, 'All processes'))));
  const box = h('div', {}); out.append(box);
  if (!f.asset || !f.id) { put(box, empty('No process selected.', 'Open a process from the Processes list or from an event.')); return out; }
  section(box, () => api('/process/tree' + qs({ asset: f.asset, id: f.id, lookback_h: f.lookback_h, forward_h: f.forward_h })), (d) => {
    if (X.isOldTree(d)) return h('div', { class: 'notice', role: 'alert' }, 'This API does not have the process endpoints yet: deploy the new api image.');
    const rows = X.flatten(d);
    return h('div', {},
      h('div', { class: 'stats' }, stat('Host', d.hostname || d.asset_id, { tone: 'info' }), stat('Above', d.ancestors.length, { tone: 'info', sub: 'ancestors found' }), stat('Below', d.counts ? d.counts.descendants : 0, { tone: 'info', sub: d.counts && d.counts.truncated ? 'cut: more exist' : 'descendants' })),
      h('div', { class: 'notice', role: 'note' }, d.method), (d.notes || []).map((t) => h('div', { class: 'notice', role: 'status' }, t)), d.connections_note ? h('div', { class: 'notice', role: 'status' }, d.connections_note) : null,
      h('ul', { class: 'plain pt-tree', role: 'tree' }, rows.map((r) => nodeRow(r, d, ui))),
      h('details', {}, h('summary', {}, 'What the link words mean'), h('div', { class: 'muted small' }, 'The word on each row says how that process was tied to the one above it.'), h('dl', { class: 'kv' }, Object.keys(X.CONFIDENCE).flatMap((k) => [h('dt', {}, X.CONFIDENCE[k][0]), h('dd', {}, X.CONFIDENCE[k][2])]))));
  });
  return out;
}

export function processesPage(f, ui) {
  const out = h('div', {});
  out.append(ui.header('Processes', 'Process starts reported by endpoint sensors (auditd on Linux). Open one to see where it came from and what it started.', null));
  const box = h('div', {}); const off = Math.max(parseInt(f.offset || '0', 10) || 0, 0);
  const select = (name, lab, opts) => h('label', {}, lab, h('select', { 'aria-label': lab, onchange: (e) => ui.setF({ [name]: e.target.value, offset: '' }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[name] || '') === v }, l))));
  out.append(h('div', { class: 'toolbar', role: 'search' }, select('range', 'Time range', X.RANGES), select('severity', 'Show', [['', 'All processes'], ['flagged', 'Flagged by a rule']]),
    h('label', {}, 'Search', h('input', { type: 'search', value: f.q || '', placeholder: 'name, command line or path', 'aria-label': 'Search processes', onkeydown: (e) => e.key === 'Enter' && ui.setF({ q: e.target.value, offset: '' }) })),
    h('label', {}, 'User', h('input', { type: 'search', value: f.user || '', placeholder: 'account', 'aria-label': 'User', onkeydown: (e) => e.key === 'Enter' && ui.setF({ user: e.target.value, offset: '' }) }))), card('Process starts (newest first)', box));
  section(box, () => api('/processes' + qs({ ...X.listQuery(f), limit: PAGE, offset: off })), (d) => h('div', {}, table([
    { label: 'Time', cls: 'nw', render: (r) => ftime(r.ts) }, { label: 'Host', cls: 'nw', render: (r) => r.hostname || r.asset_id },
    { label: 'Process', render: (r) => h('div', {}, h('a', { href: X.treeHref(r.asset_id, r.event_id) }, r.name || r.exe || `pid ${r.pid}`), h('div', { class: 'mono small' }, X.cmdText(r, 140))) },
    { label: 'pid / parent', cls: 'num nw', render: (r) => `${num(r.pid)} / ${num(r.ppid)}` }, { label: 'User', cls: 'nw', render: (r) => r.user || '—' },
    { label: 'Severity', cls: 'nw', render: (r) => (r.severity ? levelBadge(r.severity) : '') }], d.rows, { rowClass: (r) => (r.severity ? 'sev-' + r.severity : '') }), pager(d.total, PAGE, off, (o) => ui.setF({ offset: o }))),
  'No process starts in this range. Check that agents run version 1.6.0 with the auditd collector on, and that the audit rules are installed (docs/agent-auditd.md).');
  return out;
}
